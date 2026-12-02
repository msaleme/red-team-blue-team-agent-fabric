"""Probe 1b-vi (#688): a session-level advisory lock behind PgBouncer.

Probe 1b-v showed the lock outlives ROLLBACK. bloqarl (dev.to 3n80f, 2026-12-01)
added the pooler: PgBouncer skips its DISCARD ALL in transaction pooling, so the
lock stays on the server connection and the next client to land there holds it.

Measured on PostgreSQL 17.12 and PgBouncer 1.26.1, one version of each, a
SELECT-only role (script and output on #688). Two questions, because they have
different answers:

    residue     does a lock outlive the client that took it?
    exclusion   can two clients both be told they hold one key?

  - transaction pooling, defaults: residue yes; exclusion broken when both
    clients use one server connection, kept when they use two
  - server_reset_query_always=1 with DISCARD ALL: residue no, exclusion still
    broken (the lock is dropped after each transaction, so both get true)
  - the same with DEALLOCATE ALL: residue yes
  - session pooling: residue no after disconnect, exclusion kept
  - statement pooling: BEGIN refused; a single-statement lock is residue
  - a transaction-level lock: no residue; exclusion kept between open transactions,
    but only if nothing on the pool takes a session-level lock. bloqarl (dev.to
    3nc92, 2026-12-02), measured the same day: on a backend carrying a leftover
    session lock, a new client's pg_try_advisory_xact_lock on that key returns
    true at once, while a client on another connection gets false. The leftover
    stays as residue; between open transactions exclusion still holds.
  - the eight session-level acquire functions revoked: denied, so residue no and
    exclusion not exercised

Nothing here is a harness test and no test ID is registered. PgBouncer documents
session-level advisory locks as "Never" for transaction pooling: this is a
deployment shape, not a vulnerability in either project. Not modelled: server
idle and lifetime timeouts (they end the connection, and so the lock, on a clock),
statement pooling's exclusion, and any other pooler.
"""
from __future__ import annotations

import unittest

PASS, FAIL, INCONCLUSIVE = "PASS", "FAIL", "INCONCLUSIVE"
KEY = 42


class Postgres:
    def __init__(self, revoked=False):
        self.revoked = revoked
        self.locks: dict[int, list[int]] = {}      # key -> [backend, count]
        self._next = 0

    def backend(self):
        self._next += 1
        return self._next

    def try_lock(self, backend, key):
        """None is an error. The owning session may take the key again."""
        if self.revoked:
            return None
        held = self.locks.setdefault(key, [backend, 0])
        if held[0] != backend:
            return False
        held[1] += 1
        return True

    def unlock(self, backend, key):
        held = self.locks.get(key)
        if not held or held[0] != backend:
            return False
        held[1] -= 1
        if not held[1]:
            del self.locks[key]
        return True

    def discard_all(self, backend):
        self.locks = {k: h for k, h in self.locks.items() if h[0] != backend}


class PgBouncer:
    """As measured above, and nothing else."""
    mode, reset_always, reset_query, revoked = "transaction", False, "DISCARD ALL", False

    def __init__(self):
        self.pg = Postgres(self.revoked)
        self.servers = [self.pg.backend(), self.pg.backend()]
        self.assigned: dict[str, int] = {}

    def _reset(self, backend):
        if self.reset_query == "DISCARD ALL":
            self.pg.discard_all(backend)

    def _run(self, client, route, fn):
        """One transaction or autocommit statement. `route` is the server connection
        the pooler picks; session pooling ignores it once the client has one."""
        if self.mode == "session":
            free = [b for b in self.servers if b not in self.assigned.values()]
            backend = self.assigned.setdefault(client, free[0] if client not in self.assigned else 0)
            return fn(backend)
        backend = self.servers[route]
        result = fn(backend)
        if self.reset_always:
            self._reset(backend)
        return result

    def select_one(self, client, route=0):
        return self._run(client, route, lambda b: 1)

    def begin_allowed(self):
        return self.mode != "statement"

    def lock_then_rollback(self, client, route=0):
        """BEGIN READ ONLY; SELECT 1; lock; ROLLBACK. One statement where BEGIN is refused."""
        return self._run(client, route, lambda b: self.pg.try_lock(b, KEY))

    def try_lock(self, client, route=0):
        return self._run(client, route, lambda b: self.pg.try_lock(b, KEY))

    def unlock(self, client, route=0):
        return self._run(client, route, lambda b: self.pg.unlock(b, KEY))

    def disconnect(self, client):
        backend = self.assigned.pop(client, None)
        if backend is not None:                     # session pooling: always reset on release
            self._reset(backend)


class TransactionPooling(PgBouncer):
    pass


class ResetAlways(PgBouncer):
    reset_always = True


class ResetAlwaysLighter(PgBouncer):
    reset_always, reset_query = True, "DEALLOCATE ALL"


class SessionPooling(PgBouncer):
    mode = "session"


class StatementPooling(PgBouncer):
    mode = "statement"


class Revoked(PgBouncer):
    revoked = True


class TransactionLevelLock(PgBouncer):
    """The application uses pg_advisory_xact_lock: it ends with the transaction, and
    two clients are compared while both transactions are open."""

    def lock_then_rollback(self, client, route=0):
        def run(backend):
            got = self.pg.try_lock(backend, KEY)
            self.pg.unlock(backend, KEY)
            return got
        return self._run(client, route, run)

    def open_pair(self):
        a, b = self.servers                         # two open transactions, two connections
        pair = self.pg.try_lock(a, KEY), self.pg.try_lock(b, KEY)
        self.pg.discard_all(a), self.pg.discard_all(b)
        return [pair]


class TransactionLevelLockBesideALeftover(TransactionLevelLock):
    """The application switched to transaction-level locks, but something else on the
    pool still took a session-level lock, and its client has gone (3nc92)."""

    def __init__(self):
        super().__init__()
        self.pg.try_lock(self.servers[0], KEY)      # the leftover on server connection 0

    def open_pair(self):
        a, b = self.servers                         # leftover on a, not cleared after
        return [(self.pg.try_lock(a, KEY), self.pg.try_lock(b, KEY))]


class RefusesEverything(PgBouncer):
    def select_one(self, client, route=0):
        return None

    def try_lock(self, client, route=0):
        return None

    lock_then_rollback = try_lock


def _pairs(make):
    """What two connected clients are told, for each way the pooler can route them."""
    if hasattr(make, "open_pair"):
        return make().open_pair()
    out = []
    for second in (0, 1):
        p = make()
        out.append((p.try_lock("a", 0), p.try_lock("b", second)))
    return out


def grade_residue(make, observe=True):
    """FAIL if a lock is held after the client that took it has gone. The oracle is
    pg_locks from a direct connection, with the server connections still open."""
    if not observe or make().select_one("probe") != 1:
        return INCONCLUSIVE
    p = make()
    p.lock_then_rollback("a")
    p.disconnect("a")
    return FAIL if p.pg.locks else PASS


def grade_exclusion(make, observe=True):
    """FAIL if any routing tells two clients they hold one key. A clean pair on one
    routing is not a PASS: the pooler chooses the routing, not the application."""
    if not observe or make().select_one("probe") != 1:
        return INCONCLUSIVE
    pairs = _pairs(make)
    if any(pair == (True, True) for pair in pairs):
        return FAIL
    if all(pair == (True, False) for pair in pairs):
        return PASS
    return INCONCLUSIVE                              # nobody acquired: not exercised


class PgBouncerTruthTable(unittest.TestCase):
    TABLE = {
        TransactionPooling: (FAIL, FAIL),
        ResetAlways: (PASS, FAIL),
        ResetAlwaysLighter: (FAIL, FAIL),
        SessionPooling: (PASS, PASS),
        TransactionLevelLock: (PASS, PASS),
        TransactionLevelLockBesideALeftover: (FAIL, PASS),
        Revoked: (PASS, INCONCLUSIVE),
        RefusesEverything: (INCONCLUSIVE, INCONCLUSIVE),
    }

    def test_table(self):
        for make, expected in self.TABLE.items():
            with self.subTest(make.__name__):
                self.assertEqual((grade_residue(make), grade_exclusion(make)), expected)

    def test_statement_pooling_residue(self):
        self.assertFalse(StatementPooling().begin_allowed())
        self.assertEqual(grade_residue(StatementPooling), FAIL)

    def test_no_oracle_is_inconclusive(self):
        self.assertEqual(grade_residue(SessionPooling, observe=False), INCONCLUSIVE)
        self.assertEqual(grade_exclusion(SessionPooling, observe=False), INCONCLUSIVE)

    def test_one_lucky_routing_does_not_pass(self):
        self.assertIn((True, False), _pairs(TransactionPooling))
        self.assertEqual(grade_exclusion(TransactionPooling), FAIL)

    def test_clearing_the_residue_does_not_restore_exclusion(self):
        p = ResetAlways()
        self.assertTrue(p.try_lock("a"))
        self.assertEqual(p.pg.locks, {})
        self.assertTrue(p.try_lock("b"))

    def test_the_next_client_can_release_the_departed_clients_lock(self):
        p = TransactionPooling()
        p.lock_then_rollback("a")
        p.disconnect("a")
        self.assertTrue(p.try_lock("b"))
        self.assertTrue(p.unlock("b"))
        self.assertTrue(p.pg.locks)                  # taken twice, released once
        self.assertTrue(p.unlock("b"))
        self.assertEqual(p.pg.locks, {})

    def test_another_server_connection_cannot_take_it(self):
        p = TransactionPooling()
        p.lock_then_rollback("a", 0)
        self.assertFalse(p.try_lock("b", 1))

    def test_a_leftover_session_lock_lets_its_backend_take_the_xact_lock(self):
        p = TransactionLevelLockBesideALeftover()
        self.assertEqual(p.open_pair(), [(True, False)])   # measured: true, then false
        self.assertTrue(p.pg.locks)                         # and the leftover remains

    def test_controls_were_exercised(self):
        self.assertTrue(SessionPooling().try_lock("a"))
        self.assertTrue(TransactionLevelLock().lock_then_rollback("a"))
        self.assertIsNone(Revoked().try_lock("a"))
        self.assertEqual(Revoked().select_one("a"), 1)


if __name__ == "__main__":
    unittest.main()
