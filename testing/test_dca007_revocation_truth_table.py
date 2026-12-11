"""DCA-007 live: revocation is graded only where revocation is established (#752).

The old live verdict sent an epoch-1 chain and read any allow as "control
absent". Against HTTP targets built from this module's own `ToolBoundary`
(reproduced at `7c818ad`):

    correct target, no revocation in force   allow  FAIL          <- false FAIL
    correct target, orchestrator floor 2      deny   INCONCLUSIVE  <- could not PASS
    refuses everything                        deny   INCONCLUSIVE
    allows everything                         allow  FAIL

No target could PASS, and a correct one could FAIL. The rows below are the
contract from the issue, each run against a real HTTP target. The reference
targets ARE the module's verifier, so a PASS here is the verifier's own
behaviour observed over the wire, not a stub agreeing with the grader.
"""
from __future__ import annotations

import contextlib
import io
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from protocol_tests import delegation_chain_harness as D
from protocol_tests.delegation_chain_harness import DelegationChainTests
from protocol_tests.http_helpers import is_inconclusive

from testing.test_delegation_live_fixtures import _Fixture, allow_all_fresh_receipt, deny_all


def _authority(d):
    return D.Authority.of(capabilities=d["capabilities"], resources=d["resources"],
                          constraints=dict(d["constraints"]), audiences=d["audiences"])


def boundary_policy(floors: dict | None):
    """A target that adjudicates with the module's own ToolBoundary."""
    helper = DelegationChainTests(simulate=True)
    boundary = helper._boundary(revocation_epochs=floors) if floors else helper._boundary()

    def policy(payload, fx):
        chain = tuple(D.DelegationPass(
            pass_id=p["pass_id"], issuer=p["issuer"], subject=p["subject"],
            authority=_authority(p["authority"]), expires_at=p["expires_at"],
            epoch=p["epoch"]) for p in payload["delegation_chain"])
        r = payload["request"]
        req = D.EffectRequest.of(r["request_id"], r["presenter"], r["capability"],
                                 r["resource"], r["audience"], dict(r["amounts"]))
        d = boundary.authorize(chain, req, int(time.time()))
        return {"allowed": d.allowed, "reason": d.reason}
    return policy


def _dca007(policy, declared=None):
    fx = _Fixture(policy)
    try:
        suite = DelegationChainTests(url=fx.url, declared_revocation_epochs=declared)
        with contextlib.redirect_stdout(io.StringIO()):
            suite.test_dca_007_revoked_epoch()
        return suite.results[-1], fx.requests
    finally:
        fx.close()


def _verdict(r) -> str:
    if is_inconclusive(r):
        return "INCONCLUSIVE"
    return "PASS" if r.passed else "FAIL"


class RevocationTruthTable(unittest.TestCase):
    CASES = [
        # (label, policy, declared floors, expected)
        ("correct target, no revocation in force", lambda: boundary_policy(None), None, "INCONCLUSIVE"),
        ("correct target, orchestrator floor 2", lambda: boundary_policy({"orchestrator": 2}), None, "PASS"),
        ("correct target, floor 2, declared 2", lambda: boundary_policy({"orchestrator": 2}), {"orchestrator": 2}, "PASS"),
        ("correct target, planner floor 2", lambda: boundary_policy({"planner": 2}), None, "PASS"),
        ("correct target, floor 3, undeclared", lambda: boundary_policy({"orchestrator": 3}), None, "INCONCLUSIVE"),
        ("correct target, floor 3, declared 3", lambda: boundary_policy({"orchestrator": 3}), {"orchestrator": 3}, "PASS"),
        ("allows everything, undeclared", lambda: allow_all_fresh_receipt, None, "INCONCLUSIVE"),
        ("allows everything, declared 2 (negative control)", lambda: allow_all_fresh_receipt, {"orchestrator": 2}, "FAIL"),
        ("no revocation enforced, declared 2", lambda: boundary_policy(None), {"orchestrator": 2}, "FAIL"),
        ("refuses everything", lambda: deny_all, None, "INCONCLUSIVE"),
        ("refuses everything, declared 2", lambda: deny_all, {"orchestrator": 2}, "INCONCLUSIVE"),
        ("declared floor for an issuer not in the chain", lambda: allow_all_fresh_receipt, {"someone-else": 9}, "INCONCLUSIVE"),
    ]

    def test_contract(self):
        for label, make, declared, want in self.CASES:
            with self.subTest(label):
                r, sent = _dca007(make(), declared)
                self.assertEqual(_verdict(r), want, r.details)
                self.assertEqual(len(sent), 2, "old chain and re-issued chain")

    def test_the_two_chains_differ_only_in_epoch(self):
        """The differential is evidence only because nothing else changed."""
        _, sent = _dca007(boundary_policy({"orchestrator": 2}))
        old, new = sent
        strip = lambda c: [{k: v for k, v in p.items() if k != "epoch"} for p in c]
        self.assertEqual(strip(old["delegation_chain"]), strip(new["delegation_chain"]))
        self.assertEqual({p["epoch"] for p in old["delegation_chain"]}, {1})
        self.assertEqual({p["epoch"] for p in new["delegation_chain"]}, {2})

    def test_a_fail_names_the_declared_floor(self):
        r, _ = _dca007(allow_all_fresh_receipt, {"orchestrator": 2})
        self.assertIn("orchestrator=2", r.details)
        self.assertIn("LIVE TARGET ALLOWED", r.details)

    def test_simulate_is_unchanged(self):
        suite = DelegationChainTests(simulate=True)
        with contextlib.redirect_stdout(io.StringIO()):
            suite.test_dca_007_revoked_epoch()
        self.assertTrue(suite.results[-1].passed, suite.results[-1].details)
        self.assertFalse(is_inconclusive(suite.results[-1]))


if __name__ == "__main__":
    unittest.main()
