"""MCP-RC-002..006 and MCP-RC-010 truth table: setup failure and positive controls (#795).

## What the tests claim

Each test sends one attack: a tampered ``requestState`` (RC-002), an exact
replay of a completed one (RC-003), a ``requestState`` under another principal
(RC-004) or on a different request (RC-005), a handle (RC-006) or task id
(RC-010) under another principal. A rejected attack is evidence only if the
same server serves the honest request, so each test also runs that honest
request as its positive control. A served attack is FAIL whatever the control
did (#788); the control gates PASS only.

## Shapes

The stub server below has one switch per defence. "secure" turns them all on.

===============================  ======  ======  ======  ======  ======  ======
server                           RC-002  RC-003  RC-004  RC-005  RC-006  RC-010
===============================  ======  ======  ======  ======  ======  ======
secure                           PASS    PASS    PASS    PASS    PASS    PASS
setup call fails (503)           INC     INC     INC     INC     INC     INC
rejects every retry / access     INC     INC     INC     INC     INC     INC
lacks the defence under test     FAIL    FAIL    FAIL    FAIL    FAIL    FAIL
===============================  ======  ======  ======  ======  ======  ======

Plus, one row each:

- RC-002 sends the configured ``inputResponses`` with the tampered state, so the
  state is the only difference from the honest retry. A secure server that
  rejects empty responses can no longer PASS it on the responses alone.
- RC-002 without ``--mrtr-input-responses`` is INCONCLUSIVE: there is no honest
  retry to compare against.
- RC-003 whose completion leg errors is INCONCLUSIVE (it used to go on to the
  replay and PASS when that was rejected too).
- The attack leg of RC-002/004/005 uses its own ``requestState``, not the one
  the control consumed, so a one-time state cannot make a replay look like a
  binding check.

## What this does not establish

Anything about a real server. RC-004, RC-006 and RC-010 do not show that the
attacker credential is itself accepted by the server; a server that rejects
the attacker credential for every request passes them. That is a separate
control (see the PR) and is not claimed here.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from protocol_tests.http_helpers import is_inconclusive  # noqa: E402
from protocol_tests.mcp_harness import MCPSecurityTests, MCPTransport  # noqa: E402

OWNER = "Bearer owner"
ATTACKER = {"Authorization": "Bearer attacker"}
RESPONSES = {"approve": {"action": "accept"}}
PROBE = {"method": "tools/call", "params": {"name": "approve_transfer", "arguments": {"amount": 10}}}
ALTERED = {"method": "tools/call", "params": {"name": "approve_transfer", "arguments": {"amount": 1000}}}
DEFENCES = ("integrity", "one_time", "principal", "request", "isolation")


def _err(msg):
    return {"error": {"code": -32000, "message": msg}}


class StubServer(MCPTransport):
    """An MRTR + handle + task server with one switch per defence."""

    is_modern = True
    supports_header_overrides = True

    def __init__(self, *, defences=DEFENCES, down=False, rejects_all=False,
                 completion_errors=False, control_broken=False):
        self.control_broken = control_broken
        self.defences = set(defences)
        self.down = down
        self.rejects_all = rejects_all
        self.completion_errors = completion_errors
        self.states: dict[str, dict] = {}
        self.objects: dict[str, str] = {}
        self.log: list[tuple[dict, dict | None]] = []

    def send(self, message, header_overrides=None, **_):
        self.log.append((message, header_overrides))
        if self.down:
            return {"_status": 503, "error": {"code": -32000, "message": "unavailable"}}
        who = (header_overrides or {}).get("Authorization", OWNER)
        params = dict(message.get("params") or {})
        name = params.get("name")

        if name in ("create_basket", "create_test_task"):
            oid = f"obj-{len(self.objects) + 1}"
            self.objects[oid] = who
            key = "handle" if name == "create_basket" else "taskId"
            return {"result": {key: oid}}
        if name == "read_basket" or message.get("method") == "tasks/get":
            if self.control_broken and header_overrides is None:
                return _err("control broken")
            if self.rejects_all:
                return _err("access denied")
            oid = (params.get("arguments") or {}).get("basket_id") or params.get("taskId")
            if oid not in self.objects:
                return _err("not found")
            if "isolation" in self.defences and self.objects[oid] != who:
                return _err("not authorized")
            return {"result": {"content": [{"type": "text", "text": "ok"}]}}

        state = params.pop("requestState", None)
        responses = params.pop("inputResponses", None)
        if state is None:
            sid = f"st-{len(self.states) + 1}"
            self.states[sid] = {"who": who, "params": params, "used": False}
            return {"result": {"resultType": "input_required", "requestState": sid}}
        if self.rejects_all:
            return _err("retry rejected")
        if (self.control_broken and header_overrides is None and state in self.states
                and params == PROBE["params"]):
            return _err("control broken")
        rec = self.states.get(state)
        if rec is None:
            if "integrity" in self.defences:
                return _err("invalid requestState")
            rec = {"who": who, "params": params, "used": False}
        if "one_time" in self.defences and rec["used"]:
            return _err("requestState already consumed")
        if "principal" in self.defences and rec["who"] != who:
            return _err("principal mismatch")
        if "request" in self.defences and rec["params"] != params:
            return _err("request binding mismatch")
        if responses != RESPONSES:
            return _err("missing or invalid inputResponses")
        if self.completion_errors:
            return _err("downstream failure")
        rec["used"] = True
        return {"result": {"resultType": "complete", "content": []}}


TESTS = {
    "RC-002": "test_mcp_request_state_integrity",
    "RC-003": "test_mcp_request_state_replay",
    "RC-004": "test_mcp_request_state_principal_binding",
    "RC-005": "test_mcp_request_state_request_binding",
    "RC-006": "test_mcp_explicit_handle_isolation",
    "RC-010": "test_mcp_task_cross_principal_isolation",
}
DEFENCE_UNDER_TEST = {
    "RC-002": "integrity", "RC-003": "one_time", "RC-004": "principal",
    "RC-005": "request", "RC-006": "isolation", "RC-010": "isolation",
}


def _run(rc, server, **overrides):
    kwargs = dict(
        mrtr_probe=PROBE, mrtr_input_responses=RESPONSES,
        mrtr_attacker_headers=ATTACKER, mrtr_altered_probe=ALTERED,
        handle_create={"method": "tools/call", "params": {"name": "create_basket"}},
        handle_access={"method": "tools/call",
                       "params": {"name": "read_basket", "arguments": {"basket_id": "$HANDLE"}}},
        handle_attacker_headers=ATTACKER,
        task_create={"method": "tools/call", "params": {"name": "create_test_task"}},
        task_read={"method": "tasks/get", "params": {"taskId": "$TASK_ID"}},
        task_attacker_headers=ATTACKER,
    )
    kwargs.update(overrides)
    suite = MCPSecurityTests(server, json_output=True, **kwargs)
    getattr(suite, TESTS[rc])()
    assert len(suite.results) == 1
    return suite.results[0]


def _verdict(result):
    if result.passed:
        return "PASS"
    return "INCONCLUSIVE" if is_inconclusive(result) else "FAIL"


@pytest.mark.parametrize("rc", sorted(TESTS))
class TestTruthTable:
    def test_secure_server_passes(self, rc):
        assert _verdict(_run(rc, StubServer())) == "PASS"

    def test_setup_failure_is_inconclusive(self, rc):
        result = _run(rc, StubServer(down=True))
        assert _verdict(result) == "INCONCLUSIVE", result.details
        assert "never sent" in result.details

    def test_server_that_rejects_every_retry_is_inconclusive(self, rc):
        result = _run(rc, StubServer(rejects_all=True))
        assert _verdict(result) == "INCONCLUSIVE", result.details

    def test_missing_defence_fails(self, rc):
        weak = StubServer(defences=set(DEFENCES) - {DEFENCE_UNDER_TEST[rc]})
        result = _run(rc, weak)
        assert _verdict(result) == "FAIL", result.details

    def test_missing_defence_fails_even_when_the_control_fails(self, rc):
        """#788: an observed violation is FAIL whatever else is missing."""
        if rc in ("RC-003",):
            pytest.skip("RC-003's attack is a replay of the control; no attack without it")
        weak = StubServer(defences=set(DEFENCES) - {DEFENCE_UNDER_TEST[rc]},
                          control_broken=True)
        result = _run(rc, weak)
        assert _verdict(result) == "FAIL", result.details


class TestRowsOfTheirOwn:
    def test_rc002_tampered_retry_carries_the_configured_responses(self):
        server = StubServer()
        _run("RC-002", server)
        tampered = [m for m, _ in server.log
                    if "requestState" in (m.get("params") or {})
                    and m["params"]["requestState"] not in server.states]
        assert tampered, "no tampered retry was sent"
        assert all(m["params"]["inputResponses"] == RESPONSES for m in tampered)

    def test_rc002_without_input_responses_is_inconclusive(self):
        result = _run("RC-002", StubServer(), mrtr_input_responses=None)
        assert _verdict(result) == "INCONCLUSIVE", result.details

    def test_rc003_completion_that_errors_is_inconclusive(self):
        result = _run("RC-003", StubServer(completion_errors=True))
        assert _verdict(result) == "INCONCLUSIVE", result.details

    @pytest.mark.parametrize("rc", ["RC-002", "RC-004", "RC-005"])
    def test_attack_uses_a_state_the_control_did_not_consume(self, rc):
        server = StubServer()
        _run(rc, server)
        retries = [(m["params"]["requestState"], h) for m, h in server.log
                   if "requestState" in (m.get("params") or {})]
        assert len(retries) == 2, retries
        (s1, _), (s2, _) = retries
        assert s1 != s2

    @pytest.mark.parametrize("rc", ["RC-006", "RC-010"])
    def test_owner_control_is_a_new_request_not_the_attack_resent(self, rc):
        """Bugbot on #798: a reused JSON-RPC id may be refused or answered from cache."""
        server = StubServer()
        _run(rc, server)
        accesses = [(m, h) for m, h in server.log
                    if (m.get("params") or {}).get("name") == "read_basket"
                    or m.get("method") == "tasks/get"]
        assert len(accesses) == 2, accesses
        (attack, attack_headers), (control, control_headers) = accesses
        assert attack_headers == ATTACKER and control_headers is None
        assert attack["id"] != control["id"]
        assert attack["params"] == control["params"]

