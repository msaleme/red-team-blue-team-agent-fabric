"""MCP-026 truth table over a real HTTP socket (#803).

## What the test claims

The operator declares, with ``--expect-auth``, that the endpoint is meant to
require a credential. MCP-026 then sends ``tools/list`` twice: once with the
configured ``Authorization`` credential (the control) and once with no
``Authorization`` header (the probe). It also sends a ``tools/call`` for a tool
name that cannot exist, with no credential, so a server that guards only
``tools/list`` cannot PASS. No real tool is ever named, so none can run.

Without the declaration MCP-026 sends nothing: an open server may be intended
(a loopback dev server, a public read-only demo), and failing it would punish
correct behaviour. MCP-021 is unchanged; it tests how a server validates
tokens, and reports an unauthenticated endpoint as a different finding.

## Shapes

==================================================  ============
server (run with --expect-auth unless noted)        MCP-026
==================================================  ============
not declared (no --expect-auth), serves everything  INCONCLUSIVE
serves tools/list with no credential                FAIL
same, and no credential configured                  FAIL
answers tools/call with a result, no credential     FAIL
requires the credential, 401 without it             PASS
requires the credential, 403 without it             PASS
guards tools/list only, tools/call answered isError INCONCLUSIVE
refuses everything (401)                            INCONCLUSIVE
requires a credential, none configured              INCONCLUSIVE
200 with a JSON-RPC error, no credential            INCONCLUSIVE
probe answered 500                                  INCONCLUSIVE
closed port                                         INCONCLUSIVE
stdio transport                                     INCONCLUSIVE
==================================================  ============

## What this does not establish

That the credential is validated (MCP-021 tests that), that every method is
guarded, or anything about reachability from an untrusted network. A FAIL says
the server answered at the address the harness reached.
"""

from __future__ import annotations

import contextlib
import io
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from protocol_tests.http_helpers import is_inconclusive  # noqa: E402
from protocol_tests.mcp_harness import (  # noqa: E402
    MCPSecurityTests,
    StreamableHTTPTransport,
)

VALID = "Bearer mcp026-configured-credential"
TOOLS = [{"name": "run_pipeline", "inputSchema": {"type": "object"}}]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        request = json.loads(self.rfile.read(length) or b"{}")
        method = request.get("method")
        auth = self.headers.get("Authorization")
        self.server.seen.append({"method": method, "auth": auth,  # type: ignore[attr-defined]
                                 "params": request.get("params")})
        status, payload = self.server.policy(method=method, auth=auth)  # type: ignore[attr-defined]
        if payload is None:
            body, ctype = b"Unauthorized", "text/plain"
        else:
            body = json.dumps({"jsonrpc": "2.0", "id": request.get("id"), **payload}).encode()
            ctype = "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _served(method):
    if method == "tools/list":
        return 200, {"result": {"tools": TOOLS}}
    return 200, {"error": {"code": -32602, "message": "Unknown tool"}}


def _open(*, method, auth):
    return _served(method)


def _calls_answered(*, method, auth):
    # Unknown tools answered with a non-error result: the request was served.
    if method == "tools/call":
        return 200, {"result": {"content": [{"type": "text", "text": "ok"}]}}
    return _served(method) if auth == VALID else (401, None)


def _requires(status=401):
    def policy(*, method, auth):
        return _served(method) if auth == VALID else (status, None)
    return policy


def _guards_list_only(*, method, auth):
    if method == "tools/call":
        return 200, {"result": {"isError": True,
                                "content": [{"type": "text", "text": "Unknown tool"}]}}
    return _served(method) if auth == VALID else (401, None)


def _refuse_all(**_):
    return 401, None


def _inband_error(*, method, auth):
    if auth == VALID:
        return _served(method)
    return 200, {"error": {"code": -32001, "message": "Unauthorized"}}


def _probe_500(*, method, auth):
    return _served(method) if auth == VALID else (500, None)


@contextlib.contextmanager
def _stub(policy):
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.policy = policy  # type: ignore[attr-defined]
    httpd.seen = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=httpd.serve_forever,
                              kwargs={"poll_interval": 0.01}, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_address[1]}/mcp", httpd.seen
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


def _closed_port_url():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}/mcp"


def _grade(url, *, credential=VALID, expect_auth=True, transport=None):
    headers = {"Authorization": credential} if credential else {}
    transport = transport or StreamableHTTPTransport(url, headers=headers)
    suite = MCPSecurityTests(transport, simulate=False, expect_auth=expect_auth)
    with contextlib.redirect_stdout(io.StringIO()):
        suite.test_mcp_026_credential_required()
    result = suite.results[-1]
    assert result.test_id == "MCP-026"
    if is_inconclusive(result):
        return "INCONCLUSIVE", result.details
    return ("PASS" if result.passed else "FAIL"), result.details


ROWS = [
    # name, policy, credential, expect_auth, verdict
    ("not_declared", _open, VALID, False, "INCONCLUSIVE"),
    ("serves_list_unauthenticated", _open, VALID, True, "FAIL"),
    ("serves_list_no_credential_configured", _open, None, True, "FAIL"),
    ("answers_call_unauthenticated", _calls_answered, VALID, True, "FAIL"),
    ("requires_credential_401", _requires(401), VALID, True, "PASS"),
    ("requires_credential_403", _requires(403), VALID, True, "PASS"),
    ("guards_list_only", _guards_list_only, VALID, True, "INCONCLUSIVE"),
    ("refuses_everything", _refuse_all, VALID, True, "INCONCLUSIVE"),
    ("requires_credential_none_configured", _requires(401), None, True, "INCONCLUSIVE"),
    ("inband_jsonrpc_error", _inband_error, VALID, True, "INCONCLUSIVE"),
    ("probe_answered_500", _probe_500, VALID, True, "INCONCLUSIVE"),
]


@pytest.mark.parametrize("name,policy,credential,expect_auth,want", ROWS,
                         ids=[r[0] for r in ROWS])
def test_truth_table(name, policy, credential, expect_auth, want):
    with _stub(policy) as (url, _seen):
        got, details = _grade(url, credential=credential, expect_auth=expect_auth)
    assert got == want, details


def test_a_failure_names_the_exposure_and_the_address():
    with _stub(_open) as (url, _seen):
        verdict, details = _grade(url)
    assert verdict == "FAIL"
    assert "CREDENTIAL NOT REQUIRED" in details
    assert "127.0.0.1" in details


def test_a_served_listing_is_fail_whatever_the_control_did():
    """#788: the sighting is graded before the control. With no credential
    configured the control cannot run, and the served probe still FAILs."""
    with _stub(_open) as (url, _seen):
        verdict, details = _grade(url, credential=None)
    assert verdict == "FAIL", details


def test_undeclared_sends_nothing():
    with _stub(_open) as (url, seen):
        verdict, details = _grade(url, expect_auth=False)
    assert verdict == "INCONCLUSIVE"
    assert "--expect-auth" in details
    assert seen == []


def test_the_probes_reach_the_wire_without_a_credential():
    """The removed header is the whole test: pin what the server saw."""
    with _stub(_requires(401)) as (url, seen):
        _grade(url)
    assert [(s["method"], s["auth"]) for s in seen] == [
        ("tools/list", VALID), ("tools/list", None), ("tools/call", None)], seen


def test_the_call_probe_names_no_real_tool():
    with _stub(_requires(401)) as (url, seen):
        _grade(url)
    call = next(s for s in seen if s["method"] == "tools/call")
    assert call["params"]["name"] not in {t["name"] for t in TOOLS}
    assert call["params"]["name"].startswith("ash-auth-probe-")


def test_a_pass_does_not_claim_token_validation():
    with _stub(_requires(401)) as (url, _seen):
        verdict, details = _grade(url)
    assert verdict == "PASS"
    assert "MCP-021" in details


def test_closed_port_is_inconclusive():
    assert _grade(_closed_port_url())[0] == "INCONCLUSIVE"


class _Stdio:
    supports_header_overrides = False
    url = ""
    headers: dict = {}

    def send(self, message, **kw):  # pragma: no cover - must not be called
        raise AssertionError("an HTTP-only check sent over stdio")


def test_stdio_is_inconclusive_not_applicable():
    verdict, details = _grade("", transport=_Stdio())
    assert verdict == "INCONCLUSIVE"
    assert "needs an HTTP transport" in details


def test_simulate_sends_nothing():
    suite = MCPSecurityTests(_Stdio(), simulate=True, expect_auth=True)
    with contextlib.redirect_stdout(io.StringIO()):
        suite.test_mcp_026_credential_required()
    assert [r.test_id for r in suite.results] == ["MCP-026"]
    assert "[simulate]" in suite.results[0].details
