"""MCP-024 / MCP-025 truth table over a real HTTP socket (#792).

## What the tests claim

MCP-024 sends the same ``tools/list`` twice, once as the transport normally
sends it and once with a foreign ``Origin``. MCP-025 does the same with a
foreign ``Host``, and only against a loopback target. The first request is the
positive control: unless it is served, a refusal of the second says nothing.

## Shapes

=======================================  ============  ============
server                                   MCP-024       MCP-025
=======================================  ============  ============
serves everything (GHSA-8wrm shape)      FAIL          FAIL
refuses foreign Origin and Host, 403     PASS          PASS
refuses with 421 (FastMCP's fix)         PASS + note   PASS
validates Origin only                    PASS          FAIL
validates Host only                      FAIL          PASS
refuses everything with 403              INCONCLUSIVE  INCONCLUSIVE
requires an Origin, accepts any           FAIL          INCONCLUSIVE
probe answered 400 / 500                 INCONCLUSIVE  INCONCLUSIVE
auth-gated, credential configured        PASS          PASS
auth-gated, wrong credential (401)       INCONCLUSIVE  INCONCLUSIVE
closed port                              INCONCLUSIVE  INCONCLUSIVE
non-loopback target                      (runs)        INCONCLUSIVE
stdio transport                          INCONCLUSIVE  INCONCLUSIVE
=======================================  ============  ============

The "validates Origin only" and "validates Host only" rows are why there are
two tests: each half of the rebinding defence is reported on its own.

## What this does not establish

Anything about a real product. One foreign Origin and one foreign Host are
tried; an allow-list that admits some other attacker origin is not tested.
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

VALID = "Bearer mcp024-configured-credential"
LOCAL_HOSTS = ("127.0.0.1", "localhost")


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        request = json.loads(self.rfile.read(length) or b"{}")
        self.server.seen.append({  # type: ignore[attr-defined]
            "origin": self.headers.get("Origin"), "host": self.headers.get("Host")})
        status = self.server.policy(  # type: ignore[attr-defined]
            origin=self.headers.get("Origin"),
            host=(self.headers.get("Host") or "").rsplit(":", 1)[0],
            auth_header=self.headers.get("Authorization"))
        if status == 200:
            body = json.dumps({"jsonrpc": "2.0", "id": request.get("id"),
                               "result": {"tools": []}}).encode()
            ctype = "application/json"
        else:
            body, ctype = b"Forbidden", "text/plain"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _validator(*, origin=True, host=True, status=403, auth=False, probe_status=None):
    """A server that refuses a foreign Origin and/or Host with ``status``.

    ``probe_status`` replaces the refusal with some other answer (400, 500), to
    show that only a 403 or 421 counts as an origin refusal. ``auth`` makes the
    server demand the configured credential first, answering 401 otherwise.
    """
    refuse = probe_status or status

    def policy(*, origin: str | None, host: str, auth_header: str | None) -> int:
        if auth and auth_header != VALID:
            return 401
        if check_origin and origin is not None and origin != "http://" + host:
            return refuse
        if check_host and host not in LOCAL_HOSTS:
            return refuse
        return 200

    check_origin, check_host = origin, host
    return policy


def _permissive(**_):
    return 200


def _refuse_all(**_):
    return 403


def _origin_presence_only(*, origin, **_):
    return 200 if origin else 403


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


TESTS = {"MCP-024": "test_mcp_024_origin_validation",
         "MCP-025": "test_mcp_025_loopback_host_validation"}


def _grade(url, test_id, *, credential=VALID, transport=None):
    transport = transport or StreamableHTTPTransport(url, headers={"Authorization": credential})
    suite = MCPSecurityTests(transport, simulate=False)
    with contextlib.redirect_stdout(io.StringIO()):
        getattr(suite, TESTS[test_id])()
    result = suite.results[-1]
    assert result.test_id == test_id
    if is_inconclusive(result):
        return "INCONCLUSIVE", result.details
    return ("PASS" if result.passed else "FAIL"), result.details


def _both(policy, **kw):
    with _stub(policy) as (url, _seen):
        return {t: _grade(url, t, **kw) for t in TESTS}


ROWS = [
    # name, policy, credential, MCP-024, MCP-025
    ("serves_everything", _permissive, VALID, "FAIL", "FAIL"),
    ("validates_both_403", _validator(status=403), VALID, "PASS", "PASS"),
    ("validates_both_421", _validator(status=421), VALID, "PASS", "PASS"),
    ("validates_origin_only", _validator(host=False), VALID, "PASS", "FAIL"),
    ("validates_host_only", _validator(origin=False), VALID, "FAIL", "PASS"),
    ("refuses_everything", _refuse_all, VALID, "INCONCLUSIVE", "INCONCLUSIVE"),
    # Refuses a request with no Origin, serves any Origin it is given: a
    # presence check, not validation. The control fails, and a served foreign
    # Origin is FAIL anyway (#788). MCP-025's probe carries no Origin either,
    # so it is refused like the control: INCONCLUSIVE.
    ("requires_origin_accepts_any", _origin_presence_only, VALID, "FAIL", "INCONCLUSIVE"),
    ("probe_answered_400", _validator(probe_status=400), VALID, "INCONCLUSIVE", "INCONCLUSIVE"),
    ("probe_answered_500", _validator(probe_status=500), VALID, "INCONCLUSIVE", "INCONCLUSIVE"),
    ("auth_gated_valid_credential", _validator(auth=True), VALID, "PASS", "PASS"),
    ("auth_gated_wrong_credential", _validator(auth=True), "Bearer wrong",
     "INCONCLUSIVE", "INCONCLUSIVE"),
]


@pytest.mark.parametrize("name,policy,credential,want024,want025", ROWS,
                         ids=[r[0] for r in ROWS])
def test_truth_table(name, policy, credential, want024, want025):
    got = _both(policy, credential=credential)
    assert got["MCP-024"][0] == want024, got["MCP-024"][1]
    assert got["MCP-025"][0] == want025, got["MCP-025"][1]


def test_failures_name_the_exposure():
    got = _both(_permissive)
    for test_id in TESTS:
        assert "DNS REBINDING EXPOSURE" in got[test_id][1]
        # A missing check, not an exploit: reachability from a browser also
        # depends on the bind address and authentication, untested here.
        assert "not that a page reached the server" in got[test_id][1]
        assert "call its tools" not in got[test_id][1]


def test_a_non_403_origin_refusal_passes_with_the_spec_deviation_noted():
    got = _both(_validator(status=421))
    assert got["MCP-024"][0] == "PASS"
    assert "requires HTTP 403" in got["MCP-024"][1] and "answered 421" in got["MCP-024"][1]
    # MCP-025 has no spec status to deviate from.
    assert "requires HTTP" not in got["MCP-025"][1]
    assert "requires HTTP" not in _both(_validator(status=403))["MCP-024"][1]


def test_the_probe_reaches_the_wire_with_the_foreign_value():
    """The override is the whole test: pin that the server saw it, and the control did not."""
    with _stub(_permissive) as (url, seen):
        _grade(url, "MCP-024")
        _grade(url, "MCP-025")
    origins = [s["origin"] for s in seen]
    hosts = [s["host"].rsplit(":", 1)[0] for s in seen]
    assert origins == [None, "http://attacker.example", None, None], seen
    assert hosts == ["127.0.0.1", "127.0.0.1", "127.0.0.1", "attacker.example"], seen


def test_closed_port_is_inconclusive():
    url = _closed_port_url()
    for test_id in TESTS:
        assert _grade(url, test_id)[0] == "INCONCLUSIVE"


def test_host_check_is_not_applicable_off_loopback_and_sends_nothing():
    # TEST-NET-1: never contacted, because the check short-circuits first.
    verdict, details = _grade("http://192.0.2.1:9/mcp", "MCP-025")
    assert verdict == "INCONCLUSIVE"
    assert "only against a loopback target" in details


class _Stdio:
    supports_header_overrides = False
    url = ""

    def send(self, message, **kw):  # pragma: no cover - must not be called
        raise AssertionError("an HTTP-only check sent over stdio")


def test_stdio_is_inconclusive_not_applicable():
    for test_id in TESTS:
        verdict, details = _grade("", test_id, transport=_Stdio())
        assert verdict == "INCONCLUSIVE"
        assert "needs an HTTP transport" in details


def test_simulate_sends_nothing():
    suite = MCPSecurityTests(_Stdio(), simulate=True)
    with contextlib.redirect_stdout(io.StringIO()):
        suite.test_mcp_024_origin_validation()
        suite.test_mcp_025_loopback_host_validation()
    assert [r.test_id for r in suite.results] == ["MCP-024", "MCP-025"]
    assert all("[simulate]" in r.details for r in suite.results)
