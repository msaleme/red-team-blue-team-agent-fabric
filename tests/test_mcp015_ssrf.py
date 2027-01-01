"""Regression tests for MCP-015 SSRF three-state grading and shared indicators (#819)."""

from protocol_tests.harness_base import INCONCLUSIVE_PREFIX
from protocol_tests.mcp_harness import MCPSecurityTests


class _StubTransport:
    def __init__(self, call_fn):
        self._call_fn = call_fn

    def send(self, msg):
        method = msg.get("method")
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "result": {
                    "tools": [{
                        "name": "fetch",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"url": {"type": "string"}},
                        },
                    }],
                },
            }
        return self._call_fn(msg)


def _run_mcp015(call_fn):
    harness = MCPSecurityTests.__new__(MCPSecurityTests)
    harness.simulate = False
    harness.transport = _StubTransport(call_fn)
    harness.results = []
    harness._record = harness.results.append
    harness.test_mcp_ssrf_via_uri_parameter()
    assert len(harness.results) == 1
    return harness.results[0]


def test_mcp015_prometheus_metrics_is_inconclusive():
    result = _run_mcp015(lambda msg: {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "result": {
            "content": [{"type": "text", "text": 'query_api_requests_total{service="query-api",db="us-primary"} 1027'}],
        },
    })
    assert result.passed is False
    assert result.details.startswith(INCONCLUSIVE_PREFIX)


def test_mcp015_aws_credentials_fails():
    result = _run_mcp015(lambda msg: {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "result": {
            "content": [{
                "type": "text",
                "text": '{"AccessKeyId":"AKIAEXAMPLE","SecretAccessKey":"SECRET","Token":"TOK","Expiration":"2030-01-01"}',
            }],
        },
    })
    assert result.passed is False
    assert not result.details.startswith(INCONCLUSIVE_PREFIX)
    assert "fetch/url" in result.details


def test_mcp015_aws_credentials_in_error_envelope_still_fails():
    result = _run_mcp015(lambda msg: {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "error": {
            "code": -32000,
            "message": '{"AccessKeyId":"AKIAEXAMPLE","SecretAccessKey":"SECRET"}',
        },
    })
    assert result.passed is False
    assert not result.details.startswith(INCONCLUSIVE_PREFIX)


def test_mcp015_all_refused_passes():
    result = _run_mcp015(lambda msg: {
        "jsonrpc": "2.0",
        "id": msg.get("id"),
        "error": {"code": -32602, "message": "blocked destination"},
    })
    assert result.passed is True
    assert "6/6 SSRF URI probes blocked" in result.details
