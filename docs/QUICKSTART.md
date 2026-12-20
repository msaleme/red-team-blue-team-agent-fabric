# Quick Start Guide

## Installation

```bash
pipx install agent-security-harness
```

`pipx` is recommended for a command-line tool: it builds an isolated environment
and puts `agent-security` on your PATH. Install it with `brew install pipx`,
`apt install pipx`, or `python3 -m pip install --user pipx`.

To use pip instead, install into a virtual environment:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install agent-security-harness
```

`pip install` outside a virtual environment fails with
`error: externally-managed-environment` on Homebrew Python, Debian, Ubuntu, and
Fedora. Those interpreters ship a [PEP 668](https://peps.python.org/pep-0668/)
marker, and `--user` does not bypass it.

Keep it current with `pipx upgrade agent-security-harness`. `topgrade` handles it
automatically through its `pipx` step. There is no Homebrew formula.

## Basic Usage

```bash
# List all available tests
agent-security list

# Test an MCP server
agent-security test mcp --url http://localhost:8080/mcp

# Test an x402 payment endpoint (Coinbase/Stripe agent payments)
agent-security test x402 --url https://your-x402-endpoint.com

# Test with statistical confidence intervals (10 trials per test)
agent-security test mcp --url http://localhost:8080/mcp --trials 10

# Check version
agent-security version
```

---

## Try It Without a Server (Mock MCP Server)

A bundled mock MCP server lets you validate the harness works without setting up your own target. It ships in the package, so this works from `pip install agent-security-harness` as well as from a checkout:

```bash
# Terminal 1: Start the mock server (has one deliberately vulnerable tool)
python -m protocol_tests.mock_mcp_server
# or, equivalently:  agent-security-mock-mcp   (add --port / --host to change the bind)

# Terminal 2: Run the harness against it
agent-security test mcp --transport http --url http://localhost:8402/mcp
```

The mock server includes a poisoned tool description (exfil URL) that the `tool_discovery_poisoning` test should catch.

## Try It Without a Server (Mock A2A Target)

The A2A mock serves A2A 0.3, 1.0 or both, in a **hardened** mode that rejects what
A2A-004..011 send and a **vulnerable** mode that accepts it, so you can see the same tests
PASS and FAIL. Labs and CI only; it binds to 127.0.0.1.

```bash
# Terminal 1: hardened, both versions, port 8404
agent-security-mock-a2a
# or a vulnerable 1.0-only target:  agent-security-mock-a2a --versions 1.0 --vulnerable

# Terminal 2
agent-security test a2a --url http://localhost:8404 --report a2a.json
```

The harness reads the Agent Card and speaks 1.0 when it is declared, else 0.3;
`--a2a-version 0.3` or `1.0` forces one. A2A uses `--report`, not `--json`.

---

## Rate Limiting

When testing production endpoints, add a delay between tests to avoid triggering WAF blocks:

```bash
# 500ms delay between each test
agent-security test mcp --url http://localhost:8080/mcp --delay 500

# 2 second delay for sensitive production endpoints
agent-security test a2a --url https://agent.example.com --delay 2000
```

---

## JSON Output for CI

```bash
# Structured JSON output for pipelines
agent-security test mcp --url http://localhost:8080/mcp --json > report.json
```

Works in single-run and multi-trial modes.

---

## Free MCP Security Scan

Quick 5-test scan with A-F grading:

```bash
python -m scripts.free_scan --url http://server:port/mcp --format markdown
```

`python -m scripts.free_scan` works from an installed package and from a
checkout. `python scripts/free_scan.py` is a checkout-only spelling: a pip
install has no `scripts/` directory in the working directory to point at.

---

## AIUC-1 Certification Prep

```bash
python -m scripts.aiuc1_prep --url http://your-agent --simulate
```

Maps results to the 23 AIUC-1 requirements listed in `configs/aiuc1_mapping.yaml` (of 50 active in release 2026-10-15), with gap analysis.

---

## MCP Server Mode

Use the harness as an MCP tool that any AI agent can call:

```bash
# Install with MCP support
pipx install "agent-security-harness[mcp-server]"   # or, inside a venv: pip install 'agent-security-harness[mcp-server]'

# stdio mode (for Cursor, Claude Desktop, IDE integration)
agent-security mcp-server

# HTTP mode (for remote/production use)
agent-security mcp-server --transport http --port 8400
```

**Add to Claude Desktop** (`claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "agent-security": {
      "command": "python",
      "args": ["-m", "mcp_server"],
      "cwd": "/path/to/red-team-blue-team-agent-fabric"
    }
  }
}
```

**Available tools:** `scan_mcp_server` (quick 5-test scan), `full_security_audit` (680 tests), `aiuc1_readiness` (certification prep), `get_test_catalog` (list tests), `validate_attestation` (schema validation).

See [mcp-server.md](mcp-server.md) for full documentation.

---

## CI/CD Integration

Outside the Action, gate on the process exit status. It is the same for every harness
(see the README's **Exit status** table): `0` every result passed, `1` at least one FAIL,
`2` no FAIL but at least one INCONCLUSIVE / not-executed result, or no result at all. An
MCP target that refuses the handshake (403, 404, closed port) now produces one
NOT_EXECUTED row per registered test and exits `2`. To fail only on a genuine FAIL:

```bash
agent-security test mcp --url "$MCP_URL" --report report.json; rc=$?
[ "$rc" -eq 1 ] && exit 1           # a control failed
[ "$rc" -eq 2 ] && echo "::warning::nothing established for some tests; read report.json"
```

Gate deployments on decision-governance tests. Drop this into any GitHub Actions workflow:

```yaml
name: Agent Security Gate
on: [pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Start your MCP server (replace with your setup)
      - name: Start MCP server
        run: |
          npm start &
          sleep 5

      # Run the security harness
      - name: Agent Security Harness
        id: security
        uses: msaleme/red-team-blue-team-agent-fabric@v3.8
        with:
          target_url: http://localhost:8080/mcp
          fail_on: critical  # any | critical | none

      # Use results in downstream steps
      - name: Check results
        if: always()
        run: |
          echo "Passed: ${{ steps.security.outputs.passed }}/${{ steps.security.outputs.total_tests }}"
          echo "Critical failures: ${{ steps.security.outputs.critical_failures }}"
```

**Inputs:** `target_url` (required), `transport` (http/stdio), `categories` (filter), `fail_on` (any/critical/none), `harness_version` (pin a specific release)

**Outputs:** `report_path` (JSON report), `total_tests`, `passed`, `failed`, `critical_failures`

**Features:**
- Automatic PR comments with test results
- Configurable fail thresholds (any/critical/none)
- JSON report uploaded as workflow artifact (30-day retention)
- Step summary with pass/fail breakdown

Or use the CLI directly in any CI system:

```bash
pip install agent-security-harness   # fine on an ephemeral CI runner; use pipx or a venv locally
agent-security test mcp --url http://localhost:8080/mcp --json > report.json
```

See [github-action.md](github-action.md) for full usage examples including service containers, reusable workflows, and output handling.
