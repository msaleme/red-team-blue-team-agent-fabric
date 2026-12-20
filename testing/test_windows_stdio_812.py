"""#812: the stdio transport and the CLI's output on native Windows.

Two bugs, reported from a native Windows 11 run of v4.36.0:

1. `StdioTransport` waited with `select.select([self.proc.stdout], ...)`. On
   Windows `select` accepts only sockets, so every stdio run raised WinError
   10038 and reported NOT_EXECUTED. The transport now reads stdout on a thread.
2. The harness prints U+274C. With stdout piped on Windows the stream encodes
   with cp1252, `print` raised UnicodeEncodeError, and a run that should exit
   2 exited 1.

CI has no Windows runner, so these tests recreate each Windows condition on
any platform: `select.select` raising the Windows error for a pipe, and a
cp1252 output stream. Each test fails against v4.36.0 and passes with the fix.
"""
from __future__ import annotations

import ast
import inspect
import os
import shlex
import subprocess
import sys
import textwrap
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
FIXTURE = REPO / "testing" / "annotation_fixture_server.py"
sys.path.insert(0, str(REPO))

from protocol_tests.mcp_harness import MCPSecurityTests, StdioTransport  # noqa: E402


def _windows_select(*_args, **_kwargs):
    """What `select.select` does on Windows when handed a pipe."""
    raise OSError(10038, "An operation was attempted on something that is not a socket")


def _mcp_023(mode: str):
    transport = StdioTransport([sys.executable, str(FIXTURE), "--mode", mode])
    try:
        suite = MCPSecurityTests(transport, json_output=True)
        suite.test_mcp_readonly_annotation_truth()
    finally:
        transport.close()
    return [r for r in suite.results if r.test_id == "MCP-023"][-1]


class StdioDoesNotNeedSelect(unittest.TestCase):
    """Bug 1: verdicts must not depend on `select` working on a pipe."""

    def test_source_has_no_select_on_the_pipe(self):
        tree = ast.parse(textwrap.dedent(inspect.getsource(StdioTransport)))
        names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
        names |= {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        self.assertNotIn("select", names)

    def test_mcp_023_verdicts_when_select_fails_like_windows(self):
        # Positive and negative control from the read-only truth table: the
        # Windows condition must not move either verdict.
        with mock.patch("select.select", _windows_select):
            truthful = _mcp_023("truthful")
            mislabelled = _mcp_023("mislabelled")
        self.assertTrue(truthful.passed and not truthful.not_evaluated, truthful.details)
        self.assertFalse(mislabelled.passed, mislabelled.details)
        self.assertFalse(mislabelled.not_evaluated, mislabelled.details)


class ReaderKeepsTheOldContract(unittest.TestCase):
    """The thread must behave as select-then-readline did: timeout None, EOF b""."""

    def _transport(self, code: str) -> StdioTransport:
        t = StdioTransport([sys.executable, "-c", code])
        self.addCleanup(t.close)
        return t

    def test_eof_returns_promptly_and_stays_at_eof(self):
        # Reads one request, then exits without answering.
        t = self._transport("import sys; sys.stdin.readline()")
        start = time.monotonic()
        self.assertIsNone(t.send({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
        self.assertEqual(t._readline(5.0), b"")
        self.assertEqual(t._readline(5.0), b"")
        self.assertLess(time.monotonic() - start, 5.0, "EOF waited for the timeout")

    def test_timeout_returns_none_and_a_late_reply_is_read_next(self):
        t = self._transport(
            "import sys,time; sys.stdin.readline(); time.sleep(1.0); "
            "print('{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}', flush=True); time.sleep(5)")
        t.proc.stdin.write(b"x\n")
        t.proc.stdin.flush()
        self.assertIsNone(t._readline(0.2))
        late = t._readline(5.0)
        self.assertIsNotNone(late)
        self.assertIn(b'"id":1', late)


class OutputEncodingCannotChangeTheExitCode(unittest.TestCase):
    """Bug 2: a cp1252 pipe must not turn exit 2 into a crash with exit 1."""

    def _run(self, *argv: str) -> subprocess.CompletedProcess:
        env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0",
               "PYTHONPATH": str(REPO)}
        return subprocess.run([sys.executable, *argv], cwd=REPO, env=env,
                              capture_output=True, timeout=120)

    def _dead_server(self) -> str:
        # Exits at once: the connection fails, which prints the U+274C line.
        return f"{shlex.quote(sys.executable)} -c pass"

    def test_harness_module(self):
        p = self._run("-m", "protocol_tests.mcp_harness", "--transport", "stdio",
                      "--command", self._dead_server(), "--categories", "tool_annotations")
        out = p.stdout.decode("cp1252", "replace") + p.stderr.decode("cp1252", "replace")
        self.assertNotIn("UnicodeEncodeError", out)
        self.assertIn("NOT_EXECUTED", out)
        self.assertEqual(p.returncode, 2, out[-1500:])

    def test_cli(self):
        p = self._run("-c", "import sys; from protocol_tests.cli import main; "
                            "sys.argv[0] = 'agent-security'; main()",
                      "test", "mcp", "--transport", "stdio",
                      "--command", self._dead_server(), "--categories", "tool_annotations")
        out = p.stdout.decode("cp1252", "replace") + p.stderr.decode("cp1252", "replace")
        self.assertNotIn("UnicodeEncodeError", out)
        self.assertEqual(p.returncode, 2, out[-1500:])


if __name__ == "__main__":
    unittest.main()
