"""The README's first commands must work, and its result table must be what they produce.

The table is the first thing a visitor reads, so it is re-derived here rather than trusted:
the A2A harness is run through the CLI against the bundled mock in both modes, and the
counts are compared with the README. The commands above the table are checked against the
console scripts the package declares and the options the mock accepts.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from protocol_tests import mock_a2a_server
from protocol_tests.http_helpers import is_inconclusive

README = (REPO / "README.md").read_text(encoding="utf-8")
#: Everything a visitor sees before the first section heading.
FIRST_SCREEN = README.split("\n## ", 1)[0].split("\n### ", 1)[0]
ROW = re.compile(r"^\| (Vulnerable|Hardened) agent \| (\d+) \| (\d+) \| (\d+) \|$", re.M)
COLUMNS = ("PASS", "FAIL", "INCONCLUSIVE")


def stated() -> dict[str, dict[str, int]]:
    return {m[1]: dict(zip(COLUMNS, map(int, m.groups()[1:]))) for m in ROW.finditer(FIRST_SCREEN)}


def measured(vulnerable: bool) -> dict[str, int]:
    httpd = mock_a2a_server.serve(0, ("0.3", "1.0"), vulnerable)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "report.json"
            subprocess.run(
                [sys.executable, "-m", "protocol_tests.cli", "test", "a2a", "--url",
                 f"http://127.0.0.1:{httpd.server_address[1]}", "--report", str(out)],
                cwd=REPO, capture_output=True, text=True, timeout=120)
            rows = json.loads(out.read_text(encoding="utf-8"))["results"]
    finally:
        httpd.shutdown()
        httpd.server_close()
    counts = dict.fromkeys(COLUMNS, 0)
    for row in rows:
        verdict = ("INCONCLUSIVE" if is_inconclusive(row)
                   else "PASS" if row["passed"] else "FAIL")
        counts[verdict] += 1
    return counts


class TheTableIsMeasured(unittest.TestCase):
    def test_both_rows_are_present(self):
        self.assertEqual(set(stated()), {"Vulnerable", "Hardened"})

    def test_vulnerable_row(self):
        self.assertEqual(stated()["Vulnerable"], measured(vulnerable=True))

    def test_hardened_row(self):
        self.assertEqual(stated()["Hardened"], measured(vulnerable=False))

    def test_the_demonstration_still_discriminates(self):
        """If both agents ever give the same counts, the table shows nothing."""
        s = stated()
        self.assertGreater(s["Vulnerable"]["FAIL"], 0)
        self.assertEqual(s["Hardened"]["FAIL"], 0)
        self.assertEqual(sum(s["Vulnerable"].values()), sum(s["Hardened"].values()))


class TheCommandsExist(unittest.TestCase):
    def test_console_scripts_are_declared(self):
        pyproject = (REPO / "pyproject.toml").read_text(encoding="utf-8")
        used = set(re.findall(r"^(agent-security[\w-]*)", FIRST_SCREEN, re.M))
        self.assertEqual(used, {"agent-security", "agent-security-mock-a2a"})
        for script in used:
            self.assertRegex(pyproject, rf"(?m)^{script}\s*=")

    def test_each_run_targets_a_port_a_mock_was_started_on(self):
        started = set(re.findall(r"agent-security-mock-a2a .*--port (\d+)", FIRST_SCREEN))
        targeted = set(re.findall(r"test a2a --url http://localhost:(\d+)", FIRST_SCREEN))
        self.assertEqual(len(started), 2)
        self.assertEqual(started, targeted)

    def test_one_star_request(self):
        self.assertEqual(len(re.findall(r"star this\s+repository", README)), 1)


if __name__ == "__main__":
    unittest.main()
