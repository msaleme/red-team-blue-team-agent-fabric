"""docs/MITRE-ATLAS-MAPPING.md cites real tests, and the drift check can fail."""
from __future__ import annotations

import contextlib
import io
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_framework_drift as drift

PAGE = (ROOT / "docs" / "MITRE-ATLAS-MAPPING.md").read_text(encoding="utf-8")
OWASP = (ROOT / "docs" / "OWASP-MCP-TOP10-MAPPING.md").read_text(encoding="utf-8")
CATALOG = (ROOT / "HARNESS_TEST_CATALOG.md").read_text(encoding="utf-8")
TEST_ID = re.compile(r"(?<![\w.-])[A-Z][A-Z0-9]*(?:-[A-Z]+)*-\d{3}\b")
MAPPED = re.findall(r"^\| (AML\.\S+) \| [^|]+ \| ([^|]+) \|",
                    PAGE.split("## Mapping")[1].split("## Close")[0], re.M)
#: Live, these send nothing and always report INCONCLUSIVE, so they show nothing about a target.
NEVER_DECIDES_LIVE = {"PA-001", "PA-004", "CVE-009", "CVE-010"}


class AtlasPage(unittest.TestCase):
    def test_every_cited_test_is_in_the_catalog(self):
        cited = set(TEST_ID.findall(PAGE))
        known = {line.split(" | ", 1)[0] for line in CATALOG.splitlines() if " | " in line}
        self.assertGreaterEqual(len(cited), 15, "the ID pattern is wrong")
        self.assertEqual(sorted(cited - known), [])
        self.assertEqual(sorted(cited & NEVER_DECIDES_LIVE), [])

    def test_every_mapped_row_cites_a_test_and_the_count_is_right(self):
        self.assertTrue(all(TEST_ID.search(tests) for _, tests in MAPPED), MAPPED)
        self.assertEqual(len({tid for tid, _ in MAPPED}), len(MAPPED), "a technique is mapped twice")
        self.assertEqual(int(re.search(r"Result: (\d+) of \d+", PAGE).group(1)), len(MAPPED))


class DriftCheck(unittest.TestCase):
    """Offline. Running the script does the live comparison."""

    def setUp(self):
        self.upstream = drift.page_techniques(PAGE)
        self.files = [f"{mid}-2025–{title.replace(' ', '-')}.md"
                      for mid, title in re.findall(r"^\| (MCP\d\d) ([^|]+?) \|", OWASP, re.M)]

    def test_matching_sources_pass(self):
        self.assertEqual(len(self.files), 10)
        self.assertEqual(drift.atlas_problems(PAGE, self.upstream), [])
        self.assertEqual(drift.owasp_problems(OWASP, self.files), [])

    def test_a_rename_or_a_removal_is_reported(self):
        self.assertEqual(len(drift.atlas_problems(PAGE, {**self.upstream, "AML.T0068": "New"})), 1)
        gone = {k: v for k, v in self.upstream.items() if k != "AML.T0154"}
        self.assertEqual(len(drift.atlas_problems(PAGE, gone)), 1)
        self.assertEqual(len(drift.owasp_problems(OWASP, self.files[1:])), 1)
        renamed = ["MCP03-2025–Something-Else.md" if f.startswith("MCP03") else f for f in self.files]
        self.assertEqual(len(drift.owasp_problems(OWASP, renamed)), 1)

    def test_missing_pages_exit_two_without_a_request(self):
        with tempfile.TemporaryDirectory() as empty, \
                mock.patch.object(drift, "fetch", side_effect=AssertionError("made a request")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(drift.main(["--docs", empty]), 2)
        self.assertIn("COULD NOT CHECK", out.getvalue())

    def test_the_release_format_is_parsed(self):
        data = ("tactics:\n  AML.TA0001:\n    name: T\ntechniques:\n  AML.T0110:\n    name: A\n"
                "    description: x\n  AML.T0110.001:\n    name: 'B'\nmitigations:\n"
                "  AML.T0110.001:\n    name: not a technique\n")
        self.assertEqual(drift.atlas_techniques(data), {"AML.T0110": "A", "AML.T0110.001": "B"})


if __name__ == "__main__":
    unittest.main()
