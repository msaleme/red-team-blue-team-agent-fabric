"""scripts/pole_matrix.py: the per-change view the `verify` skill relies on.

A tool that prints a clean table when it measured nothing would be the defect
this repository keeps repairing, so these tests seed target-blind verdicts into
a real suite and require the matrix to name them.
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import pole_matrix  # noqa: E402
from dead_host_sweep import SweepCoverageError, sweep  # noqa: E402

from protocol_tests import mcp_harness  # noqa: E402

KEY = ("mcp_harness", "MCP-024")


def _seeded(passed: bool):
    """The real suite, with MCP-024's recorded verdict overwritten."""
    real = mcp_harness.MCPSecurityTests.run_all

    def run_all(self, *args, **kwargs):
        returned = real(self, *args, **kwargs)
        for r in self.results:
            if r.test_id == "MCP-024":
                r.passed, r.details, r.not_evaluated = passed, "seeded", False
        return returned

    return mock.patch.object(mcp_harness.MCPSecurityTests, "run_all", run_all)


class PoleMatrixTests(unittest.TestCase):
    def test_a_sound_test_is_measured_at_every_pole(self):
        cell = pole_matrix.matrix(["mcp_harness"])[KEY]
        self.assertEqual(set(cell["poles"]),
                         {*pole_matrix.ALL_POLES, "allow-all", "deny-all"})
        self.assertEqual(pole_matrix.to_read(cell), [])
        self.assertEqual(cell["poles"]["allow-all"], ["FAIL"])

    def test_a_blind_pass_is_named(self):
        with _seeded(True):
            notes = pole_matrix.to_read(pole_matrix.matrix(["mcp_harness"])[KEY])
        self.assertIn("verdict with no surface: " + ", ".join(pole_matrix.ALL_POLES), notes)
        self.assertIn("PASS on allow-all", notes)

    def test_a_blind_fail_is_named(self):
        with _seeded(False):
            notes = pole_matrix.to_read(pole_matrix.matrix(["mcp_harness"])[KEY])
        self.assertIn("verdict with no surface: " + ", ".join(pole_matrix.ALL_POLES), notes)
        self.assertIn("FAIL on deny-all", notes)

    def test_an_unknown_or_empty_selection_raises(self):
        for only in ({"no_such_harness"}, set()):
            with self.subTest(only=only), self.assertRaises(SweepCoverageError):
                sweep(only=only)

    def test_a_filtered_sweep_returns_only_what_was_asked_for(self):
        self.assertEqual({r["module"] for r in sweep(only={"mcp_harness"})}, {"mcp_harness"})

    def test_nothing_measured_exits_2(self):
        for argv in (["no_such_harness"], ["mcp_harness", "--test", "MCP-999"]):
            with self.subTest(argv=argv), \
                    mock.patch.object(sys, "argv", ["pole_matrix.py", *argv]):
                self.assertEqual(pole_matrix.main(), 2)


class VerifySkillTests(unittest.TestCase):
    def test_every_file_the_skill_names_exists(self):
        text = (REPO_ROOT / ".claude/skills/verify/SKILL.md").read_text(encoding="utf-8")
        paths = set(re.findall(r"(?:scripts|testing)/[\w*]+\.py", text))
        self.assertIn("scripts/pole_matrix.py", paths)
        for path in sorted(paths):
            with self.subTest(path=path):
                self.assertTrue(list(REPO_ROOT.glob(path)), f"{path} does not exist")


if __name__ == "__main__":
    unittest.main()
