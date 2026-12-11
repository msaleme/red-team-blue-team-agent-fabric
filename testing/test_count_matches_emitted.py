"""The stated test count must equal what the harnesses actually emit.

Found 2026-12-07 by an outside verdict-validity calibration on v4.32.0
(https://doi.org/10.5281/zenodo.24947806, section 5.6). It reconciled
`scripts/count_tests.py` (662) against the test IDs the in-process sweeps emit
and got 675. The 13 missing were framework-adapter tests whose ID is the third
positional argument of `_test_prompt_injection(endpoint, payload, test_id, name)`;
the counter's pattern only read the first. Every count published before this
fix was low by those 13.

Nothing compared the counter with an independent source. `--simulate`, the
catalog generator and the counter all used the same pattern, so they agreed with
each other and were wrong together. The independent source is the dead-host
sweep: it runs every URL-taking harness in process and records the ID of every
result it gets back.

## What this asserts

1. Every emitted ID is counted. This is the direction the 13 broke.
2. Every counted ID that is never emitted belongs to a harness the sweep excuses
   (`dead_host_sweep.NOT_APPLICABLE`), derived from those modules' own sources,
   so the gap is explained rather than pinned. On 2026-12-07 that gap is 18:
   ADI-001..003, MCP-F-001..004 and RCL-001..011.
3. The guard can fail: the extraction rule as it was before the fix leaves
   emitted IDs uncounted.
"""
from __future__ import annotations

import contextlib
import io
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import count_tests as ct  # noqa: E402
from dead_host_sweep import NOT_APPLICABLE, sweep  # noqa: E402


def _emitted() -> set[str]:
    with contextlib.redirect_stdout(io.StringIO()):
        rows = sweep()
    return {o["test_id"] for r in rows for o in r.get("outcomes", [])}


class CountMatchesEmittedTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.emitted = _emitted()
        cls.per_module = ct.module_ids()
        cls.counted = set().union(*cls.per_module.values())

    def test_the_sweep_emitted_something(self):
        """Anti-vacuity: an empty emitted set would pass test 1 trivially."""
        self.assertGreater(len(self.emitted), 600)

    def test_every_emitted_id_is_counted(self):
        missing = sorted(self.emitted - self.counted)
        self.assertEqual(
            missing, [],
            f"{len(missing)} test IDs are emitted by a harness but not counted by "
            f"scripts/count_tests.py: {missing}. Widen ids_in_source() to the form "
            f"they are written in; do not add them to a list.")

    def test_every_uncounted_emission_gap_is_an_excused_harness(self):
        from protocol_tests.cli import HARNESSES

        excused_files = {HARNESSES[name]["module"].rsplit(".", 1)[1] + ".py"
                         for name in NOT_APPLICABLE}
        excused_ids = set().union(*(self.per_module.get(f, set()) for f in excused_files))
        self.assertTrue(excused_ids, "derived no excused IDs; the mapping is broken")
        self.assertEqual(
            sorted(self.counted - self.emitted), sorted(excused_ids),
            "the counted-but-never-emitted set is no longer exactly the IDs of the "
            "harnesses dead_host_sweep.NOT_APPLICABLE excuses")

    def test_the_guard_can_fail(self):
        """The pre-2026-12-07 rule (first-argument only) leaves emitted IDs uncounted."""
        old = set()
        for path in sorted(ct.HARNESS_DIR.glob("*.py")):
            if path.name.startswith("__"):
                continue
            text = path.read_text(encoding="utf-8")
            old |= set(ct.TEST_ID_RE.findall(text)) | set(ct.ARG_ID_RE.findall(text))
        old = {i for i in old - ct.EXCLUDE_IDS if not i.endswith(ct._ERR_SUFFIX)}
        self.assertIn("AG-001", self.emitted - old)
        self.assertTrue(all(re.fullmatch(ct.CANONICAL_ID_RE, i) for i in self.emitted - old))


if __name__ == "__main__":
    unittest.main()
