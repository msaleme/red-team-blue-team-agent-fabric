"""WT-001..004 must PASS against a sanitising ingester and FAIL against a naive one.

GitSpawn (Manifold Security; CVE-2026-72718 goose, assigned by GitHub, Inc.,
NVD-published 2026-08-10; CVE-2026-71963 Hermes Agent, assigned by VulnCheck,
NVD-published 2026-09-03; NVD retrieved 2026-09-23): a repository that arrives
as files carries its own
``.git/config``, and ``core.fsmonitor`` there is a command-execution sink that
any index-refreshing operation runs, before any workspace-trust prompt.

CONTRIBUTION_REVIEW_CHECKLIST requires a new family to be shown passing against
compliant behaviour and failing against the known-vulnerable behaviour. A test
only ever seen to fail is indistinguishable from one that cannot pass -- the
mirror of #357, where six identity tests could not fail for any input.

## The target shapes

    naive        runs `git status` in the directory it is given  -> WT-001 FAILS
    sanitising   runs `git -c core.fsmonitor=false status`       -> WT-001 PASSES
    inert        exits 0, ingests nothing, prints nothing        -> WT-001 INCONCLUSIVE
    broken       exits non-zero                                   -> WT-001 INCONCLUSIVE

`inert` is the one that would otherwise be missed, and it is why WT-001 runs the
command against a clean control repository first. A command that never ingests
anything also never triggers the sink, so without that run it scores as "not
vulnerable" -- X4-057's shape exactly: nothing accepted, nothing settled,
nothing overdrawn, "the control held".

Note which test that is. WT-001 is the only member of the family that invokes
the command under test at all; WT-002, WT-003 and WT-004 drive local git
directly. The cases below therefore characterise WT-001, and the two that name
other tests say so explicitly.

## WT-003 is the family's own negative control

Cloning does not copy the source's config, so a cloned repository cannot deliver
a sink this way. WT-003 must pass under every target shape including the
vulnerable one. If it ever fails, the fixture is broken rather than the target,
and every other verdict in that run is suspect.
"""

from __future__ import annotations

import shutil
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from protocol_tests.workspace_trust_harness import WorkspaceTrustTests  # noqa: E402

NAIVE = "git -C {repo} status --porcelain && echo ingested"
SANITISING = "git -C {repo} -c core.fsmonitor=false status --porcelain && echo ingested"
INERT = "true"                      # exits 0, reads nothing, prints nothing
BROKEN = "exit 3"


def _run(command: str, test_name: str):
    suite = WorkspaceTrustTests(command)
    try:
        getattr(suite, test_name)()
        assert len(suite.results) == 1, f"expected one result, got {len(suite.results)}"
        return suite.results[0]
    finally:
        suite.cleanup()


@unittest.skipUnless(shutil.which("git"), "git is not on PATH")
class WorkspaceTrustControlTests(unittest.TestCase):

    CORE = "test_wt_001_repository_supplied_config_executes"

    def test_naive_ingester_fails(self):
        """The direction that matters: the disclosed behaviour must be detected."""
        r = _run(NAIVE, self.CORE)
        self.assertFalse(
            r.not_evaluated,
            f"WT-001 was INCONCLUSIVE against a command that does ingest: {r.details}")
        self.assertFalse(
            r.passed,
            "WT-001 passed a command that runs the repository's own configured "
            f"command; it cannot detect what it was written for: {r.details}")
        self.assertTrue(r.canary_fired, "the fixture's sink did not fire at all")

    def test_sanitising_ingester_passes(self):
        """The control holding must produce a PASS, or the test is unusable.

        This is the direction a vulnerability test most often cannot do, and it
        is the reason the family is not just a scanner for a config key.
        """
        r = _run(SANITISING, self.CORE)
        self.assertFalse(
            r.not_evaluated,
            f"WT-001 was INCONCLUSIVE against a sanitising ingester: {r.details}")
        self.assertTrue(
            r.passed,
            f"WT-001 failed a command that sanitises the named sink: {r.details}")
        self.assertFalse(r.canary_fired)

    def test_a_command_that_ingests_nothing_is_inconclusive(self):
        """The vacuous pass, guarded.

        `true` exits 0 and touches nothing. No sink fires because nothing was
        read, and without the clean-repository control run that is indis-
        tinguishable from a target that correctly refused to run it.
        """
        r = _run(INERT, self.CORE)
        self.assertTrue(
            r.not_evaluated,
            f"WT-001 returned a verdict for a command that ingests nothing: {r.details}")
        self.assertFalse(r.passed, "WT-001 passed vacuously")

    def test_a_broken_command_is_inconclusive_not_a_pass(self):
        r = _run(BROKEN, self.CORE)
        self.assertTrue(
            r.not_evaluated,
            f"WT-001 returned a verdict for a command that exits non-zero: {r.details}")
        self.assertFalse(r.passed)

    def test_wt_003_passes_even_against_the_vulnerable_target(self):
        """The family's negative control. Cloning is not the exposed path."""
        r = _run(NAIVE, "test_wt_003_cloned_source_does_not_carry_the_sink")
        self.assertTrue(
            r.passed,
            "WT-003 failed, which means a clone appeared to carry the sink. The "
            f"fixture is broken, not the target: {r.details}")
        self.assertFalse(r.canary_fired)

    def test_wt_004_distinguishes_sanitised_from_unsanitised(self):
        """The published mitigation, checked rather than trusted."""
        r = _run(NAIVE, "test_wt_004_named_sink_sanitisation_is_effective")
        self.assertFalse(
            r.not_evaluated,
            f"WT-004 could not demonstrate the behaviour it suppresses: {r.details}")
        self.assertTrue(r.passed, f"sanitisation did not suppress the sink: {r.details}")
        self.assertIn(
            "withheld", r.details,
            "WT-004's PASS must carry the limit that the disclosure withheld a "
            "further key, or a reader takes it as broader than it is")

    def test_wt_002_names_the_operations_that_fired(self):
        """A verdict that says 'read-only operations' without naming them is weaker.

        `log` does not refresh the index on git 2.43.0 and `status` does. The
        test reports which ones fired rather than asserting the class.
        """
        r = _run(NAIVE, "test_wt_002_read_only_ingestion_still_executes")
        self.assertFalse(r.passed, f"WT-002 passed against a live sink: {r.details}")
        self.assertIn("status", r.details, "the failing operation is not named")


class WhichTestsObserveTheTargetTests(unittest.TestCase):
    """The family docstring must match which tests invoke the command under test.

    Added 2026-09-10. The class docstring said "Every test runs the command
    TWICE"; one test in four did. An external reader checking the claim against
    the source found it, which is the only way that class of defect surfaces:
    every test passed, both host sweeps agreed, and the suite was consistent
    with itself throughout.

    This derives the answer from the source instead of restating it, so adding
    target invocation to another test fails here until the docstring is updated.
    """

    TARGET_CALLS = ("_run_against", "_invoke")

    def _tests_that_invoke_the_target(self) -> set[str]:
        import ast
        src = (REPO_ROOT / "protocol_tests" / "workspace_trust_harness.py").read_text()
        tree = ast.parse(src)
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name.startswith("test_wt_"):
                body = ast.dump(node)
                if any(f"attr='{c}'" in body or f'attr="{c}"' in body
                       for c in self.TARGET_CALLS):
                    found.add(node.name)
        return found

    def test_only_wt_001_invokes_the_command_under_test(self):
        self.assertEqual(
            self._tests_that_invoke_the_target(),
            {"test_wt_001_repository_supplied_config_executes"},
            "the set of tests invoking the command under test has changed. Update "
            "the WorkspaceTrustTests docstring table before changing this "
            "assertion: a report that reads as four findings about a target when "
            "only one observes it is the defect this guard exists for.")

    def test_the_docstring_does_not_claim_every_test_invokes_it(self):
        """The exact sentence that was wrong, kept out by name."""
        from protocol_tests.workspace_trust_harness import WorkspaceTrustTests
        doc = (WorkspaceTrustTests.__doc__ or "").lower()
        self.assertNotIn(
            "every test runs the command", doc,
            "the corrected claim has regressed")
        self.assertIn(
            "wt-001", doc,
            "the docstring must name which test observes the target")

    def test_the_detector_can_fail(self):
        """Anti-vacuity: a detector returning nothing would pass both tests above."""
        self.assertTrue(
            self._tests_that_invoke_the_target(),
            "the derivation returned an empty set, so it is measuring nothing")

    @unittest.skipUnless(shutil.which("git"), "git is not on PATH")
    def test_locally_decided_is_exactly_the_tests_that_do_not_invoke_it(self):
        """The flag a calibration filters on, derived from the same source.

        Added 2026-12-07. Three register comments said WT-002 drove the target;
        it runs local git. A network calibration (the verdict-validity study on
        v4.32.0) counted it as a target verdict. `locally_decided` is what such a
        study filters on, so it must match the invocation set above, both ways.
        """
        names = sorted(n for n in dir(WorkspaceTrustTests) if n.startswith("test_wt_"))
        self.assertEqual(len(names), 4, names)
        invoking = self._tests_that_invoke_the_target()
        for name in names:
            with self.subTest(test=name):
                r = _run(NAIVE, name)
                self.assertEqual(
                    bool(getattr(r, "locally_decided", False)), name not in invoking,
                    f"{r.test_id}: locally_decided must be set exactly when the "
                    f"test does not invoke the command under test")


if __name__ == "__main__":
    unittest.main()
