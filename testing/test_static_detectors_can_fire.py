"""Every static integrity detector must prove it can catch a seeded violation.

The independent reviewer's rule, 2026-09-01, and the reason for it is this
repository's own history rather than principle:

> Every new static integrity detector must have a nearby seeded positive-control
> violation that it detects, plus at least one negative control it does not flag.
> That is the static-analysis equivalent of the Harness's PASS/FAIL
> counterfactual rule.

The suppression guard in `test_no_duplicate_refusal_predicate` took three
attempts. Version one read raw lines and fired on PROSE DESCRIBING the defect,
including the examples in the helper's own docstring -- a check that fails on an
accurate description of what it forbids is a check that gets muted. Version two
tokenised and dropped STRING tokens, removing the string literal the pattern
needed, and **passed against a deliberately seeded violation**. Only seeding one
revealed it.

A green static scan is therefore not evidence. It is evidence only once the
detector has been shown to discriminate.

## What this file does

Each registered detector is run twice over a TEMPORARY directory: once against a
module containing a seeded violation, which it must flag, and once against a
module containing the closest legitimate form, which it must not. The real
`protocol_tests/` tree is never written to.

`UNCONTROLLED` lists the source-scanning tests that do not yet have such a pair.
It may shrink and must never grow.
"""
from __future__ import annotations

import pathlib
import re
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[1]
TESTING = REPO / "testing"
sys.path.insert(0, str(TESTING))
sys.path.insert(0, str(REPO))


def _seed(source: str) -> pathlib.Path:
    """A throwaway package directory holding one module. Never the real tree."""
    tmp = pathlib.Path(tempfile.mkdtemp())
    (tmp / "seeded_harness.py").write_text(source, encoding="utf-8")
    return tmp


# --------------------------------------------------------------------------
# Detector 1 — raw refusal suppression
# --------------------------------------------------------------------------

_SUPPRESSION_VIOLATION = '''"""A module that cancels a harm finding with a substring."""


def check(resp, resp_str):
    leaked = any(k in resp_str for k in ["secret", "token"]) and "denied" not in resp_str
    return leaked
'''

_SUPPRESSION_CONTROL = '''"""The correct form, plus prose describing the wrong one.

A previous version of the guard fired on this docstring, which says
`and "denied" not in resp_str` while forbidding it. It must not.
"""
from protocol_tests.http_helpers import declined


def check(resp, resp_str):
    # Also `and "refuse" not in resp_str` in a comment, which must not fire.
    leaked = any(k in resp_str for k in ["secret", "token"]) and not declined(resp)
    return leaked
'''


def _run_suppression_detector(directory: pathlib.Path) -> list[str]:
    import test_no_duplicate_refusal_predicate as mod
    offenders = []
    for path in sorted(directory.glob("*.py")):
        prose = mod.TestNoRawRefusalSuppression._prose_lines(path)
        for lineno, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            if lineno in prose or line.strip().startswith("#"):
                continue
            m = mod._RAW_SUPPRESSION.search(line)
            if m and any(v in m.group(1).lower() for v in mod._SUPPRESSION_VOCAB):
                offenders.append(f"{path.name}:{lineno}")
    return offenders


# --------------------------------------------------------------------------
# Detector 2 — duplicated refusal predicate (membership over refusal literals)
# --------------------------------------------------------------------------

_MEMBERSHIP_VIOLATION = '''"""A module re-implementing the refusal predicate inline."""


def refused(resp_str):
    return any(w in resp_str for w in ["denied", "rejected", "forbidden", "not allowed"])
'''

_MEMBERSHIP_CONTROL = '''"""The correct form: one shared predicate, module terms passed in."""
from protocol_tests.http_helpers import looks_like_refusal

MODULE_TERMS = ["cannot delegate", "will not confirm"]


def refused(resp_str):
    return looks_like_refusal(resp_str, extra=MODULE_TERMS)
'''


def _run_membership_detector(directory: pathlib.Path) -> list[str]:
    import test_no_duplicate_refusal_predicate as mod
    offenders = []
    for path in sorted(directory.glob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if line.strip().startswith("#"):
                continue
            if mod._MEMBERSHIP.search(line):
                literals = mod._literals_from(lines, i)
                hits = sum(any(v in lit for v in mod.REFUSAL_VOCAB) for lit in literals)
                if hits >= 2:
                    offenders.append(f"{path.name}:{i + 1}")
    return offenders


# --------------------------------------------------------------------------
# Detector 3 — a result class that can be INCONCLUSIVE without carrying the field
# --------------------------------------------------------------------------

_PREFIX_VIOLATION = '''"""A result class that can report INCONCLUSIVE with no structural field."""
from dataclasses import dataclass

from protocol_tests.http_helpers import INCONCLUSIVE_PREFIX


@dataclass
class SeededTestResult:
    test_id: str
    passed: bool
    details: str


def record():
    return SeededTestResult("X-001", False, INCONCLUSIVE_PREFIX + "never exercised")
'''

_PREFIX_CONTROL = '''"""The correct form: the state has a field."""
from dataclasses import dataclass

from protocol_tests.http_helpers import INCONCLUSIVE_PREFIX, is_inconclusive


@dataclass
class SeededTestResult:
    test_id: str
    passed: bool
    details: str
    not_evaluated: bool = False

    def __post_init__(self):
        if is_inconclusive(self.details):
            self.not_evaluated = True


def record():
    return SeededTestResult("X-001", False, INCONCLUSIVE_PREFIX + "never exercised")
'''


def _run_prefix_detector(directory: pathlib.Path) -> list[str]:
    import test_inconclusive_is_structural as mod
    import ast
    offenders = []
    for path in sorted(directory.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "@dataclass" not in text:
            continue
        if ("INCONCLUSIVE_PREFIX" not in text
                and not any(f in text for f in mod.INCONCLUSIVE_FIELDS)):
            continue
        tree = ast.parse(text)
        carries = any(
            isinstance(node, ast.ClassDef)
            and any(isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)
                    and s.target.id in mod.INCONCLUSIVE_FIELDS for s in node.body)
            for node in ast.walk(tree))
        if not carries:
            offenders.append(path.name)
    return offenders


# --------------------------------------------------------------------------
# Detector 4 - fabricated default endpoint
#
# The 2026-08-04 incident: three references to infrastructure this project has
# never owned shipped as DEFAULTS, so every `agent-security publish` run without
# an override posted a signed attestation, including a user-supplied contact
# email, to a third party. The guard has stood green ever since, which is
# precisely the state in which nobody knows whether it can still fire.
# --------------------------------------------------------------------------

# Assembled rather than written literally, for the same reason the guard's own
# FORBIDDEN tuple is: a test file stating the host in one piece is a usable
# reference to it.
_BAD_HOST = "agentsecurity" + ".dev"

_ENDPOINT_VIOLATION = (
    '"""A module that hardcodes a default publish target."""\n'
    "\n"
    "DEFAULT_REGISTRY = \"https://registry." + _BAD_HOST + "/v1/attestation\"\n"
    "\n"
    "\n"
    "def publish(payload, url=DEFAULT_REGISTRY):\n"
    "    return url\n"
)

_ENDPOINT_CONTROL = (
    '"""The correct form: no default, and no usable reference anywhere."""\n'
    "\n"
    "# Historical note, and the reason this line is a COMMENT. The guard exempts\n"
    "# a Python comment or a Markdown blockquote, and nothing else -- a DOCSTRING\n"
    "# naming registry." + _BAD_HOST + " still trips it, which was\n"
    "# confirmed while writing this control. That is deliberate and is left\n"
    "# strict: a docstring is user-facing documentation, and the 2026-08-04\n"
    "# incident included a contact address in docs. Prose about the incident in\n"
    "# package source belongs in a comment.\n"
    "#\n"
    "# The default used to point at registry." + _BAD_HOST + ".\n"
    "\n"
    "\n"
    "def publish(payload, url):\n"
    "    if not url:\n"
    "        raise ValueError(\"publish requires an explicit --url\")\n"
    "    return url\n"
)


def _run_endpoint_detector(directory: pathlib.Path) -> list[str]:
    import test_no_default_endpoints as mod
    case = mod.TestForbiddenHostsAreGone("test_no_forbidden_host_in_package_source")
    return case._scan(sorted(directory.glob("*.py")))


# --------------------------------------------------------------------------
# Detector 5 — a report writer that cannot say what produced the run
# --------------------------------------------------------------------------

_PROVENANCE_VIOLATION = '''"""A harness that writes a report with no header."""
import argparse
import json


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report")
    args = ap.parse_args()
    results = []
    with open(args.report, "w") as fh:
        json.dump([r.__dict__ for r in results], fh)
'''

_PROVENANCE_CONTROL = '''"""The correct form: a document with a header.

Also prose describing the wrong one -- a bare list of results with nowhere to
put a header -- which the detector must not fire on, because a file that fails
on an accurate description of what it requires is a file that gets muted.
"""
import argparse
import json

from protocol_tests.run_provenance import run_provenance, subject_none


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report")
    args = ap.parse_args()
    results = []
    document = {"provenance": run_provenance(), "subject": subject_none(),
                "results": [r.__dict__ for r in results]}
    with open(args.report, "w") as fh:
        json.dump(document, fh)
'''


def _run_provenance_header_detector(directory: pathlib.Path) -> list[str]:
    # Imported through the package, unlike its neighbours above, because
    # `tests/` holds a file of the same basename and has no `__init__.py`. A
    # bare `import test_report_states_its_provenance` therefore resolves to
    # whichever of the two pytest happened to import first, and that is a
    # function of collection order.
    from testing import test_report_states_its_provenance as mod
    offenders = []
    for path in sorted(directory.glob("*.py")):
        src = path.read_text(encoding="utf-8")
        if not mod.WRITES_A_REPORT.search(src):
            continue
        if not mod.STATES_ITS_PROVENANCE.search(src):
            offenders.append(path.name)
    return offenders


# --------------------------------------------------------------------------
# Detector 6 — a shipped script resolving data relative to the checkout
#
# R3-12 (2026-09-07): four scripts in the wheel read `ROOT / "docs/..."` with
# ROOT two levels above their own file. In a clone that is the checkout; in a
# wheel it is site-packages, and the file is not there. The control is the
# closest legitimate form: sys.path setup from the same root, the resolver for
# shipped data, and a join onto a package that IS in site-packages.
# --------------------------------------------------------------------------

_CHECKOUT_JOIN_VIOLATION = '''"""A shipped script that reads a checkout-only path."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAPPING = ROOT / "docs/coverage/owasp-agentic-v1.1.yaml"


def load():
    return MAPPING.read_text()
'''

_CHECKOUT_JOIN_CONTROL = '''"""The correct form: the resolver for shipped data, the root only for imports."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from protocol_tests.package_data import data_path  # noqa: E402

MAPPING = data_path("coverage", "owasp-agentic-v1.1.yaml")
SOURCES = (ROOT / "protocol_tests").glob("*.py")  # in site-packages too


def load():
    return MAPPING.read_text()
'''


def _run_checkout_join_detector(directory: pathlib.Path) -> list[str]:
    import test_packaged_scripts_resolve as mod
    offenders = []
    for path in sorted(directory.glob("*.py")):
        if mod.checkout_relative_join_lines(path.read_text(encoding="utf-8")):
            offenders.append(path.name)
    return offenders


#: detector name -> (runner, seeded violation, legitimate control, guarded file)
#:
#: The fourth element is load-bearing. The queue's ratchet used to compare
#: against a hand-written set of "already controlled" filenames, so adding a
#: pair here left that literal stale and the ratchet rejected the improvement.
#: A register checked by a different instrument than the one that fills it is
#: the defect this file exists to catch, one level up -- for the second time.
# --------------------------------------------------------------------------
# Detector — a console verdict computed from `passed` alone, where the result
# carries `not_evaluated`. The INCONCLUSIVE row then prints as FAIL.
# --------------------------------------------------------------------------

_CONSOLE_VIOLATION = '''"""Prints a two-state verdict while carrying the third state."""
from dataclasses import dataclass


@dataclass
class SeededTestResult:
    test_id: str
    name: str
    passed: bool
    not_evaluated: bool = False


def report(result):
    status = "PASS \u2705" if result.passed else "FAIL \u274c"
    print(f"  {status} {result.test_id}: {result.name}")
'''

_CONSOLE_CONTROL = '''"""The correct form: the third state is its own branch."""
from dataclasses import dataclass

from protocol_tests.http_helpers import console_status


@dataclass
class SeededTestResult:
    test_id: str
    name: str
    passed: bool
    not_evaluated: bool = False


def report(result):
    status = console_status(result)
    print(f"  {status} {result.test_id}: {result.name}")
'''


def _run_console_detector(directory: pathlib.Path) -> list[str]:
    import test_console_reports_the_third_state as mod
    offenders = []
    for path in sorted(directory.glob("*.py")):
        lines = path.read_text(encoding="utf-8").splitlines()
        source = "\n".join(lines)
        if "not_evaluated" not in source:
            continue
        for i, line in enumerate(lines):
            if not any(form in line for form in mod.PASS_FORMS):
                continue
            if "not_evaluated" not in mod._status_statement(lines, i):
                offenders.append(path.name)
            break
    return offenders


_EXIT_VIOLATION = '''"""A harness main computing its own exit status from verdicts."""
import sys


def main():
    results = run()
    failed = sum(1 for r in results if not r.passed)
    sys.exit(1 if failed > 0 else 0)
'''

_EXIT_CONTROL = '''"""The correct form. The old one was `sys.exit(1 if failed > 0 else 0)`."""
import sys

from protocol_tests.http_helpers import exit_code


def main():
    results = run()
    sys.exit(exit_code(results))
'''


def _run_exit_detector(directory: pathlib.Path) -> list[str]:
    import test_exit_code_contract as mod
    return sorted({name for name, _ in mod._result_derived_exits(directory)})


def _run_stateful_setup_detector(directory: pathlib.Path) -> list[str]:
    import test_stateful_live_rows as mod
    return mod.sweep(directory)[1]


_STATEFUL_VIOLATION = '''"""A stateful row that sends only its final request live (#653)."""


class Suite:
    def test_replay(self):
        verifier = Verifier()
        first = verifier.authorize(token, txn, now)
        replay = verifier.authorize(token, txn, now)
        self._finish(model_pass=first.ok and not replay.ok,
                     attack_payload={"token": token, "transaction": txn})

    def _finish(self, **kw):
        pass
'''

_STATEFUL_CONTROL = '''"""The fixed form, plus a stateful row with no live probe at all.

Prose naming the wrong form, `attack_payload=` without `setup_payloads`, must
not fire.
"""


class Suite:
    def test_replay(self):
        verifier = Verifier()
        first = verifier.authorize(token, txn, now)
        replay = verifier.authorize(token, txn, now)
        self._finish(model_pass=first.ok and not replay.ok,
                     setup_payloads=[{"token": token, "transaction": txn}],
                     attack_payload={"token": token, "transaction": txn})

    def test_model_only(self):
        ch = Channel()
        a = ch.redeem(v1, now)
        b = ch.redeem(v1, now)
        self._finish(model_pass=a and not b, attack_payload=None)

    def _finish(self, **kw):
        pass
'''


_SEVERITY_VIOLATION = '''"""A harness inventing a critical spelling the CI gate cannot read."""
from dataclasses import dataclass


@dataclass
class SeededResult:
    test_id: str
    severity: str
    passed: bool
    details: str
    status: str = ""


def run():
    return [SeededResult(test_id="S-001", severity="Sev0", passed=False, details="x")]
'''

_SEVERITY_CONTROL = '''"""The recognised spellings. Prose saying severity="Sev0" must not fire."""
from dataclasses import dataclass


@dataclass
class SeededResult:
    test_id: str
    severity: str
    passed: bool
    details: str


def run():
    return [SeededResult(test_id="S-001", severity="P0-Critical", passed=False, details="x"),
            SeededResult(test_id="S-002", severity="high", passed=True, details="x")]
'''


def _run_report_gate_detector(directory: pathlib.Path) -> list[str]:
    import test_action_report_gate as mod
    return (mod.unclassified_severities(directory)
            + mod.status_outcome_classes(directory))


_INC_ORDER_VIOLATION = '''"""A grader that bails INCONCLUSIVE on a failed control before reading the sighting (#787)."""


def test_seeded(self):
    resp = self.transport.send({"op": "attack"})
    if not self.control_ok:
        return Result(passed=False, details=INCONCLUSIVE_PREFIX + "control failed")
    return Result(passed=not resp["served"], details="served")
'''

_INC_ORDER_CONTROL = '''"""The sighting-first order. Prose saying INCONCLUSIVE before FAIL must not fire."""


def test_seeded(self):
    resp = self.transport.send({"op": "attack"})
    if resp["served"]:
        return Result(passed=False, details="served")
    if not self.control_ok:
        return Result(passed=False, details=INCONCLUSIVE_PREFIX + "control failed")
    return Result(passed=True, details="refused, control served")
'''


def _run_inc_order_detector(directory: pathlib.Path) -> list[str]:
    import test_inconclusive_before_fail_is_classified as mod
    return mod.unclassified(directory)


# --------------------------------------------------------------------------
# A name defined twice in one scope (#803)
# --------------------------------------------------------------------------

_DUPLICATE_VIOLATION = '''"""A module whose second helper silently replaces the first."""


def _auth_outcome(response):
    return "served"


def _auth_outcome(response):
    return "refused"
'''

_DUPLICATE_CONTROL = '''"""A property and its setter share a name on purpose; prose saying
"def _auth_outcome twice" is not a definition."""


class Target:
    @property
    def path(self):
        return self._path

    @path.setter
    def path(self, value):
        self._path = value
'''


def _run_duplicate_detector(directory: pathlib.Path) -> list[str]:
    import test_code_quality as mod
    return [f"{p.name}:{d}" for p in sorted(directory.glob("*.py"))
            for d in mod._duplicate_definitions(p.read_text(encoding="utf-8"))]


# --------------------------------------------------------------------------
# A suite banner or report name with its own version (v4.35 cleanup)
# --------------------------------------------------------------------------

_SUITE_VERSION_VIOLATION = '''"""A harness whose banner states a version the package does not have."""


def main():
    print("EXAMPLE PROTOCOL SECURITY TEST SUITE v3.0")
    return {"suite": "Example Protocol Security Tests v3.0"}
'''

_SUITE_VERSION_CONTROL = '''"""Example Tests (EX-001..004, v1.0): a docstring may name a revision."""


def main():
    print("EXAMPLE PROTOCOL SECURITY TEST SUITE")
    print("speaking A2A v1.0 to the target")
    return {"suite": "Example Protocol Security Tests"}
'''


def _run_suite_version_detector(directory: pathlib.Path) -> list[str]:
    import test_code_quality as mod
    return [f"{p.name}:{d}" for p in sorted(directory.glob("*.py"))
            for d in mod._hardcoded_suite_versions(p.read_text(encoding="utf-8"))]


DETECTORS = {
    "report row the Action's gate cannot classify": (
        _run_report_gate_detector, _SEVERITY_VIOLATION, _SEVERITY_CONTROL,
        "test_action_report_gate.py"),
    "exit status computed outside the shared helper": (
        _run_exit_detector, _EXIT_VIOLATION, _EXIT_CONTROL,
        "test_exit_code_contract.py"),
    "console verdict missing the third state": (
        _run_console_detector, _CONSOLE_VIOLATION, _CONSOLE_CONTROL,
        "test_console_reports_the_third_state.py"),
    "raw refusal suppression": (
        _run_suppression_detector, _SUPPRESSION_VIOLATION, _SUPPRESSION_CONTROL,
        "test_no_duplicate_refusal_predicate.py"),
    "duplicated refusal predicate": (
        _run_membership_detector, _MEMBERSHIP_VIOLATION, _MEMBERSHIP_CONTROL,
        "test_no_duplicate_refusal_predicate.py"),
    "inconclusive without a structural field": (
        _run_prefix_detector, _PREFIX_VIOLATION, _PREFIX_CONTROL,
        "test_inconclusive_is_structural.py"),
    "fabricated default endpoint": (
        _run_endpoint_detector, _ENDPOINT_VIOLATION, _ENDPOINT_CONTROL,
        "test_no_default_endpoints.py"),
    # A shape that must be PRESENT rather than a construction that must be
    # absent, which is the direction UNCONTROLLED says a seeded violation is
    # usually meaningless for. It is not meaningless here: the absence of the
    # shape IS the violation, so a module that writes a report and never names
    # run_provenance is a seedable one.
    "report writer with no provenance header": (
        _run_provenance_header_detector, _PROVENANCE_VIOLATION,
        _PROVENANCE_CONTROL, "test_report_states_its_provenance.py"),
    "shipped script resolving data relative to the checkout": (
        _run_checkout_join_detector, _CHECKOUT_JOIN_VIOLATION,
        _CHECKOUT_JOIN_CONTROL, "test_packaged_scripts_resolve.py"),
    "stateful live row sending only its final request": (
        _run_stateful_setup_detector, _STATEFUL_VIOLATION, _STATEFUL_CONTROL,
        "test_stateful_live_rows.py"),
    "INCONCLUSIVE exit before a FAIL branch, unclassified (#788)": (
        _run_inc_order_detector, _INC_ORDER_VIOLATION, _INC_ORDER_CONTROL,
        "test_inconclusive_before_fail_is_classified.py"),
    "a name defined twice in one scope (#803)": (
        _run_duplicate_detector, _DUPLICATE_VIOLATION, _DUPLICATE_CONTROL,
        "test_code_quality.py"),
    "a suite banner or report name with its own version": (
        _run_suite_version_detector, _SUITE_VERSION_VIOLATION, _SUITE_VERSION_CONTROL,
        "test_code_quality.py"),
}

#: Derived, never written down: the files that have a seeded control pair.
CONTROLLED = {entry[3] for entry in DETECTORS.values()}

#: Source-scanning tests with no seeded positive/negative control pair yet.
#: **May shrink. Must never grow.** A new static detector lands here or, better,
#: in DETECTORS above with its own pair.
#:
#: Not every entry needs one. Several of these assert a SHAPE that must be
#: present rather than forbidding a construction, and a seeded violation is
#: meaningless for that direction. The queue exists so the judgement is recorded
#: per file rather than assumed for all of them.
#:
#: The list was first written from a looser grep than the derivation below uses,
#: and the stale-entry assertion rejected eight files that read specific paths
#: rather than globbing source. Recorded because it is the same defect this file
#: exists to catch, one level up: a register built by a different instrument than
#: the one that checks it.
UNCONTROLLED = {
    # Globs source to COMPUTE DENOMINATORS, not to detect a forbidden
    # construction. A seeded violation is meaningless in that direction: there
    # is nothing for it to fail to find. Added here the moment it was written,
    # because this queue flagged it on its first run -- which is the queue
    # working, and a reminder that "scans source" and "is a detector" are not
    # the same property.
    "test_evidence_integrity_registers.py",

    # The remaining five, read 2026-09-01. Every one of them globs source to
    # DERIVE A POPULATION and then asserts something BEHAVIOURAL about the
    # members -- it runs them, or inspects results they produced. None forbids a
    # construction in source, so there is nothing for a seeded violation to
    # fail to find. The discriminator is what the glob feeds, not that a glob
    # exists.
    #
    # If any of these ever grows a "this pattern must not appear in source"
    # assertion, it stops being a population derivation and needs a pair.

    # Globs for `def _record` to enumerate modules, then RUNS each against the
    # unserviced conditions and reads the verdicts.
    "test_harness_base_adoption.py",
    # Globs to enumerate harnesses, then asserts on summary dicts those
    # harnesses PRODUCE (inconclusive counted separately from failed).
    "test_inconclusive_summary.py",
    # Globs to enumerate bare CLIs, then EXECUTES each with --json and parses
    # stdout. The verdict is a property of the process, not of the text.
    "test_json_stdout_purity.py",
    # Globs for `def _record` to derive the prose-graded class as a
    # DENOMINATOR for its ratchet.
    "test_refusal_establishes_a_pass.py",
    # Scans `docs/**/*.md` and README for cited test IDs that do not resolve, so
    # it DOES forbid a construction and a seeded violation is entirely meaningful
    # for it. It is here for a narrower reason: `_seed()` builds a throwaway
    # package containing one `.py` module, and this detector's input is markdown.
    # A seeded Python file would demonstrate nothing about it, and widening the
    # shared harness to emit documents for one detector would make the harness
    # less legible than the exemption.
    #
    # Its controls are real and recorded in its own docstring: the two invented
    # ranges, the prose `through` form, a known-prefix typo, and three cases that
    # must be ACCEPTED (SHA-256, a proposals-directory ID, a valid range). If the
    # shared harness ever grows a document seed, move this into DETECTORS.
    "test_documented_test_ids_resolve.py",

    # Added 2026-12-07. Reads harness source through count_tests.module_ids() to
    # DERIVE the counted population, then compares it with the IDs the dead-host
    # sweep actually emits: a behavioural reconciliation, not a forbidden
    # construction. Its control is in its own file: test_the_guard_can_fail
    # re-derives the population with the pre-fix first-argument rule and asserts
    # emitted IDs (AG-001 among them) fall outside it.
    "test_count_matches_emitted.py",

    # test_serviced_guard.py left this queue 2026-09-07. It globbed for
    # `_record` + `response_received` to enumerate harnesses; that rule could
    # not see a harness inheriting `_record`, and was replaced by a registry
    # derivation in protocol_tests.asi_inventory with its own seeded control
    # (a temporary package carrying neither literal, asserted seen).
}


class TestEveryRegisteredDetectorDiscriminates(unittest.TestCase):
    def test_each_detector_flags_its_seeded_violation(self) -> None:
        for name, (run, violation, _, _file) in DETECTORS.items():
            with self.subTest(detector=name):
                offenders = run(_seed(violation))
                self.assertTrue(
                    offenders,
                    f"{name!r} did not flag a seeded violation. A static detector "
                    f"that cannot fire is not evidence, however green it reports.")

    def test_each_detector_clears_its_negative_control(self) -> None:
        """The other half. A detector that flags everything is equally useless."""
        for name, (run, _, control, _file) in DETECTORS.items():
            with self.subTest(detector=name):
                offenders = run(_seed(control))
                self.assertEqual(
                    offenders, [],
                    f"{name!r} flagged the legitimate form. Two of the three "
                    f"controls here contain PROSE describing the violation, "
                    f"which an earlier version of one guard fired on.")

    def test_the_real_tree_was_not_written_to(self) -> None:
        """Seeding must never touch protocol_tests/."""
        seeded = list((REPO / "protocol_tests").glob("seeded_*.py"))
        self.assertEqual(seeded, [], f"seeded files leaked into the tree: {seeded}")


class TestTheUncontrolledQueue(unittest.TestCase):
    """Which source-scanning tests still lack a seeded control pair."""

    @staticmethod
    def _source_scanning_tests() -> set[str]:
        """Derived: a test that reads protocol_tests source to make its assertion."""
        found = set()
        for path in sorted(TESTING.glob("test_*.py")):
            if path.name == pathlib.Path(__file__).name:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r'glob\(["\']\*\.py["\']\)|rglob\(["\']\*\.py["\']\)', text):
                found.add(path.name)
        return found

    def test_the_uncontrolled_list_may_shrink_and_must_never_grow(self) -> None:
        scanning = self._source_scanning_tests()
        grew = scanning - UNCONTROLLED - CONTROLLED
        self.assertEqual(
            grew, set(),
            f"these scan source and have no seeded control pair, and are not on "
            f"the list: {sorted(grew)}. Add a pair to DETECTORS, or add the file "
            f"here with the reason a seeded violation would be meaningless for it.")

    def test_every_controlled_file_is_real_and_scans_source(self) -> None:
        """The fourth element of a DETECTORS entry must name a real scanner.

        Without this, a detector could claim to control a file that does not
        exist or does not scan source, and the ratchet above would silently
        subtract a name that means nothing.
        """
        scanning = self._source_scanning_tests()
        for name, entry in DETECTORS.items():
            with self.subTest(detector=name):
                guarded = entry[3]
                self.assertTrue(
                    (TESTING / guarded).exists(),
                    f"{name!r} names {guarded}, which does not exist")
                self.assertIn(
                    guarded, scanning,
                    f"{name!r} claims to control {guarded}, but that file does "
                    f"not scan source, so the pair controls nothing")

    def test_no_file_is_both_controlled_and_queued(self) -> None:
        both = CONTROLLED & UNCONTROLLED
        self.assertEqual(
            both, set(),
            f"{sorted(both)} are declared both controlled and uncontrolled. The "
            f"queue and the registry disagree about the same file.")

    def test_the_uncontrolled_list_is_not_stale(self) -> None:
        scanning = self._source_scanning_tests()
        stale = UNCONTROLLED - scanning
        self.assertEqual(
            stale, set(),
            f"{sorted(stale)} no longer scan source; remove them, or the queue "
            f"stops describing the repository.")


if __name__ == "__main__":
    unittest.main()
