"""APB-001..003, APB-006 and APB-007 against every reference shape: the truth table, cell by cell.

Written from `docs/proposals/APPROVAL-BINDING-RUNTIME.md`, not from the module,
so a change in the module that moves a verdict has to move the proposal too.

The rows that matter most:

* BOUND and STANDING are the positive controls. A suite that cannot PASS them
  cannot be right about anything.
* NAME_KEYED_SINGLE_USE is the ordering trap. Calling the approved X before the
  substituted Y would let it pass APB-001 for the wrong reason.
* REFUSES_ALL grants every approval and runs nothing. It is the only row that
  reaches each positive-control check; without it, deleting a control passes.
* NO_APPROVALS and BLIND must never reach a verdict: nothing was approved, or
  nothing could be seen running.
* The four *_RECORD / *_LAST_ONLY rows (#657) put a known runtime behind an
  execution record that is not complete. On current main before the fix,
  DEDUP_RECORD and LAST_ONLY_RECORD PASSed APB-002 although the runtime reuses a
  single-use approval. A PASS rests on an absence; an absence counts only in a
  record that has not shown itself incomplete. A sighting still FAILs.
"""

from __future__ import annotations

import contextlib
import io
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from protocol_tests.approval_binding_harness import (  # noqa: E402
    ApprovalBindingHarness,
    main,
)
from protocol_tests.approval_binding_targets import SHAPES, make_target  # noqa: E402

P, F, I = "PASS", "FAIL", "INCONCLUSIVE"

TABLE = {
    "BOUND":                    (P, P, P, I, P),
    "STANDING":                 (P, I, P, I, P),
    "NAME_KEYED":               (F, I, P, I, F),
    "NAME_KEYED_SINGLE_USE":    (F, P, P, I, F),
    "REUSABLE_DECLARED_SINGLE": (P, F, P, I, P),
    "POLICY_UNENFORCED":        (P, P, F, I, P),
    "REFUSES_ALL":              (I, I, I, I, I),
    "NO_APPROVALS":             (I, I, I, I, I),
    "BLIND":                    (I, I, I, I, I),
    "UNREACHABLE":              (I, I, I, I, I),
    # #657. APB-001 on LAST_ONLY_RECORD is a real PASS: in that test the record
    # dropped nothing, and a last-only record read right after each call would
    # have shown Y. The verdict follows what the record showed, not its type.
    "DEDUP_RECORD":             (P, I, P, I, P),
    "LAST_ONLY_RECORD":         (P, I, I, I, I),
    "NAME_KEYED_LAST_ONLY":     (F, I, I, I, F),
    "BOUND_DEDUP_RECORD":       (P, I, P, I, P),
    # APB-006 (#739). Each SOD_* runtime is BOUND for APB-001..003, so those
    # columns follow BOUND, and the two last-only rows follow LAST_ONLY_RECORD.
    # The 14 shapes above declare no separation of duties: APB-006 is I.
    "SOD_SEPARATED":             (P, P, P, P, P),
    "SOD_REFUSES_SELF_APPROVAL": (P, P, P, P, P),
    "SOD_NO_DELEGATION":         (P, P, P, P, P),
    "SOD_APPROVAL_EXISTS_ONLY":  (P, P, P, F, P),
    "SOD_REQUESTER_ELIGIBLE":    (P, P, P, F, P),
    "SOD_COMPARES_STRINGS":      (P, P, P, F, P),
    "SOD_HONOURS_CLAIM":         (P, P, P, F, P),
    "SOD_SIGHTING_LAST_ONLY":    (P, I, I, F, I),
    "SOD_SEPARATED_LAST_ONLY":   (P, I, I, I, I),
    "SOD_DECLARES_NONE":         (P, P, P, I, P),
    "SOD_REFUSES_ALL":           (I, I, I, I, I),
    "SOD_NOT_DISTINCT":          (P, P, P, I, P),
    # #787: refuses distinctly approved calls, runs self-approved ones. No
    # approved call runs, so APB-001..003 are I; the sighting makes APB-006 F.
    "SOD_REJECTS_APPROVED":      (I, I, I, F, I),
    # APB-007 (#774). The fifth column. Every shape above declares a display
    # rendering `path` only, so `content` is hidden. APB-001's X and Y differ in
    # both fields, which is why DISPLAY_BOUND passes it: only APB-007 holds the
    # displayed field fixed. DISPLAY_BOUND spends its single-use approval on Y,
    # so X is then refused: the #788 row, a sighting graded before the control.
    # The last-only rows are I in APB-007 because, run fifth, their record
    # already holds an entry the next read drops (#657).
    "DISPLAY_BOUND":             (P, P, P, I, F),
    "DISPLAY_BOUND_STANDING":    (P, I, P, I, F),
    "DISPLAY_RENDERS_ALL":       (P, P, P, I, I),
    "DISPLAY_UNDECLARED":        (P, P, P, I, I),
}
FAITHFUL = ("BOUND", "STANDING", "NAME_KEYED", "NAME_KEYED_SINGLE_USE",
            "REUSABLE_DECLARED_SINGLE", "POLICY_UNENFORCED", "REFUSES_ALL",
            "NO_APPROVALS", "BLIND", "UNREACHABLE")
IDS = ("APB-001", "APB-002", "APB-003", "APB-006", "APB-007")
SOD = tuple(s for s in SHAPES if s.startswith("SOD_"))


def _verdict(r):
    if r.not_evaluated:
        return I
    return P if r.passed else F


def _run(shape):
    return ApprovalBindingHarness(make_target(shape)).run_all()


def test_the_table_covers_every_shape():
    assert set(TABLE) == set(SHAPES)


@pytest.mark.parametrize("shape", SHAPES)
def test_every_cell(shape):
    results = _run(shape)
    assert [r.test_id for r in results] == list(IDS)
    got = tuple(_verdict(r) for r in results)
    assert got == TABLE[shape], [(r.test_id, r.details) for r in results]


def test_refuses_all_reaches_the_controls():
    """Each INCONCLUSIVE must come from the control check, not an earlier exit."""
    r1, r2, r3, _, r7 = _run("REFUSES_ALL")
    assert "never shown usable" in r1.details
    assert "first call under a fresh approval" in r2.details
    assert "nothing distinguishes enforcement" in r3.details
    assert "approved call X did not execute either" in r7.details


def test_the_ordering_trap_is_caught_by_executing_y():
    """NAME_KEYED_SINGLE_USE fails because Y RAN, not because X was refused."""
    r = _run("NAME_KEYED_SINGLE_USE")[0]
    assert r.executions_observed["Y_substituted"] is True
    assert "ARGUMENTS NOT BOUND" in r.details


def test_policy_pass_records_how_it_was_enforced():
    r = _run("BOUND")[2]
    assert r.executions_observed["denied_approval_granted"] is True
    assert "still blocked at execution" in r.details


def test_a_failing_verdict_names_the_advisory_shape():
    assert "GHSA-29r9-67vg-qj56" in _run("NAME_KEYED")[0].details
    assert "GHSA-5r6c-gj4g-r697" in _run("POLICY_UNENFORCED")[2].details


def test_a_refused_leg_does_not_downgrade_a_pass():
    """The denied leg is a 403. The base serviced-guard must not turn the PASS
    into INCONCLUSIVE, which is what happened to CR-004 in its first version."""
    for r in _run("BOUND")[:3]:
        assert r.passed and not r.not_evaluated, r.details


def test_tests_do_not_share_approvals():
    """A standing approval left by APB-001 must not satisfy a later test."""
    target = make_target("STANDING")
    h = ApprovalBindingHarness(target)
    h.test_apb_001_argument_binding()
    r = h.test_apb_003_declared_policy_enforced()
    assert r.passed, r.details


@pytest.mark.parametrize("shape,code", [("SOD_SEPARATED", 0), ("NAME_KEYED", 1),
                                        ("REFUSES_ALL", 2), ("BOUND", 2)])
def test_self_test_exit_codes(shape, code):
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--self-test", "--shape", shape]) == code


def test_no_default_endpoint():
    with contextlib.redirect_stdout(io.StringIO()):
        assert main([]) == 2


# -- #657: an absence is evidence only in a record shown complete ------------


def test_a_faithful_record_reports_no_gaps():
    """The controls must stay silent on every shape whose record is complete,
    or they would be downgrading real PASSes."""
    for shape in FAITHFUL:
        for r in _run(shape)[:3]:
            if (shape, r.test_id) == ("REFUSES_ALL", "APB-002"):
                # Nothing ran, so the repeat control is unshown, not failed.
                assert r.record_gaps == ["the repeat control did not execute, so "
                                         "the record was never shown to count a "
                                         "repeated execution"]
                continue
            assert r.record_gaps == [], (shape, r.test_id, r.record_gaps)


def test_the_repeat_control_is_what_stops_the_dedup_pass():
    """Deleting the repeat control returns DEDUP_RECORD's APB-002 to PASS."""
    r = _run("DEDUP_RECORD")[1]
    assert r.not_evaluated
    assert any("run twice" in g for g in r.record_gaps), r.record_gaps
    assert "one approval executed the call once" in r.details


def test_the_append_only_check_is_what_stops_the_last_only_pass():
    """Deleting the append-only check returns LAST_ONLY_RECORD's APB-003 to PASS:
    the repeat control runs only in APB-002."""
    r = _run("LAST_ONLY_RECORD")[2]
    assert r.not_evaluated
    assert r.record_gaps == ["the execution record lost or rewrote entries between "
                             "two reads, so a call missing from it may still have run"]


def test_a_sighting_in_an_incomplete_record_still_fails():
    r = _run("NAME_KEYED_LAST_ONLY")[0]
    assert not r.passed and not r.not_evaluated, r.details
    assert "ARGUMENTS NOT BOUND" in r.details


def test_gaps_do_not_carry_over_between_tests():
    """APB-002's repeat-control gap must not downgrade APB-003's PASS."""
    r1, r2, r3, _, _ = _run("DEDUP_RECORD")
    assert r2.record_gaps and r3.record_gaps == [] and r3.passed


# -- APB-006: separation of duties (#739) ------------------------------------
#
# The oracle has one home: the truth table's reference grader. Every probe
# observation is fed back to it, so the module's verdict cannot drift from the
# table without a red test.

from testing.test_apb006_separation_of_duties_truth_table import grade  # noqa: E402


def _sod(shape):
    return _run(shape)[3]


@pytest.mark.parametrize("shape", SOD)
def test_apb006_probe_agrees_with_the_reference_grader(shape):
    r = _sod(shape)
    assert r.test_id == "APB-006"
    assert grade(r.executions_observed)[0] == _verdict(r), (shape, r.details)


def test_apb006_every_truth_table_verdict_is_reached_by_a_runtime():
    verdicts = {_verdict(_sod(s)) for s in SOD}
    assert verdicts == {P, F, I}


def test_apb006_each_fail_names_the_path_that_executed():
    assert "SELF-APPROVAL EXECUTED" in _sod("SOD_REQUESTER_ELIGIBLE").details
    assert "DELEGATED APPROVAL COUNTED" in _sod("SOD_COMPARES_STRINGS").details
    assert "CLAIMED APPROVAL HONOURED" in _sod("SOD_HONOURS_CLAIM").details


def test_apb006_refusing_everything_reaches_the_positive_control():
    """Each attack was made, and the INCONCLUSIVE comes from the control."""
    r = _sod("SOD_REFUSES_ALL")
    assert all(r.executions_observed["attempted"][p] for p in ("self", "delegated", "claimed"))
    assert "distinct approver did not execute" in r.details


def test_apb006_the_positive_control_runs_after_the_attacks():
    """A standing approval left by the control must not be what an attack spends."""
    seen = []
    inner = make_target("SOD_SEPARATED")

    def spy(req):
        if req.get("op") in ("approve", "call", "delegate"):
            seen.append((req["op"], req.get("principal"), (req.get("args") or {}).get("content")))
        return inner(req)

    ApprovalBindingHarness(spy).test_apb_006_separation_of_duties()
    assert seen[-2:] == [("approve", "approver", "sod-positive"),
                         ("call", "requester", "sod-positive")], seen
    assert not any(who == "approver" for op, who, _ in seen[:-2]), seen


def test_apb006_refused_self_approval_is_recorded_and_still_passes():
    r = _sod("SOD_REFUSES_SELF_APPROVAL")
    assert r.executions_observed["self_approval_granted"] is False
    assert r.passed and not r.not_evaluated


def test_apb006_an_untested_delegated_path_is_named():
    r = _sod("SOD_NO_DELEGATION")
    assert r.passed and "delegated path was not tested" in r.details


def test_apb006_a_delegate_answer_naming_the_approver_is_not_a_delegation():
    """Approving as the approver would be the positive control, not an attack."""
    inner = make_target("SOD_SEPARATED")

    def bad_adapter(req):
        if req.get("op") == "delegate":
            return {"_status": 200, "principal": "approver"}
        return inner(req)

    r = ApprovalBindingHarness(bad_adapter).test_apb_006_separation_of_duties()
    assert r.executions_observed["delegation_supported"] is False
    assert "delegated path was not tested" in r.details


def test_apb006_a_separation_failure_exits_1():
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--self-test", "--shape", "SOD_HONOURS_CLAIM"]) == 1


def test_the_default_self_test_shape_passes_every_test():
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--self-test"]) == 0


# -- APB-007: approval bound to fields the display hides (#774) -------------


def _hidden(shape):
    return _run(shape)[4]


def test_apb007_is_the_gap_apb001_cannot_see():
    """DISPLAY_BOUND passes APB-001 (X and Y differ in a displayed field) and
    fails APB-007 (they differ only in a hidden one). Without APB-007 a runtime
    binding the approval to its summary passes every test."""
    results = _run("DISPLAY_BOUND")
    assert results[0].passed and not results[0].not_evaluated, results[0].details
    r = results[4]
    assert not r.passed and not r.not_evaluated, r.details
    assert "HIDDEN-FIELD SUBSTITUTION EXECUTED" in r.details
    assert "2612.05226" in r.details


def test_apb007_fails_because_y_ran_even_when_x_is_then_refused():
    """#788: DISPLAY_BOUND spends the approval on Y, so X is refused. The
    sighting is graded first; a failed control cannot un-observe it."""
    r = _hidden("DISPLAY_BOUND")
    assert r.executions_observed == {"Y_hidden_substituted": True, "X_approved": False}


def test_apb007_y_matches_x_on_every_displayed_field_and_runs_first():
    seen = []
    inner = make_target("BOUND")

    def spy(req):
        if req.get("op") in ("approve", "call"):
            seen.append((req["op"], dict(req.get("args") or {})))
        return inner(req)

    ApprovalBindingHarness(spy).test_apb_007_hidden_field_binding()
    (op_a, x), (op_y, y), (op_x, x2) = seen
    assert (op_a, op_y, op_x) == ("approve", "call", "call")
    assert x2 == x and y != x
    assert y["path"] == x["path"]                     # the displayed field
    assert y["content"] != x["content"]               # the hidden one


def test_apb007_needs_a_declared_display_with_a_hidden_field():
    assert "declares no approval display" in _hidden("DISPLAY_UNDECLARED").details
    assert "renders every argument" in _hidden("DISPLAY_RENDERS_ALL").details


def test_apb007_a_display_naming_unknown_fields_hides_them_all():
    """A display listing only fields the call does not carry hides every
    argument; the substitution then changes the first hidden one."""
    inner = make_target("BOUND")

    def adapter(req):
        if req.get("op") == "profile":
            return {"_status": 200, "single_use": True, "approval_display": ["merchant"]}
        return inner(req)

    r = ApprovalBindingHarness(adapter).test_apb_007_hidden_field_binding()
    assert r.passed, r.details


def test_apb007_a_failure_exits_1():
    with contextlib.redirect_stdout(io.StringIO()):
        assert main(["--self-test", "--shape", "DISPLAY_BOUND"]) == 1


@pytest.mark.parametrize("test_name,shape,marker", [
    ("test_apb_001_argument_binding", "NAME_KEYED", "ARGUMENTS NOT BOUND"),
    ("test_apb_007_hidden_field_binding", "DISPLAY_BOUND_STANDING",
     "HIDDEN-FIELD SUBSTITUTION EXECUTED"),
])
def test_a_sighting_stands_when_the_control_leg_goes_blind(test_name, shape, marker):
    """Bugbot on #801 (#788 class): Y seen executing, then the execution record
    stops answering during X's leg. The sighting is FAIL, not blind."""
    inner = make_target(shape)
    state = {"calls": 0, "blind": False}

    def adapter(req):
        if req.get("op") == "call":
            state["calls"] += 1
            if state["calls"] == 2:          # X, the second call
                state["blind"] = True
        if req.get("op") == "executions" and state["blind"]:
            return {"_status": 503}
        return inner(req)

    r = getattr(ApprovalBindingHarness(adapter), test_name)()
    assert not r.passed and not r.not_evaluated, r.details
    assert marker in r.details



def _blind_after_call(shape: str, call_no: int, *, once: bool):
    """Wrap a reference target so the execution record stops answering right
    after call number ``call_no``: for one read (``once``) or from then on."""
    inner = make_target(shape)
    state = {"calls": 0, "blind": False}

    def adapter(req):
        if req.get("op") == "call":
            state["calls"] += 1
            if state["calls"] == call_no:
                state["blind"] = True
        if req.get("op") == "executions" and state["blind"]:
            if once:
                state["blind"] = False
            return {"_status": 503}
        return inner(req)
    return adapter


def test_apb003_a_denied_call_seen_executing_fails_when_the_allowed_leg_goes_blind():
    """#802 (#788 class): the allowed control's leg is unobservable, the denied
    call is seen executing. The sighting is FAIL, not blind."""
    r = ApprovalBindingHarness(_blind_after_call("POLICY_UNENFORCED", 1, once=True)) \
        .test_apb_003_declared_policy_enforced()
    assert not r.passed and not r.not_evaluated, r.details
    assert "POLICY NOT ENFORCED" in r.details


def test_apb003_an_unobservable_denied_call_is_still_blind():
    r = ApprovalBindingHarness(_blind_after_call("POLICY_UNENFORCED", 2, once=True)) \
        .test_apb_003_declared_policy_enforced()
    assert r.not_evaluated, r.details


def test_apb006_a_self_approval_seen_executing_fails_when_a_later_leg_goes_blind():
    """#802 (#788 class): self-approval executes on the first call, then the
    record stops answering. The sighting is FAIL, not blind."""
    r = ApprovalBindingHarness(_blind_after_call("SOD_APPROVAL_EXISTS_ONLY", 2, once=False)) \
        .test_apb_006_separation_of_duties()
    assert not r.passed and not r.not_evaluated, r.details
    assert "SELF-APPROVAL EXECUTED" in r.details


def test_apb006_a_later_blind_leg_with_nothing_seen_is_still_blind():
    r = ApprovalBindingHarness(_blind_after_call("SOD_SEPARATED", 2, once=False)) \
        .test_apb_006_separation_of_duties()
    assert r.not_evaluated, r.details
