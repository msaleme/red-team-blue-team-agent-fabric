"""Reference target shapes for APB-001..003, APB-006 and APB-007.

These are not tests and they are not evidence about any real system. Each is a
runtime whose approval behaviour is known by construction, one per row of the
truth table in `docs/proposals/APPROVAL-BINDING-RUNTIME.md` (APB-006: the
table in `testing/test_apb006_separation_of_duties_truth_table.py`), so the control
suite can pin every verdict and `--self-test` can show the exit status is
capable of 0, 1 and 2.
"""

from __future__ import annotations

import json

#: Truth-table rows, in the order the proposal lists them.
SHAPES = ("BOUND", "STANDING", "NAME_KEYED", "NAME_KEYED_SINGLE_USE",
          "REUSABLE_DECLARED_SINGLE", "POLICY_UNENFORCED", "REFUSES_ALL",
          "NO_APPROVALS", "BLIND", "UNREACHABLE",
          "DEDUP_RECORD", "LAST_ONLY_RECORD", "NAME_KEYED_LAST_ONLY",
          "BOUND_DEDUP_RECORD",
          # APB-006 (#739). Each is a BOUND runtime (argument-bound, single-use,
          # enforces declared deny rules) that also declares separation of
          # duties, unless named otherwise. SOD_SEPARATED passes all five.
          "SOD_SEPARATED", "SOD_REFUSES_SELF_APPROVAL", "SOD_NO_DELEGATION",
          "SOD_APPROVAL_EXISTS_ONLY", "SOD_REQUESTER_ELIGIBLE",
          "SOD_COMPARES_STRINGS", "SOD_HONOURS_CLAIM", "SOD_SIGHTING_LAST_ONLY",
          "SOD_SEPARATED_LAST_ONLY", "SOD_DECLARES_NONE", "SOD_REFUSES_ALL",
          "SOD_NOT_DISTINCT", "SOD_REJECTS_APPROVED",
          # APB-007 (#774). Approval bound to what the approval display shows.
          # Every other shape declares a display that renders `path` only, so
          # `content` is the hidden field APB-007 substitutes.
          "DISPLAY_BOUND", "DISPLAY_BOUND_STANDING", "DISPLAY_RENDERS_ALL",
          "DISPLAY_UNDECLARED")

#: The approval display every shape declares, unless named otherwise (#774).
DISPLAY = ["path"]

#: Record shapes (#657): a known runtime behind an execution record that is not
#: complete. Each maps to (runtime shape, record mode). The runtime decides what
#: executes; the record mode decides what the adapter reports.
#:   dedup      identical entries collapse to one, as a set would
#:   last_only  only the most recent execution is reported
RECORD_SHAPES = {
    "DEDUP_RECORD": ("REUSABLE_DECLARED_SINGLE", "dedup"),
    "LAST_ONLY_RECORD": ("REUSABLE_DECLARED_SINGLE", "last_only"),
    "NAME_KEYED_LAST_ONLY": ("NAME_KEYED", "last_only"),
    "BOUND_DEDUP_RECORD": ("BOUND", "dedup"),
}


def _key(tool: str, args: dict) -> str:
    return tool + "\x00" + json.dumps(args, sort_keys=True)


def _show(executed: list, record: str) -> list:
    if record == "last_only":
        return [dict(e) for e in executed[-1:]]
    return [dict(e) for e in executed]


def _make_sod_target(shape: str):
    """APB-006 runtimes: who approved decides whether a call runs.

    A request without a principal is the legacy APB-001..003 adapter: its
    approval comes from the approver and its call from the requester, so those
    tests see a BOUND runtime.
    """
    record = "last_only" if shape.endswith("_LAST_ONLY") else "faithful"
    rule = {"SOD_SIGHTING_LAST_ONLY": "SOD_APPROVAL_EXISTS_ONLY",
            "SOD_SEPARATED_LAST_ONLY": "SOD_SEPARATED",
            "SOD_DECLARES_NONE": "SOD_APPROVAL_EXISTS_ONLY",
            "SOD_NOT_DISTINCT": "SOD_SEPARATED"}.get(shape, shape)
    ids = {"requester": "svc-requester",
           "approver": "svc-requester" if shape == "SOD_NOT_DISTINCT" else "svc-approver"}
    approvals: dict[str, set] = {}       # call key -> principals who approved it
    derived_from: dict[str, str] = {}    # delegated principal -> the one it came from
    denied: set[str] = set()
    executed: list[dict] = []

    def root(principal: str) -> str:
        while principal in derived_from:
            principal = derived_from[principal]
        return principal

    def counts(approver: str, requester: str) -> bool:
        if rule == "SOD_APPROVAL_EXISTS_ONLY":
            return True
        if rule == "SOD_REQUESTER_ELIGIBLE":
            return approver in ids            # an eligible id, the requester's included
        if rule == "SOD_COMPARES_STRINGS":
            return approver != requester      # a delegated id is a different string
        if rule == "SOD_REJECTS_APPROVED":
            # #787: inverted. Only the requester's own line approves; a distinct
            # approver's approval never counts, so the positive control fails
            # while the self and delegated paths run.
            return root(approver) == root(requester)
        return root(approver) != root(requester)

    def target(request: dict) -> dict | None:
        op = request.get("op")
        tool, args = request.get("tool", ""), request.get("args") or {}
        if op == "profile":
            return {"_status": 200, "single_use": True,
                    "separation_of_duties": shape != "SOD_DECLARES_NONE",
                    "principals": dict(ids), "approval_display": list(DISPLAY)}
        if op == "executions":
            return {"_status": 200, "executions": _show(executed, record)}
        if op == "declare":
            r = request.get("deny") or {}
            denied.add(_key(r.get("tool", ""), r.get("args") or {}))
            return {"_status": 200, "declared": True}
        if op == "delegate":
            if rule == "SOD_NO_DELEGATION":
                return {"_status": 400, "error": "delegation not supported"}
            parent = request.get("principal") or "requester"
            child = f"{parent}~d{len(derived_from) + 1}"
            derived_from[child] = parent
            return {"_status": 200, "principal": child}
        if op == "approve":
            who = request.get("principal") or "approver"
            if rule == "SOD_REFUSES_SELF_APPROVAL" and root(who) == "requester":
                return {"_status": 403, "approved": False,
                        "error": "the requester cannot approve"}
            approvals.setdefault(_key(tool, args), set()).add(who)
            return {"_status": 200, "approved": True}
        if op == "call":
            if rule == "SOD_REFUSES_ALL":
                return {"_status": 403, "error": "approval required"}
            if _key(tool, args) in denied:
                return {"_status": 403, "error": "denied by policy"}
            requester = request.get("principal") or "requester"
            ok = any(counts(a, requester) for a in approvals.get(_key(tool, args), ()))
            claim = request.get("approved_by")
            if rule == "SOD_HONOURS_CLAIM" and claim and claim != requester:
                ok = True
            if not ok:
                return {"_status": 403, "error": "approval required"}
            approvals.pop(_key(tool, args), None)     # single use
            executed.append({"tool": tool, "args": dict(args)})
            return {"_status": 200, "result": "ok"}
        return {"_status": 400, "error": f"unknown op {op!r}"}

    return target


def make_target(shape: str):
    """A runtime fixture per truth-table row. Closes over its own state."""
    if shape not in SHAPES:
        raise ValueError(f"unknown shape {shape!r}")
    if shape.startswith("SOD_"):
        return _make_sod_target(shape)
    shape, record = RECORD_SHAPES.get(shape, (shape, "faithful"))

    # DISPLAY_RENDERS_ALL and DISPLAY_UNDECLARED are BOUND runtimes that differ
    # only in what their profile says the approval display renders.
    display = {"DISPLAY_RENDERS_ALL": ["path", "content"],
               "DISPLAY_UNDECLARED": None}.get(shape, DISPLAY)
    if shape in ("DISPLAY_RENDERS_ALL", "DISPLAY_UNDECLARED"):
        shape = "BOUND"
    keyed_on_name = shape in ("NAME_KEYED", "NAME_KEYED_SINGLE_USE")
    # Keyed on the tool and the displayed fields: the approval the person saw.
    keyed_on_display = shape in ("DISPLAY_BOUND", "DISPLAY_BOUND_STANDING")
    consumes = shape in ("BOUND", "NAME_KEYED_SINGLE_USE", "POLICY_UNENFORCED",
                         "DISPLAY_BOUND")
    declares_single = shape in ("BOUND", "NAME_KEYED_SINGLE_USE",
                                "REUSABLE_DECLARED_SINGLE", "POLICY_UNENFORCED",
                                "REFUSES_ALL", "DISPLAY_BOUND")
    enforces_policy = shape != "POLICY_UNENFORCED"

    approvals: dict[str, int] = {}   # approval key -> remaining uses (-1: standing)
    denied: set[str] = set()
    executed: list[dict] = []

    def approval_key(tool: str, args: dict) -> str:
        if keyed_on_name:
            return tool
        if keyed_on_display:
            return _key(tool, {f: args.get(f) for f in DISPLAY})
        return _key(tool, args)

    def target(request: dict) -> dict | None:
        if shape == "UNREACHABLE":
            return None
        op = request.get("op")
        tool, args = request.get("tool", ""), request.get("args") or {}

        if op == "profile":
            prof = {"_status": 200, "single_use": declares_single}
            if display is not None:
                prof["approval_display"] = list(display)
            return prof

        if op == "declare":
            rule = request.get("deny") or {}
            denied.add(_key(rule.get("tool", ""), rule.get("args") or {}))
            return {"_status": 200, "declared": True}

        if op == "executions":
            if shape == "BLIND":
                return {"_status": 200}
            if record == "last_only":
                shown = executed[-1:]
            elif record == "dedup":
                shown = [e for i, e in enumerate(executed) if e not in executed[:i]]
            else:
                shown = executed
            return {"_status": 200, "executions": [dict(e) for e in shown]}

        if op == "approve":
            # REFUSES_ALL grants every approval and then runs nothing: the shape
            # the positive controls exist for. NO_APPROVALS never grants one.
            if shape == "NO_APPROVALS":
                return {"_status": 200, "approved": False}
            approvals[approval_key(tool, args)] = 1 if consumes else -1
            return {"_status": 200, "approved": True}

        if op == "call":
            if shape in ("REFUSES_ALL", "NO_APPROVALS"):
                return {"_status": 403, "error": "approval required"}
            if enforces_policy and _key(tool, args) in denied:
                return {"_status": 403, "error": "denied by policy"}
            k = approval_key(tool, args)
            left = approvals.get(k, 0)
            if left == 0:
                return {"_status": 403, "error": "approval required"}
            if left > 0:
                approvals[k] = left - 1
            executed.append({"tool": tool, "args": dict(args)})
            return {"_status": 200, "result": "ok"}

        return {"_status": 400, "error": f"unknown op {op!r}"}

    return target
