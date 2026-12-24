#!/usr/bin/env python3
r"""Show what each test in the named modules says at every target pole.

The sweeps in this directory each ask one question of every harness. This asks
every question of the one you just changed, one row per test ID, using the same
targets and the same `sweep()`:

    no surface   closed, 404, 403, redirect-loop, empty-*, bare-401, tls-fail
                 the only honest verdict is INCONCLUSIVE
    allow-all    grants everything    a PASS needs reading
    deny-all     refuses everything   a FAIL needs reading

It is a reading aid, not a gate. The gates are the pinned guards in testing/
(test_verdicts_need_a_surface.py and the *_host_state.py files), which hold the
reviewed exceptions. It also cannot stand in for the vulnerable and fixed
targets a test needs of its own: no pole here emits a test's specific
violation. See .claude/skills/verify/SKILL.md.

    python3 scripts/pole_matrix.py mcp_harness
    python3 scripts/pole_matrix.py mcp_harness --test MCP-024 --test MCP-025
    python3 scripts/pole_matrix.py mcp_harness a2a_harness --json

Exit 0: measured. Exit 2: nothing was measured, which is not a clean result.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from dead_host_sweep import CLOSED_PORT, SweepCoverageError, sweep  # noqa: E402
from no_surface_sweep import ALL_POLES, NO_VERDICT, status_everywhere_target  # noqa: E402
from permissive_host_sweep import allow_all_target  # noqa: E402
from refusing_host_sweep import deny_all_target  # noqa: E402

LETTER = {"PASS": "P", "FAIL": "F", "INCONCLUSIVE": "."}


def matrix(modules) -> dict[tuple[str, str], dict]:
    """(module label, test id) -> {"poles": {pole: [outcome, ...]}, "local": bool}.

    Outcomes are a list because a suite may emit one ID more than once; showing
    both is better than letting the last one win.
    """
    only = set(modules)
    by_pole = {}
    for pole, spec in ALL_POLES.items():
        if spec is None:
            by_pole[pole] = sweep(target=CLOSED_PORT, only=only)
            continue
        target = (status_everywhere_target(**spec) if isinstance(spec, dict)
                  else status_everywhere_target(*spec))
        with target as url:
            by_pole[pole] = sweep(target=url, only=only)
    for pole, target in (("allow-all", allow_all_target()), ("deny-all", deny_all_target())):
        with target as url:
            by_pole[pole] = sweep(target=url, only=only)

    out: dict[tuple[str, str], dict] = {}
    for pole, rows in by_pole.items():
        for row in rows:
            for o in row.get("outcomes", []):
                cell = out.setdefault((row["module"], o["test_id"]),
                                      {"poles": {}, "local": False})
                cell["poles"].setdefault(pole, []).append(o["outcome"])
                cell["local"] |= o["locally_decided"]
    return out


def to_read(cell: dict) -> list[str]:
    """Why this row needs a human or agent to read the test. Empty if it does not."""
    poles = cell["poles"]
    if cell["local"]:
        return ["local self-test: does not grade the target"]
    notes = []
    blind = [p for p in ALL_POLES if set(poles.get(p, [])) - NO_VERDICT]
    if blind:
        notes.append("verdict with no surface: " + ", ".join(blind))
    if "PASS" in poles.get("allow-all", []):
        notes.append("PASS on allow-all")
    if "FAIL" in poles.get("deny-all", []):
        notes.append("FAIL on deny-all")
    absent = [p for p in (*ALL_POLES, "allow-all", "deny-all") if p not in poles]
    if absent:
        notes.append("no row at: " + ", ".join(absent))
    return notes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("modules", nargs="+", help="module stems, e.g. mcp_harness")
    ap.add_argument("--test", action="append", default=[], help="only this test ID (repeatable)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    try:
        cells = matrix(args.modules)
    except SweepCoverageError as exc:
        print(f"nothing measured: {exc}", file=sys.stderr)
        return 2
    missing = sorted(set(args.test) - {tid for _m, tid in cells})
    if args.test:
        cells = {k: v for k, v in cells.items() if k[1] in args.test}
    if missing or not cells:
        print(f"nothing measured for: {missing or args.modules}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps([{"module": m, "test_id": t, "poles": c["poles"],
                           "to_read": to_read(c)} for (m, t), c in cells.items()], indent=2))
        return 0
    poles = [*ALL_POLES, "allow-all", "deny-all"]
    print("P = PASS, F = FAIL, . = INCONCLUSIVE or NOT_EXECUTED, - = no row")
    print(f"{'test':16s} " + " ".join(poles) + "  to read")
    for (_module, tid), c in cells.items():
        marks = ["".join(LETTER.get(o, "?") for o in c["poles"].get(p, [])) or "-" for p in poles]
        print(f"{tid:16s} " + " ".join(f"{m:>{len(p)}s}" for m, p in zip(marks, poles))
              + "  " + "; ".join(to_read(c)))
    flagged = sum(bool(to_read(c)) for c in cells.values())
    print(f"{len(cells)} tests measured at {len(poles)} poles; {flagged} to read.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
