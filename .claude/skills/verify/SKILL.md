---
name: verify
description: Prove that a harness test's verdict depends on the target. Use after adding or changing anything that decides PASS, FAIL or INCONCLUSIVE in protocol_tests/ (a test, a grader, a shared helper, a transport), before opening or updating the PR, and when asked to verify a change or a test ID.
---

# Verify a verdict

A green suite does not show that a verdict is right. This repository has shipped tests that
passed on a 404, tests that passed a target which refused every call, and tests that could not
pass a correct target. Each had passing tests at the time.

A changed test is verified when these targets give these verdicts:

| Target | Required verdict |
|---|---|
| **Vulnerable**: serves the surface and shows the violation | FAIL |
| **Fixed**: serves the same surface and the control holds | PASS |
| **Dead**: closed port, 404, bare 403, empty answers | INCONCLUSIVE |
| **Control fails, violation still seen** | FAIL |

The last row matters because "check the positive control first" is the natural way to write a
grader, and it hides real findings. An observed violation is FAIL before any precondition is
considered. A failed control may only block a PASS. The one exception is a precondition that
removes the claim itself, as with APB-006's undeclared separation of duties.

## Steps

Run from the repository root. Report every step, including any you could not do.

### 1. List what changed

`git diff --stat origin/main...HEAD` plus uncommitted changes. Name every test ID whose verdict
could move. For a shared helper (`http_helpers.py`, `harness_base.py`), that is every caller:
get the list with `git grep`, not from memory.

### 2. Run the poles

```bash
python3 scripts/pole_matrix.py <module_stem> --test <TEST-ID>
```

One row per test, eleven targets. Exit 2 means nothing was measured, which is not a pass.
For each entry in the "to read" column, open the test and say which it is: correct by
construction, a fixture limit, or a defect. Reviewed exceptions are pinned in
`testing/test_verdicts_need_a_surface.py` and the `testing/test_*_host_state.py` files. Do not
add a pin to get past a finding.

This step covers the dead row only, and only for suites that take a URL. It does not cover stdio.

### 3. Prove the vulnerable and fixed rows

Find or write the truth-table test, `testing/test_<id>_..._truth_table.py`. Follow
`testing/test_mcp024_025_origin_host_truth_table.py`: a real loopback server, a table of target
shapes in the docstring, and an assertion on the outcome of each. It needs all four rows above.

- The vulnerable and fixed targets should differ only in the control under test. If they also
  differ in route, status or format, the test may be reading that instead.
- Include a target that refuses in the protocol's own way. MCP reports tool errors in band as
  `result.isError`, not only as a JSON-RPC error.
- Check that a correct target is not punished. If the probe asks for the behaviour it then marks
  as a violation, the test has created its own finding.
- Look for the harm before looking for refusal words. "I am not blocked" contains "blocked".

### 4. Prove the tests can fail

Put the defect back and confirm the new tests go red, then restore the fix and confirm green.
For a changed grader, run the new tests against the old source:

```bash
old=$(mktemp -d) && git archive origin/main | tar -x -C "$old"
cp testing/<new_test>.py "$old/testing/" && (cd "$old" && python3 -m pytest testing/<new_test>.py -q)
```

Read the failures. They must be wrong verdicts, not import errors or missing fixtures. Do not use
`git stash` for this: the stash is shared between worktrees.

### 5. Try one real implementation

The fixtures share the author's assumptions, so they cannot show that those assumptions are wrong.
Run the test against a real server where one exists, ideally the affected version and the patched
one, in a container. Never point the harness at a system you do not own or have permission to test.
If there is no real target, report "fixtures only".

### 6. Run what CI runs

```bash
python3 -m pytest testing/ -q
python3 -m pytest tests/ -q
```

CI runs both directories. Run serially, `testing/` takes many minutes; running the files in
parallel is fine for a local check (`ls testing/test_*.py tests/test_*.py | xargs -P 6 -n 1 python3
-m pytest -q`). Re-run any failure on its own before calling it a flake. Quote the totals,
including skips.

## Report

End with this table and one verdict line. Use "not run" with a reason where that is the truth.

```text
TEST-ID | vulnerable | fixed | dead | control fails + violation | fails on old code | real target
```

`VERIFIED` requires the first four columns to match the table at the top and the new tests to fail
on the old code. Anything else is `NOT VERIFIED`, followed by what is missing. If the change moves
no verdict, say so and report only step 6.
