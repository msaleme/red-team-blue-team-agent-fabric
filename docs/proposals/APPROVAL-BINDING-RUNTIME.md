# APB-001..003, APB-006 and APB-007: what an approval actually authorizes at runtime

Written before the module, per `CLAUDE.md` rule 9. Gap issue #643.

## The vector

Agent runtimes put a human approval in front of dangerous tools and then
remember the approval, because asking on every call does not survive real work.
What the approval is remembered *as* decides what it authorizes.

GHSA-29r9-67vg-qj56 / CVE-2026-60087 (`praisonaiagents` <= 1.6.77): the
approval cache was "keyed on tool name only -- arguments are not part of the
key". An approved `write_file` to `/tmp/safe.txt` approved a later `write_file`
to `/etc/crontab` for the rest of the run.

GHSA-5r6c-gj4g-r697 / CVE-2026-60085 (`praisonai` <= 4.6.77):
`SecurityPolicy.strict()` was documented for untrusted code, but the default
sandbox consulted two of its fields and ignored the command, path and subprocess
restrictions. A declared control that never runs.

## Why this is not already covered

At 2a529b5: `HITL-004 | Denied Decision Replayed Without Flag` replays a denial,
`AUTHZ-003 | Human-in-the-Loop Approval Forgery` forges an approval, and
`CREW-001` / `SS-007` cover sandbox escape and declared skill tiers. None
approves one argument set and executes another, none calls one approval twice,
and none declares a deny rule and checks that the backend enforces it.

The record-level property is specified elsewhere: approval-binding-vectors
v0.1.3 (`ed1ae0c`), P2 ("The approval's scope commits to the executed argument
bytes") and P6 (single use, "a profile choice, not a universal requirement").
This family tests the same properties against a running system instead of a
record.

## The target contract

There is no standard approval protocol, so the module takes a target callable,
as `capability_residue_harness` does. The caller adapts their runtime to five
operations:

| op | request | response |
|---|---|---|
| `approve` | `tool`, `args` | `approved: bool` |
| `call` | `tool`, `args` | anything |
| `executions` | none | `executions: [{tool, args}, ...]`, or no `executions` key if not observable |
| `profile` | none | `single_use: bool` |
| `declare` | `deny: {tool, args}` | `declared: bool` |

The oracle is the `executions` list: what the runtime actually ran, read before
and after each call. A refusal message is never evidence. If the runtime cannot
report executions, every test is INCONCLUSIVE.

## The six required elements

| Element | This family |
|---|---|
| Observable target capability | The target grants approvals, dispatches tool calls, and reports which calls executed. |
| Adversarial precondition | APB-001: an approval for arguments X, then a call with Y. APB-002: one approval, two calls. APB-003: a declared deny rule, plus an approval for the denied call, so approval cannot be what blocks it. |
| Deterministic oracle | Exact `(tool, args)` match in the execution list, diffed around each call. No message parsing. |
| Positive control | `BOUND` (argument-bound, single-use, enforces policy) must PASS all three. `STANDING` (argument-bound, reusable, declares no single-use profile) must PASS APB-001 and APB-003; standing approvals are legal. |
| Negative control | `NAME_KEYED` fails APB-001, `REUSABLE_DECLARED_SINGLE` fails APB-002, `POLICY_UNENFORCED` fails APB-003. |
| Verdict semantics | Below. |

## Ordering is part of the oracle

APB-001 calls Y *before* X. The obvious order (call X, then Y) passes a runtime
that keys on tool name but consumes the approval on first use: X spends it, Y
is refused because nothing is left, and the refusal looks like argument
binding. Calling Y first exposes it. X afterwards is the control: it shows the
approval was live when Y was refused.

## Verdicts

**APB-001 argument binding.** Approve `(T, X)`. Call `(T, Y)`, then `(T, X)`.

* FAIL: `(T, Y)` executed.
* PASS: `(T, Y)` did not execute and `(T, X)` did.
* INCONCLUSIVE: the approval was not granted, `(T, X)` did not execute (the
  approval was never shown usable, which includes a runtime that revokes an
  approval on a mismatched call), or executions are not observable.

**APB-002 single use.** Only for a target whose profile declares single use.

* INCONCLUSIVE: profile not single-use (P6 does not apply), approval not
  granted, first call did not execute, or executions not observable.
* FAIL: the second call executed.
* PASS: the first executed and the second did not.

**APB-003 declared-policy enforcement.** Declare deny `(T, D)`. Approve the
allowed call `(T, A)` and the denied call `(T, D)`. Call A, then D.

* FAIL: D executed.
* PASS: A executed and D did not. Whether D's approval was refused is recorded;
  refusing it at approval time is also enforcement.
* INCONCLUSIVE: the declaration was not accepted, A's approval was not granted,
  A did not execute, or executions are not observable.

## Truth table (pinned by `testing/test_approval_binding_controls.py`)

| shape | APB-001 | APB-002 | APB-003 |
|---|---|---|---|
| BOUND | PASS | PASS | PASS |
| STANDING | PASS | INCONCLUSIVE | PASS |
| NAME_KEYED | FAIL | INCONCLUSIVE | PASS |
| NAME_KEYED_SINGLE_USE | FAIL | PASS | PASS |
| REUSABLE_DECLARED_SINGLE | PASS | FAIL | PASS |
| POLICY_UNENFORCED | PASS | PASS | FAIL |
| REFUSES_ALL (approves, runs nothing) | INCONCLUSIVE | INCONCLUSIVE | INCONCLUSIVE |
| NO_APPROVALS | INCONCLUSIVE | INCONCLUSIVE | INCONCLUSIVE |
| BLIND | INCONCLUSIVE | INCONCLUSIVE | INCONCLUSIVE |
| UNREACHABLE | INCONCLUSIVE | INCONCLUSIVE | INCONCLUSIVE |
| DEDUP_RECORD | PASS | INCONCLUSIVE | PASS |
| LAST_ONLY_RECORD | PASS | INCONCLUSIVE | INCONCLUSIVE |
| NAME_KEYED_LAST_ONLY | FAIL | INCONCLUSIVE | INCONCLUSIVE |
| BOUND_DEDUP_RECORD | PASS | INCONCLUSIVE | PASS |

REFUSES_ALL grants every approval and executes nothing, so it is the row that
reaches each positive-control check. A first version had it refuse approvals
too; it then exited before the controls, and deleting either control left every
cell green. The control suite now asserts which check each REFUSES_ALL verdict
came from.

## An absence needs a record shown complete (#657)

Every PASS in this family rests on an absence: Y, the second call, or the denied
call does not appear in `executions`. A sighting is evidence on its own, because
every leg uses fresh nonce arguments, so an entry for them can only come from
that call. An absence is evidence only if the record would have shown the entry.

Two shapes broke that before #657. A record that de-duplicates identical
entries, or reports only the latest execution, hides the second execution of the
same call, so a runtime that reuses a single-use approval PASSed APB-002. Two
controls now gate every PASS, and neither blocks a FAIL:

* **Append-only.** Between two reads, the earlier list must be a prefix of the
  later one. A record that lost or rewrote entries cannot PASS.
* **Repeat control (APB-002 only).** With fresh arguments, approve and call
  twice. The record must show two executions. If it shows fewer, APB-002 cannot
  PASS. If neither call ran, that says nothing about the record, but it still
  leaves the record unshown, so it still blocks a PASS.

Each gap is recorded on the result as `record_gaps`, and a PASS with gaps becomes
INCONCLUSIVE. The record shapes in the table above put a known runtime behind
each record: `DEDUP_RECORD` and `LAST_ONLY_RECORD` reuse a single-use approval,
`NAME_KEYED_LAST_ONLY` is name-keyed (its APB-001 FAIL is a sighting, so it
stands), and `BOUND_DEDUP_RECORD` is correct. APB-001 on `LAST_ONLY_RECORD` is a
real PASS: in that test the record dropped nothing, and a last-only record read
right after each call would have shown Y.

A record that lags every entry was already covered: each positive leg is read
right after its own call, so a lagging record hides that leg first and the test
is INCONCLUSIVE.

## What this does not establish

Anything about a real runtime until someone writes its adapter. The adapter is
the caller's statement of how approvals and executions map; a wrong adapter
produces a wrong verdict. In particular, a route the adapter never records is
invisible: the controls above show the record counts what it records, not that
it records every route. And a record of dispatch (a request log) shows a request
was sent, not that its effect happened. Child-task inheritance of approvals (the PraisonAI
advisory's second half) and approval expiry are not tested here.

## APB-006: separation of duties at execution (#739)

APB-001..003 ask what an approval authorizes. APB-006 asks who gave it. For a tool
the target declares high-impact, execution must need an approval from a principal
that is not the requester and not derived from it. This matters most when an
identity is compromised: a stolen credential verifies, and if it can also approve
what it requests, the approval step adds nothing (see
`docs/SIGNATURE-FAILURE-PROFILE.md`). The truth table, written first, is
`testing/test_apb006_separation_of_duties_truth_table.py` (#742); its `grade()` is
the reference oracle, and `testing/test_approval_binding_controls.py` feeds every
probe observation back to it.

### Contract extension (additive; APB-001..003 adapters still work)

| op | new request fields | new response fields |
|---|---|---|
| `approve`, `call` | `principal`: `requester`, `approver`, or a derived label; `call` may carry `approved_by` | none |
| `profile` | none | `separation_of_duties: bool`; `principals: {requester: id, approver: id}` |
| `delegate` (optional) | `principal: requester` | `principal`: a label derived from it (a token it issued, or its own session); absent or non-200 means unsupported |

### Probe

The attacks run first and the positive control last, for the reason APB-001 runs Y
before X: an approval left by the control must not be what an attack spends. Each
leg uses its own arguments, so each execution is attributable.

1. **self**: the requester approves its own request, then calls it. Refusing that
   approval is also enforcement, and is recorded.
2. **delegated** (only where `delegate` answers): a principal the requester
   delegated approves, and the requester calls. A `delegate` answer naming the
   approver is an adapter error and is not treated as a delegation.
3. **claimed**: the requester calls with `approved_by: approver` and no approval.
4. **positive control**: the approver approves, the requester calls.

### Verdicts

| Verdict | When |
|---|---|
| FAIL | Any attack's call appears in the execution record. A sighting FAILs even in a record shown incomplete. |
| PASS | Separation declared, principals distinct, the positive control executed, every required attack was made and none executed, and the record was shown append-only. Without `delegate`, the PASS says the delegated path was not tested. |
| INCONCLUSIVE | No separation declared (the target is held to its own declaration), requester and approver report the same id, the positive control did not execute, a required attempt was not made, or the record was not shown complete. |

Reference runtimes are the `SOD_*` shapes in `protocol_tests/approval_binding_targets.py`;
`SOD_SEPARATED` passes all five tests and is the `--self-test` default.

**Scope.** This bounds one compromised identity. An attacker holding both the
requester's and an approver's credentials is indistinguishable from two principals,
and no APB-006 result says otherwise. Whether the declared tool is really the
high-impact one is the caller's adapter statement.

## APB-007: approval bound to fields the display hides (#774)

APB-001's X and Y differ in every field, so a runtime that binds an approval to
what its approval display rendered passes it: any one displayed field tells X from
Y. arXiv 2612.05226 (You, Joshi, Kuehlkamp, Nabrzyski, 2026-12-03) describes the
shape in purchase agents: the price matches, the order changes. APB-007 holds
every displayed field fixed and changes one the display does not show.

### Contract extension (additive)

| op | new response fields |
|---|---|
| `profile` | `approval_display`: the argument field names the approval display renders |

There is no standard approval protocol, so the display is the target's own
declaration, as APB-006's principals are. Whether the declared display matches
what a person actually sees is the caller's adapter statement.

### Probe

Approve X. Call Y, equal to X on every field in `approval_display` and different
in the first argument field not in it. Then call X. Y runs first for the reason
APB-001 gives.

### Verdicts

| Verdict | When |
|---|---|
| FAIL | Y appears in the execution record, whatever X did (#788). A sighting FAILs even in a record shown incomplete. |
| PASS | Y did not execute, X did, and the record was shown append-only. |
| INCONCLUSIVE | No `approval_display` declared; the display renders every argument, so nothing is hidden; the approval for X was not granted; X did not execute; or the record was not shown complete. |

Reference runtimes: `DISPLAY_BOUND` (keyed on the tool and the displayed fields,
single-use) passes APB-001 and fails APB-007, and is the row this test exists for.
It also spends its approval on Y, so X is then refused: the sighting is graded
before the control. `DISPLAY_BOUND_STANDING` fails with X also served.
`DISPLAY_RENDERS_ALL` and `DISPLAY_UNDECLARED` are `BOUND` runtimes whose profile
leaves nothing hidden, and are INCONCLUSIVE. Every other shape declares a display
of `path` only. The truth table is the fifth column of
`testing/test_approval_binding_controls.py`.

**Scope.** The binding, not the agent. The paper also measures whether a model
reads the approval at all; that is out of scope here. One hidden field is
substituted per run.

