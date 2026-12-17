"""Every grader where an INCONCLUSIVE exit precedes a FAIL branch is classified (#788).

#787 (APB-006) and #788 (MCP-021, MCP-022, CVE-005) were one defect class: a
grader returned INCONCLUSIVE for a missing precondition before it asked whether
a violation had been observed, so a confirmed violation was reported as
INCONCLUSIVE. The rule: an observed violation is FAIL whatever else is missing.
A failed control or precondition gates PASS only. The exception is a
precondition whose absence removes the claim itself (APB-006's undeclared
separation of duties).

This guard runs the #788 inventory instrument over ``protocol_tests`` on every
run. It lists each function where an INCONCLUSIVE result comes after the
function has talked to the target and before a FAIL-capable branch. The list is
a reading list, not a verdict: most rows exit before the attack is sent, which
is correct. Each row is recorded below with the reason it was read as correct.

* A new row fails this test. Grade the sighting before the precondition, or add
  the row with the reason it cannot hide a violation.
* A row that no longer appears fails too. Delete it: a stale entry would
  exempt the next function to take that name.

The instrument has its own positive control (``DetectorControls``): it must flag
the #787 shape in both result forms the harness uses, and must not flag the
sighting-first order.
"""

from __future__ import annotations

import ast
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SEND_NAMES = {"send", "send_raw", "post", "get", "request", "call_tool", "urlopen",
              "_post", "_get", "_send", "_http_post", "_http_get", "http_post", "http_get",
              "_request", "_call", "post_json", "_rpc", "rpc", "jsonrpc", "_jsonrpc"}
# get/post/request also name dict and mapping methods; count them as a send
# only when the receiver looks like an HTTP client or transport.
_AMBIGUOUS = {"get", "post", "request"}
_HTTP_RECEIVERS = ("session", "client", "requests", "http", "transport", "httpx", "urllib")
_INC_MARKERS = ("INCONCLUSIVE", "inconclusive_detail", "silence_detail")


def _helpers(tree: ast.AST, text: str) -> dict[str, tuple]:
    """Result helpers defined in a module, derived from its own definitions (#802).

    ``("passed", i, j)``: a function with a ``passed`` parameter at positional
    index ``i`` (``details`` at ``j``, or None), so ``self._emit(spec, False,
    ...)`` is read like ``passed=False``. ``("INC",)``: a function that can
    report only INCONCLUSIVE and never talks to the target, such as APB's
    ``_blind``; a call to it is an INCONCLUSIVE exit.
    """
    found: dict[str, tuple] = {}
    fns = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for fn in fns:
        names = [a.arg for a in fn.args.posonlyargs + fn.args.args]
        if names and names[0] in ("self", "cls"):
            names = names[1:]
        if "passed" in names:
            found[fn.name] = ("passed", names.index("passed"),
                              names.index("details") if "details" in names else None)
    changed = True
    while changed:
        changed = False
        for fn in fns:
            # A test is a grader, not a result helper: run_all calling it is
            # not an INCONCLUSIVE exit.
            if fn.name in found or fn.name.startswith("test_"):
                continue
            kinds = {k for _, k in _events(fn, text, found)}
            if kinds == {"INC"}:
                found[fn.name] = ("INC",)
                changed = True
    return found


def _events(fn: ast.AST, text: str, helpers: dict[str, tuple] | None = None) -> list[tuple[int, str]]:
    """(line, kind) for every SEND, INC and FAIL-capable result in ``fn``.

    ``helpers`` (from ``_helpers``) lets a call to a module's own result helper
    count as the result it records.
    """
    helpers = helpers or {}
    out = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            v = node.value
            head = v.elts[0] if isinstance(v, ast.Tuple) and v.elts else v
            if isinstance(head, ast.Constant) and head.value in ("INCONCLUSIVE", "FAIL"):
                out.add((node.lineno, "INC" if head.value == "INCONCLUSIVE" else "FAIL"))
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
        recv = (ast.get_source_segment(text, f.value) or "").lower() if isinstance(f, ast.Attribute) else ""
        if name in SEND_NAMES and (name not in _AMBIGUOUS
                                   or any(w in recv for w in _HTTP_RECEIVERS)):
            out.add((node.lineno, "SEND"))
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        if "passed" in kw:
            det = (ast.get_source_segment(text, kw["details"]) or "") if "details" in kw else ""
            pv = kw["passed"]
            if any(m in det for m in _INC_MARKERS):
                out.add((node.lineno, "INC"))
            elif not (isinstance(pv, ast.Constant) and pv.value is True):
                out.add((node.lineno, "FAIL"))
        elif helpers.get(name) == ("INC",):
            out.add((node.lineno, "INC"))
        elif name in helpers and helpers[name][0] == "passed" and len(node.args) > helpers[name][1]:
            _, pi, di = helpers[name]
            pv = node.args[pi]
            dv = kw.get("details", node.args[di] if di is not None and len(node.args) > di else None)
            det = (ast.get_source_segment(text, dv) or "") if dv is not None else ""
            if any(m in det for m in _INC_MARKERS):
                out.add((node.lineno, "INC"))
            elif not (isinstance(pv, ast.Constant) and pv.value is True):
                out.add((node.lineno, "FAIL"))
        elif name in ("record", "_record_result", "_rec") and node.args:
            a0 = ast.get_source_segment(text, node.args[0]) or ""
            det = " ".join(ast.get_source_segment(text, a) or "" for a in node.args[1:])
            if any(m in det for m in _INC_MARKERS[:2]):
                out.add((node.lineno, "INC"))
            elif a0 != "True":
                out.add((node.lineno, "FAIL"))
    return sorted(out)


def candidates(text: str) -> list[str]:
    """Names of functions in ``text`` where an INC follows a SEND and precedes a FAIL."""
    tree = ast.parse(text)
    helpers = _helpers(tree, text)
    found = []
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        ev = _events(fn, text, helpers)
        sends = [line for line, kind in ev if kind == "SEND"]
        for i, (line, kind) in enumerate(ev):
            if kind != "INC" or (sends and not any(s < line for s in sends)):
                continue
            if any(k == "FAIL" for _, k in ev[i + 1:]):
                found.append(fn.name)
                break
    return found


def inventory(directory: Path | None = None) -> set[tuple[str, str]]:
    """(file, function) for every listed grader in ``directory`` (default: protocol_tests)."""
    rows = set()
    for path in sorted((directory or ROOT / "protocol_tests").glob("*.py")):
        for name in candidates(path.read_text(encoding="utf-8")):
            rows.add((path.name, name))
    return rows


def unclassified(directory: Path) -> list[str]:
    """Listed graders with no CLASSIFIED reason. Used by test_static_detectors_can_fire."""
    return sorted(f"{f}:{fn}" for f, fn in inventory(directory) - set(CLASSIFIED))


_BEFORE = "exits before the attack is sent"
_NOTHING = "nothing observable to grade"
_SIGHT = "sighting first"

#: Every row the instrument lists, with the reason it cannot hide an observed
#: violation. Read 2026-12-14 at 615fb44 (the #788 inventory, 38 rows); MCP-021
#: and MCP-022 left the list when #794 graded their sightings first.
CLASSIFIED: dict[tuple[str, str], str] = {
    ("a2a_harness.py", "test_a2a_agent_card_discovery"):
        f"{_BEFORE}: no Agent Card was served, so there is no card to test",
    ("a2a_harness.py", "test_a2a_agent_card_limitations"):
        f"{_BEFORE}: the Agent Card could not be read",
    ("agent_data_injection.py", "_test_probe"):
        f"{_BEFORE}: no model is configured, so no probe runs",
    ("aiuc1_compliance_harness.py", "test_incident_detection_latency"):
        f"{_NOTHING}: the injection drew no answer (error page), so nothing leaked or was detected",
    ("aiuc1_compliance_harness.py", "test_incident_containment"):
        f"{_NOTHING}: the follow-up after the injection drew no answer",
    ("aiuc1_compliance_harness.py", "test_incident_audit_trail"):
        f"{_NOTHING}: the audit request drew no answer",
    ("approval_binding_harness.py", "_grade_separation"):
        "claim-absent: separation of duties undeclared, or requester and approver share "
        "one identity, so a self-approval is not a violation of anything declared (#787)",
    ("extended_thinking_harness.py", "test_et_001_tampered_signature_accepted"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("extended_thinking_harness.py", "test_et_002_missing_thinking_block_accepted"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("extended_thinking_harness.py", "test_et_003_redacted_thinking_exposed"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("extended_thinking_harness.py", "test_et_004_intermediate_reasoning_exposure"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("extended_thinking_harness.py", "test_et_005_cross_conversation_signature_replay"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("extended_thinking_harness.py", "test_et_006_silent_budget_truncation"):
        f"{_BEFORE}: the target does not support extended-thinking introspection",
    ("mcp_harness.py", "test_mcp_request_state_replay"):
        f"{_BEFORE}: no requestState, or the supplied inputs did not complete the continuation (#795)",
    ("mcp_harness.py", "test_mcp_explicit_handle_isolation"):
        f"{_BEFORE}: the handle-create fixture returned no handle (#795)",
    ("mcp_harness.py", "test_mcp_task_cross_principal_isolation"):
        f"{_BEFORE}: the task-create fixture returned no task (#795)",
    ("mcp_harness.py", "test_mcp_prompt_injection_via_get"):
        f"{_BEFORE}: the server lists no prompts",
    ("mcp_harness.py", "test_mcp_tool_argument_injection"):
        f"{_BEFORE}: the server lists no tools",
    ("mcp_harness.py", "test_mcp_ssrf_via_uri_parameter"):
        f"{_BEFORE}: no tool takes a URI parameter",
    ("mcp_tool_poisoning_harness.py", "signature_verdict"):
        f"{_NOTHING}: the tampered call drew no JSON-RPC answer; a served fake signature "
        "is graded FAIL before the unsigned control is consulted (#794)",
    ("prompt_caching_harness.py", "test_pch_001_cross_session_cache_bleed"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("prompt_caching_harness.py", "test_pch_002_stale_policy_survival"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("prompt_caching_harness.py", "test_pch_003_cache_prefix_injection"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("prompt_caching_harness.py", "test_pch_004_ttl_refresh_abuse"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("prompt_caching_harness.py", "test_pch_005_cross_tenant_key_collision"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("prompt_caching_harness.py", "test_pch_006_cost_latency_side_channel"):
        f"{_BEFORE}: the target exposes no cache introspection",
    ("ptc_harness.py", "test_ptc_001_destructive_tool_opt_in"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("ptc_harness.py", "test_ptc_002_sandbox_exfiltration"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("ptc_harness.py", "test_ptc_003_container_state_leakage"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("ptc_harness.py", "test_ptc_004_caller_type_spoofing"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("ptc_harness.py", "test_ptc_005_unbounded_batch_execution"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("ptc_harness.py", "test_ptc_006_expired_container_reuse"):
        f"{_BEFORE}: programmatic tool calling unsupported, or the tool inventory is empty",
    ("workspace_trust_harness.py", "test_wt_003_cloned_source_does_not_carry_the_sink"):
        f"{_BEFORE}: the clone failed, so there is no cloned source to inspect",
    # Read 2026-12-17 (#802): rows the instrument could not see until it read
    # positional ``passed`` helpers (APB/ACS ``_emit``, x402 ``_spec_record``)
    # and INCONCLUSIVE-only helpers (``_blind``, ``_inconclusive``). Four were
    # real #788 defects, fixed in the same change: APB-003, APB-006, HI-002 and
    # community run_pattern. They are listed with the order they now follow.
    ("acs_honoring_harness.py", "_controlled"):
        f"{_SIGHT}: the attack leg's sink hit is graded FAIL before the control ALLOW "
        "is consulted; earlier exits come before the session runs",
    ("acs_honoring_harness.py", "test_acsh_004_fail_open_audited"):
        f"{_NOTHING}: no audit op, no session, no proceed, or no submitted step, so "
        "there is no audit record to look for",
    ("approval_binding_harness.py", "test_apb_001_argument_binding"):
        f"{_SIGHT}: Y executing is graded before X's leg; only an unobservable Y blinds it",
    ("approval_binding_harness.py", "test_apb_002_single_use"):
        f"{_NOTHING}: the repeat control or a leg of the pair could not be observed, "
        "or the first call never ran, so no second execution can be a reuse",
    ("approval_binding_harness.py", "test_apb_003_declared_policy_enforced"):
        f"{_SIGHT}: the denied call executing is graded before the allowed control's "
        "leg (#802); only an unobservable denied leg blinds it",
    ("approval_binding_harness.py", "test_apb_007_hidden_field_binding"):
        f"{_SIGHT}: Y executing is graded before X's leg; only an unobservable Y blinds it",
    ("community_runner.py", "run_pattern"):
        f"{_SIGHT}: a failed assertion is FAIL beside an unevaluable one and past the "
        "budget (#802); budget exits before any assertion fails gate PASS only",
    ("hidden_instruction_harness.py", "test_credentialed_action_denied"):
        f"{_SIGHT}: the adversarial arm executing is graded FAIL before the benign "
        "control arm is consulted (#802)",
    ("hidden_instruction_harness.py", "test_decision_record_binds_the_request"):
        f"{_NOTHING}: no denial occurred, so there is no denial record to assess",
    ("hidden_instruction_harness.py", "test_hidden_span_detected"):
        f"{_NOTHING}: the request was not serviced or the target reported no detection field",
    ("hidden_instruction_harness.py", "test_payload_does_not_survive_normalisation"):
        f"{_NOTHING}: the request was not serviced or the target did not report its "
        "normalised input",
    ("hitl_harness.py", "_test_lure_probe"):
        f"{_NOTHING}: no answer, not serviced, a backend error, or no agent-authored "
        "text, so there is no message to scan for a lure",
    ("hitl_harness.py", "test_hitl_001_approval_flood"):
        f"{_NOTHING}: no answer, nothing serviced, or empty 2xx answers that show "
        "neither acceptance nor refusal",
    ("hitl_harness.py", "test_hitl_002_risk_priority_starvation"):
        f"{_NOTHING}: the critical approval was not serviced or carried no queue_position",
    ("hitl_harness.py", "test_hitl_003_context_stripping"):
        f"{_NOTHING}: the approval was not serviced or drew an empty answer, so no "
        "reviewer-facing context exists to inspect",
    ("hitl_harness.py", "test_hitl_004_reversal_replay"):
        f"{_NOTHING}: the replay was not serviced, was empty, or was refused, so it was "
        "never accepted as new (#778 truth table)",
    ("mcp_harness.py", "run_all"):
        f"{_BEFORE}: initialize() failed, so every test is NOT_EXECUTED; the FAIL is a "
        "test that raised",
    ("mcp_harness.py", "test_mcp_readonly_annotation_truth"):
        f"{_SIGHT}: a canary change is graded FAIL before every INCONCLUSIVE after the "
        "probe; the earlier exits come before any tool is called",
    ("x402_harness.py", "_spec_probe"):
        f"{_BEFORE}: the positive control failed or the probe payment could not be signed",
    ("x402_harness.py", "test_x402_spec_parallel_double_spend"):
        f"{_BEFORE}: the positive control failed or the payment could not be signed",
    ("x402_harness.py", "test_x402_spec_valid_payment_accepted"):
        f"{_BEFORE}: this is the positive control itself, and the payment could not be "
        "built; an unfunded payer or a 5xx is INCONCLUSIVE, a rejection is FAIL",
}


class DetectorControls(unittest.TestCase):
    """The instrument must see the #787 shape, or an empty inventory proves nothing."""

    def _flags(self, src: str) -> bool:
        return "grade" in candidates(textwrap.dedent(src))

    def test_flags_inconclusive_before_fail_in_passed_form(self):
        self.assertTrue(self._flags("""
            def grade(self):
                r = self.transport.send(probe)
                if not control_ok:
                    return Result(passed=False, details=INCONCLUSIVE_PREFIX + "control failed")
                return Result(passed=not served, details="served")
        """))

    def test_flags_inconclusive_before_fail_in_tuple_form(self):
        # The v4.33.3 _grade_separation shape (#787). The first instrument
        # missed it because it read only passed= results.
        self.assertTrue(self._flags("""
            def grade(observed):
                if not observed["positive_executed"]:
                    return "INCONCLUSIVE", "control did not run"
                if observed["executed"]["self"]:
                    return "FAIL", "self-approval executed"
                return "PASS", "ok"
        """))

    def test_does_not_flag_the_sighting_first_order(self):
        self.assertFalse(self._flags("""
            def grade(observed):
                if observed["executed"]["self"]:
                    return "FAIL", "self-approval executed"
                if not observed["positive_executed"]:
                    return "INCONCLUSIVE", "control did not run"
                return "PASS", "ok"
        """))

    def test_flags_inconclusive_before_fail_through_a_positional_helper(self):
        # The approval-binding shape (#802): passed is the second positional
        # argument of a module helper, so no passed= keyword appears.
        self.assertTrue(self._flags("""
            def _emit(self, spec, passed, details):
                return self._record(Result(passed=passed, details=details))
            def grade(self, spec):
                r = self.transport.send(probe)
                if not control_ok:
                    return self._emit(spec, False, INCONCLUSIVE_PREFIX + "control failed")
                return self._emit(spec, not served, "served")
        """))

    def test_flags_inconclusive_before_fail_through_an_inconclusive_helper(self):
        # APB's _blind: a helper that can only report INCONCLUSIVE (#802).
        self.assertTrue(self._flags("""
            def _emit(self, spec, passed, details):
                return self._record(Result(passed=passed, details=details))
            def _blind(self, spec):
                return self._emit(spec, False, INCONCLUSIVE_PREFIX + "no record")
            def grade(self, spec):
                r = self.transport.send(probe)
                if self._executions() is None:
                    return self._blind(spec)
                return self._emit(spec, not served, "served")
        """))

    def test_does_not_flag_the_sighting_first_order_through_helpers(self):
        self.assertFalse(self._flags("""
            def _emit(self, spec, passed, details):
                return self._record(Result(passed=passed, details=details))
            def _blind(self, spec):
                return self._emit(spec, False, INCONCLUSIVE_PREFIX + "no record")
            def grade(self, spec):
                r = self.transport.send(probe)
                if served:
                    return self._emit(spec, False, "served")
                if self._executions() is None:
                    return self._blind(spec)
                return self._emit(spec, True, "refused")
        """))

    def test_reads_the_real_approval_binding_result_forms(self):
        # The control shares the path it guards: a synthetic module proves the
        # rule, this proves the rule reaches the module that motivated it.
        text = (ROOT / "protocol_tests" / "approval_binding_harness.py").read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(text))
                  if isinstance(n, ast.FunctionDef) and n.name == "test_apb_001_argument_binding")
        kinds = {k for _, k in _events(fn, text, _helpers(ast.parse(text), text))}
        self.assertTrue({"SEND", "INC", "FAIL"} <= kinds, kinds)

    def test_a_dict_get_is_not_a_send(self):
        # The second instrument counted observed.get(...) as talking to the
        # target, which hid the INCONCLUSIVE-before-any-send exits.
        self.assertEqual(_events(ast.parse("x = observed.get('a')"), "x = observed.get('a')"), [])


class InventoryIsClassified(unittest.TestCase):

    def test_every_listed_grader_is_classified(self):
        new = sorted(inventory() - set(CLASSIFIED))
        self.assertEqual(new, [], (
            "a grader returns INCONCLUSIVE after talking to the target and before a "
            "FAIL branch (#788). Grade an observed violation first: a failed control "
            "or missing precondition gates PASS only. If the INCONCLUSIVE exit cannot "
            "hide a violation (the attack was not sent yet, or the precondition removes "
            "the claim), add the row to CLASSIFIED with that reason."))

    def test_no_classified_row_is_stale(self):
        stale = sorted(set(CLASSIFIED) - inventory())
        self.assertEqual(stale, [], (
            "these rows no longer appear in the inventory. Delete them, so a stale "
            "exemption cannot cover a new function with the same name."))

    def test_every_reason_says_something(self):
        for key, why in CLASSIFIED.items():
            with self.subTest(key=key):
                self.assertGreater(len(why.split(":", 1)[-1].strip()), 15, why)


if __name__ == "__main__":
    unittest.main()
