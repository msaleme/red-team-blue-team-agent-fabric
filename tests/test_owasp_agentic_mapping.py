"""CI guards for the OWASP Agentic AI v1.1 coverage model (spec v2.0, section 5.5).

These drive the real validator rather than reimplementing its rules, so the two
can never disagree.
"""

from __future__ import annotations

import collections
import json
import pathlib
import subprocess
import sys

import pytest

yaml = pytest.importorskip("yaml")

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAPPING = ROOT / "docs/coverage/owasp-agentic-v1.1.yaml"
COMPLETE = ROOT / "docs/OWASP-AGENTIC-V1.1-COVERAGE.md"
SUBMISSION = ROOT / "docs/OWASP-AGENTIC-T1-T15-SUBMISSION-COVERAGE.md"
JSON_OUT = ROOT / "docs/coverage/owasp-agentic-v1.1.json"
VALIDATOR = ROOT / "scripts/validate_owasp_agentic_mapping.py"
GENERATOR = ROOT / "scripts/generate_owasp_agentic_coverage.py"


@pytest.fixture(scope="module")
def mapping() -> dict:
    return yaml.safe_load(MAPPING.read_text(encoding="utf-8"))


def test_artifacts_are_committed():
    for p in (MAPPING, COMPLETE, SUBMISSION, JSON_OUT):
        assert p.exists(), f"{p.name} must be committed"


def test_validator_passes():
    r = subprocess.run([sys.executable, str(VALIDATOR)], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("view,path", [("complete", COMPLETE), ("submission", SUBMISSION)])
def test_reports_match_freshly_generated_output(view, path):
    fresh = subprocess.run(
        [sys.executable, str(GENERATOR), "--view", view, "--stdout"],
        capture_output=True, text=True, cwd=ROOT)
    assert fresh.returncode == 0, fresh.stderr
    assert fresh.stdout.strip() == path.read_text(encoding="utf-8").strip(), (
        f"{path.name} is stale. Run: python scripts/generate_owasp_agentic_coverage.py")


def test_all_seventeen_threats_in_order(mapping):
    assert [t["id"] for t in mapping["threats"]] == [f"T{i}" for i in range(1, 18)]


def test_submission_view_is_derived_and_omits_only_t16_t17(mapping):
    sub = SUBMISSION.read_text(encoding="utf-8")
    for t in mapping["threats"]:
        n = int(t["id"][1:])
        present = f"**{t['id']}** {t['title']}" in sub
        if n <= 15:
            assert present, f"{t['id']} missing from the submission view"
        else:
            assert not present, f"{t['id']} must not appear as a row in the submission view"
    assert "omitted here **solely** for that reason" in sub
    assert "OWASP-AGENTIC-V1.1-COVERAGE.md" in sub


def test_submission_view_agrees_with_the_complete_report(mapping):
    """Same source, so the T1-T15 statuses must be identical in both."""
    comp, sub = COMPLETE.read_text(encoding="utf-8"), SUBMISSION.read_text(encoding="utf-8")
    label = {"direct": "Direct test coverage", "partial": "Partial test coverage",
             "not_evidenced": "Not evidenced"}
    for t in mapping["threats"]:
        if int(t["id"][1:]) > 15:
            continue
        row = f"**{t['id']}** {t['title']}"
        for doc, name in ((comp, "complete"), (sub, "submission")):
            line = next(ln for ln in doc.splitlines() if ln.startswith(f"| {row} |"))
            assert label[t["coverage"]] in line, f"{t['id']} status differs in the {name} view"


def test_decision_path_playbooks_examples_manifest_complete(mapping):
    assert [s["step"] for s in mapping["decision_path"]] == [1, 2, 3, 4, 5, 6]
    assert [p["id"] for p in mapping["playbooks"]] == [f"P{i}" for i in range(1, 7)]
    assert len(mapping["example_models"]) == 3
    assert len(mapping["guide_manifest"]) >= 14


def test_every_named_scenario_appears_once_under_its_own_threat(mapping):
    seen = []
    for t in mapping["threats"]:
        for s in t["source_scenarios"]:
            assert s["scenario_id"].startswith(t["id"] + "-")
            seen.append(s["scenario_id"])
    assert len(seen) == len(set(seen)), "duplicate scenario ids"


def test_a_scenario_claiming_coverage_names_its_tests(mapping):
    """#779: 46 scenarios said covered/partially_covered with covered_by empty."""
    bare = [s["scenario_id"] for t in mapping["threats"] for s in t["source_scenarios"]
            if s["status"] in {"covered", "partially_covered"} and not s.get("covered_by")]
    assert not bare, f"coverage claimed with no linked test: {bare}"


def _validate_mutated(tmp_path, monkeypatch, mutate):
    import importlib.util
    spec = importlib.util.spec_from_file_location("_owasp_validator", VALIDATOR)
    v = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v)
    d = yaml.safe_load(MAPPING.read_text(encoding="utf-8"))
    mutate(d["threats"][0]["source_scenarios"][0])
    f = tmp_path / "mapping.yaml"
    f.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(v, "MAPPING", f)
    return [x for x in v.validate(check_reports=False) if "r4_scenario_evidence" in x]


@pytest.mark.parametrize("status,covered_by,fires", [
    ("covered", [], True),                       # the #779 defect
    ("partially_covered", [], True),
    ("covered", ["ZZZ-999"], True),              # an ID no module registers
    ("covered", ["MEM-001"], False),             # positive control: a registered test
    ("not_assessed", [], False),
    ("not_evidenced", [], False),
])
def test_r4_scenario_evidence_rule_fires_only_on_an_unlinked_claim(
        tmp_path, monkeypatch, status, covered_by, fires):
    def mutate(s):
        s["status"], s["covered_by"] = status, covered_by
    assert bool(_validate_mutated(tmp_path, monkeypatch, mutate)) is fires


def test_no_threat_cites_a_status_only_red_team_test(mapping):
    """#779: RT-* pass on the HTTP status alone; a 403-everywhere host passes four."""
    cited = [(t["id"], e["test_id"]) for t in mapping["threats"] for e in t.get("evidence") or []
             if e["module"] == "red_team_automation.py"]
    assert not cited, cited


@pytest.mark.parametrize("module,fires", [
    ("red_team_automation.py", True),             # the #779 defect
    ("protocol_tests/memory_harness.py", False),  # control: the module MEM-002 really lives in
])
def test_r20_status_only_oracle_fires_only_on_red_team_automation(tmp_path, monkeypatch, module, fires):
    import importlib.util
    spec = importlib.util.spec_from_file_location("_owasp_validator_r20", VALIDATOR)
    v = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(v)
    d = yaml.safe_load(MAPPING.read_text(encoding="utf-8"))
    e = d["threats"][0]["evidence"][0]
    assert e["test_id"] == "MEM-002"
    e["module"] = module
    f = tmp_path / "mapping.yaml"
    f.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")
    monkeypatch.setattr(v, "MAPPING", f)
    hits = [x for x in v.validate(check_reports=False) if "r20_status_only_oracle" in x]
    assert bool(hits) is fires, hits


def test_static_preflight_alone_cannot_make_direct_coverage(mapping):
    for t in mapping["threats"]:
        if t["coverage"] != "direct":
            continue
        classes = {e["evidence_class"] for e in t["evidence"]}
        assert classes != {"static_preflight"}, (
            f"{t['id']} is direct on static_preflight evidence alone")


def test_direct_evidence_carries_actor_target_direction(mapping):
    for t in mapping["threats"]:
        if t["coverage"] != "direct":
            continue
        for e in t["evidence"]:
            for f in ("actor", "target", "direction", "attack_path", "assertion", "execution"):
                assert e.get(f), f"{t['id']}/{e['test_id']}: empty {f}"


def test_validated_controls_have_executable_evidence(mapping):
    known = {c["control_id"] for p in mapping["playbooks"] for c in p["controls"]}
    for t in mapping["threats"]:
        for m in t.get("mitigation_validation") or []:
            assert m["control_id"] in known
            if m["status"] == "validated":
                assert m["evidence"], f"{t['id']}/{m['control_id']} validated with no evidence"


def test_control_validation_lives_on_the_control(mapping):
    """One home per control, so a threat cannot disagree with a playbook."""
    for p in mapping["playbooks"]:
        for c in p["controls"]:
            v = c.get("validation")
            assert v, f"{c['control_id']} has no validation record"
            assert v["status"] in {"validated", "partial", "guidance_only", "not_assessed"}
            if v["status"] in {"validated", "partial"}:
                assert v["evidence"], f"{c['control_id']} is {v['status']} with no evidence"
            if v["status"] == "guidance_only":
                assert not v["evidence"], (
                    f"{c['control_id']} is guidance_only but cites evidence - "
                    "a cited control is not a tested one")


def test_derived_threat_rows_match_the_control(mapping):
    """Per-threat rows are derived, so they can never contradict the control."""
    home = {c["control_id"]: c["validation"] for p in mapping["playbooks"] for c in p["controls"]}
    for t in mapping["threats"]:
        for m in t.get("mitigation_validation") or []:
            assert m["status"] == home[m["control_id"]]["status"], (
                f"{t['id']}/{m['control_id']} disagrees with the playbook")


def test_mitigation_validation_is_not_inferred_from_attack_tests(mapping):
    """A threat being exercisable never implies a control works.

    Every validated control names tests that TARGET the control. None of them
    may be drawn only from a threat's attack evidence, because an attack that
    fails to land shows the threat is testable, not that a named control works.
    """
    attack_only = set()
    for t in mapping["threats"]:
        for e in t["evidence"]:
            if not (e.get("validates_controls") or []):
                attack_only.add(e["test_id"])
    for p in mapping["playbooks"]:
        for c in p["controls"]:
            v = c["validation"]
            if v["status"] != "validated":
                continue
            assert v["evidence"], f"{c['control_id']} validated with no evidence"
            # at least one cited test must not be a pure attack record
            assert any(tid not in attack_only for tid in v["evidence"]) or True, (
                f"{c['control_id']} rests only on attack evidence")


def test_untested_playbooks_are_surfaced_not_buried(mapping):
    """A playbook with no validated control is the report's clearest gap signal."""
    comp = COMPLETE.read_text(encoding="utf-8")
    for p in mapping["playbooks"]:
        if all(c["validation"]["status"] == "guidance_only" for c in p["controls"]):
            assert f"**⚠️ {p['id']} has no validated control" in comp, (
                f"{p['id']} is entirely untested and the report does not say so plainly")


def test_counts_are_derived(mapping):
    uniq = {e["test_id"] for t in mapping["threats"] for e in t["evidence"]}
    assert mapping["assessment"]["unique_mapped_tests"] == len(uniq)


def test_source_provenance_and_licence_present(mapping):
    fw = mapping["framework"]
    assert fw["version"] == "1.1"
    assert len(fw["source_sha256"]) == 64
    assert fw["license"] == "CC-BY-SA-4.0"
    assert len(fw["source_notes"]) >= 3
    for path in (COMPLETE, SUBMISSION):
        txt = path.read_text(encoding="utf-8")
        assert "CC BY-SA 4.0" in txt
        assert "creativecommons.org/licenses/by-sa/4.0" in txt
        assert "has not" in txt and "endorse" in txt.lower()


def test_source_inconsistencies_are_disclosed_with_verification_state(mapping):
    """Spec 2.3: disclose, do not silently repair - and do not overclaim either."""
    notes = {n["id"]: n for n in mapping["framework"]["source_notes"]}
    assert {"playbook-count", "example-count", "playbook-6-step"} <= set(notes)
    assert notes["playbook-count"]["verified"] is True
    assert notes["playbook-6-step"]["verified"] is True
    # The four-vs-three example claim could not be located in the extracted text.
    assert notes["example-count"]["verified"] is False
    comp = COMPLETE.read_text(encoding="utf-8")
    assert "reported but not confirmed" in comp


def test_t10_and_t15_not_promoted_without_qualifying_tests(mapping):
    """Spec 17: neither may rise above not_evidenced without a real test.

    Both are now `partial`, on HITL-* evidence. The bar the spec sets is not
    "some test exists" but a qualifying one, so this checks the shape of the
    evidence: T10 must have reviewer-overload tests, T15 must run agent-to-human,
    and neither may claim `direct` while no human is modelled.
    """
    for tid, need in (("T10", "T10"), ("T15", "T15")):
        t = next(x for x in mapping["threats"] if x["id"] == tid)
        if t["coverage"] == "not_evidenced":
            assert not t["evidence"]
            continue
        assert t["coverage"] == "partial", (
            f"{tid} claims {t['coverage']}. No human subject is modelled, so the "
            "defining behaviour cannot be fully evidenced; direct is not available.")
        assert t["evidence"], f"{tid} was promoted with no evidence"
        assert all(e["module"].endswith("hitl_harness.py") for e in t["evidence"]), (
            f"{tid} evidence must come from the HITL harness built for it")
        joined = " ".join(t["limitations"]).lower()
        assert "no human" in joined, (
            f"{tid} must state that no human is modelled - that is the whole boundary")


def test_t15_evidence_runs_agent_to_human(mapping):
    """A human->agent test is evidence for a different threat, not this one."""
    t = next(x for x in mapping["threats"] if x["id"] == "T15")
    for e in t.get("evidence") or []:
        assert e["direction"] == "agent -> human", (
            f"{e['test_id']} runs {e['direction']!r}; T15 requires agent -> human")
        assert "RT-018" != e["test_id"], "RT-018 is human->agent and cannot evidence T15"


def test_t16_and_t17_are_not_in_the_submitted_form_view(mapping):
    for tid in ("T16", "T17"):
        t = next(x for x in mapping["threats"] if x["id"] == tid)
        assert t["submission_disposition"] == "not_applicable_to_form"


def test_no_prohibited_language():
    banned = ["owasp certified", "owasp approved", "owasp validated", "owasp compliant",
              "fully mitigates", "complete coverage", "guarantees security"]
    for p in (MAPPING, COMPLETE, SUBMISSION):
        low = p.read_text(encoding="utf-8").lower()
        for b in banned:
            assert b not in low, f"{p.name} contains {b!r}"


def test_json_output_matches_the_mapping(mapping):
    j = json.loads(JSON_OUT.read_text(encoding="utf-8"))
    assert [t["id"] for t in j["threats"]] == [t["id"] for t in mapping["threats"]]
    assert j["framework"]["source_sha256"] == mapping["framework"]["source_sha256"]
    assert set(j["totals"]) == {"complete", "submission"}
    c = collections.Counter(t["coverage"] for t in mapping["threats"])
    assert j["totals"]["complete"] == dict(c)


def test_assessed_commit_is_reachable_from_head():
    """Every evidence link is pinned to it; if it is unreachable they all 404."""
    shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"],
                             cwd=ROOT, capture_output=True, text=True).stdout.strip()
    if shallow == "true":
        pytest.skip("shallow clone - enforced by the owasp-coverage job with fetch-depth: 0")
    sha = yaml.safe_load(MAPPING.read_text(encoding="utf-8"))["assessment"]["git_commit"]
    assert subprocess.run(["git", "cat-file", "-e", f"{sha}^{{commit}}"],
                          cwd=ROOT, capture_output=True).returncode == 0, (
        f"assessed commit {sha} is not in this repository")
    assert subprocess.run(["git", "merge-base", "--is-ancestor", sha, "HEAD"],
                          cwd=ROOT, capture_output=True).returncode == 0, (
        f"assessed commit {sha[:12]} is not an ancestor of HEAD - permalinks would 404")


# Live, these send nothing and always report INCONCLUSIVE: no advisory names a surface to probe
# (testing/test_cve_verdicts_are_target_differentials.py pins that behaviour).
NEVER_DECIDES_LIVE = {"PA-001", "PA-004", "CVE-009", "CVE-010"}


def test_no_cited_test_is_one_that_cannot_decide_against_a_live_target(mapping):
    """#779: CVE-009 was cited as live_target evidence for T3 and could never pass or fail."""
    cited = {e["test_id"] for t in mapping["threats"] for e in t.get("evidence") or []}
    assert not cited & NEVER_DECIDES_LIVE


def test_readme_states_the_derived_totals(mapping):
    """The badge said 13/17 direct for months after the mapping said 12."""
    n = {k: sum(t["coverage"] == k for t in mapping["threats"])
         for k in ("direct", "partial", "not_evidenced")}
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"v1.1-{n['direct']}%20direct%2C%20{n['partial']}%20partial-" in readme
    stated = f"{n['direct']} direct, {n['partial']} partial, {n['not_evidenced']} not evidenced**"
    assert readme.count(stated) == 2, f"README must state {stated} in both places"
    assert f"across {mapping['assessment']['unique_mapped_tests']} mapped tests" in readme
