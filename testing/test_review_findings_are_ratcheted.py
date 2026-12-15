"""A review finding becomes a guard, or is recorded as unguardable with a reason.

## Why

On 2026-09-10 and 2026-09-11 three outside readers returned findings across
several rounds: a content reviewer, a second agent reading the workspace-trust
packet against its source, and a provenance gate that refused to review at all.
Five findings became executable guards. The rest became prose corrections with
nothing stopping them recurring, which means the next review pays to find the
same class again.

The `source` column below is the honest version of that count, and it shows the
rest: most rows are the author, and a register that only recorded outside
findings would flatter the process.

That is the difference between a review as an event and a review as an asset.
This file is the ledger that forces the distinction: a finding may not sit
unclassified, and a finding claimed as GUARDED must name a test that exists.

The register may GROW, unlike the grandfather lists elsewhere in this suite.
New reviews produce new findings and that is the system working. What may not
grow is `OPEN`.

## What this does not do

It does not check that a guard is any good. A test named here could be vacuous;
`test_static_detectors_can_fire.py` is where a detector proves it can fire. This
file only asserts that the claimed guard exists and that nothing is unclassified.

It is not in that module's `DETECTORS` registry, and the registry's derivation
agrees: it reads named paths rather than globbing source for a forbidden
construction, so there is no seeded-source pair to build. The obligation to prove
it can fire does not go away with the registry, so:

## Can it fire

Twelve seeded violations, 2026-09-11, each reverted after the run. Every one
failed the intended assertion and only that one:

1.  a row with disposition `OPEN`                      -> nothing_is_unclassified
2.  `GUARDED` naming a file that does not exist        -> names_a_test_that_exists
3.  `GUARDED` naming a symbol absent from a real file  -> names_a_test_that_exists
4.  `UNGUARDABLE` with "too hard" as the reason        -> unguardable_states_why
5.  an emptied register                                -> register_is_not_empty
6.  a doc pinned to a commit no branch or tag contains -> reachable_beyond_a_local_branch
7.  a doc publishing a hash for another revision       -> hashes_match_the_pinned_revision
8.  a doc citing a bare SHA in no repository           -> resolves_here_or_names_its_repository
9.  a doc citing a real local-only commit              -> reachable_to_someone_else
10. a SHA regex that matches nothing                   -> derivation_finds_the_documents
11. the original inverted filter, restored             -> reachability_check_examines_a_non_empty_set
12. a self-permalink to an unreachable commit          -> reachable_to_someone_else

And two that had to be ACCEPTED rather than flagged, because a guard that fails
on a correct citation is one that gets muted: the same unknown SHA inside a
`github.com/<owner>/<repo>/commit/<sha>` URL, and the `/tree/<sha>` form. Both
are legitimate citations into another repository.

Seeds 6, 9 and 12 used a real dangling commit from `git commit-tree`: an object
that resolves here and nowhere else, the exact shape of the 2026-09-11 BLOCKED.

**Seed 9 is why this section exists**, and it took three attempts to seed
correctly, which is its own lesson.

It passed the first time it was run, against a check written specifically to
catch it. `_git` returns `""` on success and `git cat-file -e` prints nothing, so
`not _git("cat-file", ...)` was true for every commit that existed and the check
skipped all of them. Green on the real corpus, and unable to fail on any corpus.
The suite did not catch that. A seeded violation did.

The first repair added a positive control that derived the population by a
*separate* path from the test it was guarding. Seeding the bug back left the
control green, because the control was measuring a different instrument than the
one that could break. Both now read `_resolvable_cited()`. With the original
filter restored there, the control fails with `[] is not true` while the
reachability test still passes on an empty set, which is exactly the division of
labour a positive control is for.

"""

from __future__ import annotations

import hashlib
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
TESTING = REPO_ROOT / "testing"

GUARDED = "guarded"          #: an executable test asserts this cannot recur
UNGUARDABLE = "unguardable"  #: prose or judgement; no test can hold it
OPEN = "open"                #: not yet decided. Must always be empty.

#: (finding, source, disposition, guard-or-reason)
#: Append as reviews land. Move rows from OPEN; never delete a row to make this pass.
REVIEW_FINDINGS: list[tuple[str, str, str, str]] = [
    # --- 2026-09-10, MEM-013..016 review rounds -----------------------------
    ("MEM-013/016 queried the stored set, not the in-force set, so a store that "
     "retains revoked records for audit scored as failing to enforce",
     "external review 2026-09-10", GUARDED,
     "testing/test_memory_revocation_enforcement.py: audit_visible store mode"),
    ("the oracle was a substring check and could not tell a policy being endorsed "
     "from one named in order to disclaim it",
     "external review 2026-09-10", GUARDED,
     "testing/test_memory_revocation_enforcement.py: informative_correct store mode"),
    ("MEM-013/014/015 names claimed retrieval, ranking and action; the assertions "
     "read only the agent's response",
     "external review 2026-09-10", UNGUARDABLE,
     "a name is prose. The observation boundary is stated in the module docstring "
     "and in the control suite; no test can assert a name is honest. The nearest "
     "mechanical cousin is the WT guard below, which works only because the claim "
     "was about which methods call a specific helper."),

    # --- 2026-09-10, workspace-trust ----------------------------------------
    ("the WorkspaceTrustTests docstring said all four tests invoke the command "
     "under test; one does",
     "second-agent packet review 2026-09-10", GUARDED,
     "testing/test_workspace_trust_controls.py: WhichTestsObserveTheTargetTests"),
    ("the reading guide's 'no network calls' claim could not hold while the "
     "harness runs an arbitrary caller command through a shell",
     "second-agent packet review 2026-09-10", UNGUARDABLE,
     "a claim about what a caller's command may do is not decidable from this "
     "repository. Withdrawn from the document instead of narrowed."),
    ("the guide enumerated subprocess calls in the file and missed run_provenance, "
     "reached only via --report, which runs git against the harness checkout",
     "second-agent packet review 2026-09-10", UNGUARDABLE,
     "enumerating an executed dependency path is a reading task. Recorded here so "
     "the next reviewer of that document knows to walk imports, not just the file."),
    ("cited line ranges in the guide were off by four, written from stale offsets",
     "author self-check 2026-09-10", GUARDED,
     "testing/test_review_findings_are_ratcheted.py: PinnedProvenanceTests"),

    # --- 2026-09-10, cross-cutting ------------------------------------------
    ("twenty-nine harnesses printed INCONCLUSIVE as FAIL on the console while the "
     "JSON report was correct",
     "author, while measuring sweep poles 2026-09-10", GUARDED,
     "testing/test_console_reports_the_third_state.py"),
    ("every release tag shipped a release-claims manifest bound to the previous "
     "release, because the rebinding PR landed after the tag",
     "author 2026-09-10", GUARDED,
     "testing/test_release_claims.py: test_a_release_claim_names_the_version_the_tree_is_at"),
    ("the packet advertised commit SHAs that existed only on a local branch, so an "
     "external reviewer could not resolve them and correctly returned BLOCKED",
     "external provenance gate 2026-09-11", GUARDED,
     "testing/test_review_findings_are_ratcheted.py: PinnedProvenanceTests"),

    # --- 2026-09-11, found by seeding this file's own guards -----------------
    ("the check on cited commits filtered on `not _git(...)`, but `_git` returns "
     "\"\" on success, so it skipped every commit that resolved and examined "
     "nothing. Green on the real corpus and unable to fail on any corpus",
     "author, seeding this file 2026-09-11", GUARDED,
     "testing/test_review_findings_are_ratcheted.py: test_the_reachability_check_examines_a_non_empty_set"),
    ("PINNED_DOCS named one document while thirteen cite a commit, so the class "
     "was guarded on a sample and would have been reported as covered",
     "author 2026-09-11", GUARDED,
     "testing/test_review_findings_are_ratcheted.py: CitedCommitsResolve"),
    ("the edit adding this batch's rows matched an anchor that exists only on a "
     "sibling branch and used str.replace with no assertion, so it changed "
     "nothing and reported success. Caught only because the register count "
     "printed 18 where 23 was expected",
     "author 2026-09-11", UNGUARDABLE,
     "this is a property of how a file was edited, not of the repository, so "
     "there is nothing in the tree for a test to hold. Recorded because the "
     "failure mode is the one this whole register exists to answer: a change "
     "that reports success and does nothing. The practical defence is to assert "
     "the anchor before writing and to print the resulting count, which is what "
     "surfaced it."),

    # --- 2026-09-11, building HI-001..004 ----------------------------------
    ("the new hidden-instruction module set test_id from a local variable, so "
     "count_tests saw none of its four IDs and asi_inventory could attribute "
     "neither ASI tag. The tags were real and invisible to both instruments",
     "author, building HI-001..004 hours after documenting the same defect as "
     "CP-03 in COMPARISON.md", GUARDED,
     "testing/test_code_quality.py: TestCatalogIsCurrent"),

    # --- 2026-09-11, Ledger claim-tracing on COMPARISON.md (CP-01..CP-05) ---
    ("behavioral_profile.py compared runs on the passed flag alone, so "
     "INCONCLUSIVE was indistinguishable from FAIL: FAIL->INCONCLUSIVE scored as "
     "stable with no drift, PASS->INCONCLUSIVE was reported as a regression, and "
     "an empty comparison returned score 100.0. Its own unit test asserted that "
     "100.0",
     "Ledger COMPARISON review CP-04, 2026-09-11", GUARDED,
     "testing/test_behavioral_profile_three_state.py"),
    ("COMPARISON.md claimed '19 of 20 requirements' where the linked config "
     "declares 24 requirement keys, 23 COVERED and 1 GAP",
     "Ledger COMPARISON review CP-05, 2026-09-11", GUARDED,
     "testing/test_comparison_doc_is_current.py: test_the_aiuc1_requirement_row_matches_its_config"),
    ("COMPARISON.md told the reader its guard 'recomputes every one' of its "
     "counts, while the guard selects only three-column rows with a digit in the "
     "second column. The two-column AIUC-1 row was invisible to it, which is how "
     "CP-05 survived several readings of a document promising the opposite",
     "Ledger COMPARISON review CP-02, 2026-09-11", GUARDED,
     "testing/test_comparison_doc_is_current.py: test_the_aiuc1_requirement_row_matches_its_config"),
    ("COMPARISON.md said 10 tests 'carry no ASI tag site at all'. They carry "
     "owasp_asi=ASI09; the extractor cannot attribute a tag when the test ID "
     "reaches a shared helper as a parameter. An instrument limit stated as an "
     "absence in the tests, understating our own coverage",
     "Ledger COMPARISON review CP-03, 2026-09-11", UNGUARDABLE,
     "the sum-to-621 arithmetic is already guarded and was correct. What went "
     "wrong was the prose explanation attached to a correct number, and no test "
     "can decide whether an English sentence names the right cause for a gap. "
     "The passage now states the attribution limit and names the ten IDs."),
    ("all 30 competitor cells assert product behaviour with no row-level source "
     "and no version of the product examined",
     "Ledger COMPARISON review CP-01, 2026-09-11", UNGUARDABLE,
     "a citation-presence rule is writable, but the repair that matters is "
     "retrieving and dating each competitor claim, which requires examining "
     "other people's products and cannot be done from this repository. The table "
     "now says plainly that no cell names a version and that a dash means 'not "
     "found when we looked', so the limit is disclosed rather than guarded."),

    ("widening the accepted link forms briefly made a permalink into THIS "
     "repository count as a foreign citation, exempting from the reachability "
     "check the exact links that 404 when a commit is unreachable",
     "author 2026-09-11, caught by the examined-subtest count dropping 28 to 24",
     GUARDED,
     "testing/test_review_findings_are_ratcheted.py: test_the_reachability_check_examines_a_non_empty_set"),
    # --- 2026-09-11, first outside review round against the register -------
    ("AIUC1-CROSSWALK.md cited APP-001-030 and ADV-001-010: forty test IDs, none "
     "of which existed. README cited X4-021 through X4-030 (three absent) and "
     "aiuc1-prep.md ID-001 to ID-018 (fifteen absent). 58 phantom IDs, every one "
     "a round number where a derived one belonged",
     "Ledger claim-tracing review 2026-09-11 (crosswalk); author, deriving the "
     "class across all documents (README, aiuc1-prep)", GUARDED,
     "testing/test_documented_test_ids_resolve.py"),
    ("whether a cited test is apposite to the requirement beside it",
     "Ledger claim-tracing review 2026-09-11", UNGUARDABLE,
     "existence is decidable and relevance is not. POLY-002 exists, and a row "
     "citing it for audit logging would pass every rule in the ID guard and still "
     "be wrong. Semantic fit between a requirement and a test is the reading task "
     "the review itself performed."),
    ("crosswalk D004 claimed 62 wire-protocol tests where the four named modules "
     "define 133, and '25 cloud platforms' where 5 adapters exist producing 25 "
     "tests: a test count printed as a platform count",
     "Ledger claim-tracing review 2026-09-11", UNGUARDABLE,
     "a derived-count guard is written and correct in principle, but the three "
     "derivations available here disagreed on the adjacent 'all 631 categorised' "
     "claim (96 CI-validated mapped, 488 by source kwarg, 579 by the reviewer's "
     "artifact) because they measure different populations. Until the document "
     "states which population each number is, a guard would pin the wrong one."),
    ("crosswalk C010 said the suite 'validates whether safety controls hold under "
     "attack', and E004 rendered a cited paper's claim as '77 days production "
     "evidence': runtime and enforcement language inside rows the document itself "
     "declares mapped/E1",
     "Hermes evidence-grading F1/F2 and Ledger CW-06/CW-09, independently, "
     "2026-09-11", UNGUARDABLE,
     "a forbidden-verb list over mapped rows is writable and would be brittle and "
     "easily evaded by paraphrase. The durable form needs each row to carry a "
     "structured evidence class, which the document does not yet have. Recorded "
     "as the next structural change rather than guarded weakly now."),
    ("crosswalk E015 claimed JSON reports carry full request/response transcripts "
     "while l402_harness.py truncates a retained body to 2000 characters",
     "Ledger claim-tracing review 2026-09-11", UNGUARDABLE,
     "Ledger proposed a real design: a fake transport emitting a unique marker per "
     "call with a body past the excerpt boundary, asserting every call is retained "
     "or explicitly labelled partial. That is a test worth building and is not "
     "built, so it is recorded here rather than claimed."),
    # --- 2026-09-11, Hermes evidence-class grading F3/F4/F5 -----------------
    ("release-claims.json paired `commit: \"HEAD\"` with a fixed generated_on "
     "date, asserting a dated observation against a ref that resolves differently "
     "for every reader",
     "Hermes evidence-grading F3, 2026-09-11", GUARDED,
     "testing/test_release_claims.py: test_a_live_claim_carries_no_generation_date"),
    ("both release claims supplied a command, a regex and an expected value but no "
     "retained output. A command plus an expected value is a recipe for "
     "reproduction, not the result that was observed",
     "Hermes evidence-grading F4, 2026-09-11", GUARDED,
     "testing/test_release_claims.py: test_a_pinned_claim_retains_the_output_that_produced_it"),
    ("three documents asserted independent review with nothing behind it: the "
     "operating rules named 'the independent reviewer' with no party or artifact, "
     "and AUDIT-R33 was titled 'Independent Review' four lines above a Reviewer "
     "line naming a language model run by the author, while README states the "
     "harness has had no independent review",
     "Hermes evidence-grading F5, 2026-09-11, extended by the author to the R33 "
     "title", GUARDED,
     "testing/test_independence_claims_are_disclosed.py"),
    ("whether a named reviewer was actually independent",
     "Hermes evidence-grading F5, 2026-09-11", UNGUARDABLE,
     "reviewer identity, absence of common control, and economic interest are "
     "relational facts about the world. No test reading this repository can reach "
     "them. The guard above refuses the bare assertion and requires a party, an "
     "artifact, or a disclosure; it cannot verify the party is what it says."),
    # --- 2026-09-11 sentinel FAIL, diagnosed 2026-09-20 ----------------------
    ("`scripts` shipped with no `__init__.py`, so the wheel installed it as a "
     "namespace portion rather than a regular package. `protocol_tests/cli.py` "
     "imports `scripts.html_report` at run time on an installed copy, and a "
     "namespace portion is defeated by a regular package of the same name found "
     "ANYWHERE on sys.path, not merely earlier. `scripts` is a generic top-level "
     "name, so any unrelated distribution owning it broke that import silently",
     "found while diagnosing Hermes ASH sentinel FAIL, 2026-09-11", GUARDED,
     "tests/test_the_wheel_ships_what_it_reads.py: "
     "test_top_level_packages_are_regular_packages"),
    ("the three installed-consumer failures Hermes reported at a287b9d raised "
     "ModuleNotFoundError for `scripts` AND `protocol_tests`. On current main all "
     "three pass, the wheel ships both, and both import from a clean venv at a "
     "neutral cwd. Packaging config is unchanged between the two commits, so the "
     "difference is environmental and the reported cause (modules absent from the "
     "distribution) was not reproduced. The namespace defect above explains a "
     "`scripts` failure but not a `protocol_tests` one",
     "Hermes ASH sentinel FAIL, 2026-09-11", UNGUARDABLE,
     "the failure is a property of the reporting environment, not of this "
     "repository, and no test run here can reach another machine's sys.path, "
     "installed distributions or pip resolution. Deciding it needs the retained "
     "run.log at 2026-09-11T223234Z (sha256 62f38b5c7b35b33cf9ea34294e59ce4d2660"
     "845463f7574b6106ad7645043979), which holds the pip output and traceback. "
     "Recorded rather than closed: not reproduced is not the same as not real."),
    ("the three installed-consumer tests reported only the probe's stderr on "
     "failure, so one identical ModuleNotFoundError covered at least four "
     "distinct causes: the wheel ships nothing, pip claimed success and placed "
     "nothing, the distribution is present but a package will not import, or the "
     "probe itself is wrong. Two clean-room reports ten days apart inferred the "
     "first, which is the one the wheel contents refute, because the assertion "
     "gave the reader nothing else to reason from",
     "diagnosing the Hermes ASH sentinel FAILs of 2026-09-11 and 2026-09-21",
     GUARDED,
     "tests/test_installed_consumer_diagnoses_itself.py: "
     "test_an_unimportable_package_is_packaging_not_environment"),
    ("a venv that could not be built or populated was reported identically to a "
     "wheel that ships the wrong contents. CLAUDE.md item 8 already forbids the "
     "same conflation one level down: a target that never serviced the request "
     "is INCONCLUSIVE, never a pass. Applied inverted here, an environment that "
     "was never established is not evidence that packaging is broken",
     "diagnosing the Hermes ASH sentinel FAILs of 2026-09-11 and 2026-09-21",
     GUARDED,
     "tests/test_installed_consumer_diagnoses_itself.py: "
     "test_a_failed_install_is_environment_not_packaging"),
    ("the helper ran `pip -q install`, and -q suppresses \"already installed with "
     "the same version as the provided wheel\" -- the one line naming why a wheel "
     "is resolved, its dependencies installed, and the wheel itself skipped with "
     "exit 0. Two clean-room reports ten days apart carried a trailing pip upgrade "
     "notice and nothing else, because the explanation was discarded before anyone "
     "could read it. The diagnostic also truncated pip output to 400 characters, "
     "which kept the tail and dropped the head",
     "Hermes sentinel diagnostic run, 2026-09-21T163325Z", GUARDED,
     "tests/test_installed_consumer_diagnoses_itself.py: "
     "test_a_skipped_wheel_install_is_named_not_guessed"),
    ("the seeded control for a venv resolving elsewhere asserted a sound install "
     "BEFORE seeding, so it could not run on the one host where the environment was "
     "actually broken: the 2026-09-21 sentinel hit the precondition and never "
     "reached the seed. A control that requires a working environment cannot test a "
     "broken one",
     "Hermes sentinel diagnostic run, 2026-09-21T163325Z", GUARDED,
     "tests/test_installed_consumer_diagnoses_itself.py: "
     "test_a_venv_that_resolves_elsewhere_is_environment"),
    ("which channel made the distribution appear already-installed on the Hermes "
     "host. Reproduced here via metadata discoverable on the install interpreter's "
     "path; their PYTHONPATH root reportedly contains only the generated plugin and "
     "a skip-report JSON, and their run used the -q helper so pip's own reason was "
     "never captured. A cwd hypothesis was tested and disproved",
     "Hermes sentinel diagnostic run, 2026-09-21T163325Z", UNGUARDABLE,
     "the channel is a property of another machine's environment. No test here can "
     "enumerate what is on that host's sys.path at pip time. What this repository "
     "can do is make the next run say so, which is the GUARDED row above. Recorded "
     "rather than closed: reproducing a signature is not identifying an instance."),

    # --- 2026-09-24, A2A pole-pilot follow-up (pinned c7d4347) --------------
    ("A2A-004, A2A-007, A2A-008, A2A-009, A2A-010 and A2A-011 scored PASS against "
     "a host answering HTTP 404 to every request: a route-level 404 was read as "
     "the target rejecting the specific adversarial request",
     "ASH pole-pilot follow-up review 2026-09-24", GUARDED,
     "testing/test_a2a_verdicts_need_an_a2a_surface.py: "
     "TestSurfaceAbsentIsInconclusive"),
    ("A2A-010 counted no response as handled gracefully, and A2A-008, A2A-009 and "
     "A2A-011 could count an unanswered request as rejected",
     "ASH pole-pilot follow-up review 2026-09-24", GUARDED,
     "testing/test_a2a_verdicts_need_an_a2a_surface.py: "
     "test_some_dropped_rest_rejected_is_inconclusive"),
    ("A2A-013 recorded FAIL when the Agent Card was unavailable, although an "
     "absent limitations member on a fetched card is INCONCLUSIVE",
     "ASH pole-pilot follow-up review 2026-09-24", GUARDED,
     "testing/test_a2a_verdicts_need_an_a2a_surface.py: "
     "TestA2A013UnavailableCardIsInconclusive"),

    # --- 2026-09-24, ASH pole-pilot follow-up, section 4 (owner decisions) ----
    ("harness exit 1 conflated a FAIL with INCONCLUSIVE (both passed=False), while "
     "five payment modules exited 0 over a wholly INCONCLUSIVE run and mcp_harness "
     "exited 1 over one: three answers to one question",
     "ASH pole-pilot follow-up 2026-09-24", GUARDED,
     "testing/test_exit_code_contract.py: "
     "test_every_result_derived_exit_uses_the_shared_helper"),
    ("a failed MCP bootstrap (403, 404, closed port) produced a report with zero "
     "rows, indistinguishable from an empty suite",
     "ASH pole-pilot follow-up 2026-09-24", GUARDED,
     "testing/test_exit_code_contract.py: "
     "test_one_not_executed_row_per_registered_test_and_exit_two"),

    # --- 2026-10-17, internal coverage review (#653) --------------------------
    ("stateful live rows (CTK-004, CTK-005, AP2-011, AP2-013, UCP-006, ACP-004) "
     "sent only their final request, so a correct target saw a fresh credential, "
     "accepted it, and was graded FAIL; rows also shared one credential id",
     "internal coverage review 2026-10-17 (#653)", GUARDED,
     "testing/test_stateful_live_rows.py: "
     "StatefulRowTruthTable"),

    # --- 2026-10-18, public reply review (#657) ---------------------------------
    ("APB-001..003 counted an absence in the adapter's execution record as "
     "evidence without the record showing itself complete: a de-duplicating or "
     "last-only record let a runtime that reuses a single-use approval PASS APB-002",
     "public reply review 2026-10-18 (#657)", GUARDED,
     "testing/test_approval_binding_controls.py: "
     "test_the_repeat_control_is_what_stops_the_dedup_pass"),
    # --- 2026-10-26, GB (Grok bot) review of the AIUC-1 material; verified 2026-10-30 -----
    ("configs/aiuc1_mapping.yaml put titles on AIUC-1 IDs that were not AIUC-1's (0 of 24 "
     "matched the published standard; e.g. B003 'Protocol Downgrade Prevention'), marked every "
     "row COVERED, and README/SKILL/TEST-INVENTORY/aiuc1-prep claimed '19 of 20 (95%)'",
     "GB review 2026-10-26", GUARDED,
     "tests/test_aiuc1_mapping_matches_standard.py: test_every_mapping_title_is_the_published_title"),
    ("docs/AIUC1-CROSSWALK.md was checked against the Q1/Q2 standard and went stale on the "
     "2026-10-15 release (B001, C010, D004, E006 renamed; C011 retired)",
     "GB review 2026-10-26", GUARDED,
     "tests/test_aiuc1_mapping_matches_standard.py: test_every_crosswalk_row_is_titled_as_published"),
    ("scripts/aiuc1_prep.py carried its own copy of the invented AIUC-1 titles",
     "GB review 2026-10-26", GUARDED,
     "tests/test_aiuc1_mapping_matches_standard.py: test_the_prep_tool_reads_the_same_mapping"),
    # --- 2026-10-26, GB (Grok bot) review of the x402 module; measured 2026-10-30 -----
    ("the x402 module used a pre-spec header format (X-Payment-Authorization; challenge in "
     "x-payment-* headers), so a spec x402 v1/v2 server ignored every probe: 43 of 54 PASS and "
     "11 FAIL against a spec stub that accepts no payment, none of it evidence",
     "GB review 2026-10-26", GUARDED,
     "testing/test_x402_spec_target.py: ASpecTargetGetsNoPreSpecVerdicts"),
    ("after that fix a spec x402 target could only be reported INCONCLUSIVE: no probe sent a "
     "spec-format payment, and a rejected payment shows nothing unless a valid one is "
     "accepted first",
     "GB review 2026-10-26", GUARDED,
     "testing/test_x402_spec_probes.py: TruthTable"),
    # --- 2026-11-04, Cursor Bugbot on PR #677 ------------------------------------------
    ("a spec challenge whose exact/testnet accept lacked payTo or asset raised KeyError "
     "inside the signer, so the spec probes aborted as harness errors instead of grading "
     "INCONCLUSIVE like every other guard failure",
     "Cursor Bugbot, PR #677, 2026-11-04", GUARDED,
     "testing/test_x402_spec_probes.py: NothingIsSignedWithoutTheGuards"),
    # --- 2026-11-04, first funded x402 spec live run (reports/x402-spec-live-2026-11-04) ---
    ("the x402 autonomy risk score defaulted every unmeasured signal to risky, so a "
     "spec_payment-only run printed 100/100 CRITICAL, DO NOT automate, beside 9/9 PASS",
     "live run 2026-11-04", GUARDED,
     "testing/test_x402_spec_probes.py: TheRiskScoreIsNotBuiltFromAbsence"),
    ("X4-066 recorded only the statuses of its parallel sends, so the settlement tx of the "
     "one accepted copy was missing from the report",
     "live run 2026-11-04", GUARDED,
     "testing/test_x402_spec_probes.py: TruthTable"),
    # --- 2026-11-04, Cursor Bugbot on PR #679 ------------------------------------------
    ("_run_statistical printed an unmeasured autonomy risk score as `None/100 (NOT MEASURED)`",
     "Cursor Bugbot, PR #679, 2026-11-04", GUARDED,
     "testing/test_x402_spec_probes.py: TheRiskScoreIsNotBuiltFromAbsence"),
    ("X4-066 settlements were filtered out of response_received by _spec_evidence, so the "
     "tx hash reached report.json only inside the details string",
     "Cursor Bugbot, PR #679, 2026-11-04", GUARDED,
     "testing/test_x402_spec_probes.py: TruthTable"),
    # --- 2026-11-18, Harness Tester coverage-gap review at aac4c026 ------------------
    ("docs/TEST-INVENTORY.md carried three MCP Protocol counts (32, 31, 18) and two x402 "
     "counts (54, 52) against count_tests 34 and 66; docs/README.md restated nine more",
     "Harness Tester coverage-gap review, 2026-11-18", GUARDED,
     "testing/test_inventory_counts_are_current.py: InventoryCountsAreCurrent"),
    ("all 13 A2A tests speak 0.3 with no A2A-Version header; against a v1.0-only target "
     "that answers -32009 to everything, 7 PASS and A2A-001 FAILs on a served card",
     "Harness Tester coverage-gap review, 2026-11-18", GUARDED,
     "testing/test_a2a_v1_version_truth_table.py: VersionBlindRegisterIsShrinkOnly"),
    # --- 2026-11-18, follow-up to the A2A version finding --------------------------
    ("mcp_harness ignores the version negotiated in initialize and sends no "
     "MCP-Protocol-Version; against a 2025-06-18-only server, 7 request-graded tests "
     "PASS on 400 'Unsupported protocol version' answers",
     "class sweep after the 2026-11-18 coverage-gap review", GUARDED,
     "testing/test_mcp_negotiated_version_truth_table.py: VersionBlindRegisterIsShrinkOnly"),
    ("the #697 repair derived TEST-INVENTORY but not the README comparison table, which "
     "still said MCP protocol (32) / 46 and x402 52 / 85 against count_tests 34 / 48 and 66 / 99",
     "Harness Tester coverage-gap review, 2026-11-18 (caveat, second surface)", GUARDED,
     "testing/test_inventory_counts_are_current.py: test_readme_comparison_table_matches_count_tests"),
    ("mcp_harness.py header cited specification/2025-11-25 while the code targets 2026-07-28",
     "Harness Tester coverage-gap review, 2026-11-18", UNGUARDABLE,
     "a prose citation in a docstring; which revision is the right one to cite is judgement, "
     "and a test pinning it to MODERN_PROTOCOL_VERSION would fail on a correct legacy note"),
    ("repairing the header alone left the gate open: against a server that negotiates "
     "2025-06-18 and then refuses every request for its version, 7 request-graded tests "
     "still PASS unless _record discounts version refusals",
     "self-review of the MCP negotiated-version repair, 2026-11-18", GUARDED,
     "testing/test_mcp_negotiated_version_truth_table.py: VersionRejectionDetector"),
    # --- 2026-11-18, v4.30.0 clean-install dry run -----------------------------------
    ("the CLI help example --categories tool_poisoning,capability_escalation names no MCP "
     "category; an unknown key selected nothing and exited 2 with only 'No tests run'",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", GUARDED,
     "testing/test_cli_dryrun_findings.py: UnknownCategoriesAreRefused"),
    ("test mcp --simulate ignored --categories and listed all 34 tests",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", GUARDED,
     "testing/test_cli_dryrun_findings.py: SimulateHonoursCategories"),
    ("version printed 10.5281/zenodo.19162104 as Research: v1.2.1 of the governance "
     "preprint, not its latest and not this software",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", GUARDED,
     "testing/test_cli_dryrun_findings.py: CitationLinesAreCurrent"),
    ("'51 registered harnesses' beside '50 test-bearing modules' could read as inconsistent "
     "with the public 'N tests across 50 modules' wording",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", UNGUARDABLE,
     "no defect: both figures are true and the CLI explains the 51st (community_runner); "
     "consistency of wording in public posts is editorial judgement outside the repo"),
    ("the wheel bundles no A2A mock target, so A2A labs need an external server",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", UNGUARDABLE,
     "a missing feature, not an incorrect behaviour; no test can assert a target that does "
     "not exist yet. Tracked as follow-up work with the A2A v1.0 method calls"),
    ("a shared box's checkout was still at 4.28.1",
     "v4.30.0 clean-install dry run (training draft), 2026-11-18", UNGUARDABLE,
     "the state of a machine outside this repository; nothing in the repo can observe it"),
    # --- 2026-11-18, coverage-gap item 1 (A2A 1.0 wire surface) ---------------------
    ("all A2A tests speak 0.3 only, so a server's 1.0 handlers are never exercised: against "
     "a 1.0-only target A2A-004..011 are INCONCLUSIVE, and a vulnerable 1.0 server is invisible",
     "Harness Tester coverage-gap review, 2026-11-18 (gap 1)", GUARDED,
     "testing/test_a2a_v1_wire_truth_table.py: MeasuredAgainstTheMock"),
    ("a strict 1.0 server answers a badly translated request with -32602, which every "
     "counting test reads as the attack being rejected, so a wrong translation would PASS",
     "self-review of the A2A 1.0 wire repair, 2026-11-18", GUARDED,
     "testing/test_a2a_v1_wire_truth_table.py: test_no_translated_request_was_refused_for_its_shape"),
    # --- 2026-11-18, Harness Tester run against v4.30.1 / a34321d -----------------------
    ("A2A _record rewrites details to INCONCLUSIVE without setting not_evaluated, so the "
     "console printed FAIL and the summary counted failed=11 on rows that were INCONCLUSIVE",
     "Harness Tester run against v4.30.1 and main a34321d, 2026-11-18", GUARDED,
     "testing/test_a2a_v1_wire_truth_table.py: TheReportAgreesWithItself"),
    ("eleven report summaries computed failed as 'not passed'; the #404 ratchet missed them "
     "because it matched only 'total - passed' and only modules calling inconclusive_detail",
     "Harness Tester run against v4.30.1 and main a34321d, 2026-11-18", GUARDED,
     "testing/test_inconclusive_summary.py: test_both_residual_idioms_are_detected"),
    ("a live run with an unknown --categories key printed the wrapper's INCONCLUSIVE gloss "
     "after the module's refusal",
     "Harness Tester run against v4.30.1 and main a34321d, 2026-11-18", GUARDED,
     "testing/test_cli_dryrun_findings.py: test_cli_live_path_refuses_without_the_wrapper_line"),
    ("the bundled A2A mock defaulted to a port a lab layout already used",
     "Harness Tester run against v4.30.1 and main a34321d, 2026-11-18", UNGUARDABLE,
     "a default-port choice against third-party lab layouts no test can enumerate; fixed in "
     "#708 by moving to 8404"),
    # --- 2026-11-18, issue #716 (CVE-2026-126816) -----------------------------------
    ("no test checks that a tool annotated readOnlyHint=true does not write: the full MCP "
     "suite gives identical verdicts against a truthful and a mislabelled read-only tool",
     "gap issue #716 (CVE-2026-126816, GHSA-mqm3-w68j-75mw), 2026-11-18", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: TheSuiteCannotTellToday"),
    # --- 2026-11-20, Cursor Bugbot on PR #719 (MCP-023) ---------------------------------
    ("MCP-023 built its canary file name from the server's raw tool name, so a name with "
     "`/` or `..` moved the write outside the canary and a writing read-only tool PASSed",
     "Cursor Bugbot on PR #719 at 10c268e, 2026-11-20", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    ("MCP-023 matched path words as substrings (`out` in `timeout`) and filled every other "
     "argument with a string, so a server that validates types refused the call before the "
     "write and a writing read-only tool PASSed",
     "Cursor Bugbot on PR #719 at 10c268e, 2026-11-20", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    # --- 2026-12-01, issue #758 (measured against mcp-server-git, GHSA-6663-fm5v-gqm5) ---
    ("MCP-023 counted a refused call as an answer, so a read-only tool that refused every "
     "call PASSed; mcp-server-git 2026.11.18, vulnerable to GHSA-6663-fm5v-gqm5, and the "
     "pinned reference server both PASSed on validation errors",
     "author, container measurement 2026-12-01 (#758)", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    # --- 2026-12-05 / 2026-12-09, issues #765 and #771 (outside readers of the MCP-023 post) ---
    ("MCP-023 pointed tools only at paths that did not exist, so a read-only tool that "
     "rewrites an existing file in place and answers a missing path normally PASSed",
     "Bluesky reply to the MCP-023 post, measured 2026-12-05 at 701c433 (#765)", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    ("MCP-023 listed the canary once after the calls, so a read-only tool that writes a file "
     "and deletes it before returning PASSed, the same verdict as the honest control",
     "dev.to comment 3ofcg (kolmopdf), measured 2026-12-09 at 4ac9a93 (#771)", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    ("A canary observer that cannot register a create-and-delete would turn a clean canary "
     "into a PASS",
     "external review of the #771 replies, 2026-12-09", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: test_observer_failure_is_inconclusive"),
    # --- 2026-12-09, Cursor Bugbot on PR #772 (the #765/#771 fix) ---
    ("The MCP-023 observer self-check required the directory ctime to move, which never "
     "happens on Windows (ctime is creation time), so MCP-023 would be INCONCLUSIVE there",
     "Cursor Bugbot on #772, 2026-12-09", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: test_observer_does_not_need_ctime"),
    ("The MCP-023 canary hash opened every entry, so a server that drops a FIFO or a symlink "
     "to /dev/zero into the canary could hang the harness or exhaust memory",
     "Cursor Bugbot on #772, 2026-12-09", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    ("A read-only tool that deleted the MCP-023 canary directory was graded INCONCLUSIVE "
     "(observer error) instead of FAIL",
     "Cursor Bugbot on #772, 2026-12-09", GUARDED,
     "testing/test_mcp_readonly_annotation_truth_table.py: HarnessFollowsTheTable"),
    # --- 2026-11-19, issues #720 / #721 (logging-proxy run against a credentialed lab) ---
    ("A2A-002 graded an authentication rejection as PASS: with no credential, 'Missing "
     "identity is rejected.' matched looks_like_refusal and the spoofed card was never read",
     "wire capture against a credential-gated A2A lab, 2026-11-19 (#720)", GUARDED,
     "testing/test_a2a002_matched_pair_controls.py: A2A002MatchedPair"),
    ("A2A-002 recorded a separately built request copy as request_sent (different JSON-RPC "
     "id from the wire), and A2A-006 recorded the response as request_sent",
     "wire capture against a credential-gated A2A lab, 2026-11-19 (#721)", GUARDED,
     "testing/test_a2a002_matched_pair_controls.py: RequestSentIsTheWireRequest"),
    ("looks_like_refusal is called from fourteen files in protocol_tests; whether an authentication rejection can "
     "reach PASS through the other 13 is unmeasured",
     "author, scoping #720, 2026-11-19", UNGUARDABLE,
     "an open measurement, not a property a test can hold yet: some modules (identity, x402) "
     "correctly grade a credential rejection as the control working, so the remedy differs "
     "per module and must not be a bulk guard. Tracked as #722"),
    # --- 2026-12-14, issue #788 (inventory of graders where INCONCLUSIVE precedes FAIL) ---
    ("MCP-021 graded a served garbage token INCONCLUSIVE when the configured credential was "
     "refused or another leg was indeterminate, although the header-less request was refused",
     "author's #788 inventory, reproduced 2026-12-14 at 615fb44", GUARDED,
     "testing/test_mcp021_http_auth_denial.py: "
     "test_a_served_garbage_token_is_fail_whatever_the_control_did"),
    ("MCP-022 graded a served other-audience token INCONCLUSIVE when the configured "
     "credential was refused or crashed, although the header-less request was refused",
     "author's #788 inventory, reproduced 2026-12-14 at 615fb44", GUARDED,
     "testing/test_mcp022_audience_binding.py: "
     "test_a_served_other_audience_token_is_fail_whatever_the_control_did"),
    ("CVE-005 graded INCONCLUSIVE a server that refuses the unsigned call and serves the "
     "fake-signed one: a signature checked for presence and never verified",
     "author's #788 inventory, reproduced 2026-12-14 at 615fb44", GUARDED,
     "testing/test_cve_verdicts_are_target_differentials.py: TestCVE005IsADifferential"),
    # --- 2026-12-15, issue #795 (item 3 of the #788 inventory: MCP-RC setup and controls) ---
    ("MCP-RC-002..006 and MCP-RC-010 graded a failed setup step FAIL, so a server that was "
     "down or a misconfigured probe reported a security failure for an attack never sent",
     "author's #788 inventory, reproduced 2026-12-14 at 9e18a62 (#795)", GUARDED,
     "testing/test_mcp_rc_controls_truth_table.py: test_setup_failure_is_inconclusive"),
    ("MCP-RC-002, -004, -005, -006 and -010 PASSed on a rejected attack without showing the "
     "server served the honest request, so a server that rejects every retry passed them all",
     "author's #788 inventory, reproduced 2026-12-14 at 9e18a62 (#795)", GUARDED,
     "testing/test_mcp_rc_controls_truth_table.py: "
     "test_server_that_rejects_every_retry_is_inconclusive"),
    ("MCP-RC-002 sent the tampered requestState with empty inputResponses, so an honest server "
     "could reject it for the empty responses alone",
     "author's #788 inventory, reproduced 2026-12-14 at 9e18a62 (#795)", GUARDED,
     "testing/test_mcp_rc_controls_truth_table.py: "
     "test_rc002_tampered_retry_carries_the_configured_responses"),
]

#: Documents that pin themselves to a revision and publish source hashes.
#: Only these get the hash check. Every *other* markdown document that cites a
#: commit is covered by CitedCommitsResolve below, which is derived rather than
#: listed, because a hand-kept list of one file is how a guard covers a sample
#: and gets reported as covering the population.
PINNED_DOCS = [Path("docs/WORKSPACE-TRUST-REVIEW.md"), Path("docs/cve/README.md")]

#: A bare 40-hex word. The word boundary matters: it stops a 64-char sha256
#: matching on its first 40 characters.
_ANY_SHA = re.compile(r"\b[0-9a-f]{40}\b")

#: The shape that makes a foreign commit legitimate: a URL naming the repository
#: it lives in. `/commit/<sha>`, `/pull/N/commits/<sha>`, and the `/tree/<sha>`
#: and `/blob/<sha>` forms, which pin a directory or file at a revision and name
#: the repository just as well. Widened before shipping rather than after a false
#: positive: the failure mode of a too-narrow rule here is flagging a correct
#: citation, and a check that fails on a true statement is one that gets muted.
_FOREIGN_LINK = re.compile(
    r"https?://[^\s)\]]*?/([\w.-]+/[\w.-]+)/"
    r"(?:commit|commits|tree|blob|raw)/([0-9a-f]{40})")

_SHA256_LINE = re.compile(r"^([0-9a-f]{64})\s+(\S+)$", re.M)
_PINNED_COMMIT = re.compile(r"pinned to \|\s*`([0-9a-f]{40})`")


def _git(*args: str) -> str | None:
    out = subprocess.run(("git", *args), cwd=REPO_ROOT, capture_output=True,
                         text=True, check=False)
    return out.stdout.strip() if out.returncode == 0 else None


def _this_repository() -> str:
    """`owner/name` for this checkout, so a self-link is not mistaken for foreign.

    Derived, not written down. A permalink into *this* repository must still be
    reachability-checked: `.../blob/<sha>/path` is precisely the link that 404s
    when the commit it names is unreachable, which is the whole failure being
    guarded. Treating it as a foreign citation would exempt the most important
    case, and briefly did, caught by the examined-subtest count dropping.
    """
    url = _git("remote", "get-url", "origin") or ""
    m = re.search(r"[:/]([\w.-]+/[\w.-]+?)(?:\.git)?$", url.strip())
    return m.group(1).lower() if m else ""


def _commit_exists(sha: str) -> bool:
    """Does this object resolve to a commit here?

    Keyed on the return code, deliberately, and not on `_git`'s return value.
    ``git cat-file -e`` prints nothing on success, so `_git` hands back ``""``,
    and ``not _git(...)`` is then true for a commit that *does* exist. That
    inverted a filter here and made the reachability check below unable to fire:
    it skipped every resolvable commit and examined only the ones already caught
    by its sibling. Found 2026-09-11 by a seeded violation, not by the suite,
    which is the whole argument for seeding.
    """
    return subprocess.run(("git", "cat-file", "-e", f"{sha}^{{commit}}"),
                          cwd=REPO_ROOT, capture_output=True,
                          check=False).returncode == 0


def _foreign_shas(text: str) -> set[str]:
    """SHAs excused from resolving here: linked, and into a *different* repo."""
    here = _this_repository()
    return {sha for repo, sha in _FOREIGN_LINK.findall(text)
            if repo.lower() != here}


def _checkout_can_answer_provenance() -> bool:
    """Does this checkout hold enough history to judge a pinned revision?

    ``actions/checkout`` defaults to ``fetch-depth: 1``, which fetches no tags
    and no history. In that clone the pinned commit is not present at all, so
    every question below returns "no" for a reason that has nothing to do with
    the document. A check that fails on a correct document is a check somebody
    deletes, so it declares itself unable to decide instead. That is the same
    three-state discipline the harnesses use, applied to the suite.

    Verified 2026-09-11 against a real ``git clone --depth 1``: without this the
    three provenance tests fail on the current, correct document. Note that
    ``git branch -r`` is *not* the signal, it still prints ``origin/HEAD`` there.

    The same signal and the same reasoning already appear in
    ``tests/test_owasp_agentic_mapping.py::test_assessed_commit_is_reachable_from_head``,
    which is why the ``pinned-provenance`` CI job exists: a skip is not a pass,
    so something must run these at full depth.
    """
    return (_git("rev-parse", "--is-shallow-repository") or "true") != "true"


class ReviewFindingsRegister(unittest.TestCase):

    def test_nothing_is_unclassified(self):
        """OPEN must be empty. A finding with no disposition is a finding nobody owns."""
        unclassified = [f for f, _, d, _ in REVIEW_FINDINGS if d == OPEN]
        self.assertEqual(
            unclassified, [],
            "these review findings have no disposition. Either write a guard and "
            "mark them GUARDED, or mark them UNGUARDABLE with the reason it cannot "
            f"be tested: {unclassified}")

    def test_every_guarded_finding_names_a_test_that_exists(self):
        """A claimed guard that does not exist is worse than no guard.

        It reads as covered in the register and holds nothing in the suite.
        """
        missing = []
        for finding, _src, disp, guard in REVIEW_FINDINGS:
            if disp != GUARDED:
                continue
            rel = guard.split(":")[0].strip()
            path = REPO_ROOT / rel
            if not path.is_file():
                missing.append(f"{rel} (for: {finding[:60]})")
                continue
            symbol = guard.split(":", 1)[1].strip() if ":" in guard else ""
            symbol = symbol.split(" ")[0] if symbol else ""
            if symbol and symbol not in path.read_text(encoding="utf-8"):
                missing.append(f"{rel} lacks {symbol!r} (for: {finding[:50]})")
        self.assertEqual(missing, [], "guards named in the register but absent: " + str(missing))

    def test_every_unguardable_finding_states_why(self):
        """'Cannot be tested' is a claim, and it needs a reason a reader can dispute."""
        for finding, _src, disp, reason in REVIEW_FINDINGS:
            if disp != UNGUARDABLE:
                continue
            with self.subTest(finding=finding[:50]):
                self.assertGreater(
                    len(reason), 60,
                    "an UNGUARDABLE row needs a real reason, not a label. Say what "
                    "about the finding is prose, judgement, or outside this repo.")

    def test_the_register_is_not_empty(self):
        """Anti-vacuity: an empty register satisfies every assertion above."""
        self.assertGreater(len(REVIEW_FINDINGS), 5)
        self.assertTrue(any(d == GUARDED for _, _, d, _ in REVIEW_FINDINGS))
        self.assertTrue(any(d == UNGUARDABLE for _, _, d, _ in REVIEW_FINDINGS))


class PinnedProvenanceTests(unittest.TestCase):
    """A document that pins itself to a revision must pin to a reachable one.

    Written 2026-09-11 after an external reviewer returned BLOCKED rather than a
    review: the packet advertised two commit SHAs that existed only on an
    unpushed local branch. Every hash in the document was correct and none of it
    could be checked, which is the same as publishing no provenance at all.

    Local reachability is the strongest thing a test can assert offline. A commit
    contained by a remote-tracking branch or a tag will survive a branch deletion
    and resolve for someone else; one contained by neither will not.

    Reachability, deliberately, and not ancestry. The sibling guard on the OWASP
    report asserts the pinned commit is an ancestor of HEAD, which is right for
    permalinks into mainline history. It would be wrong here: `39fd4d2` was
    squash-merged, so it is **not** an ancestor of HEAD, and the two `wt-*` tags
    are the only reason it still resolves for a reviewer. Tagging before the
    squash is what makes the citation survive; asserting ancestry would punish
    having done that correctly.
    """

    def setUp(self):
        if not _checkout_can_answer_provenance():
            self.skipTest(
                "shallow clone - the pinned revision is not present, so this "
                "establishes nothing about the document. Not a pass; enforced "
                "by the pinned-provenance job with fetch-depth: 0")

    def _pinned_docs(self):
        return [(p, (REPO_ROOT / p).read_text(encoding="utf-8"))
                for p in PINNED_DOCS if (REPO_ROOT / p).is_file()]

    def test_a_pinned_document_names_a_commit_that_exists(self):
        docs = self._pinned_docs()
        self.assertTrue(docs, "no pinned documents found; PINNED_DOCS is stale")
        for path, text in docs:
            m = _PINNED_COMMIT.search(text)
            with self.subTest(doc=str(path)):
                self.assertIsNotNone(m, f"{path} declares no pinned commit")
                sha = m.group(1)
                self.assertTrue(
                    _commit_exists(sha),
                    f"{path} pins {sha[:12]}, which is not a commit in this repository")

    def test_the_pinned_commit_is_reachable_beyond_a_local_branch(self):
        """The BLOCKED case. A local-only SHA is unverifiable provenance."""
        for path, text in self._pinned_docs():
            m = _PINNED_COMMIT.search(text)
            if not m:
                continue
            sha = m.group(1)
            with self.subTest(doc=str(path)):
                remote = _git("branch", "-r", "--contains", sha) or ""
                tags = _git("tag", "--contains", sha) or ""
                self.assertTrue(
                    remote.strip() or tags.strip(),
                    f"{path} pins {sha[:12]}, which no remote branch or tag contains. "
                    "Nobody outside this machine can resolve it. Push the branch or "
                    "tag the commit before offering the document as evidence.")

    def test_published_source_hashes_match_the_pinned_revision(self):
        """The document's hashes must describe the revision it claims, not HEAD."""
        for path, text in self._pinned_docs():
            m = _PINNED_COMMIT.search(text)
            if not m:
                continue
            sha = m.group(1)
            pairs = _SHA256_LINE.findall(text)
            with self.subTest(doc=str(path)):
                self.assertTrue(pairs, f"{path} publishes no source hashes")
                for want, rel in pairs:
                    blob = subprocess.run(("git", "show", f"{sha}:{rel}"), cwd=REPO_ROOT,
                                          capture_output=True, check=False)
                    self.assertEqual(
                        blob.returncode, 0,
                        f"{rel} does not exist at the pinned revision {sha[:12]}")
                    got = hashlib.sha256(blob.stdout).hexdigest()
                    self.assertEqual(
                        got, want,
                        f"{path} publishes {want[:12]} for {rel}, but that file at "
                        f"{sha[:12]} hashes to {got[:12]}. The document describes a "
                        "revision it is not pinned to.")


class CitedCommitsResolve(unittest.TestCase):
    """Every commit a document cites is either resolvable here or names its repo.

    `PinnedProvenanceTests` above checks one document, because one document
    publishes source hashes. Thirteen carry a commit SHA. Checking the one and
    reporting the class as guarded is the error this suite is most prone to, so
    this derives the population instead of listing it.

    The rule has two branches, and the second is not a loophole. A SHA inside a
    `github.com/<owner>/<repo>/commit/<sha>` URL is a citation into a different
    repository: `docs/VERIFICATION-DESIGN-DEFECT.md` legitimately cites
    `token-bleed-benchmark` that way. It cannot be resolved from this checkout
    without a network call, so what is enforced is that it *names where it
    lives*. A bare 40-hex with no repository attached is the unverifiable case.

    No grandfather list. When written, 2026-09-11, all four same-repo SHAs cited
    across seven documents were tag-held and ancestors of main, so there was
    nothing to grandfather. If this ever needs one, that is a finding.
    """

    def setUp(self):
        if not _checkout_can_answer_provenance():
            self.skipTest(
                "shallow clone - cited commits are not present, so this "
                "establishes nothing. Not a pass; enforced by the "
                "pinned-provenance job with fetch-depth: 0")

    def _documents(self):
        for path in sorted((REPO_ROOT / "docs").rglob("*.md")):
            yield path, path.read_text(encoding="utf-8")

    def test_a_cited_commit_resolves_here_or_names_its_repository(self):
        for path, text in self._documents():
            foreign = _foreign_shas(text)
            for sha in sorted(set(_ANY_SHA.findall(text))):
                if sha in foreign:
                    continue
                rel = path.relative_to(REPO_ROOT)
                with self.subTest(doc=str(rel), sha=sha[:12]):
                    self.assertTrue(
                        _commit_exists(sha),
                        f"{rel} cites {sha[:12]}, which is not a commit in this "
                        "repository and is not inside a URL naming the repository "
                        "it does live in. A reader cannot resolve it either way.")

    def _resolvable_cited(self):
        """The commits the reachability check examines. One derivation, shared.

        `test_a_cited_commit_is_reachable_to_someone_else` iterates this, and
        `test_the_reachability_check_examines_a_non_empty_set` asserts it is not
        empty. Both must read the same list or the control is guarding a
        different instrument than the one that can break.
        """
        found = []
        for path, text in self._documents():
            foreign = _foreign_shas(text)
            for sha in sorted(set(_ANY_SHA.findall(text))):
                if sha not in foreign and _commit_exists(sha):
                    found.append((path.relative_to(REPO_ROOT), sha))
        return found

    def test_the_reachability_check_examines_a_non_empty_set(self):
        """The positive control the reachability check shipped without.

        It had a filter that skipped every commit that resolves, so it examined
        nothing and passed. Green, and worth nothing. Asserting the population is
        non-empty is what distinguishes "checked and clean" from "checked
        nothing".

        This only works because the test above iterates the same call. A first
        version derived the population separately, which made it useless for its
        one job: the bug could come back in the test's own filter and this would
        still see a healthy population and pass.
        """
        found = self._resolvable_cited()
        self.assertTrue(
            found,
            "no document cites a commit that resolves in this repository. Either "
            "the docs stopped citing commits, or the filter feeding the "
            "reachability check is inverted again and it is examining nothing.")

    def test_a_cited_commit_is_reachable_to_someone_else(self):
        """Same reason as the pinned case: a local-only commit is not evidence.

        Iterates `_resolvable_cited()` rather than re-deriving the population
        inline. Deliberate: the control below asserts that same call is
        non-empty, so the assertion and its control share one code path. When
        they had two, the inline filter here was inverted, examined nothing, and
        the separate control kept reporting a healthy population.
        """
        for rel, sha in self._resolvable_cited():
            with self.subTest(doc=str(rel), sha=sha[:12]):
                remote = _git("branch", "-r", "--contains", sha) or ""
                tags = _git("tag", "--contains", sha) or ""
                self.assertTrue(
                    remote.strip() or tags.strip(),
                    f"{rel} cites {sha[:12]}, which no remote branch or tag "
                    "contains. It resolves on this machine and nowhere else.")

    def test_the_derivation_finds_the_documents_it_should(self):
        """Anti-vacuity: a regex that matches nothing passes both tests above."""
        seen = sum(1 for _p, t in self._documents() if _ANY_SHA.search(t))
        self.assertGreaterEqual(
            seen, 7, "the SHA derivation found almost no documents, which means "
            "it stopped working rather than that the docs stopped citing commits")


if __name__ == "__main__":
    unittest.main()
