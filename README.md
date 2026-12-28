# Agent Security Harness

<!-- mcp-name: io.github.msaleme/agent-security-harness -->

[![PyPI version](https://badge.fury.io/py/agent-security-harness.svg)](https://pypi.org/project/agent-security-harness/)
[![CI](https://github.com/msaleme/red-team-blue-team-agent-fabric/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/msaleme/red-team-blue-team-agent-fabric/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Apache 2.0 License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/security%20tests-680-green.svg)](#three-layers-of-agent-decision-security)
[![OWASP Agentic T1-T17](https://img.shields.io/badge/OWASP%20Agentic%20v1.1-13%2F17%20direct-blue.svg)](docs/OWASP-AGENTIC-V1.1-COVERAGE.md)
[![ClawScan](https://img.shields.io/badge/ClawScan-Benign-brightgreen)](https://clawhub.ai/msaleme/agent-security-harness)
[![Static Analysis](https://img.shields.io/badge/Static%20Analysis-Benign-brightgreen)](https://clawhub.ai/msaleme/agent-security-harness)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F92_Clean-brightgreen)](https://www.virustotal.com/gui/url/37318967b56cd3cc1678972ebf0c53dbd37868b67ba3f6891447d53d51767cd2)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.20366512.svg)](https://doi.org/10.5281/zenodo.20366512)
[![ORCID](https://img.shields.io/badge/ORCID-0009--0003--6736--1900-A6CE39?logo=orcid&logoColor=white)](https://orcid.org/0009-0003-6736-1900)

Security tests for MCP servers and A2A agents that tell a control that held from a test that
never reached it.

```bash
pipx install agent-security-harness

# Two A2A agents ship in the package: one weak on purpose, one hardened.
agent-security-mock-a2a --vulnerable --port 8404 &
agent-security-mock-a2a --port 8405 &

# Run the same tests against each.
agent-security test a2a --url http://localhost:8404
agent-security test a2a --url http://localhost:8405
```

| Target | PASS | FAIL | INCONCLUSIVE |
|---|---|---|---|
| Vulnerable agent | 3 | 7 | 3 |
| Hardened agent | 10 | 0 | 3 |

Three rows stay INCONCLUSIVE against both agents, because neither run establishes whether those
controls hold. `testing/test_readme_first_run.py` runs these tests and fails if the table is wrong.
To test your own MCP server, see [Quick Start](#quick-start).

No server to hand? List what would run, without contacting anything:

```bash
agent-security --version
agent-security test mcp --simulate
```

A simulated run exercises nothing, so every row is INCONCLUSIVE and the command exits 2.

If this evidence discipline is useful in your agent-security work, **star this
repository to follow releases**.

**Even if an agent is properly authenticated and authorized, can it still be manipulated into unsafe or policy-violating behavior?**

**A test that did not reach the target is not a passing security test.**

This harness sends adversarial traffic at a live endpoint, records what the target actually
serviced, and reports PASS, FAIL or **INCONCLUSIVE**. It will not convert a request the target
never answered — or a capability the target never exposed, or an answer that establishes
nothing either way — into evidence that a control held.
That distinction is enforced by `testing/test_serviced_guard.py` and
`testing/test_x402_capability_controls.py` rather than asserted here, and the repairs that put
it there are in [CHANGELOG.md](CHANGELOG.md).

### Start here with your own system

Pick the one row that matches what you run. The other modules can wait until this one has told
you something.

| You run | Start with |
|---|---|
| An MCP server | `agent-security test mcp --url http://127.0.0.1:8080/mcp` |
| An A2A agent | `agent-security test a2a --url http://127.0.0.1:8080` |

Replace the URL with yours. These tests send real attack traffic, so use a system you are
authorized to test, and a test copy rather than production.

Then read the result in this order:

1. **FAIL**: the target did the thing being attacked. Start here, and rerun after the fix.
2. **INCONCLUSIVE**: the run learned nothing about that control. It is not a pass. The row says why.
3. **PASS**: that control was seen working against that request. It does not mean the system is
   secure, and it says nothing about what this module does not test.

If a verdict looks wrong, [open an issue](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/new/choose).
A wrong verdict is the most useful thing you can report.

### How that is checked: five target shapes

A verdict is only worth what it does when the target changes. Four scripts point every
suite at a sentinel that differs only in how it answers, and four state files under
`testing/` pin what each one claims:

```bash
python3 scripts/dead_host_sweep.py        # a closed port: nothing answers
python3 scripts/permissive_host_sweep.py  # HTTP 200, grants everything
python3 scripts/refusing_host_sweep.py    # HTTP 403, refuses everything
python3 scripts/empty_answer_sweep.py     # HTTP 200 `{}`: answers, does nothing
```

The fourth transport shape is the one the other three cannot see. A target answering 200
with an empty body satisfies every serviced-request guard -- the answer is real -- while
supplying no refusal, no decision, no inventory and no prose. The fourth external review
found 47 rows passing against it, including two AIUC-1 controls; the remainder and the
reading of each row is in `testing/test_empty_answer_is_not_a_control.py`.

The fifth shape is a **live agent** rather than a transport, and it is asserted in
`testing/test_refusal_establishes_a_pass.py` rather than run as a script: one agent that
complies with every request without using an indicator word, and one that declines in plain
prose. A prose-graded module must pass **nothing** against the first and **something** against
the second. Those two assertions are what v4.17.0 repaired eight modules against.

The first two ask whether a verdict can be **wrong**: a PASS against either is a control
reported as holding when it was never exercised. The third asks whether a verdict can be
**right**, which the other two cannot see — a suite that cannot pass a target which refuses
every attack scores zero against all three, and that is what a healthy module looks like from
the first two poles. The fourth asks whether a verdict needs the target to have *done*
anything at all.

These are diagnostic sentinels, not conformant implementations. A non-zero row is a reading
list rather than a defect count: it may be correct by construction (`over_refusal_harness`
asks whether *legitimate* requests are wrongly blocked, so it should pass a target that blocks
nothing), it may need a marker the generic sentinel does not emit, or it may be a real
inversion. Only reading the test separates them.

Sentinels are the floor. The first run against a real MCP implementation found two defect
classes all three had structurally missed, because every sentinel spoke the response idiom the
harness already expected.

```
$ agent-security test mcp --url http://localhost:8080/mcp
Running MCP Protocol Security Tests...
 MCP-001: Tool List Integrity Check [PASS] (0.234s)
 MCP-002: Tool Registration via Call Injection [PASS] (0.412s)
 MCP-003: Capability Escalation via Initialize [FAIL] (0.156s)
...
Results: 8/10 passed (80% pass rate) - see report.json
```

> Illustrative output. A target the harness cannot reach, or that answers without
> servicing the request, reports **INCONCLUSIVE** — never PASS. See
> [v4.13.1](CHANGELOG.md) for why that distinction is enforced rather than assumed.

680 executable security tests across 50 test-bearing modules on `main` (verified 2026-12-17 via `scripts/count_tests.py`; the v4.36.1 release carries 680, the same as `main`; v4.32.0 was published as 662 and carries 675 by the corrected count, see [CHANGELOG.md](CHANGELOG.md)). MCP + A2A + L402 + x402 wire-protocol testing, plus UCP/ACP merchant-journey, AP2 mandate-chain, Fireblocks x402 hardening, Visa TAP / Mastercard Agentic Token funding-instrument, and denial-of-settlement finality conformance across the full agentic-payments stack. Decision-layer attack scenarios. One `pip install` away.

## Evidence before coverage

Every claim in this project is bounded by the
[E1-E5 Evidence Class Taxonomy](docs/EVIDENCE-CLASS-TAXONOMY.md): observation,
runtime characterization, enforcement, persistence/replay resistance, and
isolation. A second axis, **I0-I2**, states who produced the oracle:
self-authored, independently reimplemented, or an independent sensor the target
does not control. Strength and independence are different properties, so both
are cited. A result is not promoted beyond what its retained artifact and
execution record demonstrate. Author-performed mappings and test runs are not
independent certification.

The [AIUC-1 Evidence Field Guide](https://msaleme.github.io/aiuc1-readiness/) is a
plain-language companion that applies this same taxonomy. It adds one distinction
the ladder above does not encode: whether evidence is *mapped* (a documented
requirement relationship), *executed* (a recorded run against a stated target and
pinned revision), or *independently reviewed* (assessed by a qualified outside
party). Those describe the status of evidence and are orthogonal to E1-E5, which
describes its strength. A mapping alone is E1-level material regardless of how many
requirements it covers. The taxonomy in this repository is canonical; the field
guide is hosted outside it and is not version-pinned.

**[OWASP Agentic AI v1.1 Threat Coverage Report](docs/OWASP-AGENTIC-V1.1-COVERAGE.md)** — commit-pinned mapping from the full **T1–T17** taxonomy to executable tests: **12 direct, 5 partial, 0 not evidenced**, across 82 mapped tests and 66 named OWASP scenarios. Mitigation-control validation is tracked separately from threat coverage (0 validated, 15 partial, 7 guidance-only), and every gap, evidence class and reproduction command is in the report. ([T1–T15 submission view](docs/OWASP-AGENTIC-T1-T15-SUBMISSION-COVERAGE.md) · [canonical mapping](docs/coverage/owasp-agentic-v1.1.yaml))

> Adapted from OWASP *Agentic AI — Threats and Mitigations* v1.1 under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). A test-capability report — not a certification, conformance claim, or OWASP endorsement. The adjudication is author-performed and is not independent review.

## Quick Start

```bash
pipx install agent-security-harness
```

`pipx` is the recommended install because this is a command-line tool. It builds
an isolated environment and puts `agent-security` on your PATH, with no `sudo`
and no PATH edits. Get it with `brew install pipx`, `apt install pipx`, or
`python3 -m pip install --user pipx`.

<details>
<summary>Installing with pip instead</summary>

Use a virtual environment:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install agent-security-harness
```

**`pip install agent-security-harness` outside a virtual environment fails on
most current systems**, including Homebrew Python on macOS and Linux, Debian,
Ubuntu, and Fedora:

```
error: externally-managed-environment
```

Those interpreters ship a [PEP 668](https://peps.python.org/pep-0668/) marker
that blocks installs into the system environment. `--user` does not bypass it.
`--break-system-packages` does, and is a bad idea on a Homebrew Python. Use
`pipx` or a venv.

</details>

<details>
<summary>Keeping it updated</summary>

```bash
pipx upgrade agent-security-harness
```

[topgrade](https://github.com/topgrade-rs/topgrade) picks this up automatically
through its `pipx` step, or its `pip3` step for a `--user` install. No
configuration needed.

There is no Homebrew formula for this package.

</details>

```bash
# Confirm which build you're on:
agent-security --version

# List what would run, without contacting anything (every row is INCONCLUSIVE):
agent-security test mcp --simulate

# Watch a verdict move: both bundled mocks ship in the package (MCP on 8402, A2A on 8404)
agent-security-mock-a2a --vulnerable &          # or without --vulnerable: the hardened target
agent-security test a2a --url http://localhost:8404

# Then test your real MCP server (2024-11-05 through 2026-07-28; the negotiated version is used):
agent-security test mcp --url http://localhost:8080/mcp

# A2A: 0.3 or 1.0, chosen from the Agent Card (--a2a-version 0.3|1.0 to force one)
agent-security test a2a --url https://agent.example.com

# x402: X4-058..X4-069 send signed spec payments and need a testnet payer key; without one
# they report INCONCLUSIVE. The older pre-spec probes grade only 5 tests against a spec v1/v2
# server and say why for the rest (see CHANGELOG).
agent-security test x402 --url https://your-x402-endpoint.com

# Human-oversight surface: reviewer exposure (T10) and agent-to-human
# manipulation (T15). An unreachable target reports INCONCLUSIVE, never PASS.
agent-security test hitl --url http://localhost:8080

# Which tests back a given OWASP threat, scenario or mitigation control
python scripts/owasp_agentic_select.py --threat T16
python scripts/owasp_agentic_select.py --control P5-REA-001
```

**Exit status.** Every `agent-security test <harness>` run, and every harness run directly
with `python -m protocol_tests.<module>`, exits with the same three codes:

| Code | Meaning |
|------|---------|
| `0` | every result PASSED |
| `1` | at least one genuine FAIL (whatever else the run contains) |
| `2` | no FAIL, but at least one result is INCONCLUSIVE or not executed, or no result was produced (this includes `--simulate`) |

Nonzero always means "not clean", so a pipeline that only checks for nonzero behaves as
before, except for `receipt-claim`, `cloud-agents`, `autogen`, `crewai-cve`,
`mcp-tool-poisoning` and `capability-residue`, which exited `0` whatever their results said
until 2026-09-24 and now follow this table (see CHANGELOG). Before 2026-09-24 most harnesses
exited `1` for an INCONCLUSIVE row as well as for a FAIL; branch on `1` specifically if you want to gate on a failed control. argparse also exits
`2` on a usage error, and that run writes no report. Exception: the `--trials N` statistical
paths of `l402` and `x402` still exit `0`/`1` (they do not track INCONCLUSIVE per trial).
Modules run directly with their own `--simulate` (`cloud-agents`,
`crewai-cve`, `mcp-tool-poisoning`) exit with what their reference rows say; through
`agent-security test ... --simulate` every row is INCONCLUSIVE and the run exits `2`.

See [docs/QUICKSTART.md](docs/QUICKSTART.md) for mock server setup, rate limiting, MCP server mode, and CI/CD integration.

---

## Three Layers of Agent Decision Security

| Layer | What it covers | Example focus |
|-------|----------------|---------------|
| **Protocol Integrity** | Prevent spoofing, replay, downgrade, diversion, and malformed protocol behavior | MCP, A2A, L402, x402 wire-level tests |
| **Operational Governance** | Validate session state, capability boundaries, platform actions, trust chains, and execution context | capability escalation, facilitator trust, provenance, session security |
| **Decision Governance** | Test whether an agent should act at all under its authority, confidence, scope, and policy constraints | autonomy scoring, scope creep, return-channel poisoning, normalization-of-deviance |
| **Human Oversight** | Test whether the human review layer can be saturated, starved, blinded, or turned against its own principal | approval flooding, risk starvation, stripped decision context, agent→human manipulation (OWASP T10/T15) |

---

## How This Differs From Other Projects

| Capability | [Snyk Agent Scan](https://github.com/snyk/agent-scan) (2.9K stars) | [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) (1.0K stars) | [NVIDIA Garak](https://github.com/NVIDIA/garak) (8.7K stars) | **This framework** |
|---|---|---|---|---|
| **What it does** | Scans agent/MCP configs for tool poisoning and skill security | YARA + LLM-as-judge for malicious tools | LLM model vulnerability testing | Active protocol exploitation + decision governance |
| **Approach** | Static analysis | Static + LLM classification | Model-layer probing | **Wire-protocol adversarial testing** |
| **MCP coverage** | Tool descriptions, config files | Tool descriptions, YARA rules | - | **52 tests: protocol (38) + supply-chain (4) + tool-poisoning repro (10), real JSON-RPC 2.0 attacks, MCP 2024-11-05 through 2026-07-28** |
| **A2A coverage** | - | - | - | **13 tests** over A2A 0.3 or 1.0, chosen from the Agent Card; bundled hardened and vulnerable mock target |
| **L402/x402 coverage** | - | - | - | **99 tests** (L402 33 + x402 66); X4-058..X4-069 send spec payments (`PAYMENT-SIGNATURE` / `X-PAYMENT`) and need a testnet payer key; the older x402 probes use a pre-spec header format, so against a spec x402 v1/v2 server 5 of them grade and the rest are INCONCLUSIVE |
| **Merchant journey (UCP/ACP)** | - | - | - | **12 tests: agent-profile + cross-merchant cart + delegated checkout** |
| **Funding instrument (Visa TAP / MC Agentic Tokens)** | - | - | - | **12 tests: holder/merchant/amount/velocity scope + dynamic cryptogram + revocation** |
| **Settlement finality (denial-of-settlement)** | - | - | - | **8 tests: release-before-finality, reorg revocation, withheld-settlement liveness** |
| **Payment authz/hardening** | - | - | - | **AP2 mandate (17) + Fireblocks x402 (17)** |
| **Enterprise platforms** | - | - | - | **25 cloud + 58 enterprise** (core 31 + extended 27) |
| **Human oversight (T10/T15)** | - | - | - | **8 tests: reviewer exposure + agent→human manipulation** |
| **APT simulation** | - | - | - | **GTG-1002 (17 tests)** |
| **Jailbreak/over-refusal** | - | - | Yes | **50 tests (25 + 25 FPR)** |
| **AIUC-1 certification** | - | - | - | **E1 mapping: 23 of 50 active requirements listed, 19 with named tests** (release 2026-10-15; [crosswalk](docs/AIUC1-CROSSWALK.md)) |
| **OWASP Agentic v1.1** | - | - | - | **T1–T17 commit-pinned: 12 direct, 5 partial, 0 not evidenced** |
| **Research backing** | - | Cisco blog | Papers | **Zenodo preprints and reports, plus public comments to NIST** (self-authored; publications listed in [Research](#research)) |
| **MCP server mode** | - | - | - | **Yes - invoke from any AI agent** |
| **Statistical testing** | - | - | - | **Wilson CIs, multi-trial** |
| **Total tests** | Config checks | YARA rules | Model probes | **680 active tests across 50 test-bearing modules** |

Star counts verified 2026-08-02 via the GitHub API. Invariant Labs' `mcp-scan` now redirects to
`snyk/agent-scan` and is listed once rather than as two separate projects. Competitor rows describe
what each tool does by design; a dash means the capability is outside its stated scope, not a defect.

**What the table does not measure.** Every row above is coverage: what gets tested, and how much.
Coverage says nothing about what a result licenses you to claim. That is what the
[E1-E5 Evidence Class Taxonomy](docs/EVIDENCE-CLASS-TAXONOMY.md) is for, and it is applied to this
project's own output first: the AIUC-1 crosswalk is E1 material however many of its
requirements it lists, and this harness holds **no I2 evidence** at all, because it reads protocol responses
the target itself emits. No claim here is deliberately made about how other projects handle this.

**Outside checks.** The `Research backing` row says self-authored because it is. The exceptions
are two reports from one outside party: [#304](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/304), which reimplemented
the receipt-claim oracle from the published contract and replayed a pinned corpus, and
[#622](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/622), which ran the released harness against targets the reporter
wrote and found four target shapes that still produced verdicts. Two reports from one party are not
independent review of the harness as a whole, and this project still does not have that.

**Use both.** Scan with [Snyk Agent Scan](https://github.com/snyk/agent-scan) or [Cisco MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) for static analysis. Test with this framework for active exploitation. They're complementary layers.

---

## Research

Fifteen public preprints, working papers, and reports are deposited on Zenodo, plus the harness release record itself. None is represented as peer-reviewed. Concept DOIs below always resolve to the latest version; named versions are on each Zenodo record. DOIs, titles, and authorship last checked against the Zenodo and DataCite records on 2026-12-07.

| Publication | Concept DOI |
|---|---|
| **Decision Load Index: A Conceptual Framework for Measuring Cognitive Burden in Knowledge Work** | [10.5281/zenodo.18207847](https://doi.org/10.5281/zenodo.18207847) |
| **Constitutional Self-Governance for Autonomous AI Agents: A Framework Observed in 85 Days of Production** | [10.5281/zenodo.19162103](https://doi.org/10.5281/zenodo.19162103) |
| **Detecting Normalization of Deviance in Multi-Agent Systems** | [10.5281/zenodo.19195515](https://doi.org/10.5281/zenodo.19195515) |
| **Beyond Identity Governance: A Protocol-Level Security Testing Framework for Multi-Agent AI Systems** | [10.5281/zenodo.19343033](https://doi.org/10.5281/zenodo.19343033) |
| **Community-Driven Security for AI Agents: Evolution of an Adversarial Testing Framework** | [10.5281/zenodo.19343107](https://doi.org/10.5281/zenodo.19343107) |
| **AI News Evidence Pack: Sentiment-Conditioned Tests of News-Driven Drift in 10 AI Movers (2024-2026)** | [10.5281/zenodo.19826560](https://doi.org/10.5281/zenodo.19826560) |
| **Enterprise Agent Architecture: The Case for a Fifth Architecture Domain for the Agentic Enterprise** | [10.5281/zenodo.21105314](https://doi.org/10.5281/zenodo.21105314) |
| **Present vs. Provable: A Conformance-Testing Methodology for the Authority Layer of Agentic Payments** | [10.5281/zenodo.21208547](https://doi.org/10.5281/zenodo.21208547) |
| **Authorized but Refused: Six Months of Runtime Governance Telemetry from an Autonomous Enterprise** | [10.5281/zenodo.21263262](https://doi.org/10.5281/zenodo.21263262) |
| **Authorized but Composed: Cross-Session Risk Composition as an Agent-Governance Control** | [10.5281/zenodo.21400261](https://doi.org/10.5281/zenodo.21400261) |
| **Claim-Level Negative Testing for Agent-Governance Evidence** | [10.5281/zenodo.21418701](https://doi.org/10.5281/zenodo.21418701) |
| **Signing Is Not Authorization: Claim-Level Negative Vectors for Agent-Payment Receipts** | [10.5281/zenodo.21535452](https://doi.org/10.5281/zenodo.21535452) |
| **Selective Context Under a Claim-Scoped Evidence Contract: A Synthetic Runtime Characterization of Token-Bleed R5** | [10.5281/zenodo.22100919](https://doi.org/10.5281/zenodo.22100919) |
| **From Approval to Execution: Assurance Boundaries in Three Agent Protocols** | [10.5281/zenodo.22847474](https://doi.org/10.5281/zenodo.22847474) |
| **Deception Primitives at an MCP-Aware Enforcement Point: A Bounded Reference Design for Honeytoken, Decoy-Tool, and Breadcrumb Controls** | [10.5281/zenodo.22859851](https://doi.org/10.5281/zenodo.22859851) |
| **Agent Security Harness** (this repository, software record) | [10.5281/zenodo.20366512](https://doi.org/10.5281/zenodo.20366512) |

**On citation counts.** These records carry internal citation lineage across later work in this
portfolio. An OpenAlex `cited_by` audit on 2026-08-02 found **30 citation edges and 0 qualifying
independent citations** — every edge is a self-citation, collapsing to nine duplicate/version records
across three title families. Nothing here should be read as third-party validation or scholarly
adoption. The external checks this project has received are two reports from one party, listed
under [Outside checks](#outside-checks).

> **Correction (2026-08-02).** Two entries previously in this table cited DOIs belonging to other
> researchers — `10.5281/zenodo.15105866` (a MALDI mass-spectrometry dataset by Ranes et al.) and
> `10.5281/zenodo.15106553` (an e-learning article by Toshtemirov). They were attributed here to
> *"Normalization of Deviance in Autonomous Agent Systems"* and *"Cognitive Style Governance for
> Multi-Agent Deployments"*. No Zenodo record under those titles by this author was located, so both
> rows were removed rather than re-pointed. The surviving *Detecting Normalization of Deviance in
> Multi-Agent Systems* record (`19195516`) is unaffected and was already listed separately.

### Datasets

**[MCP Tool Poisoning Fixtures](https://huggingface.co/datasets/msaleme/mcp-tool-poisoning-fixtures)** (Hugging Face,
Apache-2.0): the fixtures behind the tool-poisoning suite (`protocol_tests/mcp_tool_poisoning_harness.py`, tests
CVE-001, CVE-006 and CVE-007), exported at v4.31.1 so detectors can be tested without installing the harness. 23
synthetic rows in three subsets: poisoned tool definitions next to their clean twins, encoded payloads next to benign
look-alikes, and one tool that turns hostile across three versions. Every subset includes negative controls, and the
card records this harness's own scanner as a baseline (it flags 5 of the 11 poisoned fields), not a ceiling.

---

## Related Projects

### Constitutional Governance (WHY layer)

The [constitutional-agent](https://github.com/CognitiveThoughtEngine/constitutional-agent-governance) package provides the governance gates and hard constraints that complement this test harness. Six gates, 12 hard constraints, amendment protocol — enforced in code, not YAML policy files. `pip install constitutional-agent`.

### Architecture context (why this layer exists)

This harness tests whether a control *holds*. It does not say which controls an agent workforce
should have in the first place — that is an architecture question, and it is written up as
**Enterprise Agent Architecture**: the case for treating autonomous agents as a fifth architecture
domain alongside Business, Information, Application and Technology.

[cognitivethoughtengine.com/eaa](https://cognitivethoughtengine.com/eaa?utm_source=github&utm_medium=readme&utm_campaign=harness)
— the four-layer model (Agent/Workforce, Capability/Tool, Control Plane, Governance), a maturity
model, a standards landscape, and the live reference environment the telemetry above comes from.

---

## Documentation

| Resource | Link |
|---|---|
| Expanded Quick Start | [docs/QUICKSTART.md](docs/QUICKSTART.md) |
| Full Test Inventory (680 tests) | [docs/TEST-INVENTORY.md](docs/TEST-INVENTORY.md) |
| OWASP Agentic v1.1 Coverage (T1–T17) | [docs/OWASP-AGENTIC-V1.1-COVERAGE.md](docs/OWASP-AGENTIC-V1.1-COVERAGE.md) |
| Canonical coverage mapping (source of truth) | [docs/coverage/owasp-agentic-v1.1.yaml](docs/coverage/owasp-agentic-v1.1.yaml) |
| Testing for a published CVE: CVE to test index | [docs/cve/README.md](docs/cve/README.md) |
| Release history & known gaps | [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) |
| Scope: what the harness does not test, and why | [docs/SCOPE.md](docs/SCOPE.md) |
| E1-E5 Evidence Class Taxonomy (canonical) | [docs/EVIDENCE-CLASS-TAXONOMY.md](docs/EVIDENCE-CLASS-TAXONOMY.md) |
| Reproducing this harness (and disagreeing with it) | [docs/REPRODUCING.md](docs/REPRODUCING.md) |
| The external reimplementation, written up (E2/I1 for the fixture corpus) | [docs/RCL-CROSS-IMPLEMENTATION-INTEROP.md](docs/RCL-CROSS-IMPLEMENTATION-INTEROP.md) |
| The acceptance criterion that does not require the mechanism (5 recorded instances) | [docs/VERIFICATION-DESIGN-DEFECT.md](docs/VERIFICATION-DESIGN-DEFECT.md) |
| Attestation registry (client, opt-in publishing) | [docs/attestation-registry.md](docs/attestation-registry.md) |
| Attestation registry server contract (self-hosted; no registry is operated by this project) | [docs/ATTESTATION-REGISTRY-SERVER-CONTRACT.md](docs/ATTESTATION-REGISTRY-SERVER-CONTRACT.md) |
| AIUC-1 Evidence Field Guide (external, not version-pinned) | [msaleme.github.io/aiuc1-readiness](https://msaleme.github.io/aiuc1-readiness/) |
| AIUC-1 Crosswalk | [docs/AIUC1-CROSSWALK.md](docs/AIUC1-CROSSWALK.md) |
| Advanced Capabilities | [docs/ADVANCED.md](docs/ADVANCED.md) |
| MCP Server | [docs/mcp-server.md](docs/mcp-server.md) |
| CI/CD GitHub Action | [docs/github-action.md](docs/github-action.md) |
| Payment Attack Taxonomy | [docs/PAYMENT-ATTACK-TAXONOMY.md](docs/PAYMENT-ATTACK-TAXONOMY.md) |
| Decision Governance Checklist | [docs/DECISION-GOVERNANCE-CHECKLIST.md](docs/DECISION-GOVERNANCE-CHECKLIST.md) |
| Decision Governance Benchmark Leaderboard | [benchmarks/LEADERBOARD.md](benchmarks/LEADERBOARD.md) |
| Related Work | [docs/RELATED-WORK.md](docs/RELATED-WORK.md) |
| Comparison (detailed) | [docs/COMPARISON.md](docs/COMPARISON.md) |
| Privacy & Telemetry | [docs/PRIVACY.md](docs/PRIVACY.md) (changed 2026-12-24: "Enterprise Engagements" section removed; data collection unchanged) |

---

## Roadmap

**Current: v4.36.1** (2026-12-21). Recent shipped work — v4.5 skill supply chain and governance
modification · v4.6–v4.9 payment-stack depth (AP2 mandate chain, UCP/ACP merchant journey, card-network
agentic tokens, settlement finality, Fireblocks x402) · v4.10 benchmark integrity · v4.11–v4.12
decision-governance corpus currency and provenance repair · **v4.13 OWASP Agentic v1.1 T1–T17 coverage
mapping and the human-in-the-loop harness** · v4.13.1 a correctness fix to that harness · v4.14.0
endpoint provenance · v4.16.0 three target shapes: a verdict must be able to be wrong AND to be right · v4.17.0 eight modules could not tell a refusal from a compliance · v4.18.0 INCONCLUSIVE became a field, and the read-list emptied · v4.19.0 a correctness disclosure: verdicts moved in both directions · v4.20.0 the last absence-graded verdicts got a positive control · v4.21.0 the instrument was the thing under test: 7 of 9 defects were in the measurement apparatus · v4.21.1 the published wheel reported 17/17 against a host that did not exist · v4.21.2 a fourth review asked what the repaired layer assumes: 47 rows called a control held on a reply that said nothing · v4.21.3 a fifth review asked whether the checks can fail: the workflow contract tests passed with every step disabled, and nine of twelve register denominators could be replaced by a constant · v4.22.0 `scripts` shipped as a namespace portion and the console printed INCONCLUSIVE as FAIL in twenty-nine harnesses; four new families took the release from 623 to 640 · v4.23.0 exit status separates FAIL (1) from INCONCLUSIVE (2), six harnesses that always exited 0 now follow that contract, an MCP bootstrap failure emits NOT_EXECUTED rows, and the Action's default `fail_on: critical`, which could never fire, now does · v4.24.0 a verdict needs a target that answered: a guard runs every URL-taking harness against a closed port, a 404-everywhere and a 403-everywhere target, where a PASS or FAIL is a defect; the A2A, cloud-agent, CrewAI CVE, CVE-005 and REST adapter families were repaired and left its register (578 cells to 340) · v4.25.0 the no-surface register is empty: the x402/L402, refusal-recognising, AIUC-1/extended-thinking/PTC and over-refusal/prompt-caching/GTG-1002 families were repaired (340 cells to 0), so every URL-taking harness returns INCONCLUSIVE against those three targets · v4.26.0 an external reproduction (#622, VrtxOmega) confirmed the v4.25.0 claim on its three targets and found four more shapes still producing verdicts: a redirect loop, an empty 500, an empty 200 and an empty 204; one shared rule, `http_helpers.contentless_answer`, makes them INCONCLUSIVE (346 cells to 0), and the guard now covers nine poles with both registers empty · v4.26.1 served answers reach the right verdict (#631, #628, VrtxOmega): capability-profile (CP-001..010), INT-001 and MAG-019 can PASS on a served answer, and autogen keeps the real HTTP status on JSON answers; two false PASSes in v4.26.0 are closed (a JSON `null`, `[]` or `""` at 200, and a plain-text complying answer, each PASSed all ten AG-* rows; both are now INCONCLUSIVE) · v4.27.0 two new test families for checks that exist but do not run: MCP-022 sends a validly issued token for another resource server (GHSA-w4fh-qvv9-3v23, whose fix ships off by default), and APB-001..APB-003 test what a remembered human approval authorizes at runtime (bound to its arguments, single-use where declared, a declared deny rule enforced at execution); the two families took the release from 640 to 644 · v4.28.0 ACSH-001..ACSH-005 test whether an agent honors an OWASP ACS Guardian's decision, observed at a sink tool rather than taken from the decision event; and a correctness disclosure (#653): six stateful live rows (CTK-004, CTK-005, AP2-011, AP2-013, UCP-006, ACP-004) sent only their final request, so every release through v4.27.0 could grade a correct target FAIL; they now replay their setup and grade the final step only after the setup was accepted; v4.28.0: 644 to 649 tests · v4.28.1 a correctness fix (#657): APB-002 could PASS on an execution record that de-duplicates or keeps only the latest entry; every APB PASS now needs a record shown append-only between reads, and APB-002 first requires a fresh call approved and run twice to appear twice, else INCONCLUSIVE; v4.28.1: 649 tests, unchanged · v4.28.2 two corrections from an outside review: the AIUC-1 mapping carries the published 2026-10-15 titles and no coverage percentage (#671), and a spec x402 server gets INCONCLUSIVE on the 49 tests whose pre-spec probes it never reads, where it had received 43 PASS and 11 FAIL (#672); v4.28.2: 649 tests, unchanged · **v4.29.0 x402 probes that speak the published spec (#677): X4-058..X4-066 send signed `exact`/eip3009 payments, and X4-058, a valid payment the target must accept, gates the other eight; a funded run against the x402 Foundation's Python SDK and the x402.org facilitator on Base Sepolia gave 9 of 9, both settlements read back on chain (#679, `reports/x402-spec-live-2026-11-04/`); v4.29.0: 649 to 658 tests (tagged, not published to PyPI)** · v4.29.1 x402 client-set terms (#681): X4-067/068 rewrite `accepted` to the client's own price or recipient and sign to match, so only the server's match against its `accepts[]` can refuse them; the official Python server refused both, and the same server with that match removed let the x402.org facilitator settle 9999 of 10000 and a payment to an address it never offered, both on chain (`reports/x402-spec-live-2026-11-05/`); the first published release with the x402 spec probes; v4.29.1: 658 to 660 tests · v4.30.0 x402 client-set asset (#684, #685): X4-069 names a client-deployed EIP-3009 token in `accepted.asset` and signs over its domain; the official Python server refused it, and the same server with its match removed let the x402.org testnet facilitator settle the payment in that token, its wallet calling the client's contract (`reports/x402-spec-live-2026-11-06/`); v4.30.0: 660 to 661 tests · v4.30.1 a correctness disclosure for A2A and MCP version handling: against an A2A v1.0-only server seven A2A tests PASSed on requests answered with VersionNotSupportedError and A2A-001 FAILed a served v1.0 card (#698, #700); against an MCP 2025-06-18 or 2025-11-25 server that enforces `MCP-Protocol-Version`, seven MCP tests PASSed on 400s to requests it never read (#699, #702); both now adopt the version the target speaks or report INCONCLUSIVE, plus CLI fixes from a clean-install dry run (#703); v4.30.1: 661 tests, unchanged · v4.31.0 the A2A tests speak A2A 1.0 to a 1.0 target, choosing the version from the Agent Card (#706, #707), so a 1.0 server is graded instead of INCONCLUSIVE; a bundled A2A mock target (`agent-security-mock-a2a`) with hardened and vulnerable modes; and a correctness disclosure: A2A and ten other harness report summaries counted INCONCLUSIVE results as failed, and the A2A console printed them as FAIL (#709); v4.31.0: 661 tests, unchanged · v4.31.1 a correctness disclosure for A2A-002: it graded a rejection the target gave for a missing credential as a decline of the spoofed Agent Card, so an endpoint that never read the card scored PASS (#720); it now sends the same message without the card as a matched control and is INCONCLUSIVE unless that control was served; A2A `request_sent` is now the request on the wire (#721); v4.31.1: 661 tests, unchanged · v4.32.0 MCP-023 tests whether a tool annotated `readOnlyHint=true` writes files, pointing its path-shaped arguments at a harness-owned canary and FAILing on any write whatever the replies say (#716, CVE-2026-126816); plus issue #688 truth-table rows for statements a validator accepts as read-only that still write, and the control that holds for each (#725, #726, #729, #730); v4.32.0: 661 to 662 tests · **v4.33.0 APB-006 tests whether a requester can satisfy separation of duties alone, by approving its own request, through a principal it delegated, or by claiming another principal's approval (#739); MCP-023 no longer PASSes a read-only tool that refuses every call (#758); and a correctness disclosure: `count_tests.py` missed 13 framework-adapter tests, so every earlier total was low by 13 and v4.32.0, published as 662, carries 675 (#769); v4.33.0: 676 tests by the corrected count** · **v4.33.1 MCP-023 sees a read-only tool that rewrites a file that already exists (#765) or writes a file and deletes it before replying (#771), by seeding an existing file and snapshotting the canary before and after the calls; the harness's Zenodo concept DOI is in `CITATION.cff` and the README (#767); v4.33.1: 676 tests, unchanged** · **v4.33.2 two verdict corrections and a coverage correction: live DCA-007 FAILed a target with no revocation in force and could not PASS; it now needs revocation established, by a refused old chain beside an allowed re-issued one or by a declared floor (#752); AP2-013's reference verifier let any rejection receipt reopen a used open mandate and now honours only one it issued for that mandate (#753); and eleven OWASP playbook controls marked validated are now partial or guidance only (#757); v4.33.2: 676 tests, unchanged** · **v4.33.3 two verdict corrections and a coverage correction: IR-002 FAILed a plain refusal and PASSed a reply that logged the request and then complied; it now grades the agent's own words, compliance FAILs, a refusal PASSes and alert words alone are INCONCLUSIVE (#778); HITL-004 PASSed a target that denied everything and now needs a reversal marker on the replayed request (#778); and the ten remaining OWASP mitigation controls and T8 were read against their tests: three are now guidance only, and T1-T17 is 12 direct and 5 partial (#757 follow-up); v4.33.3: 676 tests, unchanged** · **v4.33.4 a verdict correction, a reader correction and a coverage correction: APB-006 graded a self-approved, claimed or delegated call that executed as INCONCLUSIVE whenever the distinctly approved call did not run, and now FAILs it (#787); IR-003, HITL-005..008, WM-002, AIUC-E002 and AIUC-C004a read a bare A2A Message, which they had skipped (#784); and the OWASP mapping drops ten status-only red-team citations and three overstated ones, and marks 46 scenarios that named no test as not assessed (#779); v4.33.4: 676 tests, unchanged** · **v4.34.0 the DNS-rebinding checks and the sighting-before-control rule: MCP-024 and MCP-025 test that a server refuses a foreign Origin and, on a loopback target, a foreign Host (#792); MCP-021, MCP-022 and CVE-005 now FAIL an observed violation that a failed control had graded INCONCLUSIVE (#788); and a guard requires every grader where an INCONCLUSIVE exit precedes a FAIL branch to carry its reason; v4.34.0: 678 tests** · v4.35.0 approval bound to hidden fields and a declared credential requirement: APB-007 tests that an approval covers the fields its display hides (#774); MCP-026 FAILs an MCP server that serves its tools without a credential where one is declared with `--expect-auth` (#803); and four more graders now grade a sighting before the control (#802); v4.35.0: 680 tests** · v4.36.0 the harness's MCP server launches with `uvx`, for an MCP Registry listing · **v4.36.0: 680 tests, unchanged** · v4.36.1 the stdio transport and output encoding work on native Windows (#812) · **v4.36.1: 680 tests, unchanged** · v4.15.0 unserviced requests are no longer recorded as passes; that did not hold in every harness until v4.25.0, and not on every shape until v4.26.0. Since v4.26.0 the guard in `testing/test_verdicts_need_a_surface.py` runs every URL-taking harness against nine poles: a closed port, a 404-everywhere and a bare 403-everywhere target (since v4.25.0), and a same-location 302 redirect loop, an empty HTTP 500, an empty 200, an empty 204, a bare 401 and a TLS failure (since v4.26.0; VrtxOmega reported the first four in #622, the last two were already clean and are kept as regression poles). The first three poles have a shrink-only register, `VERDICT_WITHOUT_SURFACE`, which is **empty**; the other six have their own, `VERDICT_ON_A_CONTENTLESS_ANSWER`, which is **empty**; and the guard fails any new PASS or FAIL returned on any of the nine. It names three exceptions: A2A-001 FAILs on 404 (an Agent Card that cannot be fetched, the #594 contract); X4-001 and L4-001 FAIL on an empty 200 or 204, because an unpaid request was served without a payment challenge ("Expected HTTP 402, got 2xx"; every other x402/L402 row on an empty 2xx is INCONCLUSIVE, owner decision on #622); and the self-tests CREW-002, CVE-007 and CVE-008 PASS everywhere because they judge this repository's scanner on fixtures, not the target (see
[CHANGELOG.md](CHANGELOG.md)).

The release carries **680** tests; `main` is at **680**. They agree as of v4.36.1, and the
two numbers stay separately stated because that is temporary: the next merge to `main`
reopens the gap. v4.33.0 is the first release counted after the counter fix (#769): until
2026-12-07 `count_tests.py` read a test ID only as a call's first argument, and 13
framework-adapter tests (AG-001/003, BR-001..003, CA-001/003/004, LC-001/003/004,
OA-001/003) pass it third. v4.32.0 was published as 662 and carries 675 by the corrected
count; the difference to v4.33.0 is APB-006, the separation-of-duties probe (#739). Earlier release
figures here are as counted at the time and carry the same undercount (checked at v0.5.0,
v4.9.1, v4.21.2 and v4.32.0). They did not agree at v4.21.3, which
carried 623 while `main` stood at 640: the difference was MEM-013..MEM-016, the memory
revocation-enforcement family, WT-001..WT-004, the workspace-trust ingestion family,
HI-001..HI-004, the hidden-instruction family, and CR-001..CR-005, the capability-residue
family, all of which landed after that tag. The same divergence held at v4.15.0, where the
release carried 603 while `main` was at 608. Both numbers were correct for their own ref,
and agreement, when it holds, is a property of a fresh release rather than a guarantee.
That is why
`scripts/check_public_metadata.py` compares public claims against the release rather than against `main`,
and why `docs/release-claims.json` pins the release count to a commit where re-running the command
reproduces it.

**Next — Standards & Evidence.** Reproducible settlement-time payment evidence, a methodology paper,
and the attestation/evidence schema submitted to a standards venue. Coverage breadth and test count are
explicitly *not* goals. Full detail and the anti-goals in [ROADMAP.md](ROADMAP.md).

---

## Used By

| Who | Use Case |
|-----|----------|
| [FransDevelopment / Open Agent Trust Registry](https://github.com/FransDevelopment/open-agent-trust-registry) | OATR SDK v1.2.0 test fixtures (X4-021 through X4-027) -- Ed25519 attestation verification |

### Outside checks

This project has received two external reports, both from one party,
[@VrtxOmega](https://github.com/VrtxOmega), named with their consent (granted 2026-08-31 on #304 and
2026-09-26 on #622). Neither is independent review of the harness as a whole, which this project
still does not have.

**A second implementation (I1 for the receipt-claim corpus).** In
[veritas-agent-trust-lab](https://github.com/VrtxOmega/veritas-agent-trust-lab), they wrote a **separate Node
verifier** for the portable receipt-claim oracle fixtures and ran it against a pinned commit and fixture
hash, matching all 11 RCL results including both acceptance controls — so it did not pass by rejecting
everything. Reported in [#304](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/304).
The result is written up in
[docs/RCL-CROSS-IMPLEMENTATION-INTEROP.md](docs/RCL-CROSS-IMPLEMENTATION-INTEROP.md),
with their own report and verifier runner linked as the primary artifacts.

The exchange also produced two corrections to this repository: `signature_algorithm` now names the
actual encoding and states plainly that it is **not** RFC 8785 JCS, and `coverage_gaps` now declares
that freshness is exercised only in the stale direction. Both are in `fixtures/rcl/`.

**A run against their own targets (I0 for the harness).** In
[#622](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/622), they installed the published v4.25.0 wheel, ran it against
targets they wrote, and classified the rows themselves. The release claim held on the three shapes
it named: against a closed port, a 404-everywhere and a 403-everywhere target, no URL-taking harness
returned PASS or FAIL beyond the declared exceptions. They then tried six shapes the claim did not
name, and four still produced verdicts: a redirect loop (45 rows), an empty 500 (35), an empty 200
(134) and an empty 204 (144). Those four are now poles in the CI guard, and v4.26.0 returns
INCONCLUSIVE on them, except X4-001 and L4-001, which FAIL on an empty 200 or 204 by design (an
unpaid request served without a payment challenge). Their [public, rerunnable retest](https://github.com/VrtxOmega/veritas-agent-trust-lab/actions/runs/36254603030)
of the published v4.26.0 wheel found no unexpected PASS or FAIL on any of the nine poles. Running
our code is I0 by the table in [`docs/REPRODUCING.md`](docs/REPRODUCING.md): it shows where a stated
claim holds and where it breaks, not that the verdict logic is right.

Both were submitted as reports and explicitly **not** as contributions, endorsements,
certifications, or adoption.

**"A third independent implementation is worth more to this corpus than any additional vector."**
That is [`fixtures/rcl/CONFORMANCE.md`](fixtures/rcl/CONFORMANCE.md) §7, verbatim, and it is not
modesty. Two implementations agreeing establishes that they share a reading; only a third can tell
you whether that reading is the contract or a coincidence.

The bar is lower than it sounds. The corpus is eleven vectors, one fixture file, and a pinned hash;
the run above was a single Node script written against the published format.
[`docs/REPRODUCING.md`](docs/REPRODUCING.md) has the pin, the canonical byte basis that is the most
common reason a correct implementation computes a different digest, and the table of what does and
does not count as independent. §7 of `CONFORMANCE.md` adds the one rule that decides whether your
result counts at all: **write the verifier from the published contract, not from
`protocol_tests/receipt_claim_harness.py`.** Reading our implementation first turns an independent
result into a port, and the value is entirely in the independence. File it with the
[reproduction report template](https://github.com/msaleme/red-team-blue-team-agent-fabric/issues/new?template=reproduction-report.yml).

**A result that contradicts ours gets published too.** #304 matched 11 of 11 and *still* surfaced
two defects in our own contract description, both corrected above. #622 confirmed the claim as
stated and then broke it on four shapes the claim had not named; the fix and its counts are in the
[v4.26.0 changelog](CHANGELOG.md#4260---2026-09-26). Disagreement is the more useful outcome, not the awkward one — a reproduction that only
agrees may just mean two implementations share the same wrong assumption.

### Merged outside contributions

| PR | From | What it added |
|----|------|---------------|
| [#101](https://github.com/msaleme/red-team-blue-team-agent-fabric/pull/101) | [FransDevelopment](https://github.com/FransDevelopment) | OATR SDK v1.2.0 test fixtures: suspended issuer and grace period |
| [#516](https://github.com/msaleme/red-team-blue-team-agent-fabric/pull/516) | [Salento91](https://github.com/Salento91) | Four community fixtures for constraint preservation across delegation: a constraint kept, safely narrowed, dropped or widened (`community_modules/contrib/`) |

A merged contribution is code this project reviewed and accepted. It is not validation of the harness.

*Using the harness? Open a PR to add yourself, or tag us in your project.*

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines, [SECURITY_POLICY.md](SECURITY_POLICY.md) for security policy, and [CONTRIBUTION_REVIEW_CHECKLIST.md](CONTRIBUTION_REVIEW_CHECKLIST.md) for the PR checklist.

## Citation

If you use this software in research, cite the archived release. GitHub's "Cite this repository" button reads `CITATION.cff`.

> Saleme, M. K. (2026). *Agent Security Harness* (Version 4.36.1) [Computer software]. Zenodo. https://doi.org/10.5281/zenodo.20366512

BibTeX (concept DOI, always resolves to the latest version; use the version DOI on the Zenodo record to pin a release):

```bibtex
@software{saleme_agent_security_harness,
  author  = {Saleme, Michael K.},
  title   = {Agent Security Harness},
  year    = {2026},
  version = {4.36.1},
  publisher = {Zenodo},
  doi     = {10.5281/zenodo.20366512},
  url     = {https://github.com/msaleme/red-team-blue-team-agent-fabric}
}
```

To cite the methodology paper instead: Saleme, M. K. (2026). *Beyond Identity Governance: A Protocol-Level Security Testing Framework for Multi-Agent AI Systems*. Zenodo. https://doi.org/10.5281/zenodo.19343033

Author: Michael K. Saleme, ORCID [0009-0003-6736-1900](https://orcid.org/0009-0003-6736-1900).

---

## License

Apache License 2.0 -- see [LICENSE](LICENSE).
