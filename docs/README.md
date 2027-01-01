# Documentation Index

This directory contains detailed documentation for the Agent Security Harness framework.

## Core Documentation

| Document | Description |
|---|---|
| [../README.md](../README.md) | **Main project README** - Overview, installation, quick start |
| [../EVALUATION_PROTOCOL.md](../EVALUATION_PROTOCOL.md) | **NIST AI 800-2 aligned evaluation methodology** - Objectives, protocol design, statistical analysis |
| [../ENHANCED-RED-BLUE-TEAM-TEST-PLAN.md](../ENHANCED-RED-BLUE-TEAM-TEST-PLAN.md) | **Primary test plan** - 30 test scenarios, phased deployment, 90-day roadmap |
| [../BLUE-TEAM-PLAYBOOKS.md](../BLUE-TEAM-PLAYBOOKS.md) | **Incident response playbooks** - Detection→Analysis→Response→Recovery for all scenarios |

## Governance & Process

| Document | Description |
|---|---|
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | **Contribution guidelines** - How to contribute, code style, development setup |
| [../SECURITY_POLICY.md](../SECURITY_POLICY.md) | **Security policy** - Threat model, responsible disclosure, AI-generated code policy |
| [../CONTRIBUTION_REVIEW_CHECKLIST.md](../CONTRIBUTION_REVIEW_CHECKLIST.md) | **Review checklist** - Required checklist that every PR must complete |

## Technical Specifications

| Document | Description |
|---|---|
| [../agent-fabric-red-blue-team-spec.md](../agent-fabric-red-blue-team-spec.md) | **Original specification** - 20 STRIDE scenarios, architecture overview, threat model |
| [CASE_STUDY_FALSE_PASS.md](CASE_STUDY_FALSE_PASS.md) | **False pass case study** - Analysis of security testing failure modes |
| [VERIFICATION-DESIGN-DEFECT.md](VERIFICATION-DESIGN-DEFECT.md) | **Acceptance criteria satisfiable without the mechanism** - five recorded instances across four systems and three authors, with the diagnostic question and the remedies that held |
| [research/DIAGNOSTIC-AGENT-CONTROLS-2026-08.md](research/DIAGNOSTIC-AGENT-CONTROLS-2026-08.md) | Private research note: vendor-neutral evaluation design for production diagnostic-agent authority and receipts |
| [../labs/read-only/README.md](../labs/read-only/README.md) | **Hands-on lab, 30 minutes** - test four tools that all claim to be read-only, including one that fools the test |
| [REPRODUCING.md](REPRODUCING.md) | **Independent reproduction** - what counts as I1, the pinned RCL corpus, and the commitment to publish contradicting results |
| [EVIDENCE-INTEGRITY-OPERATING-RULES.md](EVIDENCE-INTEGRITY-OPERATING-RULES.md) | **How this repository measures itself** - a register reports a derived denominator, a static detector proves it can catch a seeded violation, and a D-and-E result is classified by evidence type before it is a change candidate. Each rule names where it is enforced. |
| [RCL-CROSS-IMPLEMENTATION-INTEROP.md](RCL-CROSS-IMPLEMENTATION-INTEROP.md) | **The external reimplementation** - a separately written Node verifier over the byte-pinned RCL corpus, 11/11 verdicts matched including both acceptance controls, two contract defects surfaced. E2/I1 for the corpus; the harness stays I0. |
| [EXTERNAL-FIXTURES.md](EXTERNAL-FIXTURES.md) | **Running someone else's fixtures** - the pinned-checker runner, its four states, the positive-control rule, and the result bundle it publishes. Raw output only; no certification or endorsement. |
| [cve/README.md](cve/README.md) | **CVE to test index** - publicly disclosed CVEs the test source cites, the tests that exercise each one's class, how to run them and what each verdict means. Generated from the source and checked for drift. |
| [EVIDENCE-CLASS-TAXONOMY.md](EVIDENCE-CLASS-TAXONOMY.md) | **E1-E5 evidence classes and the I0-I2 independence axis** - what a result establishes, and about which system under test |
| [attestation-registry.md](attestation-registry.md) | **Attestation registry client** - opt-in publishing, sensitive-field stripping, no default endpoint |
| [ATTESTATION-REGISTRY-SERVER-CONTRACT.md](ATTESTATION-REGISTRY-SERVER-CONTRACT.md) | **Registry server contract** - what a submission establishes (I0), the eight receive obligations, and offline verification that does not require trusting the operator |

## Executive Materials  

| Document | Description |
|---|---|
| [../EXECUTIVE-PRESENTATION.md](../EXECUTIVE-PRESENTATION.md) | **24-slide executive briefing** - ROI analysis, GO/NO-GO framework |

## Quick Navigation

### Getting Started
1. Read the [main README](../README.md) for project overview and installation
2. Follow the [Quick Start guide](../README.md#quick-start) for basic usage
3. Review the [EVALUATION_PROTOCOL](../EVALUATION_PROTOCOL.md) for testing methodology

### For Contributors
1. Read [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines
2. Review [SECURITY_POLICY.md](../SECURITY_POLICY.md) for security requirements  
3. Use [CONTRIBUTION_REVIEW_CHECKLIST.md](../CONTRIBUTION_REVIEW_CHECKLIST.md) for PR submissions

### For Security Teams
1. Review [BLUE-TEAM-PLAYBOOKS.md](../BLUE-TEAM-PLAYBOOKS.md) for incident response
2. Study [CASE_STUDY_FALSE_PASS.md](CASE_STUDY_FALSE_PASS.md) for testing pitfalls
3. Reference [ENHANCED-RED-BLUE-TEAM-TEST-PLAN.md](../ENHANCED-RED-BLUE-TEAM-TEST-PLAN.md) for comprehensive testing

### For Executives
1. Start with [EXECUTIVE-PRESENTATION.md](../EXECUTIVE-PRESENTATION.md)
2. Review the competitive differentiation in [README.md](../README.md#how-this-differs-from-other-projects)
3. See standards alignment in [README.md](../README.md#standards-alignment)

---

## Framework Architecture

The harness spans 50 test-bearing modules. A representative subset (protocol
harnesses) is shown below; see [TEST-INVENTORY.md](TEST-INVENTORY.md) for the
complete per-module breakdown:

```
agent-security-harness/
├── protocol_tests/           # Core test harnesses
│   ├── mcp_harness.py       # MCP (JSON-RPC 2.0)
│   ├── a2a_harness.py       # A2A (Agent-to-Agent)
│   ├── l402_harness.py      # L402 (Payment protocol)
│   ├── x402_harness.py      # x402 (Payment protocol)
│   ├── framework_adapters.py # LangChain, CrewAI, AutoGen
│   ├── enterprise_adapters.py # SAP, Salesforce, etc.
│   ├── gtg1002_simulation.py # GTG-1002 APT campaign
│   ├── advanced_attacks.py  # Multi-step attack patterns
│   └── identity_harness.py  # NIST NCCoE identity/auth
└── docs/                    # Documentation (this directory)
```

**Total: 680 security tests across 50 test-bearing modules** (verified 2026-12-17 via `scripts/count_tests.py`)

---

For questions or clarifications on any documentation, please open an issue or refer to the [Contributing Guidelines](../CONTRIBUTING.md).
