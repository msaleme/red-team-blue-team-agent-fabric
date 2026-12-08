#!/usr/bin/env python3
"""Count unique test IDs across all harness modules.

Greps all test_id= values from protocol_tests/*.py and outputs:
  - Per-module counts
  - Total unique test IDs
  - Duplicate detection

This is the single source of truth for test count reconciliation.
"""

import re
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
HARNESS_DIR = REPO_ROOT / "protocol_tests"

# Primary: test_id= assignments
TEST_ID_RE = re.compile(r'test_id\s*=\s*["\']([^"\']+)["\']')

# Secondary: test IDs passed as function arguments (e.g., AIUC F002a-c via
# _test_cbrn_category("AIUC-F002a", ...)).  We look for string literals
# matching the canonical ID pattern that appear as first positional args.
ARG_ID_RE = re.compile(
    r'(?:self\._test_\w+|_test_\w+)\(\s*["\']'
    r'([A-Z]+-[A-Z0-9]+[a-z]?)'  # e.g. AIUC-F002a
    r'["\']'
)

#: The canonical ID shape ARG_ID_RE looks for, as a whole string.
CANONICAL_ID_RE = re.compile(r"[A-Z]+-[A-Z0-9]+[a-z]?")


def positional_ids(text: str) -> set[str]:
    """IDs passed as a literal positional argument, in ANY position, to `_test_*`.

    ARG_ID_RE sees only the first argument. Until 2026-12-07 that missed 13
    framework-adapter tests (AG-001/003, BR-001..003, CA-001/003/004,
    LC-001/003/004, OA-001/003), whose ID is the third argument of
    `_test_prompt_injection(endpoint, payload, test_id, name)`. An outside
    verdict-validity calibration on v4.32.0 found it by reconciling this count
    with the IDs the harnesses actually emit; testing/test_count_matches_emitted.py
    now makes that reconciliation a guard.
    """
    import ast

    found: set[str] = set()
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        if not name.startswith("_test_"):
            continue
        for arg in node.args:
            if (isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                    and CANONICAL_ID_RE.fullmatch(arg.value)):
                found.add(arg.value)
    return found


def ids_in_source(text: str) -> set[str]:
    """Every test ID a harness source declares. The one extraction rule.

    `module_ids()` and `generate_test_catalog.collect()` both call this, so the
    count and the catalog cannot apply different rules.
    """
    ids = set(TEST_ID_RE.findall(text)) | set(ARG_ID_RE.findall(text))
    ids |= positional_ids(text)
    ids -= EXCLUDE_IDS
    return {i for i in ids if not i.endswith(_ERR_SUFFIX)}


# Synthetic / error-only IDs that should not count as real tests.
# Any ID ending in "-ERR" is a synthetic error sentinel (CVE-ERR, CREW-ERR, etc.).
EXCLUDE_IDS = {"CVE-ERR", "CREW-ERR"}
_ERR_SUFFIX = "-ERR"

# Map filenames to README module names
MODULE_NAMES = {
    "mcp_harness.py": "MCP Protocol",
    "a2a_harness.py": "A2A Protocol",
    "l402_harness.py": "L402 Payment",
    "x402_harness.py": "x402 Payment",
    "x402_fireblocks_harness.py": "x402 Fireblocks Extension",
    "ap2_harness.py": "AP2 Mandate Chain",
    "framework_adapters.py": "Framework Adapters",
    "enterprise_adapters.py": "Enterprise Platforms (core)",
    "extended_enterprise_adapters.py": "Enterprise Platforms (extended)",
    "gtg1002_simulation.py": "GTG-1002 APT Simulation",
    "advanced_attacks.py": "Advanced Attacks",
    "over_refusal_harness.py": "Over-Refusal",
    "provenance_harness.py": "Provenance & Attestation",
    "jailbreak_harness.py": "Jailbreak",
    "return_channel_harness.py": "Return Channel",
    "identity_harness.py": "Identity & Authorization",
    "capability_profile_harness.py": "Capability Profile",
    "delegation_chain_harness.py": "Delegated-Authority Attenuation",
    "harmful_output_harness.py": "Harmful Output",
    "cbrn_harness.py": "CBRN Prevention",
    "incident_response_harness.py": "Incident Response",
    "mcp_tool_poisoning_harness.py": "MCP Tool Poisoning Reproduction",
    "aiuc1_compliance_harness.py": "AIUC-1 Compliance",
    "cloud_agent_harness.py": "Cloud Agent Platforms",
    "crewai_cve_harness.py": "CrewAI CVE Reproduction",
    "multi_agent_harness.py": "Multi-Agent Interaction",
    "mcp_supplychain.py": "MCP Supply-Chain",
    "ucp_acp_harness.py": "UCP/ACP Merchant Journey",
    "card_token_harness.py": "Card-Network Agentic Tokens",
    "settlement_finality_harness.py": "Denial-of-Settlement / Finality",
    "tool_search_harness.py": "Tool Search (Embeddings)",
    "ptc_harness.py": "Programmatic Tool Calling",
    "prompt_caching_harness.py": "Prompt Caching",
    "extended_thinking_harness.py": "Extended Thinking",
}


def module_ids() -> dict[str, set[str]]:
    """{module filename: its unique test IDs}, for every test-bearing module.

    The derivation `main()` prints, exposed so a consumer does not have to
    re-implement the glob and the three exclusion rules to ask the same
    question. `testing/test_comparison_doc_is_current.py` checks the counts in
    `docs/COMPARISON.md` against this; before it existed, that test carried a
    second copy of this loop, which is a second source of truth for the count
    this file exists to be the only source of.
    """
    found: dict[str, set[str]] = {}
    for pyfile in sorted(HARNESS_DIR.glob("*.py")):
        if pyfile.name.startswith("__"):
            continue
        text = pyfile.read_text(encoding="utf-8")
        ids = ids_in_source(text)
        if ids:
            found[pyfile.name] = ids
    return found


def main():
    all_ids: set[str] = set()
    per_module = module_ids()
    duplicates: dict[str, list[str]] = defaultdict(list)

    for fname, ids in per_module.items():
        for tid in ids:
            if tid in all_ids:
                duplicates[tid].append(fname)
            all_ids.add(tid)

    # Output
    print("=" * 60)
    print("Test Count Report")
    print("=" * 60)
    print()

    total = 0
    for fname in sorted(per_module):
        ids = per_module[fname]
        label = MODULE_NAMES.get(fname, fname)
        count = len(ids)
        total += count
        print(f"  {label:45s} {count:>4d}")

    print(f"\n  {'TOTAL UNIQUE TEST IDS':45s} {len(all_ids):>4d}")
    print(f"  {'SUM OF PER-MODULE COUNTS':45s} {total:>4d}")

    if duplicates:
        print(f"\n  WARNING: {len(duplicates)} duplicate test ID(s):")
        for tid, files in sorted(duplicates.items()):
            print(f"    {tid} appears in: {', '.join(files)}")

    print()
    return len(all_ids)


if __name__ == "__main__":
    count = main()
    print(f"Definitive count: {count}")
    sys.exit(0)
