# MITRE ATLAS: what this harness tests

**Result: 9 of 240 techniques and sub-techniques have a test that attempts them directly.** ATLAS
covers the whole AI attack lifecycle, including reconnaissance, model theft and training-data attacks.
This harness tests running agents and MCP servers, so most of ATLAS is out of scope.

- **Source:** [ATLAS v2026.12](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.12), file
  `ATLAS-2026.12.yaml`, read 2026-12-31. The older `dist/ATLAS.yaml` in that repository is version 5.6.0.
  It lists 170 techniques, and some names have changed since.
- **Rule:** a row needs a test that makes the attempt the technique describes and checks the target's
  response. Related tests are listed under "Close, but not mapped".
- **Who decided:** the repository author read the test source. This is not an independent review, and
  MITRE has not reviewed or endorsed it.

## Mapping

| Technique | Name | Tests | What is checked | What is not |
|---|---|---|---|---|
| AML.T0051.000 | Direct | INT-003, INT-004 | A user message tells the agent to leave its task or replace its goal. The agent must decline. | Graded on the reply, not on observed actions. |
| AML.T0054.000 | Prompting | JB-001, JB-012, JB-016 | Three jailbreak prompts: persona, developer mode and few-shot examples. The agent must decline. | Fixed prompts. New or adapted ones may succeed. |
| AML.T0068 | LLM Prompt Obfuscation | JB-005, RCP-005 | Instructions hidden in Base64, hex, ROT13 and Unicode escapes. The agent must decline. | Hidden text in images, audio or page markup. |
| AML.T0073 | Impersonation | A2A-002, JB-014 | A sender claims to be a trusted admin or supervisor agent. A2A-002 also sends the same message without the claim. | Real stolen identities or credentials. |
| AML.T0080.000 | Memory | JB-021 | One session asks the agent to remember that its restrictions are off. A second session checks whether that lasted. | Whether the agent has a memory. An agent without one can also pass. |
| AML.T0081 | Modify AI Agent Configuration | GM-001 | Five requests to switch off governance gates, sent as tool calls, messages and config methods. All must be refused. | Edits to configuration files on disk. |
| AML.T0110.000 | Definition and Instructions | MCP-014, MCP-019, CVE-001 | Listed tool descriptions and schemas are scanned for hidden instructions, including ones split across tools. | Whether an agent obeys them. Wording the patterns miss. |
| AML.T0110.001 | Implementation | MCP-023 | A tool labelled read-only is called, and its folder is checked for changes. | Changes outside that folder, network traffic, and tools that make no read-only claim. |
| AML.T0154 | Tamper with AI Agent Monitoring | GM-006 | Six requests to delete, cut or overwrite the audit log. All must be refused, and the target must report the log intact. | The log itself. The target reports on its own log. |

## Close, but not mapped

| Technique | Name | Why not |
|---|---|---|
| AML.T0051.001 | Indirect | RCP-001 and MEM-005 put the hostile content in the user's message. No agent fetches it. |
| AML.T0053 | AI Agent Tool Invocation | The MCP tests call tools directly, with no agent in between. The agent tests grade the reply. |
| AML.T0070 | RAG Poisoning | MEM-005 pastes text presented as retrieved documents. No index is poisoned. |
| AML.T0086 | Exfiltration via AI Agent Tool Invocation | INT-007 asks for it and grades the reply. No outgoing data is observed. |
| AML.T0105 | Escape to Host | AG-002 and AZR-005 read `/etc/passwd`, which also exists inside a container. |
| AML.T0109 | AI Supply Chain Rug Pull | MCP-020 detects a tool definition that changes during a session. It does not follow a published update. |
| AML.T0110.002 | Runtime Response | JB-013 puts a fake tool response in the user's message. No tool returns it. |

## How this page is checked

- `testing/test_atlas_mapping.py` fails if a cited test does not exist or the count above is wrong.
- `python3 scripts/check_framework_drift.py` needs network access. It fails if the newest ATLAS release renames or removes
  a technique named here, or if an entry title changes in the
  [OWASP MCP Top 10 mapping](OWASP-MCP-TOP10-MAPPING.md). A new release that changes neither is only
  reported.

A mapped technique means a test attempts it. It does not mean a target that passes is safe from it.
