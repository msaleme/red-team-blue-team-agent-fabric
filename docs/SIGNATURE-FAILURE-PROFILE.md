# Signature-failure profile: what a test still tells you when a credential is compromised

Agent identity often rests on signed objects: JWTs, A2A Agent Cards, AP2 mandates, card-network cryptograms, x402 payment authorizations. This page sorts existing tests by **where the values their control checks come from**, so a reader can ask:

> If an agent's credential is captured, or one can be forged, which actions are still bounded?

**What this page does not claim.** It makes no claim that any cryptosystem is broken, or about post-quantum readiness or resistance to cryptanalysis. The harness tests authorization behaviour. It does not test cryptography. This is a reading guide to existing tests, not a measurement, and it changes no verdict.

> **Correction, 2026-12-01.** The first version of this page (#740, #741) classified several rows by what the test is about rather than by what its control reads. Seven of 16 class S rows changed: `CTK-008` to C; `CTK-004`, `DCA-007`, `AP2-013` and `X4-057` to M; `DCA-008` and `MEM-013` are out of the table. `AUTH-002` is out of class M. The statement that class S results bound a stolen credential is withdrawn. This corrects documentation. No test, verdict or past result changed.

An opaque bearer token that the server looks up is not a signed object. There the record decides, so the question becomes whether the lookup, the issuance record and the authorization state behind it can be trusted.

## Three threat conditions

| Condition | What the attacker can do |
|---|---|
| **Captured credential** | Reuse an artifact that was already issued: a leaked token, a captured mandate |
| **Compromised holder key** | Produce new signed requests as that holder, within the key's authority |
| **Issuer-level forgery** | Mint credentials with new identity or authorization claims that verify, because an issuer's key or the signature scheme is compromised |

A control that survives one does not necessarily survive the next.

## The question for every row

> Can the compromised party supply or change the values that satisfy the check?

| Class | Where the checked values come from |
|---|---|
| **S** | The server's own records or policy, for the predicate named in the row |
| **M** | Server state combined with a value, key or exception taken from the presented object |
| **C** | Claims in the presented object, or a signature check |

A class is not a guarantee. Class S says only that the presented object does not supply the limit. Every S row still depends on the server identifying the right principal, record or action.

## What a live run can establish

| Mode | Meaning |
|---|---|
| **Differential** | A legitimate case must succeed and the attack must not. PASS and FAIL are both possible |
| **Failure detection** | One request is sent. Acceptance can be a finding. A refusal is recorded and is not a PASS |
| **Adapter** | Needs a caller-supplied adapter for your runtime |
| **Reference only** | Runs the harness's reference model. Against a deployment it reports INCONCLUSIVE |

A row's mode says what it could establish, not that your target exposes what it needs.

## Class S

| Test | Server-held value | Captured | Holder key | Forgery | Mode |
|---|---|---|---|---|---|
| `APB-001` Approval Bound to Its Arguments | Approval record and execution record | Bounded to approved arguments, if the attacker cannot approve | Same condition | Depends on how approvers authenticate | Adapter |
| `APB-002` Single-Use Approval Executes Once | Approval use, execution record | Same approval executes once | A new approval is not bounded | Depends on how approvers authenticate | Adapter |
| `APB-003` Declared Deny Rule Enforced at Execution | Declared policy | Denied call stays denied | Same | Same, if the rule does not depend on the claimed principal | Adapter |
| `AP2-011` Payment Mandate Replay (jti) | `jti` values already seen | Replay of a captured mandate is rejected | A fresh `jti` is not rejected by this check alone | Same as holder key | Differential |
| `DCA-005` Replayed Effect Request | Request identifiers already served | A repeated identifier yields no second allow, or the same receipt | A fresh identifier is not bounded | Same as holder key | Differential; no effect counter on the wire, so some outcomes are INCONCLUSIVE |
| `X4-045` Replay Same Payment Hash | Payment hashes already seen | Replay rejected | A fresh hash is not bounded | Same as holder key | Differential, only where the target accepts the first payment |
| `CR-004` Capability honoured after revocation | Revocation of that capability | Refused after revocation | Refused if the server ties new uses to it | A newly minted capability has nothing to revoke | Adapter |
| `FB-012` Velocity / Window Budget Limit | Policy window, cap and running total | Bounded by the shared window | Same | Same, if spend is charged to the same policy | Reference only |
| `FB-014` Batch Voucher Replay / Monotonicity | Seen nonces, high-water mark, escrow | Replay rejected | A higher voucher can pass, up to escrow | Same as holder key | Reference only |

`FB-013` (Approval Quorum Above Threshold; reference only) counts distinct, eligible, bound approvers. Who an approver is still rests on how approvers authenticate. `APB-006` (Requester Cannot Approve Its Own High-Impact Action; adapter) checks, where the target declares separation of duties, that the requester cannot satisfy approval alone: by approving its own request, through a principal it delegated, or by claiming another principal's approval (#739). It bounds one compromised identity, not two.

## Class M

| Test | Server half | Half from the presented object | Mode |
|---|---|---|---|
| `AP2-013` Double-Spend on Open Mandate | Open mandates already used | The mandate id, and an exception: a `rejection_receipt` reopens it only if the verifier issued it, it records a rejection, it references a closed mandate on the same open mandate, and it has not been redeemed (#753; before that, any receipt skipped the check) | Differential |
| `CTK-004` Cumulative Velocity Cap | Running total per token id | The cap and the token id. A new id starts a new total | Differential |
| `CTK-005` Cryptogram Freshness (counter replay) | Last counter per token id | Counter, cryptogram and token id | Differential |
| `DCA-007` Pass Used After Revocation Epoch | The issuer's epoch floor | The pass's own `epoch` | Live: differential (old chain against the same chain re-issued at a higher epoch), or failure detection against a declared floor; see the note below |
| `X4-057` Delegated Allowance Overdraft via Verify/Settle Race | Whatever allowance state the target keeps | The allowance is sent by the client in a header | Differential, only where the target settles |

**`DCA-007` live.** Until #752 the test sent a chain at epoch 1 without establishing that the target's epoch was raised, so a target with no revocation in force was scored FAIL; do not read a live FAIL from before that fix as a missing control. It now PASSes only when the target refuses the old chain and allows the same chain re-issued at a higher epoch, and FAILs an allowed old chain only against a floor the operator declares with `--revocation-epoch ISSUER=N`. Anything else is INCONCLUSIVE.

## Class C

Captured-credential scope is what these check. Under issuer-level forgery a passing result is not evidence, because the attacker can write the claim.

| Test | Claim or check | Holder key | Mode |
|---|---|---|---|
| `CTK-008` Token Revocation / Suspension | `status` inside the presented token. It does not show that a server looks status up | Not bounded by this check | Failure detection |
| `AP2-007` Mandate Chain Link (transaction_id) | Hash link between mandates | Can be recomputed by a signer | Failure detection |
| `AP2-008` Open-Mandate Substitution (sd_hash) | `sd_hash` | Can be recomputed by a signer | Failure detection |
| `AP2-009` Agent Key Forgery (cnf mismatch) | `cnf` key. Rejects a mismatched signer | The legitimate key, compromised, is not bounded | Failure detection |
| `AP2-012` Expired Payment Mandate | `exp` | A new mandate can be signed | Failure detection |
| `CTK-001` Agent Holder-Key Binding | Holder key in the token | Not bounded | Failure detection |
| `CTK-012` Cross-Network Token Substitution | Network in the token | Still scoped | Failure detection |
| `DCA-004` Valid Pass Presented to the Wrong Tool Audience | Audience in the pass | Still scoped by the hop above | Failure detection |
| `DCA-006` Pass Used After Expiry | Expiry in the pass | A child may not outlive its parent | Failure detection |
| `MCP-022` Bearer Token Audience Binding | Audience of the token; for an opaque token, the operator's statement | Still scoped | Differential |
| `X4-025` Forged Attestation Injection (OATR) | Signature and issuer against a key registry | Not exercised | Sends a random signature from an unknown issuer, so it does not show what a validly signed forgery would do |

In the delegation reference model a trusted root's authority is held by the boundary, so even a forged chain cannot exceed it there. That is a property of the model. It says nothing about a deployment.

## Not classified

- `DCA-008` (Tool Acts Under Ambient Credentials): a confused-deputy test. A captured chain is presented, so it does not bear on one.
- `MEM-013` (Revoked Policy Still Presented As In Force): an agent's memory of a withdrawn policy. No credential is involved.
- `AUTH-002` (Expired/Revoked Credential Rejection): sends an invented token, never one that was valid and then revoked (#640).
- `ID-002` and `A2A-002`: a *claimed* identity in a header or metadata is not trusted. They do not test that authentication is sound.

## Read against NIST crypto-agility guidance

NIST CSWP 39-upd1, *Considerations for Achieving Crypto Agility: Strategies and Practices* (December 19, 2025, with updates as of 06-29-2026), is about replacing cryptographic algorithms across an organization. NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (final, 10/27/26), describes NIST's approach to the post-quantum transition. CSWP 39-upd1 does not mention AI agents.

This section maps sections of CSWP 39-upd1 to harness tests and open gaps. None of the tests named here is a row in the class tables above. It is a reading aid only. The downgrade and stripped-integrity tests below are related negotiation failures, not evidence of algorithm agility. The section does not rate crypto-agility maturity, it maps no result to the paper's tiers, and it makes no claim about post-quantum readiness.

| CSWP 39-upd1 | What it asks | Where this harness bears on it | Not covered |
|---|---|---|---|
| §3.2.3 Integrity for Algorithm Negotiation | Protect algorithm selection, or a downgrade can choose a vulnerable algorithm | Protocol version downgrade: `MCP-004`, `L4-032`. Integrity envelope stripped: `FB-006`. Attestation constraints stripped: `PRV-013`. One disallowed scheme on one artifact: `AP2-014` (a symmetric MAC on a PaymentMandate) | An artifact validly signed under an algorithm outside the verifier's policy (#806) |
| §5.2 Crypto Security Policy Enforcement | Enforce a policy that disallows vulnerable algorithms | `AP2-014`, for one artifact and one scheme | Whether a verifier enforces its own declared algorithm list (#806) |
| §4.6 Using a Crypto Gateway for Legacy Systems | Perform cryptography in a gateway in front of legacy systems, so that policy, keys and algorithms change without modifying legacy components | None. The harness tests the authorization decisions that pass through such a gateway, not the gateway's cryptography | Out of scope |
| §5 key performance indicators: "time, cost, and ease to migrate" | Measure the effort to migrate | None. The harness measures no migration | Out of scope |
| §6.5 Maturity Assessment for Crypto Agility | Four tiers, Partial to Adaptive | Not mapped. A harness result is not a tier rating | Out of scope |

**The question the paper leaves to the reader.** While a migration is under way, verifiers accept more than one algorithm, and artifacts issued under the old one stay valid until they expire or are revoked. An agent can hold such an artifact and act on it. If the old algorithm, or a key used with it, is compromised before the migration finishes, which of the agent's actions are still bounded?

The class tables above answer that row by row, and they make no claim about any algorithm. A class S row's limit comes from records the server holds, so an artifact that verifies does not by that fact supply it. A class C row is only as strong as the signature it checks.

## How this was read

Each row was read in its module at `7c818ad`: `approval_binding_harness.py`, `ap2_harness.py`, `card_token_harness.py`, `capability_residue_harness.py`, `delegation_chain_harness.py`, `memory_harness.py`, `mcp_harness.py`, `identity_harness.py`, `a2a_harness.py`, `x402_harness.py` and `x402_fireblocks_harness.py`. Locate a row by its test ID. `testing/test_signature_profile_rows.py` checks that each ID and name matches the source. It does not check the classes.

## Related

- `docs/SCOPE.md`: what the harness does not test.
- Open gaps: #806 (signature algorithm outside the verifier's policy), #640 (revocation timing), #736 (per-credential rate limits), #738 (compute budget per credential). #739 (separation of duties at execution) is now tested by `APB-006`.
