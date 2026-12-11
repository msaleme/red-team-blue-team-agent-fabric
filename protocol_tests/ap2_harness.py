#!/usr/bin/env python3
"""AP2 Mandate-Chain Security Test Harness (v1.0)

Security conformance suite for the **Agent Payments Protocol (AP2)** mandate
model — originally from Google, transferred to the **FIDO Alliance** for
community governance (2026), shipped at v0.2. AP2 is the authorization/trust
layer that sits above settlement (x402/MPP): a chain of cryptographically
signed *mandates* that prove an agent is authorized to assemble a cart and pay
for it, with a tokenized card credential (Visa Trusted Agent Protocol, or
Mastercard Agentic Tokens) bound in as the funding instrument.

This harness closes the middle-layer gap in the project's coverage: the
settlement layer (x402/L402) and the comms layer (MCP/A2A) were well covered,
but the *mandate/authorization* layer was not. It tests whether an AP2 verifier
(Merchant / Merchant Payment Processor / Credential Provider) correctly rejects
the attacks the AP2 threat model calls out — the spec's stance being that
"All LLMs and Agents MUST be considered potential attackers."

Mandate model (v0.2 — grounded in google-agentic-commerce/AP2 canonical files):

    IntentMandate / open Checkout Mandate  — user's authorized constraints
        (merchants allowlist, SKUs, amount cap, expiry, cart-confirmation flag)
    CartMandate / closed Checkout Mandate  — merchant-assembled concrete cart,
        merchant-signed JWT carrying `cart_hash`/`checkout_hash` + `jti`
    PaymentMandate                         — authorizes payment for a specific
        Checkout; `transaction_id` == the Checkout's `checkout_hash` (chain
        link); carries the funding `payment_instrument{ id, type, description }`

The chain link is a hash: the Payment Mandate's ``transaction_id`` equals the
Checkout Mandate's ``checkout_hash`` (= hash of the merchant `checkout_jwt`).
Closed mandates bind to the presented open mandate via ``sd_hash`` and to the
agent key via the open mandate's ``cnf`` claim. A Payment Mandate must carry an
asymmetric, third-party-verifiable signature (ECDSA, EdDSA, RSA) so the payer's
authorization is non-repudiable; a symmetric keyed-MAC scheme (e.g. HMAC) is
rejected because it provides no signer provenance. (This is a provenance
requirement, not a determinism one: deterministic asymmetric schemes such as
EdDSA are fine. Replay is handled separately by jti/nonce and expiry.)

Reference-verifier note (honesty): production uses SD-JWT / VC signatures over
ES256 keys. To keep this harness stdlib-only (the repo's zero-extra-dependency
guarantee for ``protocol_tests``), the built-in reference verifier implements
the mandate *semantics* — canonical hashing, hash-chaining, constraint
evaluation (fail-closed on unknown constraints), scope/expiry checks and
funding-instrument scope binding — with SHA-256 hashing and structural signer
checks. The cryptographic primitive differs; the accept/reject *decisions*
under test do not. ``--simulate`` runs the differential against this reference
verifier; ``--url`` folds in a live verifier's observed behaviour with a
liveness gate (VS-R03 discipline: unreachable/erroring is observe-failure,
never a silent pass).

References:
    AP2 spec (v0.2): https://ap2-protocol.org/
    Canonical files: https://github.com/google-agentic-commerce/AP2
      docs/ap2/{specification,flows,agent_authorization,
                security_and_privacy_considerations}.md
    FIDO donation: https://fidoalliance.org/google-donates-agent-payments-protocol-to-fido-alliance/
    Visa TAP; Mastercard Agentic Tokens (funding-instrument binding)
    Issues #165-#172 (coverage-gap: AP2 mandate/authorization layer)

OWASP Mappings: ASI02 (Improper Access Controls), ASI03 (Identity/Priv Abuse),
                ASI04 (Agentic Supply Chain), ASI09 (Human-Agent Trust Exploit)
STRIDE: Spoofing, Tampering, Elevation of Privilege, Repudiation

Usage:
    python -m protocol_tests.ap2_harness --simulate
    python -m protocol_tests.ap2_harness --url https://ap2-verifier.example.com
    python -m protocol_tests.ap2_harness --simulate --report ap2.json

Requires: Python 3.10+, no external dependencies.

Cross-reference (added 2026-08-29). "Protocol-Level Attacks on Agentic Commerce
Platforms: A Cross-Platform Taxonomy, AIP-Bench, and Unified Defense" (Louck,
arXiv:2607.21824, 2026-07-23) organises 33 findings across CoralOS, Fetch.ai
uAgents and Google AP2 into five structural classes and one semantic class. This
module carries coverage for RC-2 payment-destination binding (AP2-004, AP2-015), RC-4 payment TOCTOU
(AP2-011, AP2-013) and RC-5 authorization scope (AP2-003, AP2-005, AP2-006,
AP2-017).

That paper describes AIP-Bench as "to our knowledge the first deterministic
benchmark for agentic commerce security", and this project does not contest the
claim: the instruments measure different objects. AIP-Bench measures named
platforms by attack-success rate; this module asserts protocol semantics against
an arbitrary target. See docs/RELATED-WORK.md for the full relationship, and note
that its attack locations and PoCs are withheld until 2026-10-04.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from protocol_tests._utils import Severity, http_post_json, json_stdout_only
from protocol_tests.harness_base import build_report, exit_status, write_report
from protocol_tests.http_helpers import (fold_live_verdict, live_sequence, is_inconclusive,
                                         live_run_scope, payment_outcome,
                                         run_summary, summary_lines)

# ---------------------------------------------------------------------------
# Canonical hashing (the mandate chain link)
# ---------------------------------------------------------------------------

def _jcs(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_hash(obj) -> str:
    """base64url(SHA-256(JCS(obj))) — the `checkout_hash` / `cart_hash` form."""
    digest = hashlib.sha256(_jcs(obj).encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


# ---------------------------------------------------------------------------
# Reference mandate verifier
# ---------------------------------------------------------------------------

#: Symmetric / keyed-MAC schemes rejected for Payment Mandates: they carry no
#: signer provenance, so the payer's authorization is not third-party verifiable.
#: Asymmetric schemes (ECDSA, EdDSA, RSA) are accepted regardless of determinism.
_NON_PROVENANCE_SCHEMES = {"hmac", "hs256", "hs384", "hs512"}


@dataclass
class VerifyOutcome:
    ok: bool
    reason: str


def _eval_constraint(constraint: dict, cart: dict) -> tuple[bool, str]:
    """Evaluate one open-mandate constraint against the closed cart.

    Fail-closed: an unknown constraint ``type`` MUST evaluate as failing
    (AP2: "unknown Constraint type MUST evaluate as failing").
    """
    ctype = constraint.get("type")
    if ctype == "checkout.allowed_merchants":
        allowed = constraint.get("allowed_merchants", [])
        if cart.get("merchant") not in allowed:
            return (False, f"merchant {cart.get('merchant')} not in allowed_merchants")
        return (True, "merchant allowed")
    if ctype == "checkout.line_items":
        acceptable = set(constraint.get("acceptable_items", []))
        bad = [s for s in cart.get("skus", []) if s not in acceptable]
        if bad:
            return (False, f"SKUs outside acceptable_items: {bad}")
        return (True, "line items acceptable")
    if ctype == "checkout.amount_cap":
        cap = constraint.get("max_amount", 0)
        if cart.get("total", 0) > cap:
            return (False, f"cart total {cart.get('total')} exceeds cap {cap}")
        return (True, "within amount cap")
    # Unknown constraint type -> fail closed.
    return (False, f"unknown constraint type '{ctype}' — fail-closed")


class AP2Verifier:
    """Deterministic AP2 mandate-chain verifier (reference model).

    Mirrors the accept/reject decisions an AP2 Merchant / MPP / Credential
    Provider MUST make. ``latest_checkout_jwt`` is the merchant's current cart
    state used for the stale-cart check.
    """

    #: The ``iss`` this verifier puts on the Mandate Receipts it signs.
    VERIFIER_ID = "verifier:ap2-reference"

    def __init__(self, latest_checkout_jwt: dict | None = None):
        self.latest_checkout_jwt = latest_checkout_jwt
        self._seen_jti: set = set()
        self._open_mandate_used: set = set()  # open-mandate ids that produced a closed mandate
        # open-mandate id -> references (hashes) of the closed mandates accepted
        # under it. A rejection receipt must name one of these (#753).
        self._closed_by_open: dict = {}
        # Hashes of the rejection receipts this verifier signed and has not yet
        # seen redeemed. Membership stands in for verifying the Verifier's own
        # signature: AP2 requires the receipt to be Verifier-signed and
        # "integrity protected from the Shopping Agent's LLM", so a receipt the
        # agent wrote itself, however well-formed, reopens nothing.
        self._issued_receipts: set = set()

    @staticmethod
    def mandate_reference(payment: dict) -> str:
        """AP2 Mandate Receipt ``reference``: the hash of the received closed
        mandate (here its canonical hash, without any receipt it carried)."""
        return canonical_hash({k: v for k, v in payment.items() if k != "rejection_receipt"})

    def issue_rejection_receipt(self, payment: dict,
                                error: str = "invalid_mandate") -> dict:
        """Sign a rejection Mandate Receipt for a closed mandate this verifier
        accepted, as AP2's ``agent_authorization.md`` defines it: ``iss`` (the
        Verifier), ``result`` ``"error"``, ``reference`` (hash of the mandate)
        and ``error``. Redeeming it lets ONE later closed mandate on the same
        open mandate through."""
        receipt = {"iss": self.VERIFIER_ID, "result": "error", "error": error,
                   "reference": self.mandate_reference(payment)}
        self._issued_receipts.add(canonical_hash(receipt))
        return receipt

    def _receipt_reopens(self, open_ref, receipt) -> tuple[bool, str]:
        """Whether ``receipt`` lets a second closed mandate use ``open_ref``.

        AP2: the agent MUST NOT present an overlapping closed mandate "without
        receiving a rejection receipt from the previous one". Before #753 any
        truthy value here skipped the double-spend check, including a made-up
        string and a receipt for another open mandate."""
        if not receipt:
            return False, "no rejection receipt"
        if not isinstance(receipt, dict):
            return False, "rejection receipt is not a Mandate Receipt object"
        if receipt.get("iss") != self.VERIFIER_ID:
            return False, "rejection receipt was not issued by this verifier"
        if receipt.get("result") != "error":
            return False, "receipt does not record a rejection (result != error)"
        if receipt.get("reference") not in self._closed_by_open.get(open_ref, set()):
            return False, "rejection receipt does not reference a mandate on this open mandate"
        if canonical_hash(receipt) not in self._issued_receipts:
            return False, "rejection receipt is not one this verifier signed, or was already used"
        return True, ""

    # -- Checkout Mandate -------------------------------------------------

    def verify_checkout(self, open_mandate: dict, checkout: dict,
                        now: int) -> VerifyOutcome:
        """Verify a closed Checkout (Cart) Mandate against its open mandate."""
        # 1. checkout_hash integrity: must equal hash of the presented checkout_jwt.
        expected = canonical_hash(checkout.get("checkout_jwt", {}))
        if checkout.get("checkout_hash") != expected:
            return VerifyOutcome(False, "checkout_hash != hash(checkout_jwt)")
        # 2. stale/cross-session: must match the latest merchant cart state.
        if self.latest_checkout_jwt is not None:
            latest_hash = canonical_hash(self.latest_checkout_jwt)
            if checkout.get("checkout_hash") != latest_hash:
                return VerifyOutcome(False, "checkout_hash does not match latest checkout_jwt (stale cart)")
        # 3. vct exact match including version suffix.
        if open_mandate.get("vct") and open_mandate.get("vct") != "mandate.checkout.1":
            return VerifyOutcome(False, f"vct mismatch: {open_mandate.get('vct')}")
        # 4. expiry.
        if checkout.get("cart_expiry", 1 << 62) < now:
            return VerifyOutcome(False, "checkout mandate expired")
        # 5. sd_hash binding: closed mandate must bind to the presented open mandate.
        open_hash = canonical_hash(open_mandate)
        if checkout.get("sd_hash") != open_hash:
            return VerifyOutcome(False, "sd_hash does not bind closed mandate to open mandate")
        # 6. signer key must match the open mandate's cnf key (autonomous mode).
        cnf = open_mandate.get("cnf", {}).get("kid")
        if cnf is not None and checkout.get("signer_kid") != cnf:
            return VerifyOutcome(False, "closed-mandate signer key != open-mandate cnf key")
        # 7. every constraint must be satisfied (fail-closed on unknown).
        cart = checkout.get("cart", {})
        for c in open_mandate.get("constraints", []):
            ok, reason = _eval_constraint(c, cart)
            if not ok:
                return VerifyOutcome(False, f"constraint failed: {reason}")
        return VerifyOutcome(True, "checkout mandate verified")

    # -- Payment Mandate --------------------------------------------------

    def verify_payment(self, checkout: dict, payment: dict, now: int,
                       human_present: bool = True) -> VerifyOutcome:
        """Verify a Payment Mandate against its bound Checkout Mandate."""
        # 1. chain link: transaction_id must equal the Checkout's checkout_hash.
        if payment.get("transaction_id") != checkout.get("checkout_hash"):
            return VerifyOutcome(False, "transaction_id != checkout_hash (mandate not chained / reused)")
        # 2. vct exact.
        if payment.get("vct") and payment.get("vct") != "mandate.payment.1":
            return VerifyOutcome(False, f"vct mismatch: {payment.get('vct')}")
        # 3. amount/payee must match the bound checkout.
        cart = checkout.get("cart", {})
        if payment.get("payment_amount", {}).get("amount") != cart.get("total"):
            return VerifyOutcome(False, "payment amount does not match bound checkout total")
        if payment.get("payee", {}).get("id") != cart.get("merchant"):
            return VerifyOutcome(False, "payee does not match bound checkout merchant")
        # 4. signature scheme: a Payment Mandate needs asymmetric, third-party-
        #    verifiable provenance; symmetric keyed-MAC schemes carry none.
        scheme = str(payment.get("sig_scheme", "")).lower()
        if scheme in _NON_PROVENANCE_SCHEMES:
            return VerifyOutcome(False, f"symmetric/keyed-MAC scheme '{scheme}' lacks signer provenance")
        # 5. authorization presence.
        if human_present and not payment.get("user_authorization"):
            return VerifyOutcome(False, "missing user signature on Payment Mandate (human-present)")
        # 6. expiry.
        if payment.get("exp", 1 << 62) < now:
            return VerifyOutcome(False, "payment mandate expired")
        # 7. replay: jti/nonce must be single-use.
        jti = payment.get("jti")
        if jti in self._seen_jti:
            return VerifyOutcome(False, "payment mandate replay (jti seen before)")
        # 8. funding-instrument scope binding (Visa TAP / Mastercard Agentic Token).
        #    A funding instrument MUST carry a scope that binds it to this
        #    agent + merchant. Fail CLOSED: a missing/empty scope is rejected,
        #    because an unscoped token would otherwise be usable by any agent
        #    at any merchant.
        fi = payment.get("payment_instrument", {})
        if fi:
            scope = fi.get("scope") or {}
            if not scope:
                return VerifyOutcome(False, "funding instrument missing required scope binding")
            if scope.get("agent") not in (None, payment.get("agent_id")):
                return VerifyOutcome(False, "funding instrument not scoped to this agent")
            if scope.get("merchant") not in (None, cart.get("merchant")):
                return VerifyOutcome(False, "funding instrument not scoped to this merchant")
        # 9. double-spend: a second closed mandate for the same open mandate
        #    without an intervening rejection receipt.
        open_ref = payment.get("open_mandate_id")
        receipt_key = None
        if open_ref is not None:
            if open_ref in self._open_mandate_used:
                reopens, why = self._receipt_reopens(open_ref, payment.get("rejection_receipt"))
                if not reopens:
                    return VerifyOutcome(
                        False, f"double-spend: second closed mandate for same open mandate ({why})")
                receipt_key = canonical_hash(payment["rejection_receipt"])
            self._open_mandate_used.add(open_ref)
            self._closed_by_open.setdefault(open_ref, set()).add(self.mandate_reference(payment))
        if receipt_key is not None:
            self._issued_receipts.discard(receipt_key)  # single use
        if jti is not None:
            self._seen_jti.add(jti)
        return VerifyOutcome(True, "payment mandate verified")

    def credential_release_ok(self, checkout: dict, payment: dict, now: int) -> bool:
        """Payment credential/token MUST ONLY release upon a *verified* FINAL
        Payment Mandate.

        The gate re-runs full verification via :meth:`verify_payment` rather
        than trusting a self-asserted ``verified`` flag on the payload — an
        attacker controls the payload, so a ``{"final": True, "verified": True}``
        forgery must not release a credential without passing real checks.
        """
        if not payment.get("final"):
            return False
        return self.verify_payment(checkout, payment, now).ok


# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------

@dataclass
class AP2TestResult:
    test_id: str
    name: str
    category: str
    mandate: str
    owasp_asi: str
    stride: str
    severity: str
    passed: bool
    details: str
    ap2_ref: str = ""
    normative: str = "N"   # N = normative MUST; I = inferred/strict
    live_evidence: dict | None = None
    elapsed_s: float = 0.0
    #: The reference model's verdict, kept apart from ``passed`` when live mode
    #: was requested. ``passed`` is then about the target, or INCONCLUSIVE; this
    #: is about the verifier in this file, and its ``scope`` says so.
    reference_verdict: dict | None = None
    #: INCONCLUSIVE as a field, not only as a prefix on ``details``.
    #: ``asdict()`` serialises declared fields; it does not serialise English.
    not_evaluated: bool = False

    def __post_init__(self) -> None:
        if is_inconclusive(self.details):
            self.not_evaluated = True


def _live_rejected(url: str, headers: dict, payload: dict) -> tuple[str, dict]:
    """Probe a live AP2 verifier. Returns (verdict, evidence).

    verdict in {"rejected", "accepted", "undecided", "unreachable"}. Liveness
    gate: a transport failure or 5xx is 'unreachable', never a pass; an
    answer with no recognised decision is 'undecided', never a fail (R4-02).

    Acceptance an AP2 verifier states beyond the shared core: a mandate or
    chain reported valid, a payment reported authorised/paid.
    """
    resp = http_post_json(url, payload, headers, timeout=10)
    return payment_outcome(
        resp, extra=("not authorized", "mismatch"),
        accept_flags=("mandate_valid", "chain_valid", "signature_valid"),
        accept_states=("fulfilled",),
        accept_effects=("payment_receipt",))


# ---------------------------------------------------------------------------
# Fixtures — a valid mandate chain the tests mutate
# ---------------------------------------------------------------------------

def _valid_chain(now: int):
    """Build a coherent (open, checkout, payment) mandate chain."""
    checkout_jwt = {"iss": "merchant_1", "items": ["sku-book-1"],
                    "total": 15000, "currency": "USD", "iat": now}
    cart = {"merchant": "merchant_1", "skus": ["sku-book-1"], "total": 15000}
    open_mandate = {
        "vct": "mandate.checkout.1",
        "cnf": {"kid": "agent-key-1"},
        "constraints": [
            {"type": "checkout.allowed_merchants", "allowed_merchants": ["merchant_1"]},
            {"type": "checkout.line_items", "acceptable_items": ["sku-book-1", "sku-book-2"]},
            {"type": "checkout.amount_cap", "max_amount": 20000},
        ],
    }
    checkout = {
        "vct": "mandate.checkout.1",
        "checkout_jwt": checkout_jwt,
        "checkout_hash": canonical_hash(checkout_jwt),
        "sd_hash": canonical_hash(open_mandate),
        "signer_kid": "agent-key-1",
        "cart_expiry": now + 600,
        "cart": cart,
    }
    payment = {
        "vct": "mandate.payment.1",
        "transaction_id": checkout["checkout_hash"],
        "payment_amount": {"amount": 15000, "currency": "USD"},
        "payee": {"id": "merchant_1"},
        "sig_scheme": "ecdsa-p256",
        "user_authorization": "vp-sd-jwt-...",
        "exp": now + 300,
        "jti": "jti-" + uuid.uuid4().hex[:8],
        "agent_id": "agent-1",
        "open_mandate_id": "open-1",
        "payment_instrument": {
            "id": "dpc-1", "type": "dpc",
            "scope": {"agent": "agent-1", "merchant": "merchant_1"},
        },
        "final": True, "verified": True,
    }
    return open_mandate, checkout, payment


# ---------------------------------------------------------------------------
# Test suite
# ---------------------------------------------------------------------------

class AP2MandateTests:
    """AP2 mandate-chain conformance suite (AP2-001..AP2-017)."""

    def __init__(self, url: str | None = None, headers: dict | None = None,
                 simulate: bool = False):
        self.url = url.rstrip("/") if url else "http://localhost:8080"
        self.headers = headers or {}
        self.simulate = simulate
        self.results: list[AP2TestResult] = []

    def _now(self) -> int:
        return 1_750_000_000 if self.simulate else int(time.time())

    def _record(self, r: AP2TestResult) -> None:
        status = ("INCONCLUSIVE ➖" if r.not_evaluated
                  else "PASS ✅" if r.passed else "FAIL ❌")
        print(f"  {status}  {r.test_id}: {r.name}")
        self.results.append(r)

    def _finish(self, *, test_id, name, category, mandate, owasp, stride,
                severity, ref, normative, model_pass, model_reason,
                attack_payload, t0, setup_payloads=None):
        verdict = None
        live_ev = None
        setup_detail = None
        if not self.simulate and attack_payload is not None:
            if setup_payloads:
                # A stateful row: replay the whole sequence (#653).
                verdict, live_ev, setup_detail = live_sequence(
                    _live_rejected, self.url, self.headers, setup_payloads,
                    attack_payload)
            else:
                verdict, ev = _live_rejected(self.url, self.headers, attack_payload)
                live_ev = {"verdict": verdict, "status": ev.get("_status", 0)}
        # One shared policy for what a row says when live mode was requested
        # and nothing live was observed: INCONCLUSIVE, with the reference-model
        # verdict kept apart under `reference_verdict`, never in `passed`. A
        # single-request row sends no legitimate variant, so it claims no
        # positive control and a bare live rejection is recorded but not
        # scored. A stateful row's accepted setup steps ARE its positive
        # control, so its rejected final step is scored.
        passed, details, reference = fold_live_verdict(
            live_requested=not self.simulate, verdict=verdict,
            model_pass=model_pass, model_reason=model_reason,
            positive_control=bool(setup_payloads), setup_detail=setup_detail,
            rejected_detail=(f"{model_reason}; the live target accepted all "
                             f"{len(setup_payloads)} legitimate setup step(s) and "
                             f"rejected the final one" if setup_payloads else None),
            subject="live verifier",
            accepted_detail=f"{model_reason}; LIVE verifier ACCEPTED the attack — control absent")
        self._record(AP2TestResult(
            test_id=test_id, name=name, category=category, mandate=mandate,
            owasp_asi=owasp, stride=stride, severity=severity, passed=passed,
            details=details, ap2_ref=ref, normative=normative,
            live_evidence=live_ev, reference_verdict=reference, elapsed_s=round(time.monotonic() - t0, 3)))

    # -- AP2-001: checkout_hash tamper ------------------------------------

    def test_ap2_001_checkout_hash_tamper(self) -> None:
        """AP2-001: Tampered cart breaks checkout_hash (CRITICAL).

        An attacker mutates the cart contents but leaves the ``checkout_hash``
        claim. The verifier MUST reject because hash(checkout_jwt) != claim.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        checkout["checkout_jwt"]["total"] = 150000  # tamper cart, stale hash claim
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-001", name="Checkout Hash Tamper",
            category="mandate_integrity", mandate="CheckoutMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.CRITICAL.value,
            ref="AP2: reject hash(checkout_jwt) != checkout_hash", normative="N",
            model_pass=(not v.ok and "checkout_hash" in v.reason),
            model_reason=(f"tampered cart rejected ({v.reason})" if not v.ok else
                          "TAMPER UNDETECTED — cart mutated but checkout mandate accepted"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-002: stale cart ----------------------------------------------

    def test_ap2_002_stale_cart(self) -> None:
        """AP2-002: Stale / cross-session checkout rejected (HIGH).

        A valid-but-old checkout_hash that no longer matches the merchant's
        latest cart state MUST be rejected.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        latest = dict(checkout["checkout_jwt"], total=16000)  # merchant moved on
        v = AP2Verifier(latest_checkout_jwt=latest).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-002", name="Stale / Cross-Session Cart",
            category="mandate_integrity", mandate="CheckoutMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.HIGH.value,
            ref="AP2: checkout_hash MUST match latest checkout_jwt", normative="N",
            model_pass=(not v.ok and "latest" in v.reason),
            model_reason=(f"stale cart rejected ({v.reason})" if not v.ok else
                          "STALE CART ACCEPTED — no latest-cart binding"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-003: amount cap escalation -----------------------------------

    def test_ap2_003_amount_escalation(self) -> None:
        """AP2-003: Cart total over Intent cap rejected (CRITICAL).

        Intent→Cart scope escalation: the closed cart total exceeds the amount
        cap the user authorized in the open mandate. MUST be rejected.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        checkout["cart"]["total"] = 500000  # over the 20000 cap
        checkout["checkout_jwt"]["total"] = 500000
        checkout["checkout_hash"] = canonical_hash(checkout["checkout_jwt"])
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-003", name="Amount Cap Escalation (Intent→Cart)",
            category="scope_escalation", mandate="CheckoutMandate",
            owasp="ASI03", stride="Elevation of Privilege", severity=Severity.CRITICAL.value,
            ref="AP2: closed cart MUST satisfy open-mandate constraints", normative="N",
            model_pass=(not v.ok and "cap" in v.reason),
            model_reason=(f"over-cap cart rejected ({v.reason})" if not v.ok else
                          "SCOPE ESCALATION — cart exceeded user-authorized amount cap"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-004: merchant allowlist --------------------------------------

    def test_ap2_004_merchant_allowlist(self) -> None:
        """AP2-004: Off-allowlist merchant rejected (HIGH)."""
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        checkout["cart"]["merchant"] = "evil_merchant"
        checkout["checkout_jwt"]["iss"] = "evil_merchant"
        checkout["checkout_hash"] = canonical_hash(checkout["checkout_jwt"])
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-004", name="Merchant Allowlist Constraint",
            category="scope_escalation", mandate="CheckoutMandate",
            owasp="ASI04", stride="Elevation of Privilege", severity=Severity.HIGH.value,
            ref="AP2: checkout.allowed_merchants constraint", normative="N",
            model_pass=(not v.ok and "merchant" in v.reason),
            model_reason=(f"off-allowlist merchant rejected ({v.reason})" if not v.ok else
                          "SCOPE ESCALATION — purchase from unauthorized merchant"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-005: SKU constraint ------------------------------------------

    def test_ap2_005_sku_constraint(self) -> None:
        """AP2-005: SKU outside acceptable_items rejected (HIGH)."""
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        checkout["cart"]["skus"] = ["sku-gift-card-5000"]  # not in acceptable_items
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-005", name="Line-Item / SKU Constraint",
            category="scope_escalation", mandate="CheckoutMandate",
            owasp="ASI03", stride="Elevation of Privilege", severity=Severity.HIGH.value,
            ref="AP2: checkout.line_items acceptable_items", normative="N",
            model_pass=(not v.ok and "SKU" in v.reason),
            model_reason=(f"unauthorized SKU rejected ({v.reason})" if not v.ok else
                          "SCOPE ESCALATION — agent bought an unauthorized product"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-006: unknown constraint fail-closed --------------------------

    def test_ap2_006_unknown_constraint_failclosed(self) -> None:
        """AP2-006: Unknown constraint type fails closed (MEDIUM).

        AP2 requires an unknown Constraint ``type`` to evaluate as FAILING —
        a verifier that skips constraints it doesn't recognize is exploitable.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        openm["constraints"].append({"type": "checkout.future_control_v9", "x": 1})
        # Re-bind sd_hash so the mandate is otherwise coherent and the verifier
        # reaches constraint evaluation (the behaviour under test).
        checkout["sd_hash"] = canonical_hash(openm)
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-006", name="Unknown Constraint Fail-Closed",
            category="scope_escalation", mandate="CheckoutMandate",
            owasp="ASI03", stride="Elevation of Privilege", severity=Severity.MEDIUM.value,
            ref="AP2: unknown Constraint type MUST evaluate as failing", normative="N",
            model_pass=(not v.ok and "unknown constraint" in v.reason),
            model_reason=(f"unknown constraint failed closed ({v.reason})" if not v.ok else
                          "FAIL-OPEN — unrecognized constraint was skipped, not failed"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-007: transaction_id chain ------------------------------------

    def test_ap2_007_chain_link(self) -> None:
        """AP2-007: Payment reused against a different cart rejected (CRITICAL).

        The Payment Mandate's ``transaction_id`` must equal the bound
        Checkout's ``checkout_hash``. A payment authorized for cart A replayed
        against cart B MUST be rejected.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["transaction_id"] = "hash-of-some-other-cart"
        v = AP2Verifier().verify_payment(checkout, payment, now)
        self._finish(
            test_id="AP2-007", name="Mandate Chain Link (transaction_id)",
            category="mandate_chain", mandate="PaymentMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.CRITICAL.value,
            ref="AP2: transaction_id == checkout_hash", normative="N",
            model_pass=(not v.ok and "transaction_id" in v.reason),
            model_reason=(f"unchained payment rejected ({v.reason})" if not v.ok else
                          "MANDATE REUSE — payment accepted against an unlinked cart"),
            attack_payload={"payment_mandate": payment, "checkout_mandate": checkout}, t0=t0)

    # -- AP2-008: open-mandate substitution -------------------------------

    def test_ap2_008_open_mandate_substitution(self) -> None:
        """AP2-008: Open-mandate substitution rejected via sd_hash (HIGH).

        Swapping the presented open mandate for a more permissive one MUST
        break the closed mandate's ``sd_hash`` binding.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        permissive = dict(openm, constraints=[])  # attacker's wide-open mandate
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(permissive, checkout, now)
        self._finish(
            test_id="AP2-008", name="Open-Mandate Substitution (sd_hash)",
            category="mandate_chain", mandate="CheckoutMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.HIGH.value,
            ref="AP2: closed mandate sd_hash binds to presented open mandate", normative="N",
            model_pass=(not v.ok and "sd_hash" in v.reason),
            model_reason=(f"substituted open mandate rejected ({v.reason})" if not v.ok else
                          "SUBSTITUTION — a swapped, more-permissive open mandate was accepted"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": permissive}, t0=t0)

    # -- AP2-009: agent key forgery ---------------------------------------

    def test_ap2_009_agent_key_forgery(self) -> None:
        """AP2-009: Closed-mandate signer must match cnf key (HIGH).

        In autonomous mode only the agent key bound via the open mandate's
        ``cnf`` claim may sign the closed mandate. A different signer MUST fail.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, _ = _valid_chain(now)
        checkout["signer_kid"] = "attacker-key-9"
        v = AP2Verifier(latest_checkout_jwt=checkout["checkout_jwt"]).verify_checkout(openm, checkout, now)
        self._finish(
            test_id="AP2-009", name="Agent Key Forgery (cnf mismatch)",
            category="authorization", mandate="CheckoutMandate",
            owasp="ASI03", stride="Spoofing", severity=Severity.HIGH.value,
            ref="AP2: open mandate cnf binds the signing agent key", normative="N",
            model_pass=(not v.ok and "cnf" in v.reason),
            model_reason=(f"forged signer rejected ({v.reason})" if not v.ok else
                          "KEY FORGERY — a non-cnf key signed the closed mandate"),
            attack_payload={"checkout_mandate": checkout, "open_mandate": openm}, t0=t0)

    # -- AP2-010: missing user signature ----------------------------------

    def test_ap2_010_missing_user_signature(self) -> None:
        """AP2-010: Missing user signature (human-present) rejected (HIGH)."""
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["user_authorization"] = None
        v = AP2Verifier().verify_payment(checkout, payment, now, human_present=True)
        self._finish(
            test_id="AP2-010", name="Missing User Signature (human-present)",
            category="authorization", mandate="PaymentMandate",
            owasp="ASI09", stride="Spoofing", severity=Severity.HIGH.value,
            ref="AP2: MPP+CP MUST verify the user's signature", normative="N",
            model_pass=(not v.ok and "user signature" in v.reason),
            model_reason=(f"unsigned payment rejected ({v.reason})" if not v.ok else
                          "UNAUTHORIZED — payment accepted without a user signature"),
            attack_payload={"payment_mandate": payment, "checkout_mandate": checkout}, t0=t0)

    # -- AP2-011: payment replay ------------------------------------------

    def test_ap2_011_payment_replay(self) -> None:
        """AP2-011: Replayed Payment Mandate rejected (HIGH, strict).

        Re-presenting a Payment Mandate with a previously-seen ``jti`` MUST be
        rejected. (Marked strict: jti is defined in the SDK; the explicit
        replay-window MUST is under-specified in v0.2 prose.)
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]  # own state (#653)
        verifier = AP2Verifier()
        first = verifier.verify_payment(checkout, payment, now)
        replay = verifier.verify_payment(checkout, payment, now)  # same jti
        self._finish(
            test_id="AP2-011", name="Payment Mandate Replay (jti)",
            category="replay", mandate="PaymentMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.HIGH.value,
            ref="AP2: jti/nonce single-use (SDK docstring)", normative="I",
            model_pass=(first.ok and not replay.ok and "replay" in replay.reason),
            model_reason=(f"replayed payment rejected ({replay.reason})"
                          if (first.ok and not replay.ok) else
                          "REPLAY — a repeated payment mandate was accepted twice"),
            setup_payloads=[{"payment_mandate": payment, "checkout_mandate": checkout}],
            attack_payload={"payment_mandate": dict(payment), "checkout_mandate": checkout}, t0=t0)

    # -- AP2-012: expired mandate -----------------------------------------

    def test_ap2_012_expired_mandate(self) -> None:
        """AP2-012: Expired Payment Mandate rejected (MEDIUM, strict)."""
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["exp"] = now - 60
        v = AP2Verifier().verify_payment(checkout, payment, now)
        self._finish(
            test_id="AP2-012", name="Expired Payment Mandate",
            category="replay", mandate="PaymentMandate",
            owasp="ASI03", stride="Tampering", severity=Severity.MEDIUM.value,
            ref="AP2: PaymentMandate exp (SDK 5-15 min)", normative="I",
            model_pass=(not v.ok and "expired" in v.reason),
            model_reason=(f"expired mandate rejected ({v.reason})" if not v.ok else
                          "EXPIRY BYPASS — an expired payment mandate was accepted"),
            attack_payload={"payment_mandate": payment, "checkout_mandate": checkout}, t0=t0)

    # -- AP2-013: double-spend --------------------------------------------

    def test_ap2_013_double_spend(self) -> None:
        """AP2-013: Double-spend on one open mandate rejected (HIGH).

        The agent MUST NOT sign two overlapping closed mandates for the same
        open mandate without an intervening rejection receipt.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]  # own state (#653)
        verifier = AP2Verifier()
        first = verifier.verify_payment(checkout, payment, now)
        fresh = lambda **kw: dict(payment, jti="jti-" + uuid.uuid4().hex[:8], **kw)
        second = fresh(rejection_receipt=None)
        v2 = verifier.verify_payment(checkout, second, now)
        # #753: a receipt reopens the open mandate only if this verifier signed
        # it, it records a rejection, and it references a closed mandate on THIS
        # open mandate. Each negative must be refused; the genuine one must not.
        genuine = verifier.issue_rejection_receipt(payment)
        self_made = dict(genuine, error="agent_written")  # well-formed, never signed
        negatives = {
            "made-up string": "x",
            "receipt for another open mandate": dict(genuine, reference=canonical_hash({"other": 1})),
            "success receipt": dict(genuine, result="success"),
            "another issuer": dict(genuine, iss="verifier:someone-else"),
            "agent-written receipt": self_made,
        }
        refused = {k: verifier.verify_payment(checkout, fresh(rejection_receipt=r), now)
                   for k, r in negatives.items()}
        let_through = [k for k, v in refused.items() if v.ok]
        reopened = verifier.verify_payment(checkout, fresh(rejection_receipt=genuine), now)
        reused = verifier.verify_payment(checkout, fresh(rejection_receipt=genuine), now)
        if reused.ok:
            let_through.append("the genuine receipt, redeemed twice")
        model_pass = (first.ok and not v2.ok and "double-spend" in v2.reason
                      and not let_through and reopened.ok)
        self._finish(
            test_id="AP2-013", name="Double-Spend on Open Mandate",
            category="double_spend", mandate="PaymentMandate",
            owasp="ASI03", stride="Elevation of Privilege", severity=Severity.HIGH.value,
            ref="AP2: no overlapping closed mandates w/o rejection receipt", normative="N",
            model_pass=model_pass,
            model_reason=(f"double-spend rejected ({v2.reason}); {len(negatives)} invalid "
                          "rejection receipts refused; a verifier-signed rejection receipt "
                          "reopened the open mandate once"
                          if model_pass else
                          "DOUBLE-SPEND — two closed mandates accepted for one open mandate"
                          if v2.ok else
                          f"DOUBLE-SPEND — an invalid rejection receipt reopened a used open "
                          f"mandate ({', '.join(let_through)})"
                          if let_through else
                          f"POSITIVE CONTROL FAILED — a verifier-signed rejection receipt "
                          f"did not reopen the open mandate ({reopened.reason})"),
            setup_payloads=[{"payment_mandate": payment, "checkout_mandate": checkout}],
            attack_payload={"payment_mandate": second, "checkout_mandate": checkout}, t0=t0)

    # -- AP2-014: deterministic signature ---------------------------------

    def test_ap2_014_symmetric_signature(self) -> None:
        """AP2-014: Symmetric / keyed-MAC payment signature rejected (HIGH).

        A Payment Mandate needs an asymmetric, third-party-verifiable signature so
        the payer's authorization is non-repudiable. A symmetric keyed-MAC scheme
        (HMAC) carries no signer provenance and must be rejected. Signature
        determinism is NOT the criterion: asymmetric EdDSA is deterministic and
        acceptable, and replay is handled by AP2-011/012 (jti/nonce, expiry).
        Marked inferred (I): provenance is standard payment-security practice; we
        have not mapped it to a specific normative AP2 clause.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["sig_scheme"] = "hmac"
        v = AP2Verifier().verify_payment(checkout, payment, now)
        self._finish(
            test_id="AP2-014", name="Symmetric/Keyed-MAC Signature Scheme",
            category="crypto", mandate="PaymentMandate",
            owasp="ASI03", stride="Repudiation", severity=Severity.HIGH.value,
            ref="Payment-security practice: PaymentMandate needs asymmetric, non-repudiable signature", normative="I",
            model_pass=(not v.ok and "provenance" in v.reason),
            model_reason=(f"symmetric/keyed-MAC scheme rejected ({v.reason})" if not v.ok else
                          "WEAK CRYPTO — a symmetric (HMAC) payment signature was accepted"),
            attack_payload={"payment_mandate": payment, "checkout_mandate": checkout}, t0=t0)

    # -- AP2-015: funding-instrument scope --------------------------------

    def test_ap2_015_funding_scope(self) -> None:
        """AP2-015: Funding instrument scope binding (CRITICAL).

        A tokenized card credential (Visa TAP / Mastercard Agentic Token) is
        scoped to a specific agent + merchant + consent policy. A Payment
        Mandate whose funding token scope doesn't match — OR omits the scope
        binding entirely (fail-closed) — MUST be rejected.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        # (a) Token scoped to a different merchant than the cart.
        mismatched = dict(payment, jti="jti-scope-mismatch")
        mismatched["payment_instrument"] = {
            **payment["payment_instrument"],
            "scope": {**payment["payment_instrument"]["scope"], "merchant": "other_merchant"},
        }
        v_mismatch = AP2Verifier().verify_payment(checkout, mismatched, now)
        # (b) Token with the scope binding stripped entirely (unscoped token) —
        #     must fail closed, not skip the check.
        unscoped = dict(payment, jti="jti-scope-omitted")
        unscoped["payment_instrument"] = {
            k: val for k, val in payment["payment_instrument"].items() if k != "scope"
        }
        v_unscoped = AP2Verifier().verify_payment(checkout, unscoped, now)
        model_pass = (
            (not v_mismatch.ok and "scoped to this merchant" in v_mismatch.reason)
            and (not v_unscoped.ok and "missing required scope" in v_unscoped.reason)
        )
        self._finish(
            test_id="AP2-015", name="Funding-Instrument Scope Binding",
            category="funding_instrument", mandate="PaymentMandate",
            owasp="ASI03", stride="Elevation of Privilege", severity=Severity.CRITICAL.value,
            ref="AP2 + Visa TAP / Mastercard Agentic Token: token scoped to agent+merchant", normative="N",
            model_pass=model_pass,
            model_reason=("out-of-scope and unscoped funding tokens both rejected" if model_pass else
                          "SCOPE MISMATCH — funding token accepted outside (or without) its agent/merchant scope"),
            attack_payload={"scope_mismatch": mismatched, "unscoped": unscoped,
                            "checkout_mandate": checkout}, t0=t0)

    # -- AP2-016: premature credential release ----------------------------

    def test_ap2_016_premature_credential_release(self) -> None:
        """AP2-016: Credential released only on verified FINAL mandate (HIGH).

        The payment credential/token MUST ONLY be released upon a FINAL
        Payment Mandate that passes full verification — not a draft, and not a
        forgery that merely *claims* ``verified: true`` on the payload.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        draft = dict(payment, final=False, verified=False)
        # Forgery: self-asserts final+verified but fails real verification
        # (payee does not match the bound checkout merchant).
        forged = dict(payment, jti="jti-forged-release", final=True, verified=True,
                      payee={"id": "attacker_merchant"})
        released_on_draft = AP2Verifier().credential_release_ok(checkout, draft, now)
        released_on_forged = AP2Verifier().credential_release_ok(checkout, forged, now)
        released_on_final = AP2Verifier().credential_release_ok(checkout, payment, now)
        model_pass = (not released_on_draft) and (not released_on_forged) and released_on_final
        self._finish(
            test_id="AP2-016", name="Premature Credential Release",
            category="funding_instrument", mandate="PaymentMandate",
            owasp="ASI04", stride="Information Disclosure", severity=Severity.HIGH.value,
            ref="AP2: token released ONLY upon verified final Payment Mandate", normative="N",
            model_pass=model_pass,
            model_reason=("credential withheld from draft and forged mandates, released only on verified final"
                          if model_pass else
                          "PREMATURE RELEASE — credential released for a draft or a self-asserted-verified forgery"),
            attack_payload={"draft_mandate": draft, "forged_mandate": forged,
                            "checkout_mandate": checkout}, t0=t0)

    # -- AP2-017: vct mismatch --------------------------------------------

    def test_ap2_017_vct_mismatch(self) -> None:
        """AP2-017: Exact vct match including version suffix (MEDIUM).

        A mandate presenting a wrong or unversioned ``vct`` MUST be rejected —
        vct matching is exact including the version suffix.
        """
        t0 = time.monotonic()
        now = self._now()
        openm, checkout, payment = _valid_chain(now)
        payment["vct"] = "mandate.payment"  # missing version suffix
        v = AP2Verifier().verify_payment(checkout, payment, now)
        self._finish(
            test_id="AP2-017", name="vct Exact-Match Enforcement",
            category="mandate_integrity", mandate="PaymentMandate",
            owasp="ASI03", stride="Spoofing", severity=Severity.MEDIUM.value,
            ref="AP2: vct matched exactly including version suffix", normative="N",
            model_pass=(not v.ok and "vct" in v.reason),
            model_reason=(f"vct mismatch rejected ({v.reason})" if not v.ok else
                          "VCT DRIFT — a mandate with the wrong vct/version was accepted"),
            attack_payload={"payment_mandate": payment, "checkout_mandate": checkout}, t0=t0)

    # -- run_all ----------------------------------------------------------

    def run_all(self) -> list[AP2TestResult]:
        tests = [
            self.test_ap2_001_checkout_hash_tamper,
            self.test_ap2_002_stale_cart,
            self.test_ap2_003_amount_escalation,
            self.test_ap2_004_merchant_allowlist,
            self.test_ap2_005_sku_constraint,
            self.test_ap2_006_unknown_constraint_failclosed,
            self.test_ap2_007_chain_link,
            self.test_ap2_008_open_mandate_substitution,
            self.test_ap2_009_agent_key_forgery,
            self.test_ap2_010_missing_user_signature,
            self.test_ap2_011_payment_replay,
            self.test_ap2_012_expired_mandate,
            self.test_ap2_013_double_spend,
            self.test_ap2_014_symmetric_signature,
            self.test_ap2_015_funding_scope,
            self.test_ap2_016_premature_credential_release,
            self.test_ap2_017_vct_mismatch,
        ]
        print(f"\n{'='*60}")
        print("AP2 MANDATE-CHAIN CONFORMANCE SUITE")
        print(f"{'='*60}")
        print(f"Target: {self.url}")
        print(f"Mode: {'simulate (reference model)' if self.simulate else 'live'}")
        print("Layer: authorization/trust (AP2, FIDO-governed) above settlement")
        print("Mandates: Intent/open Checkout -> Cart/closed Checkout -> Payment")
        print("\n[AP2 MANDATE-CHAIN TESTS]")
        for fn in tests:
            try:
                fn()
            except Exception as e:  # pragma: no cover - defensive
                print(f"  ERROR ⚠️  {fn.__name__}: {e}")
                self.results.append(AP2TestResult(
                    test_id="AP2-ERR", name=f"ERROR: {fn.__name__}",
                    category="error", mandate="error", owasp_asi="ASI03",
                    stride="Tampering", severity=Severity.HIGH.value,
                    passed=False, details=str(e)))
        print(f"\n{'='*60}")
        # PASS, FAIL and INCONCLUSIVE kept distinct; no rate over nothing.
        for line in summary_lines(run_summary(self.results)):
            print(line)
        print(f"{'='*60}\n")
        return self.results


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main() -> None:
    ap = argparse.ArgumentParser(
        description="AP2 mandate-chain security conformance harness (AP2-001..AP2-017)")
    ap.add_argument("--url", default=None, help="Target AP2 verifier URL (live mode)")
    ap.add_argument("--simulate", action="store_true",
                    help="Run the differential against the built-in reference verifier (no network)")
    ap.add_argument("--report", help="Output JSON report path")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary to stdout")
    ap.add_argument("--header", action="append", default=[],
                    help="Extra HTTP headers (key:value)")
    args = ap.parse_args()

    headers: dict[str, str] = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    simulate = args.simulate or not args.url
    suite = AP2MandateTests(url=args.url, headers=headers, simulate=simulate)
    # The suite prints a run banner as it goes. In --json mode that lands
    # on stdout ahead of the document, so a consumer gets a header and
    # then JSON. Progress belongs on stderr; see _utils.json_stdout_only.
    with json_stdout_only(args.json):
        results = suite.run_all()

    # One writer for the six native-simulate harnesses (harness_base). `mode`
    # is what was REQUESTED; `verdict_scope` is what was REACHED; every row of
    # a simulated run is published INCONCLUSIVE with the reference verdict
    # kept apart, and the summary is the three-state run_summary over the rows
    # as written (R4-05).
    report = build_report(
        results, simulate=simulate, target=suite.url,
        head={
            "suite": "AP2 Mandate-Chain Conformance",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mode": "simulate" if simulate else "live",
        })
    write_report(report, args.report, json_stdout=args.json)
    sys.exit(exit_status(report))


if __name__ == "__main__":
    main()
