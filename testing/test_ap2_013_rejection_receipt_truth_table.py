"""AP2-013: a rejection receipt reopens a used open mandate only if it is real (#753).

Before the fix, `AP2Verifier.verify_payment` skipped its double-spend check for
ANY truthy `rejection_receipt`, and nothing validated it (reproduced at
`7c818ad`):

    second closed mandate on a used open mandate     accepted
    no receipt                                        no
    rejection_receipt="x"                             YES
    a receipt naming another open mandate             YES

AP2 defines the receipt (google-agentic-commerce/AP2 `docs/ap2/agent_authorization.md`,
read at e1ea56d): a Verifier-signed JWT with `iss` (the Verifier), `result`
(`success` | `error`), `reference` (hash of the received mandate) and `error`.
`specification.md`: agents "MUST NOT present any subsequent open Payment or
Checkout Mandates without receiving a rejection receipt from the previous one";
`security_and_privacy_considerations.md`: the receipts "MUST be integrity
protected from the Shopping Agent's LLM".

The reference model is stdlib-only, so "this verifier signed it" is modelled as
"this verifier issued it": an agent-written receipt is refused however
well-formed. A byte-identical copy of a genuine receipt is outside what the
stand-in can tell apart; a real verifier checks the signature.
"""
from __future__ import annotations

import contextlib
import io
import sys
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from protocol_tests import ap2_harness as A
from protocol_tests.ap2_harness import AP2Verifier, canonical_hash


def _used_open_mandate():
    now = int(time.time())
    _, checkout, payment = A._valid_chain(now)
    payment["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]
    v = AP2Verifier()
    assert v.verify_payment(checkout, payment, now).ok
    nxt = lambda r: dict(payment, jti="jti-" + uuid.uuid4().hex[:8], rejection_receipt=r)
    return v, checkout, payment, nxt, now


class RejectionReceiptTruthTable(unittest.TestCase):
    def test_contract(self):
        v, checkout, payment, nxt, now = _used_open_mandate()
        genuine = v.issue_rejection_receipt(payment)
        cases = [
            ("no receipt", None, False),
            ('rejection_receipt="x"', "x", False),
            ("receipt referencing another mandate", dict(genuine, reference=canonical_hash({"o": 1})), False),
            ("result=success", dict(genuine, result="success"), False),
            ("another issuer", dict(genuine, iss="verifier:other"), False),
            ("agent-written, well-formed, never issued", dict(genuine, error="x"), False),
            ("genuine verifier-issued rejection receipt", genuine, True),
            ("genuine receipt redeemed a second time", genuine, False),
        ]
        for label, receipt, accepted in cases:
            with self.subTest(label):
                out = v.verify_payment(checkout, nxt(receipt), now)
                self.assertEqual(out.ok, accepted, out.reason)
                if not accepted:
                    self.assertIn("double-spend", out.reason)

    def test_a_receipt_for_another_open_mandate_does_not_transfer(self):
        v, checkout, payment, nxt, now = _used_open_mandate()
        _, c2, p2 = A._valid_chain(now)
        p2["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]
        self.assertTrue(v.verify_payment(c2, p2, now).ok)
        other = v.issue_rejection_receipt(p2)  # genuine, but for the other open mandate
        self.assertFalse(v.verify_payment(checkout, nxt(other), now).ok)

    def test_first_presentation_needs_no_receipt(self):
        now = int(time.time())
        _, checkout, payment = A._valid_chain(now)
        payment["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]
        self.assertTrue(AP2Verifier().verify_payment(checkout, payment, now).ok)


def _ap2_013(verifier_cls=AP2Verifier):
    cls = next(c for c in vars(A).values()
               if isinstance(c, type) and hasattr(c, "test_ap2_013_double_spend"))
    orig = A.AP2Verifier
    A.AP2Verifier = verifier_cls
    try:
        suite = cls(simulate=True)
        with contextlib.redirect_stdout(io.StringIO()):
            suite.test_ap2_013_double_spend()
        return suite.results[-1]
    finally:
        A.AP2Verifier = orig


class AP2013CanPassAndFail(unittest.TestCase):
    """A simulate run is scored INCONCLUSIVE by design (no target contacted);
    the model's verdict is kept under `reference_verdict`, which is what the
    reference verifier's behaviour decides."""

    def test_reference_verifier_passes(self):
        r = _ap2_013()
        self.assertTrue(r.reference_verdict["passed"], r.reference_verdict)

    def test_negative_control_the_pre_753_verifier_fails(self):
        class Pre753(AP2Verifier):
            def _receipt_reopens(self, open_ref, receipt):
                return (bool(receipt), "")
        r = _ap2_013(Pre753)
        self.assertFalse(r.reference_verdict["passed"], r.reference_verdict)
        self.assertIn("invalid rejection receipt reopened", r.reference_verdict["reason"])

    def test_negative_control_a_verifier_that_never_reopens_fails(self):
        class NeverReopens(AP2Verifier):
            def _receipt_reopens(self, open_ref, receipt):
                return (False, "never")
        r = _ap2_013(NeverReopens)
        self.assertFalse(r.reference_verdict["passed"], r.reference_verdict)
        self.assertIn("POSITIVE CONTROL FAILED", r.reference_verdict["reason"])


if __name__ == "__main__":
    unittest.main()
