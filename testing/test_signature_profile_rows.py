"""Every test named in docs/SIGNATURE-FAILURE-PROFILE.md exists under that name.

The classes are a reading of the source and cannot be checked here. The IDs and
names can, and so can the rows the 2026-12-01 correction moved: the facts in the
source that moved them are asserted, so a change there forces a re-read.
"""
from __future__ import annotations

import re
import time
import unittest
import uuid
from pathlib import Path

from protocol_tests import ap2_harness, card_token_harness

REPO = Path(__file__).resolve().parents[1]
DOC = (REPO / "docs/SIGNATURE-FAILURE-PROFILE.md").read_text(encoding="utf-8")
CATALOG = dict(re.findall(r"^([A-Z0-9]+-[A-Z0-9-]*\d+) \| (.+?) \| ",
                          (REPO / "HARNESS_TEST_CATALOG.md").read_text(encoding="utf-8"), re.M))
ROWS = re.findall(r"^\| `([A-Z0-9-]+)` (.+?) \|", DOC, re.M)


class TheRowsNameRealTests(unittest.TestCase):
    def test_rows_were_found(self):
        self.assertGreaterEqual(len(ROWS), 25)

    def test_each_row_matches_the_catalog(self):
        for test_id, name in ROWS:
            with self.subTest(test_id):
                self.assertEqual(CATALOG.get(test_id), name)

    def test_no_row_is_classified_twice(self):
        ids = [i for i, _ in ROWS]
        self.assertEqual(sorted(ids), sorted(set(ids)))


class TheMovedRowsStillReadAsDescribed(unittest.TestCase):
    """A failure here means the source changed: re-read the row, then edit the page."""

    def setUp(self):
        self.now = int(time.time())

    def test_ctk_008_status_is_read_from_the_token(self):
        token, txn = card_token_harness._valid_token(self.now)
        verifier = card_token_harness.CardTokenVerifier()
        self.assertFalse(verifier.authorize(dict(token, status="revoked"), txn, self.now).ok)
        self.assertTrue(verifier.authorize(token, txn, self.now).ok)

    def test_ctk_004_cap_is_read_from_the_token(self):
        token, txn = card_token_harness._valid_token(self.now)
        self.assertFalse(card_token_harness.CardTokenVerifier().authorize(
            dict(token, velocity_cap=1), txn, self.now).ok)
        self.assertTrue(card_token_harness.CardTokenVerifier().authorize(
            dict(token, velocity_cap=10**9), txn, self.now).ok)

    def test_ap2_013_only_an_issued_rejection_receipt_reopens(self):
        """#753: before the fix, any receipt (even "made-up") skipped the check."""
        for kind, second_ok in (("none", False), ("made-up", False), ("issued", True)):
            _, checkout, payment = ap2_harness._valid_chain(self.now)
            payment["open_mandate_id"] = "open-" + uuid.uuid4().hex[:8]
            verifier = ap2_harness.AP2Verifier()
            self.assertTrue(verifier.verify_payment(checkout, payment, self.now).ok)
            receipt = {"none": None, "made-up": "made-up",
                       "issued": verifier.issue_rejection_receipt(payment)}[kind]
            second = dict(payment, jti=uuid.uuid4().hex, rejection_receipt=receipt)
            self.assertEqual(verifier.verify_payment(checkout, second, self.now).ok, second_ok, kind)


if __name__ == "__main__":
    unittest.main()
