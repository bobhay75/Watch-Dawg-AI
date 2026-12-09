import copy
import unittest
from fraud_sentinel.core import case_review

CASE = {
    "case_id": "DEMO-001",
    "summary": "Synthetic duplicate payment example",
    "federal_nexus": "unknown",
    "independent_analysis": True,
    "records": [
        {"record_id":"a","source_url":"https://example.org/a","document_date":"2026-11-18",
         "kind":"payment","recipient":"Demo Inc","invoice_id":"42","amount":"14500.00"},
        {"record_id":"b","source_url":"https://example.org/b","document_date":"2026-11-19",
         "kind":"payment","recipient":"Demo Inc","invoice_id":"42","amount":"14500.00"},
    ]
}

class FraudSentinelTests(unittest.TestCase):
    def test_duplicate_is_lead_not_accusation(self):
        result=case_review(CASE)
        self.assertEqual(result["evidence_status"],"review")
        self.assertEqual(len(result["potential_irregularities"]),1)
        self.assertEqual(result["potential_irregularities"][0]["extra_payments_amount_usd"],"14500.00")
        self.assertFalse(result["automatic_submissions"])
    def test_no_federal_nexus_does_not_claim_reward_eligibility(self):
        r=case_review(CASE)
        self.assertTrue(all(p["status"]=="eligibility_not_established" for p in r["program_screen"]))
    def test_federal_nexus_still_only_flags_review(self):
        c=copy.deepcopy(CASE);c["federal_nexus"]="yes"
        r=case_review(c)
        self.assertTrue(all(p["status"]=="potentially_relevant_review_required" for p in r["program_screen"]))
        self.assertTrue(all(p["reward_not_guaranteed"] for p in r["program_screen"]))
    def test_no_duplicate_means_insufficient_evidence(self):
        c=copy.deepcopy(CASE);c["records"]=c["records"][:1]
        self.assertEqual(case_review(c)["evidence_status"],"insufficient_evidence")
    def test_amount_rejects_nonfinite(self):
        c=copy.deepcopy(CASE);c["records"][0]["amount"]="NaN"
        with self.assertRaises(ValueError):case_review(c)
    def test_invalid_federal_nexus_rejected(self):
        c=copy.deepcopy(CASE);c["federal_nexus"]="maybe"
        with self.assertRaises(ValueError):case_review(c)
    def test_receipt_hashes_are_reproducible(self):
        self.assertEqual(case_review(CASE)["receipts"],case_review(CASE)["receipts"])
    def test_http_evidence_rejected(self):
        c=copy.deepcopy(CASE);c["records"][0]["source_url"]="http://example.org"
        with self.assertRaises(ValueError):case_review(c)
if __name__=="__main__":unittest.main()
