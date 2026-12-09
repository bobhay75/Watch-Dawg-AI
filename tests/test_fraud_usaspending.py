"""Mocked USAspending API tests. No real transactions or fraud assertions."""
import unittest
from fraud_sentinel.usaspending import collect, query_body, normalize

SAMPLE={"results":[{"Award ID":"DEMO-123","Recipient Name":"Synthetic Vendor",
"Award Amount":123456.78,"Awarding Agency":"Example Agency",
"Description":"Synthetic data","generated_internal_id":123,
"Last Modified Date":"2026-12-01"}],
"page_metadata":{"hasNext":False}}

class USAspendingTests(unittest.TestCase):
    def test_query_structure(self):
        body=query_body("2026-11-01","2026-12-01")
        self.assertEqual(body["page"],1)
        self.assertIn("time_period",body["filters"])
        self.assertEqual(body["fields"][0],"Award ID")
    def test_award_not_payment(self):
        result=collect("2026-11-01","2026-12-01",fetcher=lambda body:SAMPLE)
        self.assertEqual(len(result["awards"]),1)
        self.assertEqual(result["awards"][0]["classification"],"public_award_record_not_a_payment")
        self.assertFalse(result["automatic_submissions"])
        self.assertEqual(len(result["awards"][0]["raw_row_sha256"]),64)
    def test_empty_results_are_valid(self):
        result=collect("2026-11-01","2026-12-01",
          fetcher=lambda body:{"results":[],"page_metadata":{"hasNext":False}})
        self.assertEqual(result["awards"],[])
    def test_missing_pagination_rejected(self):
        with self.assertRaises(ValueError):
            normalize({"results":[]},body=query_body("2026-11-01","2026-12-01"))
    def test_malformed_award_rejected(self):
        with self.assertRaises(ValueError):
            normalize({"results":[{}],"page_metadata":{}},body=query_body("2026-11-01","2026-12-01"))
    def test_bad_date_rejected(self):
        with self.assertRaises(ValueError):
            query_body("2026-12-01","2026-11-01")
    def test_limit_is_bounded(self):
        with self.assertRaises(ValueError):
            query_body("2026-11-01","2026-12-01",limit=10000)
    def test_hash_deterministic(self):
        a=collect("2026-11-01","2026-12-01",fetcher=lambda body:SAMPLE)
        b=collect("2026-11-01","2026-12-01",fetcher=lambda body:SAMPLE)
        self.assertEqual(a["raw_response_sha256"],b["raw_response_sha256"])

if __name__=="__main__":
    unittest.main()
