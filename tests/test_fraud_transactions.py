import unittest
from fraud_sentinel.transactions import collect, normalize_history, history_body

AWARDS={"awards":[{"generated_internal_id":"CONT_AWD_DEMO"}],"raw_response_sha256":"a"*64}
HISTORY={"results":[{"id":"tx-1","action_date":"2026-11-03",
"federal_action_obligation":100.0,"modification_number":"0",
"action_type_description":"NEW"}],
"page_metadata":{"hasNext":False}}

class TransactionTests(unittest.TestCase):
    def test_history_is_obligation_not_payment(self):
        result=collect("2026-10-01","2026-11-30",
              awards_fetcher=lambda a,b,limit:AWARDS,
              history_fetcher=lambda body:HISTORY)
        self.assertEqual(result["transaction_count"],1)
        self.assertEqual(result["reward_eligibility"],"not_established")
        self.assertFalse(result["automatic_submissions"])
        self.assertEqual(result["data_quality_review"],[])
    def test_duplicate_ids_mark_data_quality_only(self):
        sample={"results":HISTORY["results"]*2,"page_metadata":{"hasNext":False}}
        result=normalize_history(sample,"DEMO",20)
        self.assertEqual(result["repeated_transaction_ids"],["tx-1"])
    def test_incomplete_page(self):
        sample={"results":HISTORY["results"],"page_metadata":{"hasNext":True}}
        self.assertTrue(normalize_history(sample,"DEMO",20)["has_more"])
    def test_failure_reported_not_suppressed(self):
        def fail(body):raise OSError("unavailable")
        result=collect("2026-10-01","2026-11-30",
              awards_fetcher=lambda a,b,limit:AWARDS,history_fetcher=fail)
        self.assertEqual(result["status"],"incomplete")
        self.assertIn("CONT_AWD_DEMO",result["errors"])
    def test_nonfinite_rejected(self):
        sample={"results":[dict(HISTORY["results"][0],federal_action_obligation="NaN")],
                "page_metadata":{"hasNext":False}}
        with self.assertRaises(ValueError):normalize_history(sample,"DEMO",20)
    def test_limit_validation(self):
        with self.assertRaises(ValueError):history_body("DEMO",1000)
    def test_id_validation(self):
        with self.assertRaises(ValueError):history_body("",20)

if __name__=="__main__":unittest.main()
