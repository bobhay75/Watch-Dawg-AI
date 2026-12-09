import unittest
from fraud_sentinel.paged_review import investigate

AWARDS={"awards":[{"generated_internal_id":"AWD_DEMO","source_url":"https://www.usaspending.gov/award/AWD_DEMO","agency":"Demo agency","recipient":"Demo recipient"}],
"raw_response_sha256":"a"*64,"has_more":True}

def payload(ids, more):
    return {"results":[{"id":i,"federal_action_obligation":"100.00","action_date":"2026-11-02","modification_number":"0"} for i in ids],
            "page_metadata":{"hasNext":more}}

def collect(lookup, **kwargs):
    return investigate("2026-10-01","2026-11-30",award_fetcher=lambda a,b,limit:AWARDS,
                       transaction_fetcher=lookup, **kwargs)

class PagedReviewTests(unittest.TestCase):
    def test_two_pages_complete(self):
        r=collect(lambda body:payload(["tx1"],True) if body["page"]==1 else payload(["tx2"],False))
        c=r["review_cases"][0]
        self.assertEqual(r["status"],"collected_unverified")
        self.assertEqual(c["pages_read"],2)
        self.assertEqual(c["transactions_examined"],2)
        self.assertTrue(c["history_complete"])
        self.assertEqual(c["reward_alignment"]["status"],"not_established")
        self.assertFalse(r["automatic_submission"])
    def test_repeated_identifier_data_quality_only(self):
        r=collect(lambda body:payload(["tx1","tx2"],True) if body["page"]==1 else payload(["tx2","tx3"],False))
        c=r["review_cases"][0]
        self.assertEqual(c["source_quality_issues"][0]["transaction_ids"],["tx2"])
        self.assertEqual(r["allegations"],[])
    def test_bounded_stop_incomplete(self):
        r=collect(lambda body:payload([f"tx{body['page']}"],True),max_pages=2)
        self.assertEqual(r["status"],"incomplete")
        self.assertFalse(r["review_cases"][0]["history_complete"])
    def test_repeated_page_is_failure(self):
        r=collect(lambda body:payload(["tx1"],True),max_pages=3)
        self.assertIn("AWD_DEMO",r["failures"])
        self.assertEqual(r["status"],"incomplete")
    def test_conflicting_identifier_is_failure(self):
        def fetch(body):
            data=payload(["tx1"],body["page"]==1)
            data["results"][0]["federal_action_obligation"]="100.00" if body["page"]==1 else "200.00"
            return data
        r=collect(fetch)
        self.assertIn("conflicting",r["failures"]["AWD_DEMO"])
    def test_empty_page_with_more_is_failure(self):
        r=collect(lambda body:payload([],True))
        self.assertIn("AWD_DEMO",r["failures"])
    def test_network_failure_preserved(self):
        def failing(body): raise OSError("offline")
        r=collect(failing)
        self.assertEqual(r["status"],"incomplete")
    def test_invalid_page_limit(self):
        with self.assertRaises(ValueError):
            collect(lambda body:payload([],False),max_pages=100)
if __name__=="__main__":unittest.main()
