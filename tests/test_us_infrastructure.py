import unittest
from datetime import datetime, timezone
from sentinel.us_infrastructure import collect_us

NOW=datetime(2026,12,8,18,30,tzinfo=timezone.utc)
def payload():
    from sentinel.public_feeds import STATES
    return {"data": [{"state": s, "customers_out": (20000 if s=="MO" else 0), "share_out": (0.04 if s=="MO" else 0.0)} for s in STATES], "meta":{"updated":"2026-12-08T18:20:00Z"}}

class USCollectorTests(unittest.TestCase):
    def test_all_states_no_false_alarm(self):
        def fetch(url):
            return payload() if "poweroutmap" in url else {"data":{"alerts":[]}}
        r=collect_us(now=NOW,fetcher=fetch)
        self.assertEqual(r["status"],"collected_unverified")
        self.assertEqual(r["coverage"]["power_states_returned"],50)
        self.assertEqual(r["correlation"]["observation_count"],1)
        self.assertEqual(r["correlation"]["review_candidates"],[])
    def test_malformed_schema_is_incomplete(self):
        def fetch(url):
            return {"data":[]} if "poweroutmap" in url else {"data":{"alerts":[]}}
        r=collect_us(now=NOW,fetcher=fetch)
        self.assertEqual(r["status"],"incomplete")
        self.assertIn("power",r["source_errors"])
    def test_partial_data_is_not_complete(self):
        def fetch(url):
            return {"data":[{"state":"MO","customers_out":20000,"share_out":0.04}],"meta":{"updated":"2026-12-08T18:20:00Z"}} if "poweroutmap" in url else {"data":{"alerts":[]}}
        r=collect_us(now=NOW,fetcher=fetch)
        self.assertEqual(r["status"],"incomplete")
        self.assertEqual(r["coverage"]["power_states_returned"],1)
    def test_internet_failure_not_silenced(self):
        def fetch(url):
            if "ioda" in url: raise OSError("offline")
            return payload()
        r=collect_us(now=NOW,fetcher=fetch)
        self.assertIn("internet",r["source_errors"])

if __name__=="__main__": unittest.main()
