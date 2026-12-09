"""Mocked integration tests: no network, no fabricated live success."""
import json
import unittest
from datetime import datetime, timezone
from sentinel.public_feeds import collect, fetch_json, ioda_observations, power_observations

NOW = datetime(2026, 12, 8, 18, 30, tzinfo=timezone.utc)
POWER = {"data": {"state": "MO", "customers_out": 20000, "share_out": 0.04},
         "meta": {"updated": "2026-12-08T18:15:00Z"}}
IODA = {"data": {"alerts": [
    {"time": "2026-12-08T18:20:00Z",
     "entity": {"type": "region", "code": "MO", "country": "US"}}
]}}


class PublicFeedTests(unittest.TestCase):
    def test_outage_threshold(self):
        self.assertEqual(len(power_observations(POWER, "MO", now=NOW)), 1)
        data = json.loads(json.dumps(POWER))
        data["data"]["customers_out"] = 10
        self.assertEqual(power_observations(data, "MO", now=NOW), [])

    def test_reject_stale_reading(self):
        later = datetime(2026, 12, 9, tzinfo=timezone.utc)
        with self.assertRaisesRegex(ValueError, "stale"):
            power_observations(POWER, "MO", now=later)

    def test_reject_state_mismatch(self):
        with self.assertRaisesRegex(ValueError, "mismatch"):
            power_observations(POWER, "AR", now=NOW)

    def test_ioda_explicit_state_only(self):
        self.assertEqual(len(ioda_observations(IODA, now=NOW)), 1)
        country = {"data": {"alerts": [
            {"time": "2026-12-08T18:20:00Z",
             "entity": {"type": "country", "code": "US"}}
        ]}}
        self.assertEqual(ioda_observations(country, now=NOW), [])

    def test_independence_requires_human_validation(self):
        def fake(url):
            return POWER if "poweroutmap" in url else IODA
        report = collect("MO", now=NOW, fetcher=fake)
        self.assertEqual(report["status"], "collected_unverified")
        self.assertEqual(report["correlation"]["observation_count"], 2)
        self.assertEqual(report["correlation"]["review_candidates"], [])

    def test_failed_source_is_not_zero_outages(self):
        def fake(url):
            if "ioda" in url:
                raise RuntimeError("unavailable")
            return POWER
        report = collect("MO", now=NOW, fetcher=fake)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("internet", report["source_failures"])

    def test_disallow_unapproved_hosts(self):
        with self.assertRaisesRegex(ValueError, "unapproved"):
            fetch_json("https://example.org/evil")

    def test_reject_unknown_ioda_schema(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            ioda_observations({"alerts": []}, now=NOW)


if __name__ == "__main__":
    unittest.main()
