"""Mocked integration tests: no network, no fabricated live success."""
import json
import unittest
from datetime import datetime, timezone
from sentinel.public_feeds import collect, fetch_json, ioda_observations, power_observations, STATE_NAMES
from urllib.parse import urlparse, parse_qs

NOW = datetime(2026, 12, 8, 18, 30, tzinfo=timezone.utc)
POWER = {"data": {"state": "MO", "customers_out": 20000, "share_out": 0.04},
         "meta": {"updated": "2026-12-08T18:15:00Z"}}
IODA = {"data": {"alerts": [
    {"time": "2026-12-08T18:20:00Z",
     "entity": {"type": "region", "code": "MO", "country": "US"}}
]}}


METADATA = {"data": [{"type": "region", "code": "4426", "name": "Missouri",
                      "attrs": {"fqid": "geo.netacuity.NA.US.MO"}}]}
SCOPED_ALERT = {"time": "2026-12-08T18:20:00Z", "level": "warning",
                "entity": {"type": "region", "code": "4426", "name": "Missouri"}}


def fixture(power=POWER, pages=None, metadata=METADATA, calls=None):
    if pages is None:
        pages = [{"data": [SCOPED_ALERT]}]
    def fake(url):
        if calls is not None:
            calls.append(url)
        if "poweroutmap" in url:
            return power
        if "/entities/query" in url:
            return metadata
        q = parse_qs(urlparse(url).query)
        assert q["entityType"] == ["region"]
        assert q["entityCode"] == ["4426"]
        index = int(q["page"][0])
        return pages[min(index, len(pages) - 1)]
    return fake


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
        report = collect("MO", now=NOW, fetcher=fixture())
        self.assertEqual(report["status"], "collected_unverified")
        self.assertEqual(report["verification"]["incident_status"], "needs_independent_corroboration")
        self.assertEqual(report["verification"]["feed_checks"]["power"]["status"], "response_validated")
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
        self.assertEqual(report["verification"]["incident_status"], "incomplete")
        self.assertIsNone(report["verification"]["feed_checks"]["internet"]["matching_observations"])

    def test_other_states_and_below_threshold_do_not_confirm_an_incident(self):
        power = {**POWER, "data": {**POWER["data"], "customers_out": 10}}
        report = collect("MO", now=NOW, fetcher=fixture(power=power, pages=[{"data": []}]))
        self.assertEqual(report["verification"]["incident_status"], "no_matching_observations")
        self.assertEqual(report["correlation"]["observation_count"], 0)

    def test_full_global_result_page_marks_coverage_incomplete(self):
        ioda = {"data": [SCOPED_ALERT] * 100}
        report = collect("MO", now=NOW, fetcher=fixture(pages=[ioda]))
        self.assertEqual(report["verification"]["incident_status"], "incomplete")
        self.assertEqual(report["verification"]["feed_checks"]["internet"]["status"], "coverage_incomplete")
        self.assertEqual(report["correlation"]["observation_count"], 101)

    def test_scopes_before_limit_and_reads_second_page(self):
        calls = []
        p0 = {"data": [{**SCOPED_ALERT, "level": "normal"}] * 100,
              "pagination": {"page": 0, "totalPages": 2}}
        p1 = {"data": [SCOPED_ALERT], "pagination": {"page": 1, "totalPages": 2}}
        report = collect("MO", now=NOW, fetcher=fixture(pages=[p0, p1], calls=calls))
        self.assertEqual(report["status"], "collected_unverified")
        self.assertEqual(report["correlation"]["observation_count"], 2)
        self.assertIn("relatedTo=country%2FUS", calls[1])
        self.assertIn("entityCode=4426", calls[2])
        self.assertIn("page=1", calls[3])

    def test_unrelated_region_is_incomplete(self):
        bad = {"data": [{**SCOPED_ALERT, "entity": {"type": "region", "code": "4424"}}]}
        report = collect("MO", now=NOW, fetcher=fixture(pages=[bad]))
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("unrelated entity", report["source_failures"]["internet"])

    def test_unknown_or_ambiguous_region_is_not_an_all_clear(self):
        for metadata in ({"data": []}, {"data": [{"name": "Missouri", "type": "region", "code": "42"}]},
                         {"data": METADATA["data"] + [{**METADATA["data"][0], "code": "99"}]}):
            report = collect("MO", now=NOW, fetcher=fixture(metadata=metadata))
            self.assertEqual(report["status"], "incomplete")

    def test_pagination_failure_preserves_first_page_evidence(self):
        p0 = {"data": [SCOPED_ALERT], "pagination": {"page": 0, "totalPages": 2}}
        p1 = {"data": [], "pagination": {"page": 0, "totalPages": 2}}
        report = collect("MO", now=NOW, fetcher=fixture(pages=[p0, p1]))
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["correlation"]["observation_count"], 2)

    def test_state_name_mapping(self):
        self.assertEqual(len(STATE_NAMES), 50)
        self.assertEqual(STATE_NAMES["MO"], "Missouri")
        self.assertEqual(STATE_NAMES["AR"], "Arkansas")

    def test_disallow_unapproved_hosts(self):
        with self.assertRaisesRegex(ValueError, "unapproved"):
            fetch_json("https://example.org/evil")

    def test_reject_unknown_ioda_schema(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            ioda_observations({"alerts": []}, now=NOW)


if __name__ == "__main__":
    unittest.main()
