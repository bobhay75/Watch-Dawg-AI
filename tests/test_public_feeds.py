"""Mocked integration tests: no network, no fabricated live success."""
import json
import unittest
from urllib.error import HTTPError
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
        self.assertEqual(report["aggregate_readings"]["power"]["customers_out"], 10)
        self.assertEqual(report["aggregate_readings"]["power"]["coverage_status"], "unknown")

    def test_validated_aggregate_reading_retains_reported_coverage(self):
        power = {**POWER, "data": {**POWER["data"], "coverage": 0.74}}
        report = collect("MO", now=NOW, fetcher=fixture(power=power, pages=[{"data": []}]))
        reading = report["aggregate_readings"]["power"]
        self.assertEqual(reading["coverage"], 0.74)
        self.assertEqual(reading["coverage_status"], "reported")
        self.assertEqual(reading["observed_at_utc"], "2026-12-08T18:15:00+00:00")

    def test_incomplete_power_is_never_an_all_clear(self):
        data = {**POWER["data"], "customers_out": 0, "incomplete": True}
        report = collect("MO", now=NOW, fetcher=fixture(power={**POWER, "data": data}, pages=[{"data": []}]))
        self.assertEqual(report["verification"]["incident_status"], "incomplete")
        self.assertEqual(report["aggregate_readings"]["power"]["coverage_status"], "incomplete")
        self.assertIn("power", report["source_failures"])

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

    def test_transient_timeout_retries_are_bounded_and_recorded(self):
        attempts, delays, receipt = [], [], []
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def geturl(self): return "https://poweroutmap.com/api/test"
            def read(self, limit): return b'{"data": {}}'
        def opener(request, timeout):
            attempts.append(timeout)
            if len(attempts) < 3:
                raise TimeoutError("temporary read timeout")
            return Response()
        self.assertEqual(fetch_json("https://poweroutmap.com/api/test", opener=opener,
                                    retry_log=receipt, sleeper=delays.append), {"data": {}})
        self.assertEqual(attempts, [12, 12, 12])
        self.assertEqual(delays, [1, 2])
        self.assertEqual([row["failed_attempt"] for row in receipt], [1, 2])

    def test_exhausted_timeout_and_bad_request_do_not_hide_failure(self):
        calls, receipt = [], []
        def timeout(request, timeout):
            calls.append(1)
            raise TimeoutError("unavailable")
        with self.assertRaises(TimeoutError):
            fetch_json("https://poweroutmap.com/api/test", opener=timeout,
                       retry_log=receipt, sleeper=lambda _: None)
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(receipt), 2)
        def bad(request, timeout):
            raise HTTPError(request.full_url, 400, "Bad Request", None, None)
        with self.assertRaises(HTTPError):
            fetch_json("https://poweroutmap.com/api/test", opener=bad,
                       retry_log=[], sleeper=lambda _: self.fail("must not retry HTTP 400"))

    def test_reject_unknown_ioda_schema(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            ioda_observations({"alerts": []}, now=NOW)


if __name__ == "__main__":
    unittest.main()

class RedirectSafetyTests(unittest.TestCase):
    def test_redirect_is_validated_before_redirect_request(self):
        from sentinel.public_feeds import FeedRedirectHandler
        from urllib.request import Request
        from email.message import Message
        handler = FeedRedirectHandler()
        req = Request("https://poweroutmap.com/api/test")
        for target in ("http://poweroutmap.com/api/test", "https://example.invalid/private",
                       "https://user@poweroutmap.com/api/test", "https://poweroutmap.com:444/api/test"):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError, "unapproved"):
                    handler.redirect_request(req, None, 302, "Found", Message(), target)
        safe = handler.redirect_request(req, None, 302, "Found", Message(), "https://poweroutmap.com/api/next")
        self.assertEqual(safe.full_url, "https://poweroutmap.com/api/next")

    def test_default_opener_uses_validating_redirect_handler(self):
        from unittest.mock import patch
        from sentinel import public_feeds
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def geturl(self): return "https://poweroutmap.com/api/test"
            def read(self, size): return b'{}'
        with patch.object(public_feeds, "build_opener") as factory:
            factory.return_value.open.return_value = Response()
            self.assertEqual(public_feeds.fetch_json("https://poweroutmap.com/api/test"), {})
            self.assertIsInstance(factory.call_args.args[0], public_feeds.FeedRedirectHandler)
