import importlib.util
import hashlib
import json
from urllib.error import HTTPError
from datetime import datetime, timezone, timedelta
from pathlib import Path
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlparse

SPEC = importlib.util.spec_from_file_location("regional_internet_evidence", Path(__file__).parents[1] / "scripts" / "regional_internet_evidence.py")
regional = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(regional)

NOW = datetime(2026, 12, 17, 7, 30, tzinfo=timezone.utc)
HASH = "a" * 64


def series_payload(start, end, step=600, baseline=100, recent=85, data_source="bgp"):
    windows = regional.target_windows(NOW)
    values = [recent if stamp >= windows[0][0] else baseline for stamp in range(start, end, step)]
    return {"data": [{"metadataEntity": {"type": "region", "code": "4426", "name": "Missouri"},
                      "series": {data_source: {"datasource": data_source, "from": start, "until": end,
                                                "step": step, "nativeStep": step, "values": values}}}]}


def combined(connected, disconnected):
    rows = [{"id": 100010 + i, "status": {"name": status}} for i, status in enumerate(
        ["Connected"] * connected + ["Disconnected"] * disconnected)]
    return {"count": len(rows), "results": rows, "next": None}


class RegionalInternetTests(unittest.TestCase):
    def test_snapshot_unique_consistent_and_redacted(self):
        def fetch(url):
            self.assertIn("status__in=1%2C2", url)
            self.assertIn("longitude__gte=-94.0&longitude__lte=-92.5", url)
            return combined(3, 1), HASH
        data = regional.local_snapshot(fetch)
        self.assertEqual((data["connected"],data["disconnected"]), (3, 1))
        self.assertNotIn("100010", json.dumps(data))
        duplicate = combined(3, 1)
        duplicate["results"][-1]["id"] = 100010
        bad = combined(3, 1)
        bad["results"][1]["status"]["name"] = "Abandoned"
        for payload in (duplicate, bad, dict(combined(3,1), next="more"), dict(combined(3,1), count=5),
                        combined(101,0), {"count":True, "results":[]}):
            data = regional.local_snapshot(lambda _: (payload, HASH))
            self.assertEqual(data["status"], "unavailable")
            self.assertNotIn("100010", json.dumps(data))

    def test_changing_status_cannot_meet_sample_minimum(self):
        for after in (combined(9,0), combined(8,2), {}, combined(9,1)):
            sample = {"status":"retrieved_sample", "sample_size":10, "disconnected_sample_percent":10,
                      "sources":{"connected":{"count":9},"disconnected":{"count":1}}}
            regional.check_local_sample(sample, lambda _: (after,HASH))
            if after == combined(9,1):
                self.assertEqual(sample["sample_size"],10)
            else:
                self.assertEqual(sample["status"],"incomplete")
                self.assertNotIn("sample_size",sample)
                self.assertIsNone(sample["disconnected_sample_percent"])

    def test_atlas_bounded_public_status_count(self):
        url = regional.atlas_url(regional.OZARKS_BOX, "Disconnected")
        q = parse_qs(urlparse(url).query)
        self.assertEqual(q["status_name"], ["Disconnected"])
        self.assertEqual(q["page_size"], ["1"])
        self.assertEqual(q["fields"], ["status"])
        self.assertEqual(q["is_public"], ["true"])
        self.assertEqual(q["latitude__gte"], ["36.4"])
        self.assertEqual(q["longitude__gte"], ["-94.0"])
        self.assertEqual(regional.atlas_count({"count": 3, "results": [{"id": 123, "status": {"name": "Disconnected"}}]}, "Disconnected"), 3)
        with self.assertRaises(ValueError):
            regional.atlas_count({"count": 3, "results": [{"status": {"name": "Connected"}}]}, "Disconnected")

    def test_sparse_atlas_sample_is_not_outage_rate(self):
        def fetch(url):
            status = parse_qs(urlparse(url).query)["status_name"][0]
            return {"count": 2, "results": [{"id": 123, "status": {"name": status}}]}, HASH
        result = regional.atlas_summary(regional.OZARKS_BOX, fetch)
        self.assertEqual(result["status"], "retrieved_sparse_sample")
        self.assertIsNone(result["disconnected_sample_percent"])
        self.assertNotIn("'id': 123", str(result))

    def test_missouri_disconnected_timeout_retries_without_publishing_probe_ids(self):
        calls = {"Connected": 0, "Disconnected": 0}
        def fetch(url):
            status = parse_qs(urlparse(url).query)["status_name"][0]
            calls[status] += 1
            if status == "Disconnected" and calls[status] == 1:
                raise TimeoutError("timed out")
            count = 108 if status == "Connected" else 13
            return {"count": count, "results": [{"id": 123, "status": {"name": status}}]}, HASH
        with patch.object(regional.time, "sleep") as sleep:
            result = regional.atlas_summary(regional.MISSOURI_BOX, fetch)
        self.assertEqual(result["status"], "retrieved_sample")
        self.assertEqual(result["sample_size"], 121)
        self.assertEqual(calls, {"Connected": 1, "Disconnected": 2})
        sleep.assert_called_once_with(1)
        self.assertEqual([a["status"] for a in result["sources"]["disconnected"]["transport_attempts"]], ["failed", "retrieved"])
        self.assertNotIn("'id': 123", str(result))

    def test_same_clock_history_actual_values(self):
        windows = regional.target_windows(NOW)
        self.assertEqual(windows[0][1] - windows[0][0], 7200)
        self.assertEqual(windows[0][0] - windows[1][0], 86400)
        self.assertGreaterEqual(NOW.timestamp() - windows[0][1], regional.LAG_SEC)
        p = series_payload(windows[-1][0], windows[0][1])
        result = regional.summarize_ioda(regional.extract_ioda_series(p, "4426", "bgp"), windows)
        self.assertEqual(result["status"], "comparison_available")
        self.assertEqual(result["baseline_window_count"], 6)
        self.assertEqual(result["baseline_median_of_window_medians"], 100)
        self.assertEqual(result["recent_change_percent"], -15)
        self.assertEqual(len(result["recent_window"]["samples"]), 12)

    def test_missing_samples_and_wrong_scope_not_all_clear(self):
        windows = regional.target_windows(NOW)
        p = series_payload(windows[-1][0], windows[0][1])
        series = p["data"][0]["series"]["bgp"]
        series["values"][-6:] = [None] * 6
        result = regional.summarize_ioda(regional.extract_ioda_series(p, "4426", "bgp"), windows)
        self.assertEqual(result["status"], "incomplete_baseline")
        self.assertIsNone(result["recent_change_percent"])
        p["data"][0]["metadataEntity"]["code"] = "9999"
        with self.assertRaises(ValueError):
            regional.extract_ioda_series(p, "4426", "bgp")

    def test_time_series_grid_validation(self):
        windows = regional.target_windows(NOW)
        p = series_payload(windows[-1][0], windows[0][1])
        p["data"][0]["series"]["bgp"]["values"].pop()
        with self.assertRaises(ValueError):
            regional.extract_ioda_series(p, "4426", "bgp")

    def test_official_normalizer_nested_arrays(self):
        windows = regional.target_windows(NOW)
        original = series_payload(windows[-1][0], windows[0][1])
        flat = {**original["data"][0]["series"]["bgp"], "entityType": "region", "entityCode": "4426", "entityName": "Missouri"}
        p = {"type": "signals", "data": [[flat]], "error": None}
        series = regional.extract_ioda_series(p, "4426", "bgp")
        self.assertEqual(regional.summarize_ioda(series, windows)["recent_change_percent"], -15)

    def test_failed_ioda_still_runs_independent_source(self):
        def fetch(url):
            if regional.IODA_BASE in url:
                raise OSError("source blocked")
            if regional.ATLAS in url:
                name = parse_qs(urlparse(url).query)["status_name"][0]
                return {"count": 12, "results": [{"status": {"name": name}}]}, HASH
            if url == regional.CF_STATUS:
                return {"status": {"indicator": "none"}, "page": {"updated_at": "2026-12-17T07:00:00Z"}, "incidents": []}, HASH
            self.fail("unexpected URL")
        result = regional.collect(NOW, fetch, radar_fetch=lambda *_: b'')
        self.assertFalse(result["historical_baseline_available"])
        self.assertTrue(result["independent_regional_probe_sample_available"])
        self.assertIn("ioda_scope", result["coverage_gaps"])
        self.assertEqual(result["sources"]["cloudflare_radar_outages"]["status"], "not_queried_auth_required")
        self.assertIn("not an Internet connectivity observation", result["sources"]["cloudflare_service_status"]["limits"])

    def test_historical_baseline_receipt_end_to_end_with_fixture(self):
        def fetch(url):
            if "status__in=" in url:
                return combined(20,1), HASH
            if "/entities/query" in url:
                return {"data": [{"name": "Missouri", "type": "region", "code": "4426", "country": "US"}],
                        "queryParameters": {"relatedTo": "country/US"}}, HASH
            if "/signals/raw/region/4426" in url:
                q = parse_qs(urlparse(url).query)
                return series_payload(int(q["from"][0]), int(q["until"][0]), data_source=q["datasource"][0]), HASH
            if regional.ATLAS in url:
                name = parse_qs(urlparse(url).query)["status_name"][0]
                count = 20 if name == "Connected" else 1
                return {"count": count, "results": [{"status": {"name": name}}]}, HASH
            return {"status": {"indicator": "none"}, "page": {"updated_at": "2026-12-17T07:00:00Z"}, "incidents": []}, HASH
        result = regional.collect(NOW, fetch, radar_fetch=lambda *_: b'')
        self.assertTrue(result["historical_baseline_available"])
        self.assertTrue(result["independent_regional_probe_sample_available"])
        self.assertEqual(result["sources"]["ioda_ping-slash24"]["recent_change_percent"], -15)
        self.assertEqual(result["sources"]["ioda_bgp"]["sha256"], HASH)
        self.assertEqual(result["sources"]["atlas_ozarks"]["sample_size"], 21)


    def test_overlapping_context_never_rescues_local_or_existing_probe_gate(self):
        def fetch(url):
            if "status__in=" in url:
                return combined(4,1), HASH
            if regional.ATLAS not in url:
                raise OSError("offline")
            query = parse_qs(urlparse(url).query)
            name = query["status_name"][0]
            wide = query["longitude__gte"] == ["-94.55"]
            count = (12 if wide else 4) if name == "Connected" else 1
            return {"count": count, "results": [{"status": {"name": name}}]}, HASH
        result = regional.collect(NOW, fetch, radar_fetch=lambda *_: b"")
        wider = result["sources"]["atlas_ozarks_regional_context"]
        local = result["sources"]["atlas_ozarks"]
        self.assertEqual(wider["status"], "retrieved_sample")
        self.assertEqual(wider["sample_size"], 13)
        self.assertEqual(wider["sources"]["connected"]["sha256"], HASH)
        self.assertEqual(wider["scope_box"], list(regional.OZARKS_CONTEXT))
        self.assertIn("Overlaps", wider["limits"])
        self.assertFalse(result["independent_regional_probe_sample_available"])
        self.assertEqual(local["sample_size"], 5)
        self.assertEqual(result["local_coverage"]["shortfall"], 5)
        self.assertFalse(result["local_coverage"]["threshold_met"])
        self.assertIn("atlas_ozarks", result["coverage_gaps"])
        self.assertIsNone(local["disconnected_sample_percent"])


class IodaRecoveryTests(unittest.TestCase):
    """Model the incomplete 12-of-24 current and day-1 BGP windows in run 52767890397/9."""

    def exercise(self, *, gaps=(0, 1), repair="valid", primary="valid", supplement="valid"):
        windows = regional.target_windows(NOW)
        self.calls = []

        def fetch(url):
            if "/entities/query" in url:
                return {"data": [{"name": "Missouri", "type": "region", "code": "4426",
                                  "country": "US"}]}, HASH
            if "signals/raw" in url:
                query = parse_qs(urlparse(url).query)
                first, end = int(query["from"][0]), int(query["until"][0])
                signal = query["datasource"][0]
                self.calls.append((signal, first, end))
                if signal != "bgp":
                    return series_payload(first, end, data_source=signal), HASH
                targeted = end - first == regional.WINDOW_SEC
                action = repair if targeted else primary
                if first < windows[-1][0]:
                    action = supplement
                if type(action) is int and (targeted or len(self.calls) == 1):
                    raise HTTPError(url, action, "sensitive detail", {}, None)
                step = 600 if action == "wrong_cadence" else 300
                doc = series_payload(first, end, step)
                row = doc["data"][0]["series"]["bgp"]
                if action == "stale":
                    row["from"] -= 86400
                    row["until"] -= 86400
                if action == "wrong_scope":
                    doc["data"][0]["metadataEntity"]["code"] = "1234"
                if action == "duplicate":
                    doc["data"].append(doc["data"][0])
                if action == "mismatch":
                    row["values"][-1] = 9876
                if action == "partial":
                    row["values"][0] = None
                if not targeted:
                    for index in gaps:
                        offset = (windows[index][0] - first) // step
                        row["values"][offset:offset + 12] = [None] * 12
                return doc, "f"*64 if targeted else HASH
            if "status__in=" in url:
                return combined(12, 1), HASH
            if regional.ATLAS in url:
                name = parse_qs(urlparse(url).query)["status_name"][0]
                return {"count": 12 if name == "Connected" else 1,
                        "results": [{"status": {"name": name}}]}, HASH
            if url == regional.CF_STATUS:
                return {"status": {"indicator": "none"}, "page": {}, "incidents": []}, HASH
            if "/outages/alerts" in url:
                # A denied origin must stay blocked even for context.
                self.calls.append(("alerts", None, None))
                return {"data": []}, HASH
            self.fail("unknown endpoint")

        report = regional.collect(NOW, fetch, allow_csv=False)
        return json.loads(json.dumps(report, sort_keys=True))

    def test_repair_only_incomplete_windows_and_replay(self):
        report = self.exercise()
        source = report["sources"]["ioda_bgp"]
        self.assertEqual(source["initial_missing_windows"], 2)
        self.assertEqual(source["missing_windows"], 0)
        self.assertEqual(self.calls[1:3], [("bgp", *item) for item in regional.target_windows(NOW)[:2]])
        self.assertEqual(source["recent_change_percent"], -15)
        for attempt in source["recovery_attempts"]:
            self.assertEqual(attempt["missing_before"], 12)
            self.assertEqual(attempt["status"], "recovered")
            self.assertEqual(attempt["sha256"], "f"*64)
        self.assertTrue(regional.validate_comparison(report, NOW, allow_fixture=True))
        self.assertFalse(regional.validate_comparison(report, NOW))
        self.assertFalse(regional.validate_comparison(report, NOW + timedelta(hours=1), allow_fixture=True))
        self.assertFalse(regional.validate_comparison(report, NOW - timedelta(seconds=1), allow_fixture=True))

    def test_relabelled_fixture_cannot_pass_live_replay(self):
        report = self.exercise()
        report["mode"] = "live"
        self.assertFalse(regional.validate_comparison(report, NOW))

    def test_never_mask_history_gaps_or_splice_incompatible_samples(self):
        for mode in ("partial", "mismatch", "stale", "wrong_scope", "duplicate", "wrong_cadence"):
            with self.subTest(mode=mode):
                report = self.exercise(gaps=(2,), repair=mode)
                source = report["sources"]["ioda_bgp"]
                self.assertEqual(source["missing_windows"], 1)
                self.assertEqual(source["status"], "incomplete_baseline")
                self.assertEqual(source["historical_windows"][1]["valid_samples"], 12)
                self.assertIsNone(source["recent_change_percent"])
                self.assertFalse(report["historical_baseline_available"])
                self.assertIn("ioda_bgp", report["coverage_gaps"])
                self.assertFalse(regional.validate_comparison(report, NOW, allow_fixture=True))

    def test_supplement_uses_prior_day_without_claiming_original_recovery(self):
        report = self.exercise(gaps=(2,), repair="partial")
        source = report["sources"]["ioda_bgp"]
        supplement = source["supplementary_comparison"]
        windows = regional.target_windows(NOW)
        self.assertEqual(self.calls[2], ("bgp", windows[-1][0]-86400, windows[-1][1]-86400))
        self.assertEqual(supplement["excluded_from_utc"], regional.utc_str(windows[2][0]))
        self.assertEqual(supplement["status"], "supplemental_only")
        self.assertEqual(supplement["recent_change_percent"], -15)
        self.assertEqual(len(supplement["historical_window_medians"]), 6)
        self.assertEqual(len(supplement["samples"]), 24)
        self.assertEqual(supplement["sha256"], "f"*64)
        self.assertFalse(report["historical_baseline_available"])
        self.assertIn("ioda_bgp", report["coverage_gaps"])
        self.assertIsNone(source["recent_change_percent"])
        self.assertFalse(regional.validate_comparison(report, NOW, allow_fixture=True))

    def test_no_supplement_for_missing_recent_multiple_or_conflicting_windows(self):
        for gaps, repair in (((0,), "partial"), ((2, 3), "partial"), ((2,), "mismatch"), ((3,), 403)):
            source = self.exercise(gaps=gaps, repair=repair)["sources"]["ioda_bgp"]
            self.assertNotIn("supplementary_comparison", source)
            self.assertEqual(source["status"], "incomplete_baseline")

    def test_reject_noncomparable_supplement_and_never_seek_another(self):
        for mode in ("stale", "wrong_cadence", "wrong_scope", "partial", 403, 429):
            with self.subTest(mode=mode):
                source = self.exercise(gaps=(1,), repair="partial", supplement=mode)["sources"]["ioda_bgp"]
                supplement = source["supplementary_comparison"]
                self.assertEqual(sum(name == "bgp" for name, *_ in self.calls), 3)
                self.assertNotIn("recent_change_percent", supplement)
                self.assertNotIn("sensitive detail", json.dumps(supplement))
                self.assertEqual(source["status"], "incomplete_baseline")

    def test_targeted_budget_exhaustion(self):
        report = self.exercise(gaps=range(7))
        source = report["sources"]["ioda_bgp"]
        self.assertEqual(len(source["recovery_attempts"]), regional.MAX_WINDOW_REPAIRS)
        self.assertEqual(source["missing_windows"], 7-regional.MAX_WINDOW_REPAIRS)
        self.assertFalse(report["historical_baseline_available"])

    def test_denial_or_rate_limit_halts_ioda_and_allows_independent_probes(self):
        for code in (401,403,429):
            for field in ("primary", "repair"):
                with self.subTest(code=code, field=field):
                    report = self.exercise(**{field: code})
                    self.assertEqual(len(self.calls), 1 if field == "primary" else 2)
                    self.assertTrue(report["independent_regional_probe_sample_available"])
                    self.assertFalse(report["historical_baseline_available"])
                    self.assertNotIn("sensitive detail", json.dumps(report))

    def test_500_retry_under_budget(self):
        with patch.object(regional.time, "sleep") as sleep:
            report = self.exercise(gaps=(), primary=500)
        self.assertTrue(regional.validate_comparison(report, NOW, allow_fixture=True))
        attempts = report["sources"]["ioda_bgp"]["transport_attempts"]
        self.assertEqual([a["status"] for a in attempts], ["failed", "retrieved"])
        sleep.assert_called_once_with(1)

    def test_replay_rejects_deleted_receipt_bad_clock_and_duplicate_bins(self):
        for field in ("sha256", "recent_change_percent", "recent_window", "recovery_attempts"):
            with self.subTest(field=field):
                report = self.exercise()
                row = report["sources"]["ioda_bgp"]
                if field == "recent_window":
                    samples = row[field]["samples"]
                    samples[1] = samples[0]
                elif field == "recovery_attempts":
                    row[field][0]["sha256"] = None
                else:
                    row[field] = None
                del row["window_receipt_sha256"]
                row["window_receipt_sha256"] = regional._checksum(row)
                self.assertFalse(regional.validate_comparison(report, NOW, allow_fixture=True))

    def test_malformed_primary_does_not_trigger_unbounded_requery(self):
        for mode in ("stale", "wrong_scope", "duplicate"):
            report = self.exercise(primary=mode)
            self.assertEqual(sum(key == "bgp" for key, _, _ in self.calls), 1)
            self.assertFalse(report["historical_baseline_available"])
            self.assertFalse(regional.validate_comparison(report, NOW, allow_fixture=True))

    def test_one_missing_bin_is_never_comparison_valid(self):
        windows = regional.target_windows(NOW)
        doc = series_payload(windows[-1][0], windows[0][1])
        doc["data"][0]["series"]["bgp"]["values"][-1] = None
        result = regional.summarize_ioda(regional.extract_ioda_series(doc, "4426", "bgp"), windows)
        self.assertEqual(result["missing_windows"], 1)
        self.assertIsNone(result["recent_change_percent"])
        self.assertFalse(result["recent_window"]["comparison_valid"])


class RadarOutagesTests(unittest.TestCase):
    CSV = (b"Location,Start time (UTC),Scope,Type\r\n"
           b"US,2026-12-16 13:30,example,Regional\r\n"
           b"United States,2026-12-16T15:30:00+01:00,example,Regional\r\n"
           b"CA,2026-12-16 13:30,US,Regional\r\n"
           b"US,2026-11-16 13:30,example,Regional\r\n"
           b"US,2026-12-18 13:30,example,Regional\r\n")

    def test_national_csv_is_a_bounded_observation_only(self):
        requests = []
        def fetch(url, token):
            requests.append((url, token))
            return self.CSV
        record = regional.radar_summary(NOW, fetch)
        self.assertEqual(requests, [(regional.RADAR_CSV, None)])
        self.assertEqual(record["api_status"], "not_queried_auth_required")
        self.assertEqual(record["method"], "public_csv")
        self.assertEqual(record["us_observations_7d"], 2)
        self.assertEqual(record["latest_us_start_utc"], "2026-12-16T14:30:00+00:00")
        self.assertEqual(record["sha256"], hashlib.sha256(self.CSV).hexdigest())
        self.assertFalse(record["complete_window"])
        self.assertNotIn("example", str(record))

    def test_stale_table_is_unavailable_and_non_us_rows_are_separate(self):
        header = b"Location,Start date,Type\n"
        stale = header + b"US,2026-10-16 13:30,Regional\n"
        result = regional.radar_summary(NOW, lambda *_: stale)
        self.assertIsNone(result["us_observations_7d"])
        self.assertNotEqual(result["status"], "retrieved")
        mixed = stale + b"CA,2026-12-16 13:30 UTC,Regional\n"
        result = regional.radar_summary(NOW, lambda *_: mixed)
        self.assertEqual(result["us_observations_7d"], 0)
        self.assertFalse(result["complete_window"])
        self.assertIsNone(result["latest_us_start_utc"])

    def test_denial_does_not_forward_or_log_the_token(self):
        calls = []
        def fetch(url, token):
            calls.append((url, token))
            if token:
                raise HTTPError(url, 403, "sensitive fixture " + token, {}, None)
            return self.CSV
        record = regional.radar_summary(NOW, fetch, "fictional-token")
        self.assertEqual(calls, [(regional.RADAR_API, "fictional-token"), (regional.RADAR_CSV, None)])
        self.assertEqual(record["radar_api_http_status"], 403)
        self.assertEqual(record["api_status"], "unavailable")
        self.assertEqual(record["method"], "public_csv")
        self.assertNotIn("fictional-token", str(record))

    def test_wrong_origin_and_redirects_blocked_before_use(self):
        with self.assertRaises(ValueError):
            regional.fetch_radar(regional.RADAR_CSV, "fictional-token")
        with self.assertRaises(ValueError):
            regional.fetch_radar(regional.RADAR_API + "&other=1", "fictional-token")
        with self.assertRaises(ValueError):
            regional._NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com")

    def test_invalid_exports_preserve_missing_status(self):
        for raw in (b"<html>blocked</html>", b"Location,Start,Type\n", b"Location,Start,Type\nUS,unknown,outage\n",
                    b"Location,Start,Type\nUS,2026-12-17 10:00\n", b"x" * (regional.RADAR_MAX_BYTES + 1)):
            record = regional.radar_summary(NOW, lambda *_: raw)
            self.assertIsNone(record["us_observations_7d"])
            self.assertNotIn("sha256", record)
            self.assertNotEqual(record["status"], "retrieved")

    def test_hosted_no_csv_and_optional_api(self):
        def no_request(*args):
            raise AssertionError("unexpected network request")
        blocked = regional.radar_summary(NOW, no_request, allow_csv=False)
        self.assertNotIn("public_csv_failure", blocked)
        self.assertEqual(blocked["status"], "not_queried_auth_required")
        calls = []
        def fetch(url, token):
            calls.append((url, token))
            raise HTTPError(url, 403, "test-redaction", {}, None)
        receipt = regional.radar_summary(NOW, fetch, "test-redaction", allow_csv=False)
        self.assertEqual(calls, [(regional.RADAR_API, "test-redaction")])
        self.assertNotIn("test-redaction", str(receipt))
        self.assertEqual(receipt["radar_api_http_status"], 403)

    def test_national_context_is_separate_and_scoped(self):
        row = {"entity":{"type":"country","code":"US"}, "time":int(NOW.timestamp())-60, "level":"warning"}
        def context(rows):
            return regional.national_alert_context(NOW, lambda _: ({"data":rows}, HASH))
        result = context([row])
        self.assertEqual(result["alert_rows"], 1)
        self.assertFalse(result["complete_window"])
        self.assertIn("entityType=country&entityCode=US", result["url"])
        self.assertEqual(context([])["status"],"empty_page")
        for rows in ([dict(row, entity={"type":"region","code":"US"})],
                     [dict(row, entity={"type":"country","code":"CA"})],
                     [dict(row, time=1)], [dict(row, time=int(NOW.timestamp())+1)], [row]*101):
            self.assertIsNone(context(rows)["alert_rows"])

    def test_radar_limit_or_future_does_not_silently_clear(self):
        row = {"locations":["US"],"eventType":"OUTAGE","startDate":"2026-12-17T06:00:00Z"}
        def feed(url, token):
            return json.dumps({"success":True,"result":{"annotations":[row]*100}}).encode()
        def offline(url):
            raise OSError()
        out = regional.collect(NOW, offline, radar_fetch=feed, radar_token="fixture", allow_csv=False)
        self.assertEqual(out["sources"]["cloudflare_radar_outages"]["api_rows"],100)
        self.assertIn("cloudflare_radar_outages",out["coverage_gaps"])
        row["startDate"] = "2026-12-18T00:00:00Z"
        self.assertEqual(regional.radar_summary(NOW,feed,"fixture",allow_csv=False)["status"],"unavailable")

    def test_valid_authenticated_outage_and_scope_rejection(self):
        row = {"locations": ["US"], "eventType": "OUTAGE", "startDate": "2026-12-17T06:00:00Z"}
        def fetch(url, token):
            if token:
                return json.dumps({"success": True, "result": {"annotations": [row]}}).encode()
            return b""
        record = regional.radar_summary(NOW, fetch, "fixture")
        self.assertEqual(record["api_status"], "retrieved")
        self.assertEqual(record["us_observations_7d"], 1)
        for key, value in (("locations", ["CA"]), ("eventType", "ANOMALY"), ("startDate", "2026-12-17T06:00:00")):
            with patch.dict(row, {key: value}):
                self.assertEqual(regional.radar_summary(NOW, fetch, "fixture")["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
