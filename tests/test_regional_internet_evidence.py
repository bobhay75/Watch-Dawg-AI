import importlib.util
from datetime import datetime, timezone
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


class RegionalInternetTests(unittest.TestCase):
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
        result = regional.collect(NOW, fetch)
        self.assertFalse(result["historical_baseline_available"])
        self.assertTrue(result["independent_regional_probe_sample_available"])
        self.assertIn("ioda_scope", result["coverage_gaps"])
        self.assertEqual(result["sources"]["cloudflare_radar_outages"]["status"], "not_queried_auth_required")
        self.assertIn("not an Internet connectivity observation", result["sources"]["cloudflare_service_status"]["limits"])

    def test_historical_baseline_receipt_end_to_end_with_fixture(self):
        def fetch(url):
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
        result = regional.collect(NOW, fetch)
        self.assertTrue(result["historical_baseline_available"])
        self.assertTrue(result["independent_regional_probe_sample_available"])
        self.assertEqual(result["sources"]["ioda_ping-slash24"]["recent_change_percent"], -15)
        self.assertEqual(result["sources"]["ioda_bgp"]["sha256"], HASH)
        self.assertEqual(result["sources"]["atlas_ozarks"]["sample_size"], 21)


if __name__ == "__main__":
    unittest.main()
