"""Synthetic county-level measurement aggregates. No network requests."""
from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from scripts import county_internet_context as context


NOW = datetime(2026, 12, 24, 8, tzinfo=timezone.utc)


def daily(day="2026-12-22", down=22, up=17):
    return [{"date": day, "bucket_min": i, "dl_samples_day": down,
             "ul_samples_day": up, "untrusted": "never export"} for i in range(8)]


def encode(rows):
    return json.dumps(rows).encode()


class CountyTests(unittest.TestCase):
    def test_daily_fields_are_repeated_not_summed(self):
        urls = []
        rows = daily() + daily("2026-12-24", 51, 32) + daily("2026-12-21", 12, 11)
        def fake(url):
            urls.append(url)
            return encode(rows)
        result = context.collect(NOW, fake)
        self.assertEqual(set(result), {"29209", "29213"})
        self.assertEqual(urls, [f"https://statistics.measurementlab.net/v0/NA/US/counties/{fips}/2026/histogram_daily_stats.json"
                                for fips in ("29209", "29213")])
        for item in result.values():
            self.assertEqual(item["status"], "retrieved")
            self.assertEqual(item["download_samples"], 22)
            self.assertEqual(item["upload_samples"], 17)
            self.assertEqual(item["age_days"], 2)
            self.assertEqual(len(item["sha256"]), 64)
        self.assertNotIn("never export", json.dumps(result))

    def test_stale_and_sparse_are_distinct(self):
        for rows, status in [(daily("2026-12-16"), "stale"), (daily(up=9), "sparse"),
                             (daily("2026-12-17", down=10), "retrieved")]:
            self.assertEqual(context.summarize(encode(rows), NOW.date())["status"], status)

    def test_reject_inconsistent_dates_counts_and_layout(self):
        for rows in [daily()[:-1], daily("2026-12-24"), daily("2026-12-25"), daily("2025-12-23"),
                     daily(up=True), daily(down=-1), daily(up="17"), [], {"error": "unexpected"},
                     daily()[:-1] + [daily()[0]], daily()[:-1] + [daily(up=88)[-1]]]:
            report = context.collect(NOW, lambda _: encode(rows))["29209"]
            self.assertEqual(report["status"], "unavailable")
            self.assertNotIn("download_samples", report)

    def test_bad_input_is_isolated(self):
        def fake(url):
            if "29209" in url:
                raise HTTPError(url, 403, "private message", None, None)
            return encode(daily())
        result = context.collect(NOW, fake)
        self.assertEqual(result["29209"]["http_status"], 403)
        self.assertNotIn("private message", json.dumps(result))
        self.assertEqual(result["29213"]["status"], "retrieved")
        for data in (b"<html>", b"", b"a" * (context.MAX_BYTES + 1)):
            self.assertEqual(context.collect(NOW, lambda _: data)["29213"]["status"], "unavailable")

    def test_only_layout_and_fixed_reason_exposed(self):
        report = context.collect(NOW, lambda _: encode(daily(up="private value")))["29213"]
        self.assertEqual(report["reason"], "inconsistent_daily_total")
        self.assertEqual(report["layout"]["field_types"]["ul_samples_day"], "str")
        self.assertEqual(report["layout"]["rows"], 8)
        self.assertEqual(report["layout"]["latest_buckets"], 8)
        self.assertNotIn("private value", json.dumps(report))
        self.assertNotIn("untrusted", json.dumps(report))

    def test_no_other_urls_or_redirects(self):
        with patch.object(context, "build_opener") as opener:
            for path in ("29210/2026/histogram_daily_stats.json", "29209/2026/histogram_daily_stats.json?x",
                         "29209/asn/AS999/2026/histogram_daily_stats.json"):
                with self.assertRaises(ValueError):
                    context.fetch_bytes(context.BASE + path)
            opener.assert_not_called()
        with self.assertRaises(ValueError):
            context.NoRedirect().redirect_request(None)


class OperatorTests(unittest.TestCase):
    data = {"scope":"MO-Stone-Taney", "observed_at":"2026-12-24T07:50:00Z",
            "authorized":True, "deduplicated":True, "sites":12, "reporting":10, "providers":2}

    def test_threshold_and_missing_are_explicit(self):
        summary = context.local_summary(self.data, NOW)
        self.assertTrue(summary["sample_threshold_met"])
        self.assertEqual(summary["sites_without_recent_report"], 2)
        for changes in ({"reporting":9}, {"providers":1}, {"providers":0, "reporting":0}):
            self.assertFalse(context.local_summary(dict(self.data, **changes), NOW)["sample_threshold_met"])

    def test_rejects_pii_extra_fields_and_malformed_aggregate(self):
        for changes in ({"site_name":"unwanted"}, {"authorized":False}, {"deduplicated":False},
                        {"scope":"other"}, {"sites":True}, {"providers":11}, {"providers":0},
                        {"reporting":13}, {"observed_at":"2026-12-24T08:01:00Z"},
                        {"observed_at":"2026-12-24T07:29:00Z"}, {"observed_at":"2026-12-24T08:00:00"}):
            with self.assertRaises(ValueError):
                context.local_summary(dict(self.data, **changes), NOW)

    def test_offline_output_is_private_and_exclusive(self):
        import os
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as root, patch.dict(os.environ, GITHUB_ACTIONS="false"):
            source, out = Path(root)/"in.json", Path(root)/"out.json"
            source.write_text(json.dumps(dict(self.data, observed_at=datetime.now(timezone.utc).isoformat())))
            with patch("sys.argv", ["test","--input",str(source),"--output",str(out)]), patch.object(context, "build_opener") as opener:
                context.main()
                self.assertEqual(out.stat().st_mode & 0o777, 0o600)
                self.assertTrue(json.loads(out.read_bytes())["sample_threshold_met"])
                with self.assertRaises(FileExistsError):
                    context.main()
                opener.assert_not_called()
