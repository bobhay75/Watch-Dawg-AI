import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "utility_aggregate", Path(__file__).parents[1] / "scripts" / "watch_dawg_utility_aggregate.py"
)
utility = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(utility)

SPP_HTML = """<html><h1>Current Grid Conditions</h1>
<h3>East BAA: <span>Baseline Normal Operating Conditions</span></h3>
<h3>West BAA:&nbsp;Resource Advisory</h3>
<h3>Recent Advisories and Alerts:</h3><p>East BAA: Energy Emergency Alert Level 1</p>
</html>"""
SEMA_TEXT = """Daily Brief
\f
Electric Cooperative Outages
Conditions as of: 12/16/2026 7:56 AM
Barry County                     3      Other Coop                      77
Ozark Electric                          New-Mac Electric                10
Southwest                        0      White River Valley
Webster County                   2
\f
Electrical System Outages
Date: 12/16/2026
Conditions as of: 12/16/2026 7:56 AM
System                   Customers      Outages      Customers Affected
City of Springfield       110,000        1            9
Source: https://outagemap.cityutilities.net/
Liberty Utilities         173,983        0            0
Source: https://libertyutilities.com/
\f
"""


class UtilityAggregateTests(unittest.TestCase):
    def test_spp_extracts_only_current_headings(self):
        data = utility.parse_spp(SPP_HTML)
        self.assertEqual(data["east"]["classification"], "normal_as_published")
        self.assertEqual(data["west"]["classification"], "advisory_as_published")
        self.assertNotIn("Emergency", str(data))

    def test_spp_rejects_missing_or_conflicting_heading(self):
        with self.assertRaises(ValueError):
            utility.parse_spp("<h1>Current Grid Conditions</h1><p>East BAA: Normal Operations</p>")
        with self.assertRaises(ValueError):
            utility.parse_spp(SPP_HTML + "<h3>West BAA: Energy Emergency Alert Level 1</h3>")

    def test_spp_unknown_status_fails_closed(self):
        with self.assertRaises(ValueError):
            utility.parse_spp(SPP_HTML.replace("Resource Advisory", "No idea"))

    def test_sema_actual_zero_distinguished_from_blank(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(SEMA_TEXT, now)
        self.assertEqual(data["cooperatives"]["freshness"], "recent_snapshot")
        self.assertEqual(data["cooperatives"]["conditions_as_of_utc"], "2026-12-16T13:56:00+00:00")
        coops = data["cooperatives"]["aggregates"]
        self.assertEqual(coops["White River Valley"]["status"], "no_numeric_value_displayed")
        self.assertEqual(coops["Ozark Electric"]["status"], "no_numeric_value_displayed")
        self.assertEqual(coops["Southwest"]["reported_outage_value"], 0)
        self.assertEqual(coops["New-Mac Electric"]["reported_outage_value"], 10)
        self.assertEqual(data["systems"]["aggregates"]["City of Springfield"]["customers_affected"], 9)
        self.assertEqual(data["systems"]["aggregates"]["Liberty Utilities"]["customers_affected"], 0)

    def test_sema_old_snapshot_not_current(self):
        now = datetime(2026, 12, 19, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(SEMA_TEXT, now)
        self.assertEqual(data["cooperatives"]["freshness"], "stale_snapshot")
        self.assertEqual(data["systems"]["freshness"], "stale_snapshot")

    def test_sema_missing_date_fails_closed(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(SEMA_TEXT.replace("Conditions as of:", "NOT A STAMP"), now)
        self.assertEqual(data["systems"]["status"], "unavailable")
        self.assertEqual(data["cooperatives"]["status"], "unavailable")

    def test_sema_slide_title_may_share_line_with_date(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(
            SEMA_TEXT.replace("Electric Cooperative Outages", "Electric Cooperative Outages        Date: 12/16/2026"),
            now,
        )
        self.assertEqual(data["cooperatives"]["status"], "published_snapshot")

    def test_sema_bad_counts_and_duplicate_values(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(
            SEMA_TEXT.replace("1            9", "1            110,001")
            .replace("Webster County                   2", "Webster County                   2\nWebster County                   4"),
            now,
        )
        self.assertEqual(data["systems"]["aggregates"]["City of Springfield"]["status"], "invalid_published_aggregate")
        self.assertEqual(data["cooperatives"]["aggregates"]["Webster County"]["status"], "conflicting_values")

    def test_source_failure_and_direct_coverage_not_disguised(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, limit, expected):
            if url == utility.SPP_URL:
                return SPP_HTML.encode(), {"sha256": "fixture"}
            raise OSError("test source blocked")
        result = utility.collect(now, get=fake)
        self.assertEqual(result["sources"]["spp"]["status"], "retrieved")
        self.assertEqual(result["sources"]["sema"]["status"], "unavailable")
        self.assertEqual(result["direct_utility_coverage"]["status"], "not_performed")
        self.assertIn("not local customer outage counts", result["sources"]["spp"]["limits"])

    def test_no_unapproved_url(self):
        for url in ("http://spp.org/", "https://example.com/", "https://www.spp.org:8443/"):
            with self.assertRaises(ValueError):
                utility.fetch(url, 100, "text/html")


if __name__ == "__main__":
    unittest.main()
