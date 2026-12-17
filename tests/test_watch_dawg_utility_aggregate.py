import importlib.util
import io
from datetime import datetime, timezone
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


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

    def test_sema_live_layout_timestamp_accepts_optional_colon_and_line_break(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        actual_layout = SEMA_TEXT.replace(
            "Conditions as of: 12/16/2026 7:56 AM",
            "Conditions as of\n    12/16/2026 8:26 AM",
            1,
        ).replace(
            "Conditions as of: 12/16/2026 7:56 AM",
            "Conditions as of 12/16/2026 8:26 AM",
            1,
        )
        data = utility.parse_sema(actual_layout, now)
        for section in ("cooperatives", "systems"):
            self.assertEqual(data[section]["status"], "published_snapshot")
            self.assertEqual(data[section]["conditions_as_of_utc"], "2026-12-16T14:26:00+00:00")

    def test_sema_document_header_timestamp_never_substitutes_for_conditions_stamp(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(
            SEMA_TEXT.replace("Conditions as of: 12/16/2026 7:56 AM", "Last Update: 08:26 12/16/2026"),
            now,
        )
        self.assertEqual(data["systems"]["status"], "unavailable")
        self.assertEqual(data["cooperatives"]["status"], "unavailable")

    def test_sema_conflicting_explicit_conditions_stamp_rejected(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        data = utility.parse_sema(
            SEMA_TEXT.replace("Conditions as of: 12/16/2026 7:56 AM",
                              "Conditions as of 12/16/2026 7:56 AM\nConditions as of 12/16/2026 8:26 AM"),
            now,
        )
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
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["source_execution_status"], "incomplete")
        self.assertIn("not local customer outage counts", result["sources"]["spp"]["limits"])

    def test_fetched_pdf_parse_failure_preserves_receipt(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, limit, expected):
            return (SPP_HTML.encode(), {"sha256": "operator-fixture"}) if url == utility.SPP_URL else (b"%PDF-", {"sha256": "state-fixture", "bytes": 5})
        def fail(raw):
            raise RuntimeError("extractor unavailable")
        result = utility.collect(now, get=fake, to_text=fail)
        self.assertEqual(result["sources"]["sema"]["status"], "incomplete")
        self.assertEqual(result["sources"]["sema"]["retrieval_status"], "retrieved")
        self.assertEqual(result["sources"]["sema"]["sha256"], "state-fixture")
        self.assertEqual(result["sources"]["sema"]["bytes"], 5)
        self.assertNotIn("tables", result["sources"]["sema"])

    def test_complete_sources_not_asserted_complete_direct_coverage(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, limit, expected):
            return (SPP_HTML.encode(), {}) if url == utility.SPP_URL else (b"%PDF-", {})
        result = utility.collect(now, get=fake, to_text=lambda raw: (SEMA_TEXT, "fixture-layout"))
        self.assertEqual(result["sources"]["sema"]["status"], "retrieved")
        self.assertEqual(result["source_execution_status"], "retrieved")
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["sources"]["sema"]["extraction_engine"], "fixture-layout")
        stale = utility.collect(datetime(2026, 12, 19, 8, tzinfo=timezone.utc), get=fake, to_text=lambda raw: SEMA_TEXT)
        self.assertEqual(stale["sources"]["sema"]["status"], "incomplete")
        self.assertEqual(stale["source_execution_status"], "incomplete")

    def test_all_sources_unavailable(self):
        def fail(*args):
            raise OSError("test source blocked")
        result = utility.collect(datetime(2026, 12, 17, 8, tzinfo=timezone.utc), get=fail)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["source_execution_status"], "unavailable")

    def test_pdftotext_is_preferred_and_bounded(self):
        with patch.object(utility.shutil, "which", return_value="/usr/bin/pdftotext"), patch.object(
            utility.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"fixture\f", stderr=b"")
        ) as run:
            text, engine = utility._pdf_to_text(b"%PDF-")
        self.assertEqual((text, engine), ("fixture\f", "pdftotext-layout"))
        self.assertIn("-layout", run.call_args.args[0])
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    def test_pdf_extractor_unavailable_is_explicit(self):
        with patch.object(utility.shutil, "which", return_value=None), patch.object(
            utility.importlib.util, "find_spec", return_value=None
        ):
            with self.assertRaisesRegex(RuntimeError, "optional pypdf layout extraction unavailable"):
                utility._pdf_to_text(b"%PDF-")

    @unittest.skipUnless(importlib.util.find_spec("pypdf"), "optional local pypdf not installed")
    def test_optional_fallback_really_extracts_synthetic_pdf(self):
        from pypdf import PdfWriter
        writer = PdfWriter()
        writer.add_blank_page(width=200, height=200)
        buffer = io.BytesIO()
        writer.write(buffer)
        with patch.object(utility.shutil, "which", return_value=None):
            text, engine = utility._pdf_to_text(buffer.getvalue())
        self.assertEqual(engine, "pypdf-layout")
        self.assertIn("\f", text)

    def test_no_unapproved_url(self):
        for url in ("http://spp.org/", "https://example.com/", "https://www.spp.org:8443/"):
            with self.assertRaises(ValueError):
                utility.fetch(url, 100, "text/html")


if __name__ == "__main__":
    unittest.main()
