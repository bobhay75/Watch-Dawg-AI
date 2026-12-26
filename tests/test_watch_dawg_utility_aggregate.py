import importlib.util
import io
import json
import hashlib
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

    def test_springfield_plus_qualifier_remains_a_minimum_not_exact_count(self):
        data = utility.parse_sema(SEMA_TEXT.replace("110,000        1            9", "120,000+        2            30"),
                                  datetime(2026, 12, 17, 8, tzinfo=timezone.utc))
        row = data["systems"]["aggregates"]["City of Springfield"]
        self.assertEqual(row["customers_minimum"], 120000)
        self.assertEqual(row["customer_count_qualifier"], "at_least")
        self.assertEqual((row["outages"], row["customers_affected"]), (2, 30))
        self.assertNotIn("customers", row)

    def test_same_page_plain_timestamp_fallback_does_not_supply_coop_counts(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        layout = SEMA_TEXT.replace("Conditions as of: 12/16/2026 7:56 AM", "Conditions as of   Unrelated side column\n12/16/2026 7:56 AM", 1)
        plain = SEMA_TEXT.replace("Southwest                        0      White River Valley", "Southwest\n0\nWhite River Valley 52")
        table = utility.parse_sema(layout, now, fallback_text=plain)["cooperatives"]
        self.assertEqual(table["timestamp_extraction"], "plain_same_titled_page")
        self.assertEqual(table["conditions_as_of_utc"], "2026-12-16T13:56:00+00:00")
        self.assertEqual(table["aggregates"]["White River Valley"]["status"], "no_numeric_value_displayed")

    def test_plain_conditions_timestamp_must_be_same_titled_page(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        layout = SEMA_TEXT.replace("Conditions as of: 12/16/2026 7:56 AM", "Last Update: 08:26 12/16/2026", 1)
        plain = "Elsewhere\f" + SEMA_TEXT
        self.assertEqual(utility.parse_sema(layout, now, fallback_text=plain)["cooperatives"]["status"], "unavailable")
        conflicting = layout.replace("Last Update: 08:26 12/16/2026", "Conditions as of 12/16/2026 7:56 AM\nConditions as of 12/16/2026 8:26 AM")
        self.assertEqual(utility.parse_sema(conflicting, now, fallback_text=SEMA_TEXT)["cooperatives"]["status"], "unavailable")

    def test_plain_system_row_requires_complete_exact_record_and_matching_timestamp(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        layout = SEMA_TEXT.replace("City of Springfield       110,000        1            9", "City of Springfield        120,000+     2")
        plain = SEMA_TEXT.replace("City of Springfield       110,000        1            9\nSource: https://outagemap.cityutilities.net/", "City of Springfield\nSource: https://outagemap.cityutilities.net/\n120,000+ 2 30")
        row = utility.parse_sema(layout, now, fallback_text=plain)["systems"]["aggregates"]["City of Springfield"]
        self.assertEqual((row["customers_minimum"], row["outages"], row["customers_affected"]), (120000, 2, 30))
        self.assertEqual(row["row_extraction"], "plain_same_page_explicit_source_record")
        for bad in (plain.replace("120,000+ 2 30", "120,000+ 2"),
                    plain.replace("120,000+ 2 30", "City of Columbia\n120,000+ 2 30"),
                    plain.replace("7:56 AM", "8:26 AM"),
                    plain.replace("Source: https://outagemap.cityutilities.net/", "Source: https://libertyutilities.com/")):
            row = utility.parse_sema(layout, now, fallback_text=bad)["systems"]["aggregates"]["City of Springfield"]
            self.assertEqual(row["status"], "not_unambiguously_extracted")

    def test_plain_fallback_is_bounded_and_receipted(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, *_args):
            return (SPP_HTML.encode(), {}) if url == utility.SPP_URL else (b"%PDF-", {})
        layout = SEMA_TEXT.replace("Conditions as of: 12/16/2026 7:56 AM", "Conditions as of    side column\n12/16/2026 7:56 AM", 1)
        data = utility.collect(now, get=fake, to_text=lambda _: (layout, "test-layout"), to_plain_text=lambda _: (SEMA_TEXT, "test-plain"))
        source = data["sources"]["sema"]
        self.assertEqual(source["fallback_extraction_engine"], "test-plain")
        self.assertEqual(source["tables"]["cooperatives"]["timestamp_extraction"], "plain_same_titled_page")
        with patch.object(utility.shutil, "which", return_value="/usr/bin/pdftotext"), patch.object(
            utility.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=b"fixture\f", stderr=b"")
        ) as run:
            self.assertEqual(utility._pdf_to_text(b"%PDF-", layout=False), ("fixture\f", "pdftotext-raw"))
            self.assertIn("-raw", run.call_args.args[0])
            self.assertEqual(run.call_args.kwargs["timeout"], 30)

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

    def test_sema_revalidates_reused_pdf_url(self):
        with patch.object(utility, "build_opener") as build:
            opener = build.return_value
            response = opener.open.return_value.__enter__.return_value
            response.headers.get_content_type.return_value = "application/pdf"
            response.read.return_value = b"%PDF-"
            utility.fetch(utility.SEMA_URL, utility.MAX_PDF_BYTES, "application/pdf")
            request = opener.open.call_args.args[0]
            self.assertEqual(request.full_url, utility.SEMA_URL)
            self.assertEqual(request.get_header("Cache-control"), "no-cache")

    def test_invalid_or_ambiguous_local_conditions_time_fails_closed(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        for stamp in ("03/08/2026 2:30 AM", "11/01/2026 1:30 AM"):
            with self.subTest(stamp=stamp):
                brief = SEMA_TEXT.replace("12/16/2026 7:56 AM", stamp)
                tables = utility.parse_sema(brief, now, fallback_text=SEMA_TEXT)
                for table in tables.values():
                    self.assertEqual(table["status"], "unavailable")
                    self.assertIn("local conditions timestamp", table["reason"])

    def test_sema_recent_partial_and_mixed_age_cannot_pass(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, *_):
            return (SPP_HTML.encode(), {}) if url == utility.SPP_URL else (b"%PDF-", {})
        extra = SEMA_TEXT.replace("Webster County", "United    55\nBlack River    40\nWebster County")
        for brief, numeric, recent in (
            (extra, 6, 6),
            (extra.replace("12/16/2026", "12/14/2026", 1), 6, 2),
            (extra.replace("Electric Cooperative Outages", "Other table"), 2, 2),
        ):
            with self.subTest(recent=recent, numeric=numeric):
                result = utility.collect(now, get=fake, to_text=lambda _: brief)
                source = result["sources"]["sema"]
                self.assertEqual(source["retrieval_status"], "retrieved")
                self.assertEqual(source["status"], "incomplete")
                self.assertEqual(result["source_execution_status"], "incomplete")
                self.assertEqual(source["required_row_coverage"],
                                 {"requested": 8, "numeric": numeric, "recent_numeric": recent})

    def test_complete_sources_not_asserted_complete_direct_coverage(self):
        now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
        def fake(url, limit, expected):
            return (SPP_HTML.encode(), {}) if url == utility.SPP_URL else (b"%PDF-", {})
        full = SEMA_TEXT.replace("Ozark Electric", "Ozark Electric    0").replace("White River Valley", "White River Valley    4")
        result = utility.collect(now, get=fake, to_text=lambda raw: (full, "fixture-layout"))
        self.assertEqual(result["sources"]["sema"]["status"], "retrieved")
        self.assertEqual(result["sources"]["sema"]["required_row_coverage"],
                         {"requested": 8, "numeric": 8, "recent_numeric": 8})
        self.assertEqual(result["source_execution_status"], "retrieved")
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["sources"]["sema"]["extraction_engine"], "fixture-layout")
        stale = utility.collect(datetime(2026, 12, 18, 1, 56, 1, tzinfo=timezone.utc), get=fake, to_text=lambda raw: full)
        self.assertEqual(stale["sources"]["sema"]["status"], "incomplete")
        self.assertEqual(stale["sources"]["sema"]["required_row_coverage"],
                         {"requested": 8, "numeric": 8, "recent_numeric": 0})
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


class SupplementalUtilityTests(unittest.TestCase):
    now = datetime(2026, 12, 17, 8, tzinfo=timezone.utc)
    white = b'<a href="/press_release/restore-services/"><time>December 16, 2026</time> Storm restoration update</a>'
    springfield = (b'<h3><a href="/m/NewsFlash/Home/Detail/812">Outage information</a></h3>'
                   b'<p>Contact information omitted.</p>City Utilities News Release <span>Posted on December 15, 2026</span>')

    def payload(self, **kwargs):
        data = {"name": "Stone County", "fips": "29209", "state": "MO", "customers_out": 0, "customers": 1414}
        stamp = kwargs.pop("stamp", "2026-12-17T07:55:00.000Z")
        data.update(kwargs)
        return json.dumps({"data": data, "meta": {"source": "Power Out Map", "updated": stamp}}).encode()

    def test_sema_row_coverage_distinguishes_numeric_blank_and_absent(self):
        brief = SEMA_TEXT.replace("Other Coop", "Cuivre River").replace("Webster County                   2", "Barton County                   0")
        table = utility.parse_sema(brief, self.now)["cooperatives"]
        self.assertEqual(table["additional_aggregates"]["Cuivre River"]["reported_outage_value"], 77)
        self.assertEqual(table["additional_aggregates"]["Barton County"]["reported_outage_value"], 0)
        self.assertEqual(table["row_coverage"]["original"]["requested"], 6)
        self.assertEqual(table["row_coverage"]["original"]["numeric"], 3)
        self.assertEqual(table["row_coverage"]["statewide"]["requested"], 40)
        self.assertEqual(table["row_coverage"]["statewide"]["numeric"], 5)
        self.assertEqual(table["row_coverage"]["original"]["gaps"]["Ozark Electric"], "no_numeric_value_displayed")
        self.assertEqual(table["row_coverage"]["original"]["gaps"]["Webster County"], "not_unambiguously_extracted")

    def test_distinct_central_labels_cannot_borrow_counts(self):
        text = "Central MO     9      N. Central MO     3"
        self.assertEqual(utility._row_coop(text, "Central MO")["reported_outage_value"], 9)
        self.assertEqual(utility._row_coop(text, "N. Central MO")["reported_outage_value"], 3)
        blank = "Central MO            N. Central MO     3"
        self.assertEqual(utility._row_coop(blank, "Central MO")["status"], "no_numeric_value_displayed")

    def test_duplicate_blank_and_numeric_are_ambiguous(self):
        row = utility._row_coop("Southwest   2\nSouthwest    Other Coop     5", "Southwest")
        self.assertEqual(row, {"status": "ambiguous_duplicate_label"})

    def test_sema_state_context_does_not_fill_local_gaps(self):
        brief = SEMA_TEXT.replace("System                   Customers", "Ameren   1,000,000    12    15\nSystem                   Customers")
        table = utility.parse_sema(brief, self.now)["systems"]
        self.assertEqual(table["additional_aggregates"]["Ameren"]["customers_affected"], 15)
        self.assertEqual(table["row_coverage"]["statewide"]["requested"], 5)
        self.assertEqual(table["row_coverage"]["statewide"]["numeric"], 3)
        self.assertEqual(table["row_coverage"]["original"]["numeric"], 2)

    def test_only_official_dated_notices_without_transcribing_content(self):
        for provider, raw in (("white_river", self.white), ("springfield", self.springfield)):
            report = utility.bulletin_summary(provider, raw + raw, self.now)
            self.assertEqual(report["dated_bulletins"], 1)
            self.assertEqual(report["recent_topic_matches"], 1)
            self.assertNotIn("Storm restoration", str(report))
            self.assertNotIn("Contact information", str(report))
            self.assertNotIn("customers_out", report)
        old = utility.bulletin_summary("white_river", self.white.replace(b"December", b"October"), self.now)
        self.assertEqual(old["recent_topic_matches"], 0)

    def test_reject_undated_spoof_and_future_notices(self):
        for raw in (self.white.replace(b"/press_release", b"https://bad.example/press_release"),
                    self.white.replace(b"December 16, 2026", b"unavailable"),
                    self.white.replace(b"December 16, 2026", b"December 18, 2026")):
            with self.assertRaises(ValueError):
                utility.bulletin_summary("white_river", raw, self.now)
        with self.assertRaises(ValueError):
            utility.bulletin_summary("springfield", self.springfield.replace(b"Posted on", b"Some date"), self.now)

    def test_supplemental_locations_do_not_supply_cooperative_counts(self):
        for fips, county in (("29009", "Barry"), ("29225", "Webster"), ("29119", "McDonald"), ("29145", "Newton"),
                             ("29077", "Greene"), ("29167", "Polk"), ("29097", "Jasper"), ("29043", "Christian")):
            data = utility.county_summary(fips, self.payload(fips=fips, name=county, customers_out=4), self.now)
            self.assertEqual(data["county"], county)
            self.assertNotIn("reported_outage_value", data)
            self.assertIn("not independent", data["limits"])

    summary = ("Customers Summary\nCustomers Served: 45,010\nCustomers Out\n7\n"
               "Last Updated: 12/17/2026 1:55:00 AM CST\n")

    def test_approved_aggregate_digest_no_browser_content(self):
        report = utility._visible_summary(self.summary + "not exported", self.now)
        digest = report.pop("sha256")
        self.assertEqual(digest, hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest())
        self.assertNotIn("not exported", str(report))
        self.assertEqual(report["observed_at_utc"], "2026-12-17T07:55:00+00:00")
        self.assertEqual((report["customers"], report["customers_out"]), (45010, 7))
        self.assertEqual(report["url"], "https://whiteriver.outagemap.coop/")
        explicit_zero = self.summary.replace("Out\n7", "Out\n0")
        self.assertEqual(utility._visible_summary(explicit_zero, self.now)["customers_out"], 0)

    def test_denied_inconsistent_duplicate_or_stale_do_not_pass(self):
        for bad in (self.summary+"Forbidden", self.summary+"Customers Out: 7", self.summary*2, "",
                    self.summary.replace("1:55", "4:55"), self.summary.replace("12/17", "12/16"),
                    self.summary.replace("CST", "CDT"), self.summary.replace(" CST", ""),
                    self.summary.replace("45,010", "4"), self.summary.replace("45,010", "0"),
                    self.summary.replace("Out\n7", "Out\n-7"), self.summary.replace("Out\n7", "Out\n"),
                    self.summary.replace("Customers Out", "Number of outages")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                utility._visible_summary(bad, self.now)

    def test_failure_diagnostics_do_not_echo_received_text(self):
        row = utility._layout(self.summary + "untrusted data 123456789")
        self.assertNotIn("untrusted", str(row))
        self.assertNotIn("123456789", str(row))
        self.assertEqual(row["timestamp_matches"], 1)

    def test_default_map_route_must_stay_on_operator_origin(self):
        self.assertTrue(utility.public_view(utility.SUMMARY_URL + "#/map"))
        self.assertTrue(utility.public_view(utility.SUMMARY_URL + "view"))
        for url in ("https://whiteriver.outagemap.coop.invalid/", "http://whiteriver.outagemap.coop/",
                    "https://other@whiteriver.outagemap.coop/", "file:///tmp/test", "about:blank"):
            self.assertFalse(utility.public_view(url))

    def test_public_provider_origins_cannot_be_exchanged(self):
        key = "ozark_electric"
        target = "https://ozarkelectric.outagemap.coop/"
        self.assertFalse(utility.public_view(utility.SUMMARY_URL, key))
        self.assertFalse(utility.public_view(target))
        self.assertTrue(utility.public_view(target+"#summary", key))
        self.assertFalse(utility.public_view(target, "unknown"))
        value = utility._visible_summary(self.summary, self.now, provider=key)
        self.assertEqual((value["url"],value["provider"]),(target, "Ozark Electric Cooperative"))
        with self.assertRaises(ValueError):
            utility.direct_summary("unknown")

    def test_missouri_cooperative_summaries_are_bound_to_distinct_origins(self):
        maps = {
            "sac_osage": ("Sac Osage Electric Cooperative", "https://sacosage.outagemap.coop/"),
            "ozark_border": ("Ozark Border Electric Cooperative", "https://ozarkborder.outagemap.coop/"),
        }
        for key, (provider, url) in maps.items():
            with self.subTest(key=key):
                self.assertTrue(utility.public_view(url + "#/map", key))
                for other, (_, origin) in utility.PUBLIC_MAPS.items():
                    if other != key:
                        self.assertFalse(utility.public_view(origin, key))
                        self.assertFalse(utility.public_view(url, other))
                self.assertFalse(utility.public_view(url.replace(".coop/", ".coop.invalid/"), key))
                value = utility._visible_summary(self.summary, self.now, provider=key)
                self.assertEqual((value["url"], value["provider"]), (url, provider))
                digest = value.pop("sha256")
                self.assertEqual(digest, hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest())
                for invalid in ("Loading Map", self.summary + "Access denied",
                                self.summary.replace("12/17", "12/16"), self.summary.replace("Out\n7", "Out\n")):
                    with self.assertRaises(ValueError):
                        utility._visible_summary(invalid, self.now, provider=key)

    def test_electric_service_scope_required_on_new_operator_pages(self):
        for provider in ("southwest","springfield"):
            url = utility.PUBLIC_MAPS[provider][1]
            self.assertTrue(utility.public_view(url, provider))
            self.assertFalse(utility.public_view(url + "/account", provider))
            body = "Electric Outage Summary\n" + self.summary
            self.assertEqual(utility._visible_summary(body, self.now, provider=provider)["customers_out"], 7)
            for unsafe in (self.summary, "Water\n" + body, "County\n" + body):
                with self.assertRaises(ValueError):
                    utility._visible_summary(unsafe, self.now, provider=provider)

    def test_browser_fault_has_bounded_safe_receipt(self):
        with patch.dict("os.environ", {"DUMMY_WORKFLOW_SECRET":"private"}), patch.object(
                subprocess, "run", side_effect=subprocess.TimeoutExpired("do not log", 40)) as run:
            row = utility.direct_summary()
        self.assertEqual(row["status"], "unavailable")
        self.assertNotIn("do not log", str(row))
        self.assertNotIn("DUMMY_WORKFLOW_SECRET", run.call_args.kwargs["env"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], 40)

    def test_county_floor_qualified_and_zero_preserved(self):
        value = utility.county_summary("29209", self.payload(), self.now)
        self.assertEqual(value["customers_out"], 0)
        self.assertEqual(value["source_url"], "https://poweroutmap.com/")
        self.assertIn("Unofficial", value["limits"])

    def test_reject_bad_fips_numbers_and_timestamps(self):
        for kwargs in ({"fips": "29213"}, {"name":"Other County"}, {"state":"AR"},
                       {"stamp":"2026-12-17T05:00:00Z"}, {"stamp":"2026-12-17T08:55:00Z"},
                       {"stamp":"2026-12-17T08:00:00"}, {"customers_out": True}, {"customers_out": 1415},
                       {"customers": 0}, {"customers_out": -1}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                utility.county_summary("29209", self.payload(**kwargs), self.now)

    def test_supplemental_isolation_and_scope(self):
        def fake(url, *_args):
            if url == utility.SPP_URL:
                return SPP_HTML.encode(), {}
            if url == utility.SEMA_URL:
                return b"%PDF-", {}
            if url == utility.BULLETIN_URLS["white_river"]:
                raw = self.white
            elif url == utility.COUNTY_API + "29209":
                raw = self.payload()
            else:
                raise OSError("irrelevant diagnostic details")
            return raw, {"final_url": url, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
        data = utility.collect(self.now, get=fake, to_text=lambda _: SEMA_TEXT)
        self.assertEqual(data["direct_provider_bulletins"]["white_river"]["status"], "retrieved")
        self.assertEqual(data["direct_provider_bulletins"]["springfield"]["status"], "unavailable")
        self.assertEqual(data["county_power_context"]["29209"]["status"], "retrieved")
        self.assertEqual(data["county_power_context"]["29213"]["status"], "unavailable")
        self.assertNotIn("irrelevant diagnostic details", str(data))
        self.assertEqual(data["direct_utility_coverage"]["status"], "not_performed")
        self.assertEqual(data["status"], "incomplete")

    def test_supplemental_mismatched_receipt_cannot_pass(self):
        def fake(url, *_args):
            return self.white, {"final_url": url, "sha256": "wrong", "bytes": len(self.white)}
        result = utility.supplemental(self.now, fake, utility.BULLETIN_URLS, utility.bulletin_summary, "text/html")
        self.assertEqual(result["white_river"]["status"], "unavailable")
        self.assertNotIn("dated_bulletins", result["white_river"])

    def test_reject_map_and_other_paths_on_approved_hosts(self):
        for url in (utility.WRVEC_PUBLIC_URL, utility.SPRINGFIELD_PUBLIC_URL, utility.COUNTY_API + "00000"):
            with self.assertRaises(ValueError):
                utility.fetch(url, 100, "text/html")


if __name__ == "__main__":
    unittest.main()
