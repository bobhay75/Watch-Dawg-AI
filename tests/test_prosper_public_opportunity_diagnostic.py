import importlib.util
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location(
    "prosper", Path(__file__).parents[1] / "scripts" / "prosper_public_opportunity_diagnostic.py"
)
prosper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prosper)


class ProsperPublicOpportunityTests(unittest.TestCase):
    def test_public_pay_ceiling_is_not_guaranteed_income(self):
        source = prosper.SOURCES[2]
        raw = b"<h1>Construction Project Manager</h1><p>Up to $80/hr. Fully remote. At least 2 years of professional experience in cost estimation or construction project management. Architectural plan review. Apply now. Placement depends on current project needs. Associate's.</p>"
        row = prosper.evaluate(source, raw, source["url"])
        self.assertEqual(row["status"], "live_public_terms_observed")
        self.assertEqual(row["pay_kind"], "project_dependent_hourly_ceiling")
        self.assertFalse(row["guaranteed_placement"])

    def test_reimbursement_does_not_pass_no_upfront_gate(self):
        source = prosper.SOURCES[4]
        raw = b"<h1>Everyday Tasks Video Contributor</h1><p>Up to $15 per accepted hour of video. Work remotely. Smartphone that can record and upload video. A head mount, reimbursed up to $10. Sign up now. Must have US work authorization.</p>"
        row = prosper.evaluate(source, raw, source["url"])
        self.assertEqual(row["status"], "live_public_terms_observed")
        self.assertTrue(row["cost_gate"].startswith("hold_"))

    def test_applicant_fee_creates_hold(self):
        source = prosper.SOURCES[2]
        raw = b"<h1>Construction Project Manager</h1><p>Application fee required.</p>"
        self.assertTrue(prosper.evaluate(source, raw, source["url"])["cost_gate"].startswith("hold_"))

    def test_unauthenticated_redirect_or_wrong_page_is_not_open(self):
        source = prosper.SOURCES[2]
        with self.assertRaises(ValueError):
            prosper.evaluate(source, b"Login", "https://example.com/login")
        row = prosper.evaluate(source, b"<h1>Log in</h1>", source["url"])
        self.assertEqual(row["status"], "incomplete_wrong_or_dynamic_page")

    def test_closed_marker_is_not_missing_coverage(self):
        source = prosper.SOURCES[2]
        row = prosper.evaluate(source, b"<h1>Construction Project Manager</h1>This job is no longer available", source["url"])
        self.assertEqual(row["status"], "closed_text_observed")

    def test_same_material_result_not_repeated_when_html_changes(self):
        source = prosper.SOURCES[2]
        raw = b"<h1>Construction Project Manager</h1><p>Up to $80/hr. Fully remote. At least 2 years of professional experience in cost estimation or construction project management. Architectural plan review. Apply now. Placement depends on current project needs. Associate's.</p>"
        a = prosper.evaluate(source, raw, source["url"])
        b = prosper.evaluate(source, raw + b"<footer>different incidental footer</footer>", source["url"])
        self.assertNotEqual(a["response_sha256"], b["response_sha256"])
        self.assertEqual(prosper.signature(a), prosper.signature(b))

    def test_unavailable_sources_are_preserved(self):
        def failed_fetch(url):
            raise OSError("offline fixture")
        report = prosper.collect(fetcher=failed_fetch)
        self.assertEqual(report["status"], "coverage_incomplete")
        self.assertEqual(len(report["sources"]), len(prosper.SOURCES))
        self.assertTrue(all(row["status"] == "unavailable" for row in report["sources"]))


if __name__ == "__main__":
    unittest.main()
