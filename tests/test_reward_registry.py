import unittest
from fraud_sentinel.reward_registry import PROGRAMS, screen, register

BASE={"id":"fictional","title":"Synthetic competition","category":"competition",
      "sponsor":"Demo","official_url":"https://example.org/rules",
      "terms_checked_on":"2026-12-08","reward_usd":"100",
      "qualifications":["Eligible US entrant"],"eligibility_evidence":["ID verified"]}

class RegistryTests(unittest.TestCase):
    def test_program_families_have_sources(self):
        self.assertGreaterEqual(len(PROGRAMS),7)
        self.assertTrue(all(p["official_url"].startswith("https://") for p in PROGRAMS))
    def test_candidate_needs_human(self):
        r=screen(BASE)
        self.assertEqual(r["classification"],"human_eligibility_review")
        self.assertFalse(r["award_guaranteed"])
        self.assertFalse(r["automatic_submissions"])
    def test_missing_evidence_downgrade(self):
        d={**BASE,"eligibility_evidence":[]}
        self.assertEqual(screen(d)["classification"],"research_required")
    def test_missing_requirement_downgrade(self):
        d={**BASE,"missing_requirements":["submission deadline"]}
        self.assertEqual(screen(d)["classification"],"research_required")
    def test_ineligible(self):
        self.assertEqual(screen({**BASE,"status":"ineligible"})["classification"],"do_not_pursue")
    def test_unknown_program_rejected(self):
        with self.assertRaises(ValueError):register({**BASE,"category":"gambling"})
    def test_negative_reward_rejected(self):
        with self.assertRaises(ValueError):register({**BASE,"reward_usd":"-1"})
    def test_bad_url_rejected(self):
        with self.assertRaises(ValueError):register({**BASE,"official_url":"http://example.org"})
if __name__=="__main__":unittest.main()
