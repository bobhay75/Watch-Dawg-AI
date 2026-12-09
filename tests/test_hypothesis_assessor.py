import unittest

from sentinel.independent_signals import analyze
from sentinel.hypothesis_assessor import assess


def item(signal, source):
    return {
        "timestamp": "2026-12-08T18:15:00Z",
        "region": "MO", "signal": signal, "source_id": source,
        "source_url": "https://example.org/fixture",
        "description": "Synthetic fixture", "independent": True,
    }


class AssessorTests(unittest.TestCase):
    def test_competing_hypotheses_without_attribution(self):
        correlated = analyze([item("power", "a"), item("communications", "b")])
        report = assess(correlated)
        self.assertEqual(len(report["assessments"]), 1)
        result = report["assessments"][0]
        self.assertTrue(result["review_required"])
        self.assertEqual(len(result["hypotheses"]), 3)
        self.assertTrue(all(h["status"] == "not_determined"
                            for h in result["hypotheses"]))
        self.assertIn("unknown", result["assessment"])
        self.assertEqual(result["signal_counts"], {"communications": 1, "power": 1})

    def test_no_correlation_means_no_assessment(self):
        self.assertEqual(assess(analyze([item("power", "a")]))["assessments"], [])

    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            assess({"schema": "other", "review_candidates": [], "receipts": []})


if __name__ == "__main__":
    unittest.main()
