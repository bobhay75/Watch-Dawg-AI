"""Isolated unit tests for independent signal correlation (stdlib only)."""
import hashlib
import json
import unittest

from sentinel.independent_signals import analyze, canonical


def observation(signal, source, *, hour="2026-12-08T18:15:00Z",
                region="MO", independent=True):
    return {"timestamp": hour, "region": region, "signal": signal,
            "source_id": source, "source_url": "https://example.org/data",
            "description": "Synthetic fixture, not a real incident",
            "independent": independent}


class CorrelationTests(unittest.TestCase):
    def test_two_independent_sources_trigger_review_only(self):
        items = [observation("power", "grid"), observation("communications", "network")]
        result = analyze(items)
        self.assertEqual(len(result["review_candidates"]), 1)
        self.assertEqual(result["review_candidates"][0]["classification"], "review_required")
        self.assertIn("cause unknown", result["review_candidates"][0]["reason"])
        self.assertEqual(result["receipts"][0]["sha256"],
                         hashlib.sha256(canonical(items[0]).encode()).hexdigest())

    def test_one_source_not_independent(self):
        items = [observation("power", "same"), observation("communications", "same")]
        self.assertFalse(analyze(items)["review_candidates"])

    def test_unverified_sources_not_counted(self):
        items = [observation("power", "grid", independent=False),
                 observation("communications", "network")]
        self.assertFalse(analyze(items)["review_candidates"])

    def test_separated_regions_or_hours_not_correlated(self):
        items = [observation("power", "grid"),
                 observation("communications", "network", region="AR")]
        self.assertFalse(analyze(items)["review_candidates"])
        items[1]["region"] = "MO"
        items[1]["timestamp"] = "2026-12-08T19:15:00Z"
        self.assertFalse(analyze(items)["review_candidates"])

    def test_invalid_data_rejected(self):
        with self.assertRaises(ValueError):
            analyze([observation("power", "grid", hour="2026-12-08T18:00:00")])
        with self.assertRaises(ValueError):
            analyze([observation("other", "grid")])

    def test_no_false_coup_attribution(self):
        result = analyze([observation("military_public", "public-record"),
                          observation("emergency_action", "agency")])
        self.assertEqual(result["review_candidates"], [])


if __name__ == "__main__":
    unittest.main()
