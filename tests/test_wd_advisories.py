"""Tests for offline matching only. These examples install and contact nothing."""

import json
import unittest
from copy import deepcopy
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

from watch_dawg_defense.advisories import review_inventory

DEMO = Path(__file__).resolve().parents[1] / "fixtures" / "defense" / "advisories.json"
DAY = date(2026, 12, 22)


def package(name="requests", version="2.32.3", ecosystem="PyPI"):
    return {"host": "demo", "ecosystem": ecosystem, "name": name, "version": version}


class AdvisoryTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(DEMO.read_text(encoding="utf-8"))
        self.first = self.data["records"][0]

    def check(self, rows, day=DAY):
        return review_inventory(rows, self.data, as_of=day)

    def test_demo_cutoffs_and_numeric_versions(self):
        rows = [
            package("ReQUests", "2.32.3", "pypi"), package(version="2.32.4"),
            package("lodash", "4.9.8", "npm"), package("lodash", "4.17.21", "npm"),
            package("lodash", "4.17.20+local", "npm"), package(version="2.32.4rc1"),
        ]
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            result = self.check(rows)
        self.assertEqual([c["status"] for c in result["checks"]],
                         ["affected", "no_match", "affected", "no_match", "affected", "affected"])
        self.assertEqual(result["coverage"]["matched_count"], 4)
        self.assertEqual(result["coverage"]["no_match_count"], 2)
        self.assertEqual(result["coverage"]["record_count"], 2)
        self.assertEqual(result["findings"][0]["severity"], "medium")
        self.assertEqual(result["findings"][1]["fixed_version"], "4.17.21")
        for row in result["findings"]:
            self.assertEqual(row["host"], "demo")
            self.assertEqual(row["event_ids"], [])
            self.assertIn(row["fixed_version"], row["remediation"])
            self.assertTrue(row["url"].endswith(row["advisory_id"]))
        self.assertEqual(result, json.loads(json.dumps(result)))

    def test_missing_coverage_and_invalid_inventory_never_pass_as_no_match(self):
        result = self.check([
            package("different"), package(ecosystem="npm"),
            package(ecosystem="unsupported"), package(version="latest"),
            package("lodash", "4.17.21-rc.1", "npm"), package("lodash", "04.17.21", "npm"),
            package("lodash", "^4.17.21", "npm"), package("bad name"), {}, None,
        ])
        self.assertFalse(result["findings"])
        self.assertEqual(result["coverage"]["uncovered_count"], 3)
        self.assertEqual(result["coverage"]["unknown_count"], 7)
        self.assertEqual(result["coverage"]["no_match_count"], 0)
        self.assertEqual([c["index"] for c in result["checks"]], list(range(10)))

    def test_ranges_normalization_and_no_listed_fix(self):
        self.first.update(name="some_project", ranges=[
            {"introduced": "1.0.2", "fixed": "1.0.4"},
            {"introduced": "2", "fixed": None},
        ])
        versions = ("1.0.1", "1.0.2", "1.0.4", "1.1", "2.0")
        result = self.check([package("Some.Project", v) for v in versions])
        self.assertEqual([f["version"] for f in result["findings"]], ["1.0.2", "2.0"])
        self.assertIsNone(result["findings"][-1]["fixed_version"])
        self.assertIn("No fixed", result["findings"][-1]["remediation"])

    def test_one_check_even_if_multiple_advisories_match(self):
        self.data["records"].append(dict(self.first, id="EXAMPLE-2", url="https://example.org/2"))
        result = self.check([package()])
        self.assertEqual(result["coverage"]["matched_count"], 1)
        self.assertEqual(len(result["findings"]), 2)
        self.assertEqual(len(result["checks"][0]["advisory_ids"]), 2)

    def test_stale_advisories_keep_findings_and_label_age(self):
        self.assertFalse(self.check([], DAY + timedelta(days=30))["coverage"]["stale"])
        result = self.check([package()], DAY + timedelta(days=31))
        self.assertTrue(result["coverage"]["stale"])
        self.assertEqual(result["coverage"]["age_days"], 31)
        self.assertEqual(result["coverage"]["as_of"], DAY.isoformat())
        self.assertEqual(len(result["findings"]), 1)
        with self.assertRaises(ValueError):
            self.check([], DAY - timedelta(days=1))

    def test_empty_snapshot_has_zero_coverage(self):
        self.data["records"] = []
        result = self.check([package()])
        self.assertEqual(result["coverage"]["record_count"], 0)
        self.assertEqual(result["checks"][0]["status"], "uncovered")

    def test_invalid_record_fails_whole_snapshot(self):
        examples = (
            {"url": "file:///tmp/private"}, {"severity": "unknown"}, {"published": "2028-01-01"},
            {"ecosystem": "wrong"}, {"ranges": []}, {"ranges": [{"introduced": "0"}]},
            {"ranges": [{"introduced": "2", "fixed": "1"}]},
            {"ranges": [{"introduced": "0", "fixed": "2"}, {"introduced": "1", "fixed": "3"}]},
        )
        for change in examples:
            with self.subTest(change=change), self.assertRaises(ValueError):
                data = deepcopy(self.data)
                data["records"][0].update(change)
                review_inventory([], data, as_of=DAY)
        self.data["records"].append(self.first)
        with self.assertRaises(ValueError):
            self.check([])

    def test_schema_and_no_mutation(self):
        for data in (None, {}, dict(self.data, source=""), dict(self.data, as_of="invalid")):
            with self.subTest(data=data), self.assertRaises(ValueError):
                review_inventory([], data, as_of=DAY)
        rows = [package()]
        before = deepcopy((rows, self.data))
        self.check(rows)
        self.assertEqual((rows, self.data), before)


if __name__ == "__main__":
    unittest.main()
