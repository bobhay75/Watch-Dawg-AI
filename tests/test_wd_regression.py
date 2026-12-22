"""Pin the detector's documented operating point and verify benchmark accounting."""
import unittest
from unittest.mock import patch

from validation import defense_transfer, defense_holdout, defense_load
from watch_dawg_defense import analyze_case


class BenchmarkTests(unittest.TestCase):
    def test_policy_and_ordinary_controls(self):
        with patch("socket.socket", side_effect=AssertionError("Unexpected network operation")):
            result = defense_holdout.run()
        self.assertEqual(result["policy"]["tp"], 8)
        self.assertEqual(result["policy"]["fp"], 0)
        self.assertEqual(result["network"]["tp"], 20)
        self.assertEqual(result["network"]["fp"], 0)
        self.assertEqual(result["network_ranking"]["scored"], 108)

    def test_load_replay(self):
        r = defense_load.run()
        self.assertEqual(r["events"], r["timeline_events"])
        m = r["metrics"]
        self.assertEqual((m["unauthorized_success"]["tp"], m["unauthorized_success"]["fp"]), (32, 0))
        self.assertGreaterEqual(m["net_any"]["tp"], 51)
        self.assertLessEqual(m["net_any"]["fp"], 1)
        self.assertEqual(m["net_any"]["out_of_domain_references"], 0)

    def test_frozen_network_regression(self):
        result = defense_transfer.run()
        m = result["net_all"]
        self.assertEqual(m["scored"] + m["uncertain"], 3960)
        self.assertEqual(m["uncertain"], 120)
        self.assertGreaterEqual(m["tp"], 211)
        self.assertLessEqual(m["fp"], 3)
        self.assertEqual(m["tp"] + m["fn"], 270)
        for direction in ("send", "receive", "connections"):
            self.assertEqual(m["by_group"][direction + "_major"]["fn"], 0)

    def test_limit_is_explicit(self):
        case = {"as_of": "2026-12-22",
                "events": [dict(id=str(i), kind="auth", ts="2026-12-20T10:00:00Z", host="demo",
                                actor="employee", outcome="success") for i in range(20_000)],
                "policy": {"access": {"demo": ["employee"]}}}
        result = analyze_case(case)
        self.assertEqual(len(result["timeline"]), 20_000)
        self.assertFalse(result["findings"])
        case["events"].append(case["events"][0])
        with self.assertRaises(ValueError):
            analyze_case(case)
