"""Synthetic offline traffic only. No network or external dependencies."""

import json
import unittest
from unittest.mock import patch

from watch_dawg_defense.network import MAX_PER_HOST, MAX_ROWS, MIN_BASELINE, analyze_network


def flow(event_id, **updates):
    row = dict(id=event_id, ts="2026-12-17T12:00:00Z", host="demo",
               peer="files.example", kind="flow", bytes_out=8000,
               bytes_in=64000, connections=2)
    row.update(updates)
    return row


def baseline(size=MIN_BASELINE, host="demo", **updates):
    return [flow(f"ref-{host}-{i}", host=host, ts="2026-12-16T00:00:00Z", **updates)
            for i in range(size)]


class NetworkTests(unittest.TestCase):
    def test_constant_history_noise_floor_and_peer_context(self):
        with patch("socket.getaddrinfo", side_effect=AssertionError("network lookup")):
            report = analyze_network(baseline(), [flow("a", peer="FILES.EXAMPLE."),
                                                  flow("b", peer="192.0.2.7", bytes_out=8300)])
        self.assertEqual(report["findings"], [])
        a, b = report["scores"]
        self.assertEqual(a["score"], 0)
        self.assertFalse(a["new_peer"])
        self.assertTrue(b["new_peer"])
        self.assertLess(b["score"], .5)
        json.dumps(report, allow_nan=False)

    def test_rules_and_learned_model_are_independent(self):
        flows = [flow("send", bytes_out=50_000_000, peer="other.example"),
                 flow("many", connections=1536), flow("download", bytes_in=1_000_000_000)]
        report = analyze_network(baseline(), flows)
        rules = {(f["event_ids"][0], f["rule"]): f["severity"] for f in report["findings"]}
        self.assertEqual(rules["send", "net_outbound_spike"], "high")
        self.assertEqual(rules["many", "net_connection_spike"], "medium")
        self.assertEqual([r for event, r in rules if event == "download"], ["net_ml_novelty"])
        self.assertTrue(all(0.5 < s["score"] < 1 for s in report["scores"]))

    def test_tail_rule_fires_even_when_learned_distance_is_below_cutoff(self):
        ref = baseline(100)
        for i, row in enumerate(ref):
            row["bytes_out"] = 2 ** (i % 20)
        report = analyze_network(ref, [flow("big", bytes_out=8 * 2**18)])
        self.assertEqual([f["rule"] for f in report["findings"]], ["net_outbound_spike"])
        self.assertLess(report["scores"][0]["score"], .5)

    def test_same_observation_is_routine_for_one_host_and_novel_for_another(self):
        ref = baseline() + baseline(host="backups", bytes_in=57_000_000)
        report = analyze_network(ref, [flow("a", bytes_in=57_000_000),
                                       flow("b", host="backups", bytes_in=57_000_000)])
        self.assertEqual([f["event_ids"] for f in report["findings"]], [["a"]])
        self.assertEqual(report["scores"][1]["score"], 0)

    def test_holdout_does_not_change_model_or_scores(self):
        ref = baseline(32)
        expected = analyze_network(ref, [flow("event")])
        repeating = [flow(f"new-{i}", bytes_out=25_000_000) for i in range(30)]
        actual = analyze_network(reversed(ref), repeating + [flow("event")])
        self.assertEqual(actual["model"]["hosts"], expected["model"]["hosts"])
        self.assertEqual(actual["scores"][-1], expected["scores"][0])
        self.assertTrue(all(s["score"] > .5 for s in actual["scores"][:-1]))

    def test_labels_do_not_affect_training_or_scoring(self):
        normal = analyze_network(baseline(), [flow("x")])
        labeled = analyze_network(baseline(label="untrusted", score=1),
                                  [flow("x", label="alert", decision="bad", score=99)])
        self.assertEqual(normal, labeled)

    def test_missing_short_and_overlapping_history_never_look_normal(self):
        ref = baseline() + baseline(MIN_BASELINE - 1, host="other")
        report = analyze_network(ref, [flow("missing", host="unseen"), flow("few", host="other"),
                                       flow("same", ts=ref[0]["ts"]),
                                       flow("before", ts="2026-12-15T23:59:59Z"),
                                       {"kind": "auth"}, flow("ok")])
        coverage = report["model"]["coverage"]
        self.assertEqual([s["event_id"] for s in report["scores"]], ["ok"])
        self.assertEqual(coverage["reasons"], {"no_baseline": 1, "insufficient_baseline": 1,
                                               "overlapping_baseline": 2})
        self.assertEqual(coverage["ignored_non_flow"], 1)
        self.assertEqual(coverage["unscored"], 4)

    def test_empty_history(self):
        report = analyze_network([], [flow("a")])
        self.assertEqual(report["model"]["coverage"]["scored"], 0)
        self.assertEqual(report["model"]["unscored"][0]["reason"], "no_baseline")
        self.assertFalse(report["findings"])

    def test_per_host_cap_keeps_newest_and_accepts_large_case(self):
        ref = baseline(MAX_PER_HOST)
        ref.append(flow("old", ts="2026-12-12T00:00:00Z", peer="old.example"))
        report = analyze_network(reversed(ref), (flow(str(i), peer="old.example")
                                                  for i in range(1200)))
        self.assertTrue(all(s["new_peer"] for s in report["scores"]))
        coverage = report["model"]["coverage"]
        self.assertEqual(coverage["reference_rows_omitted_by_cap"], 1)
        self.assertEqual(coverage["scored"], 1200)

    def test_size_limit_and_duplicate_ids(self):
        for a, b in (([flow("x")], [flow("x")]), ([], [flow("x")] * 2),
                     ([{"kind": "auth"}] * (MAX_ROWS + 1), [])):
            with self.assertRaises(ValueError):
                analyze_network(a, b)

    def test_invalid_rows_rejected(self):
        for changes in ({"bytes_out": -1}, {"bytes_in": float("inf")}, {"connections": False},
                        {"connections": 0}, {"ts": "2026-12-17T12:00:00"}, {"peer": "  "},
                        {"bytes_out": 2**64}):
            with self.subTest(**changes), self.assertRaises(ValueError):
                analyze_network([], [flow("a", **changes)])


if __name__ == "__main__":
    unittest.main()
