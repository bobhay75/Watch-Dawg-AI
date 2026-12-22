import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from investigation.benchmark import CHECKS, score


def study(count=20):
    # Fabricated attestations exercise both branches of the decision logic.
    plan = {
        "service": "fixture", "baseline_config": "A", "watch_dawg_config": "B",
        "synthetic": False, "min_gain": 0.1, "max_false_per_100": 1,
        "max_miss_rate": {"high": 0.02}, "max_mean_minutes": 3, "rounds": [],
    }
    results, labels = {}, {}
    review = {"checks": dict.fromkeys(CHECKS, True), "review_sha256": "9" * 64,
              "reproduced": {}, "withheld": {}}
    for index in (1, 2):
        group = {}
        plan["rounds"].append(group)
        for i, label in enumerate(["benign", "ambiguous"] + ["high"] * count):
            key = f"{index}-{i}"
            group[key] = "paired"
            labels[key] = label
            packet = hashlib.sha256(key.encode()).hexdigest()
            results[key] = {"watch_dawg": "refuted", "baseline": "refuted",
                            "watch_dawg_minutes": 2, "baseline_minutes": 1,
                            "packet_sha256": packet}
            if label == "high":
                results[key]["watch_dawg"] = "confirmed"
                review["reproduced"][key] = packet
                review["withheld"][key] = True
    return plan, results, labels, review


class BenchmarkTests(unittest.TestCase):
    def test_advisory_with_strong_gain_in_both_rounds(self):
        report = score(*study())
        self.assertEqual(report["decision"], "REVIEW_REQUIRED")
        self.assertGreater(report["rounds"][1]["paired"]["gain_lower_95"], 0.1)

    def test_counterfactual_and_access_attestations_required(self):
        plan, results, labels, review = study()
        del review["withheld"]["1-3"]
        review["reproduced"]["2-5"] = "f" * 64
        review["checks"]["authorized"] = 1  # truthy, not true
        plan["synthetic"] = True
        report = score(plan, results, labels, review)
        self.assertEqual(set(report["holds"]), {"essential_evidence_test", "synthetic",
                                               "unreproduced_confirmation", "authorized"})

    def test_all_paired_outcomes_and_extra_data(self):
        plan, rows, labels, review = study(5)
        plan["rounds"][0]["1-6"] = "extra_data"
        for key in ("1-3", "1-4"):
            rows[key]["watch_dawg"] = "unresolved"
            del review["reproduced"][key], review["withheld"][key]
        for key in ("1-2", "1-3"):
            rows[key]["baseline"] = "confirmed"
        report = score(plan, rows, labels, review)
        self.assertIn("round_1.miss_rate_high", report["holds"])
        self.assertIn("round_2.gain_inconclusive", report["holds"])
        paired = report["rounds"][0]["paired"]
        self.assertEqual(paired["incidents"], 4)
        for key in ("both", "watch_dawg_only", "baseline_only", "neither"):
            self.assertEqual(paired[key], 1)
        self.assertEqual(paired["watch_dawg"]["misses"]["high"]["rate"], 0.5)
        self.assertEqual(paired["watch_dawg"]["unresolved"], 2)
        self.assertEqual(report["rounds"][0]["extra_data"]["watch_dawg_only"], 1)

    def test_coverage_workload_and_false_alarms(self):
        plan, rows, labels, review = study()
        labels["1-2"] = "benign"
        labels["1-3"] = "ambiguous"
        labels["2-1"] = "benign"
        rows["2-1"]["watch_dawg_minutes"] = 100
        report = score(plan, rows, labels, review)
        self.assertEqual(report["rounds"][0]["paired"]["watch_dawg"]["false_per_100"], 50)
        self.assertEqual(set(report["holds"]), {"round_1.false_alarms", "round_2.workload",
                                               "confirmed_ambiguous_case", "round_2.missing_controls"})

    def test_zero_incidents_and_missing_repeat(self):
        plan, results, labels, review = study(0)
        plan["rounds"].pop()
        for key in ("2-0", "2-1"):
            del results[key], labels[key]
        report = score(plan, results, labels, review)
        self.assertIn("fresh_repeat_required", report["holds"])
        self.assertIn("round_1.gain_inconclusive", report["holds"])
        self.assertIsNone(report["rounds"][0]["paired"]["gain"])

    def test_invalid_measurements_and_case_reuse(self):
        for value in (float("nan"), -2, True, "1"):
            plan, rows, labels, review = study()
            rows["1-0"]["watch_dawg_minutes"] = value
            with self.assertRaises(ValueError):
                score(plan, rows, labels, review)
        plan, rows, labels, review = study()
        del labels["2-3"]
        with self.assertRaises(ValueError):
            score(plan, rows, labels, review)
        plan["rounds"][1]["1-2"] = "paired"
        with self.assertRaisesRegex(ValueError, "repeated case"):
            score(plan, rows, labels, review)

    def test_cli_detects_changed_plan_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = [Path(directory, str(i)) for i in range(4)]
            for path, data in zip(paths, study(2)):
                path.write_text(json.dumps(data))
            review = json.loads(paths[3].read_text())
            review["inputs_sha256"] = {
                k: hashlib.sha256(path.read_bytes()).hexdigest()
                for k, path in zip(("plan", "results", "labels"), paths)
            }
            paths[3].write_text(json.dumps(review))
            command = [sys.executable, "-m", "investigation.benchmark"]
            pin = subprocess.check_output([*command, "freeze", paths[0]], text=True).strip()
            run = [*command, "score", *paths, "--plan-sha256", pin]
            result = subprocess.run(run, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["inputs_sha256"]["plan"], pin)
            paths[2].write_text(paths[2].read_text() + " ")
            self.assertIn(b"review does not match", subprocess.run(run, capture_output=True).stderr)
            paths[2].write_text('{"a":1,"a":2}')
            self.assertIn(b"duplicate JSON key", subprocess.run(run, capture_output=True).stderr)
            paths[0].write_text(paths[0].read_text() + " ")
            self.assertIn(b"plan changed", subprocess.run(run, capture_output=True).stderr)
