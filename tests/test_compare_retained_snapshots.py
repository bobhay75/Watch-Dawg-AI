import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("compare_retained_snapshots", Path(__file__).parents[1] / "scripts" / "compare_retained_snapshots.py")
snapshots = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(snapshots)
RUN = "123456789"
COMMIT = "a" * 40


def power(stamp, *, coverage=0.8, count=100, source="Power Out Map (nonofficial aggregated utility reports; floor)"):
    return {"schema": "watch-dawg-public-feed-report-v1", "region": "MO", "collected_at_utc": stamp,
            "verification": {"feed_checks": {"power": {"status": "response_validated"}}},
            "source_failures": {}, "aggregate_readings": {"power": {"state": "MO", "source": source,
                "source_url": "https://poweroutmap.com/api/v1/outages/states/MO", "coverage": coverage,
                "coverage_status": "reported" if coverage is not None else "unknown", "customers_out": count,
                "share_out": count / 1_000_000, "observed_at_utc": stamp}}}


def prosper():
    return {"schema": "prosper-public-opportunity-evidence-v1", "collected_at_utc": "2026-12-16T07:00:00Z",
            "sources": [{"id": "job-1", "semantic_signature": "b" * 64}]}


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.prior = self.root / "prior"
        self.prior.mkdir()
        self.current = self.root / "current.json"
        self.baseline = self.root / "baseline.json"
        self.current.write_text(json.dumps(power("2026-12-17T07:00:00Z", count=150)))

    def tearDown(self):
        self.temp.cleanup()

    def setup_artifact(self, prior_power=None, *, run=RUN, commit=COMMIT, legacy=False):
        docs = {"watch-dawg.json": prior_power or power("2026-12-16T07:00:00Z"), "prosper.json": prosper()}
        files = {}
        for name, doc in docs.items():
            raw = json.dumps(doc).encode()
            (self.prior / name).write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            files[name] = {"sha256": digest, "bytes": len(raw)} if legacy else {
                "original_sha256": "f" * 64, "retained_sha256": digest, "retained_bytes": len(raw)}
        files["noaa"] = {"count": 1, "receipts": [{"sha256": "c" * 64, "bytes": 10}]}
        (self.prior / "manifest.json").write_text(json.dumps({"run_id": run, "commit": commit,
            "generated_at": "2026-12-16T07:01:00Z", "actual_process_exit_codes": {"watch-dawg": 0}, "files": files}))

    def run_compare(self):
        return snapshots.compare(self.prior, RUN, COMMIT, self.current, self.baseline)

    def test_verified_pair_and_prosper_copy(self):
        self.setup_artifact()
        result = self.run_compare()
        self.assertEqual(result["prior_manifest"]["status"], "verified")
        self.assertEqual(result["prior_manifest"]["files"]["noaa"]["status"], "original_receipts_not_retained")
        self.assertEqual(result["power_comparison"]["status"], "two_comparable_snapshots")
        self.assertEqual(result["power_comparison"]["customers_out_delta"], 50)
        self.assertIn("not a historical trend", result["power_comparison"]["limits"])
        self.assertEqual(result["prosper_baseline"]["status"], "hash_verified_and_copied")
        self.assertEqual(self.baseline.read_bytes(), (self.prior / "prosper.json").read_bytes())

    def test_tampered_retained_receipt_disallows_all_baselines(self):
        self.setup_artifact()
        (self.prior / "prosper.json").write_text("{}")
        result = self.run_compare()
        self.assertEqual(result["prior_manifest"]["status"], "incomplete_or_invalid")
        self.assertEqual(result["power_comparison"]["status"], "unavailable_or_not_comparable")
        self.assertFalse(self.baseline.exists())

    def test_exact_run_and_commit_are_required(self):
        self.setup_artifact(run="123456788")
        result = self.run_compare()
        self.assertEqual(result["prior_manifest"]["status"], "unavailable_or_invalid")
        self.assertFalse(self.baseline.exists())

    def test_original_only_hashes_are_not_retained_verification(self):
        self.setup_artifact(legacy=True)
        result = self.run_compare()
        self.assertEqual(result["prior_manifest"]["files"]["watch-dawg.json"]["status"], "no_retained_hash")
        self.assertFalse(self.baseline.exists())

    def test_coverage_changed_or_unknown_prevents_comparison(self):
        self.setup_artifact(power("2026-12-16T07:00:00Z", coverage=0.7))
        result = self.run_compare()
        self.assertIn("coverage changed", result["power_comparison"]["reason"])
        self.assertTrue(self.baseline.is_file())

    def test_unknown_coverage_no_comparison(self):
        self.setup_artifact(power("2026-12-16T07:00:00Z", coverage=None))
        result = self.run_compare()
        self.assertIn("coverage not reported", result["power_comparison"]["reason"])

    def test_same_observation_timestamp_not_comparable(self):
        self.setup_artifact(power("2026-12-17T07:00:00Z"))
        result = self.run_compare()
        self.assertIn("distinct prior/current", result["power_comparison"]["reason"])


if __name__ == "__main__":
    unittest.main()
