import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from scripts import retained_attempt as previous


class AttemptTests(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.item = {"name": "sentinel-aggregate-evidence-123-50", "id": 9,
                     "created_at": "2026-12-23T19:16:26Z", "expired": False,
                     "workflow_run": {"head_branch": previous.BRANCH, "id": 123,
                                      "head_sha": self.sha, "repository_id": 5, "head_repository_id": 5}}
        self.info = {"path": previous.WORKFLOW, "id": 123, "head_branch": previous.BRANCH,
                     "head_sha": self.sha, "event": "push", "conclusion": "startup_failure"}
        self.job = {"run_id": 123, "head_sha": self.sha, "run_attempt": 50,
                    "name": "evidence", "status": "completed", "conclusion": "success"}
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dest = Path(self.temp.name) / "prior"

    def get(self, path):
        if path == "actions/runs/123":
            return self.info
        self.assertEqual(path, "actions/runs/123/attempts/50/jobs")
        return {"total_count": 1, "jobs": [self.job]}

    def select(self, run=124, attempt=1):
        return previous.choose([self.item], 5, run, attempt, self.get)

    def test_capped_summary_can_have_completed_prior_job(self):
        self.assertEqual(self.select(), (self.item, 123, 50, self.sha))

    def test_current_and_future_attempts_are_excluded(self):
        self.assertIsNone(self.select(123, 50))
        self.assertIsNone(self.select(123, 49))
        self.assertIsNotNone(self.select(123, 51))

    def test_missing_or_failed_job_is_not_a_baseline(self):
        for key, value in (("conclusion", "failure"), ("status", "queued"), ("run_attempt", 49),
                           ("head_sha", "b" * 40), ("name", "other")):
            with patch.dict(self.job, {key: value}):
                self.assertIsNone(self.select())
        with patch.dict(self.info, {"path": "other.yml"}):
            self.assertIsNone(self.select())

    def test_rerun_storm_does_not_hide_a_distinct_successful_run(self):
        items = [dict(self.item, name=f"sentinel-aggregate-evidence-124-{n}",
                      workflow_run=dict(self.item["workflow_run"], id=124),
                      created_at=f"2026-12-24T{n:02d}:00:00Z") for n in range(1, 16)]
        calls = []

        def get(path):
            calls.append(path)
            if path == "actions/runs/124":
                return dict(self.info, id=124)
            if path.startswith("actions/runs/124/"):
                attempt = int(path.split("/")[-2])
                job = dict(self.job, run_id=124, run_attempt=attempt, conclusion="failure")
                return {"total_count": 1, "jobs": [job]}
            return self.get(path)

        selected = previous.choose(items + [self.item], 5, 124, 16, get)
        self.assertEqual(selected, (self.item, 123, 50, self.sha))
        self.assertEqual(calls.count("actions/runs/124"), 1)
        self.assertLessEqual(len(calls), 16)
        calls.clear()
        with patch.dict(self.job, conclusion="failure"):
            self.assertIsNone(previous.choose(items + [self.item], 5, 124, 16, get))
        self.assertLessEqual(len(calls), 16)

    def test_expired_or_fork_receipt_rejected(self):
        with patch.dict(self.item, {"expired": True}):
            self.assertIsNone(self.select())
        for key, value in (("head_repository_id", 7), ("head_branch", "main"), ("id", 100)):
            with patch.dict(self.item["workflow_run"], {key: value}):
                self.assertIsNone(self.select())

    def make_zip(self, attempt=50, extra=None, learning_exit=None):
        buffer = io.BytesIO()
        files = {}
        with zipfile.ZipFile(buffer, "w") as archive:
            for name in ("watch-dawg.json", "prosper.json"):
                archive.writestr(name, b"{}")
                files[name] = {"retained_sha256": hashlib.sha256(b"{}").hexdigest(), "retained_bytes": 2}
            if learning_exit is not None:
                archive.writestr("defense-learning.json", b"{}")
                files["defense-learning.json"] = dict(files["prosper.json"])
            archive.writestr("manifest.json", json.dumps({"actual_process_exit_codes": {"defense-learning": learning_exit},
                             "run_attempt": attempt, "run_id": "123",
                             "commit": self.sha, "files": files, "generated_at": self.item["created_at"]}))
            if extra:
                archive.writestr(extra, b"{}")
        raw = buffer.getvalue()
        self.item.update(size_in_bytes=len(raw), digest="sha256:" + hashlib.sha256(raw).hexdigest())
        return raw

    def test_hash_verified_download(self):
        previous.extract(self.make_zip(), self.dest, self.select())
        self.assertTrue((self.dest / "prosper.json").exists())

    def test_pass_only_verified_learning_from_successful_step(self):
        self.assertEqual(previous.extract(self.make_zip(learning_exit=0), self.dest, self.select()), b"{}")

    def test_failed_learning_never_propagated(self):
        self.assertIsNone(previous.extract(self.make_zip(learning_exit=1), self.dest, self.select()))

    def test_unsigned_learning_never_propagated(self):
        self.assertIsNone(previous.extract(self.make_zip(extra="defense-learning.json"), self.dest, self.select()))

    def test_wrong_archive_fails_before_extraction(self):
        data = self.make_zip()
        with self.assertRaisesRegex(ValueError, "digest"):
            previous.extract(b"x" + data[1:], self.dest, self.select())
        self.assertFalse(self.dest.exists())

    def test_wrong_attempt_rejected(self):
        with self.assertRaisesRegex(ValueError, "attempt"):
            previous.extract(self.make_zip(49), self.dest, self.select())

    def test_reject_nested_paths(self):
        with self.assertRaisesRegex(ValueError, "invalid retained"):
            previous.extract(self.make_zip(extra="../outside.json"), self.dest, self.select())
        self.assertFalse((self.dest.parent / "outside.json").exists())

    def test_no_baseline_keeps_coverage_incomplete(self):
        root = self.dest.parent
        (root / "evidence").mkdir()
        with patch.dict(os.environ, RUNNER_TEMP=str(root), GITHUB_REPOSITORY_ID="5",
                        GITHUB_RUN_ID="124", GITHUB_RUN_ATTEMPT="1"), patch.object(
                            previous, "github", return_value=b'{"artifacts":[]}'):
            previous.main()
        result = json.loads((root / "evidence" / "snapshot-comparison.json").read_bytes())
        self.assertEqual(result["status"], "coverage_incomplete")
        self.assertFalse((root / "verified-prosper-baseline.json").exists())
