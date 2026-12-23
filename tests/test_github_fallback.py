"""Fully mocked, no CLI invocation, remote changes or network traffic."""
import json
import os
import subprocess
import unittest
from datetime import datetime, timezone
from unittest.mock import patch, Mock

from fraud_sentinel import github_fallback as g


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        def patched(p):
            self.addCleanup(p.stop)
            return p.start()
        patched(patch.dict(os.environ, {}, clear=True))
        self.cli = patched(patch.object(g.subprocess, "run"))
        patched(patch.object(g.time, "sleep"))
        self.now = datetime(2026, 12, 23, 20, 41, tzinfo=timezone.utc)
        clock = patched(patch.object(g, "datetime"))
        clock.now.side_effect = lambda zone: self.now.astimezone(zone)
        clock.fromisoformat.side_effect = datetime.fromisoformat
        self.sha = "a" * 40
        self.ref = dict(ref=f"refs/heads/{g.BRANCH}", object=dict(type="commit", sha=self.sha))
        self.head = self.sha
        self.old = dict(repository=dict(full_name=g.REPO), head_repository=dict(full_name=g.REPO),
                        id=42, head_sha=self.sha, head_branch=g.BRANCH, event="push",
                        path=g.WORKFLOW, status="completed", run_attempt=2)
        self.new = dict(self.old, run_attempt=3, conclusion="success")
        self.job = dict(id=456, name="live", run_id=42, head_sha=self.sha, run_attempt=3,
                        status="completed", conclusion="success")
        self.body = dict(run_id="42", attempt="3", collected_at=self.now.isoformat(),
                         start="2026-12-01", end="2026-12-23", source=g.SOURCE,
                         source_failures=0, rows=[{"actions": 6}])
        self.multiplicity = 1
        self.cli.side_effect = self.respond

    def respond(self, args, **kwargs):
        if args[0] == "git":
            return Mock(returncode=0, stdout=self.head)
        self.assertEqual(args[:4], ["gh", "api", "--hostname", "github.com"])
        self.assertTrue(args[-1].startswith("repos/" + g.REPO + "/"))
        if args[5] == "POST":
            self.assertTrue(args[-1].endswith("/actions/runs/42/rerun"))
            return Mock(returncode=0, stdout="")
        endpoint = args[-1].split(g.REPO + "/")[1]
        if endpoint == "actions/jobs/456/logs":
            marker = "2026-12-23T20:41:00.000Z FRAUDWATCH_RESULT " + json.dumps(self.body) + "\n"
            return Mock(returncode=0, stdout='echo "FRAUDWATCH_RESULT ..."\n' + marker*self.multiplicity)
        data = {f"git/ref/heads/{g.BRANCH}": self.ref,
                f"actions/workflows/fraud-watch-live.yml/runs?branch={g.BRANCH}&event=push&per_page=1":
                    {"workflow_runs": [self.old]},
                "actions/runs/42": self.new,
                "actions/runs/42/attempts/3/jobs": dict(total_count=1, jobs=[self.job])}
        return Mock(returncode=0, stdout=json.dumps(data[endpoint]))

    def fetch(self):
        return g.fetch_fresh("2026-12-01", "2026-12-23")

    def test_success(self):
        self.assertEqual(self.fetch(), self.body)
        self.assertEqual(sum("POST" in c.args[0] for c in self.cli.call_args_list), 1)

    def test_no_ci_or_wrong_dates(self):
        with self.assertRaises(RuntimeError):
            g.fetch_fresh("2026-12-01", "2026-12-22")
        os.environ["GITHUB_ACTIONS"] = "true"
        with self.assertRaises(RuntimeError):
            self.fetch()
        self.cli.assert_not_called()

    def test_unsafe_targets_no_post(self):
        for key, value in dict(status="queued", head_branch="main", head_sha="b"*40,
                               event="schedule", path="different", repository={"full_name":"fork"},
                               head_repository={"full_name":"fork"}).items():
            with patch.dict(self.old, {key:value}), self.assertRaises(RuntimeError):
                self.fetch()
        self.head = "b"*40
        with self.assertRaises(RuntimeError):
            self.fetch()
        self.assertFalse(any("POST" in c.args[0] for c in self.cli.call_args_list))

    def test_evidence_rejected(self):
        for target, updates in [(self.new, dict(run_attempt=4, conclusion="failure")),
                                (self.job, dict(run_id=3, run_attempt=1, name="other", conclusion="failure")),
                                (self.body, dict(start="2026-11-30", end="2026-12-22", run_id="11",
                                    attempt="2", collected_at="2026-12-23T19:41:00+00:00",
                                    source="elsewhere", rows=[], source_failures=1))]:
            for key, value in updates.items():
                with self.subTest(field=key), patch.dict(target, {key:value}), self.assertRaises(RuntimeError):
                    self.fetch()

    def test_markers(self):
        for self.multiplicity in [0, 2]:
            with self.assertRaises(RuntimeError):
                self.fetch()

    def test_timeout(self):
        with patch.object(g.time, "monotonic", side_effect=[0, 181]), self.assertRaises(RuntimeError):
            self.fetch()

    def test_cli_failure(self):
        self.cli.side_effect = subprocess.TimeoutExpired("secret", 15)
        with self.assertRaises(RuntimeError) as ctx:
            self.fetch()
        self.assertNotIn("secret", str(ctx.exception))
