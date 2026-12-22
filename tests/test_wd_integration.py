"""Local CLI and native Watch-Dawg Sentinel integration."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from sentinel.core import SentinelEngine, StateStore
from sentinel.defense_watch import DefenseCaseWatchPack
from watch_dawg_defense.__main__ import main

SAMPLE = Path(__file__).resolve().parents[1] / "fixtures" / "defense" / "case.json"


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        t = TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.case = self.root / "case.json"
        self.case.write_bytes(SAMPLE.read_bytes())
        self.report = self.root / "report.json"
        self.state = self.root / "state.json"
        self.control = SentinelEngine(StateStore(self.state), [DefenseCaseWatchPack(self.root)])
        self.target = dict(id="check-local", kind="defense_case", path=self.case.name,
                           authorization={"mode": "owner"})

    def call(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(a) for a in args])
        self.assertEqual(code, expected, err.getvalue())
        self.assertNotIn(str(self.root), err.getvalue())
        return json.loads(out.getvalue()) if not code else {}

    def test_works_without_connections_and_reports_full_case(self):
        with patch("socket.socket", side_effect=AssertionError("offline only")):
            r = self.call("analyze", self.case, "--output", self.report)
            proof = self.call("verify", self.case, self.report, "--receipt", r["receipt_sha256"])
        self.assertTrue(proof["external_pin_checked"])
        self.assertEqual((r["verdict"], r["links"], r["events"]), ("review", 2, 6))
        flags = {x["rule"] for x in json.loads(self.report.read_bytes())["findings"]}
        self.assertTrue({"known_advisory", "unauthorized_success", "file_changed",
                         "failures_then_success", "net_ml_novelty"} <= flags)

    def test_cannot_overwrite_and_detects_tamper(self):
        self.call("analyze", self.case, "--output", self.report)
        self.report.write_text("{}")
        self.call("analyze", self.case, "--output", self.report, expected=2)
        self.assertEqual(self.report.read_text(), "{}")
        self.call("verify", self.case, self.report, expected=2)

    def test_log_import_keeps_source_hash_and_excludes_secrets(self):
        source = self.root / "sample.log"
        source.write_text("2026-12-20T12:31:00Z demo sshd[1]: Accepted publickey "
                          "for bob from 192.0.2.2 port 6221 ssh2: OMIT-KEY\n")
        self.call("import-log", self.case, source, "--host", "studio",
                  "--format", "openssh", "--output", self.report)
        doc = json.loads(self.report.read_bytes())
        self.assertEqual(doc["events"][-1]["source"], doc["sources"][0]["source_sha256"])
        self.assertNotIn("OMIT-KEY", self.report.read_text())
        self.call("import-log", self.report, source, "--host", "studio",
                  "--format", "openssh", "--output", self.root / "dup", expected=2)

    def test_untouched_alerts_stay_active_without_notification(self):
        first = self.control.run([self.target])
        second = self.control.run([self.target])
        self.assertTrue(first["notify"])
        self.assertFalse(second["notify"])
        self.assertEqual(second["results"][0]["verdict"], "REVIEW")
        self.assertGreater(len(second["results"][0]["current_findings"]), 0)
        self.assertNotIn("visitor", str(first) + self.state.read_text())
        self.assertNotIn("192.0.2.", str(first) + self.state.read_text())

    def test_changed_group_renotifies(self):
        self.control.run([self.target])
        data = json.loads(self.case.read_bytes())
        data["events"][2]["id"] = "different-login"
        self.case.write_text(json.dumps(data))
        updated = self.control.run([self.target])
        self.assertTrue(updated["notify"])
        self.assertEqual(updated["resolved_count"], 0)

    def test_corruption_or_gap_cannot_clear_existing_alerts(self):
        first = self.control.run([self.target])["results"][0]
        active = {i["code"] for i in first["current_findings"]}
        for raw, resolved in ((b"invalid", []),
                              (b'{"as_of":"2026-12-22","events":[]}', ["PACK_EXECUTION_FAILED"])):
            self.case.write_bytes(raw)
            result = self.control.run([self.target])["results"][0]
            # Reading recovered, but the entire previous incident set must stay open.
            self.assertEqual([i["code"] for i in result["resolved"]], resolved)
            self.assertLessEqual(active, {i["code"] for i in result["current_findings"]})

    def test_local_owner_only(self):
        for mode in ["contract", "public", "", None]:
            with patch.object(DefenseCaseWatchPack, "observe", side_effect=AssertionError) as observe:
                result = self.control.run([{**self.target, "authorization": {"mode": mode}}])
                self.assertIn("AUTHORIZATION_", str(result))
                observe.assert_not_called()

    def test_refuses_traversal_and_links(self):
        for name in ("../case.json", "/tmp/example.json", "sub/case.json"):
            result = self.control.run([{**self.target, "path": name}])
            self.assertIn("PACK_EXECUTION_FAILED", str(result))
        self.case.unlink()
        self.case.symlink_to(SAMPLE)
        self.assertIn("PACK_EXECUTION_FAILED", str(self.control.run([self.target])))

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_guard_repairs_only_pinned_replayed_report(self):
        r = self.call("analyze", self.case, "--output", self.report)
        before = self.report.read_bytes()
        self.report.chmod(0o644)
        self.call("guard", self.case, self.report, "--receipt", "a"*64, expected=2)
        self.assertEqual(self.report.stat().st_mode & 0o777, 0o644)
        for changed in (True, False):
            out = self.call("guard", self.case, self.report, "--receipt", r["receipt_sha256"])
            self.assertEqual(out["changed"], changed)
            self.assertTrue(out["verified"])
            self.assertEqual(self.report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.report.read_bytes(), before)

    @unittest.skipUnless(os.name == "posix", "POSIX file modes")
    def test_guard_drift_after_receipt_validation(self):
        r = self.call("analyze", self.case, "--output", self.report)
        self.report.chmod(0o644)
        with patch("watch_dawg_defense.__main__.secure_report",
                   return_value={"content_sha256": "a" * 64}) as mocked:
            self.call("guard", self.case, self.report, "--receipt", r["receipt_sha256"], expected=2)
            self.assertEqual(mocked.call_count, 1)
        self.assertEqual(self.report.stat().st_mode & 0o777, 0o644)

    def test_omitted_asset_is_not_a_fix_even_during_clean_login_activity(self):
        doc = json.loads(self.case.read_bytes())
        self.control.run([self.target])
        doc["events"] = [dict(doc["events"][2], actor="owner")]
        doc["inventory"] = []
        self.case.write_text(json.dumps(doc))
        for _ in range(2):
            result = self.control.run([self.target])
            self.assertIn("DEFENSE_FILE_CHANGED", str(result))
            self.assertEqual(result["resolved_count"], 0)
        state = json.loads(self.state.read_bytes())["targets"][self.target["id"]]
        missing = state["observation"]["facts"]["rules"]["file_changed"]
        target = dict(self.target, reviewed_absent={"file_changed": missing["evidence_hash"]})
        result = self.control.run([target])
        self.assertEqual(result["resolved_count"], 1)
        self.assertEqual(result["results"][0]["resolved"][0]["code"], "DEFENSE_FILE_CHANGED")

    def test_same_event_id_changed_digest_alerts_again(self):
        doc = json.loads(self.case.read_bytes())
        self.control.run([self.target])
        next(e for e in doc["events"] if e["kind"] == "file")["sha256"] = "f" * 64
        self.case.write_text(json.dumps(doc))
        result = self.control.run([self.target])
        self.assertIn("DEFENSE_CHANGE_FILE_CHANGED", str(result["results"][0]["new_alerts"]))
        self.assertEqual(result["new_alert_count"], 1)
