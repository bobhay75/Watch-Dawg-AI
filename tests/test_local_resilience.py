"""Synthetic observations and loopback only. Never contact an external service."""
from contextlib import closing
from datetime import datetime, timezone
import http.client
import io
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from sentinel import local_probes as probes, local_resilience as local
from sentinel.monitor_gate import COLLECTORS, digest

NOW = 1800000000
APP = dict(ip="127.0.0.1", port=8512, path="/health")
CONFIG = dict(app=APP, gateway=dict(ip="192.168.1.1", port=443),
              control_a=dict(ip="11.1.0.1", name="first.example"),
              control_b=dict(ip="12.1.0.1", name="second.invalid"),
              host=dict(ip="13.1.0.1", name="third.example", path="/"),
              source=dict(ip="14.1.0.1", name="fourth.example", path="/status"))
OK = dict(result="ok", tcp="ok")
DOWN = dict(result="timeout", tcp="timeout")
DNS = dict(result="dns", tcp="ok", dns="dns")

# Exercise the installed module's argument parsing in a new process for each
# simulated tick. There is no production switch accepting fixture observations.
HARNESS = """
import json,runpy,sys,time
from unittest.mock import patch
rows, at = json.loads(sys.stdin.read())
time.time = lambda: at
def sample(role,spec):
    if rows.get(role) == "power_cut":
        import os
        os._exit(71)
    return rows[role]
with patch('sentinel.local_resilience.probe', side_effect=sample):
    runpy.run_module('scripts.recovery_watch',run_name='__main__')
"""


class LocalTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.write("approved.json", CONFIG)

    def write(self, name, doc):
        path = self.home / name
        path.touch(mode=0o600)
        path.write_text(json.dumps(doc))

    def run_cli(self, at, code=2, **changes):
        rows = dict.fromkeys(probes.ROLES, OK)
        rows.update(changes)
        proc = subprocess.run([sys.executable, "-B", "-c", HARNESS, "local", "--home", self.home],
                              input=json.dumps([rows, at]), capture_output=True, timeout=10, text=True)
        self.assertEqual(proc.returncode, code, proc.stderr)
        if code == 2:
            output = json.loads(proc.stdout)
            self.assertFalse(output["public_release_approved"] or output["all_clear"])
            self.assertEqual(output["coverage"], "incomplete")
            self.assertEqual(output["cloud_actions"], "unavailable")
            self.assertNotIn("example", proc.stdout)
            return output

    def last(self):
        with closing(local.connect(self.home)) as db:
            return local.latest(db)

    def test_fault_matrix_through_module(self):
        at = NOW
        for failure, hint in [
            (dict(app=dict(result="refused")), "local_app_endpoint"),
            (dict(control_a=DNS, control_b=DNS), "resolver_suspected"),
            (dict.fromkeys(("gateway", "control_a", "control_b", "source", "host"), DOWN),
             "lan_or_gateway_suspected"),
            (dict.fromkeys(("control_a", "control_b", "source", "host"), DOWN),
             "wan_or_shared_path_suspected"),
            (dict(host=DOWN), "host_or_destination_path"),
            (dict(control_a=DOWN), "control_paths_disagree"),
            (dict(source=dict(result="authorization")), "source_authorization"),
            (dict(source=dict(result="http_error")), "source_http_error"),
            (dict(control_a=DOWN, control_b=DOWN), None),
        ]:
            result = self.run_cli(at, **failure)
            if hint:
                self.assertIn(hint, result["hints"])
            else:
                self.assertEqual(result["status"], "unknown")
            at += 3700

    def test_crash_restart_backoff_and_exactly_one_reconciliation(self):
        first = self.run_cli(NOW, source=DOWN)
        token = self.last()["pending"]["source"]["id"]
        self.assertEqual(first, self.run_cli(NOW + 1))
        second = self.run_cli(NOW + 300, source=DOWN)
        self.assertEqual(second["waiting"]["source"], NOW + 900)
        self.assertEqual(second["next_check"], NOW + 600)
        self.run_cli(NOW + 600, app=OK, source="power_cut")
        self.assertNotIn("source", self.last()["observations"])
        self.assertEqual(self.last()["observations"]["app"], OK)
        self.run_cli(NOW + 900, code=71, host="power_cut")
        self.assertEqual(self.last()["pending"]["source"]["id"], token)
        self.assertEqual(self.run_cli(NOW + 900)["status"], "revalidating")
        self.assertEqual(self.run_cli(NOW + 1200)["queued"], 0)
        self.assertEqual(self.last()["revalidated"], [token])
        self.run_cli(NOW + 1201)
        self.run_cli(NOW + 1500)
        with closing(local.connect(self.home)) as db:
            rows = db.execute("SELECT body FROM history").fetchall()
        self.assertEqual(sum(json.loads(r[0])["revalidated"].count(token) for r in rows), 1)

    def test_rollback_scope_and_tampering(self):
        self.run_cli(NOW, source=DOWN)
        self.run_cli(NOW-1, code=1)
        self.write("approved.json", {})
        self.run_cli(NOW+300, code=1)
        self.write("approved.json", CONFIG)
        with closing(local.connect(self.home)) as db, db:
            db.execute("UPDATE history SET checksum='bad'")
        self.run_cli(NOW+300, code=1)

    def test_cache_stale_invalid_future_and_missing(self):
        self.assertEqual(self.run_cli(NOW)["cache"]["label"], "missing")
        doc = dict(run=dict.fromkeys(("sha","run_id","run_attempt","ref"), "local"),
                   at=datetime.fromtimestamp(NOW, timezone.utc).isoformat(), mode="live", kind="health",
                   checks={k: dict(state="partial", gaps=["missing"], sha256=digest(k)) for k in COLLECTORS})
        self.write("decision.json", doc)
        self.write("results.json", dict(run=doc["run"], receipt_sha256=digest(doc)))
        self.assertEqual(local.cached(self.home, datetime.fromtimestamp(NOW-1, timezone.utc))["label"], "invalid")
        current = self.run_cli(NOW+300)["cache"]
        self.assertEqual(current["label"], "recent_cache")
        self.assertFalse(current["current_evidence"])
        self.assertEqual(current["gap_counts"]["regional"], 1)
        self.assertEqual(self.run_cli(NOW+1000, host=DOWN)["cache"]["label"], "stale_cache")
        doc["mode"] = "fixture"
        self.write("decision.json", doc)
        self.write("results.json", dict(run=doc["run"], receipt_sha256=digest(doc)))
        self.assertEqual(self.run_cli(NOW+1300)["cache"]["label"], "invalid")

    def test_no_approved_targets_and_expired_status(self):
        self.write("approved.json", {})
        with patch.object(local, "probe", side_effect=AssertionError):
            self.assertEqual(local.tick(self.home, lambda: NOW)["status"], "unknown")
        result = subprocess.run([sys.executable, "-B", "-m", "scripts.recovery_watch", "local",
                                 "--home", self.home, "--status"], capture_output=True, timeout=6)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(json.loads(result.stdout)["status"], "unknown")

    def test_storage_bound_and_overdue(self):
        with patch.object(local, "LIMIT", 3), patch.object(local, "probe", return_value=OK):
            for n in range(9):
                local.tick(self.home, lambda: NOW + n*300)
        with closing(local.connect(self.home)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history").fetchone()[0], 3)
        self.assertEqual(local.view(self.home, lambda: NOW+2700)["status"], "unknown")

    def test_endpoint_constraints(self):
        for config in [dict(source=dict(CONFIG["source"], ip="169.254.169.254")),
                       dict(source=dict(CONFIG["source"], path="/?secret")),
                       dict(host=dict(CONFIG["host"], name="a.b\r\n")),
                       dict(control_a=CONFIG["control_a"], control_b=CONFIG["control_a"]),
                       dict(app=dict(APP, ip="0.0.0.0")), dict(gateway=dict(ip="8.8.8.8",port=80)),
                       dict(extra=APP)]:
            with self.assertRaises(ValueError):
                probes.configure(config)
        (self.home / "approved.json").chmod(0o644)
        self.run_cli(NOW, code=1)

    def test_response_and_deadline(self):
        for code, result in [(401,"authorization"), (403,"authorization"), (503,"http_error"),
                             (302,"redirect"), (429,"rate_limited"), (204,"ok")]:
            with patch("socket.create_connection") as conn:
                conn.return_value.makefile.return_value = io.BytesIO(f"HTTP/1.1 {code} Test\r\n".encode())
                self.assertEqual(probes.sample("app", APP)["result"], result)
                self.assertTrue(conn.return_value.sendall.call_args.args[0].startswith(b"HEAD /health "))
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("worker",5)):
            self.assertEqual(probes.probe("app", APP)["result"], "timeout")

    def test_resolver_failure_and_address_change_never_send_tls(self):
        with patch("socket.create_connection"), patch("ssl.create_default_context") as tls:
            with patch("socket.getaddrinfo", side_effect=socket.gaierror()):
                self.assertEqual(probes.sample("control_a", CONFIG["control_a"]), DNS)
            with patch("socket.getaddrinfo", return_value=[(0,0,0,"",("127.0.0.1",443))]):
                self.assertEqual(probes.sample("control_a", CONFIG["control_a"])["result"], "pin_changed")
            tls.assert_not_called()

    def test_real_module_and_worker_with_loopback_only(self):
        with local.dashboard(self.home, 0) as server:
            # The read-only status endpoint intentionally has no HEAD operation.
            self.write("approved.json", dict(app=dict(APP, port=server.server_port, path="/")))
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                proc = subprocess.run([sys.executable, "-B", "-m", "scripts.recovery_watch",
                                       "local", "--home", self.home], capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertEqual(self.last()["observations"]["app"]["result"], "http_error")
                self.assertEqual(json.loads(proc.stdout)["queued"], 1)
            finally:
                server.shutdown()
                thread.join(2)

    def test_revalidation_resets_after_flap(self):
        self.run_cli(NOW, host=DOWN)
        self.run_cli(NOW+300)
        self.run_cli(NOW+600, host=DOWN)
        self.assertEqual(self.run_cli(NOW+900)["queued"], 1)
        self.assertEqual(self.run_cli(NOW+1200)["queued"], 0)

    def test_scheduler_power_restart_no_double_tick(self):
        self.write("approved.json", {})
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        for _ in range(2):
            proc = subprocess.Popen([sys.executable, "-B", "-m", "scripts.recovery_watch",
                                     "local", "--home", self.home, "--serve", str(port)])
            try:
                for attempt in range(50):
                    self.assertIsNone(proc.poll())
                    try:
                        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as conn:
                            conn.request("GET", "/status.json")
                            response = conn.getresponse()
                            self.assertEqual(response.status, 200)
                            view = json.loads(response.read())
                            if view["last_check"]:
                                break
                    except OSError:
                        pass
                    time.sleep(.1)
                else:
                    self.fail("scheduler did not commit a cycle")
                self.assertEqual(view["status"], "unknown")
                self.assertFalse(view["all_clear"])
            finally:
                proc.terminate()
                proc.wait(timeout=5)
        with closing(local.connect(self.home)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM history").fetchone()[0], 1)

    def test_loopback_dashboard(self):
        with local.dashboard(self.home, 0) as server:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with closing(http.client.HTTPConnection(*server.server_address, timeout=2)) as browser:
                    browser.request("GET", "/")
                    response = browser.getresponse()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.getheader("Cache-Control"), "no-store")
                    page = response.read()
                    self.assertIn(b"Coverage incomplete", page)
                    self.assertNotIn(b"example", page)
                    self.assertNotIn(b"192.168.", page)
                for host, code in [(f"127.0.0.1:{server.server_port}", 200), ("other.invalid", 404)]:
                    with closing(http.client.HTTPConnection(*server.server_address, timeout=2)) as client:
                        client.request("GET", "/status.json", headers={"Host":host})
                        response = client.getresponse()
                        self.assertEqual(response.status, code)
                        if code == 200:
                            doc = json.loads(response.read())
                            self.assertEqual(doc["status"], "unknown")
                            self.assertNotIn("observations", doc)
            finally:
                server.shutdown()
                thread.join(2)
