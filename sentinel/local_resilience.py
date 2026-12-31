"""Private single-vantage recovery scheduler. No publishing or cloud execution."""
import argparse
from html import escape
from contextlib import closing
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import threading
import time

from .local_probes import ROLES, configure, probe
from .monitor_gate import EvidenceGate, canonical, digest, fresh

PERIOD = 300
LIMIT = 288
HOLD = dict(coverage="incomplete", public_release_approved=False, all_clear=False,
            cloud_actions="unavailable", model_actions="unavailable", scope="one_local_host")


def diagnose(rows):
    """Hints only. One machine cannot establish a regional or provider outage."""
    def result(key):
        return rows.get(key, {}).get("result", "unknown")

    hints = []
    if result("app") not in ("ok", "unknown"):
        hints.append("local_app_endpoint")
    controls = [rows.get(key, {}) for key in ("control_a", "control_b")]
    both = all(row.get("result") == "ok" for row in controls)
    any_path = any(rows.get(key, {}).get("tcp") == "ok" for key in ROLES[2:])
    failed = all(row.get("tcp") in ("transport", "timeout") for row in controls)
    if all(row.get("dns") == "dns" and row.get("tcp") == "ok" for row in controls):
        hints.append("resolver_suspected")
    if result("gateway") not in ("ok", "unknown"):
        hints.append("lan_or_gateway_suspected" if failed and not any_path
                     else "gateway_check_inconclusive")
    elif failed and not any_path and result("gateway") == "ok":
        hints.append("wan_or_shared_path_suspected")
    if all("result" in row for row in controls) and any(row.get("result") == "ok" for row in controls) and not both:
        hints.append("control_paths_disagree")
    for key in ("host", "source"):
        outcome = result(key)
        if outcome in ("authorization", "rate_limited", "http_error", "redirect", "tls"):
            hints.append(key + "_" + outcome)
        elif outcome in ("dns", "pin_changed"):
            hints.append(key + "_" + outcome)
        elif both and outcome in ("timeout", "transport", "refused"):
            hints.append(key + "_or_destination_path")
    if any(row.get("result") == "pin_changed" for row in controls):
        hints.append("control_pin_changed")
    if all(result(key) == "ok" for key in ROLES):
        return "scoped_endpoints_responded", []
    return ("degraded" if hints else "unknown"), hints


def private(path, folder=False):
    st = path.lstat()
    if (st.st_uid != os.geteuid() or st.st_mode & 0o077 or
            not (stat.S_ISDIR(st.st_mode) if folder else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)):
        raise ValueError("private path required")


def distinct(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate setting")
    return dict(pairs)


def read(path, limit):
    private(path)
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversize")
    return json.loads(data, object_pairs_hook=distinct)


def cached(root, now):
    """Re-evaluate a prior monitor_health_only projection at its own timestamp.
    A paired digest can detect a torn copy. It does not attest provenance.
    """
    try:
        report = read(root / "decision.json", 32768)
        metadata = read(root / "results.json", 32768)
        at = datetime.fromisoformat(report["at"])
        if at > now or metadata["run"] != report["run"]:
            raise ValueError("clock or run mismatch")
        gate = EvidenceGate(metadata["run"], metadata["receipt_sha256"], clock=lambda: at)
        view = json.loads(gate.render(report, "report"))
        return dict(label="recent_cache" if fresh(report["at"], now) else "stale_cache",
                    at=at.isoformat(), gap_counts={r["collector"]: len(r["gaps"]) for r in view["checks"]},
                    current_evidence=False)
    except FileNotFoundError:
        return dict(label="missing", current_evidence=False)
    except (PermissionError, OSError, ValueError, TypeError, KeyError, AttributeError,
            RecursionError, OverflowError):
        return dict(label="invalid", current_evidence=False)


def connect(root):
    private(root, True)
    path = root / "local.sqlite3"
    try:
        os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except FileExistsError:
        pass
    private(path)
    db = sqlite3.connect(path, timeout=2)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA max_page_count=2048")
    db.execute("CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, body BLOB, checksum TEXT)")
    return db


def latest(db):
    row = db.execute("SELECT body, checksum FROM history ORDER BY id DESC LIMIT 1").fetchone()
    if not row:
        return {}
    state = json.loads(row[0])
    if digest(state) != row[1]:
        raise ValueError("receipt changed")
    return state


def tick(root, clock=time.time):
    private(root, True)
    config = configure(read(root / "approved.json", 4096))
    with closing(connect(root)) as db, db:
        # Only repeatable reads occur between claim and commit. An interruption
        # rolls back the entire cycle, including any pending work transitions.
        db.execute("BEGIN IMMEDIATE")
        last = latest(db)
        now = int(clock())
        if now < last.get("at", 0):
            raise ValueError("clock moved backwards")
        if last and last["config"] != digest(config):
            raise ValueError("new endpoints need a separate private store")
        if now < last.get("due", 0):
            return last
        pending = last.get("pending", {})
        rows = {role: probe(role, spec) for role, spec in config.items()
                if pending.get(role, {}).get("retry", 0) <= now}
        state, hints = diagnose(rows)
        completed = []
        for role, row in rows.items():
            if row["result"] != "ok":
                pending.setdefault(role, dict(id=digest([digest(config), role, now]), since=now))
                job = pending[role]
                job["confirmations"] = 0
                job["failures"] = min(5, job.get("failures", 0) + 1)
                job["retry"] = now + min(3600, PERIOD * 2 ** (job["failures"] - 1))
                job["last_failure"] = row["result"]
            elif role in pending:
                pending[role].update(failures=0, retry=now + PERIOD)
                pending[role]["confirmations"] += 1
                if pending[role]["confirmations"] == 2:
                    completed.append(pending.pop(role)["id"])
        if pending and state == "scoped_endpoints_responded":
            state = "revalidating"
        at = int(clock())
        if not now <= at <= now + 60:
            raise ValueError("invalid check duration")
        report = dict(**HOLD, config=digest(config), at=at, due=at + PERIOD,
                      status=state, hints=hints, observations=rows, pending=pending,
                      revalidated=completed, cache=cached(root, datetime.fromtimestamp(at, timezone.utc)))
        db.execute("INSERT INTO history(body, checksum) VALUES (?,?)", (canonical(report), digest(report)))
        db.execute("DELETE FROM history WHERE id <= (SELECT max(id) FROM history) - ?", (LIMIT,))
        return report


def view(root, clock=time.time):
    with closing(connect(root)) as db:
        record = latest(db)
    now = int(clock())
    approved = configure(read(root / "approved.json", 4096))
    current = (bool(record) and record["config"] == digest(approved)
               and record["at"] <= now < record["due"])
    return dict(**HOLD, status=record["status"] if current else "unknown",
                last_check=record.get("at"), next_check=record.get("due"),
                hints=record["hints"] if current else [], queued=len(record.get("pending", {})),
                waiting={role: job["retry"] for role, job in record.get("pending", {}).items()
                         if role in ROLES and type(job["retry"]) is int},
                cache=cached(root, datetime.fromtimestamp(now, timezone.utc)))


def page(summary):
    def stamp(value):
        if value is None:
            return "No observation"
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    def label(key):
        return escape(key.replace("_", " "))

    hints = "".join(f"<li>{label(item)}</li>" for item in summary["hints"])
    waiting = "".join(f"<li>{label(role)} — retry after {stamp(at)}</li>"
                      for role, at in summary["waiting"].items())
    cache = summary["cache"]
    counts = "".join(f"<li>{label(role)} — {count} recorded gaps</li>"
                     for role, count in cache.get("gap_counts", {}).items())
    return f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="60"><title>Watch-Dawg local status</title>
<style>body{{background:#10262d;color:#edf6f3;font:1rem/1.55 system-ui;margin:5% auto;
max-width:44rem;padding:1rem}}h1,h2{{line-height:1.2}}h2{{color:#80e0ca}}
strong{{color:#ffd58b}}section{{border-top:1px solid #57767a;margin-top:1.3rem}}</style>
<main><small>WATCH-DAWG / LOCAL STATUS</small><h1>{label(summary['status']).capitalize()}</h1>
<strong>Coverage incomplete · No all-clear</strong>
<p>Last local check — {stamp(summary['last_check'])}<br>Next cycle — {stamp(summary['next_check'])}</p>
<section><h2>Observations from one machine</h2>
<ul>{hints or "<li>No specific cause established</li>"}</ul>
<p>These checks cannot establish a provider or regional outage.</p></section>
<section><h2>Pending checks · {summary['queued']}</h2><ul>{waiting}</ul>
<p>Cloud actions and model calls are unavailable.</p></section>
<section><h2>Saved monitor report · {label(cache['label'])}</h2>
<p>{escape(cache.get('at', 'No verified timestamp'))}</p>
<ul>{counts}</ul><p>Historical counts cannot confirm current conditions.</p></section>
</main></html>""".encode()


def dashboard(root, port):
    class Status(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(2)
            super().setup()

        def log_message(self, *args):
            pass

        def do_GET(self):
            expected = f"127.0.0.1:{self.server.server_port}"
            if self.path not in ("/", "/status.json") or self.headers.get_all("Host") != [expected]:
                self.send_error(404)
                return
            try:
                summary = view(root)
                body = page(summary) if self.path == "/" else canonical(summary)
            except ERRORS:
                self.send_error(503)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8" if self.path == "/" else "application/json")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

    return HTTPServer(("127.0.0.1", port), Status)


ERRORS = (OSError, ValueError, KeyError, TypeError, sqlite3.Error, RecursionError, OverflowError)


def cli(argv):
    parser = argparse.ArgumentParser(description="Local-only recovery checks")
    parser.add_argument("--home", required=True, type=Path)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--status", action="store_true")
    action.add_argument("--serve", type=int, metavar="PORT")
    args = parser.parse_args(argv)
    root = args.home
    try:
        if args.serve is not None:
            if not 1024 <= args.serve <= 65535:
                parser.error("unprivileged loopback port required")
            private(root, True)
            with dashboard(root, args.serve) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                try:
                    while True:
                        try:
                            tick(root)
                        except ERRORS:
                            print("Local check held. Inspect private configuration and storage.", file=sys.stderr)
                        time.sleep(30)
                finally:
                    server.shutdown()
        if not args.status:
            tick(root)
        print(json.dumps(view(root), sort_keys=True))
        return 2  # connectivity is never a successful required-coverage job
    except ERRORS:
        print("Local status unavailable. Check configuration, clock and private storage.", file=sys.stderr)
        return 1
