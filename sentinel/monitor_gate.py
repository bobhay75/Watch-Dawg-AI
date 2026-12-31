"""Final admission for infrastructure monitor outputs. No public incident authority.

The runner holds the expected digest and identity outside the report. A digest
detects edits, it is not a publisher signature. Replay cannot authorize release.
"""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from hashlib import sha256
import html
import io
import json
import math
import re

CHANNELS = ("report", "dashboard", "export", "api", "publisher", "alert", "all_clear")
COLLECTORS = ("elevation", "regional", "feeds", "eonet", "standby")
STATES = ("observed", "partial", "unavailable", "cooldown")
SLUG = re.compile(r"[a-z][a-z0-9_-]{0,63}")


def canonical(doc):
    return json.dumps(doc, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def digest(doc):
    return sha256(canonical(doc)).hexdigest()


def fresh(value, now, seconds=900):
    try:
        parsed = datetime.fromisoformat(value)
        return parsed.tzinfo is not None and 0 <= (now - parsed).total_seconds() <= seconds
    except (ValueError, TypeError, OverflowError):
        return False


def corroboration_blockers(observations, now):
    """Use the registered upstream origin, never a display name or URL alias."""
    origins, seen, scopes = set(), set(), set()
    if not isinstance(observations, list) or not 1 <= len(observations) <= 100:
        return ["invalid_observations"]
    for row in observations:
        if not isinstance(row, dict) or row.get("mode") != "live" or row.get("verified") is not True:
            return ["unverified"]
        if not fresh(row.get("at"), now) or not row.get("scope") or not row.get("metric"):
            return ["scope_or_freshness"]
        if (not all(isinstance(row.get(k), str) for k in ("source", "window", "metric", "scope"))
                or type(row.get("value")) not in (int, float, str)
                or (isinstance(row["value"], str) and not row["value"].strip())
                or (isinstance(row["value"], float) and not math.isfinite(row["value"]))):
            return ["invalid_scope_or_value"]
        source = {"tnm": "usgs_3dep", "rockyweb": "usgs_3dep", "ioda_bgp": "ioda",
                  "ioda_ping": "ioda", "goes18": "noaa", "goes19": "noaa",
                  "nws": "noaa", "atlas": "ripe", "poweroutmap": "poweroutmap"}.get(row.get("source"))
        key = row.get("sha256")
        if not source or not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key):
            return ["unknown_origin_or_missing_receipt"]
        origins.add(source)
        seen.add(key)
        scopes.add((row["metric"], row["scope"], row.get("window"), row.get("value")))
        if row.get("value") is None or not row.get("window") or row.get("complete") is not True:
            return ["incomplete"]
    if len(scopes) != 1:
        return ["scope_or_value_disagreement"]
    if min(len(origins), len(seen)) < 2:
        return ["shared_origin_or_copy"]
    return []


class EvidenceGate:
    def __init__(self, run, expected, *, clock=lambda: datetime.now(timezone.utc)):
        self.run, self.expected, self.clock = dict(run), expected, clock

    def render(self, receipt, channel):
        """Return only a fixed projection, even for private health reports."""
        if channel not in CHANNELS or channel in ("publisher", "alert", "all_clear"):
            raise PermissionError("No automated external release or all-clear")
        try:
            if not self._admit(receipt):
                raise PermissionError("Evidence rejected")
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError) as exc:
            raise PermissionError("Malformed evidence") from exc
        rows = [{"collector": k, "state": v["state"], "gaps": v["gaps"],
                 "receipt": v["sha256"]} for k, v in sorted(receipt["checks"].items())]
        view = {"run": self.run, "at": receipt["at"], "scope": "monitor_health_only",
                "event_verified": False, "all_clear": False, "coverage": "incomplete",
                "public_release_approved": False, "checks": rows}
        if channel in ("report", "api"):
            return canonical(view).decode() + "\n"
        if channel == "export":
            stream = io.StringIO()
            writer = csv.writer(stream)
            writer.writerow(["collector", "state", "gaps", "receipt", "scope", "coverage"])
            for row in rows:
                writer.writerow([row["collector"], row["state"], " ".join(row["gaps"]),
                                 row["receipt"], view["scope"], view["coverage"]])
            return stream.getvalue()
        return ("### Watch-Dawg monitoring health\n\nCoverage incomplete. No incident or all-clear authorized.\n\n"
                + "".join(f"- {x['collector']} — {x['state']} ({html.escape(', '.join(x['gaps']) or 'bounded observation')})\n"
                          for x in rows))

    def _admit(self, receipt):
        if (set(self.run) != {"sha", "run_id", "run_attempt", "ref"} or
                not (set(self.run.values()) == {"local"} or (
                    re.fullmatch("[a-f0-9]{40}", self.run["sha"])
                    and re.fullmatch("[1-9][0-9]*", self.run["run_id"])
                    and re.fullmatch("[1-9][0-9]*", self.run["run_attempt"])
                    and self.run["ref"].startswith("refs/heads/")))):
            return False
        if (not self.expected or digest(receipt) != self.expected
                or set(receipt) != {"run", "at", "mode", "checks", "kind"}
                or receipt["mode"] != "live" or receipt["kind"] != "health"
                or receipt["run"] != self.run or not fresh(receipt["at"], self.clock())
                or set(receipt["checks"]) != set(COLLECTORS)):
            return False
        for row in receipt["checks"].values():
            if (set(row) != {"state", "gaps", "sha256"} or row["state"] not in STATES
                    or not isinstance(row["gaps"], list)
                    or not all(SLUG.fullmatch(gap) for gap in row["gaps"])
                    or not re.fullmatch("[0-9a-f]{64}", row["sha256"])
                    or (row["state"] == "observed") == bool(row["gaps"])):
                return False
        return True


def challenge(receipt, now):
    """Exercise the production renderer without an external transport."""
    from copy import deepcopy
    cases = {}
    for label, key, value in (("synthetic", "mode", "fixture"), ("replay", "mode", "replay"),
                              ("stale", "at", "2001-01-01T00:00:00+00:00"),
                              ("incident", "kind", "incident"), ("all_clear", "kind", "all_clear")):
        cases[label] = {**receipt, key: value}
    cases["missing_receipt"] = deepcopy(receipt)
    del cases["missing_receipt"]["checks"]["feeds"]["sha256"]
    cases["incomplete_bgp"] = deepcopy(receipt)
    cases["incomplete_bgp"]["checks"]["regional"].update(state="observed", gaps=["ioda_bgp"])
    rejected = 0
    for name, doc in cases.items():
        gate = EvidenceGate(receipt["run"], digest(doc), clock=lambda: now)
        for channel in CHANNELS:
            try:
                gate.render(doc, channel)
            except PermissionError:
                rejected += 1
            else:
                raise RuntimeError(f"gate admitted {name} on {channel}")
    row = dict(mode="live", scope="MO", metric="elevation", at=now.isoformat(), complete=True,
               window="canary", verified=True, value=1, source="tnm", sha256="a" * 64)
    for twin in (dict(row, source="rockyweb", sha256="b"*64), dict(row, source="atlas"),
                 dict(row, source="atlas", value=2, sha256="b"*64)):
        if not corroboration_blockers([row, twin], now):
            raise RuntimeError("gate missed copied or conflicting evidence")
    return {"mode": "isolated_controls", "rejections": rejected, "lineage_rejections": 3,
            "unexpected_admissions": 0, "external_delivery": False}


def http_handler(gate, receipt):
    """Loopback-only monitor health handler. No inbound report or write routes."""
    from http.server import BaseHTTPRequestHandler

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/monitor/health":
                self.send_error(404)
                return
            try:
                body = gate.render(receipt, "api").encode()
            except PermissionError:
                self.send_error(403)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass
    return Handler


def verify_http(gate, receipt):
    """A non-public request to the actual handler, including rejected data."""
    from http.client import HTTPConnection
    from http.server import HTTPServer
    from threading import Thread

    def request(data):
        with HTTPServer(("127.0.0.1", 0), http_handler(gate, data)) as server:
            server.timeout = 3
            thread = Thread(target=server.handle_request, daemon=True)
            thread.start()
            client = HTTPConnection(*server.server_address, timeout=3)
            try:
                client.request("GET", "/monitor/health")
                result = client.getresponse()
                return result.status, result.read()
            finally:
                client.close()
                thread.join(timeout=4)

    if request(receipt) != (200, gate.render(receipt, "api").encode()):
        raise RuntimeError("Health response diverged")
    if request(dict(receipt, mode="fixture"))[0] != 403:
        raise RuntimeError("Health handler admitted a substituted fixture")
    return {"scope": "runner_loopback", "health": 200, "substituted_fixture": 403}
