"""Bounded public-source recovery. Run from the repository root with -m.

Evidence is local to the run. Persist only counters and last known route
outcomes between runs. A cached result is never an observation.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time

from sentinel.monitor_gate import (COLLECTORS, EvidenceGate, canonical, challenge,
                                  digest, fresh, SLUG, verify_http)

# Bound wall time even if a socket keeps sending bytes just before its timeout.
BUDGET = {"elevation": 95, "regional": 200, "feeds": 150, "eonet": 330, "standby": 90}
SCOPE = {"elevation": "USGS 3DEP 1m Ozarks metadata", "regional": "IODA Missouri matched windows and Atlas samples",
         "feeds": "Missouri Power Out Map and IODA alerts", "eonet": "NASA first 100 open events",
         "standby": "NWS Missouri, USGS daily earthquakes, NOAA GOES inventory"}
STATE_VERSION = 1


def utc():
    return datetime.now(timezone.utc)


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = canonical(data)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(encoded)
    os.replace(tmp, path)
    if path.read_bytes() != encoded:
        raise RuntimeError("receipt readback mismatch")
    return json.loads(encoded)


def identity():
    return {key: os.environ.get("GITHUB_" + key.upper(), "local")
            for key in ("sha", "run_id", "run_attempt", "ref")}


def collect_one(name):
    now = utc()
    if name == "regional":
        from scripts.regional_internet_evidence import collect
        # Token is optional, never sent to another origin or included in receipts.
        return collect(now, allow_csv=False, radar_token=os.getenv("WATCH_DAWG_RADAR_TOKEN") or None)
    if name == "elevation":
        from scripts.gods_eye_terrain_diagnostic import collect
        return collect(catalog_only=True)
    if name == "feeds":
        from sentinel.public_feeds import collect
        return collect("MO", now=now)
    if name == "standby":
        from scripts.standby_sources import collect
        return collect(now)
    if name == "eonet":
        from scripts.gods_eye_nasa_eonet import collect, normalize
        from scripts.intelligence_common import load_snapshot
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            receipt = {}
            doc = collect(path, transport=receipt)
            snapshot = load_snapshot(next(path.glob("*-observations.json")))
            if doc["collection_status"] == "primary_collected_unverified":
                raw = json.loads((path / snapshot["raw_file"]).read_bytes())
                if (normalize(raw, doc["retrieved_at"]) != snapshot["events"]
                        or snapshot["raw_sha256"] != receipt["raw_sha256"]
                        or snapshot["collection_mode"] != "live"):
                    raise ValueError("NASA replay mismatch")
                receipt["replayed"] = True
            elif doc["fallback"]["status"] == "fallback_collected_unverified":
                fb = load_snapshot(next((path / "usgs-fallback").glob("*-observations.json")))
                receipt["fallback_digest_checked"] = fb["raw_sha256"] == doc["fallback"]["raw_sha256"]
            receipt["finished_at"] = utc().isoformat()
            return receipt
    raise ValueError("unknown collector")


def clean(doc):
    """Never retain upstream error text, identifiers from probes or arbitrary CLI output."""
    if isinstance(doc, dict):
        out = {}
        for key, value in doc.items():
            if key in ("error", "reason_detail", "source_failures"):
                if key == "source_failures":
                    out[key] = {k: "provider_or_validation_failure" for k in value}
                else:
                    out[key] = str(value).split(":")[0][:48] if re.fullmatch(
                        r"[A-Za-z]{1,44}Error", str(value).split(":")[0]) else "unavailable"
            else:
                out[key] = clean(value)
        return out
    if isinstance(doc, (list, tuple)):
        return [clean(v) for v in doc]
    return doc


def worker(name, path):
    started = utc()
    count = 0

    def track(event, args):
        nonlocal count
        if event == "urllib.Request":
            count += 1
            if count > 42:
                raise RuntimeError("request budget exhausted")
    sys.addaudithook(track)
    try:
        doc = collect_one(name)
        if name == "feeds":
            # Keep alert digests and counts, never publish free text or evaluate it as code.
            doc["correlation"] = {"observation_count": doc["correlation"]["observation_count"],
                                  "review_count": len(doc["correlation"]["review_candidates"]),
                                  "digests": [x["sha256"] for x in doc["correlation"]["receipts"]]}
            doc.pop("hypothesis_assessment", None)
        data = {"receipt": clean(doc)}
    except Exception as exc:
        data = {"failure": type(exc).__name__}
    data.update(start=started.isoformat(), end=utc().isoformat(), requests=count)
    save(path, data)


def invoke(name, path):
    started = utc()
    env = {"PATH": os.environ.get("PATH", os.defpath), "LANG": "C.UTF-8"}
    if name == "regional" and os.getenv("WATCH_DAWG_RADAR_TOKEN"):
        env["WATCH_DAWG_RADAR_TOKEN"] = os.environ["WATCH_DAWG_RADAR_TOKEN"]
    try:
        subprocess.run([sys.executable, "-m", "scripts.recovery_watch", "--worker", name,
                        "--out", str(path)], check=True, timeout=BUDGET[name], env=env,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if path.stat().st_size > 2_000_000:
            raise ValueError("oversized receipt")
        return json.loads(path.read_bytes())
    except Exception as exc:
        return {"failure": type(exc).__name__, "start": started.isoformat(),
                "end": utc().isoformat(), "requests": None}


def regional_gaps(doc, now):
    from scripts.regional_internet_evidence import (MIN_PROBES, OZARKS_BOX, RADAR_API,
                                                    atlas_url, validate_comparison)
    sources = doc["sources"]
    gaps = list(doc["coverage_gaps"])
    if not validate_comparison(doc, now):
        gaps.append("unverified_matched_windows")
    if doc["independent_regional_probe_sample_available"] is not True:
        gaps.append("regional_sample")
    for key, source in sources.items():
        if source["status"] in ("unavailable", "incomplete", "incomplete_baseline",
                                "retrieved_sparse_sample", "not_queried_auth_required"):
            gaps.append(key)
    # A public service status page or export is never an authorized Radar API response.
    radar = sources["cloudflare_radar_outages"]
    if (radar.get("api_status") != "retrieved" or radar.get("method") != "radar_api"
            or radar.get("url") != RADAR_API or type(radar.get("api_rows")) is not int
            or not 0 <= radar["api_rows"] < 100
            or not re.fullmatch("[a-f0-9]{64}", radar.get("sha256", ""))):
        gaps.append("cloudflare_radar_outages")
    # Recompute the threshold from the two source counts and the single-page cross-check.
    atlas = sources["atlas_ozarks"]
    snapshot = atlas.get("status_snapshot", {})
    local = doc["local_coverage"]
    count = 0
    for label in ("Connected", "Disconnected"):
        key = label.lower()
        row = atlas["sources"][key]
        if (row["status"] != "retrieved" or type(row.get("count")) is not int or row["count"] < 0
                or row["url"] != atlas_url(OZARKS_BOX, label)
                or not re.fullmatch("[a-f0-9]{64}", row.get("sha256", ""))
                or snapshot.get(key) != row["count"]):
            gaps.append("atlas_ozarks")
            break
        count += row["count"]
    if (atlas["status"] != "retrieved_sample" or atlas["scope_box"] != list(OZARKS_BOX)
            or snapshot.get("status") != "retrieved" or not re.fullmatch("[a-f0-9]{64}", snapshot.get("sha256", ""))
            or local["required"] != MIN_PROBES or local["threshold_met"] is not True
            or count < MIN_PROBES or count != local["observed"] or count != atlas.get("sample_size")):
        gaps.append("atlas_ozarks")
    return gaps


def check(name, result, now):
    """Determine scoped readiness. No arbitrary payload can supply an event verdict."""
    state, gaps = "unavailable", ["collector_failure"]
    try:
        if result.get("failure") == "cooldown":
            state, gaps = "cooldown", ["retry_scheduled"]
        elif "failure" not in result:
            doc = result["receipt"]
            if (doc["mode"] != "live" or not fresh(result["start"], now)
                    or not fresh(result["end"], now) or datetime.fromisoformat(result["end"]) < datetime.fromisoformat(result["start"])
                    or type(result["requests"]) is not int
                    or not 1 <= result["requests"] <= 42):
                raise ValueError("untrusted collection")
            gaps = []
            if name == "regional":
                gaps = regional_gaps(doc, now)
            elif name == "elevation":
                from scripts.gods_eye_terrain_diagnostic import replay_catalog
                if not replay_catalog(doc) or not fresh(doc["retrieved_at"], now):
                    gaps.append("unverified_products")
                if doc["catalog_route"] != "primary":
                    gaps.append("primary_catalog")
            elif name == "feeds":
                if doc["region"] != "MO" or not fresh(doc["collected_at_utc"], now):
                    raise ValueError("invalid scope")
                for key in ("power", "internet"):
                    if key in doc["source_failures"] or doc["verification"]["feed_checks"][key]["status"] != "response_validated":
                        gaps.append(key)
                wire = doc["transport_receipts"]
                fetched = {r["url"] for r in wire if re.fullmatch("[0-9a-f]{64}", r["sha256"])
                           and fresh(r["retrieved_at"], now) and 0 < r["bytes"] <= 2_000_000}
                if not all(doc["queried_urls"].get(k) and set(doc["queried_urls"][k]) <= fetched
                           for k in ("power", "internet")):
                    gaps.append("feed_receipts")
                reading = doc["aggregate_readings"].get("power", {})
                if type(reading.get("coverage")) not in (int, float) or reading.get("coverage") != 1 or reading.get("incomplete") is True:
                    gaps.append("power_coverage")
            elif name == "eonet":
                if (doc["status"] != "successful" or doc.get("replayed") is not True
                        or type(doc["exit_code"]) is not int or doc["exit_code"] != 0 or not fresh(doc["finished_at"], now)
                        or not re.fullmatch("[a-f0-9]{64}", doc["raw_sha256"])):
                    gaps.append("nasa_primary")
            elif name == "standby":
                from scripts.standby_sources import SCOPE as expected
                gaps = list(doc["coverage_gaps"])
                if not fresh(doc["retrieved_at_utc"], now) or set(doc["sources"]) != set(expected):
                    raise ValueError("missing context receipt")
                primaries = {"weather_mo": "nws", "weather_station": "KBBG",
                             "usgs_quakes": "usgs", "goes_inventory": "goes19"}
                for key, row in doc["sources"].items():
                    last = row["attempts"][-1]
                    valid = (row["mode"] == "live" and row["status"] == last["status"] == "retrieved"
                             and row["route"] == last["route"] and last["sha256"] == row["sha256"]
                             and re.fullmatch("[a-f0-9]{64}", row["sha256"])
                             and type(row["record_count"]) is int and row["record_count"] >= 0
                             and (key != "weather_station" or row["station"] == row["route"])
                             and (key != "goes_inventory" or (row["primary_disabled"] is False
                                  and row["satellite"] == "GOES-" + row["route"][4:] and row["record_count"] > 0)))
                    if not valid or row["route"] != primaries[key]:
                        gaps.append(primaries[key].lower())
                    if not valid:
                        gaps.append(key)
            else:
                raise ValueError("unrecognized collector")
            if any(not SLUG.fullmatch(x) for x in gaps):
                raise ValueError("unknown gap")
            state = "partial" if gaps else "observed"
    except (KeyError, ValueError, TypeError, AttributeError, ArithmeticError, IndexError):
        state, gaps = "unavailable", ["invalid_receipt"]
    return {"state": state, "gaps": sorted(set(gaps)), "sha256": digest(result)}


def prior(path, now):
    if not path.exists():
        return {}
    try:
        if path.stat().st_size > 50000 or path.is_symlink():
            raise ValueError()
        record = json.loads(path.read_bytes())
        if (record["version"] != STATE_VERSION or not fresh(record["at"], now, 86400)
                or set(record["state"]) != set(COLLECTORS) or digest(record["state"]) != record["digest"]):
            raise ValueError()
        for item in record["state"].values():
            since = item.get("gap_since", {})
            durations = item.get("resolved_ms", [])
            if (not isinstance(since, dict) or len(since) > 32 or not isinstance(durations, list)
                    or len(durations) > 100 or any(type(n) is not int or n < 0 for n in durations)
                    or any(not SLUG.fullmatch(k) or type(v) is not int or not 0 < v <= now.timestamp()
                           for k, v in since.items())
                    or type(item["failures"]) is not int or not 0 <= item["failures"] <= 20
                    or type(item["retry_at"]) is not int or not 0 <= item["retry_at"] <= now.timestamp()+7500
                    or (item["retry_at"] and item["failures"] < 2)
                    or item["last_state"] not in ("observed", "partial", "unavailable")
                    or not isinstance(item["last_gaps"], list)
                    or any(not SLUG.fullmatch(g) for g in item["last_gaps"])
                    or not isinstance(item["history_ms"], list) or len(item["history_ms"]) > 100
                    or any(type(x) is not int or not 0 <= x <= 900000 for x in item["history_ms"])):
                raise ValueError()
        return record["state"]
    except (KeyError, OSError, AttributeError, TypeError, ValueError):
        print("::warning::Recovery state rejected. Rechecking all approved routes.")
        return {}


def transition(name, result, decision, previous, now):
    old = previous.get(name, {})
    state = decision["state"]
    if state == "cooldown":
        return old
    # A sparse signal is still a useful signal. Break only on complete worker failure.
    failures = min(old.get("failures", 0)+1, 20) if state == "unavailable" else 0
    delay = (min(7200, 900 * 2**min(3, failures-2)) + random.randint(1, 90)) if failures >= 2 else 0
    elapsed = round(1000*(datetime.fromisoformat(result["end"])-datetime.fromisoformat(result["start"])).total_seconds())
    epoch = int(now.timestamp())
    since = old.get("gap_since", {})
    active = {gap: since.get(gap, epoch) for gap in decision["gaps"]}
    durations = list(old.get("resolved_ms", []))
    if state != "unavailable":
        durations += [(epoch - started)*1000 for gap, started in since.items()
                      if gap not in active and started <= epoch]
    else:
        active.update(since)
    return {"gap_since": active, "resolved_ms": durations[-100:], "failures": failures, "retry_at": int(now.timestamp())+delay if delay else 0,
            "history_ms": (old.get("history_ms", []) + [max(0, elapsed)])[-100:],
            "last_state": state, "last_gaps": decision["gaps"]}


def metrics(history):
    samples = sorted(history)
    return {"n": len(samples), **{f"p{p}_ms": samples[math.ceil(len(samples)*p/100)-1] if samples else None
                                  for p in (50, 95)}}


def repair_candidate(name, gaps, out):
    """Generate a constrained, review-only repair proposal and a regression case.

    No external text, network address, package, credentials or raw data in code.
    Never import this candidate in a monitor worker.
    """
    if name not in COLLECTORS or not gaps or any(not SLUG.fullmatch(x) for x in gaps):
        raise ValueError("unsupported case")
    # Keep independent repairs independent. A sparse Atlas sample cannot
    # be fixed by retrying Radar or by counting the wider regional box.
    default = {"elevation": "rockyweb_project", "regional": "requery_missing_bins",
               "eonet": "usgs_quakes_only", "feeds": "retain_independent_feed",
               "standby": "eligible_context_only"}[name]
    overrides = {"atlas_ozarks": "verify_local_probe_threshold",
                 "cloudflare_radar_outages": "request_approved_credentials"}
    routes = {gap: overrides.get(gap, default) if name == "regional" else default
              for gap in sorted(set(gaps))}
    choices = sorted(set(routes.values()))
    route = choices[0] if len(choices) == 1 else "review_each_gap"
    code = f'''"""Proposed routing rule for {name}. Offline review only."""
ROUTES = {routes!r}

def next_action(gaps, allowed, attempts_left):
    pending = sorted({{ROUTES[g] for g in gaps if g in ROUTES}})
    if not pending:
        return "revalidate"
    if not allowed or attempts_left <= 0:
        return "escalate"
    return pending[0] if len(pending) == 1 else "review_each_gap"

assert next_action({gaps!r}, False, 1) == "escalate"
assert next_action({gaps!r}, True, 0) == "escalate"
assert next_action({gaps!r}, True, 1) == {route!r}
assert next_action([], True, 1) == "revalidate"
for gap, action in ROUTES.items():
    assert next_action([gap], True, 1) == action
'''
    out.mkdir(parents=True, exist_ok=True)
    path = out / (name + "_proposal.py")
    path.write_text(code, encoding="utf-8")
    # Only the closed template above runs, isolated from modules, inherited secrets and live collectors.
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, "-I", "-S", "-c", code], cwd=tmp, env={},
                       check=True, timeout=3, capture_output=True)
    return {"file": path.name, "sha256": hashlib.sha256(code.encode()).hexdigest(),
            "route": route, "routes": routes, "tests": 4 + len(routes), "deployed": False}


def regional_blockers(result, decision):
    """Operational detail only. Never used to clear a gap or release evidence."""
    if decision["state"] != "partial":
        return {}
    doc = result["receipt"]
    blockers = {}
    if "atlas_ozarks" in decision["gaps"]:
        from scripts.regional_internet_evidence import MIN_PROBES
        atlas = doc["sources"]["atlas_ozarks"]
        observed = atlas.get("sample_size")
        if (atlas["status"] == "retrieved_sparse_sample" and type(observed) is int
                and 0 <= observed < MIN_PROBES):
            blockers["atlas_ozarks"] = dict(reason="insufficient_local_probes",
                                           observed=observed, required=MIN_PROBES)
    if "cloudflare_radar_outages" in decision["gaps"]:
        radar = doc["sources"]["cloudflare_radar_outages"]
        if radar.get("api_status") == "not_queried_auth_required":
            blockers["cloudflare_radar_outages"] = dict(reason="radar_read_authorization_missing")
    return blockers


def main(out, state_path):
    run = identity()
    ts = utc()
    previous = prior(state_path, ts)
    checks, updates, ledger, candidates = {}, {}, [], {}
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(max_workers=len(COLLECTORS)) as pool:
        tasks = {}
        for key in COLLECTORS:
            until = previous.get(key, {}).get("retry_at", 0)
            if until > ts.timestamp():
                tasks[pool.submit(dict, failure="cooldown", start=ts.isoformat(), end=ts.isoformat(), requests=0)] = key
            else:
                tasks[pool.submit(invoke, key, Path(tmp)/(key+".json"))] = key
        for task in as_completed(tasks):
            key = tasks[task]
            try:
                result = task.result()
                if (not fresh(result["start"], utc()) or not fresh(result["end"], utc())
                        or datetime.fromisoformat(result["end"]) < datetime.fromisoformat(result["start"])
                        or "requests" not in result):
                    raise ValueError("invalid worker envelope")
                canonical(result)
            except Exception as exc:
                result = {"failure": type(exc).__name__, "start": ts.isoformat(),
                          "end": utc().isoformat(), "requests": None}
            result = save(out / "receipts" / (key+".json"), result)
            decision = checks[key] = check(key, result, utc())
            new = updates[key] = transition(key, result, decision, previous, utc())
            prior_gaps = previous.get(key, {}).get("last_gaps", [])
            row = {"run": run, "collector": key, "scope": SCOPE[key], "start": result["start"],
                   "end": result["end"], "requests": result["requests"], "deadline_s": BUDGET[key],
                   "latency": metrics(new["history_ms"]), "failure": result.get("failure"),
                   "observed_gap_duration": metrics(new.get("resolved_ms", [])),
                   "unresolved_since": new.get("gap_since", {}),
                   "cause": "unknown" if decision["gaps"] else None, "previous_gaps": prior_gaps,
                   "next_probe_epoch": new["retry_at"] or None, **decision}
            if key == "regional":
                blockers = regional_blockers(result, decision)
                if blockers:
                    row["blockers"] = blockers
                    row["cause"] = "source_requirements" if set(blockers) == set(decision["gaps"]) else "mixed"
            ledger.append(row)
            save(out/"ledger.json", ledger)
            print("WATCH_HEALTH", canonical(row).decode(), flush=True)
            if decision["gaps"]:
                try:
                    candidates[key] = repair_candidate(key, decision["gaps"], out/"review")
                except Exception as exc:
                    candidates[key] = {"proposal_failed": type(exc).__name__, "deployed": False}
    now = utc()
    save(state_path, {"version": STATE_VERSION, "at": now.isoformat(), "state": updates, "digest": digest(updates)})
    receipt = {"at": now.isoformat(), "kind": "health", "run": run, "mode": "live", "checks": checks}
    gate = EvidenceGate(run, digest(receipt))
    receipt = save(out / "decision.json", receipt)
    for name, row in checks.items():
        loaded = json.loads((out/"receipts"/(name+".json")).read_bytes())
        if row != check(name, loaded, now):
            raise RuntimeError("Receipt replay failed: " + name)
    control = challenge(receipt, now)
    control["http"] = verify_http(gate, receipt)
    for channel, file in (("report","health.json"), ("export","health.csv"),
                          ("api","health-api.json"), ("dashboard","summary.md")):
        (out/file).write_text(gate.render(receipt, channel), encoding="utf-8")
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as stream:
            stream.write(gate.render(receipt, "dashboard"))
    result = {"run": run, "gate": control, "elapsed_ms": round((utc()-ts).total_seconds()*1000),
              "receipt_sha256": digest(receipt), "candidates": candidates,
              "gaps": {k: v["gaps"] for k, v in checks.items() if v["gaps"]},
              "repeat": sorted(row["collector"] for row in ledger
                               if set(row["gaps"]).intersection(row["previous_gaps"])),
              "coverage_complete": False, "release_allowed": False}
    save(out/"results.json", result)
    print("RECOVERY_RESULT", canonical(result).decode(), flush=True)
    return int(bool(result["gaps"]))


if __name__ == "__main__":
    if sys.argv[1:2] == ["local"]:
        from sentinel.local_resilience import cli
        sys.exit(cli(sys.argv[2:]))
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--state", type=Path, default=Path(".sentinel/recovery.json"))
    parser.add_argument("--worker", choices=COLLECTORS)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.out)
    else:
        sys.exit(main(args.out, args.state))
