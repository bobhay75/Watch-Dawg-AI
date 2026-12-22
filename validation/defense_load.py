"""Seeded, offline workload with event-level truth held outside the case.

Run once from the repository root with python -m validation.defense_load.
This is a synthetic stress exercise. Its scores are specific to this workload.
Neither the generator nor the scorer needs to know model thresholds or weights.
"""

import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter

SEED = 20261222
HOSTS = tuple(f"node-{i:02d}" for i in range(1, 7))
STAFF = tuple(f"staff-{i:02d}" for i in range(24))
START = datetime(2026, 12, 16, tzinfo=timezone.utc)
MIB = 1024 * 1024


def _hash(value):
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _clock(rng, day, overnight=False):
    # Backup windows cluster overnight. Other activity has both day and night shifts.
    if overnight:
        minute = rng.randrange(15, 285)
    elif rng.randrange(5):
        minute = rng.randrange(390, 1110)
    else:
        minute = rng.randrange(1440)
    stamp = START + timedelta(days=day, minutes=minute, seconds=rng.randrange(60))
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def _flow(rng, node, day, scenario):
    # Peers are documentation addresses. New destinations occur in both classes.
    common = f"192.0.2.{10 + node * 8 + rng.randrange(6)}"
    other = f"198.51.100.{rng.randrange(1, 255)}"
    storage = f"203.0.113.{50 + node}"
    scale = 2 + node
    if scenario == "backup":
        peer = storage
        outgoing = rng.randint(150, 520) * scale * MIB
        incoming = rng.randint(3, 30) * MIB
        connections = rng.randint(2, 18)
    elif scenario == "approved_transfer":
        peer = rng.choice((common, other, storage))
        outgoing = rng.randint(120, 640) * scale * MIB
        incoming = rng.randint(2, 150) * MIB
        connections = rng.randint(1, 36)
    elif scenario == "unusual_transfer":
        peer = rng.choice((other, other, other, common, storage))
        outgoing = rng.randint(440, 2400) * scale * MIB
        incoming = rng.randint(1, 58) * MIB
        connections = rng.choice((rng.randint(1, 9), rng.randint(20, 90)))
    else:
        peer = other if rng.randrange(16) == 0 else common
        outgoing = rng.randint(2, 1400) * scale * 1024
        incoming = rng.randint(8, 9500) * scale * 1024
        connections = rng.randint(1, 28)
        if rng.randrange(17) == 0:
            incoming *= 24
    return {
        "ts": _clock(rng, day, scenario == "backup"), "kind": "flow",
        "host": HOSTS[node], "peer": peer, "connections": connections,
        "bytes_out": outgoing + rng.randrange(1024), "bytes_in": incoming + rng.randrange(1024),
    }


def _case():
    rng = random.Random(SEED)
    access = {host: [STAFF[(i * 4 + j) % len(STAFF)] for j in range(9)]
              for i, host in enumerate(HOSTS)}
    baseline, rows = [], []
    # Eight prior days, 16 sampled windows per host per day, one backup included.
    for day in range(-8, 0):
        for node in range(len(HOSTS)):
            for slot in range(16):
                baseline.append(_flow(rng, node, day, "backup" if slot == 0 else "routine"))
    baseline.sort(key=lambda event: event["ts"])
    for i, event in enumerate(baseline):
        event["id"] = f"b{i:05d}"

    # Draw prevalence before generating observations. Never use detector output here.
    odd_flows = set(rng.sample(range(6 * 7 * 192), 56))
    denied_successes = set(rng.sample(range(6 * 7 * 48), 32))
    for day in range(7):
        for node, host in enumerate(HOSTS):
            group = day * len(HOSTS) + node
            allowed = access[host]
            outside = [name for name in STAFF if name not in allowed]
            for slot in range(192):
                if group * 192 + slot in odd_flows:
                    label = "unusual_transfer"
                elif slot < 10:
                    label = "backup"
                elif rng.randrange(95) == 0:
                    label = "approved_transfer"
                else:
                    label = "routine"
                rows.append((_flow(rng, node, day, label), label))
            for slot in range(48):
                unusual = group * 48 + slot in denied_successes
                failure = not unusual and rng.randrange(8) == 0
                actor = rng.choice(outside if unusual or (failure and rng.randrange(2)) else allowed)
                event = {
                    "kind": "auth", "host": host, "ts": _clock(rng, day),
                    "actor": actor, "outcome": "failure" if failure else "success",
                }
                rows.append((event, "policy_violation" if unusual else event["outcome"]))

    rows.sort(key=lambda row: row[0]["ts"])
    truth = {}
    for i, (event, label) in enumerate(rows):
        event["id"] = f"e{i:05d}"
        truth[event["id"]] = (event["kind"], label)
    case = {"as_of": "2026-12-22", "policy": {"access": access}, "baseline": baseline,
            "events": [event for event, _ in rows]}
    return case, truth


def _score(truth, findings, kind, positive_label, accepts):
    eligible = {key for key, (category, _) in truth.items() if category == kind}
    actual = {key for key in eligible if truth[key][1] == positive_label}
    # Count an event once per metric even if multiple rules cite it.
    references = {key for finding in findings if accepts(finding["rule"])
                  for key in finding["event_ids"]}
    predicted = references & eligible
    tp = len(actual & predicted)
    result = {
        "eligible": len(eligible), "actual": len(actual), "predicted": len(predicted),
        "tp": tp, "fp": len(predicted - actual), "tn": len(eligible - (predicted | actual)),
        "fn": len(actual - predicted), "out_of_domain_references": len(references - eligible),
        "precision": tp / len(predicted) if predicted else None,
        "recall": tp / len(actual) if actual else None,
    }
    result["benign"] = {}
    for label in sorted({truth[key][1] for key in eligible - actual}):
        subset = {key for key in eligible if truth[key][1] == label}
        result["benign"][label] = {"events": len(subset), "fp": len(predicted & subset)}
    return result


def run():
    from watch_dawg_defense import analyze_case

    case, truth = _case()
    result = {
        "dataset": "synthetic", "seed": SEED, "hosts": len(HOSTS),
        "events": len(truth), "baseline": len(case["baseline"]),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "input_sha256": _hash(case), "labels_sha256": _hash(truth),
    }
    start = perf_counter()
    report = analyze_case(case)
    result["analysis_seconds"] = round(perf_counter() - start, 4)
    findings = report["findings"]
    result.update(receipt_sha256=report["receipt_sha256"], findings=len(findings),
                  timeline_events=len(report["timeline"]))
    result["metrics"] = {
        "net_any": _score(truth, findings, "flow", "unusual_transfer",
                          lambda rule: rule.startswith("net_")),
        "net_ml": _score(truth, findings, "flow", "unusual_transfer",
                         lambda rule: rule.startswith("net_ml_")),
        "unauthorized_success": _score(truth, findings, "auth", "policy_violation",
                                       lambda rule: rule == "unauthorized_success"),
    }
    return result


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True, allow_nan=False))
