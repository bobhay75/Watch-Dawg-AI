"""Frozen, synthetic event-level validation. Run from the project root with
python -m validation.defense_holdout. No inputs, network access, or training here.
Each truth label is held apart from the case passed to the analyzer.
"""
import copy
import hashlib
import json
import math
import random
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

VERSION = "defense-holdout-v1"
SEED = 20261222

# Typical outbound bytes, inbound bytes, connections per observation window.
PROFILES = {
    "dispatch": (42_000, 165_000, 14),
    "archive": (1_300_000, 112_000, 6),
    "office": (140_000, 930_000, 36),
    "reports": (315_000, 250_000, 58),
}


def _dataset():
    rng = random.Random(SEED)
    origin = datetime(2026, 12, 1, tzinfo=timezone.utc)
    access = {h: ["staff-{}".format(i), "ops"] for i, h in enumerate(PROFILES)}
    history, events, labels = [], [], {}
    serials = iter(rng.sample(range(100000, 999999), 1000))

    def row(kind, host, minute, **fields):
        stamp = origin + timedelta(minutes=minute)
        return dict(id="e" + str(next(serials)), kind=kind, host=host,
                    ts=stamp.isoformat().replace("+00:00", "Z"), **fields)

    for i, (host, profile) in enumerate(PROFILES.items()):
        staff = "staff-{}".format(i)
        other = "staff-{}".format((i + 1) % len(PROFILES))
        # All addresses belong to documentation-only networks.
        peers = ["192.0.2.{}".format(10 * i + j) for j in range(1, 5)]
        new_peer = "198.51.100.{}".format(i + 1)
        recurring = "203.0.113.{}".format(40 + i)

        def flow(minute, peer, factors=(1, 1, 1)):
            sizes = [max(1, round(n * f * rng.uniform(0.78, 1.22)))
                     for n, f in zip(profile, factors)]
            return row("flow", host, minute, peer=peer, bytes_out=sizes[0],
                       bytes_in=sizes[1], connections=sizes[2])

        for j in range(80):
            # The larger, recurring transfer is a known part of normal history.
            if j % 10 == 9:
                history.append(flow(330 * j + i, recurring, (5, 1, 1)))
            else:
                history.append(flow(330 * j + i, peers[j % 4]))

        def put(event, group, positive):
            events.append(event)
            labels[event["id"]] = (event["kind"], group, positive)

        slots = iter(rng.sample(range(20 * 1440, 21 * 1440), 40))

        def slot():
            return next(slots)

        for j in range(16):
            put(flow(slot(), peers[j % 4]), "ordinary", False)
        for _ in range(2):
            put(flow(slot(), recurring, (5, 1, 1)), "recurring_transfer", False)
        put(flow(slot(), new_peer), "new_peer_typical_volume", False)
        put(flow(slot(), peers[0], (1.35, 1.35, 1.35)), "busy_window", False)
        # Labels describe observable deviations only. No claim about intent.
        put(flow(slot(), peers[1], (48, 1, 1)), "large_send_known_peer", True)
        put(flow(slot(), new_peer, (48, 1, 1)), "large_send_new_peer", True)
        put(flow(slot(), peers[2], (1, 30, 1)), "large_receive", True)
        put(flow(slot(), peers[3], (1, 1, 25)), "connection_surge", True)
        put(flow(slot(), recurring, (50, 30, 1)), "large_planned_migration", True)
        # A permitted transfer and one with undisclosed intent look the same
        # here. Neither is a statistical deviation. Intent is not scored.
        twin = flow(slot(), peers[0])
        put(twin, "normal_volume_intent_unknown", False)
        put(row("flow", host, slot(), **{k: twin[k] for k in
            ("peer", "bytes_out", "bytes_in", "connections")}),
            "normal_volume_intent_unknown", False)

        for who, outcome, group, truth in (
                (staff, "success", "allowed_success", False),
                ("ops", "success", "shared_allowed_success", False),
                (staff, "failure", "allowed_failure", False),
                (other, "failure", "cross_host_failure", False),
                ("visitor", "failure", "unknown_failure", False),
                (other, "success", "cross_host_success", True),
                ("visitor", "success", "unknown_success", True)):
            put(row("auth", host, slot(), actor=who, outcome=outcome,
                    peer=peers[0]), group, truth)

    history.sort(key=lambda r: r["ts"])
    # Deliberately out of chronological order, just like merged offline logs.
    rng.shuffle(events)
    case = {"baseline": history, "events": events, "policy": {"access": access},
            "as_of": "2026-12-22"}
    return case, labels


def _ratio(a, b):
    return round(a / b, 6) if b else None


def _metrics(labels, kind, flagged):
    ids = {i for i, label in labels.items() if label[0] == kind}
    actual = {i for i in ids if labels[i][2]}
    hits = flagged & actual
    missed, extra = actual - flagged, flagged - actual
    tp, fp, fn = len(hits), len(extra), len(missed)
    groups = {}
    for group in sorted({labels[i][1] for i in ids}):
        members = {i for i in ids if labels[i][1] == group}
        groups[group] = {"total": len(members), "positive": len(members & actual),
                         "flagged": len(members & flagged)}
    return {
        "events": len(ids), "positives": len(actual), "tp": tp, "fp": fp,
        "tn": len(ids - actual - flagged), "fn": fn, "precision": _ratio(tp, tp + fp),
        "recall": _ratio(tp, tp + fn), "f1": _ratio(2 * tp, 2 * tp + fp + fn),
        "false_positive_rate": _ratio(len((ids - actual) & flagged), len(ids - actual)),
        "missed_ids": sorted(missed), "false_alert_ids": sorted(extra),
        "unknown_or_wrong_kind_ids": sorted(flagged - ids), "by_group": groups,
    }


def _ranking(labels, rows):
    ids = {i for i, label in labels.items() if label[0] == "flow"}
    scores, errors = {}, Counter()
    for item in rows:
        key, value = item["event_id"], item["score"]
        if key not in ids:
            errors["unexpected_id"] += 1
        elif key in scores:
            errors["duplicate_id"] += 1
        elif type(value) not in (int, float) or not math.isfinite(value):
            errors["invalid_score"] += 1
        else:
            scores[key] = value
    auc = None
    if set(scores) == ids and not errors:
        positives = [scores[i] for i in ids if labels[i][2]]
        negatives = [scores[i] for i in ids if not labels[i][2]]
        auc = _ratio(sum((p > n) + 0.5 * (p == n) for p in positives for n in negatives),
                     len(positives) * len(negatives))
    return {"scored": len(scores), "expected": len(ids), "roc_auc": auc,
            "missing_ids": sorted(ids - scores.keys()), "errors": dict(errors)}


def run():
    from watch_dawg_defense import analyze_case
    case, labels = _dataset()
    assert len(case["baseline"]) == 320 and len(labels) == len(case["events"]) == 136
    original = json.dumps(case, sort_keys=True).encode()
    result = analyze_case(copy.deepcopy(case))
    flagged = {"auth": set(), "flow": set()}
    empty = 0
    for finding in result["findings"]:
        rule = finding["rule"]
        if rule == "unauthorized_success":
            kind = "auth"
        elif rule.startswith("net_"):
            kind = "flow"
        else:
            continue
        if not finding["event_ids"]:
            empty += 1
        flagged[kind].update(finding["event_ids"])
    return {"benchmark": VERSION, "seed": SEED,
            "benchmark_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "case_sha256": hashlib.sha256(original).hexdigest(),
            "history_flows": len(case["baseline"]), "events": len(labels),
            "policy": _metrics(labels, "auth", flagged["auth"]),
            "network": _metrics(labels, "flow", flagged["flow"]),
            "network_ranking": _ranking(labels, result["network"]["scores"]),
            "findings_without_ids": empty,
            "limits": ["Synthetic data only. No observed real-world detection rate.",
                       "An unusual planned migration is positive for deviation, not wrongdoing.",
                       "Identical ordinary traffic with different intentions is indistinguishable.",
                       "Four hosts, one seed, one day. No inference about other environments."]}


def main():
    print(json.dumps(run(), indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
