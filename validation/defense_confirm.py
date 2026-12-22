"""Independent synthetic flow confirmation. Run python -m validation.defense_confirm.

The operating point comes exclusively from the application. Labels never leave
this evaluator. Real-world intent and incident rates are outside this experiment.
"""
import hashlib
import json
import math
from datetime import datetime, timedelta, timezone
from pathlib import Path
from random import Random

REVISION = "independent-flow-confirmation-v1"
SEED = 83811493
# Alias, median bytes sent and received, session count, log-scale noise,
# usual direction of a large recurring exchange.
HOSTS = (
    ("ledger", 36_000, 71_000, 7, 0.25, "send"),
    ("publish", 860_000, 178_000, 17, 0.43, "send"),
    ("catalog", 185_000, 1_750_000, 64, 0.37, "receive"),
    ("monitor", 8_900, 24_000, 102, 0.21, "receive"),
    ("render", 1_980_000, 1_525_000, 11, 0.59, "both"),
)
HISTORY = 160
OBSERVATIONS = 480


def _mix(rng):
    # Different size bands are assigned before noise and daily workload.
    # The small injected effects can overlap with ordinary business traffic.
    groups = [("new_destination", False)] * 14
    groups += [("uncertain_project", None)] * 7
    groups += [("uncertain_busier_day", None)] * 8
    for direction in ("send", "receive", "connections"):
        for band, count in (("moderate", 5), ("large", 4), ("extreme", 3)):
            groups += [(direction + "_" + band, True)] * count
    groups += [("regular", False)] * (OBSERVATIONS - OBSERVATIONS // 16 - len(groups))
    rng.shuffle(groups)
    return groups


def _build():
    rng = Random(SEED)
    origin = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)
    history, observations, truth = [], [], {}
    ids = iter(rng.sample(range(10_000_000, 100_000_000),
                          (HISTORY + OBSERVATIONS) * len(HOSTS)))
    for i, (alias, out_med, in_med, sess_med, sigma, direction) in enumerate(HOSTS):
        groups = _mix(rng)
        for t in range(HISTORY + OBSERVATIONS):
            stamp = origin + timedelta(minutes=38 * t, seconds=75 * i + rng.randrange(45))
            scheduled = (t + i * 3) % 16 == 0
            if scheduled:
                group, positive = "routine_exchange", False
            elif t < HISTORY:
                group, positive = "regular", False
            else:
                group, positive = groups.pop()

            # Correlated workload with a time-of-day effect and independent
            # lognormal jitter. Weekends are quieter for the first three roles.
            phase = (stamp.hour + stamp.minute / 60 - 15 - i) * math.pi / 12
            load = 1.08 + 0.38 * math.cos(phase)
            if i < 3 and stamp.weekday() >= 5:
                load *= 0.67
            busy = rng.random() < 0.14
            if busy:
                load *= rng.uniform(1.42, 2.35)
                if group == "regular":
                    group = "busy_regular"
            shared = rng.gauss(0, 0.21)
            measures = [median * load ** power * math.exp(shared + rng.gauss(0, sigma * scale))
                        for median, power, scale in
                        ((out_med, 1, 1), (in_med, 1, 0.88), (sess_med, 0.72, 0.58))]
            peer = "192.0.2." + str(20 * i + rng.choice((1, 1, 1, 2, 2, 3, 4, 5)))
            if scheduled:
                peer = "203.0.113." + str(80 + i)
                volume = rng.uniform(8, 19)
                measures[0] *= volume if direction != "receive" else 1.6
                measures[1] *= volume if direction != "send" else 1.6
                measures[2] *= 1.4
            elif group == "new_destination":
                peer = "198.51.100." + str(10 * i + rng.randrange(1, 9))
            elif group == "uncertain_project":
                growth = rng.uniform(3, 8)
                measures[0] *= growth
                measures[1] *= growth
            elif group == "uncertain_busier_day":
                measures[2] *= rng.uniform(2, 5)
            elif positive:
                axis, band = group.split("_")
                limits = {"moderate": (4, 9), "large": (14, 38), "extreme": (70, 165)}
                lo, hi = limits[band]
                measures[("send", "receive", "connections").index(axis)] *= rng.uniform(lo, hi)

            tx, rx, count = [max(1, int(x + 0.5)) for x in measures]
            key = "f" + str(next(ids))
            row = dict(id=key, ts=stamp.isoformat().replace("+00:00", "Z"),
                       kind="flow", host=alias, peer=peer, bytes_out=tx,
                       bytes_in=rx, connections=count)
            if t < HISTORY:
                history.append(row)
            else:
                observations.append(row)
                truth[key] = (positive, group, alias)
        assert not groups
    history.sort(key=lambda row: row["ts"])
    observations.sort(key=lambda row: row["ts"])
    assert len(truth) == len(observations) == OBSERVATIONS * len(HOSTS)
    return {"baseline": history, "events": observations, "policy": {"access": {}},
            "as_of": "2026-12-22"}, truth


def _fraction(numerator, denominator):
    return round(numerator / denominator, 6) if denominator else None


def _tally(keys, truth, flagged, assume=None):
    tp = tn = fp = fn = uncertain = flagged_uncertain = 0
    for key in keys:
        positive = truth[key][0]
        hit = key in flagged
        if positive is None:
            uncertain += 1
            flagged_uncertain += hit
            positive = assume
        if positive is True:
            tp += hit
            fn += not hit
        elif positive is False:
            fp += hit
            tn += not hit
    return {"events": len(keys), "scored": tp + tn + fp + fn, "tp": tp, "tn": tn,
            "fp": fp, "fn": fn, "precision": _fraction(tp, tp + fp),
            "recall": _fraction(tp, tp + fn), "f1": _fraction(2 * tp, 2 * tp + fp + fn),
            "false_positive_rate": _fraction(fp, fp + tn), "uncertain": uncertain,
            "uncertain_flagged": flagged_uncertain}


def _score(prefix, findings, truth):
    flagged = set()
    matched = empty = 0
    for finding in findings:
        if not finding["rule"].startswith(prefix):
            continue
        matched += 1
        ids = finding["event_ids"]
        if not isinstance(ids, list) or any(not isinstance(x, str) for x in ids):
            raise ValueError("Each matching finding must identify events by string ID")
        if not ids:
            empty += 1
        flagged.update(ids)

    def breakdown(axis):
        result = {}
        for label in sorted({row[axis] for row in truth.values()}):
            keys = {k for k, v in truth.items() if v[axis] == label}
            result[label] = _tally(keys, truth, flagged)
        return result

    keys = set(truth)
    return {**_tally(keys, truth, flagged), "prefix": prefix,
            "matching_findings": matched, "findings_without_ids": empty,
            "flagged_events": len(flagged & keys), "unmatched_ids": sorted(flagged - keys),
            "by_group": breakdown(1), "by_host": breakdown(2),
            "sensitivity": {"uncertain_as_ordinary": _tally(keys, truth, flagged, False),
                            "uncertain_as_deviations": _tally(keys, truth, flagged, True)}}


def run():
    from watch_dawg_defense import analyze_case
    case, labels = _build()
    history_size = len(case["baseline"])
    digest = hashlib.sha256(json.dumps(case, sort_keys=True).encode()).hexdigest()
    findings = list(analyze_case(case)["findings"])
    return {
        "benchmark": REVISION, "seed": SEED,
        "benchmark_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "case_sha256": digest, "history_flows": history_size, "events": len(labels),
        "net_all": _score("net_", findings, labels),
        "net_ml_only": _score("net_ml_", findings, labels),
        "assumptions": [
            "Synthetic historical and held-out flow windows only. This is a detector check, not an incident estimate.",
            "The model receives the records without truth labels. The application chooses its own thresholds.",
            "Each matching evaluation ID counts once. Unmatched IDs and findings without IDs are reported separately.",
            "Combined network rules already include ML findings. The two counts cannot be added together.",
            "Ordinary activity includes recurring exchanges and unfamiliar destinations at normal volumes.",
            "Positives are injected changes times noisy expected workload. They may overlap normal observations.",
            "Send, receive, or connection counts grow by 4-9x, 14-38x or 70-165x on positive windows.",
            "Uncertain project and busier-day windows have no reliable label. Primary metrics exclude both.",
            "Sensitivity tables reclassify all uncertain windows each way. Null ratios have a zero denominator.",
            "The model cannot determine intent or authorization from these measurements. No live systems are exercised.",
        ],
    }


def main():
    print(json.dumps(run(), indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
