"""Frozen transfer check on independent fictional owner networks.

Run from the application root via python -m validation.defense_transfer.
Only baseline and unlabelled event records reach each analyzer invocation.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
from random import Random

VERSION = "independent-flow-transfer-v1"
SEEDS = (2604527, 10414387, 77203519)
PER_DAY = 24
TRAIN_DAYS = 7
TEST_DAYS = 11

# Per-host modes are selected separately in each fictional organization.
# The last three values describe a recurring, approved high-load job.
ROLES = (
    ("print",    310000,   17000,   8, 17,  4,  3),
    ("media",   5900000, 1410000,  22,  8,  8,  1),
    ("metrics",   21000,  190000, 140,  1,  4,  7),
    ("batch",     83000, 4010000,  43,  3, 11,  2),
    ("gateway",  240000,  670000, 220,  3,  2,  5),
    ("support",   64000,   34000,   4,  6,  9,  2),
    ("display",   13500, 1100000,  31,  2,  9,  1),
    ("survey",   980000,   13000,  13, 13,  1,  2),
)


def _design(rng):
    # Hidden labels arise from changes in a latent process, never from scores.
    # A two-window change can coincide with a routine job or a local trough.
    positions = {}
    starts = list(range(0, PER_DAY * TEST_DAYS - 1, 3))
    rng.shuffle(starts)
    for axis in ("send", "receive", "connections"):
        for level, span, lo, hi in (
            ("moderate", 2, 3.5, 6.5), ("moderate", 1, 4, 7),
            ("substantial", 2, 8, 17), ("major", 1, 25, 85),
        ):
            shift = starts.pop()
            magnitude = math.exp(rng.uniform(math.log(lo), math.log(hi)))
            for offset in range(span):
                positions[shift + offset] = (axis + "_" + level, True, axis, magnitude)
    for group, axis in (("unspecified_job", "mixed"), ("unknown_demand", "connections")):
        for _ in range(4):
            positions[starts.pop()] = (group, None, axis, rng.uniform(2.2, 5.8))
    return positions


def _generate(seed, site):
    rng = Random(seed)
    truth = {}
    stream = []
    reference = []
    start = datetime(2026, 12, 3, tzinfo=timezone.utc)
    ids = iter(rng.sample(range(1_000_000, 9_999_999), PER_DAY * (TRAIN_DAYS + TEST_DAYS) * 5))
    for index, role in enumerate(rng.sample(ROLES, 5)):
        name, tx, rx, sessions, job_tx, job_rx, job_sessions = role
        host = f"station-{site}-{name}"
        profile = [tx * rng.uniform(0.62, 1.72), rx * rng.uniform(0.6, 1.55),
                   sessions * rng.uniform(0.74, 1.4)]
        scale = rng.uniform(0.6, 1.1)
        daily_job_hour = rng.randrange(23)
        shift_start = rng.randrange(5, 13)
        plan = _design(rng)
        hidden_pressure = 0.0
        for day in range(TRAIN_DAYS + TEST_DAYS):
            day_factor = rng.triangular(0.72, 1.47, 0.98)
            if day % 7 in (2, 3):
                day_factor *= 0.71
            for hour in range(PER_DAY):
                tick = (day - TRAIN_DAYS) * PER_DAY + hour
                active = shift_start <= hour < shift_start + 8
                scheduled = hour in (daily_job_hour, daily_job_hour + 1)
                hidden_pressure = 0.67 * hidden_pressure + rng.uniform(-0.34, 0.34)
                load = day_factor * (1.42 if active else 0.81) * math.exp(hidden_pressure)
                # Changes in legitimate post-history volume have no incident label.
                expanded = day >= TRAIN_DAYS + 5 and index in (1, 4)
                if expanded:
                    load *= 1.24
                peer_num = rng.choice((1, 1, 2, 2, 2, 3, 4))
                peer = f"192.0.2.{index * 10 + peer_num}"
                growth = (1, 1, 1)
                group = "shift" if active else "quiet"
                if expanded:
                    group = "ordinary_growth"
                if scheduled:
                    group = "scheduled_job"
                    peer = f"203.0.113.{12 + index}"
                    growth = job_tx, job_rx, job_sessions
                elif tick >= 0 and rng.random() < 0.045:
                    group = "peer_rotation"
                    peer = f"198.51.100.{20 * index + rng.randint(1, 19)}"
                values = []
                for j, median in enumerate(profile):
                    jitter = rng.triangular(-0.85, 0.85, 0) * scale
                    elasticity = (1.0, 0.82, 0.69)[j]
                    values.append(median * growth[j] * load**elasticity * math.exp(jitter))
                flag = False
                if tick in plan:
                    group, flag, axis, change = plan[tick]
                    if axis == "mixed":
                        values[0] *= change
                        values[1] *= change
                    else:
                        values[("send", "receive", "connections").index(axis)] *= change
                # Concurrent records on separate hosts share a collection timestamp.
                stamp = start + timedelta(days=day, hours=hour)
                uid = f"v{site}-{next(ids)}"
                out_count, in_count, count = (max(1, round(v)) for v in values)
                event = {"id": uid, "host": host, "kind": "flow", "peer": peer,
                         "ts": stamp.isoformat().replace("+00:00", "Z"),
                         "bytes_out": out_count, "bytes_in": in_count, "connections": count}
                if tick < 0:
                    reference.append(event)
                else:
                    stream.append(event)
                    truth[uid] = (flag, group, host, "scheduled" if scheduled else "unscheduled")
    for dataset in (reference, stream):
        dataset.sort(key=lambda event: (event["ts"], event["id"]))
    assert len(stream) == len(truth) == 5 * PER_DAY * TEST_DAYS
    assert len(reference) == 5 * PER_DAY * TRAIN_DAYS
    return {"baseline": reference, "events": stream, "policy": {"access": {}},
            "as_of": "2026-12-22"}, truth


def _ratio(num, den):
    return round(num / den, 7) if den else None


def _matrix(keys, labels, hits, substitute=None):
    ambiguous = ambiguous_alerts = tp = fp = tn = fn = 0
    for uid in keys:
        actual = labels[uid][0]
        alarm = uid in hits
        if actual is None:
            ambiguous += 1
            ambiguous_alerts += alarm
            actual = substitute
        if actual is True:
            tp += alarm
            fn += not alarm
        elif actual is False:
            fp += alarm
            tn += not alarm
    return {"events": len(keys), "scored": tp + fp + tn + fn, "tp": tp,
            "fp": fp, "tn": tn, "fn": fn, "precision": _ratio(tp, tp + fp),
            "recall": _ratio(tp, tp + fn), "false_positive_rate": _ratio(fp, fp + tn),
            "f1": _ratio(2 * tp, 2 * tp + fp + fn), "uncertain": ambiguous,
            "uncertain_flagged": ambiguous_alerts}


def _summarize(labels, hits):
    ids = set(labels)
    result = _matrix(ids, labels, hits)
    for dimension, field in enumerate(("by_group", "by_host", "by_schedule"), 1):
        indexed = {}
        for key, row in labels.items():
            indexed.setdefault(row[dimension], set()).add(key)
        result[field] = {k: _matrix(group, labels, hits) for k, group in indexed.items()}
    result["sensitivity"] = {
        "uncertain_as_ordinary": _matrix(ids, labels, hits, False),
        "uncertain_as_deviations": _matrix(ids, labels, hits, True),
    }
    result["flagged_events"] = len(hits & ids)
    return result


def run():
    from watch_dawg_defense import analyze_case
    paths = {"net_all": "net_", "net_ml_only": "net_ml_"}
    labels = {}
    hits = {k: set() for k in paths}
    site_reports = []
    history_count = 0
    for site, seed in enumerate(SEEDS, start=1):
        case, truth = _generate(seed, site)
        if set(labels).intersection(truth):
            raise ValueError("Non-unique holdout identifier")
        labels.update(truth)
        history_count += len(case["baseline"])
        report = {"site": site, "seed": seed, "events": len(truth),
                  "history_flows": len(case["baseline"]),
                  "case_sha256": sha256(json.dumps(case, sort_keys=True).encode()).hexdigest()}
        findings = list(analyze_case(case)["findings"])
        for name, prefix in paths.items():
            local_hits = set()
            empty = 0
            for finding in findings:
                if finding["rule"].startswith(prefix):
                    ids = finding["event_ids"]
                    if not isinstance(ids, list) or any(not isinstance(x, str) for x in ids):
                        raise ValueError("Invalid event ID list in detector output")
                    empty += not ids
                    local_hits.update(ids)
            report[name] = _matrix(set(truth), truth, local_hits)
            report[name]["unmatched_ids"] = sorted(local_hits - truth.keys())
            report[name]["findings_without_ids"] = empty
            hits[name].update(local_hits.intersection(truth))
        site_reports.append(report)
    assert len(labels) >= 3000
    return {"benchmark": VERSION,
            "benchmark_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "events": len(labels), "history_flows": history_count, "sites": site_reports,
            **{k: _summarize(labels, v) for k, v in hits.items()},
            "assumptions": [
                "Three fictional organizational settings, each analyzed separately at application defaults.",
                "No labels, scores from earlier runs, thresholds or fitting directives are supplied.",
                "Counts are pooled per evaluation event, not per incident. Adjacent records can share a cause.",
                "Each matching ID counts once per site and rule family. ML is a subset of all network alerts.",
                "Wrong-site and unmatched IDs and empty alerts are reported separately by site.",
                "Truth records a generated deviation from the unobserved ordinary value for that window.",
                "Moderate effects multiply one measure by 3.5-7, substantial by 8-17, major by 25-85.",
                "Ordinary variation includes weekday demand, correlated pressure, shifts, growth, jobs and peer rotation.",
                "Concurrent activities can coincide. A shifted quiet interval can resemble a routine busy one.",
                "Ambiguous windows are excluded from primary matrices. Sensitivity tables assign each possible label.",
                "Zero-denominator metrics are null. Classification does not determine intent, attribution or compromise.",
                "Synthetic results cannot establish operational accuracy, authorization or reward eligibility.",
            ]}


def main():
    print(json.dumps(run(), sort_keys=True, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
