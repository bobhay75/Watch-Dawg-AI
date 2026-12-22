"""Seed-only repeats of the unchanged synthetic transfer generator and defaults.

Run from the project root with python -m validation.defense_replicates.
These are dependent simulations of one design, not independent field datasets.
"""
from hashlib import sha256
import json
from pathlib import Path
from statistics import median

from . import defense_transfer as transfer

TRANSFER_SHA256 = "6a576c55f14c75d2013fbfed92fd3c7c80a9cce1bafccb09679ec052ce47ed73"
REPLICAS = 20
FAMILIES = {"net_all": "net_", "net_ml_only": "net_ml_"}
COUNTS = ("events", "scored", "tp", "tn", "fp", "fn", "uncertain",
          "uncertain_flagged", "uncertain_unflagged", "unmatched_ids",
          "findings_without_ids", "flagged_events")


def _seed(replica, site):
    material = f"transfer-repeat-v1/{replica}/{site}".encode("ascii")
    return int.from_bytes(sha256(material).digest()[:6], "big")


def _replica(analyze_case, number):
    truth = {}
    history = 0
    hits = {name: set() for name in FAMILIES}
    missing = {name: 0 for name in FAMILIES}
    unmatched = {name: 0 for name in FAMILIES}
    seeds = [_seed(number, site) for site in (1, 2, 3)]
    for site, seed in enumerate(seeds, start=1):
        case, labels = transfer._generate(seed, site)
        history += len(case["baseline"])
        if truth.keys() & labels.keys():
            raise ValueError("Duplicate event ID across simulated sites")
        truth.update(labels)
        findings = list(analyze_case(case)["findings"])
        for family, prefix in FAMILIES.items():
            ids = set()
            for finding in findings:
                if not finding["rule"].startswith(prefix):
                    continue
                events = finding["event_ids"]
                if not isinstance(events, list) or any(not isinstance(i, str) for i in events):
                    raise ValueError("Expected event IDs as a list of strings")
                missing[family] += not events
                ids.update(events)
            unmatched[family] += len(ids - labels.keys())
            hits[family].update(ids & labels.keys())
    row = {"replica": number, "seeds": seeds, "history_flows": history, "events": len(truth)}
    for family in FAMILIES:
        metrics = transfer._matrix(set(truth), truth, hits[family])
        metrics["uncertain_unflagged"] = metrics["uncertain"] - metrics["uncertain_flagged"]
        metrics["flagged_events"] = len(hits[family])
        metrics["unmatched_ids"] = unmatched[family]
        metrics["findings_without_ids"] = missing[family]
        if metrics["flagged_events"] != metrics["tp"] + metrics["fp"] + metrics["uncertain_flagged"]:
            raise ValueError("Unexpected flagged-event count")
        row[family] = metrics
    return row


def _range(rows, field):
    values = [r[field] for r in rows if r[field] is not None]
    return {"min": min(values) if values else None,
            "median": round(median(values), 8) if values else None,
            "max": max(values) if values else None,
            "undefined": len(rows) - len(values)}


def _aggregate(rows):
    totals = {key: sum(row[key] for row in rows) for key in COUNTS}
    tp, fp, fn = totals["tp"], totals["fp"], totals["fn"]
    totals["recall"] = transfer._ratio(tp, tp + fn)
    totals["precision"] = transfer._ratio(tp, tp + fp)
    totals["f1"] = transfer._ratio(2 * tp, 2 * tp + fp + fn)
    totals["false_positive_rate"] = transfer._ratio(fp, fp + totals["tn"])
    ranges = {field: _range(rows, field) for field in
              ("recall", "precision", "fp", "fn", "uncertain_flagged", "uncertain_unflagged")}
    return {"pooled": totals, "across_replicas": ranges}


def run():
    from watch_dawg_defense import analyze_case
    digest = sha256(Path(transfer.__file__).read_bytes()).hexdigest()
    if digest != TRANSFER_SHA256:
        raise ValueError("Transfer benchmark fingerprint mismatch")
    seeds = {_seed(r, s) for r in range(1, REPLICAS + 1) for s in (1, 2, 3)}
    if len(seeds) != 3 * REPLICAS or seeds.intersection(transfer.SEEDS):
        raise ValueError("A seed was reused")
    rows = [_replica(analyze_case, number) for number in range(1, REPLICAS + 1)]
    return {"benchmark": "transfer-seed-repeats-v1", "transfer_sha256": digest,
            "benchmark_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
            "replicas": len(rows), "sites_per_replica": 3,
            "events": sum(row["events"] for row in rows),
            "history_flows": sum(row["history_flows"] for row in rows),
            **{name: _aggregate([row[name] for row in rows]) for name in FAMILIES},
            "runs": rows,
            "assumptions": [
                "Only seeds change. These are repetitions of a single synthetic design, not new independent datasets.",
                "Each replica combines three separately analyzed sites at unchanged defaults. Each evaluation ID counts once per family per site.",
                "Pooled metrics use summed event counts. Min, median and max use per-replica metrics, omitting undefined ratios.",
                "Uncertain flagged and unflagged windows are predicted positives and negatives without ground truth. Neither enters labeled metrics.",
                "The combined family includes the ML subset. Do not add these counts together.",
                "No deployment, live owner traffic, real-world detection rate or financial award is implied.",
            ]}


def main():
    print(json.dumps(run(), sort_keys=True, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
