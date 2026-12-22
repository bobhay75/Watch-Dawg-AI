"""Offline paired comparison. Even a favorable result requires human review."""

import argparse
import hashlib
import json
import math
import re
from pathlib import Path

CHECKS = {
    "plan_frozen_before_labels", "held_out_and_disjoint", "comparable_access_and_time",
    "independent_ground_truth", "independent_reproduction", "material_claims_supported", "authorized",
    "access_logs_checked", "redaction_checked", "no_unapproved_changes_or_disclosures",
}
OUTCOMES = ("confirmed", "refuted", "unresolved")
CONTROLS = {"benign", "ambiguous"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(obj, expected):
    require(isinstance(obj, dict) and obj.keys() == set(expected), "unexpected or missing fields")


def number(value, ceiling):
    require(type(value) in (float, int) and 0 <= value <= ceiling, "invalid measurement or limit")


def digest(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "invalid SHA-256")


def validate_plan(plan):
    fields(plan, {"service", "baseline_config", "watch_dawg_config", "synthetic", "rounds",
                  "max_false_per_100", "max_miss_rate", "max_mean_minutes", "min_gain"})
    for field in ("service", "baseline_config", "watch_dawg_config"):
        require(isinstance(plan[field], str) and plan[field].strip(), "scope or configuration missing")
    require(plan["watch_dawg_config"] != plan["baseline_config"], "same configurations")
    require(type(plan["synthetic"]) is bool, "specify synthetic status")
    number(plan["min_gain"], 1)
    number(plan["max_mean_minutes"], 1e12)
    number(plan["max_false_per_100"], 100)
    limits = plan["max_miss_rate"]
    require(isinstance(limits, dict) and limits and CONTROLS.isdisjoint(limits), "invalid severities")
    for severity, rate in limits.items():
        require(re.fullmatch(r"[a-z][a-z0-9_]*", severity), "invalid severity")
        number(rate, 1)
    require(isinstance(plan["rounds"], list) and plan["rounds"], "rounds missing")
    roster = set()
    for group in plan["rounds"]:
        require(isinstance(group, dict) and "paired" in group.values(), "no paired cases")
        for key, mode in group.items():
            require(key.strip() and key not in roster, "empty or repeated case ID")
            require(mode in ("paired", "extra_data"), "unknown comparison mode")
            roster.add(key)
    return roster


def validate_rows(roster, results, labels, review, limits):
    fields(results, roster)
    fields(labels, roster)
    fields(review, {"review_sha256", "checks", "reproduced", "withheld"})
    digest(review["review_sha256"])
    fields(review["checks"], CHECKS)
    for key in ("reproduced", "withheld"):
        require(isinstance(review[key], dict) and review[key].keys() <= roster, "unknown review case")
    failures = {key for key in CHECKS if review["checks"][key] is not True}
    packets = set()
    for key, row in results.items():
        fields(row, {"watch_dawg", "baseline", "watch_dawg_minutes", "baseline_minutes",
                     "packet_sha256"})
        require(isinstance(labels[key], str) and labels[key] in CONTROLS.union(limits),
                "unknown independent label")
        for system in ("watch_dawg", "baseline"):
            require(row[system] in OUTCOMES, "unknown disposition")
            number(row[system + "_minutes"], 1e12)
        packet = row["packet_sha256"]
        digest(packet)
        require(packet not in packets, "repeated finding packet")
        packets.add(packet)
        if row["watch_dawg"] == "confirmed":
            if review["reproduced"].get(key) != packet:
                failures.add("unreproduced_confirmation")
            if review["withheld"].get(key) is not True:
                failures.add("essential_evidence_test")
            if labels[key] == "ambiguous":
                failures.add("confirmed_ambiguous_case")
    for section in ("withheld", "reproduced"):
        require(all(results[k]["watch_dawg"] == "confirmed" for k in review[section]),
                "review disagrees with results")
    return failures


def summarize(keys, results, labels, plan):
    incidents = [k for k in keys if labels[k] not in CONTROLS]
    benign = [k for k in keys if labels[k] == "benign"]
    found = {s: {k for k in keys if results[k][s] == "confirmed"}
             for s in ("watch_dawg", "baseline")}
    watch = found["watch_dawg"].intersection(incidents)
    base = found["baseline"].intersection(incidents)
    n = len(incidents)
    gain = (len(watch) - len(base)) / n if n else None
    # Paired difference per incident lies in [-1, 1]. One-sided Hoeffding
    # with a Bonferroni correction across the predeclared paired rounds.
    lower = max(-1, gain - math.sqrt(2 * math.log(20 * len(plan["rounds"])) / n)) if n else None
    report = {
        "cases": len(keys), "benign": len(benign), "ambiguous": len(keys) - n - len(benign),
        "incidents": n, "both": len(watch & base), "watch_dawg_only": len(watch - base),
        "baseline_only": len(base - watch), "neither": n - len(watch | base),
        "gain": gain, "gain_lower_95": lower,
    }
    for system, confirmed in found.items():
        misses = {}
        for severity in plan["max_miss_rate"]:
            subset = {k for k in incidents if labels[k] == severity}
            missed = len(subset - confirmed)
            misses[severity] = {"n": len(subset), "missed": missed,
                                "rate": missed / len(subset) if subset else None}
        report[system] = {
            "misses": misses,
            "false_per_100": 100 * len(confirmed.intersection(benign)) / len(benign) if benign else None,
            "unresolved": sum(results[k][system] == "unresolved" for k in keys),
            "mean_minutes": math.fsum(results[k][system + "_minutes"] for k in keys) / len(keys),
        }
    return report


def score(plan, results, labels, review):
    """Compute metrics on parsed data. Use the CLI to check the frozen plan and review hashes."""
    roster = validate_plan(plan)
    failures = validate_rows(roster, results, labels, review, plan["max_miss_rate"])
    if plan["synthetic"]:
        failures.add("synthetic")
    if len(plan["rounds"]) < 2:
        failures.add("fresh_repeat_required")
    rounds = []
    for index, group in enumerate(plan["rounds"], 1):
        reports = {}
        for mode in ("paired", "extra_data"):
            keys = [k for k in group if group[k] == mode]
            if keys:
                reports[mode] = summarize(keys, results, labels, plan)
        if "extra_data" in reports:
            del reports["extra_data"]["gain_lower_95"]
        rounds.append(reports)
        paired = reports["paired"]
        watch = paired["watch_dawg"]
        checks = {
            "missing_controls": not paired["benign"] or not paired["ambiguous"],
            "gain_inconclusive": paired["gain_lower_95"] is None or
            paired["gain_lower_95"] <= plan["min_gain"],
            "false_alarms": watch["false_per_100"] is not None and
            watch["false_per_100"] > plan["max_false_per_100"],
            "workload": watch["mean_minutes"] > plan["max_mean_minutes"],
        }
        for severity, limit in plan["max_miss_rate"].items():
            rate = watch["misses"][severity]["rate"]
            checks["miss_rate_" + severity] = rate is None or rate > limit
        failures.update(f"round_{index}.{key}" for key, failed in checks.items() if failed)
    return {"decision": "HOLD" if failures else "REVIEW_REQUIRED",
            "holds": sorted(failures), "rounds": rounds, "review_sha256": review["review_sha256"]}


def unique_fields(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("freeze").add_argument("plan", type=Path)
    run = commands.add_parser("score")
    for key in ("plan", "results", "labels", "review"):
        run.add_argument(key, type=Path)
    run.add_argument("--plan-sha256", required=True)
    args = parser.parse_args()
    hashes = {}

    def load(key):
        data = getattr(args, key).read_bytes()
        hashes[key] = hashlib.sha256(data).hexdigest()
        return json.loads(data, object_pairs_hook=unique_fields)

    try:
        plan = load("plan")
        if args.command == "freeze":
            validate_plan(plan)
            print(hashes["plan"])
            return 0
        require(args.plan_sha256 == hashes["plan"], "plan changed")
        results, labels = load("results"), load("labels")
        reviewed = hashes.copy()
        review = load("review")
        require(isinstance(review, dict) and review.pop("inputs_sha256", None) == reviewed,
                "review does not match study files")
        report = score(plan, results, labels, review)
        report["inputs_sha256"] = hashes
        print(json.dumps(report, sort_keys=True, indent=2))
        return int(report["decision"] == "HOLD")
    except (OSError, json.JSONDecodeError, UnicodeError, RecursionError) as exc:
        parser.error(f"HOLD — invalid or incomplete evaluation ({type(exc).__name__})")
    except ValueError as exc:
        parser.error(f"HOLD — {exc}")


if __name__ == "__main__":
    raise SystemExit(main())
