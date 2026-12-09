"""Offline-first, evidence-preserving correlation of independently collected signals.

No active probing, scraping, geolocation, attribution, or claim of hidden intent.
Inputs are JSON observations from authorized, separately verified collectors.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path

ALLOWED = {"power", "communications", "military_public", "emergency_action"}
MAX_OBSERVATIONS = 10000
WINDOW_SECONDS = 3600


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_time(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be ISO-8601 text")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp requires a timezone")
    return dt.astimezone(timezone.utc)


def validate(item):
    if not isinstance(item, dict):
        raise ValueError("each observation must be an object")
    required = ("timestamp", "region", "signal", "source_id", "source_url", "description")
    if any(not isinstance(item.get(k), str) or not item[k].strip() for k in required):
        raise ValueError("observation missing required text fields")
    if item["signal"] not in ALLOWED:
        raise ValueError("unsupported signal category")
    if len(canonical(item)) > 16000:
        raise ValueError("observation too large")
    parse_time(item["timestamp"])
    if not item["source_url"].startswith(("https://", "http://")):
        raise ValueError("source_url must be an HTTP(S) URL")
    if not isinstance(item.get("independent", False), bool):
        raise ValueError("independent must be a boolean")
    return item


def analyze(observations):
    """Emit review candidates, never predictions of coup, sabotage, or martial law."""
    if not isinstance(observations, list) or len(observations) > MAX_OBSERVATIONS:
        raise ValueError("expected list of at most 10000 observations")
    validated = [validate(x) for x in observations]
    # Deterministically preserve raw records with content hashes for later verification.
    receipts = []
    for item in validated:
        receipts.append({"sha256": hashlib.sha256(canonical(item).encode("utf-8")).hexdigest(),
                         "observation": item})
    groups = defaultdict(list)
    for index, item in enumerate(validated):
        # Hour-bucket grouping is deliberately conservative: no fuzzy geographic inference.
        bucket = int(parse_time(item["timestamp"]).timestamp()) // WINDOW_SECONDS
        groups[(item["region"].strip().casefold(), bucket)].append(index)
    candidates = []
    for (region, bucket), indices in sorted(groups.items()):
        signals = {validated[i]["signal"] for i in indices}
        independent = {validated[i]["source_id"].strip().casefold()
                       for i in indices if validated[i].get("independent", False)}
        # Require multiple distinct sources AND both power and communications.
        if {"power", "communications"} <= signals and len(independent) >= 2:
            candidates.append({
                "region": region,
                "window_start_utc": datetime.fromtimestamp(
                    bucket * WINDOW_SECONDS, timezone.utc).isoformat(),
                "classification": "review_required",
                "reason": "Power and communications observations overlap in a time and region bucket; cause unknown.",
                "independent_source_count": len(independent),
                "receipt_sha256": sorted(receipts[i]["sha256"] for i in indices),
                "signals": sorted(signals),
            })
    return {
        "schema": "watch-dawg-independent-signals-v1",
        "finding_policy": "Correlation is not proof of intent, sabotage, military action, or a coup.",
        "observation_count": len(validated),
        "receipts": receipts,
        "review_candidates": candidates,
    }


def main():
    parser = argparse.ArgumentParser(description="Correlate separately collected public observations")
    parser.add_argument("input", type=Path, help="JSON array of observations")
    parser.add_argument("--output", type=Path, help="Write result to a new or existing file")
    args = parser.parse_args()
    result = analyze(json.loads(args.input.read_text(encoding="utf-8")))
    output = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
