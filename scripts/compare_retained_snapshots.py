"""Verify retained diagnostic receipts before comparing two aggregate snapshots.

This offline script does not establish a trend, infer outages from missing data,
or fetch any network resource. The caller must independently download the exact
completed run's artifact through the authorized GitHub API and verify its ZIP
digest before extraction. The manifest here verifies the extracted retained files.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re


MAX_BYTES = 4_000_000
SHA = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SAFE_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")


def read_bounded(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or non-regular retained file")
    with path.open("rb") as handle:
        raw = handle.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("retained file exceeds bound")
    return raw


def from_json(raw):
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("JSON object required")
    return data


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("missing timestamp")
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        raise ValueError("timestamp lacks timezone")
    return instant.astimezone(timezone.utc)


def verify_prior(prior_dir, expected_run, expected_commit):
    manifest = from_json(read_bounded(prior_dir / "manifest.json"))
    if (not str(expected_run).isdigit() or not COMMIT.fullmatch(expected_commit)
            or manifest.get("run_id") != str(expected_run) or manifest.get("commit") != expected_commit):
        raise ValueError("prior manifest run or commit did not match the explicitly requested artifact")
    generated = timestamp(manifest.get("generated_at"))
    entries = manifest.get("files")
    if not isinstance(entries, dict) or len(entries) > 100:
        raise ValueError("invalid manifest retained file list")
    checks, verified = {}, {}
    for name, entry in entries.items():
        if not isinstance(name, str) or not SAFE_NAME.fullmatch(name) or name in (".", "..", "manifest.json"):
            raise ValueError("unapproved manifest path")
        if not isinstance(entry, dict):
            raise ValueError("invalid manifest file entry")
        if "retained_sha256" not in entry or "retained_bytes" not in entry:
            # The manifest may also list hashes of source originals never
            # exported to the aggregate artifact. Do not imply verification.
            checks[name] = {"status": "original_receipts_not_retained" if "receipts" in entry else "no_retained_hash"}
            continue
        digest, size = entry["retained_sha256"], entry["retained_bytes"]
        try:
            if not isinstance(digest, str) or not SHA.fullmatch(digest) or type(size) is not int or not 0 <= size <= MAX_BYTES:
                raise ValueError("invalid retained hash metadata")
            raw = read_bounded(prior_dir / name)
            if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
                raise ValueError("retained byte size or SHA256 mismatch")
        except (ValueError, OSError) as exc:
            checks[name] = {"status": "unverified", "error": str(exc)}
            continue
        checks[name] = {"status": "hash_verified", "sha256": digest, "bytes": size}
        verified[name] = raw
    # An actual mismatch of any retained entry invalidates baseline use. Merely
    # listed source-original hash receipts are not retained and are excluded.
    valid = bool(verified) and not any(check["status"] == "unverified" for check in checks.values())
    if not valid:
        verified = {}
    return manifest, {"status": "verified" if valid else "incomplete_or_invalid", "run_id": str(expected_run),
                      "commit": expected_commit, "generated_at_utc": generated.isoformat(),
                      "files": checks}, verified


def _fraction(value):
    return type(value) in (float, int) and math.isfinite(value) and 0 <= value <= 1


def power_reading(report):
    if report.get("schema") != "watch-dawg-public-feed-report-v1" or report.get("region") != "MO":
        raise ValueError("not a Missouri public-feed report")
    checks = report.get("verification", {}).get("feed_checks", {})
    failures = report.get("source_failures")
    if (not isinstance(checks, dict) or not isinstance(checks.get("power"), dict)
            or checks["power"].get("status") != "response_validated" or not isinstance(failures, dict)
            or "power" in failures):
        raise ValueError("power source did not validate")
    values = report.get("aggregate_readings", {})
    reading = values.get("power") if isinstance(values, dict) else None
    if not isinstance(reading, dict) or reading.get("state") != report["region"]:
        raise ValueError("no matching aggregate power snapshot")
    if (reading.get("coverage_status") != "reported" or not _fraction(reading.get("coverage"))
            or reading["coverage"] <= 0):
        raise ValueError("provider coverage not reported and comparable")
    if (type(reading.get("customers_out")) is not int or reading["customers_out"] < 0
            or not _fraction(reading.get("share_out"))):
        raise ValueError("invalid aggregate power figures")
    if (not isinstance(reading.get("source"), str) or not reading["source"]
            or reading.get("source_url") != "https://poweroutmap.com/api/v1/outages/states/MO"):
        raise ValueError("unexpected power snapshot source")
    observed, collected = timestamp(reading.get("observed_at_utc")), timestamp(report.get("collected_at_utc"))
    if not -300 <= (collected - observed).total_seconds() <= 5400:
        raise ValueError("power snapshot was stale or future-dated when collected")
    return reading, observed, collected


def compare_power(prior_report, current_report, manifest):
    a, observed_a, collected_a = power_reading(prior_report)
    b, observed_b, collected_b = power_reading(current_report)
    if manifest.get("actual_process_exit_codes", {}).get("watch-dawg") != 0:
        raise ValueError("prior standalone collector successful exit not established")
    if any(a[k] != b[k] for k in ("state", "source", "source_url", "coverage", "coverage_status")):
        raise ValueError("source, state, or reported coverage changed")
    if not observed_a < observed_b or not collected_a < collected_b or collected_a > timestamp(manifest.get("generated_at")):
        raise ValueError("snapshot times do not establish distinct prior/current observations")
    return {"status": "two_comparable_snapshots", "prior": a, "current": b,
            "elapsed_hours": round((observed_b - observed_a).total_seconds() / 3600, 3),
            "customers_out_delta": b["customers_out"] - a["customers_out"],
            "share_out_delta_percentage_points": round((b["share_out"] - a["share_out"]) * 100, 5),
            "limits": "Two observations are not a historical trend. Equal provider-reported coverage fraction does not establish identical underlying utility participation or full statewide coverage."}


def validated_prosper(raw, manifest):
    data = from_json(raw)
    if data.get("schema") != "prosper-public-opportunity-evidence-v1" or not isinstance(data.get("sources"), list):
        raise ValueError("prior Prosper receipt schema mismatch")
    if timestamp(data.get("collected_at_utc")) > timestamp(manifest.get("generated_at")):
        raise ValueError("prior Prosper receipt postdates manifest")
    ids = set()
    for row in data["sources"]:
        if (not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]
                or row["id"] in ids or not isinstance(row.get("semantic_signature"), str)
                or not SHA.fullmatch(row["semantic_signature"])):
            raise ValueError("prior Prosper receipt has invalid identity/signature")
        ids.add(row["id"])
    if not ids:
        raise ValueError("prior Prosper receipt contains no opportunities")
    return data


def compare(prior_dir, prior_run_id, prior_commit, current_file, baseline_path):
    result = {"schema": "watch-dawg-retained-snapshot-comparison/v1", "generated_at_utc": datetime.now(timezone.utc).isoformat(),
              "prior_run_id": str(prior_run_id), "prior_commit": prior_commit,
              "maximal_claim": "At most a two-point comparison; no trend, regional all-clear, or causal attribution."}
    try:
        manifest, report, retained = verify_prior(prior_dir, prior_run_id, prior_commit)
        result["prior_manifest"] = report
    except (ValueError, OSError, TypeError, KeyError) as exc:
        manifest, retained = {}, {}
        result["prior_manifest"] = {"status": "unavailable_or_invalid", "error": str(exc)[:240]}
    try:
        if "watch-dawg.json" not in retained:
            raise ValueError("prior Watch-Dawg receipt not hash verified")
        result["power_comparison"] = compare_power(from_json(retained["watch-dawg.json"]), from_json(read_bounded(current_file)), manifest)
    except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        result["power_comparison"] = {"status": "unavailable_or_not_comparable", "reason": str(exc)[:240],
                                      "limits": "No historical trend or comparison inferred from missing, changed, or unverifiable coverage."}
    try:
        if "prosper.json" not in retained:
            raise ValueError("prior Prosper receipt not hash verified")
        data = validated_prosper(retained["prosper.json"], manifest)
        baseline_path.parent.mkdir(parents=True, exist_ok=True)
        with baseline_path.open("xb") as handle:  # never overwrite a stale/unverified file
            handle.write(retained["prosper.json"])
        result["prosper_baseline"] = {"status": "hash_verified_and_copied", "source_rows": len(data["sources"]),
                                      "sha256": hashlib.sha256(retained["prosper.json"]).hexdigest()}
    except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError) as exc:
        result["prosper_baseline"] = {"status": "unavailable_or_invalid", "reason": str(exc)[:240]}
    result["status"] = "compared_and_baseline_verified" if (result["power_comparison"]["status"] == "two_comparable_snapshots" and result["prosper_baseline"]["status"] == "hash_verified_and_copied") else "coverage_incomplete"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior-dir", type=Path, required=True)
    parser.add_argument("--prior-run-id", required=True)
    parser.add_argument("--prior-commit", required=True)
    parser.add_argument("--current-watch-dawg", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--verified-prosper-baseline", type=Path, required=True)
    args = parser.parse_args()
    # A caller must not consume a preexisting baseline as if we verified it.
    if args.verified_prosper_baseline.exists() or args.verified_prosper_baseline.is_symlink():
        parser.error("verified Prosper baseline destination already exists; use a fresh path")
    receipt = compare(args.prior_dir, args.prior_run_id, args.prior_commit, args.current_watch_dawg, args.verified_prosper_baseline)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("RETAINED_SNAPSHOT_COMPARISON " + json.dumps(receipt, sort_keys=True))
    # Missing coverage is a receipt outcome, not a failed execution; callers
    # decide separately whether their coverage standard requires completion.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
