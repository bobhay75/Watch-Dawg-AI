"""Find the newest successful, attempt-specific Sentinel receipt on this branch."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import zipfile

if __package__:
    from .compare_retained_snapshots import MAX_BYTES, compare, timestamp, verify_prior
else:
    from compare_retained_snapshots import MAX_BYTES, compare, timestamp, verify_prior

BRANCH = "diagnostic/live-sentinel-20261214"
WORKFLOW = ".github/workflows/isolated-live-sentinel-evidence-v2.yml"
NAME = re.compile(r"sentinel-aggregate-evidence-([1-9][0-9]*)-([1-9][0-9]*)")
MAX_ARCHIVE = 8_000_000


def github(path):
    # Only the GitHub CLI receives the token. Never execute artifact contents.
    return subprocess.run(["gh", "api", "repos/" + os.environ["GITHUB_REPOSITORY"] + "/" + path],
                          check=True, timeout=30, stdout=subprocess.PIPE).stdout


def choose(artifacts, repo_id, current_id, current_attempt, get):
    candidates = []
    for item in artifacts:
        match = NAME.fullmatch(item.get("name", ""))
        ref = item.get("workflow_run") or {}
        if not match or item.get("expired") is not False or ref.get("head_branch") != BRANCH:
            continue
        run, attempt = map(int, match.groups())
        if (ref.get("repository_id") != repo_id or ref.get("head_repository_id") != repo_id
                or run != ref.get("id") or (run == current_id and attempt >= current_attempt)):
            continue
        candidates.append((timestamp(item["created_at"]), item, run, attempt))
    # A later startup failure can mask a successful attempt in the run summary.
    # Check the individual job for the exact attempt, including earlier reruns.
    # Preserve the newest eight checks. Cache per-run metadata and spend
    # saved requests on other runs before more attempts of the same run.
    # An hourly rerun storm otherwise hides every earlier baseline.
    ordered = sorted(candidates, key=lambda c: c[0], reverse=True)
    seen = {row[2] for row in ordered[:8]}
    distinct, extra = [], []
    for row in ordered[8:]:
        (extra if row[2] in seen else distinct).append(row)
        seen.add(row[2])
    metadata = {}
    remaining = 16  # previous ceiling: eight run and eight job requests
    for _, item, run, attempt in ordered[:8] + distinct + extra:
        sha = item["workflow_run"]["head_sha"]
        if run not in metadata:
            if remaining < 2:
                continue
            metadata[run] = get(f"actions/runs/{run}")
            remaining -= 1
        info = metadata[run]
        if (info.get("path") != WORKFLOW or info.get("id") != run or info.get("head_sha") != sha
                or info.get("head_branch") != BRANCH or info.get("event") not in ("push", "workflow_dispatch")
                or not re.fullmatch("[0-9a-f]{40}", sha)):
            continue
        if not remaining:
            break
        remaining -= 1
        jobs = get(f"actions/runs/{run}/attempts/{attempt}/jobs")
        if jobs["total_count"] != 1 or len(jobs["jobs"]) != 1:
            continue
        job = jobs["jobs"][0]
        if (job.get("name") == "evidence" and job.get("run_id") == run
                and job.get("head_sha") == sha and job.get("run_attempt") == attempt
                and job.get("status") == "completed" and job.get("conclusion") == "success"):
            return item, run, attempt, sha
    return None


def extract(raw, directory, selection):
    item, run, attempt, sha = selection
    if (len(raw) > MAX_ARCHIVE or len(raw) != item["size_in_bytes"]
            or "sha256:" + hashlib.sha256(raw).hexdigest() != item["digest"]):
        raise ValueError("prior archive digest or size mismatch")
    directory.mkdir()
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) > 64 or sum(m.file_size for m in members) > MAX_ARCHIVE:
            raise ValueError("prior archive out of bounds")
        for member in members:
            if not re.fullmatch(r"[A-Za-z0-9_-]+[.](?:json|tsv|svg)", member.filename) or member.file_size > MAX_BYTES:
                raise ValueError("invalid retained file")
            with (directory / member.filename).open("xb") as handle:
                handle.write(archive.read(member))
    manifest, result, verified = verify_prior(directory, run, sha)
    if (type(manifest.get("run_attempt")) is not int or manifest["run_attempt"] != attempt
            or result["status"] != "verified" or not {"watch-dawg.json", "prosper.json"} <= verified.keys()):
        raise ValueError("prior attempt or retained hashes did not verify")

    if manifest.get("actual_process_exit_codes", {}).get("defense-learning") == 0:
        return verified.get("defense-learning.json")
    return None


def main():
    root = Path(os.environ["RUNNER_TEMP"])
    evidence = root / "evidence"
    output = evidence / "snapshot-comparison.json"
    prior = root / "prior"
    baseline = root / "verified-prosper-baseline.json"
    if baseline.exists() or baseline.is_symlink():
        raise ValueError("unexpected existing baseline")

    def get(path):
        return json.loads(github(path))

    listing = get("actions/artifacts?per_page=100")
    selection = choose(listing["artifacts"], int(os.environ["GITHUB_REPOSITORY_ID"]),
                       int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"]), get)
    if selection is None:
        # Allow the first valid collection after retention expires to establish a
        # new baseline. Never fabricate a comparison or ignore integrity errors.
        result = {"schema": "watch-dawg-retained-snapshot-comparison/v1", "status": "coverage_incomplete",
                  "prior_manifest": {"status": "unavailable_or_invalid"},
                  "power_comparison": {"status": "unavailable_or_not_comparable"},
                  "prosper_baseline": {"status": "unavailable_or_invalid"},
                  "reason": "No eligible successful prior attempt found in bounded artifact history."}
        print("::warning::No eligible prior snapshot. Historical coverage incomplete.")
    else:
        item, run, attempt, sha = selection
        if not 0 < item["size_in_bytes"] <= MAX_ARCHIVE or type(item["id"]) is not int:
            raise ValueError("invalid prior archive metadata")
        learning = extract(github(f"actions/artifacts/{item['id']}/zip"), prior, selection)
        result = compare(prior, run, sha, evidence / "watch-dawg.json", baseline)
        result.update(prior_run_attempt=attempt, prior_artifact_id=item["id"], prior_archive_digest=item["digest"])
        if learning is not None:
            validated = root / "verified-learning"
            validated.mkdir()
            with (validated / "defense-learning.json").open("xb") as handle:
                handle.write(learning)
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("RETAINED_SNAPSHOT_COMPARISON", json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
