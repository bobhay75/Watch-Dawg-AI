"""Opt-in one-shot recovery using an authenticated local GitHub CLI."""
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

REPO = "bobhay75/Watch-Dawg-AI"
BRANCH = "diagnostic/fraud-watch-20261223"
WORKFLOW = ".github/workflows/fraud-watch-live.yml"
SOURCE = "https://api.usaspending.gov/api/v2/transactions/"
CENTRAL = ZoneInfo("America/Chicago")


def _require(ok, reason="GitHub evidence could not be verified"):
    if not ok:
        raise RuntimeError(reason)


def _head():
    try:
        result = subprocess.run(["git", "rev-parse", "--verify", "HEAD"],
                                cwd=Path(__file__).resolve().parent, capture_output=True,
                                text=True, timeout=5, check=False)
    except FileNotFoundError:
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _api(path, *, post=False, log=False):
    args = ["gh", "api", "--hostname", "github.com", "--method", "POST" if post else "GET",
            "-H", "Cache-Control: no-cache", f"repos/{REPO}/{path}"]
    result = subprocess.run(args, capture_output=True, text=True, check=False,
                            timeout=15, env=dict(os.environ, GH_PROMPT_DISABLED="1"))
    _require(result.returncode == 0, "GitHub CLI request failed")
    if not post:
        return result.stdout if log else json.loads(result.stdout)


def _check_run(run, sha, rid):
    _require(run["repository"]["full_name"] == run["head_repository"]["full_name"] == REPO
             and run["id"] == rid and run["head_sha"] == sha and run["head_branch"] == BRANCH
             and run["path"] == WORKFLOW and run["event"] == "push")


def _fetch(start, end):
    _require("GITHUB_ACTIONS" not in os.environ, "Fallback disabled inside GitHub Actions")
    today = datetime.now(CENTRAL).date()
    _require((start, end) == (today.replace(day=1).isoformat(), today.isoformat()),
             "Only the current Central month to date is supported")
    ref = _api(f"git/ref/heads/{BRANCH}")
    sha = ref["object"]["sha"]
    _require(ref["ref"] == f"refs/heads/{BRANCH}" and ref["object"]["type"] == "commit"
             and re.fullmatch("[0-9a-f]{40}", sha) and _head() in (None, sha))
    runs = _api(f"actions/workflows/fraud-watch-live.yml/runs?branch={BRANCH}&event=push&per_page=1")
    run, = runs["workflow_runs"]
    rid, attempt = run["id"], run["run_attempt"]
    _require(type(rid) is int and rid > 0 and type(attempt) is int and attempt > 0)
    _check_run(run, sha, rid)
    _require(run["status"] == "completed", "A run is already pending or active")
    path = f"actions/runs/{rid}"
    since = datetime.now(timezone.utc)
    deadline = time.monotonic() + 180
    _api(path + "/rerun", post=True)
    while True:
        _require(time.monotonic() < deadline, "GitHub run did not finish within the wait limit")
        time.sleep(5)
        state = _api(path)
        _check_run(state, sha, rid)
        _require(state["run_attempt"] in (attempt, attempt + 1))
        if state["run_attempt"] == attempt + 1 and state["status"] == "completed":
            _require(state["conclusion"] == "success", "GitHub run failed")
            break
    attempt += 1
    jobs = _api(f"{path}/attempts/{attempt}/jobs")
    _require(jobs["total_count"] == 1)
    job, = jobs["jobs"]
    _require(job["name"] == "live" and job["run_id"] == rid and job["run_attempt"] == attempt
             and job["head_sha"] == sha and job["status"] == "completed"
             and job["conclusion"] == "success" and type(job["id"]) is int and job["id"] > 0)
    log = _api(f"actions/jobs/{job['id']}/logs", log=True)
    line, = re.findall(r"^(?:[0-9T:.+-]+Z? +)?FRAUDWATCH_RESULT ([^\n]*)$", log, re.M)
    data = json.loads(line)
    stamp = datetime.fromisoformat(data["collected_at"])
    _require(stamp.utcoffset() == timedelta(0) and since <= stamp <= datetime.now(timezone.utc)
             and stamp.astimezone(CENTRAL).date() == today and data["source"] == SOURCE
             and data["start"] == start and data["end"] == end
             and data["run_id"] == str(rid) and data["attempt"] == str(attempt)
             and type(data["source_failures"]) is int and data["source_failures"] == 0
             and isinstance(data["rows"], list) and data["rows"]
             and all(isinstance(row, dict) and row for row in data["rows"]))
    return data


def fetch_fresh(start: str, end: str) -> dict:
    """Return one verified new result or raise a sanitized RuntimeError."""
    try:
        return _fetch(start, end)
    except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError,
            AttributeError, subprocess.SubprocessError, RecursionError):
        raise RuntimeError("GitHub fallback unavailable or evidence invalid") from None
