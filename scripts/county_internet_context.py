"""Read only M-Lab's public county-level daily NDT aggregates.

URL and daily histogram fields are documented in
https://github.com/m-lab/stats-pipeline/blob/main/docs/api-structure.md
https://github.com/m-lab/stats-pipeline/blob/main/docs/format-schema.md
"""
from datetime import date, timezone
from hashlib import sha256
import json
import math
import re
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

BASE = "https://statistics.measurementlab.net/v0/NA/US/counties/"
COUNTIES = {"29209": "Stone", "29213": "Taney"}
MAX_BYTES = 6_000_000
LIMITS = ("Measurement Lab NDT daily samples by estimated county. Self-selected, delayed and "
          "potentially repeated. Never add to RIPE probe counts or infer household service or outages.")


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def fetch_bytes(url):
    if not re.fullmatch(re.escape(BASE) + r"(29209|29213)/20[0-9]{2}/histogram_daily_stats\.json", url):
        raise ValueError("unapproved source")
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "Watch-Dawg public aggregates/1"})
    with build_opener(NoRedirect).open(request, timeout=12) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("wrong response")
        return response.read(MAX_BYTES + 1)


class InvalidAggregate(ValueError):
    """Only internal fixed reason codes may be raised here."""


def summarize(raw, today, diagnostics=None):
    diagnostics = {} if diagnostics is None else diagnostics
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise InvalidAggregate("size")
    data = json.loads(raw)
    diagnostics["container"] = type(data).__name__
    if isinstance(data, list):
        diagnostics["rows"] = len(data)
        if data and isinstance(data[0], dict):
            diagnostics["field_types"] = {
                k: type(data[0][k]).__name__ if k in data[0] else "missing"
                for k in ("date", "bucket_min", "dl_samples_day", "ul_samples_day")
            }
    if not isinstance(data, list) or not 0 < len(data) <= 8 * 366:
        raise InvalidAggregate("schema")
    dated = {}
    for item in data:
        if not isinstance(item, dict):
            raise InvalidAggregate("row")
        day = date.fromisoformat(item["date"])
        if day.isoformat() != item["date"] or day.year != today.year or day > today:
            raise InvalidAggregate("date")
        if day < today:
            dated.setdefault(day, []).append(item)
    diagnostics["prior_days"] = len(dated)
    if not dated:
        raise InvalidAggregate("no_prior_day")
    latest = max(dated)
    rows = dated[latest]
    diagnostics["latest_buckets"] = len(rows)
    # The daily count is repeated across histogram buckets. Never sum it.
    if len(rows) != 8:
        raise InvalidAggregate("incomplete_histogram")
    lower = [r["bucket_min"] for r in rows]
    if (not all(type(v) in (int, float) and math.isfinite(v) and v >= 0 for v in lower)
            or len(set(lower)) != len(rows)):
        raise InvalidAggregate("invalid_histogram")
    counts = {}
    for key, output in (("dl_samples_day", "download_samples"), ("ul_samples_day", "upload_samples")):
        values = [r[key] for r in rows]
        if not all(type(v) is int and 0 <= v <= 100_000_000 for v in values) or len(set(values)) != 1:
            raise InvalidAggregate("inconsistent_daily_total")
        counts[output] = values[0]
    age = (today - latest).days
    status = "stale" if age > 7 else "sparse" if min(counts.values()) < 10 else "retrieved"
    return {"status": status, "observation_date": latest.isoformat(), "age_days": age, **counts}


def collect(now, fetch=fetch_bytes):
    today = now.astimezone(timezone.utc).date()
    result = {}
    for fips, county in COUNTIES.items():
        url = f"{BASE}{fips}/{today.year}/histogram_daily_stats.json"
        row = {"status": "unavailable", "url": url, "county": county, "state": "MO",
               "year": today.year, "fips": fips, "limits": LIMITS}
        diagnostics = {}
        try:
            raw = fetch(url)
            if isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES:
                row.update(bytes=len(raw), sha256=sha256(raw).hexdigest())
            row.update(summarize(raw, today, diagnostics))
        except Exception as exc:
            # Untrusted input and HTTP bodies must never reach a public receipt.
            row["error_type"] = type(exc).__name__
            if diagnostics:
                row["layout"] = diagnostics
            if isinstance(exc, InvalidAggregate):
                row["reason"] = exc.args[0]
            if isinstance(exc, HTTPError):
                row["http_status"] = exc.code
        result[fips] = row
    return result


def local_summary(data, now):
    """Private operator aggregate only. Never combine it with the RIPE sample."""
    from datetime import datetime

    expected = {"scope", "observed_at", "authorized", "deduplicated", "sites", "reporting", "providers"}
    if (not isinstance(data, dict) or set(data) != expected or data["scope"] != "MO-Stone-Taney"
            or data["authorized"] is not True or data["deduplicated"] is not True
            or not isinstance(data["observed_at"], str)):
        raise ValueError("invalid or unapproved local aggregate")
    stamp = datetime.fromisoformat(data["observed_at"].replace("Z", "+00:00"))
    if not stamp.tzinfo or not now.tzinfo or not 0 <= (now - stamp).total_seconds() <= 1800:
        raise ValueError("observation must be in the last 30 minutes with timezone")
    total, reporting, providers = data["sites"], data["reporting"], data["providers"]
    if (not all(type(v) is int for v in (total, reporting, providers))
            or not 0 <= providers <= reporting <= total <= 100000
            or total < 1 or bool(providers) != bool(reporting)):
        raise ValueError("invalid counts")
    return {"scope": data["scope"], "observed_at": stamp.astimezone(timezone.utc).isoformat(),
            "collection": "offline_operator_attested", "reporting_sites": reporting,
            "sites_without_recent_report": total-reporting, "reporting_providers": providers,
            "sample_threshold_met": reporting >= 10 and providers >= 2,
            "limits": "Self-reported, separate sample. Missing reports do not prove an outage. "
                      "No identities, inferred incidents or changes to the public RIPE gate."}


def main():
    """Local-only mode for an authorized aggregate. No uploads or network calls."""
    import argparse
    from datetime import datetime
    from pathlib import Path
    import os
    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if os.environ.get("GITHUB_ACTIONS") == "true":
        parser.error("operator summaries are private and cannot run in Actions")
    if args.input.is_symlink() or not args.input.is_file():
        parser.error("regular aggregate file required")
    with args.input.open("rb") as f:
        raw = f.read(4097)
    if len(raw) > 4096:
        parser.error("aggregate exceeds size limit")
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate key")
        return dict(pairs)
    try:
        result = local_summary(json.loads(raw, object_pairs_hook=unique), datetime.now(timezone.utc))
    except (ValueError, TypeError, OverflowError, RecursionError):
        parser.error("missing, expired, or invalid local aggregate")
    fd = os.open(args.output, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(result, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
