"""Nationwide infrastructure overview from public, read-only APIs.

A report is not an alert or prediction; public feed coverage can be incomplete.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from urllib.parse import urlencode
from .public_feeds import STATES, fetch_json, ioda_observations, power_observations
from .independent_signals import analyze
from .hypothesis_assessor import assess

def collect_us(*, now=None, fetcher=fetch_json):
    now = now or datetime.now(timezone.utc)
    start = int((now - timedelta(hours=2)).timestamp())
    urls = {
        "power": "https://poweroutmap.com/api/v1/outages/states",
        "internet": "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/alerts?" +
                    urlencode({"from": start, "until": int(now.timestamp()), "limit": 500}),
    }
    obs, errors, coverage = [], {}, {}
    try:
        payload = fetcher(urls["power"])
        rows = payload.get("data")
        if isinstance(rows, dict):
            rows = rows.get("states")
        if not isinstance(rows, list):
            raise ValueError("unknown nationwide state schema")
        meta = payload.get("meta")
        if not isinstance(meta, dict):
            raise ValueError("missing power metadata")
        recognized = set()
        for row in rows:
            if not isinstance(row, dict):
                continue
            state = str(row.get("state") or row.get("code") or row.get("abbr") or "").upper()
            if state not in STATES:
                continue
            recognized.add(state)
            try:
                obs.extend(power_observations({"data": row, "meta": meta}, state, now=now))
            except (ValueError, TypeError, KeyError):
                errors[f"power_{state}"] = "invalid or stale state reading"
        if not recognized:
            raise ValueError("no recognized US states in response")
        coverage["power_states_returned"] = len(recognized)
        coverage["power_states_missing"] = sorted(STATES - recognized)
        if coverage["power_states_missing"]:
            errors["power_coverage"] = "some states missing from public outage response"
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
        errors["power"] = f"{type(exc).__name__}: {exc}"
    try:
        payload = fetcher(urls["internet"])
        obs.extend(ioda_observations(payload, now=now))
    except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
        errors["internet"] = f"{type(exc).__name__}: {exc}"
    correlation = analyze(obs)
    return {
        "schema": "watch-dawg-us-infrastructure-v1",
        "collected_at_utc": now.isoformat(),
        "region": "US", "status": "incomplete" if errors else "collected_unverified",
        "source_urls": urls, "source_errors": errors, "coverage": coverage,
        "correlation": correlation, "hypothesis_assessment": assess(correlation),
        "limitations": [
            "Outages below selection thresholds are not recorded as observations.",
            "IODA geographic alerts may omit or differently encode some regions.",
            "Independent source provenance is not authenticated; automatic attribution prohibited.",
            "These data cannot establish an intentional blackout or coup.",
        ],
    }

def main():
    p = argparse.ArgumentParser(description="One-shot read-only US infrastructure assessment")
    p.add_argument("--output")
    args = p.parse_args()
    report = json.dumps(collect_us(), indent=2) + "\n"
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        print(report, end="")

if __name__ == "__main__":
    main()
