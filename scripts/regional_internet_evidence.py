"""Read-only aggregate regional Internet evidence and historical comparisons.

No measurements are initiated, no probe identifiers or coordinates are retained,
and no source's observations are interpreted as population outage rates. Run from
the repository root with ``python -m scripts.regional_internet_evidence``.
"""
from __future__ import annotations

import argparse
import errno
from datetime import datetime, timezone
import hashlib
import json
import math
import time
from pathlib import Path
from statistics import median
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from sentinel.public_feeds import IODA_BASE, resolve_ioda_region


ATLAS = "https://atlas.ripe.net/api/v2/probes/"
CF_STATUS = "https://www.cloudflarestatus.com/api/v2/summary.json"
CF_RADAR = "https://radar.cloudflare.com/outage-center"
HOSTS = frozenset({"atlas.ripe.net", "api.ioda.inetintel.cc.gatech.edu", "www.cloudflarestatus.com"})
# Broad public Ozarks rectangle; not a residence, site, facility, or political boundary.
OZARKS_BOX = (-94.0, 36.4, -92.5, 37.5)
MISSOURI_BOX = (-95.8, 35.9, -89.0, 40.7)
WINDOW_SEC = 2 * 3600
LAG_SEC = 3 * 3600  # intentionally allow provider ingestion lag; not a real-time value
BASELINE_DAYS = 6
MAX_POINTS = 2000
MIN_PROBES = 10
MIN_BASELINE_WINDOWS = 4


def utc_str(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def fetch_json(url, *, opener=urlopen):
    def check(value):
        p = urlparse(value)
        if p.scheme != "https" or p.hostname not in HOSTS or p.username or p.password or p.port:
            raise ValueError("unapproved public evidence URL")
    check(url)
    req = Request(url, headers={"User-Agent": "Watch-Dawg-AI/1 (+https://github.com/bobhay75/Watch-Dawg-AI)", "Accept": "application/json"})
    with opener(req, timeout=20) as response:
        check(response.geturl())
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("response exceeded size bound")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("unknown JSON envelope")
    return payload, hashlib.sha256(raw).hexdigest()


def atlas_url(box, status):
    west, south, east, north = box
    if status not in ("Connected", "Disconnected"):
        raise ValueError("unexpected Atlas status")
    return ATLAS + "?" + urlencode({
        "country_code": "US", "is_public": "true", "latitude__gte": south,
        "latitude__lte": north, "longitude__gte": west, "longitude__lte": east,
        "status_name": status, "page_size": 1, "fields": "status",
    })


def atlas_count(payload, status):
    count, rows = payload.get("count"), payload.get("results")
    if type(count) is not int or count < 0 or not isinstance(rows, list) or len(rows) != min(1, count):
        raise ValueError("invalid Atlas count envelope")
    if count and (not isinstance(rows[0], dict) or not isinstance(rows[0].get("status"), dict)
                  or rows[0]["status"].get("name") != status):
        raise ValueError("Atlas returned a contradictory status filter")
    return count


def atlas_summary(box, fetch):
    sources = {}
    for status in ("Connected", "Disconnected"):
        url = atlas_url(box, status)
        attempts = []
        try:
            payload, digest = atlas_fetch_with_retry(url, fetch, attempts)
            sources[status.lower()] = {"status": "retrieved", "count": atlas_count(payload, status),
                                       "url": url, "sha256": digest, "transport_attempts": attempts}
        except Exception as exc:
            sources[status.lower()] = {"status": "unavailable", "url": url,
                                       "error": f"{type(exc).__name__}: {str(exc)[:240]}", "transport_attempts": attempts}
    complete = all(s["status"] == "retrieved" for s in sources.values())
    result = {"status": "incomplete", "scope_box": list(box), "country_filter": "US", "sources": sources,
              "limits": "Public RIPE Atlas probe status sample within broad rectangle; locations are approximate, statuses queried sequentially, not representative of residents or ISPs. No direct measurements initiated."}
    if complete:
        c, d = (sources[k]["count"] for k in ("connected", "disconnected"))
        result["sample_size"] = c + d
        if c + d >= MIN_PROBES:
            result["status"] = "retrieved_sample"
            result["disconnected_sample_percent"] = round(100 * d / (c + d), 2)
        else:
            result["status"] = "retrieved_sparse_sample"
            result["disconnected_sample_percent"] = None
    return result


def atlas_fetch_with_retry(url, fetch, attempts):
    for n in range(1, 4):
        row = {"attempt": n, "started_at": datetime.now(timezone.utc).isoformat()}
        attempts.append(row)
        try:
            result = fetch(url)
        except Exception as exc:
            row.update(status="failed", error_type=type(exc).__name__, finished_at=datetime.now(timezone.utc).isoformat())
            if isinstance(exc, HTTPError):
                transient = exc.code in {429, 502, 503, 504}
                row["http_status"] = exc.code
            elif isinstance(exc, URLError):
                reason = exc.reason
                transient = isinstance(reason, TimeoutError) or (isinstance(reason, OSError) and reason.errno in {errno.ENETUNREACH, errno.ETIMEDOUT, errno.ECONNRESET, errno.EHOSTUNREACH})
            else:
                transient = isinstance(exc, TimeoutError)
            delay = n
            if isinstance(exc, HTTPError) and exc.headers and exc.headers.get("Retry-After"):
                try:
                    requested = int(exc.headers["Retry-After"])
                    if not 0 <= requested <= 5:
                        transient = False
                    delay = max(delay, requested)
                except (TypeError, ValueError):
                    transient = False
            row["retried"] = bool(transient and n < 3)
            if not row["retried"]:
                raise
            time.sleep(delay)
        else:
            row.update(status="retrieved", finished_at=datetime.now(timezone.utc).isoformat())
            return result


def epoch(value):
    if type(value) is int:
        return value
    if isinstance(value, str):
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if t.tzinfo is None:
            raise ValueError("naive timestamp")
        if t.timestamp() % 1:
            raise ValueError("non-integer series timestamp")
        return int(t.timestamp())
    raise ValueError("invalid time-series timestamp")


def _entity_matches(entity, region_code):
    if not isinstance(entity, dict):
        return False
    kind = entity.get("type", entity.get("entityType"))
    if isinstance(kind, dict):
        kind = kind.get("type")
    return str(entity.get("code", entity.get("entityCode", ""))) == region_code and kind == "region"


def extract_ioda_series(payload, region_code, datasource):
    """Use provider-normalized data[][] and documented alternative envelopes.

    Reject unscoped data, duplicates, conflicting quantities and malformed clocks.
    """
    if payload.get("error") or not isinstance(payload.get("data"), list):
        raise ValueError("invalid IODA time-series envelope")
    matches = []
    for group in payload["data"]:
        if isinstance(group, list):
            # The official TimeSeriesSetNormalizer emits a list of flattened
            # TimeSeriesNormalizer records (data[entity][series]).
            for row in group:
                if not isinstance(row, dict) or not _entity_matches(row, region_code):
                    raise ValueError("IODA normalized series row has wrong region")
                if row.get("datasource") == datasource:
                    matches.append(row)
        elif not isinstance(group, dict):
            raise ValueError("invalid IODA time-series group")
        elif isinstance(group.get("series"), dict):
            group_scope = group.get("metadataEntity") or group.get("entity")
            if not _entity_matches(group_scope, region_code):
                raise ValueError("IODA series group does not establish the requested region")
            if datasource in group["series"]:
                matches.append(group["series"][datasource])
        elif isinstance(group.get("data"), list):
            # The API's published OpenAPI schema also describes nested data[].
            for row in group["data"]:
                if not isinstance(row, dict) or not _entity_matches(row, region_code):
                    raise ValueError("IODA series row does not establish the requested region")
                if row.get("datasource") == datasource:
                    matches.append(row)
        elif "values" in group and _entity_matches(group, region_code):
            if group.get("datasource") == datasource:
                matches.append(group)
        else:
            raise ValueError("unrecognized IODA time-series shape")
    if len(matches) != 1 or not isinstance(matches[0], dict):
        raise ValueError("IODA did not return exactly one requested regional signal")
    row = matches[0]
    if row.get("datasource") != datasource:
        raise ValueError("IODA datasource mismatch")
    # A nested series may repeat metadata; reject a contradiction, rather than
    # ignoring it in favor of the parent scope.
    if "metadataEntity" in row and not _entity_matches(row["metadataEntity"], region_code):
        raise ValueError("IODA nested scope contradiction")
    start, end = epoch(row.get("from")), epoch(row.get("until"))
    step = row.get("step")
    native_step = row.get("nativeStep", step)
    values = row.get("values")
    if (type(step) is not int or type(native_step) is not int or not 60 <= native_step <= step <= 3600
            or not isinstance(values, list) or not 1 <= len(values) <= MAX_POINTS or end <= start):
        raise ValueError("invalid or oversized IODA sample grid")
    if math.ceil((end - start) / step) != len(values):
        raise ValueError("IODA sample grid length does not agree with timestamps")
    if any(value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0) for value in values):
        raise ValueError("invalid IODA measurement value")
    return start, end, step, native_step, values


def target_windows(now):
    # Align to hour boundaries for identical UTC time-of-day comparisons.
    end = ((int(now.timestamp()) - LAG_SEC) // 3600) * 3600
    return [(end - WINDOW_SEC - day * 86400, end - day * 86400) for day in range(BASELINE_DAYS + 1)]


def summarize_ioda(series, windows):
    start, end, step, native_step, values = series
    summaries = []
    for a, b in windows:
        # Use only sample bins wholly inside the requested window. Nulls are
        # unavailable, not zeros; downsampling is reported and shared by windows.
        samples = [(start + i * step, value) for i, value in enumerate(values)
                   if a <= start + i * step and start + (i + 1) * step <= b]
        actual = [value for _, value in samples if value is not None]
        expected = WINDOW_SEC // step
        coverage = len(actual) / expected if expected else 0
        valid = (len(actual) >= 3 and coverage >= 0.75 and step <= 1800 and a >= start and b <= end)
        summaries.append({"from_utc": utc_str(a), "until_utc": utc_str(b), "expected_samples": expected,
                          "received_samples": len(samples), "valid_samples": len(actual),
                          "coverage_fraction": round(coverage, 4), "comparison_valid": valid,
                          "median": median(actual) if valid else None,
                          "samples": [[utc_str(stamp), value] for stamp, value in samples]})
    history = [s["median"] for s in summaries[1:] if s["comparison_valid"]]
    current = summaries[0]
    baseline = median(history) if len(history) >= MIN_BASELINE_WINDOWS else None
    if not current["comparison_valid"] or baseline is None or baseline <= 0:
        status, change = "incomplete_baseline", None
    else:
        status = "comparison_available"
        change = round(100 * (current["median"] - baseline) / baseline, 3)
    return {"status": status, "step_sec": step, "native_step_sec": native_step,
            "provider_first_utc": utc_str(start), "provider_end_exclusive_utc": utc_str(end),
            "recent_window": current, "historical_windows": summaries[1:],
            "baseline_window_count": len(history), "baseline_median_of_window_medians": baseline,
            "recent_change_percent": change,
            "limits": "Matched two-hour UTC windows in prior six days; macroscopic provider aggregate, not a direct local or subscriber outage estimate. Comparative change alone does not verify an incident."}


def collect(now, fetch=fetch_json):
    sources = {}
    try:
        metadata_digests = {}

        def metadata_get(url):
            payload, digest = fetch(url)
            metadata_digests[url] = digest
            return payload

        code, metadata_url = resolve_ioda_region("MO", metadata_get)
        sources["ioda_scope"] = {"status": "validated", "region": "Missouri", "region_code": code,
                                 "url": metadata_url, "sha256": metadata_digests[metadata_url]}
        windows = target_windows(now)
        for datasource in ("bgp", "ping-slash24"):
            url = IODA_BASE + "/signals/raw/region/" + code + "?" + urlencode({
                "from": windows[-1][0], "until": windows[0][1], "datasource": datasource,
                "maxPoints": MAX_POINTS,
            })
            try:
                payload, digest = fetch(url)
                series = extract_ioda_series(payload, code, datasource)
                report = summarize_ioda(series, windows)
                sources["ioda_" + datasource] = {"url": url, "sha256": digest, "datasource": datasource,
                                                "region_code": code, **report}
            except Exception as exc:
                sources["ioda_" + datasource] = {"status": "unavailable", "url": url,
                                                "error": f"{type(exc).__name__}: {str(exc)[:240]}"}
    except Exception as exc:
        sources["ioda_scope"] = {"status": "unavailable", "error": f"{type(exc).__name__}: {str(exc)[:240]}"}
        for datasource in ("bgp", "ping-slash24"):
            sources["ioda_" + datasource] = {"status": "unavailable", "error": "regional metadata not established"}
    sources["atlas_ozarks"] = atlas_summary(OZARKS_BOX, fetch)
    sources["atlas_missouri_rect"] = atlas_summary(MISSOURI_BOX, fetch)
    try:
        payload, digest = fetch(CF_STATUS)
        status, page, incidents = payload.get("status"), payload.get("page"), payload.get("incidents")
        if (not isinstance(status, dict) or not isinstance(status.get("indicator"), str)
                or not isinstance(page, dict) or not isinstance(incidents, list)
                or not all(isinstance(row, dict) and isinstance(row.get("status"), str) for row in incidents)):
            raise ValueError("unexpected Cloudflare status envelope")
        sources["cloudflare_service_status"] = {"status": "retrieved", "url": CF_STATUS, "sha256": digest,
                                               "overall_indicator": status["indicator"],
                                               "page_updated_at": page.get("updated_at"),
                                               "active_incident_count": sum(row["status"] not in ("resolved", "postmortem") for row in incidents),
                                               "limits": "Cloudflare service health, not an Internet connectivity observation for Missouri."}
    except Exception as exc:
        sources["cloudflare_service_status"] = {"status": "unavailable", "url": CF_STATUS,
                                               "error": f"{type(exc).__name__}: {str(exc)[:240]}"}
    sources["cloudflare_radar_outages"] = {"status": "not_queried_auth_required", "url": CF_RADAR,
                                         "limits": "Radar's documented machine-readable outage endpoint requires an API authorization token. No paid or authenticated API requested; service-status data above is distinct."}
    gaps = [name for name, source in sources.items() if source["status"] in ("unavailable", "incomplete", "incomplete_baseline", "retrieved_sparse_sample", "not_queried_auth_required")]
    ioda_current = all(sources[k]["status"] == "comparison_available" for k in ("ioda_bgp", "ioda_ping-slash24"))
    atlas_current = any(sources[k]["status"] == "retrieved_sample" for k in ("atlas_ozarks", "atlas_missouri_rect"))
    return {"schema": "watch-dawg-regional-internet-evidence/1", "retrieved_at_utc": now.isoformat(),
            "sources": sources, "historical_baseline_available": ioda_current,
            "independent_regional_probe_sample_available": atlas_current,
            "status": "retrieved_with_coverage_gaps" if gaps else "retrieved",
            "coverage_gaps": gaps,
            "limits": "Retain this receipt with timestamped numeric aggregate signals, hashes, and missing coverage. No all-clear, causal attribution, individual probe records, network scans, or proof of a coordinated blackout."}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    receipt = collect(datetime.now(timezone.utc))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("REGIONAL_INTERNET_EVIDENCE " + json.dumps({k: receipt[k] for k in ("schema", "retrieved_at_utc", "status", "historical_baseline_available", "independent_regional_probe_sample_available", "coverage_gaps")}, sort_keys=True))
    return 0 if receipt["historical_baseline_available"] and receipt["independent_regional_probe_sample_available"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
