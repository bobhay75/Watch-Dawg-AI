"""Read-only aggregate regional Internet evidence and historical comparisons.

No measurements are initiated, no probe identifiers or coordinates are retained,
and no source's observations are interpreted as population outage rates. Run from
the repository root with ``python -m scripts.regional_internet_evidence``.
"""
from __future__ import annotations

import argparse
import csv
import io
import os
import re
import errno
from datetime import datetime, timezone
import hashlib
import json
import math
import time
from pathlib import Path
from statistics import median
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from urllib.error import HTTPError, URLError

from sentinel.public_feeds import IODA_BASE, ioda_rows, ioda_country, resolve_ioda_region


ATLAS = "https://atlas.ripe.net/api/v2/probes/"
CF_STATUS = "https://www.cloudflarestatus.com/api/v2/summary.json"
CF_RADAR = "https://radar.cloudflare.com/outage-center"
# Linked by https://radar.cloudflare.com/outage-center under Download CSV.
RADAR_CSV = "https://radar.cloudflare.com/charts/InternetOutagesTable/attachment"
RADAR_API = "https://api.cloudflare.com/client/v4/radar/annotations/outages?location=US&dateRange=7d&limit=100"
RADAR_MAX_BYTES = 2_000_000
HOSTS = frozenset({"atlas.ripe.net", "api.ioda.inetintel.cc.gatech.edu", "www.cloudflarestatus.com"})
# Broad public Ozarks rectangle; not a residence, site, facility, or political boundary.
OZARKS_BOX = (-94.0, 36.4, -92.5, 37.5)
# Fixed cross-border context. Never pool overlapping regions or use this
# larger rectangle to qualify the original local sample.
OZARKS_CONTEXT = (-94.55, 35.9, -91.7, 38.0)
MISSOURI_BOX = (-95.8, 35.9, -89.0, 40.7)
WINDOW_SEC = 2 * 3600
LAG_SEC = 3 * 3600  # intentionally allow provider ingestion lag; not a real-time value
BASELINE_DAYS = 6
MAX_POINTS = 2000
MIN_PROBES = 10
MAX_WINDOW_REPAIRS = 3  # prioritize the recent window, then the newest history
SIGNAL_BUDGET_SEC = 45
SIGNALS = ("bgp", "ping-slash24")


def utc_str(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat()


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON field")
    return result


def fetch_json(url, *, opener=None, timeout=20):
    def check(value):
        p = urlparse(value)
        if p.scheme != "https" or p.hostname not in HOSTS or p.username or p.password or p.port:
            raise ValueError("unapproved public evidence URL")
    check(url)
    req = Request(url, headers={"User-Agent": "Watch-Dawg-AI/1 (+https://github.com/bobhay75/Watch-Dawg-AI)", "Accept": "application/json"})
    with (opener or build_opener(_NoRedirect()).open)(req, timeout=timeout) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected origin or status")
        raw = response.read(2_000_001)
    if len(raw) > 2_000_000:
        raise ValueError("response exceeded size bound")
    payload = json.loads(raw, object_pairs_hook=_unique_keys)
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
            payload, digest = _fetch_with_retry(url, fetch, attempts)
            sources[status.lower()] = {"status": "retrieved", "count": atlas_count(payload, status),
                                       "url": url, "sha256": digest, "transport_attempts": attempts}
        except Exception as exc:
            sources[status.lower()] = {"status": "unavailable", "url": url,
                                       "error_type": type(exc).__name__, "transport_attempts": attempts}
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


def local_snapshot(fetch):
    """One public status page to detect a probe switching between the two counts.

    RIPE Atlas documents status__in=1,2 as connected and disconnected.
    IDs are used only in memory for duplicate detection and never retained.
    """
    w, s, e, n = OZARKS_BOX
    url = ATLAS + "?" + urlencode({
        "country_code": "US", "is_public": "true", "latitude__gte": s,
        "latitude__lte": n, "longitude__gte": w, "longitude__lte": e,
        "status__in": "1,2", "page_size": 100, "fields": "status"})
    attempts = []
    record = {"url": url, "status": "unavailable", "transport_attempts": attempts}
    try:
        payload, sha = _fetch_with_retry(url, fetch, attempts)
        count, rows = payload["count"], payload["results"]
        if (type(count) is not int or not 0 <= count <= 100 or not isinstance(rows, list)
                or len(rows) != count or payload.get("next") is not None):
            raise ValueError("partial page")
        seen, totals = set(), {"connected": 0, "disconnected": 0}
        for row in rows:
            key, status = row["id"], row["status"]["name"]
            if type(key) is not int or key <= 0 or key in seen or status not in ("Connected","Disconnected"):
                raise ValueError("duplicate or invalid probe")
            seen.add(key)
            totals[status.lower()] += 1
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("missing receipt")
        record.update(status="retrieved", sha256=sha, **totals)
    except Exception as exc:
        record["error_type"] = type(exc).__name__
    return record


def check_local_sample(sample, fetch):
    # A cross-check, never a second population. Do not re-query a refused source.
    if sample["status"] == "incomplete":
        return
    snap = sample["status_snapshot"] = local_snapshot(fetch)
    ok = snap["status"] == "retrieved" and all(
        snap[k] == sample["sources"][k]["count"] for k in ("connected", "disconnected"))
    if not ok:
        sample.update(status="incomplete", disconnected_sample_percent=None,
                      reason="snapshot_mismatch" if snap["status"] == "retrieved" else "snapshot_unavailable")
        sample.pop("sample_size", None)


def _fetch_with_retry(url, fetch, attempts, *, deadline=None):
    for n in range(1, 4):
        row = {"attempt": n, "started_at": datetime.now(timezone.utc).isoformat()}
        attempts.append(row)
        try:
            result = fetch(url)
        except Exception as exc:
            row.update(status="failed", error_type=type(exc).__name__, finished_at=datetime.now(timezone.utc).isoformat())
            if isinstance(exc, HTTPError):
                transient = exc.code in {500, 502, 503, 504}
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
            row["retried"] = bool(transient and n < 3 and (
                deadline is None or time.monotonic() + delay + 1 <= deadline))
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
    for key in ("metadataEntity", "entity"):
        if key in row and not _entity_matches(row[key], region_code):
            raise ValueError("IODA nested scope contradiction")
    kind = row.get("entityType")
    if ("entityCode" in row and str(row["entityCode"]) != region_code
            or "entityType" in row and (kind.get("type") if isinstance(kind, dict) else kind) != "region"):
        raise ValueError("IODA nested scope contradiction")
    start, end = epoch(row.get("from")), epoch(row.get("until"))
    step = row.get("step")
    native_step = row.get("nativeStep", step)
    values = row.get("values")
    if (type(step) is not int or type(native_step) is not int or not 60 <= native_step <= step <= 3600
            or not isinstance(values, list) or not 1 <= len(values) <= MAX_POINTS or end <= start):
        raise ValueError("invalid or oversized IODA sample grid")
    if (end - start) != step * len(values) or step % native_step:
        raise ValueError("IODA sample grid length does not agree with timestamps")
    if any(value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0) for value in values):
        raise ValueError("invalid IODA measurement value")
    return start, end, step, native_step, values


def target_windows(now):
    if now.utcoffset() is None:
        raise ValueError("timezone required")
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
        valid = (len(actual) == expected and step <= 1800 and WINDOW_SEC % step == 0
                 and a >= start and b <= end and (a - start) % step == 0)
        summaries.append({"from_utc": utc_str(a), "until_utc": utc_str(b), "expected_samples": expected,
                          "received_samples": len(samples), "valid_samples": len(actual),
                          "coverage_fraction": round(coverage, 4), "comparison_valid": valid,
                          "median": median(actual) if valid else None,
                          "samples": [[utc_str(stamp), value] for stamp, value in samples]})
    history = [s["median"] for s in summaries[1:] if s["comparison_valid"]]
    current = summaries[0]
    baseline = median(history) if len(history) == BASELINE_DAYS else None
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
            "missing_windows": sum(not w["comparison_valid"] for w in summaries),
            "limits": "Matched two-hour UTC windows in prior six days; macroscopic provider aggregate, not a direct local or subscriber outage estimate. Comparative change alone does not verify an incident."}


def _signal_url(code, signal, first, end):
    return IODA_BASE + "/signals/raw/region/" + code + "?" + urlencode({
        "from": first, "until": end, "datasource": signal, "maxPoints": MAX_POINTS,
    })


def _digest_ok(digest):
    return isinstance(digest, str) and re.fullmatch("[a-f0-9]{64}", digest) is not None


def _checksum(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False,
                                     separators=(",", ":")).encode()).hexdigest()


def _supplementary_history(source, windows, fetch):
    """One earlier reference day. Never fill a requested bin with an older value."""
    missing = next(w for w in source["historical_windows"] if not w["comparison_valid"])
    first, end = (stamp - 86400 for stamp in windows[-1])
    code, signal = source["region_code"], source["datasource"]
    step, native = source["step_sec"], source["native_step_sec"]
    target = _signal_url(code, signal, first, end)
    result = {"status": "unavailable", "url": target, "mode": source["mode"],
              "started_at": datetime.now(timezone.utc).isoformat(),
              "datasource": signal, "region_code": code, "step_sec": step, "native_step_sec": native,
              "excluded_from_utc": missing["from_utc"], "excluded_until_utc": missing["until_utc"],
              "from_utc": utc_str(first), "until_utc": utc_str(end),
              "limits": "Same IODA signal using a different baseline day. Original window still missing. "
                        "Context only. No independent corroboration, coverage credit or incident evidence."}
    try:
        payload, result["sha256"] = fetch(target)
        series = extract_ioda_series(payload, code, signal)
        if series[:4] != (first, end, step, native):
            raise ValueError("supplemental grid mismatch")
        if None in series[4]:
            result["status"] = "still_incomplete"
            return result
        additional = median(series[4])
        history = [[w["from_utc"], w["median"]] for w in source["historical_windows"] if w["comparison_valid"]]
        history.append([utc_str(first), additional])
        baseline = median(value for _, value in history)
        if len(history) != BASELINE_DAYS or baseline <= 0:
            raise ValueError("supplemental baseline unavailable")
        current = source["recent_window"]["median"]
        result.update(status="supplemental_only", samples=series[4],
                      historical_window_medians=history, baseline_median_of_window_medians=baseline,
                      recent_change_percent=round(100 * (current - baseline) / baseline, 3))
    except Exception as exc:
        result["error_type"] = type(exc).__name__
        if isinstance(exc, HTTPError):
            result["http_status"] = exc.code
    finally:
        result["finished_at"] = datetime.now(timezone.utc).isoformat()
    return result


def _signal_report(code, signal, windows, fetch, mode):
    """Requery incomplete windows, never substitute a different region or metric."""
    first, end = windows[-1][0], windows[0][1]
    url = _signal_url(code, signal, first, end)
    repairs, initial = [], []
    result = {"url": url, "datasource": signal, "region_code": code, "mode": mode, "status": "unavailable",
              "recovery_attempts": repairs, "transport_attempts": initial}
    deadline = time.monotonic() + SIGNAL_BUDGET_SEC

    def bounded(target):
        left = deadline - time.monotonic()
        if left < 1:
            raise TimeoutError("signal budget exhausted")
        response = fetch(target, timeout=min(12, left))
        if time.monotonic() > deadline:
            raise TimeoutError("signal budget exhausted")
        return response

    try:
        payload, digest = _fetch_with_retry(url, bounded, initial, deadline=deadline)
        result["sha256"] = digest
        start, stop, step, native, raw = extract_ioda_series(payload, code, signal)
        if (start, stop) != (first, end) or WINDOW_SEC % step or step > 1800:
            raise ValueError("stale or incompatible provider grid")
        values = list(raw)
        series = (start, stop, step, native, values)
        summary = summarize_ioda(series, windows)
        result["initial_missing_windows"] = summary["missing_windows"]
        for (a, b), window in zip(windows, [summary["recent_window"], *summary["historical_windows"]]):
            if window["comparison_valid"]:
                continue
            if len(repairs) >= MAX_WINDOW_REPAIRS or deadline - time.monotonic() < 1:
                break
            target = _signal_url(code, signal, a, b)
            receipt = {"url": target, "attempt": len(repairs) + 1, "started_at": datetime.now(timezone.utc).isoformat(),
                       "from_utc": utc_str(a), "until_utc": utc_str(b),
                       "missing_before": window["expected_samples"] - window["valid_samples"]}
            repairs.append(receipt)
            try:
                response, receipt["sha256"] = bounded(target)
                sub = extract_ioda_series(response, code, signal)
                if sub[:4] != (a, b, step, native):
                    raise ValueError("incompatible window grid")
                offset = (a - start) // step
                existing = values[offset:offset + len(sub[4])]
                if any(x is not None and y is not None and x != y for x, y in zip(existing, sub[4])):
                    receipt["status"] = "conflict"
                    continue
                # Retain known bins. Do not splice two partial responses into
                # an apparently complete window, even when they agree.
                if None in sub[4]:
                    receipt["status"] = "still_incomplete"
                    continue
                values[offset:offset + len(sub[4])] = sub[4]
                receipt["status"] = "recovered"
            except Exception as exc:
                receipt.update(status="unavailable", error_type=type(exc).__name__)
                if isinstance(exc, HTTPError):
                    receipt["http_status"] = exc.code
                    if exc.code in (401, 403, 429) or exc.headers and exc.headers.get("Retry-After"):
                        break
            finally:
                receipt["finished_at"] = datetime.now(timezone.utc).isoformat()
        result.update(summarize_ioda(series, windows))
        if (result["missing_windows"] == 1 and result["recent_window"]["comparison_valid"]
                and any(r["status"] == "still_incomplete" for r in repairs)
                and deadline - time.monotonic() >= 1):
            result["supplementary_comparison"] = _supplementary_history(result, windows, bounded)
        result["window_receipt_sha256"] = _checksum(result)
    except Exception as exc:
        result.update(status="unavailable", error_type=type(exc).__name__)
        if isinstance(exc, HTTPError):
            result["http_status"] = exc.code
    return result


def validate_comparison(report, now, *, allow_fixture=False):
    """Replay the matched-window arithmetic. Caller separately verifies artifact origin.

    Retained hashes identify raw responses. The normalized checksum covers the
    extracted bins and retry history, and is not a provider signature.
    """
    try:
        if report["mode"] != "live" and not (allow_fixture and report["mode"] == "fixture"):
            return False
        if report["historical_baseline_available"] is not True:
            return False
        retrieved = datetime.fromisoformat(report["retrieved_at_utc"])
        windows = target_windows(now)
        if not 0 <= (now - retrieved).total_seconds() <= 3600 or target_windows(retrieved) != windows:
            return False
        sources = report["sources"]
        scope = sources["ioda_scope"]
        code = scope["region_code"]
        if (scope["region"] != "Missouri" or scope["status"] != "validated"
                or not re.fullmatch("[A-Za-z0-9_-]{1,40}", code) or not _digest_ok(scope["sha256"])
                or scope["url"] != IODA_BASE + "/entities/query?entityType=region&relatedTo=country%2FUS&search=Missouri"):
            return False
        first, end = windows[-1][0], windows[0][1]
        for name in SIGNALS:
            row = dict(sources["ioda_" + name])
            if (row.pop("window_receipt_sha256") != _checksum(row) or row["mode"] != report["mode"]
                    or row["status"] != "comparison_available" or row["region_code"] != code
                    or "ioda_" + name in report["coverage_gaps"]
                    or row["datasource"] != name or row["url"] != _signal_url(code, name, first, end)
                    or not _digest_ok(row["sha256"])):
                return False
            step, native = row["step_sec"], row["native_step_sec"]
            if (type(step) is not int or type(native) is not int or not 60 <= native <= step <= 1800
                    or step % native or WINDOW_SEC % step or (end-first)//step > MAX_POINTS):
                return False
            values = [None] * ((end - first) // step)
            sections = [row["recent_window"], *row["historical_windows"]]
            if len(sections) != len(windows):
                return False
            for (a, b), part in zip(windows, sections):
                if len(part["samples"]) != WINDOW_SEC // step:
                    return False
                for stamp, (when, value) in zip(range(a, b, step), part["samples"]):
                    if (when != utc_str(stamp) or type(value) not in (int, float)
                            or not math.isfinite(value) or value < 0):
                        return False
                    values[(stamp - first) // step] = value
            replay = summarize_ioda((first, end, step, native, values), windows)
            if any(row[key] != value for key, value in replay.items()):
                return False
            attempts = row["recovery_attempts"]
            allowed = {_signal_url(code, name, a, b) for a, b in windows}
            if (len(attempts) != row["initial_missing_windows"] or len(attempts) > MAX_WINDOW_REPAIRS
                    or len({attempt["url"] for attempt in attempts}) != len(attempts)
                    or any(attempt["url"] not in allowed or attempt["status"] != "recovered"
                           or not _digest_ok(attempt["sha256"]) for attempt in attempts)):
                return False
        return True
    except (KeyError, TypeError, ValueError, AttributeError, ArithmeticError, IndexError):
        return False


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("public feed redirect rejected")


def fetch_radar(url, token=None):
    """Fixed, read-only origins. Never forward credentials to a redirect or CSV."""
    if url != (RADAR_API if token else RADAR_CSV):
        raise ValueError("unexpected Radar source")
    request = Request(url, headers={"User-Agent": "Watch-Dawg public aggregate research",
                                    "Accept": "application/json" if token else "text/csv"})
    if token:
        request.add_unredirected_header("Authorization", "Bearer " + token)
    with build_opener(_NoRedirect()).open(request, timeout=12) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected Radar response")
        return response.read(RADAR_MAX_BYTES + 1)


def _radar_start(value):
    # The public table specifies UTC. Accept its offset-free dates only
    # for the CSV, which contains the published UTC column.
    if not isinstance(value, str) or not re.match(r"^\d{4}-\d\d-\d\d[T ]\d\d:\d\d", value.strip()):
        raise ValueError("unsupported outage timestamp")
    stamp = datetime.fromisoformat(value.strip().removesuffix(" UTC").replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


def _csv_starts(raw, now, diagnostics):
    rows = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    header = next(rows, [])
    keys = [re.sub(r"[^a-z0-9]", "", c.lower()).removesuffix("utc") for c in header]
    if keys:
        # Describe the public export layout only. Never log cells, HTML, or URLs.
        diagnostics["csv_header_fields"] = [
            key if key in {"location", "locations", "country", "countries", "countrycode", "locationcode",
                           "start", "starttime", "startdate", "started", "startdatetime", "startedat",
                           "end", "endtime", "enddate", "type", "cause", "outagecause", "outagetype",
                           "scope", "asn", "asns", "description", "id", "eventtype"} else "other"
            for key in keys[:24]
        ]

    def column(options):
        matches = [i for i, k in enumerate(keys) if k in options]
        if len(matches) != 1:
            raise ValueError("unrecognized Radar columns")
        return matches[0]
    location = column({"location", "locations", "country", "countries", "locationcode", "countrycode"})
    start = column({"start", "started", "startdate", "starttime", "startdatetime", "startedat"})
    if not set(keys).intersection({"cause", "outagecause", "type", "outagetype", "scope", "asn", "asns"}):
        raise ValueError("unexpected outage table")
    recent_export_row = False
    for i, row in enumerate(rows):
        if i >= 10000 or (row and len(row) != len(keys)):
            raise ValueError("invalid Radar table")
        if not row:
            continue
        # Do not guess geography from ASNs, provider text, or descriptions.
        locations = re.split(r"[,;|]", row[location])
        us = any(loc.strip(' []"').casefold() in {"us", "usa", "united states", "united states of america"}
                 for loc in locations)
        value = row[start].strip()
        if "csv_time_shape" not in diagnostics:
            diagnostics["csv_time_shape"] = (re.sub("[0-9]", "0", re.sub("[a-zA-Z]", "x", value))
                                             if re.fullmatch(r"[0-9a-zA-Z ,./:+-]{1,30}", value) else "other")
        stamp = _radar_start(value)
        if 0 <= (now - stamp).total_seconds() < 7 * 86400 and row[location].strip():
            recent_export_row = True
        if us:
            yield stamp
    if not recent_export_row:
        # Old catalog rows alone cannot establish that the export refreshed.
        raise ValueError("no recent dated public observation")


def _api_starts(raw):
    payload = json.loads(raw)
    if payload.get("success") is not True or payload.get("errors"):
        raise ValueError("unsuccessful Radar response")
    annotations = payload["result"]["annotations"]
    if not isinstance(annotations, list) or len(annotations) > 100:
        raise ValueError("invalid Radar response size")
    for item in annotations:
        if (item.get("eventType") != "OUTAGE" or not isinstance(item.get("locations"), list)
                or "US" not in item["locations"]):
            raise ValueError("unverified US outage scope")
        stamp = item["startDate"]
        if not isinstance(stamp, str) or not re.search(r"(?:Z|[+-]\d\d:\d\d)$", stamp):
            raise ValueError("missing API timezone")
        yield _radar_start(stamp)


def radar_summary(now, fetch, token=None, *, allow_csv=True):
    """Summarize the provider's published rows. No provider names or claims retained."""
    result = {"status": "not_queried_auth_required" if not token else "unavailable",
              "api_status": "not_queried_auth_required" if not token else "unavailable",
              "url": CF_RADAR, "complete_window": False, "us_observations_7d": None,
              "latest_us_start_utc": None,
              "required_permission": "Account / Radar / Read",
              "api_guide": "https://developers.cloudflare.com/radar/get-started/first-request/",
              "limits": "Observed US-tagged outage rows with starts in the past seven days only. Export and page coverage may be partial. No verified local, subscriber, cause or all-clear inference."}
    methods = [("public_csv", RADAR_CSV, _csv_starts)] if allow_csv else []
    if not allow_csv:
        result["public_csv_status"] = "not_requested_after_prior_denial"
    if token:
        methods.insert(0, ("radar_api", RADAR_API, _api_starts))
    for method, url, parse in methods:
        try:
            raw = fetch(url, token if method == "radar_api" else None)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= RADAR_MAX_BYTES:
                raise ValueError("invalid Radar size")
            iterator = parse(raw, now, result) if method == "public_csv" else parse(raw)
            observed = list(iterator)
            if method == "radar_api":
                if any(stamp > now for stamp in observed):
                    raise ValueError("future outage start")
                result["api_rows"] = len(observed)
            starts = [stamp for stamp in observed if 0 <= (now - stamp).total_seconds() < 7 * 86400]
        except Exception as exc:
            # Never retain an HTTP error body, raw exception, token, or input rows.
            result[method + "_failure"] = type(exc).__name__
            if isinstance(exc, HTTPError):
                result[method + "_http_status"] = exc.code
            continue
        if method == "radar_api":
            result["api_status"] = "retrieved"
        result.update(status="retrieved", method=method, url=url, sha256=hashlib.sha256(raw).hexdigest(),
                      us_observations_7d=len(starts), latest_us_start_utc=max(starts).isoformat() if starts else None)
        break
    return result


def national_alert_context(now, fetch):
    """Bounded U.S. alert page. Same IODA provider as regional comparisons."""
    end = int(now.timestamp())
    start = end - 7 * 86400
    url = IODA_BASE + "/outages/alerts?" + urlencode({
        "from": start, "until": end, "entityType": "country",
        "entityCode": "US", "limit": 100, "page": 0})
    result = {"status": "unavailable", "url": url, "from_utc": utc_str(start),
              "until_utc": utc_str(end), "complete_window": False, "alert_rows": None,
              "limits": "IODA national alerts, first page only. Same provider as regional signals. "
                        "Rows may overlap. No incident total, local coverage, Radar access or all-clear implied."}
    try:
        payload, digest = fetch(url)
        rows = ioda_rows(payload, "alerts")
        if len(rows) > 100 or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("invalid IODA page")
        stamps = []
        for item in rows:
            entity = item["entity"]
            stamp = epoch(item.get("time", item.get("timestamp")))
            if (entity.get("type") != "country" or entity.get("code") != "US"
                    or ioda_country(entity) not in (None, "US") or not start <= stamp <= end):
                raise ValueError("alert outside requested scope")
            if str(item.get("level", "")).lower() != "normal":
                stamps.append(stamp)
        result.update(status="bounded_page" if rows else "empty_page", sha256=digest,
                      alert_rows=len(stamps), latest_alert_utc=utc_str(max(stamps)) if stamps else None)
    except Exception as exc:
        result["error_type"] = type(exc).__name__
        if isinstance(exc, HTTPError):
            result["http_status"] = exc.code
    return result


def collect(now, fetch=fetch_json, *, radar_fetch=fetch_radar, radar_token=None, allow_csv=True):
    sources = {}
    mode = "live" if fetch is fetch_json and radar_fetch is fetch_radar else "fixture"
    # A denied/rate-limited origin is suspended for the rest of this pass.
    denied = set()

    def origin_fetch(url, *, timeout=20):
        host = urlparse(url).hostname
        if host in denied:
            raise PermissionError("collection paused for this origin")
        try:
            payload, digest = fetch(url, timeout=timeout) if fetch is fetch_json else fetch(url)
            if not _digest_ok(digest):
                raise ValueError("missing transport receipt")
            return payload, digest
        except HTTPError as exc:
            if exc.code in (401, 403, 429):
                denied.add(host)
            raise

    try:
        metadata_digests = {}

        def metadata_get(url):
            payload, digest = origin_fetch(url)
            metadata_digests[url] = digest
            return payload

        code, metadata_url = resolve_ioda_region("MO", metadata_get)
        sources["ioda_scope"] = {"status": "validated", "region": "Missouri", "region_code": code,
                                 "url": metadata_url, "sha256": metadata_digests[metadata_url]}
        windows = target_windows(now)
        for datasource in SIGNALS:
            sources["ioda_" + datasource] = _signal_report(code, datasource, windows, origin_fetch, mode)
    except Exception as exc:
        sources["ioda_scope"] = {"status": "unavailable", "error_type": type(exc).__name__}
        if isinstance(exc, HTTPError):
            sources["ioda_scope"]["http_status"] = exc.code
        for datasource in SIGNALS:
            sources["ioda_" + datasource] = {"status": "unavailable", "recovery_attempts": [],
                                            "error": "regional metadata not established"}
    sources["atlas_ozarks"] = atlas_summary(OZARKS_BOX, origin_fetch)
    check_local_sample(sources["atlas_ozarks"], origin_fetch)
    sources["atlas_missouri_rect"] = atlas_summary(MISSOURI_BOX, origin_fetch)
    context = atlas_summary(OZARKS_CONTEXT, origin_fetch)
    context["limits"] += " Wider cross-border Ozarks and surrounding areas only. Overlaps both rectangles and cannot replace the local sample."
    sources["atlas_ozarks_regional_context"] = context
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
                                               "error_type": type(exc).__name__}
    radar = radar_summary(now, radar_fetch, radar_token, allow_csv=allow_csv)
    sources["cloudflare_radar_outages"] = radar
    radar_ok = radar["api_status"] == "retrieved" and radar.get("api_rows", 100) < 100
    national = (national_alert_context(now, origin_fetch) if not radar_ok
                else {"status": "not_requested_radar_available"})
    local_count = sources["atlas_ozarks"].get("sample_size")
    gaps = [name for name, source in sources.items() if source["status"] in ("unavailable", "incomplete", "incomplete_baseline", "retrieved_sparse_sample", "not_queried_auth_required")]
    if not radar_ok and "cloudflare_radar_outages" not in gaps:
        gaps.append("cloudflare_radar_outages")
    ioda_current = all(sources[k]["status"] == "comparison_available" for k in ("ioda_bgp", "ioda_ping-slash24"))
    atlas_current = any(sources[k]["status"] == "retrieved_sample" for k in ("atlas_ozarks", "atlas_missouri_rect"))
    return {"schema": "watch-dawg-regional-internet-evidence/1", "retrieved_at_utc": now.isoformat(),
            "national_alert_context": national,
            "mode": mode,
            "local_coverage": {"required": MIN_PROBES, "observed": local_count,
                               "shortfall": max(0, MIN_PROBES - local_count) if local_count is not None else None,
                               "threshold_met": sources["atlas_ozarks"]["status"] == "retrieved_sample"},
            "sources": sources, "historical_baseline_available": ioda_current,
            "independent_regional_probe_sample_available": atlas_current,
            "status": "retrieved_with_coverage_gaps" if gaps else "retrieved",
            "coverage_gaps": gaps,
            "limits": "Retain this receipt with timestamped numeric aggregate signals, hashes, and missing coverage. No all-clear, causal attribution, individual probe records, network scans, or proof of a coordinated blackout."}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    # Optional dedicated Radar Read token. Do not repeat known denied CSV requests on Actions.
    now = datetime.now(timezone.utc)
    hosted = os.environ.get("GITHUB_ACTIONS") == "true"
    receipt = collect(now, radar_token=os.environ.pop("CLOUDFLARE_RADAR_TOKEN", None),
                      allow_csv=not hosted)
    # Independent delayed context only. Never combine with the public probe sample.
    try:
        from scripts.county_internet_context import collect as collect_counties
        receipt["county_test_context"] = collect_counties(now)
    except Exception as exc:
        receipt["county_test_context"] = {"status": "unavailable", "error_type": type(exc).__name__}
        receipt["coverage_gaps"].append("county_test_context")
        receipt["status"] = "retrieved_with_coverage_gaps"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("REGIONAL_INTERNET_EVIDENCE " + json.dumps({k: receipt[k] for k in ("schema", "retrieved_at_utc", "status", "historical_baseline_available", "independent_regional_probe_sample_available", "coverage_gaps")}, sort_keys=True))
    return 0 if validate_comparison(receipt, datetime.now(timezone.utc)) and receipt["independent_regional_probe_sample_available"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
