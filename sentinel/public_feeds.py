"""Conservative read-only adapters for documented public outage APIs.

Run once: python -m sentinel.public_feeds --state MO
No scanning, scheduling, alerts, attribution or automatic claims of coordination.
"""
from __future__ import annotations

import argparse
import hashlib
from datetime import datetime, timedelta, timezone
import json
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
from .independent_signals import analyze, parse_time
from .hypothesis_assessor import assess

STATES = frozenset("AL AK AZ AR CA CO CT DE FL GA HI ID IL IN IA KS KY LA ME MD MA MI MN MS MO MT NE NV NH NJ NM NY NC ND OH OK OR PA RI SC SD TN TX UT VT VA WA WV WI WY".split())
HOSTS = {"poweroutmap.com", "api.ioda.inetintel.cc.gatech.edu"}


# The IODA region identifier is provider-specific; do not infer it from postal
# abbreviations or GeoNames. Resolve it from the provider's own metadata.
STATE_NAMES = dict(zip(sorted(STATES), (
    "Alaska", "Alabama", "Arkansas", "Arizona", "California", "Colorado",
    "Connecticut", "Delaware", "Florida", "Georgia", "Hawaii", "Iowa",
    "Idaho", "Illinois", "Indiana", "Kansas", "Kentucky", "Louisiana",
    "Massachusetts", "Maryland", "Maine", "Michigan", "Minnesota",
    "Missouri", "Mississippi", "Montana", "North Carolina", "North Dakota",
    "Nebraska", "New Hampshire", "New Jersey", "New Mexico", "Nevada",
    "New York", "Ohio", "Oklahoma", "Oregon", "Pennsylvania",
    "Rhode Island", "South Carolina", "South Dakota", "Tennessee", "Texas",
    "Utah", "Virginia", "Vermont", "Washington", "Wisconsin",
    "West Virginia", "Wyoming",
)))
IODA_BASE = "https://api.ioda.inetintel.cc.gatech.edu/v2"
IODA_LIMIT = 100
IODA_MAX_PAGES = 5


def ioda_rows(payload, key):
    if payload.get("error"):
        raise ValueError("IODA reported an API error")
    rows = payload.get("data")
    if isinstance(rows, dict):
        rows = rows.get(key)
    if not isinstance(rows, list):
        raise ValueError("unrecognized IODA " + key + " schema")
    return rows


def ioda_country(entity):
    attrs = entity.get("attrs") or {}
    if not isinstance(attrs, dict):
        return None
    country = entity.get("country") or attrs.get("country") or attrs.get("countryCode") or attrs.get("country_code")
    if isinstance(country, dict):
        country = country.get("code")
    if country:
        return str(country).upper()
    fqid = str(attrs.get("fqid", "")).upper().split(".")
    # FQID uses dot-delimited geographic hierarchy; only the US match is used.
    return "US" if "US" in fqid else None


def resolve_ioda_region(state, fetcher):
    url = IODA_BASE + "/entities/query?" + urlencode({
        "entityType": "region", "relatedTo": "country/US", "search": STATE_NAMES[state],
    })
    payload = fetcher(url)
    rows = ioda_rows(payload, "entities")
    params = payload.get("queryParameters") or {}
    related = params.get("relatedTo") if isinstance(params, dict) else None
    scoped = related == "country/US" or related == ["country/US"]
    matches = set()
    for entity in rows:
        if not isinstance(entity, dict):
            continue
        if str(entity.get("type", "")).lower() != "region":
            continue
        if str(entity.get("name", "")).casefold() != STATE_NAMES[state].casefold():
            continue
        country = ioda_country(entity)
        if country != "US" and not (country is None and scoped):
            continue
        code = str(entity.get("code", ""))
        if code and len(code) <= 40 and all(c.isascii() and (c.isalnum() or c in "-_") for c in code):
            matches.add(code)
    if len(matches) != 1:
        raise ValueError("IODA state metadata did not establish one US region code")
    return matches.pop(), url


def scoped_ioda(state, *, now, start, end, fetcher):
    code, metadata_url = resolve_ioda_region(state, fetcher)
    query = {"from": start, "until": end, "entityType": "region",
             "entityCode": code, "limit": IODA_LIMIT}
    urls, records, seen = [metadata_url], [], set()
    failure = None
    for page in range(IODA_MAX_PAGES):
        url = IODA_BASE + "/outages/alerts?" + urlencode({**query, "page": page})
        urls.append(url)
        try:
            payload = fetcher(url)
            rows = ioda_rows(payload, "alerts")
            if len(rows) > IODA_LIMIT:
                raise ValueError("IODA response exceeded requested page size")
            fingerprint = json.dumps(rows, sort_keys=True)
            if fingerprint in seen:
                raise ValueError("IODA returned a repeated page")
            seen.add(fingerprint)
            # A query that returns other entities did not establish scoped coverage.
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get("entity"), dict):
                    raise ValueError("invalid IODA alert entity")
                entity = row["entity"]
                if str(entity.get("code", "")) != code or str(entity.get("type", "")).lower() != "region":
                    raise ValueError("IODA scoped query returned an unrelated entity")
                if ioda_country(entity) not in (None, "US"):
                    raise ValueError("IODA alert country contradicts region metadata")
            records.extend(ioda_observations(payload, now=now, state=state, resolved_code=code, source_url=url))
            pagination = payload.get("pagination")
            if pagination is not None:
                if not isinstance(pagination, dict) or type(pagination.get("totalPages")) is not int or pagination.get("page") != page:
                    raise ValueError("invalid IODA pagination metadata")
                total = pagination["totalPages"]
                if total < 0 or (total == 0 and rows) or (total and page >= total):
                    raise ValueError("inconsistent IODA page count")
                if page + 1 >= total:
                    return records, urls, None
                if not rows:
                    raise ValueError("empty IODA page before reported end")
            elif len(rows) < IODA_LIMIT:
                return records, urls, None
            # A full response without metadata requires another bounded page.
        except (ValueError, RuntimeError, TypeError, KeyError, OSError) as exc:
            failure = f"{type(exc).__name__}: {exc}"
            break
    return records, urls, failure or "IODA alert query reached bounded page limit"


def validate_feed_url(url):
    parsed = urlparse(url)
    if (parsed.scheme != "https" or parsed.hostname not in HOSTS or
            parsed.username or parsed.password or parsed.port):
        raise ValueError("unapproved feed URL")


class FeedRedirectHandler(HTTPRedirectHandler):
    """Reject an out-of-scope redirect before urllib sends the next request."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_feed_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_json(url, *, opener=None, retry_log=None, sleeper=time.sleep, receipts=None):
    validate_feed_url(url)
    if opener is None:
        opener = build_opener(FeedRedirectHandler()).open
    request = Request(url, headers={
        "Accept": "application/json",
        "User-Agent": "Watch-Dawg-AI/1 (+https://github.com/bobhay75/Watch-Dawg-AI)"
    })
    # The public endpoint sometimes times out transiently. Retry only read-only
    # transport failures, at most twice; never retry a schema, auth, or host error.
    for attempt in range(1, 4):
        try:
            with opener(request, timeout=12) as response:
                final = urlparse(response.geturl())
                if (final.scheme != "https" or final.hostname not in HOSTS or
                    final.username or final.password or final.port):
                    raise ValueError("unapproved redirected URL")
                body = response.read(2_000_001)
            break
        except (TimeoutError, ConnectionError, URLError) as exc:
            if isinstance(exc, HTTPError):
                transient = exc.code in {429, 500, 502, 503, 504}
            elif isinstance(exc, URLError):
                transient = isinstance(exc.reason, (TimeoutError, ConnectionError))
            else:
                transient = True
            if not transient or attempt == 3:
                raise
            delay = attempt
            if isinstance(exc, HTTPError) and exc.headers and "Retry-After" in exc.headers:
                value = exc.headers["Retry-After"]
                if not value.isdecimal() or len(value) > 2 or int(value) > 10:
                    raise
                delay = max(delay, int(value))
            if retry_log is not None:
                retry_log.append({"url": url, "failed_attempt": attempt, "delay": delay,
                                  "http_status": getattr(exc, "code", None),
                                  "error_type": type(exc).__name__, "retrying": True})
            sleeper(delay)
    if len(body) > 2_000_000:
        raise ValueError("feed exceeded size limit")
    payload = json.loads(body)
    if not isinstance(payload, dict):
        raise ValueError("unexpected API response")
    if receipts is not None:
        receipts.append({"url": url, "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body),
                         "retrieved_at": datetime.now(timezone.utc).isoformat()})
    return payload


def power_reading(payload, state, *, now):
    if not isinstance(payload.get("data"), dict) or not isinstance(payload.get("meta"), dict):
        raise ValueError("invalid power API envelope")
    data, meta = payload["data"], payload["meta"]
    count, share = data.get("customers_out"), data.get("share_out")
    if type(count) is not int or count < 0 or type(share) not in (int, float) or not 0 <= share <= 1:
        raise ValueError("invalid power outage figures")
    reported_state = data.get("state") or data.get("code")
    if reported_state and str(reported_state).upper() != state:
        raise ValueError("state mismatch")
    updated = parse_time(meta.get("updated"))
    if not -300 <= (now - updated).total_seconds() <= 5400:
        raise ValueError("stale power feed")
    if type(data.get("incomplete", False)) is not bool:
        raise ValueError("invalid power completeness flag")
    coverage = data.get("coverage")
    if type(coverage) not in (int, float) or not 0 <= coverage <= 1:
        coverage = None
    return {"observed_at_utc": updated.isoformat(), "state": state,
            "customers_out": count, "share_out": share, "coverage": coverage,
            "incomplete": data.get("incomplete"),
            "coverage_status": "incomplete" if data.get("incomplete") else
                               "reported" if coverage is not None else "unknown",
            "source": "Power Out Map (nonofficial aggregated utility reports; floor)",
            "source_url": f"https://poweroutmap.com/api/v1/outages/states/{state}"}


def power_observations(payload, state, *, now, minimum_out=10000, minimum_share=0.02):
    reading = power_reading(payload, state, now=now)
    count, share = reading["customers_out"], reading["share_out"]
    if count < minimum_out or share < minimum_share:
        return []
    return [{
        "timestamp": reading["observed_at_utc"], "region": state, "signal": "power",
        "source_id": "poweroutmap-utilities",
        "source_url": f"https://poweroutmap.com/api/v1/outages/states/{state}",
        "description": f"Utility-reported state outages: {count} customers, share {share:.4f}; incomplete coverage possible",
        "independent": False,
    }]


def ioda_observations(payload, *, now, state=None, resolved_code=None, source_url=IODA_BASE + "/outages/alerts"):
    """Accept only explicitly geocoded US-state alerts; reject uncertain schemas."""
    rows = ioda_rows(payload, "alerts")
    records = []
    for row in rows[:500]:
        if not isinstance(row, dict) or not isinstance(row.get("entity"), dict):
            continue
        entity = row["entity"]
        code = str(entity.get("code", "")).upper()
        if resolved_code is not None:
            if str(entity.get("code", "")) != resolved_code or not state:
                continue
            code = state
        elif (str(entity.get("type", "")).lower() not in {"region", "state"}
              or code not in STATES or ioda_country(entity) != "US"):
            continue
        if state is not None and code != state:
            continue
        if str(row.get("level", "")).lower() == "normal":
            continue
        stamp = row.get("time", row.get("timestamp"))
        try:
            updated = datetime.fromtimestamp(stamp, timezone.utc) if type(stamp) in (int, float) else parse_time(stamp)
        except (ValueError, TypeError, OSError, OverflowError):
            continue
        if not -300 <= (now - updated).total_seconds() <= 5400:
            continue
        records.append({
            "timestamp": updated.isoformat(), "region": code,
            "signal": "communications", "source_id": "ioda-georgia-tech",
            "source_url": source_url,
            "description": "IODA connectivity alert, pending independent source verification",
            "independent": False,
        })
    return records


def collect(state="MO", *, now=None, fetcher=None):
    state = state.upper()
    if state not in STATES:
        raise ValueError("invalid two-letter US state")
    now = now or datetime.now(timezone.utc)
    start = int((now - timedelta(hours=2)).timestamp())
    end = int(now.timestamp())
    urls = {
        "power": f"https://poweroutmap.com/api/v1/outages/states/{state}",
        "internet": IODA_BASE + "/outages/alerts",
    }
    observations, failures, checks = [], {}, {}
    aggregate_readings = {}
    retry_log = []
    transport_receipts = []
    mode = "live" if fetcher is None else "fixture"
    if fetcher is None:
        def fetcher(url):
            return fetch_json(url, retry_log=retry_log, receipts=transport_receipts)
    queried_urls = {}
    for key, url in urls.items():
        try:
            if key == "power":
                payload = fetcher(url)
                queried_urls[key] = [url]
                aggregate_readings["power"] = power_reading(payload, state, now=now)
                if aggregate_readings["power"]["incomplete"] is True:
                    failures[key] = "provider marked power reporting incomplete"
                records = power_observations(payload, state, now=now)
            else:
                records, queried_urls[key], failure = scoped_ioda(
                    state, now=now, start=start, end=end, fetcher=fetcher)
                if failure:
                    failures[key] = failure
            observations.extend(records)
            checks[key] = {
                "status": "coverage_incomplete" if key in failures else "response_validated",
                "matching_observations": len(records),
            }
        except (ValueError, RuntimeError, TypeError, KeyError, OSError, json.JSONDecodeError) as exc:
            failures[key] = f"{type(exc).__name__}: {exc}"
            checks[key] = {"status": "unavailable_or_invalid", "matching_observations": None}
    correlation = analyze(observations)
    return {
        "schema": "watch-dawg-public-feed-report-v1", "mode": mode,
        "public_release_approved": False, "all_clear": False,
        "collected_at_utc": now.isoformat(), "region": state,
        "status": "incomplete" if failures else "collected_unverified",
        "sources": urls, "queried_urls": queried_urls, "source_failures": failures,
        "transport_retries": retry_log, "transport_receipts": transport_receipts,
        "aggregate_readings": aggregate_readings,
        "verification": {
            "feed_checks": checks,
            "incident_status": (
                "incomplete" if failures else
                "needs_independent_corroboration" if observations else
                "no_matching_observations"
            ),
        },
        "correlation": correlation, "hypothesis_assessment": assess(correlation),
        "limitations": "Feed checks validate responses within the configured coverage and thresholds. Empty results do not establish that no outages occurred. Incident confirmation requires independent evidence for the same report.",
    }


def main():
    parser = argparse.ArgumentParser(description="Collect publicly reported disruptions once")
    parser.add_argument("--state", default="MO", choices=sorted(STATES))
    parser.add_argument("--output")
    args = parser.parse_args()
    report = json.dumps(collect(args.state), indent=2) + "\n"
    if args.output:
        from pathlib import Path
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        print(report, end="")


if __name__ == "__main__":
    main()
