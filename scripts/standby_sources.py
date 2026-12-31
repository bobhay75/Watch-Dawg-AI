"""Private, bounded NOAA/USGS context and satellite inventory recovery.

NWS https://www.weather.gov/documentation/services-web-api
NOAA https://tgftp.nws.noaa.gov/data/observations/metar/stations/
USGS https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php
NOAA GOES https://registry.opendata.aws/noaa-goes/

No supplied URLs, credentials, redirects, report text, probe IDs or private
coordinates. One attempt per approved route. Catalogs cannot establish hazards.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
import time
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener
import xml.etree.ElementTree as ET

from scripts import environment_catalog_fallback as usgs
from scripts import gods_eye_nasa_eonet as eonet
from scripts.intelligence_common import NoRedirect, missouri_zone, timestamp

NWS = "https://api.weather.gov/alerts/active?area=MO"
STATIONS = "https://tgftp.nws.noaa.gov/data/observations/metar/stations/"
MAX_BYTES = 4_000_000
TIMEOUT = 9
S3 = "{http://s3.amazonaws.com/doc/2006-03-01/}"
SCOPE = {
    "weather_mo": ("NOAA/NWS", "Missouri active alert feed only. Empty results cannot establish safety."),
    "weather_station": ("NOAA/NWS", "Branson KBBG or Springfield KSGF METAR only. "
                        "Separate host, shared agency. Cannot replace statewide alerts or another station."),
    "usgs_quakes": ("USGS/ComCat", usgs.COVERAGE),
    "goes_inventory": ("NOAA/GOES-R", "One previous UTC hour of full-disk ABI channel 13 object metadata. "
                       "Different sensors share NOAA and AWS lineage. No pixel, terrain or hazard inference."),
}


def _utc(now):
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    return now.astimezone(timezone.utc)


def _read(url):
    req = Request(url, headers={"User-Agent": eonet.USER_AGENT,
                               "Accept": "application/geo+json, application/json" if url == NWS else "*/*"})
    with build_opener(NoRedirect).open(req, timeout=TIMEOUT) as result:
        if result.status != 200 or result.geturl() != url:
            raise ValueError("unexpected source response")
        return result.read(MAX_BYTES + 1)


def _object(pairs):
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise ValueError("duplicate response field")
    return doc


def _json(raw):
    def invalid(_):
        raise ValueError("non-finite response")
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=invalid)
    if not isinstance(doc, dict) or "error" in doc:
        raise ValueError("invalid source document")
    return doc


def _alerts(raw, now):
    doc = _json(raw)
    items = doc.get("features")
    updated = timestamp(doc.get("updated"))
    if (doc.get("type") != "FeatureCollection" or not isinstance(items, list)
            or len(items) > 500 or doc.get("pagination", {}).get("next") or not updated
            or not now - timedelta(hours=2) <= updated <= now + timedelta(minutes=5)):
        raise ValueError("invalid or stale NWS collection")
    seen = set()
    for item in items:
        p = item["properties"]
        identifier = p["id"]
        zones = p.get("affectedZones", [])
        sent, expires = timestamp(p["sent"]), timestamp(p["expires"])
        if (item["type"] != "Feature" or not isinstance(identifier, str) or not identifier.strip()
                or identifier in seen or p["status"] != "Actual" or p["messageType"] not in ("Alert", "Update")
                or not isinstance(zones, list) or not any(missouri_zone(z) for z in zones)
                or not sent or not expires or sent > now + timedelta(minutes=5)
                or expires <= now or expires <= sent):
            raise ValueError("invalid Missouri alert")
        seen.add(identifier)
    return {"record_count": len(seen), "feed_updated": updated.isoformat()}


def _station(raw, now, station):
    if len(raw) > 4096:
        raise ValueError("oversized METAR")
    stamp, report = raw.decode("ascii").strip().splitlines()
    observed = datetime.strptime(stamp.strip(), "%Y/%m/%d %H:%M").replace(tzinfo=timezone.utc)
    prefix = station + " " + observed.strftime("%d%H%MZ")
    if (not now - timedelta(minutes=90) <= observed <= now + timedelta(minutes=5)
            or not report.startswith(prefix + " ")):
        raise ValueError("stale or mismatched METAR")
    # Temperature and dew point appear in the body, before any remarks.
    values = re.findall(r"(?<!\S)(M?\d{2})/(?:M?\d{2})?(?=\s|$)", report.partition(" RMK ")[0])
    if len(values) != 1:
        raise ValueError("missing or ambiguous temperature")
    temp = int(values[0].replace("M", "-"))
    if not -90 <= temp <= 60:
        raise ValueError("temperature out of bounds")
    return {"record_count": 1, "observed_at": observed.isoformat(), "station": station,
            "temperature_c": temp}


def _quakes(raw, now):
    rows, generated, excluded = usgs.normalize(_json(raw), now, eonet.point, eonet.in_bounds,
                                               eonet.MISSOURI, eonet.OZARKS)
    return {"record_count": len(rows), "feed_updated": generated, "non_earthquake_excluded": excluded}


def _query(now, satellite):
    hour = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=1)
    prefix = hour.strftime("ABI-L2-CMIPF/%Y/%j/%H/") + f"OR_ABI-L2-CMIPF-M6C13_G{satellite}_s"
    query = urlencode({"list-type": 2, "prefix": prefix, "max-keys": 12})
    return f"https://noaa-goes{satellite}.s3.amazonaws.com/?{query}", prefix, hour


def _inventory(raw, now, satellite):
    _, prefix, hour = _query(now, satellite)
    if len(raw) > 65_536 or "<!" in raw.decode("utf-8") or b"\0" in raw:
        raise ValueError("invalid satellite inventory encoding")
    root = ET.fromstring(raw)
    files = root.findall(S3 + "Contents")
    if (root.tag != S3 + "ListBucketResult" or root.findtext(S3 + "Name") != f"noaa-goes{satellite}"
            or root.findtext(S3 + "Prefix") != prefix or root.findtext(S3 + "IsTruncated") != "false"
            or root.findtext(S3 + "KeyCount") != str(len(files)) or not 1 <= len(files) <= 12):
        raise ValueError("missing, truncated or mismatched inventory")
    starts = set()
    for item in files:
        name = item.findtext(S3 + "Key")
        match = re.fullmatch(re.escape(prefix) + r"(\d{14})_e(\d{14})_c(\d{14})\.nc", name)
        if not match or not 0 < int(item.findtext(S3 + "Size")) <= 1_000_000_000:
            raise ValueError("unexpected satellite product")
        start, end, created = (datetime.strptime(s, "%Y%j%H%M%S%f").replace(tzinfo=timezone.utc)
                               for s in match.groups())
        if (not hour <= start < hour + timedelta(hours=1) or start in starts
                or not start < end <= created <= now + timedelta(minutes=5)):
            raise ValueError("unexpected or duplicated acquisition")
        starts.add(start)
    return {"record_count": len(starts), "latest_start": max(starts).isoformat(),
            "window_start": hour.isoformat(), "window_end": (hour + timedelta(hours=1)).isoformat(),
            "satellite": f"GOES-{satellite}"}


def _collect_source(name, choices, now, fetch, mode):
    origin, scope = SCOPE[name]
    result = {"status": "unavailable", "mode": mode, "route": None, "attempts": [],
              "lineage": origin, "limits": scope, "record_count": None, "publication_approved": False}
    for route, url, parse in choices:
        start = time.monotonic()
        row = {"route": route, "url": url, "started_at": datetime.now(timezone.utc).isoformat()}
        result["attempts"].append(row)
        try:
            raw = fetch(url)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
                raise ValueError("source size out of bounds")
            row.update(sha256=sha256(raw).hexdigest(), size=len(raw))
            stats = parse(raw, now)
        except Exception as exc:
            # A failure never replaces evidence from other routes. Never log raw
            # exception messages, upstream text or values controlled by a feed.
            row.update(status="failed", error_type=type(exc).__name__)
            if isinstance(exc, HTTPError):
                row["http_status"] = exc.code
                if exc.code not in (500, 502, 503, 504) or (exc.headers and "Retry-After" in exc.headers):
                    row["stop_reason"] = "provider_restriction_or_terminal_status"
                    break
        else:
            row.update(status="retrieved")
            result.update(status="retrieved", route=route, sha256=row["sha256"], **stats)
            break
        finally:
            row.update(finished_at=datetime.now(timezone.utc).isoformat(),
                       duration_ms=round((time.monotonic() - start) * 1000))
    return result


def _satellites(now, fetch, mode, skip_primary):
    choices = [(f"goes{sat}", _query(now, sat)[0], lambda raw, at, s=sat: _inventory(raw, at, s))
               for sat in ((18,) if skip_primary else (19, 18))]
    receipt = _collect_source("goes_inventory", choices, now, fetch, mode)
    receipt.update(primary_disabled=skip_primary,
                   primary_gap=skip_primary or receipt["route"] != "goes19")
    return receipt


def satellite_canary(now):
    """Actual alternate retrieval only. Never turn it into operational evidence."""
    return _satellites(_utc(now), _read, "canary", True)


def collect(now, *, fetch=None, skip_goes_primary=False):
    now = _utc(now)
    mode = "fixture" if fetch is not None else "canary" if skip_goes_primary else "live"
    reader = fetch if fetch is not None else _read
    sources = {
        "weather_mo": _collect_source("weather_mo", [("nws", NWS, _alerts)], now, reader, mode),
        "weather_station": _collect_source(
            "weather_station", [(site, STATIONS + site + ".TXT", lambda raw, at, s=site: _station(raw, at, s))
                                for site in ("KBBG", "KSGF")], now, reader, mode),
        "usgs_quakes": _collect_source("usgs_quakes", [("usgs", usgs.URL, _quakes)], now, reader, mode),
        "goes_inventory": _satellites(now, reader, mode, skip_goes_primary),
    }
    gaps = [k for k, source in sources.items() if source["status"] != "retrieved"]
    unavailable = len(gaps) == len(sources)
    if sources["weather_station"]["route"] == "KSGF":
        gaps.append("kbbg")
    if sources["goes_inventory"]["primary_gap"]:
        gaps.append("goes19")
    return {"schema": "watch-dawg-standbys/1", "mode": mode, "retrieved_at_utc": now.isoformat(),
            "status": "unavailable" if unavailable else "partial" if gaps else "context_retrieved",
            "coverage_complete": False, "coverage_gaps": gaps, "sources": sources,
            "public_release_approved": False}
