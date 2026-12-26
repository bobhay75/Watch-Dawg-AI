#!/usr/bin/env python3
"""Standalone public-evidence review; conservative evidence classes, no LLM.

Reads only named local collector outputs and, when explicitly requested, bounded
public searches, tag timelines and publisher RSS feeds. No active measurements, logins,
posts, or private data. Source-document validation and thematic overlap do not
verify an incident.
"""
from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
from html import unescape
from html.parser import HTMLParser
import json
import math
import os
from pathlib import Path
from zoneinfo import ZoneInfo
import re
import stat
from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl
from urllib.request import Request, build_opener, HTTPRedirectHandler
from xml.etree import ElementTree as ET


MAX_BYTES = 20 * 1024 * 1024
SOCIAL_MAX_BYTES = 2_000_000
SOCIAL_LIMIT = 20
PUBLIC_TAGS = tuple("https://mastodon.social/api/v1/timelines/tag/" + tag + "?limit=20"
                    for tag in ("missouri", "ozarks", "bransonmo", "springfieldmo",
                                "mowx", "poweroutage", "internetoutage"))
PUBLIC_SEARCH = "https://public.api.bsky.app/xrpc/app.bsky.feed.searchPosts"
SOCIAL_QUERIES = ("Missouri outage", "Ozarks outage", "Branson outage", "90 day blackout")
NEWS_MAX_BYTES = 3_000_000
NEWS_ITEM_LIMIT = 100
# Direct publisher feeds or official home pages for restricted feed discovery.
# No search proxy, login, alternate access to refusals, or article retrieval.
KY3_INDEX = "https://www.ky3.com/news/local/index.rss"
KY3_ORIGIN = "https://www.ky3.com"
KY3_STORY = re.compile(r"https://www\.ky3\.com/20[0-9]{2}/[01][0-9]/[0-3][0-9]/[a-z0-9-]{2,240}/")
LOCAL_NEWS_FEEDS = {
    "ky3_local": KY3_INDEX,
    "krzk_branson": "https://www.legends1063.fm/news/local-news/feed.xml",
    "springfield_daily_citizen": "https://sgfcitizen.org/feed/",
    "missouri_independent": "https://missouriindependent.com/feed/",
    "unite_news_springfield": "https://unitenewsonline.org/feed/",
    "kwto_springfield": "https://933kwto.com/",
    "krms_lake_ozarks": "https://www.krmsradio.com/",
    "ozark_county_times": "https://www.ozarkcountytimes.com/",
    "sgf_neighborhood": "https://sgfneighborhoodnews.com/",
}
# Match advertised links against constants. Never follow an arbitrary href,
# guessed feed, comments URL or redirect. At most one feed per publisher.
NEWS_DISCOVERY = {
    "https://933kwto.com/": "https://933kwto.com/feed/",
    "https://www.krmsradio.com/": "https://www.krmsradio.com/feed/",
    "https://www.ozarkcountytimes.com/": "https://www.ozarkcountytimes.com/rss.xml",
    "https://sgfneighborhoodnews.com/": "https://sgfneighborhoodnews.com/feed/",
}
SOURCE_RULES = {
    "poweroutmap": ("poweroutmap.com", "/api/v1/outages/states/"),
    "ioda": ("api.ioda.inetintel.cc.gatech.edu", "/v2/"),
    "noaa": ("api.weather.gov", "/alerts/"),
    "eonet": ("eonet.gsfc.nasa.gov", "/api/v3/events"),
    "ripe": ("atlas.ripe.net", "/api/v2/probes/"),
    "cloudflare": ("www.cloudflarestatus.com", "/api/v2/summary.json"),
    "goes19": ("noaa-goes19.s3.amazonaws.com", "/ABI-L2-CMIPC/"),
    "sentinel_stac": ("earth-search.aws.element84.com", "/v1/search"),
    "usgs_3dep": ("tnmaccess.nationalmap.gov", "/api/v1/products"),
    "spp": ("www.spp.org", "/grid-conditions"),
    "sema": ("sema.dps.mo.gov", "/newspubs/docs/dailybriefs.pdf"),
    "radar": ("radar.cloudflare.com", "/outage-center"),
    "usgs_archive": ("rockyweb.usgs.gov", "/vdelivery/Datasets/Staged/Elevation/1/TIFF/historical/"),
    "usgs_archive_mirror": ("prd-tnm.s3.amazonaws.com", "/StagedProducts/Elevation/1/TIFF/historical/"),
    "prosper_osborne": ("osborneconstruction.discovered.ai", "/job-details/"),
    "prosper_handshake": ("joinhandshake.com", "/ai/opportunities/"),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def digest_text(value):
    return digest(value.encode("utf-8"))


def utc(value):
    if not isinstance(value, str):
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return result.astimezone(timezone.utc) if result.tzinfo else None
    except (ValueError, OverflowError):
        return None


def iso(value):
    return value.astimezone(timezone.utc).isoformat()


def source_url(url, key):
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url):
        return False
    try:
        host, prefix = SOURCE_RULES[key]
        parsed = urlsplit(url)
        return (parsed.scheme == "https" and parsed.hostname == host
                and parsed.port in (None, 443) and not parsed.username and not parsed.password
                and not parsed.fragment and parsed.path.startswith(prefix)
                and not any(c in url for c in '<>"\\'))
    except (ValueError, KeyError):
        return False


def read_local(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("evidence must be a regular file")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("evidence exceeds safe size")
    return raw


def load_document(path):
    raw = read_local(path)
    doc = json.loads(raw)
    if not isinstance(doc, dict):
        raise ValueError("evidence must be a JSON object")
    return doc, digest(raw)


def load_snapshot(directory):
    files = sorted(Path(directory).glob("*-observations.json"))
    if not files:
        raise ValueError("no retained snapshot manifest")
    path = files[-1]
    doc, receipt = load_document(path)
    raw_name, raw_digest = doc.get("raw_file"), doc.get("raw_sha256")
    if (not isinstance(raw_name, str) or Path(raw_name).name != raw_name
            or not raw_name.endswith("-raw.json") or not isinstance(raw_digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", raw_digest)):
        raise ValueError("missing or invalid raw snapshot receipt")
    if digest(read_local(path.parent / raw_name)) != raw_digest:
        raise ValueError("retained snapshot digest mismatch")
    return doc, receipt, raw_digest


def valid_count(value):
    return type(value) is int and value >= 0


def raw_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def fresh(stamp, now):
    result = utc(stamp)
    return result is not None and -300 <= (now - result).total_seconds() <= 6 * 3600


def row(source, kind, status, urls, stamp, summary, limits):
    return {"source_id": source, "evidence_kind": kind, "coverage_status": status,
            "source_urls": sorted(set(urls)), "retrieved_at_utc": stamp,
            "summary": summary, "limits": limits,
            "incident_claim_status": "unresolved",
            "independently_corroborated": False, "publication_approved": False}


def review_watchdawg(doc, now):
    if doc.get("schema") != "watch-dawg-public-feed-report-v1" or doc.get("region") != "MO":
        raise ValueError("unexpected Watch-Dawg region/schema")
    stamp = doc.get("collected_at_utc")
    if not fresh(stamp, now):
        raise ValueError("missing/stale Watch-Dawg collection timestamp")
    checks = doc.get("verification", {}).get("feed_checks", {})
    failures = doc.get("source_failures", {})
    queries = doc.get("queried_urls", {})
    if not all(isinstance(x, dict) for x in (checks, failures, queries)):
        raise ValueError("missing Watch-Dawg coverage metadata")
    output = []
    for name, key, source in (("power", "poweroutmap", "poweroutmap_aggregator"),
                               ("internet", "ioda", "ioda_regional")):
        check = checks.get(name, {})
        urls = queries.get(name, [])
        if not isinstance(check, dict) or not isinstance(urls, list):
            raise ValueError("invalid public-feed coverage")
        urls_ok = bool(urls) and all(source_url(u, key) for u in urls)
        count = check.get("matching_observations")
        valid = urls_ok and check.get("status") == "response_validated" and name not in failures and valid_count(count)
        output.append(row(source, "state_feed", "source_documented" if valid else "unavailable_or_incomplete",
            urls if urls_ok else [], stamp, {"matching_observations": count if valid_count(count) else None},
            "Thresholded aggregate report; a validated response or zero matches does not verify safety, population-wide coverage, or cause."))
    return output


def review_internet(doc, now):
    stamp = doc.get("retrieved_at")
    if not fresh(stamp, now) or not isinstance(doc.get("sources"), dict):
        raise ValueError("invalid/stale internet fallback report")
    result = []
    for name, key, kind, description in (
        ("atlas_connected", "ripe", "sampled_probe_status", "US probe counts, not Missouri connectivity or subscriber coverage."),
        ("atlas_disconnected", "ripe", "sampled_probe_status", "US probe counts, not Missouri connectivity or subscriber coverage."),
        ("cloudflare_services", "cloudflare", "provider_service_status", "Cloudflare service-component status, not regional internet connectivity."),
    ):
        item = doc["sources"].get(name, {})
        if not isinstance(item, dict):
            item = {}
        url, value, raw_hash = item.get("url"), item.get("value"), item.get("sha256")
        hashed = isinstance(raw_hash, str) and re.fullmatch(r"[0-9a-f]{64}", raw_hash) is not None
        well_formed = (valid_count(value) if key == "ripe" else isinstance(value, dict))
        ok = source_url(url, key) and item.get("status") == "retrieved" and hashed and well_formed
        # Never copy arbitrary incident text or source response contents.
        summary = {"count": value} if ok and key == "ripe" else {"service_status_received": bool(ok)}
        result.append(row(name, kind, "source_documented" if ok else "unavailable_or_incomplete",
            [url] if source_url(url, key) else [], stamp, summary, description))
    return result


def review_noaa(doc, now):
    stamp = doc.get("retrieved_at")
    if not fresh(stamp, now) or not isinstance(doc.get("observations"), list):
        raise ValueError("invalid/stale NOAA observations")
    if doc.get("source") != "https://api.weather.gov/alerts/active?area=MO":
        raise ValueError("unexpected NOAA snapshot query")
    seen, urls, malformed = set(), set(), 0
    for item in doc["observations"]:
        if not isinstance(item, dict):
            malformed += 1
            continue
        ident, source, evidence = item.get("id"), item.get("source"), item.get("evidence")
        if isinstance(ident, str) and ident in seen:
            continue
        url = source.get("url") if isinstance(source, dict) else None
        if (not isinstance(ident, str) or not ident or not source_url(url, "noaa")
                or source.get("name") != "NOAA National Weather Service" or utc(item.get("observed_at")) is None
                or not isinstance(evidence, list) or not any(isinstance(x, dict) and x.get("kind") == "primary" and x.get("url") == url for x in evidence)):
            malformed += 1
            continue
        seen.add(ident)
        urls.add(url)
    return [row("noaa_nws_missouri", "official_alert_records", "source_documented" if not malformed else "unavailable_or_incomplete",
        [doc["source"], *urls], stamp, {"unique_valid_records": len(seen), "malformed_records": malformed},
        "NWS alerts document official notices, not independently observed local impacts; no active alerts is not all-clear.")]


def review_eonet(doc, now):
    stamp = doc.get("retrieved_at")
    if not fresh(stamp, now) or doc.get("source") != "https://eonet.gsfc.nasa.gov/api/v3/events" or not isinstance(doc.get("events"), list):
        raise ValueError("invalid/stale EONET observations")
    seen, invalid, mo, ozarks = set(), 0, 0, 0
    for event in doc["events"]:
        if not isinstance(event, dict):
            invalid += 1
            continue
        ident = event.get("id")
        if isinstance(ident, str) and ident in seen:
            continue
        src = event.get("source")
        url = src.get("url") if isinstance(src, dict) else None
        if (not isinstance(ident, str) or not ident or not isinstance(src, dict)
                or src.get("name") != "NASA EONET" or not source_url(url, "eonet")
                or type(event.get("missouri_point_match")) is not bool or type(event.get("ozarks_point_match")) is not bool):
            invalid += 1
            continue
        seen.add(ident)
        mo += event["missouri_point_match"]
        ozarks += event["ozarks_point_match"]
    return [row("nasa_eonet", "curated_event_catalog", "bounded_catalog_documented" if not invalid else "unavailable_or_incomplete",
        [doc["source"]], stamp, {"unique_valid_catalog_records": len(seen), "invalid_records": invalid,
        "missouri_point_matches": mo, "ozarks_point_matches": ozarks},
        "Bounded catalog entries and approximate point matches, not a comprehensive hazard feed or satellite-pixel analysis.")]


def review_goes(doc, now):
    stamp = doc.get("retrieved_at")
    scenes = doc.get("scenes")
    count = doc.get("common_pixels")
    ok = (fresh(stamp, now) and valid_count(count) and count > 0 and isinstance(scenes, list) and len(scenes) == 2
          and all(isinstance(s, dict) and source_url(s.get("url"), "goes19") and utc(s.get("acquisition_utc")) is not None
                  and isinstance(s.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", s["sha256"]) for s in scenes))
    if not ok:
        raise ValueError("invalid/stale GOES pixel report")
    acquisitions = [utc(s["acquisition_utc"]) for s in scenes]
    if acquisitions[0] >= acquisitions[1] or not fresh(scenes[1]["acquisition_utc"], now):
        raise ValueError("missing comparable GOES acquisition times")
    return [row("noaa_goes19", "collector_reported_pixel_analysis", "analysis_receipt_documented", [s["url"] for s in scenes], stamp,
        {"reported_common_pixels": count, "acquisition_utc": [iso(v) for v in acquisitions]},
        "Downstream review validates the collector receipt, not raw imagery independently; brightness temperature cannot establish outage or terrain change.")]


def review_catalog(doc, now):
    stamp = doc.get("retrieved_at")
    sources = doc.get("sources")
    if not fresh(stamp, now) or not isinstance(sources, dict):
        raise ValueError("invalid/stale satellite catalog")
    result = []
    for name in ("sentinel-2-l2a", "sentinel-1-grd"):
        item = sources.get(name, {})
        if not isinstance(item, dict):
            item = {}
        url, scenes = item.get("url"), item.get("scenes")
        ok = source_url(url, "sentinel_stac") and item.get("status") == "catalog_retrieved" and isinstance(scenes, list)
        result.append(row(name, "satellite_scene_catalog", "bounded_catalog_documented" if ok else "unavailable_or_incomplete",
            [url] if source_url(url, "sentinel_stac") else [], stamp,
            {"catalog_records": len(scenes) if ok else None, "more_pages": item.get("more_pages") is True},
            "Scene metadata only, never raster/pixel analysis; bounded search can omit scenes."))
    return result


def _review_catalog_grid(grid, stamp, now):
    """Check the exact four bounded pages. Cross-border tiles count once."""
    boxes = ("-94.0,36.4,-93.25,36.95", "-93.25,36.4,-92.5,36.95",
             "-94.0,36.95,-93.25,37.5", "-93.25,36.95,-92.5,37.5")
    if not isinstance(grid,dict) or grid.get("status") not in ("partial","retrieved"):
        return None
    pages, unique, links = grid.get("pages"), set(), []
    if not isinstance(pages,list) or len(pages)!=4:
        return None
    for box,page in zip(boxes,pages):
        expected = "https://tnmaccess.nationalmap.gov/api/v1/products?" + urlencode({
            "bbox":box,"datasets":"Digital Elevation Model (DEM) 1 meter",
            "prodFormats":"GeoTIFF","max":5,"outputFormat":"JSON"})
        if not isinstance(page,dict) or page.get("url")!=expected:
            return None
        if page.get("status") in ("unavailable","not_queried"):
            continue
        ids = page.get("product_hashes")
        if not (page.get("status")=="retrieved" and fresh(page.get("retrieved_at"),now)
                and utc(page["retrieved_at"]) <= utc(stamp)
                and raw_hash(page.get("sha256")) and valid_count(page.get("bytes"))
                and 0<page["bytes"]<=1_000_000 and valid_count(page.get("returned_products"))
                and isinstance(ids,list) and len(ids)==page["returned_products"]<=5 and all(map(raw_hash,ids))
                and len(set(ids))==len(ids)):
            return None
        links.append(expected)
        unique.update(ids)
    if (not links or (len(links)==4)!=(grid.get("status")=="retrieved")
            or not valid_count(grid.get("unique_products")) or grid["unique_products"]!=len(unique)):
        return None
    return links,len(unique)


def review_terrain(doc, now):
    stamp = doc.get("retrieved_at")
    comparison = doc.get("comparison")
    url = doc.get("catalog_url")
    ok = fresh(stamp, now) and source_url(url, "usgs_3dep") and isinstance(comparison, dict)
    if not ok:
        raise ValueError("invalid/stale 3DEP report")
    # Do not promote a collector's success to independent confirmation; if no compatible
    # pair was compared, retain that gap even when metadata retrieval succeeded.
    count, cap = doc.get("returned_products"), doc.get("catalog_max_products", 20)
    catalog = (doc.get("catalog_status") == "retrieved" and valid_count(count)
               and type(cap) is int and cap in (1, 20) and count <= cap)
    region = "-94.0,36.4,-92.5,37.5"
    if "catalog_max_products" in doc:
        expected = "https://tnmaccess.nationalmap.gov/api/v1/products?" + urlencode({
            "bbox": region, "datasets": "Digital Elevation Model (DEM) 1 meter",
            "prodFormats": "GeoTIFF", "max": cap, "outputFormat": "JSON"})
        catalog = catalog and url == expected
    summary = {"catalog_records": count if catalog else None, "product_limit": cap if catalog else None}
    urls = [url]
    if not catalog and doc.get("catalog_status")=="unavailable" and doc.get("returned_products") is None:
        evidence = _review_catalog_grid(doc.get("catalog_grid"), stamp, now)
        if evidence:
            links, distinct = evidence
            urls.extend(links)
            summary["grid_pages"] = len(links)
            summary["distinct_grid_records"] = distinct
            if len(links)==4:
                catalog = True
                summary.update(catalog_records=distinct, product_limit=20, catalog_method="four_bounded_pages")
    context = doc.get("catalog_fallback")
    index = "https://index.nationalmap.gov/arcgis/rest/services/3DEPElevationIndex/MapServer/1/query?" + urlencode({
        "where": "1=1", "geometry": region, "geometryType": "esriGeometryEnvelope",
        "inSR": 4326, "spatialRel": "esriSpatialRelIntersects", "returnGeometry": "false",
        "returnCountOnly": "true", "f": "json"})
    if (not catalog and isinstance(context, dict) and context.get("status") == "availability_only"
            and context.get("url") == index and raw_hash(context.get("sha256"))
            and valid_count(context.get("bytes")) and 0 < context["bytes"] <= 8192
            and valid_count(context.get("feature_count")) and context["feature_count"] < 2**31
            and fresh(context.get("retrieved_at"), now)):
        urls.append(index)
        summary["index_context"] = {k: context[k] for k in ("feature_count", "sha256", "retrieved_at")}
    rows = [row("usgs_3dep", "elevation_catalog", "bounded_catalog_documented" if catalog else "unavailable_or_incomplete",
        urls, stamp, summary, "Index features indicate footprints only. Catalog counts and elevation analysis are separate.")]
    archive = doc.get("archive")
    rows.extend(review_archive(archive if isinstance(archive, dict) else {"comparison": comparison}, now, stamp=stamp))
    return rows


def review_archive(doc, now, *, stamp=None):
    stamp = stamp or doc.get("retrieved_at") or doc.get("retrieved_at_utc")
    if not fresh(stamp, now):
        raise ValueError("invalid/stale terrain archive receipt")
    comparison, products = doc.get("comparison"), doc.get("products")
    urls, dates, raster_hashes, metadata_hashes = [], set(), set(), set()
    if isinstance(products, list) and len(products) == 2:
        for product in products:
            if not isinstance(product, dict) or not isinstance(product.get("raster"), dict):
                continue
            raster, metadata = product["raster"], product.get("metadata")
            url, production_date, product_id = raster.get("url"), product.get("product_production_date"), product.get("id")
            if not isinstance(production_date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", production_date):
                continue
            try:
                date.fromisoformat(production_date)
            except ValueError:
                continue
            # The collector is fixed to a single public regional tile. Date and
            # product identifier must agree with both official object URLs.
            if product_id != "USGS_1_n37w094_" + production_date.replace("-", ""):
                continue
            if not archive_object(raster, product_id + ".tif", 65_000_000):
                continue
            urls.append(url)
            dates.add(production_date)
            raster_hashes.add(raster["sha256"])
            if archive_object(metadata, product_id + ".xml", 200_000) and archive_metadata(metadata):
                urls.append(metadata["url"])
                metadata_hashes.add(metadata["sha256"])
    common = comparison.get("common_valid_cells") if isinstance(comparison, dict) else None
    compared = (len(set(urls)) == 4 and len(dates) == len(raster_hashes) == len(metadata_hashes) == 2
                and valid_archive_comparison(comparison))
    return [row("usgs_historical_archive", "elevation_comparison_receipt",
        "analysis_receipt_documented" if compared else "unavailable_or_incomplete", urls, stamp,
        {"collector_comparison_status": "completed" if compared else "unavailable", "reported_common_valid_cells": common if compared else None,
         "reported_common_valid_fraction": comparison["common_valid_fraction"] if compared else None,
         "reported_geometric_overlap_fraction": comparison["geometric_overlap_fraction"] if compared else None,
         "alignment": comparison["alignment"] if compared else None,
         "production_dates": sorted(dates)},
        "Downstream review validates two dated product receipts; production dates are not survey acquisition dates. Product-version differences may reflect processing or source data revisions, not confirmed physical change.")]


def finite_number(value):
    # Avoid bool-as-int and nonfinite JSON extension values.
    return type(value) in (int, float) and abs(value) <= 1e15 and math.isfinite(value)


def numeric_vector(value, size):
    return isinstance(value, list) and len(value) == size and all(finite_number(v) for v in value)


def archive_object(record, filename, limit):
    if not isinstance(record, dict):
        return False
    url = record.get("url")
    return ((source_url(url, "usgs_archive") or source_url(url, "usgs_archive_mirror"))
            and urlsplit(url).path.endswith("/n37w094/" + filename) and not urlsplit(url).query
            and raw_hash(record.get("sha256")) and valid_count(record.get("bytes")) and 0 < record["bytes"] <= limit)


def archive_metadata(metadata):
    for key, allowed in (("horizontal_datum", {"nad83", "northamericandatumof1983"}),
                         ("vertical_datum", {"navd88", "northamericanverticaldatumof1988"}),
                         ("vertical_units", {"m", "meter", "meters", "metre", "metres"})):
        values = metadata.get(key)
        if not isinstance(values, list) or not values or not all(isinstance(v, str) for v in values):
            return False
        if not {re.sub(r"[^a-z0-9]", "", v.casefold()) for v in values} <= allowed:
            return False
    return True


def valid_archive_header(h):
    if not isinstance(h, dict) or h.get("crs") != "EPSG:4269" or h.get("bands") != 1:
        return False
    transform, bounds, res, grid = (h.get(k) for k in ("transform", "bounds", "resolution", "grid_size"))
    if not (numeric_vector(transform, 6) and numeric_vector(bounds, 4) and numeric_vector(res, 2)
            and isinstance(grid, list) and len(grid) == 2 and all(valid_count(v) and v > 0 for v in grid)):
        return False
    a, b, c, d, e, f = transform
    if a <= 0 or e >= 0 or abs(b) > 1e-12 or abs(d) > 1e-12 or not all(0 < v <= 0.001 for v in res):
        return False
    if not (math.isclose(res[0], a, abs_tol=1e-12) and math.isclose(res[1], -e, abs_tol=1e-12)):
        return False
    # The archived tile's full public bounds must be consistent with the affine
    # transform and native grid, and remain within the known regional tile.
    expected = (c, f + grid[1] * e, c + grid[0] * a, f)
    if not all(math.isclose(x, y, abs_tol=1e-8, rel_tol=0) for x, y in zip(expected, bounds)):
        return False
    if not (-94.01 <= bounds[0] < bounds[2] <= -92.99 and 35.99 <= bounds[1] < bounds[3] <= 37.01):
        return False
    dtype, nodata, units = h.get("dtype"), h.get("nodata"), h.get("units")
    return (isinstance(dtype, list) and len(dtype) == 1 and isinstance(dtype[0], str)
            and bool(re.fullmatch(r"(?:u?int(?:8|16|32|64)|float(?:32|64))", dtype[0]))
            and isinstance(nodata, list) and len(nodata) == 1 and (nodata[0] is None or finite_number(nodata[0]))
            and isinstance(units, list) and len(units) == 1
            and (units[0] is None or (isinstance(units[0], str) and units[0].casefold() in {"m", "meter", "meters", "metre", "metres"}))
            and h.get("scale") == [1.0] and h.get("offset") == [0.0])


def valid_archive_comparison(c):
    if not isinstance(c, dict) or c.get("status") != "completed":
        return False
    alignment = c.get("alignment")
    allowed = {"exact native grid; no resampling", "new product nearest-neighbor aligned to old native grid; no interpolation"}
    if not isinstance(alignment, str) or alignment not in allowed or c.get("method") != "direct quality-masked GeoTIFF archive version comparison; " + alignment:
        return False
    headers = c.get("raster_headers")
    if not isinstance(headers, list) or len(headers) != 2 or not all(valid_archive_header(h) for h in headers):
        return False
    old, new = headers
    if (c.get("crs") != "EPSG:4269" or c.get("vertical_unit") != "meters"
            or c.get("vertical_datum_basis") != "both official FGDC XML files explicitly state NAD83/NAVD88/meters"
            or c.get("grid_size") != old["grid_size"] or c.get("resolution") != old["resolution"]):
        return False
    if alignment == "exact native grid; no resampling" and any(old[k] != new[k] for k in ("transform", "grid_size", "dtype")):
        return False
    rel = c.get("resolution_relative_difference")
    expected = [abs(a-b)/max(a,b) for a,b in zip(old["resolution"], new["resolution"])]
    if (not numeric_vector(rel, 2) or not all(0 <= v <= 0.01 and math.isclose(v, e, abs_tol=1e-9, rel_tol=0) for v,e in zip(rel, expected))):
        return False
    a,b = old["bounds"], new["bounds"]
    if max(a[0],b[0]) >= min(a[2],b[2]) or max(a[1],b[1]) >= min(a[3],b[3]):
        return False
    cells, common, overlap, fraction = (c.get(k) for k in ("region_grid_cells", "common_valid_cells", "geometric_overlap_fraction", "common_valid_fraction"))
    return (valid_count(cells) and 100 <= cells <= min(16_000_000, math.prod(old["grid_size"]))
            and valid_count(common) and 100 <= common <= cells and finite_number(overlap) and 0.8 <= overlap <= 1
            and finite_number(fraction) and 0.5 <= fraction <= 1 and math.isclose(fraction, common/cells, abs_tol=5.1e-7, rel_tol=0)
            and finite_number(c.get("median_new_minus_old")) and finite_number(c.get("rmse_change")) and c["rmse_change"] >= 0)


# Mirror the eight named Missouri rows. Neighboring operators are supplemental.
UTILITY_TARGETS = {"white_river": "White River Valley", "ozark_electric": "Ozark Electric",
                   "southwest": "Southwest", "barry": "Barry County",
                   "webster_electric": "Webster County", "new_mac": "New-Mac Electric",
                   "springfield": "City of Springfield", "liberty": "Liberty Utilities"}


def sema_sections(item, stamp):
    """Preserve defensible secondary snapshot sections even on partial extraction."""
    tables = item.get("tables")
    if not isinstance(tables, dict):
        return {}
    allowed = {"cooperatives": ("White River Valley", "Ozark Electric", "Southwest", "Barry County", "Webster County", "New-Mac Electric"),
               "systems": ("City of Springfield", "Liberty Utilities")}
    sections = {}
    for key, labels in allowed.items():
        table = tables.get(key)
        if not isinstance(table, dict) or table.get("status") != "published_snapshot":
            continue
        event_stamp, age = utc(table.get("conditions_as_of_utc")), table.get("age_hours")
        observed = utc(stamp)
        if not observed or not event_stamp or not finite_number(age):
            continue
        elapsed = (observed - event_stamp).total_seconds()/3600
        freshness = "recent_snapshot" if elapsed <= 36 else "stale_snapshot"
        if elapsed < -0.25 or age < 0 or abs(age - max(0, elapsed)) > 0.02 or table.get("freshness") != freshness:
            continue
        rows = table.get("aggregates")
        if not isinstance(rows, dict):
            continue
        accepted = {}
        for label in labels:
            row_data = rows.get(label)
            if not isinstance(row_data, dict) or row_data.get("status") != "aggregate_retrieved":
                continue
            # A published "120,000+" is a lower bound, never an exact count.
            lower_bound = key == "systems" and row_data.get("customer_count_qualifier") == "at_least"
            if lower_bound and "customers" in row_data:
                continue  # contradictory count conventions
            customer_field = "customers_minimum" if lower_bound else "customers"
            keys = ("reported_outage_value",) if key == "cooperatives" else (customer_field, "outages", "customers_affected")
            if not all(valid_count(row_data.get(k)) for k in keys):
                continue
            if key == "systems" and (not 0 <= row_data["customers_affected"] <= row_data[customer_field] or row_data[customer_field] <= 0):
                continue
            accepted[label] = {k: row_data[k] for k in keys}
            if lower_bound:
                accepted[label]["customer_count_qualifier"] = "at_least"
        if accepted:
            sections[key] = {"conditions_as_of_utc": iso(event_stamp), "age_hours_at_collection": age, "freshness": freshness,
                             "documented_aggregates": accepted, "unavailable_aggregate_labels": sorted(set(labels) - set(accepted))}
    return sections


def _utility_context(doc, stamp):
    """Treat official bulletins and county estimates as separate supporting context."""
    indexes = {"white_river": "https://www.whiteriver.org/about-us/media-room/news-release-library/",
               "springfield": "https://www.cityutilities.net/m/NewsFlash?cat=6"}
    observed = utc(stamp)
    today = observed.astimezone(ZoneInfo("America/Chicago")).date()
    counties, bulletins = {}, {}

    def checked(group, key, url, maximum):
        group_data = doc.get(group)
        item = group_data.get(key) if isinstance(group_data, dict) else None
        if (isinstance(item, dict) and item.get("status") == "retrieved" and item.get("url") == url
                and item.get("final_url") == url and raw_hash(item.get("sha256"))
                and valid_count(item.get("bytes")) and 0 < item["bytes"] <= maximum):
            return item
        return {}

    for key, url in indexes.items():
        item = checked("direct_provider_bulletins", key, url, 2_000_000)
        try:
            latest = date.fromisoformat(item["latest_publication_date"])
        except (KeyError, TypeError, ValueError):
            continue
        count, matches = item.get("dated_bulletins"), item.get("recent_topic_matches")
        if (valid_count(count) and count > 0 and valid_count(matches) and matches <= count and latest <= today
                and (not matches or (today - latest).days <= 2)):
            bulletins[key] = {"url": url, "sha256": item["sha256"], "dated_bulletins": count,
                              "latest_publication_date": latest.isoformat(), "recent_topic_matches": matches}

    for fips, county in (("29209", "Stone"), ("29213", "Taney"), ("29009", "Barry"),
                         ("29225", "Webster"), ("29119", "McDonald"), ("29145", "Newton"),
                         ("29077", "Greene"), ("29167", "Polk"), ("29097", "Jasper"), ("29043", "Christian")):
        url = "https://poweroutmap.com/api/v1/outages/counties/" + fips
        item = checked("county_power_context", fips, url, 64_000)
        when = utc(item.get("observed_at_utc"))
        out, total = item.get("customers_out"), item.get("customers")
        if (item.get("state") == "MO" and item.get("county") == county and item.get("fips") == fips
                and item.get("source") == "Power Out Map" and item.get("source_url") == "https://poweroutmap.com/"
                and valid_count(out) and valid_count(total) and 0 < total and out <= total
                and when and -300 <= (observed - when).total_seconds() <= 5400):
            counties[fips] = {"url": url, "sha256": item["sha256"], "county": county, "state": "MO",
                              "observed_at_utc": iso(when), "customers_out": out, "customers": total}
    return {"direct_utility_collection_performed": False, "provider_bulletin_indexes": bulletins,
            "county_aggregator_context": counties}


def review_utility(doc, now):
    stamp = doc.get("observed_at_utc")
    sources = doc.get("sources")
    if (doc.get("schema") != "watch-dawg-utility-aggregate/v1" or not fresh(stamp, now) or not isinstance(sources, dict)):
        raise ValueError("invalid/stale utility aggregate receipt")
    result = []
    for name, kind, detail in (("spp", "operator_published_status", "conditions"), ("sema", "official_secondary_utility_snapshot", "tables")):
        item = sources.get(name, {})
        if not isinstance(item, dict):
            item = {}
        url, endpoint = item.get("url"), item.get("final_url")
        values = item.get(detail)
        receipt = source_url(url, name) and source_url(endpoint, name) and raw_hash(item.get("sha256"))
        ok = receipt and item.get("status") == "retrieved" and isinstance(values, dict) and bool(values)
        summary = {"documented_aggregate_sections": len(values) if ok else None}
        if name == "sema":
            retrieved = (receipt and item.get("retrieval_status") == "retrieved" and valid_count(item.get("bytes")) and item["bytes"] > 0)
            sections = sema_sections(item, stamp) if retrieved else {}
            ok = (retrieved and item.get("status") == "retrieved" and len(sections) == 2
                  and all(s["freshness"] == "recent_snapshot" and not s["unavailable_aggregate_labels"] for s in sections.values()))
            summary = {"documented_aggregate_sections": len(sections) if retrieved else None,
                       "published_sections": sections, "unavailable_sections": sorted({"cooperatives", "systems"} - set(sections)),
                       "published_snapshot_complete": bool(ok)}
        result.append(row(name, kind, "source_documented" if ok else "unavailable_or_incomplete", [url] if source_url(url, name) else [], stamp,
            summary,
            "Operator balancing-area status is not customer outage data; SEMA is a published secondary snapshot, not direct current utility coverage or regional all-clear."))
    context = _utility_context(doc, stamp)
    urls = [v["url"] for k in ("provider_bulletin_indexes", "county_aggregator_context") for v in context[k].values()]
    direct = doc.get("direct_utility_coverage")
    allowed = {"url","provider","status","observed_at_utc","customers","customers_out","method","sha256"}
    known = {"white_river": ("White River Valley Electric Cooperative","https://whiteriver.outagemap.coop/"),
             "ozark_electric": ("Ozark Electric Cooperative","https://ozarkelectric.outagemap.coop/"),
             "new_mac": ("New-Mac Electric Cooperative","https://newmac.outagemap.coop/"),
             "webster_electric": ("Webster Electric Cooperative","https://websterec.outagemap.coop/"),
             "southwest": ("Southwest Electric Cooperative","https://www.swec.org/outages"),
             "springfield": ("City Utilities of Springfield","https://outagemap.cityutilities.net/"),
             "sac_osage": ("Sac Osage Electric Cooperative","https://sacosage.outagemap.coop/"),
             "ozark_border": ("Ozark Border Electric Cooperative","https://ozarkborder.outagemap.coop/")}
    verified = {}
    if isinstance(direct,dict) and direct.get("status") == "public_summary_observed":
        entries = direct.get("provider_summaries", {"white_river":direct.get("summary")})
        for key,(provider,address) in known.items():
            item = entries.get(key) if isinstance(entries,dict) else None
            if not isinstance(item,dict) or set(item) != allowed:
                continue
            if key == "white_river" and direct.get("summary") != item:
                continue
            t, total, out = utc(item["observed_at_utc"]), item["customers"], item["customers_out"]
            if (item["url"] == address and item["method"] == "visible_provider_summary"
                    and item["provider"] == provider and item["status"] == "retrieved"
                    and valid_count(out) and valid_count(total) and 0 < total <= 1000000 and out <= total
                    and t and -300 <= (utc(stamp)-t).total_seconds() <= 5400
                    and item["sha256"] == digest_text(json.dumps({k:v for k,v in item.items() if k != "sha256"},sort_keys=True))):
                verified[key] = item
                urls.append(address)
    missing = sorted(set(UTILITY_TARGETS) - verified.keys())
    context.update(direct_utility_collection_performed=bool(verified), verified_providers=verified,
                   missing_providers=missing, no_verified_endpoint=sorted(set(UTILITY_TARGETS) - known.keys()),
                   supplemental_providers=sorted(set(verified) - UTILITY_TARGETS.keys()))
    result.append(row("direct_local_utility", "direct_utility_coverage",
        "unavailable_or_incomplete" if missing else "source_documented", urls, stamp,
        context, "Only a validated first-party summary supplies provider counts. Individual operators do not establish regional coverage. County figures share the statewide aggregator."))
    return result


def _atlas_review(item, box, stamp, now):
    """Verify both status queries independently against the intended rectangle."""
    absent = {"sample_size": None, "threshold_met": False, "receipts": {}}
    if (not isinstance(item, dict) or item.get("scope_box") != list(box) or item.get("country_filter") != "US"
            or not isinstance(item.get("sources"), dict)):
        return absent
    west, south, east, north = box
    receipts = {}
    for status in ("Connected", "Disconnected"):
        piece = item["sources"].get(status.lower())
        url = "https://atlas.ripe.net/api/v2/probes/?" + urlencode({
            "country_code": "US", "is_public": "true", "latitude__gte": south, "latitude__lte": north,
            "longitude__gte": west, "longitude__lte": east, "status_name": status, "page_size": 1, "fields": "status"})
        if (not isinstance(piece, dict) or piece.get("url") != url or not raw_hash(piece.get("sha256"))
                or piece.get("status") != "retrieved" or not valid_count(piece.get("count"))):
            return absent
        attempts = piece.get("transport_attempts")
        if not isinstance(attempts, list) or not 1 <= len(attempts) <= 3 or not isinstance(attempts[-1], dict):
            return absent
        last = attempts[-1]
        started, ended = utc(last.get("started_at")), utc(last.get("finished_at"))
        if (last.get("status") != "retrieved" or not started or not ended
                or not utc(stamp) <= started <= ended <= now + timedelta(minutes=5)):
            return absent
        receipts[status.lower()] = {"url": url, "sha256": piece["sha256"], "count": piece["count"]}
    size = sum(v["count"] for v in receipts.values())
    expected = "retrieved_sample" if size >= 10 else "retrieved_sparse_sample"
    if (not valid_count(item.get("sample_size")) or item["sample_size"] != size or item.get("status") != expected):
        return absent
    return {"sample_size": size, "threshold_met": size >= 10, "receipts": receipts}


def _snapshot_check(item, sample, stamp, now):
    """Match the distinct-probe snapshot to each status count within this collection."""
    snap = item.get("status_snapshot") if isinstance(item, dict) else None
    if not isinstance(snap, dict):
        return "missing"
    url = "https://atlas.ripe.net/api/v2/probes/?" + urlencode({
        "country_code":"US", "is_public":"true", "latitude__gte":36.4, "latitude__lte":37.5,
        "longitude__gte":-94.0, "longitude__lte":-92.5, "status__in":"1,2", "page_size":100, "fields":"status"})
    if snap.get("url") != url or snap.get("status") != "retrieved" or not raw_hash(snap.get("sha256")):
        return "unavailable"
    attempts = snap.get("transport_attempts")
    if not isinstance(attempts, list) or not 1 <= len(attempts) <= 3 or not isinstance(attempts[-1], dict):
        return "invalid"
    last = attempts[-1]
    start, end = utc(last.get("started_at")), utc(last.get("finished_at"))
    if (last.get("status") != "retrieved" or not start or not end
            or not utc(stamp) <= start <= end <= now + timedelta(minutes=5)):
        return "invalid"
    if (sample["sample_size"] is None or sample["sample_size"] > 100
            or any(not valid_count(snap.get(k)) or snap[k] != sample["receipts"][k]["count"]
                   for k in ("connected","disconnected"))):
        return "mismatch"
    return "matched"


def _radar_review(item, stamp):
    """Document only the bounded national catalog. A CSV cannot prove API access."""
    item = item if isinstance(item, dict) else {}
    method, auth = item.get("method"), item.get("api_status")
    url = item.get("url")
    is_csv = (method == "public_csv" and url == "https://radar.cloudflare.com/charts/InternetOutagesTable/attachment"
              and auth in ("not_queried_auth_required", "unavailable") and "public_csv_failure" not in item)
    is_api = (method == "radar_api" and auth == "retrieved" and "radar_api_failure" not in item
              and url == "https://api.cloudflare.com/client/v4/radar/annotations/outages?location=US&dateRange=7d&limit=100")
    count, latest = item.get("us_observations_7d"), utc(item.get("latest_us_start_utc"))
    ok = (item.get("status") == "retrieved" and raw_hash(item.get("sha256")) and item.get("complete_window") is False
          and (is_csv or is_api) and valid_count(count) and count <= (100 if is_api else 10000)
          and ((count == 0 and "latest_us_start_utc" in item and item["latest_us_start_utc"] is None)
               or (count > 0 and latest is not None and 0 <= (utc(stamp) - latest).total_seconds() < 7 * 86400)))
    summary = {"scope": "US", "complete_window": False,
               "api_status": auth if ok or auth in ("not_queried_auth_required", "unavailable") else "unavailable",
               "method": method if ok else None, "us_observations_7d": count if ok else None,
               "latest_us_start_utc": iso(latest) if ok and latest else None}
    if ok:
        summary["sha256"] = item["sha256"]
    if is_api and ok:
        n = item.get("api_rows")
        summary["page_status"] = ("bounded" if valid_count(n) and count <= n < 100 else
                                  "limit_reached" if valid_count(n) and n == 100 else "unverified")
    elif auth == "unavailable":
        code = item.get("radar_api_http_status")
        if valid_count(code) and 400 <= code <= 599:
            summary["api_http_status"] = code
    return row("cloudflare_radar_outages", "national_outage_catalog",
               "bounded_catalog_documented" if ok else "unavailable_or_incomplete",
               [url] if ok else [], stamp, summary,
               "US-tagged outage rows only. The window may be partial. No Missouri-specific impact, attribution, or all-clear inferred.")


def review_regional_internet(doc, now):
    stamp, sources = doc.get("retrieved_at_utc"), doc.get("sources")
    if doc.get("schema") != "watch-dawg-regional-internet-evidence/1" or not fresh(stamp, now) or not isinstance(sources, dict):
        raise ValueError("invalid/stale regional internet receipt")
    result = []
    for name in ("ioda_bgp", "ioda_ping-slash24"):
        item = sources.get(name, {})
        if not isinstance(item, dict):
            item = {}
        url, baseline = item.get("url"), item.get("baseline_window_count")
        scope = sources.get("ioda_scope", {})
        ok = (isinstance(scope, dict) and scope.get("status") == "validated" and scope.get("region") == "Missouri"
              and source_url(scope.get("url"), "ioda") and raw_hash(scope.get("sha256"))
              and source_url(url, "ioda") and raw_hash(item.get("sha256")) and item.get("status") == "comparison_available"
              and scope.get("region_code") == item.get("region_code") and valid_count(baseline) and baseline >= 4)
        result.append(row(name, "regional_provider_historical_baseline", "analysis_receipt_documented" if ok else "unavailable_or_incomplete",
            [url] if source_url(url, "ioda") else [], stamp, {"baseline_window_count": baseline if valid_count(baseline) else None},
            "Lagged matched historical provider signal windows, not incident verification or direct subscriber outage measurement."))
    for name, box in (("atlas_ozarks", (-94.0, 36.4, -92.5, 37.5)), ("atlas_missouri_rect", (-95.8, 35.9, -89.0, 40.7))):
        sample = _atlas_review(sources.get(name), box, stamp, now)
        urls = [entry["url"] for entry in sample["receipts"].values()]
        if name == "atlas_ozarks":
            sample["snapshot"] = _snapshot_check(sources.get(name), sample, stamp, now)
            if sample["snapshot"] != "matched":
                sample["threshold_met"] = False
            wider = _atlas_review(sources.get("atlas_ozarks_regional_context"), (-94.55, 35.9, -91.7, 38.0), stamp, now)
            sample["shortfall"] = max(0, 10-sample["sample_size"]) if valid_count(sample.get("sample_size")) else None
            sample["wider_context"] = {**wider, "scope": "Overlapping cross-border area, excluded from the local sample."}
        result.append(row(name, "regional_probe_status_sample", "source_documented" if sample["threshold_met"] else "unavailable_or_incomplete",
            urls, stamp, sample, "Public approximate-rectangle probe status. It is not representative of residents, providers, or local Internet access."))
    cf = sources.get("cloudflare_service_status", {})
    cf = cf if isinstance(cf, dict) else {}
    cf_url = cf.get("url")
    cf_ok = source_url(cf_url, "cloudflare") and raw_hash(cf.get("sha256")) and cf.get("status") == "retrieved"
    result.append(row("regional_cloudflare_service_status", "provider_service_status", "source_documented" if cf_ok else "unavailable_or_incomplete",
        [cf_url] if source_url(cf_url, "cloudflare") else [], stamp, {"service_status_received": bool(cf_ok)},
        "Service status does not measure regional connectivity."))
    radar = _radar_review(sources.get("cloudflare_radar_outages"), stamp)
    item = doc.get("national_alert_context")
    end = int(utc(stamp).timestamp())
    start = end - 604800
    url = "https://api.ioda.inetintel.cc.gatech.edu/v2/outages/alerts?" + urlencode({
        "from": start, "until": end, "entityType": "country", "entityCode": "US", "limit": 100, "page": 0})
    if (isinstance(item, dict) and item.get("status") in ("bounded_page","empty_page")
            and item.get("url") == url and raw_hash(item.get("sha256")) and item.get("complete_window") is False
            and valid_count(item.get("alert_rows")) and item["alert_rows"] <= 100
            and (item["status"] != "empty_page" or item["alert_rows"] == 0)):
        radar["summary"]["secondary_ioda_context"] = {"url": url, "sha256": item["sha256"],
            "rows": item["alert_rows"], "scope": "US first page. Same provider as regional IODA. No Radar credit."}
    result.append(radar)
    return result


def review_prosper(doc, now):
    stamp, sources = doc.get("collected_at_utc"), doc.get("sources")
    if doc.get("schema") != "prosper-public-opportunity-evidence-v1" or not fresh(stamp, now) or not isinstance(sources, list):
        raise ValueError("invalid/stale Prosper public opportunity receipt")
    result, seen = [], set()
    allowed_ids = {"osborne-construction-pm", "osborne-traveling-superintendent", "handshake-construction-pm", "handshake-generalist", "handshake-video-tasks"}
    for item in sources:
        if not isinstance(item, dict) or item.get("id") not in allowed_ids or item["id"] in seen:
            continue
        ident = item["id"]
        seen.add(ident)
        key = "prosper_osborne" if ident.startswith("osborne-") else "prosper_handshake"
        url = item.get("source_url")
        terms = (source_url(url, key) and source_url(item.get("final_url"), key) and raw_hash(item.get("response_sha256"))
                 and item.get("status") == "live_public_terms_observed" and item.get("guaranteed_placement") is False)
        cost = item.get("cost_gate")
        cost_gate = ("employer_support_documented_no_expense_stated" if cost == "employer_support_documented_no_mandatory_applicant_expense_stated"
                     else "hold_or_manual_cost_confirmation_required")
        result.append(row(ident, "original_public_opportunity_terms", "source_documented" if terms else "unavailable_or_incomplete",
            [url] if source_url(url, key) else [], stamp, {"public_terms_documented": bool(terms), "upfront_cost_gate": cost_gate,
                "guaranteed_placement": False}, "Public employer/sponsor terms are not a job offer, applicant fit, verified zero costs, or income guarantee; no application performed."))
    for ident in sorted(allowed_ids - seen):
        result.append(row(ident, "original_public_opportunity_terms", "unavailable_or_incomplete", [], stamp,
            {"public_terms_documented": False}, "Expected opportunity source receipt missing."))
    return result


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("public search redirect refused")


def fetch_social(url):
    if not url.startswith(PUBLIC_SEARCH + "?") and url not in PUBLIC_TAGS:
        raise ValueError("unapproved public search endpoint")
    req = Request(url, headers={"Accept": "application/json", "User-Agent": "Watch-Dawg Trust-Worthy bounded public evidence review"})
    with build_opener(NoRedirect).open(req, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected public search response")
        raw = response.read(SOCIAL_MAX_BYTES + 1)
    if len(raw) > SOCIAL_MAX_BYTES:
        raise ValueError("public search exceeded byte limit")
    return json.loads(raw), digest(raw)


def normalize_link(value):
    if not isinstance(value, str):
        return None
    try:
        p = urlsplit(value)
        if p.scheme not in ("https", "http") or not p.hostname or p.username or p.password:
            return None
        query = urlencode(sorted((k, v) for k, v in parse_qsl(p.query) if not k.casefold().startswith("utm_") and k.casefold() not in {"fbclid", "gclid"}))
        # Normalize only for dependency clustering; never fetch the link.
        return urlunsplit(("https", p.hostname.casefold(), p.path.rstrip("/") or "/", query, ""))
    except ValueError:
        return None


def post_dependencies(record):
    dependencies = set()
    reply = record.get("reply")
    if isinstance(reply, dict):
        for key in ("root", "parent"):
            node = reply.get(key)
            if isinstance(node, dict) and isinstance(node.get("uri"), str):
                dependencies.add("at:" + node["uri"])
    # Embedded copies/quotes are one dependency chain, not independent sources.
    def walk(embed, depth=0):
        if not isinstance(embed, dict) or depth > 3:
            return
        uri = embed.get("uri")
        if isinstance(uri, str):
            link = normalize_link(uri)
            if link:
                dependencies.add("link:" + link)
            elif uri.startswith("at://"):
                dependencies.add("at:" + uri)
        for key in ("record", "external", "media"):
            walk(embed.get(key), depth + 1)
    walk(record.get("embed"))
    for facet in record.get("facets", []) if isinstance(record.get("facets"), list) else []:
        if not isinstance(facet, dict) or not isinstance(facet.get("features"), list):
            continue
        for feature in facet["features"]:
            link = normalize_link(feature.get("uri")) if isinstance(feature, dict) else None
            if link:
                dependencies.add("link:" + link)
    for value in re.findall(r"https?://[^\s<>]+", record.get("text", "")):
        link = normalize_link(value.rstrip(".,);!?"))
        if link:
            dependencies.add("link:" + link)
    return dependencies


def public_tag_candidate(post, now):
    if (not isinstance(post, dict) or post.get("visibility") != "public"
            or post.get("reblog") is not None or post.get("sensitive") is not False
            or not isinstance(post.get("account"), dict)
            or not isinstance(post.get("content"), str)):
        return False, None
    uri, author = post.get("uri"), post["account"].get("url")
    if not normalize_link(uri) or not normalize_link(author):
        return False, None
    content = post["content"]
    text = unescape(re.sub(r"<[^>]*>", " ", content))
    links = {normalize_link(unescape(url)) for url in re.findall(r'href="(https?://[^"]+)"', content)}
    keys = {"author:" + author, "post:" + uri}
    keys.update("link:" + url for url in links if url and "/tags/" not in url)
    return classify_social(uri, text, utc(post.get("created_at")), None, now, keys)


def social_candidate(post, now):
    if not isinstance(post, dict) or not isinstance(post.get("record"), dict) or not isinstance(post.get("author"), dict):
        return False, None
    record = post["record"]
    uri, author, text = post.get("uri"), post["author"].get("did"), record.get("text")
    if not all(isinstance(v, str) and v for v in (uri, author, text)) or not uri.startswith("at://") or not author.startswith("did:"):
        return False, None
    posted, indexed = utc(record.get("createdAt")), utc(post.get("indexedAt"))
    keys = {"post:" + uri, "at:" + uri, "author:" + author}
    keys.update(post_dependencies(record))
    return classify_social(uri, text, posted, indexed, now, keys)


def classify_social(uri, text, posted, indexed, now, keys):
    # Publication time, not the actual event time. Search ranking timestamp may differ.
    if not text.strip() or posted is None or not now - timedelta(hours=24) <= posted <= now + timedelta(minutes=5):
        return False, None
    normalized = " ".join(text.casefold().split())
    # Mastodon can split a hashtag across HTML tags. Require an explicit
    # regional keyword in the post itself, never infer from the timeline.
    normalized = re.sub(r"#\s+", "#", normalized)
    region = bool(re.search(r"\b(?:missouri|ozarks|(?:branson|springfield)\s*,?\s+mo)\b"
                            r"|#(?:bransonmo|springfieldmo|mowx)\b", normalized))
    rumor = bool(re.search(r"\b90[\s-]+days?\b", normalized) and re.search(r"\bblackouts?\b", normalized))
    outage = bool(re.search(r"\b(?:outages?|blackouts?|power\s+out|internet\s+down|no\s+power)\b"
                            r"|#(?:(?:power|internet)outages?|nopower)\b", normalized))
    if not ((region and outage) or rumor):
        return True, None
    signal = ("communications" if re.search(r"\b(?:internet|broadband|fiber|telecom|mobile|cellular)\b|#internetoutages?\b", normalized)
              else "power" if re.search(r"\b(?:power|electric|electricity|grid)\b|#(?:poweroutages?|nopower)\b", normalized) else "unspecified")
    keys.add("text:" + normalized)
    return True, {"publication_utc": iso(posted), "indexed_utc": iso(indexed) if indexed else None,
            "event_time_utc": None, "post_receipt_sha256": digest_text(uri), "content_sha256": digest_text(normalized),
            "region_keyword": "MO_Ozarks" if region else "unspecified", "signal_topic": signal,
            "ninety_day_blackout_phrase": rumor, "claim_status": "unresolved_rumor", "_keys": keys}


def assess_posts(posts, evaluate, now):
    """Return recent eligible post count separately from topic matches.

    Stage a complete page first so a parsing failure cannot leak partial leads.
    """
    recent = 0
    matches = {}
    for post in posts:
        eligible, item = evaluate(post, now)
        recent += int(eligible)
        if item is not None:
            matches[item["post_receipt_sha256"]] = item
    return recent, matches


def dependency_clusters(candidates):
    # Conservatively union shared author, quoted/replied source, copied content, and links.
    # Different remaining clusters still are NOT established independent witnesses.
    parents = list(range(len(candidates)))
    def find(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]]
            i = parents[i]
        return i
    owners = {}
    for i, post in enumerate(candidates):
        for key in post["_keys"]:
            if key in owners:
                parents[find(i)] = find(owners[key])
            else:
                owners[key] = i
    groups = {}
    for i, post in enumerate(candidates):
        groups.setdefault(find(i), []).append(post["post_receipt_sha256"])
    return [{"dependency_cluster_sha256": digest_text("|".join(sorted(v))), "unique_posts": len(v)}
            for v in sorted(groups.values(), key=lambda v: sorted(v))]


def collect_social(now, fetcher=fetch_social):
    results, candidates = [], {}
    for query in SOCIAL_QUERIES:
        # Search only one bounded latest page; local createdAt filter verifies publication
        # interval independently of service-specific ranking/index timestamps.
        url = PUBLIC_SEARCH + "?" + urlencode({"q": query, "sort": "latest", "limit": SOCIAL_LIMIT})
        try:
            doc, raw_receipt = fetcher(url)
            if (not isinstance(doc, dict) or not isinstance(doc.get("posts"), list)
                    or len(doc["posts"]) > SOCIAL_LIMIT or not isinstance(raw_receipt, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", raw_receipt)):
                raise ValueError("unexpected public search schema")
            recent, page = assess_posts(doc["posts"], social_candidate, now)
            candidates.update(page)
            results.append({"query": query, "url": url, "status": "retrieved", "returned": len(doc["posts"]),
                            "recent_publications": recent, "candidate_matches": len(page), "more_pages": bool(doc.get("cursor")), "response_sha256": raw_receipt})
        except Exception as exc:
            # Preserve failure (HTTP status class) without copying response or user data.
            results.append({"query": query, "url": url, "status": "unavailable", "error_type": type(exc).__name__,
                            "http_code": getattr(exc, "code", None)})
    # Supplement failed searches with a distinct public platform. Never retry
    # a denial through another endpoint, or retain account details or post text.
    if any(entry["status"] == "unavailable" for entry in results):
        for url in PUBLIC_TAGS:
            try:
                statuses, raw_receipt = fetcher(url)
                if not isinstance(statuses, list) or len(statuses) > SOCIAL_LIMIT or not raw_hash(raw_receipt):
                    raise ValueError("unexpected public tag timeline")
                recent, page = assess_posts(statuses, public_tag_candidate, now)
                candidates.update(page)
                results.append({"platform":"mastodon.social","url":url,"status":"retrieved",
                                "returned":len(statuses),"response_sha256":raw_receipt,
                                "recent_publications":recent, "candidate_matches":len(page), "more_pages":None})
            except Exception as exc:
                results.append({"platform":"mastodon.social","url":url,"status":"unavailable",
                                "error_type":type(exc).__name__,"http_code":getattr(exc,"code",None)})
    posts = list(candidates.values())
    groups = dependency_clusters(posts)
    for post in posts:
        del post["_keys"]
    return {"status": "bounded_sample" if all(x["status"] == "retrieved" for x in results) else "unavailable_or_incomplete",
            "retrieved_at_utc": iso(now), "query_receipts": results, "unique_candidates": len(posts),
            "dependency_clusters": groups, "candidates": posts,
            "independent_witness_count": None, "verified_claims": 0,
            "limitations": "Limited public pages. Mastodon hashtag samples supplement unavailable Bluesky queries and cannot restore missing search coverage. No account identifiers, post text, or private coordinates retained. Keyword matches are unresolved public rumors; same-author/shared-link/quote copies are grouped. Distinct clusters do not prove independence. Event time and actual location remain unknown; empty search is not all-clear."}


def news_url(url, feed_url):
    """Accept only HTTPS public URL at the configured publisher's exact domain."""
    if not isinstance(url, str) or any(ch.isspace() or ch in '<>"\\' for ch in url):
        return False
    try:
        p, f = urlsplit(url), urlsplit(feed_url)
        hosts = {f.hostname, "www." + f.hostname.removeprefix("www.")}
        return (p.scheme == "https" and p.hostname in hosts and p.port in (None, 443)
                and p.path.startswith("/") and p.username is None and p.password is None
                and not p.fragment)
    except (ValueError, AttributeError):
        return False


class PublisherDiscovery(HTMLParser):
    def __init__(self, homepage):
        super().__init__()
        self.feed_url = NEWS_DISCOVERY[homepage]
        self.in_head = self.advertised = self.has_base = False

    def handle_starttag(self, tag, attrs):
        if tag == "head":
            self.in_head = True
        if tag == "body":
            self.in_head = False
        if tag == "base":
            self.has_base = True
        if tag != "link" or not self.in_head:
            return
        meta = dict(attrs)
        if (len(attrs) == len(meta) and "alternate" in (meta.get("rel") or "").lower().split()
                and (meta.get("type") or "").lower() in {"application/rss+xml", "application/atom+xml"}
                and meta.get("href") in (self.feed_url, urlsplit(self.feed_url).path)):
            self.advertised = True

    def handle_endtag(self, tag):
        if tag == "head":
            self.in_head = False


class FeedNotAdvertised(ValueError):
    pass


def advertised_feed(homepage, raw):
    if not isinstance(raw, bytes) or len(raw) > NEWS_MAX_BYTES:
        raise ValueError("invalid publisher page")
    parser = PublisherDiscovery(homepage)
    parser.feed(raw.decode("utf-8", "replace"))
    parser.close()
    if not parser.advertised or parser.has_base:
        raise FeedNotAdvertised("no approved first-party feed advertised")
    return parser.feed_url


def fetch_news(url):
    article = KY3_STORY.fullmatch(url)
    if not article and url not in LOCAL_NEWS_FEEDS.values() and url not in NEWS_DISCOVERY.values():
        raise ValueError("unapproved local publisher feed")
    types = (("text/html",) if article or url in NEWS_DISCOVERY else
             ("application/rss+xml", "application/atom+xml", "application/xml", "text/xml"))
    if url == KY3_INDEX:
        types += ("text/html",)
    # Never redirect a disallowed request or access a social platform indirectly.
    req = Request(url, headers={"Accept": ", ".join(types),
                                "User-Agent": "Watch-Dawg Trust-Worthy bounded public evidence review"})
    with build_opener(NoRedirect).open(req, timeout=12) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected local publisher feed response")
        if response.headers.get_content_type() not in types:
            raise ValueError("unexpected publisher content type")
        raw = response.read(NEWS_MAX_BYTES + 1)
    if len(raw) > NEWS_MAX_BYTES:
        raise ValueError("local publisher feed exceeded byte limit")
    return raw


def feed_text(node, *names):
    for child in node:
        if child.tag.rsplit("}", 1)[-1] in names:
            return "".join(child.itertext()).strip()
    return ""


def publication_stamp(value):
    date = utc(value)
    if date is not None:
        return date
    try:
        date = parsedate_to_datetime(value)
        return date.astimezone(timezone.utc) if date.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def feed_items(raw):
    # Reject DTD/entities and unsafe encodings; never accept HTML error pages as feeds.
    if not isinstance(raw, bytes) or len(raw) > NEWS_MAX_BYTES or b"\x00" in raw or re.search(br"<!\s*(?:doctype|entity)", raw, re.I):
        raise ValueError("invalid or unsafe local feed XML")
    root = ET.fromstring(raw)
    if root.tag == "rss":
        channel = root.find("channel")
        if channel is None:
            raise ValueError("RSS channel missing")
        nodes = channel.findall("item")
        items = [(feed_text(n, "title"), feed_text(n, "description"), feed_text(n, "link"), feed_text(n, "pubDate"), feed_text(n, "creator", "author"))
                 for n in nodes[:NEWS_ITEM_LIMIT]]
    elif root.tag == "{http://www.w3.org/2005/Atom}feed":
        nodes = root.findall("{http://www.w3.org/2005/Atom}entry")
        items = []
        for n in nodes[:NEWS_ITEM_LIMIT]:
            link = next((a.get("href", "") for a in n.findall("{http://www.w3.org/2005/Atom}link")
                         if a.get("rel", "alternate") == "alternate"), "")
            # An Atom updated timestamp is not necessarily article publication.
            items.append((feed_text(n, "title"), feed_text(n, "summary"), link, feed_text(n, "published"), feed_text(n, "author")))
    else:
        raise ValueError("response is not recognized RSS or Atom")
    return items, len(nodes)


class KY3Metadata(HTMLParser):
    """Read dated public article links and publisher metadata, never embed URLs or scripts."""
    def __init__(self, raw):
        super().__init__()
        self.links, self.tags = {}, {}
        if not 0 < len(raw) <= NEWS_MAX_BYTES:
            raise ValueError("invalid page size")
        self.feed(raw.decode("utf-8", errors="replace"))
        self.close()

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if len(attrs) != len(fields):
            return
        if tag == "a":
            url = fields.get("href") or ""
            if url.startswith("/"):
                url = KY3_ORIGIN + url
            if KY3_STORY.fullmatch(url):
                self.links[url] = None
        if tag == "meta":
            key = (fields.get("property") or fields.get("name") or "").lower()
            if key in {"article:published_time","og:title","og:description","og:url"}:
                self.tags.setdefault(key, set()).add(fields.get("content") or "")

    def field(self, name):
        values = self.tags.get(name, set())
        return next(iter(values)) if len(values) == 1 else ""


def ky3_publications(raw, fetcher, evidence):
    # This index sometimes serves HTML. Only the publisher's original
    # timestamp qualifies, never an update label or the URL's date.
    evidence.update(feed_status="html_instead_of_rss", article_receipts=[])
    index = KY3Metadata(raw)
    if not index.links:
        raise ValueError("no eligible local links")
    items = []
    urls = sorted(index.links, key=lambda x: x[len(KY3_ORIGIN):][:12], reverse=True)[:3]
    for url in urls:
        result = {"link_sha256": digest_text(url), "status": "unavailable"}
        evidence["article_receipts"].append(result)
        try:
            body = fetcher(url)
            result["response_sha256"] = digest(body)
            article = KY3Metadata(body)
            stamp = utc(article.field("article:published_time"))
            title = article.field("og:title").strip()
            if not stamp or not title or article.field("og:url") != url:
                raise ValueError("unverified publication metadata")
            result.update(status="retrieved", published_at=iso(stamp))
            items.append((title, article.field("og:description"), url, iso(stamp), ""))
        except Exception as exc:
            result.update(error_type=type(exc).__name__, http_code=getattr(exc,"code",None))
            items.append(("", "", url, "", ""))
            if result["http_code"] in (401,403,429):
                break
    if not any(r["status"] == "retrieved" for r in evidence["article_receipts"]):
        raise ValueError("no confirmed publication dates")
    return items, len(items)


def collect_local_news(now, fetcher=fetch_news):
    receipts, candidates = [], {}
    for publisher, feed_url in LOCAL_NEWS_FEEDS.items():
        evidence = {}
        try:
            if feed_url in NEWS_DISCOVERY:
                evidence = {"discovery_url": feed_url, "stage": "discovery"}
                page = fetcher(feed_url)
                evidence["discovery_sha256"] = digest(page)
                feed_url = advertised_feed(feed_url, page)
                evidence["stage"] = "feed"
            raw = fetcher(feed_url)
            evidence["response_sha256"] = digest(raw)
            if feed_url == KY3_INDEX and re.search(br"<html(?:\s|>)", raw[:4096], re.I):
                items, returned = ky3_publications(raw, fetcher, evidence)
            else:
                items, returned = feed_items(raw)
            recent, matched, missing_publication, rejected_links = 0, 0, 0, 0
            for title, description, link, date, byline in items:
                published = publication_stamp(date)
                if published is None:
                    missing_publication += 1
                    continue
                if not now - timedelta(hours=24) <= published <= now + timedelta(minutes=5):
                    continue
                recent += 1
                if not news_url(link, feed_url):
                    rejected_links += 1
                    continue
                title_normalized = " ".join(unescape(title).casefold().split())
                content = " ".join(re.sub(r"<[^>]*>", " ", unescape(title + " " + description)).casefold().split())
                # No claim that a bare Springfield/Branson mention alone is Missouri.
                region = bool(re.search(r"\b(?:missouri|ozarks|branson\s*,?\s+mo|springfield\s*,?\s+mo|taney county|stone county|greene county)\b", content))
                if publisher in {"springfield_daily_citizen", "unite_news_springfield", "krzk_branson", "kwto_springfield"}:
                    region = region or bool(re.search(r"\b(?:springfield|branson)\b", content))
                rumor = bool(re.search(r"\b90[\s-]+days?\b", content) and re.search(r"\bblackouts?\b", content))
                outage = bool(re.search(r"\b(?:outages?|blackouts?|power\s+out|internet\s+down|no\s+power|grid emergency|boil advisory|water main break)\b", content))
                emergency = bool(re.search(r"\b(?:evacuations?|emergency order|tornado warning|flood warning|wildfire|cyberattack|road closure)\b", content))
                if not ((region and (outage or emergency)) or rumor):
                    continue
                topic = ("communications" if re.search(r"\b(?:internet|broadband|fiber|telecom|mobile|cellular)\b", content)
                         else "power" if re.search(r"\b(?:power|electric|electricity|grid)\b", content)
                         else "public_emergency" if emergency else "unspecified")
                canonical = normalize_link(link)
                if canonical is None:
                    rejected_links += 1
                    continue
                matched += 1
                key = digest_text(canonical)
                # Keep public publisher URL and hashes, never raw headline/body/byline.
                candidates[key] = {"publisher": publisher, "article_url": canonical,
                    "article_receipt_sha256": key, "headline_sha256": digest_text(title_normalized),
                    "publication_utc": iso(published), "event_time_utc": None,
                    "signal_topic": topic, "region_keyword": "MO_Ozarks" if region else "unspecified",
                    "ninety_day_blackout_phrase": rumor, "claim_status": "unresolved_public_report",
                    "_keys": {"title:" + title_normalized, "article:" + canonical} | ({"syndicated:" + digest_text(byline.casefold().strip())} if re.search(r"\bassociated press\b|\breuters\b|\bap news\b", byline, re.I) else set())}
            receipts.append({"publisher": publisher, "url": feed_url, "status": "retrieved", **evidence,
                             "returned": returned, "examined": len(items), "recent_publications": recent,
                             "candidate_matches": matched, "missing_publication": missing_publication, "rejected_links": rejected_links,
                             "truncated": returned > NEWS_ITEM_LIMIT})
        except Exception as exc:
            receipts.append({"publisher": publisher, "url": feed_url, "status": "unavailable", **evidence, "error_type": type(exc).__name__,
                             "http_code": getattr(exc, "code", None)})
    records = list(candidates.values())
    # Reuse conservative dependency grouping, with article receipts instead of IDs.
    groups = dependency_clusters([{"post_receipt_sha256": r["article_receipt_sha256"], "_keys": r["_keys"]} for r in records])
    for record in records:
        del record["_keys"]
    return {"status": "bounded_sample" if all(x["status"] == "retrieved" for x in receipts) else "unavailable_or_incomplete",
            "retrieved_at_utc": iso(now), "publisher_receipts": receipts, "unique_candidates": len(records),
            "dependency_clusters": [{"dependency_cluster_sha256": g["dependency_cluster_sha256"], "unique_articles": g["unique_posts"]} for g in groups],
            "candidates": records, "independent_witness_count": None, "verified_claims": 0,
            "limitations": "Direct local journalism feed sampling, not social coverage or independent incident corroboration. Publisher publication is not event time. RSS excerpts may omit locations; matching titles and known syndicated bylines are grouped. Other copying or shared primary sources remain possible. No article bodies or bylines retained. Empty sample is not all-clear."}


def review_files(evidence_dir, noaa_dir, eonet_dir, now):
    sources, file_receipts = [], {}
    def record(label, loader, reviewer):
        try:
            loaded = loader()
            doc, file_hash = loaded[:2]
            file_receipts[label] = {"sha256": file_hash}
            if len(loaded) == 3:
                file_receipts[label]["retained_raw_sha256"] = loaded[2]
            sources.extend(reviewer(doc, now))
        except Exception as exc:
            sources.append(row(label, "missing_or_invalid_input", "unavailable_or_incomplete", [], None,
                {"error_type": type(exc).__name__}, "Missing, malformed, or stale collector evidence; no incident inference."))
    root = Path(evidence_dir)
    for name, reviewer in (("watch-dawg.json", review_watchdawg), ("internet.json", review_internet),
                           ("satellite_pixel.json", review_goes), ("surface_catalog.json", review_catalog),
                           ("terrain.json", review_terrain), ("utility_aggregate.json", review_utility),
                           ("regional-internet.json", review_regional_internet), ("prosper.json", review_prosper)):
        record(name, lambda name=name: load_document(root / name), reviewer)
    # The archive is usually embedded in terrain.json; a separate future receipt
    # is accepted only when explicitly present and never counted as independent.
    if (root / "terrain_archive.json").is_file():
        record("terrain_archive.json", lambda: load_document(root / "terrain_archive.json"), review_archive)
    record("noaa_snapshot", lambda: load_snapshot(noaa_dir), review_noaa)
    record("eonet_snapshot", lambda: load_snapshot(eonet_dir), review_eonet)
    return sources, file_receipts


def review(evidence_dir, noaa_dir, eonet_dir, *, now=None, collect_public_social=False, social_fetcher=fetch_social, news_fetcher=fetch_news):
    now = now or datetime.now(timezone.utc)
    sources, receipts = review_files(evidence_dir, noaa_dir, eonet_dir, now)
    social = (collect_social(now, social_fetcher) if collect_public_social else
              {"status": "not_attempted", "unique_candidates": None, "independent_witness_count": None,
               "verified_claims": 0, "limitations": "Public-social search not requested."})
    local_news = (collect_local_news(now, news_fetcher) if collect_public_social else
                  {"status": "not_attempted", "unique_candidates": None, "independent_witness_count": None,
                   "verified_claims": 0, "limitations": "Public local-news retrieval not requested."})
    # Only analyst review candidates: a regional post with the same signal topic
    # close to a nonzero state-feed reading is not proof of the same event. The
    # post's event time and affected location are not established.
    overlapping_topics = []
    for candidate in social.get("candidates", []):
        if candidate["region_keyword"] != "MO_Ozarks":
            continue
        for source in sources:
            topic = {"poweroutmap_aggregator": "power", "ioda_regional": "communications"}.get(source["source_id"])
            if topic != candidate["signal_topic"] or source["coverage_status"] != "source_documented":
                continue
            count = source["summary"].get("matching_observations")
            publication, collection = utc(candidate["publication_utc"]), utc(source["retrieved_at_utc"])
            if valid_count(count) and count > 0 and publication and collection and abs((publication - collection).total_seconds()) <= 7200:
                overlapping_topics.append({"post_receipt_sha256": candidate["post_receipt_sha256"],
                    "source_id": source["source_id"], "classification": "thematic_overlap_review_required",
                    "reason": "Regional keyword and signal topic overlap, but posting time is not event time and same-incident identity is unproven."})
    return {"schema": "trust-worthy-public-evidence-review-v1", "reviewed_at_utc": iso(now),
            "execution_kind": "standalone_read_only_review", "file_receipts": receipts, "source_reviews": sources,
            "public_social": social, "local_news": local_news, "thematic_overlap_review_candidates": overlapping_topics,
            "coverage_status": "incomplete" if any(r["coverage_status"] == "unavailable_or_incomplete" for r in sources)
                               or social["status"] != "bounded_sample" or local_news["status"] != "bounded_sample" else "bounded_collection_reviewed",
            "independently_corroborated_claims": 0, "verified_incident_claims": 0,
            "public_release_approved": False,
            "limits": "This process reviews actual collector outputs and bounded public lead retrieval; it is not independent incident verification. Feed validation, catalog records, provider status, and image receipts have different scopes. No blackout, coordinated intent, causation, threat, or all-clear inference."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--evidence-dir", required=True, type=Path)
    p.add_argument("--noaa-dir", required=True, type=Path)
    p.add_argument("--eonet-dir", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--collect-public-social", action="store_true")
    args = p.parse_args()
    result = review(args.evidence_dir, args.noaa_dir, args.eonet_dir,
                    collect_public_social=args.collect_public_social)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, sort_keys=True)
        stream.write("\n")
    # An executed review can have incomplete coverage; explicitly report both.
    print("TRUST_WORTHY_REVIEW", json.dumps({"execution_kind": result["execution_kind"],
        "coverage_status": result["coverage_status"], "source_reviews": len(result["source_reviews"]),
        "source_documented": sum(r["coverage_status"] != "unavailable_or_incomplete" for r in result["source_reviews"]),
        "public_social_status": result["public_social"]["status"], "public_social_candidates": result["public_social"]["unique_candidates"],
        "local_news_status": result["local_news"]["status"], "local_news_candidates": result["local_news"]["unique_candidates"],
        "verified_incident_claims": 0, "public_release_approved": False}, sort_keys=True))


if __name__ == "__main__":
    main()
