"""Bounded public USGS 3DEP metadata and optional direct-raster comparison.

Catalog retrieval is never reported as pixel analysis. A comparison is only
reported when two dated, direct GeoTIFF downloads pass size, host, grid,
overlap, nodata, and unit checks and their raster cells are actually read.
"""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import hashlib
import json
import math
import os
import re
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

API = "https://tnmaccess.nationalmap.gov/api/v1/products"
INDEX = "https://index.nationalmap.gov/arcgis/rest/services/3DEPElevationIndex/MapServer/1/query"
MAX_INDEX_BYTES = 8192
GATEWAYS = (500, 502, 503, 504)
CATALOG_BUDGET = 60
ROCKY = ("https://rockyweb.usgs.gov/vdelivery/Datasets/Staged/Elevation/1m/Projects/"
         "MO_Southwest_2021_D21/0_file_download_links.txt")
TILE_PREFIX = ("https://prd-tnm.s3.amazonaws.com/StagedProducts/Elevation/1m/Projects/"
               "MO_Southwest_2021_D21/TIFF/")
# Pin the reviewed public product list, not the HTTP response's line endings/order.
# A new edition requires independent inspection; a prefix or subset cannot pass.
MANIFEST_SHA256 = "84220bf64daf9c80d6fb82ea4ee175fa6deb0ff640c2e527792e45f7b14dccf1"
MAX_MANIFEST = 65_536
ROI = (-94.0, 36.4, -92.5, 37.5)  # broad public Ozarks region only
MAX_PRODUCTS = 20
GRID_LIMIT = MAX_PRODUCTS // 4
GRID_MAX_BYTES = 1_000_000
GRID_TIMEOUT = 15
GRID_BUDGET = 60
GRID_BOXES = (
    (-94.0, 36.4, -93.25, 36.95), (-93.25, 36.4, -92.5, 36.95),
    (-94.0, 36.95, -93.25, 37.5), (-93.25, 36.95, -92.5, 37.5),
)
MAX_RASTER_BYTES = 50_000_000
MAX_ARCHIVE_BYTES = 65_000_000
MAX_XML_BYTES = 200_000
MAX_COMPARE_CELLS = 16_000_000
MAX_RESOLUTION_RELATIVE_DIFFERENCE = 0.01
MIN_GEOMETRIC_OVERLAP = 0.8
MIN_COMMON_VALID_FRACTION = 0.5
ARCHIVE_DIRECTORY = "https://rockyweb.usgs.gov/vdelivery/Datasets/Staged/Elevation/1/TIFF/historical/n37w094/"
ARCHIVE_MIRROR = "https://prd-tnm.s3.amazonaws.com/StagedProducts/Elevation/1/TIFF/historical/n37w094/"
ARCHIVE_DOC = "https://data.usgs.gov/datacatalog/data/USGS%3A35f9c4d4-b113-4c8d-8691-47c428c29a5b"
ARCHIVE_TILE = "n37w094"
ARCHIVE_DATES = ("20191004", "20231226")
ALLOWED_DOWNLOAD_HOSTS = {
    "prd-tnm.s3.amazonaws.com",
    "rockyweb.usgs.gov",
    "tnmaccess.nationalmap.gov",
}


def catalog_url(max_products=MAX_PRODUCTS, region=ROI) -> str:
    return API + "?" + urlencode(
        {
            "bbox": ",".join(str(v) for v in region),
            "datasets": "Digital Elevation Model (DEM) 1 meter",
            "prodFormats": "GeoTIFF",
            "max": max_products,
            "outputFormat": "JSON",
        }
    )


def index_url():
    """Official 3DEP 1-meter footprint query over the same public rectangle."""
    return INDEX + "?" + urlencode({
        "where": "1=1", "geometry": ",".join(map(str, ROI)), "geometryType": "esriGeometryEnvelope",
        "inSR": 4326, "spatialRel": "esriSpatialRelIntersects", "returnGeometry": "false",
        "returnCountOnly": "true", "f": "json",
    })


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected index redirect")


def _read_grid(url, timeout):
    if url not in {catalog_url(GRID_LIMIT, region) for region in GRID_BOXES}:
        raise ValueError("unapproved grid query")
    request = Request(url, headers={"User-Agent": "Watch-Dawg public 3DEP evidence research"})
    with build_opener(_NoRedirect).open(request, timeout=timeout) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected grid response")
        return response.read(GRID_MAX_BYTES + 1)


def _grid_items(raw):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= GRID_MAX_BYTES:
        raise ValueError("invalid grid response size")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or "error" in payload or payload.get("errors"):
        raise ValueError("invalid grid response")
    items, total = payload.get("items"), payload.get("total")
    if (not isinstance(items, list) or len(items) > GRID_LIMIT
            or type(total) is not int or total < len(items) or (not items and total)):
        raise ValueError("invalid grid counts")
    hashes = set()
    for item in items:
        source = item.get("sourceId") if isinstance(item, dict) else None
        if not isinstance(source, str) or not 1 <= len(source.strip()) <= 256:
            raise ValueError("invalid grid product identifier")
        hashes.add(hashlib.sha256(source.strip().encode("utf-8")).hexdigest())
    if len(hashes) != len(items):
        raise ValueError("duplicate grid product")
    return sorted(hashes)


def _grid_catalog(read_grid):
    """One sequential page per quadrant. Adjacent pages can share tile IDs."""
    pages, seen, received = [], set(), 0
    deadline = time.monotonic() + GRID_BUDGET
    stop = False
    for region in GRID_BOXES:
        page = {"url": catalog_url(GRID_LIMIT, region), "status": "not_queried"}
        pages.append(page)
        remaining = deadline - time.monotonic()
        if stop or remaining < 1:
            continue
        try:
            raw = read_grid(page["url"], min(remaining, GRID_TIMEOUT))
            products = _grid_items(raw)
            if time.monotonic() > deadline:
                raise TimeoutError("grid time budget exhausted")
            page.update(status="retrieved", returned_products=len(products), product_hashes=products,
                        bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            seen.update(products)
            received += 1
        except Exception as exc:
            page.update(status="unavailable", error_type=type(exc).__name__)
            if isinstance(exc, HTTPError):
                page["http_status"] = exc.code
                stop = exc.code not in GATEWAYS or bool(exc.headers and exc.headers.get("Retry-After"))
        page["retrieved_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    return {"status": "retrieved" if received == 4 else "partial" if received else "unavailable",
            "pages": pages, "unique_products": len(seen) if received else None,
            "limits": "One page per quadrant over the original area. Counts deduplicate source IDs across overlapping products. This sample cannot establish complete inventory, acquisition date or elevation change."}


def _read_index(url):
    if url != index_url():
        raise ValueError("unapproved index query")
    request = Request(url, headers={"User-Agent": "Watch-Dawg public 3DEP evidence research"})
    with build_opener(_NoRedirect).open(request, timeout=15) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected index response")
        return response.read(MAX_INDEX_BYTES + 1)


def _availability(read_index):
    # Layer 1 is a polygon index. Counts refer to intersecting features only.
    url = index_url()
    result = {"status": "unavailable", "url": url,
              "limits": "USGS 1-meter footprint index. Feature count does not establish product count, GeoTIFF availability, complete geographic coverage, or survey dates."}
    try:
        raw = read_index(url)
        if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_INDEX_BYTES:
            raise ValueError("invalid index size")
        pairs = json.loads(raw, object_pairs_hook=lambda items: items)
        if (not isinstance(pairs, list) or len(pairs) != 1 or not isinstance(pairs[0], tuple)
                or pairs[0][0] != "count" or type(pairs[0][1]) is not int or not 0 <= pairs[0][1] <= 2**31-1):
            raise ValueError("invalid count-only response")
        result.update(status="availability_only", feature_count=pairs[0][1], bytes=len(raw),
                      sha256=hashlib.sha256(raw).hexdigest())
    except Exception as exc:
        result["error_type"] = type(exc).__name__
        if isinstance(exc, HTTPError):
            result["http_status"] = exc.code
    result["retrieved_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    return result


def _read(url: str, limit: int, timeout: int = 30) -> bytes:
    request = Request(url, headers={"User-Agent": "Watch-Dawg public 3DEP evidence research"})
    with urlopen(request, timeout=timeout) as response:
        final = urlparse(response.geturl())
        if final.scheme != "https" or final.hostname not in ALLOWED_DOWNLOAD_HOSTS or final.username or final.password:
            raise ValueError("unexpected response origin")
        length = response.headers.get("Content-Length")
        if length and int(length) > limit:
            raise ValueError("response Content-Length exceeds bounded size")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("response exceeds bounded size")
    if length and len(raw) != int(length):
        raise ValueError("incomplete declared response length")
    return raw


def _catalog_bytes(url, timeout):
    if url not in (catalog_url(), catalog_url(1), ROCKY):
        raise ValueError("unapproved catalog")
    cap = MAX_MANIFEST if url == ROCKY else 4_000_000
    req = Request(url, headers={"User-Agent": "Watch-Dawg public 3DEP evidence research"})
    with build_opener(_NoRedirect).open(req, timeout=timeout) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("unexpected catalog response")
        length = response.headers.get("Content-Length")
        if length and int(length) > cap:
            raise ValueError("oversize catalog")
        raw = response.read(cap + 1)
        if not 0 < len(raw) <= cap or length and len(raw) != int(length):
            raise ValueError("invalid catalog length")
        return raw


class InvalidEnvelope(ValueError):
    """Valid transport with invalid payload. Never echo any upstream body."""


class ProviderDenied(ValueError):
    """Provider embedded an authorization or rate-limit denial in a 200 response."""


def _unique(pairs):
    parsed = dict(pairs)
    if len(parsed) != len(pairs):
        raise InvalidEnvelope("duplicate keys")
    return parsed


def _catalog_with_retry(url, fetch_json, attempts, deadline=None):
    """Retry transient failures within the budget, leaving time for RockyWeb."""
    deadline = deadline or time.monotonic() + CATALOG_BUDGET
    for attempt in range(1, 4):
        if attempt == 3 and url == catalog_url() and all(
                a.get("http_status") in GATEWAYS or a.get("error_type") == "TimeoutError" for a in attempts):
            url = catalog_url(1)
        receipt = {"attempt": attempt, "url": url, "started_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        attempts.append(receipt)
        try:
            left = deadline - time.monotonic() - 12
            if left < 1:
                raise TimeoutError("primary budget exhausted")
            if fetch_json is None:
                raw = _catalog_bytes(url, min(14, left))
                receipt.update(http_status=200, bytes=len(raw), raw_sha256=hashlib.sha256(raw).hexdigest())
                payload = json.loads(raw, object_pairs_hook=_unique)
            else:
                payload = fetch_json(url)
            if time.monotonic() > deadline - 12:
                raise TimeoutError("late primary catalog")
            if isinstance(payload, dict):
                errors = payload.get("errors")
                details = [payload, payload.get("error")] + (errors if isinstance(errors, list) else [errors])
                for detail in details:
                    if isinstance(detail, dict):
                        for field in ("code", "status", "statusCode"):
                            code = str(detail.get(field))
                            if code in ("401", "403", "429"):
                                receipt["provider_status"] = int(code)
                                raise ProviderDenied("provider access denied")
                            if code in ("500", "502", "503", "504"):
                                receipt["provider_status"] = int(code)
                if "provider_status" in receipt:
                    raise InvalidEnvelope("provider error")
            if not isinstance(payload, dict) or "error" in payload or payload.get("errors"):
                raise InvalidEnvelope("error response")
            items = payload.get("items")
            limit = 1 if url == catalog_url(1) else MAX_PRODUCTS
            if not isinstance(items, list) or len(items) > limit or any(
                    not isinstance(item, dict) or not item for item in items):
                raise InvalidEnvelope("invalid product list")
            if "total" in payload and (type(payload["total"]) is not int or
                                       payload["total"] < len(items) or
                                       len(items) != min(payload["total"], limit)):
                raise InvalidEnvelope("inconsistent result size")
        except Exception as exc:
            receipt.update(status="failed", error_type=type(exc).__name__,
                           finished_at=dt.datetime.now(dt.timezone.utc).isoformat())
            if isinstance(exc, HTTPError):
                receipt["http_status"] = exc.code
                transient = exc.code in (429, *GATEWAYS)
            else:
                why = exc.reason if isinstance(exc, URLError) else exc
                transient = isinstance(why, TimeoutError) or (isinstance(why, OSError) and
                            why.errno in {errno.ENETUNREACH, errno.ETIMEDOUT, errno.ECONNRESET, errno.EHOSTUNREACH})
            if receipt.get("provider_status") in GATEWAYS:
                transient = True
            if isinstance(exc, InvalidEnvelope):
                receipt["validation_error"] = str(exc)
            delay = attempt
            if isinstance(exc, HTTPError) and exc.headers and exc.headers.get("Retry-After"):
                try:
                    requested = int(exc.headers["Retry-After"])
                    if not 0 <= requested <= 5:
                        transient = False
                    delay = max(delay, requested)
                except (TypeError, ValueError):
                    transient = False
            receipt["retried"] = bool(transient and attempt < 3 and time.monotonic() + delay + 13 < deadline)
            if not receipt["retried"]:
                raise
            receipt["retry_delay_seconds"] = delay
            time.sleep(delay)
        else:
            receipt.update(status="retrieved", finished_at=dt.datetime.now(dt.timezone.utc).isoformat())
            return payload


def _date(item: dict) -> tuple[dt.datetime, str] | None:
    for key in ("publicationDate", "datePublished", "lastUpdated", "dateCreated"):
        value = item.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc), key
        except ValueError:
            continue
    return None


def _allowed_download(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.password or parsed.query:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_DOWNLOAD_HOSTS:
        return False
    return parsed.path.lower().endswith((".tif", ".tiff"))


def candidates(payload: dict) -> list[dict]:
    items = payload.get("items")
    if not isinstance(items, list):
        raise ValueError("USGS response has no items list")
    if len(items) > MAX_PRODUCTS:
        raise ValueError("USGS returned more products than requested")
    output = []
    for item in items:
        if not isinstance(item, dict):
            continue
        url = item.get("downloadURL")
        dated = _date(item)
        if not isinstance(url, str) or dated is None or not _allowed_download(url):
            continue
        size = item.get("sizeInBytes")
        if isinstance(size, (int, float)) and (not math.isfinite(size) or size > MAX_RASTER_BYTES):
            continue
        output.append(
            {
                "id": str(item.get("sourceId") or item.get("title") or hashlib.sha256(url.encode()).hexdigest()[:16]),
                "title": str(item.get("title") or "")[:180],
                "metadata_date_utc": dated[0].isoformat(),
                "metadata_date_field": dated[1],
                "download_url": url,
            }
        )
    return sorted(output, key=lambda row: row["metadata_date_utc"], reverse=True)[:6]


def _exact_grid(a, b) -> bool:
    return bool(a.crs and a.crs == b.crs and a.transform == b.transform and
                (a.width, a.height, a.count) == (b.width, b.height, b.count) and
                a.count == 1 and a.dtypes == b.dtypes and
                a.scales == b.scales == (1.0,) and a.offsets == b.offsets == (0.0,))


def _archive_metadata_compatible(metadata: list[dict] | None) -> bool:
    if not metadata or len(metadata) != 2:
        return False
    def normalized(values):
        return {"".join(ch for ch in str(value).lower() if ch.isalnum()) for value in values}
    for record in metadata:
        if not isinstance(record, dict):
            return False
        horizontal = normalized(record.get("horizontal_datum", []))
        vertical = normalized(record.get("vertical_datum", []))
        units = normalized(record.get("vertical_units", []))
        if not horizontal or not horizontal <= {"nad83", "northamericandatumof1983"}:
            return False
        if not vertical or not vertical <= {"navd88", "northamericanverticaldatumof1988"}:
            return False
        if not units or not units <= {"meter", "meters", "metre", "metres", "m"}:
            return False
    return True


def _headers(dataset) -> dict:
    def finite_or_none(value):
        return value if value is not None and math.isfinite(value) else None
    return {"crs": str(dataset.crs) if dataset.crs else None,
            "transform": list(dataset.transform)[:6], "bounds": list(dataset.bounds),
            "resolution": list(dataset.res), "grid_size": [dataset.width, dataset.height],
            "bands": dataset.count, "dtype": list(dataset.dtypes),
            "nodata": [finite_or_none(value) for value in dataset.nodatavals],
            "units": list(dataset.units), "scale": list(dataset.scales), "offset": list(dataset.offsets)}


def _compare_datasets(a, b, *, archive: bool, metadata: list[dict] | None) -> dict:
    import numpy as np
    from rasterio.warp import Resampling, reproject, transform_bounds
    from rasterio.windows import Window, from_bounds

    if not a.crs or a.crs != b.crs or a.count != 1 or b.count != 1:
        raise ValueError("raster horizontal CRS or band compatibility not established")
    for source in (a, b):
        t = source.transform
        if not all(math.isfinite(v) for v in list(t)[:6]) or t.a <= 0 or t.e >= 0 or abs(t.b) > 1e-12 or abs(t.d) > 1e-12:
            raise ValueError("only finite north-up, unrotated raster grids are accepted")
        if source.scales != (1.0,) or source.offsets != (0.0,) or np.dtype(source.dtypes[0]).kind not in "iuf":
            raise ValueError("unsupported raster dtype, scale or offset")
    relative_resolution_difference = [abs(x-y) / max(abs(x), abs(y)) for x, y in zip(a.res, b.res)]
    if any(not math.isfinite(value) or value > MAX_RESOLUTION_RELATIVE_DIFFERENCE for value in relative_resolution_difference):
        raise ValueError("raster pixel resolutions differ by over 1 percent")
    unit_a = a.units[0] if a.units else None
    unit_b = b.units[0] if b.units else None
    if unit_a and unit_b and unit_a != unit_b:
        raise ValueError("raster vertical units differ in headers")
    if archive:
        if not _archive_metadata_compatible(metadata):
            raise ValueError("both archived products must have compatible explicit NAD83/NAVD88/meters XML metadata")
        if any(unit and unit.lower() not in {"m", "meter", "meters", "metre", "metres"} for unit in (unit_a, unit_b)):
            raise ValueError("raster header units contradict known archive metadata")
    else:
        # The catalog alone cannot establish a common vertical datum. Never
        # align data of unknown vertical reference merely from spatial overlap.
        raise ValueError("non-archive vertical datum compatibility is not established")

    # Both datasets share an explicitly compatible CRS, so their axis-aligned
    # bounds can be intersected directly in native units with the same public ROI.
    native_roi = transform_bounds("EPSG:4326", a.crs, *ROI, densify_pts=21)
    def intersect(*boxes):
        return (max(box[0] for box in boxes), max(box[1] for box in boxes),
                min(box[2] for box in boxes), min(box[3] for box in boxes))
    def area(box):
        return max(0., box[2]-box[0]) * max(0., box[3]-box[1])
    overlap = intersect(a.bounds, b.bounds, native_roi)
    area_a, area_b = area(intersect(a.bounds, native_roi)), area(intersect(b.bounds, native_roi))
    overlap_fraction = area(overlap) / max(area_a, area_b) if max(area_a, area_b) else 0.
    if area(overlap) <= 0 or overlap_fraction < MIN_GEOMETRIC_OVERLAP:
        raise ValueError("raster regional geometric overlap is insufficient")
    fractional = from_bounds(*overlap, transform=a.transform)
    # Destination uses OLD native-grid interior cells only; partial border cells are omitted.
    x0, y0 = math.ceil(fractional.col_off), math.ceil(fractional.row_off)
    x1 = math.floor(fractional.col_off + fractional.width)
    y1 = math.floor(fractional.row_off + fractional.height)
    if x1 <= x0 or y1 <= y0:
        raise ValueError("no complete destination grid cells in the common region")
    window = Window(x0, y0, x1-x0, y1-y0).intersection(Window(0, 0, a.width, a.height))
    cells = int(window.width) * int(window.height)
    if not 100 <= cells <= MAX_COMPARE_CELLS:
        raise ValueError("comparison cell count outside fixed bound")
    arr_a = a.read(1, window=window, masked=True)
    old = arr_a.astype(np.float64).filled(np.nan)
    old[~np.isfinite(old)] = np.nan
    if _exact_grid(a, b):
        arr_b = b.read(1, window=window, masked=True)
        new = arr_b.astype(np.float64).filled(np.nan)
        alignment = "exact native grid; no resampling"
    else:
        # Limit the second source to its bounded intersecting window plus one
        # cell around each edge for nearest-neighbor center selection.
        source = from_bounds(*overlap, transform=b.transform)
        sx0 = max(0, math.floor(source.col_off)-1)
        sy0 = max(0, math.floor(source.row_off)-1)
        sx1 = min(b.width, math.ceil(source.col_off + source.width)+1)
        sy1 = min(b.height, math.ceil(source.row_off + source.height)+1)
        if sx1 <= sx0 or sy1 <= sy0 or (sx1-sx0)*(sy1-sy0) > MAX_COMPARE_CELLS:
            raise ValueError("alignment source window outside fixed cell bound")
        source_window = Window(sx0, sy0, sx1-sx0, sy1-sy0)
        source_cells = b.read(1, window=source_window, masked=True).astype(np.float64).filled(np.nan)
        source_cells[~np.isfinite(source_cells)] = np.nan
        new = np.full(old.shape, np.nan, dtype=np.float64)
        reproject(source=source_cells, destination=new, src_transform=b.window_transform(source_window),
                  src_crs=b.crs, src_nodata=np.nan, dst_transform=a.window_transform(window),
                  dst_crs=a.crs, dst_nodata=np.nan, resampling=Resampling.nearest,
                  num_threads=1, warp_mem_limit=64)
        alignment = "new product nearest-neighbor aligned to old native grid; no interpolation"
    valid = np.isfinite(old) & np.isfinite(new)
    common = int(valid.sum())
    if common < 100 or common / cells < MIN_COMMON_VALID_FRACTION:
        raise ValueError("insufficient common valid aligned raster cells")
    change = new[valid] - old[valid]
    return {"status": "completed", "method": "direct quality-masked GeoTIFF archive version comparison; " + alignment,
            "alignment": alignment, "crs": str(a.crs), "vertical_unit": "meters",
            "vertical_datum_basis": "both official FGDC XML files explicitly state NAD83/NAVD88/meters",
            "resolution": list(a.res), "grid_size": [a.width, a.height],
            "resolution_relative_difference": [round(value, 9) for value in relative_resolution_difference],
            "geometric_overlap_fraction": round(overlap_fraction, 6),
            "region_grid_cells": cells, "common_valid_cells": common,
            "common_valid_fraction": round(common / cells, 6),
            "median_new_minus_old": round(float(np.median(change)), 4),
            "rmse_change": round(float(np.sqrt(np.mean(change * change))), 4),
            "interpretation_limit": "Versions differ in production date, not verified survey acquisition; offsets, source updates or processing can cause differences."}


def _compare_bytes(raw_a: bytes, raw_b: bytes, *, archive: bool, metadata: list[dict] | None = None) -> dict:
    from rasterio.io import MemoryFile
    if hashlib.sha256(raw_a).digest() == hashlib.sha256(raw_b).digest():
        raise ValueError("byte-identical products are not distinct archived versions")
    with MemoryFile(raw_a) as mem_a, MemoryFile(raw_b) as mem_b:
        with mem_a.open() as a, mem_b.open() as b:
            headers = [_headers(a), _headers(b)]
            try:
                result = _compare_datasets(a, b, archive=archive, metadata=metadata)
            except Exception as exc:
                result = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:600]}
            return {**result, "raster_headers": headers}


def _receipt(url: str, raw: bytes) -> dict:
    return {"url": url, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def _archive_products() -> list[dict]:
    return [{"id": f"USGS_1_{ARCHIVE_TILE}_{stamp}",
             "product_production_date": dt.datetime.strptime(stamp, "%Y%m%d").date().isoformat()}
            for stamp in ARCHIVE_DATES]


def _archive_read(name: str, limit: int, read) -> tuple[bytes, dict]:
    errors = []
    for root in (ARCHIVE_DIRECTORY, ARCHIVE_MIRROR):
        url = root + name
        try:
            data = read(url, limit, 55)
            if not 0 < len(data) <= limit:
                raise ValueError("invalid bounded response size")
            return data, _receipt(url, data)
        except Exception as exc:
            errors.append({"url": url, "reason": f"{type(exc).__name__}: {exc}"[:180]})
    raise RuntimeError("archive object unavailable: " + json.dumps(errors))


def _metadata_xml(raw: bytes) -> dict:
    root = ET.fromstring(raw)
    def values(node, names):
        return sorted({(child.text or "").strip() for child in node.iter()
                       if child.tag.rsplit("}", 1)[-1].lower() in names and (child.text or "").strip()})
    source_dates = set()
    for node in root.iter():
        if node.tag.rsplit("}", 1)[-1].lower() == "srctime":
            source_dates.update(values(node, {"caldate", "begdate", "enddate"}))
    return {"publication_dates": values(root, {"pubdate"})[:32],
            "lineage_source_time_dates": sorted(source_dates)[:64],
            "vertical_datum": values(root, {"altdatum"})[:8],
            "vertical_units": values(root, {"altunits"})[:8],
            "horizontal_datum": values(root, {"horizdn"})[:8],
            "source_time_note": "FGDC lineage dates do not establish acquisition date for every raster pixel."}


def _archive_compare(read, compare) -> dict:
    products = _archive_products()
    result = {"source": "USGS 3DEP seamless 1 arc-second historical product archive",
              "directory": ARCHIVE_DIRECTORY, "official_product_documentation": ARCHIVE_DOC,
              "date_semantics": "Filename YYYYMMDD is tile production date, not survey acquisition date.",
              "products": products}
    rasters = []
    try:
        for product in products:
            raster, receipt = _archive_read(product["id"] + ".tif", MAX_ARCHIVE_BYTES, read)
            product["raster"] = receipt
            rasters.append(raster)
            try:
                xml, receipt = _archive_read(product["id"] + ".xml", MAX_XML_BYTES, read)
                product["metadata"] = {**receipt, **_metadata_xml(xml)}
            except Exception as exc:
                product["metadata"] = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:400]}
        result["comparison"] = compare(*rasters, archive=True, metadata=[product.get("metadata", {}) for product in products])
    except Exception as exc:
        result["comparison"] = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:600]}
    return result


def _manifest(raw):
    """Validate the full USGS staged catalog before selecting a regional sample."""
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_MANIFEST:
        raise InvalidEnvelope("invalid manifest size")
    links = sorted(raw.decode("ascii").splitlines())
    digest = hashlib.sha256("\n".join(links).encode()).hexdigest()
    if len(links) != 157 or len(set(links)) != 157 or digest != MANIFEST_SHA256:
        raise InvalidEnvelope("changed or incomplete official project manifest")
    # Public USGS 3DEP 10 km UTM zone 15 tiles. Use an interior subset whose
    # easting 440–480 km and northing 4040–4110 km fall entirely inside ROI.
    # The project extends outside the search box. Never count the entire listing.
    tiles = []
    for link in links:
        if not link.startswith(TILE_PREFIX):
            raise InvalidEnvelope("unapproved tile origin")
        name = link[len(TILE_PREFIX):]
        match = re.fullmatch(r"USGS_1M_15_x([0-9]{2})y([0-9]{3})_MO_Southwest_2021_D21\.tif", name)
        if not match:
            raise InvalidEnvelope("wrong project, product or resolution")
        x, y = map(int, match.groups())
        if 44 <= x <= 47 and 405 <= y <= 410:
            tiles.append(name)
    if len(tiles) < MAX_PRODUCTS:
        raise InvalidEnvelope("missing regional tile sample")
    return tiles[:MAX_PRODUCTS]


def _primary_sample(items):
    """Verify product identity, metadata dates, and actual geographic overlap."""
    rows = []
    ids = set()
    links = set()
    for item in items:
        date = _date(item)
        sid, url = item.get("sourceId"), item.get("downloadURL")
        bounds = item.get("boundingBox")
        if (not date or date[0] > dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=1)
                or not isinstance(sid, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", sid)
                or sid in ids or not isinstance(url, str) or url in links
                or item.get("format") != "GeoTIFF" or not isinstance(bounds, dict)
                or not re.fullmatch(r"https://prd-tnm\.s3\.amazonaws\.com/StagedProducts/Elevation/1m/"
                                    r"Projects/([A-Za-z0-9_-]+)/TIFF/USGS_1M_15_x[0-9]{2}y[0-9]{3}_\1\.tif", url)):
            raise InvalidEnvelope("invalid primary product")
        ids.add(sid)
        links.add(url)
        box = {key: bounds.get(key) for key in ("minX", "minY", "maxX", "maxY")}
        w, s, e, n = box.values()
        if not all(type(v) in (float, int) and math.isfinite(v) for v in box.values()) or not (
                -180 <= w < e <= 180 and -90 <= s < n <= 90):
            raise InvalidEnvelope("invalid product bounds")
        if e > ROI[0] and n > ROI[1] and w < ROI[2] and s < ROI[3]:
            rows.append({"sourceId": sid, "downloadURL": url, "boundingBox": box,
                         "format": "GeoTIFF", date[1]: date[0].isoformat()})
    return rows


def _sample_hash(report):
    fields = ("catalog_route", "catalog_status", "catalog_url", "catalog_attempts",
              "catalog_fallback", "catalog_products", "broad_region", "retrieved_at", "mode",
              "returned_products", "verified_products", "catalog_max_products")
    return hashlib.sha256(json.dumps({k: report[k] for k in fields}, sort_keys=True,
                                    allow_nan=False, separators=(",", ":")).encode()).hexdigest()


def replay_catalog(report):
    """Replay bounded metadata and its digest. Does not establish current coverage."""
    try:
        if (report["catalog_verified"] is not True or report["coverage_complete"] is not False
                or tuple(report["broad_region"]) != ROI or _sample_hash(report) != report["catalog_sha256"]):
            return False
        rows = report["catalog_products"]
        if (report["mode"] not in ("fixture", "canary", "live") or
                not 0 < len(rows) == report["verified_products"] <= MAX_PRODUCTS or
                report["catalog_max_products"] not in (1, MAX_PRODUCTS)):
            return False
        if report["mode"] in ("live", "canary") and (
                (report["mode"] == "canary") != (report["catalog_status"] == "disabled_canary")
                or (report["mode"] == "live" and not 1 <= len(report["catalog_attempts"]) <= 3)):
            return False
        if report["catalog_route"] == "primary":
            attempt = report["catalog_attempts"][-1]
            return ((report["mode"] == "fixture" or
                     (attempt["http_status"] == 200 and re.fullmatch("[0-9a-f]{64}", attempt["raw_sha256"])))
                    and report["catalog_status"] == "retrieved"
                    and attempt["status"] == "retrieved"
                    and attempt["url"] == report["catalog_url"] == catalog_url(report["catalog_max_products"])
                    and len(rows) <= report["returned_products"] <= report["catalog_max_products"] <= MAX_PRODUCTS
                    and _primary_sample(rows) == rows)
        if report["catalog_route"] == "alternate":
            fb = report["catalog_fallback"]
            # Only approved project identifiers are retained. Reconstruct and
            # verify the entire pinned listing without a fresh network request.
            raw = "".join(TILE_PREFIX + name for name in fb["listing"]).encode()
            return (report["catalog_status"] in ("unavailable", "disabled_canary", "unverified")
                    and fb["status"] == "verified_sample" and fb["url"] == ROCKY
                    and fb["bytes"] == len(raw) and fb["sha256"] == hashlib.sha256(raw).hexdigest()
                    and _manifest(raw) == rows)
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError, ValueError):
        return False
    return False


def _alternate(reader, deadline):
    fb = {"status": "unavailable", "url": ROCKY, "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
          "scope": "MO_Southwest_2021_D21, USGS 1 m GeoTIFF product listing only. Same USGS lineage."}
    products = []
    try:
        left = deadline - time.monotonic()
        if left < 1:
            raise TimeoutError("alternate budget exhausted")
        raw = reader(ROCKY, min(12, left))
        if time.monotonic() > deadline:
            raise TimeoutError("late alternate")
        fb.update(sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw), http_status=200)
        products = _manifest(raw)
        fb.update(status="verified_sample", listing=[line[len(TILE_PREFIX):]
                  for line in raw.decode("ascii").splitlines(keepends=True)], returned_products=len(products),
                  normalized_sha256=MANIFEST_SHA256, project_year=2021)
    except Exception as exc:
        fb["error_type"] = type(exc).__name__
        if isinstance(exc, HTTPError):
            fb["http_status"] = exc.code
    fb["retrieved_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    return fb, products


def collect(fetch_json=None, read=_read, compare=_compare_bytes, read_index=_read_index, read_grid=None,
            *, catalog_only=False, disable_primary=False, read_alternate=None) -> dict:
    deadline = time.monotonic() + CATALOG_BUDGET
    fixture = (fetch_json is not None or read_alternate is not None or
               read is not _read or compare is not _compare_bytes or
               read_index is not _read_index or (read_grid is not None and read_grid is not _read_grid))
    if fetch_json is None and read_alternate is None:
        read_alternate = _catalog_bytes
    rows, products, attempts = [], [], []
    returned = catalog_error = None
    fallback = {"status": "not_queried"}
    grid = {"status": "not_queried", "pages": [], "unique_products": None}
    primary = "disabled_canary" if disable_primary else "unavailable"
    route = "none"
    eligible = disable_primary
    gateway = False
    if not disable_primary:
        try:
            payload = _catalog_with_retry(catalog_url(), fetch_json, attempts, deadline)
            returned = len(payload["items"])
            primary = "unverified"
            sample = _primary_sample(payload["items"])
            if not sample:
                raise InvalidEnvelope("no verified in-region products")
            authorized = {row["sourceId"] for row in sample}
            rows = candidates({"items": [x for x in payload["items"] if x["sourceId"] in authorized]})
            primary, route, products = "retrieved", "primary", sample
        except Exception as exc:
            # Keep a valid transport receipt separate from a failed metadata check.
            if primary == "unverified":
                attempts[-1]["validation"] = "unverified"
                if isinstance(exc, InvalidEnvelope):
                    attempts[-1]["validation_error"] = str(exc)
            catalog_error = type(exc).__name__
            if isinstance(exc, HTTPError):
                gateway = exc.code in GATEWAYS and not (exc.headers and exc.headers.get("Retry-After"))
                eligible = gateway
            else:
                why = exc.reason if isinstance(exc, URLError) else exc
                gateway = isinstance(why, TimeoutError)
                eligible = gateway or isinstance(why, (InvalidEnvelope, json.JSONDecodeError, UnicodeDecodeError)) or (
                    isinstance(why, OSError) and why.errno in {errno.ENETUNREACH, errno.ETIMEDOUT,
                                                             errno.ECONNRESET, errno.EHOSTUNREACH})
    if eligible and read_alternate is not None:
        fallback, products = _alternate(read_alternate, deadline)
        if products:
            route = "alternate"
    # Legacy grid and count probes are diagnostic context only. Never consider
    # either a substitute for the separate verified product route.
    if gateway and not catalog_only and route == "none" and fallback.get("http_status") not in (401, 403, 429):
        if read_grid is not None and len(attempts) == 3 and all(
                a.get("http_status") in GATEWAYS or a.get("error_type") == "TimeoutError" for a in attempts):
            grid = _grid_catalog(read_grid)
        if grid["status"] != "retrieved" and fallback["status"] == "not_queried":
            fallback = _availability(read_index)
    url = attempts[-1]["url"] if attempts else catalog_url()
    archive = {"comparison": {"status": "not_requested"}} if catalog_only else _archive_compare(read, compare)
    status = "coverage_incomplete"
    if archive["comparison"].get("status") == "completed":
        status = ("comparison_completed" if route == "primary"
                  else "comparison_completed_with_alternate_sample" if route == "alternate"
                  else "comparison_completed_with_grid_catalog" if grid["status"] == "retrieved"
                  else "comparison_completed_with_catalog_gap")
    report = {
        "retrieved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "mode": "fixture" if fixture else "canary" if disable_primary else "live",
        "status": status,
        "source": "USGS TNMAccess and RockyWeb 3DEP",
        "catalog_status": primary, "catalog_error": catalog_error,
        "catalog_route": route, "catalog_verified": bool(products), "coverage_complete": False,
        "catalog_products": products, "verified_products": len(products) or None,
        "catalog_attempts": attempts, "catalog_url": url,
        "catalog_max_products": 1 if url == catalog_url(1) else MAX_PRODUCTS,
        "catalog_fallback": fallback, "catalog_grid": grid, "broad_region": ROI,
        "returned_products": returned,
        "eligible_direct_rasters": len(rows) if primary == "retrieved" else None,
        "archive": archive, "comparison": archive["comparison"],
        "limits": "Bounded public catalog sample only. No private coordinates, requester-pays access, catalog-as-pixel claim, or terrain/hazard inference. Product versions and archive comparisons cannot establish physical change or current conditions.",
    }
    report["catalog_sha256"] = _sample_hash(report)
    if not replay_catalog(report):
        report.update(catalog_verified=False, status="coverage_incomplete" if products else status)
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--catalog-only", action="store_true")
    parser.add_argument("--disable-primary", action="store_true", help="isolated alternate canary only")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.disable_primary and not args.catalog_only:
        parser.error("--disable-primary requires --catalog-only")
    report = collect(read_grid=_read_grid, catalog_only=args.catalog_only, disable_primary=args.disable_primary)
    target = args.output or Path(os.environ.get("SENTINEL_EVIDENCE_DIR", ".")) / "terrain.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("TERRAIN_EVIDENCE " + json.dumps(report, sort_keys=True))
    return 0 if replay_catalog(json.loads(target.read_text(encoding="utf-8"))) and (
        args.catalog_only or report["comparison"]["status"] == "completed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
