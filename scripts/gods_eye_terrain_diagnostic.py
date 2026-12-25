"""Bounded public USGS 3DEP metadata and optional direct-raster comparison.

Catalog retrieval is never reported as pixel analysis. A comparison is only
reported when two dated, direct GeoTIFF downloads pass size, host, grid,
overlap, nodata, and unit checks and their raster cells are actually read.
"""
from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import math
import os
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

API = "https://tnmaccess.nationalmap.gov/api/v1/products"
INDEX = "https://index.nationalmap.gov/arcgis/rest/services/3DEPElevationIndex/MapServer/1/query"
MAX_INDEX_BYTES = 8192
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
                stop = exc.code not in (502, 503, 504) or bool(exc.headers and exc.headers.get("Retry-After"))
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


def _json(url: str) -> dict:
    value = json.loads(_read(url, 4_000_000))
    if not isinstance(value, dict):
        raise ValueError("USGS response is not an object")
    return value


def _catalog_with_retry(url, fetch_json, attempts):
    """Retry only bounded transient read-only catalog transport failures."""
    for attempt in range(1, 4):
        # On repeated gateway failures, reduce only page size, never spatial bounds
        # or product filters. Do not alter a rate-limited query.
        if attempt == 3 and url == catalog_url() and all(
                a.get("http_status") in (502, 503, 504) or a.get("error_type") == "TimeoutError" for a in attempts):
            url = catalog_url(1)
        receipt = {"attempt": attempt, "url": url, "started_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        attempts.append(receipt)
        try:
            payload = fetch_json(url)
        except Exception as exc:
            receipt.update(status="failed", error_type=type(exc).__name__, finished_at=dt.datetime.now(dt.timezone.utc).isoformat())
            if isinstance(exc, HTTPError):
                receipt["http_status"] = exc.code
                transient = exc.code in {429, 502, 503, 504}
            elif isinstance(exc, URLError):
                why = exc.reason
                transient = isinstance(why, TimeoutError) or (isinstance(why, OSError) and why.errno in {errno.ENETUNREACH, errno.ETIMEDOUT, errno.ECONNRESET, errno.EHOSTUNREACH})
            else:
                transient = isinstance(exc, TimeoutError)
            delay = attempt
            if isinstance(exc, HTTPError) and exc.headers and exc.headers.get("Retry-After"):
                try:
                    requested = int(exc.headers["Retry-After"])
                    if not 0 <= requested <= 5:
                        transient = False
                    delay = max(delay, requested)
                except (TypeError, ValueError):
                    transient = False
            receipt["retried"] = bool(transient and attempt < 3)
            if not receipt["retried"]:
                raise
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


def collect(fetch_json=_json, read=_read, compare=_compare_bytes, read_index=_read_index, read_grid=None) -> dict:
    url = catalog_url()
    rows = []
    returned = None
    fallback = {"status": "not_queried"}
    grid = {"status": "not_queried", "pages": [], "unique_products": None}
    catalog_status = "unavailable"
    catalog_error = None
    catalog_attempts = []
    try:
        payload = _catalog_with_retry(url, fetch_json, catalog_attempts)
        rows = candidates(payload)
        if "error" in payload or any(not isinstance(item, dict) or not item for item in payload["items"]):
            raise ValueError("invalid USGS catalog response")
        if catalog_attempts[-1]["url"] == catalog_url(1) and len(payload["items"]) > 1:
            raise ValueError("reduced catalog request exceeded its one-record bound")
        returned = len(payload.get("items", []))
        catalog_status = "retrieved"
    except Exception as exc:
        catalog_error = f"{type(exc).__name__}: {exc}"[:400]
        if ((isinstance(exc, HTTPError) and exc.code in (502, 503, 504))
                or isinstance(exc, TimeoutError)
                or (isinstance(exc, URLError) and isinstance(exc.reason, TimeoutError))):
            if (read_grid is not None and len(catalog_attempts) == 3
                    and all(a.get("http_status") in (502, 503, 504) or a.get("error_type") == "TimeoutError"
                            for a in catalog_attempts)
                    and not (isinstance(exc, HTTPError) and exc.headers and exc.headers.get("Retry-After"))):
                grid = _grid_catalog(read_grid)
            if grid["status"] != "retrieved":
                fallback = _availability(read_index)
    url = catalog_attempts[-1]["url"]
    # The current catalog does not establish historical survey dating. Always
    # attempt the bounded fixed archive, even when catalog access fails or only
    # one direct raster is eligible. The historical versions are documented by
    # USGS and share one fixed regional public tile.
    archive = _archive_compare(read, compare)
    status = "coverage_incomplete"
    if archive["comparison"].get("status") == "completed":
        status = ("comparison_completed" if catalog_status == "retrieved"
                  else "comparison_completed_with_grid_catalog" if grid["status"] == "retrieved"
                  else "comparison_completed_with_catalog_gap")
    return {
        "retrieved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": status,
        "source": "USGS TNMAccess 3DEP and historical 1 arc-second archive",
        "catalog_status": catalog_status,
        "catalog_error": catalog_error,
        "catalog_attempts": catalog_attempts,
        "catalog_url": url,
        "catalog_max_products": 1 if url == catalog_url(1) else MAX_PRODUCTS,
        "catalog_fallback": fallback,
        "catalog_grid": grid,
        "broad_region": ROI,
        "returned_products": returned,
        "eligible_direct_rasters": len(rows) if catalog_status == "retrieved" else None,
        "archive": archive,
        "comparison": archive["comparison"],
        "limits": "Public broad-region data only. No private coordinates, requester-pays access, catalog-as-pixel claim, or terrain/hazard inference. Archive production-version differences may reflect newer source data, processing, or corrections; they are not proof of physical terrain change or current conditions.",
    }


def main() -> int:
    report = collect(read_grid=_read_grid)
    print("TERRAIN_EVIDENCE " + json.dumps(report, sort_keys=True))
    folder = Path(os.environ.get("SENTINEL_EVIDENCE_DIR", "."))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "terrain.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
