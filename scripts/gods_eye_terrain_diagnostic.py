"""Bounded public USGS 3DEP metadata and optional direct-raster comparison.

Catalog retrieval is never reported as pixel analysis. A comparison is only
reported when two dated, direct GeoTIFF downloads pass size, host, grid,
overlap, nodata, and unit checks and their raster cells are actually read.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import itertools
import json
import math
import os
from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

API = "https://tnmaccess.nationalmap.gov/api/v1/products"
ROI = (-94.0, 36.4, -92.5, 37.5)  # broad public Ozarks region only
MAX_PRODUCTS = 20
MAX_RASTER_BYTES = 50_000_000
ALLOWED_DOWNLOAD_HOSTS = {
    "prd-tnm.s3.amazonaws.com",
    "rockyweb.usgs.gov",
    "tnmaccess.nationalmap.gov",
}


def catalog_url() -> str:
    return API + "?" + urlencode(
        {
            "bbox": ",".join(str(v) for v in ROI),
            "datasets": "Digital Elevation Model (DEM) 1 meter",
            "prodFormats": "GeoTIFF",
            "max": MAX_PRODUCTS,
            "outputFormat": "JSON",
        }
    )


def _read(url: str, limit: int, timeout: int = 30) -> bytes:
    request = Request(url, headers={"User-Agent": "Watch-Dawg public 3DEP evidence research"})
    with urlopen(request, timeout=timeout) as response:
        length = response.headers.get("Content-Length")
        if length and int(length) > limit:
            raise ValueError("response Content-Length exceeds bounded size")
        raw = response.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("response exceeds bounded size")
    return raw


def _json(url: str) -> dict:
    value = json.loads(_read(url, 4_000_000))
    if not isinstance(value, dict):
        raise ValueError("USGS response is not an object")
    return value


def _date(item: dict) -> dt.datetime | None:
    for key in ("publicationDate", "datePublished", "lastUpdated", "dateCreated"):
        value = item.get(key)
        if not isinstance(value, str) or not value.strip():
            continue
        try:
            parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=dt.timezone.utc)
            return parsed.astimezone(dt.timezone.utc)
        except ValueError:
            continue
    return None


def _allowed_download(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_DOWNLOAD_HOSTS and not host.endswith(".usgs.gov"):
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
        acquired = _date(item)
        if not isinstance(url, str) or acquired is None or not _allowed_download(url):
            continue
        size = item.get("sizeInBytes")
        if isinstance(size, (int, float)) and (not math.isfinite(size) or size > MAX_RASTER_BYTES):
            continue
        output.append(
            {
                "id": str(item.get("sourceId") or item.get("title") or hashlib.sha256(url.encode()).hexdigest()[:16]),
                "title": str(item.get("title") or "")[:180],
                "acquired_utc": acquired.isoformat(),
                "download_url": url,
            }
        )
    return sorted(output, key=lambda row: row["acquired_utc"], reverse=True)[:6]


def _compare(first: dict, second: dict) -> dict:
    import numpy as np
    import rasterio
    from rasterio.enums import Resampling
    from rasterio.io import MemoryFile
    from rasterio.warp import transform_bounds
    from rasterio.windows import from_bounds

    raw_a = _read(first["download_url"], MAX_RASTER_BYTES, 45)
    raw_b = _read(second["download_url"], MAX_RASTER_BYTES, 45)
    with MemoryFile(raw_a) as mem_a, MemoryFile(raw_b) as mem_b:
        with mem_a.open() as a, mem_b.open() as b:
            if not a.crs or not b.crs or str(a.crs) != str(b.crs):
                raise ValueError("raster coordinate systems are absent or incompatible")
            unit_a = a.units[0] if a.units else None
            unit_b = b.units[0] if b.units else None
            if unit_a and unit_b and unit_a != unit_b:
                raise ValueError("raster vertical units differ")
            a_wgs = transform_bounds(a.crs, "EPSG:4326", *a.bounds, densify_pts=21)
            b_wgs = transform_bounds(b.crs, "EPSG:4326", *b.bounds, densify_pts=21)
            overlap = (
                max(a_wgs[0], b_wgs[0], ROI[0]),
                max(a_wgs[1], b_wgs[1], ROI[1]),
                min(a_wgs[2], b_wgs[2], ROI[2]),
                min(a_wgs[3], b_wgs[3], ROI[3]),
            )
            if overlap[0] >= overlap[2] or overlap[1] >= overlap[3]:
                raise ValueError("rasters have no overlap inside the broad region")
            native = transform_bounds("EPSG:4326", a.crs, *overlap, densify_pts=21)
            window_a = from_bounds(*native, transform=a.transform)
            window_b = from_bounds(*native, transform=b.transform)
            shape = (128, 128)
            arr_a = a.read(1, window=window_a, out_shape=shape, masked=True, resampling=Resampling.bilinear)
            arr_b = b.read(1, window=window_b, out_shape=shape, masked=True, resampling=Resampling.bilinear)
            values_a = np.asarray(arr_a.filled(np.nan), dtype=float)
            values_b = np.asarray(arr_b.filled(np.nan), dtype=float)
            valid = np.isfinite(values_a) & np.isfinite(values_b)
            if int(valid.sum()) < 100:
                raise ValueError("fewer than 100 common valid raster cells")
            change = values_b[valid] - values_a[valid]
            return {
                "status": "completed",
                "method": "direct quality-masked GeoTIFF cell comparison",
                "first": {"id": first["id"], "acquired_utc": first["acquired_utc"], "sha256": hashlib.sha256(raw_a).hexdigest()},
                "second": {"id": second["id"], "acquired_utc": second["acquired_utc"], "sha256": hashlib.sha256(raw_b).hexdigest()},
                "crs": str(a.crs),
                "vertical_unit": unit_a or unit_b or "not declared by files",
                "common_valid_cells": int(valid.sum()),
                "median_change": round(float(np.median(change)), 4),
                "rmse_change": round(float(np.sqrt(np.mean(change * change))), 4),
            }


def collect(fetch_json=_json) -> dict:
    url = catalog_url()
    payload = fetch_json(url)
    rows = candidates(payload)
    attempts = []
    comparison = None
    for first, second in itertools.islice(itertools.combinations(rows, 2), 3):
        if first["acquired_utc"] == second["acquired_utc"] or first["download_url"] == second["download_url"]:
            continue
        try:
            comparison = _compare(first, second)
            break
        except Exception as exc:
            attempts.append({"ids": [first["id"], second["id"]], "reason": f"{type(exc).__name__}: {exc}"[:300]})
    if comparison is None:
        comparison = {
            "status": "unavailable",
            "reason": "No pair of distinct dated, size-bounded, direct GeoTIFFs passed compatibility and overlap checks.",
            "attempts": attempts,
        }
    return {
        "retrieved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": "USGS TNMAccess 3DEP",
        "catalog_status": "retrieved",
        "catalog_url": url,
        "broad_region": ROI,
        "returned_products": len(payload.get("items", [])),
        "eligible_direct_rasters": len(rows),
        "comparison": comparison,
        "limits": "Public broad-region data only. No private coordinates, requester-pays access, catalog-as-pixel claim, or terrain/hazard inference.",
    }


def main() -> int:
    report = collect()
    print("TERRAIN_EVIDENCE " + json.dumps(report, sort_keys=True))
    folder = Path(os.environ.get("SENTINEL_EVIDENCE_DIR", "."))
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "terrain.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
