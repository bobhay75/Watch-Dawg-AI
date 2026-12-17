"""Bounded public USGS 3DEP metadata and optional direct-raster comparison.

Catalog retrieval is never reported as pixel analysis. A comparison is only
reported when two dated, direct GeoTIFF downloads pass size, host, grid,
overlap, nodata, and unit checks and their raster cells are actually read.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import math
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

API = "https://tnmaccess.nationalmap.gov/api/v1/products"
ROI = (-94.0, 36.4, -92.5, 37.5)  # broad public Ozarks region only
MAX_PRODUCTS = 20
MAX_RASTER_BYTES = 50_000_000
MAX_ARCHIVE_BYTES = 65_000_000
MAX_XML_BYTES = 200_000
MAX_COMPARE_CELLS = 16_000_000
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


def _compare_bytes(raw_a: bytes, raw_b: bytes, *, archive: bool) -> dict:
    import numpy as np
    from rasterio.io import MemoryFile
    from rasterio.warp import transform_bounds
    from rasterio.windows import Window, from_bounds

    if hashlib.sha256(raw_a).digest() == hashlib.sha256(raw_b).digest():
        raise ValueError("byte-identical products are not distinct archived versions")
    with MemoryFile(raw_a) as mem_a, MemoryFile(raw_b) as mem_b:
        with mem_a.open() as a, mem_b.open() as b:
            if not _exact_grid(a, b):
                raise ValueError("rasters are not exactly compatible native grids")
            unit_a = a.units[0] if a.units else None
            unit_b = b.units[0] if b.units else None
            if unit_a and unit_b and unit_a != unit_b:
                raise ValueError("raster vertical units differ")
            if not archive and not (unit_a and unit_b):
                raise ValueError("TNM product vertical units are not established by headers")
            a_wgs = transform_bounds(a.crs, "EPSG:4326", *a.bounds, densify_pts=21)
            overlap = (
                max(a_wgs[0], ROI[0]), max(a_wgs[1], ROI[1]),
                min(a_wgs[2], ROI[2]), min(a_wgs[3], ROI[3]),
            )
            if overlap[0] >= overlap[2] or overlap[1] >= overlap[3]:
                raise ValueError("rasters have no overlap inside the broad region")
            native = transform_bounds("EPSG:4326", a.crs, *overlap, densify_pts=21)
            window = from_bounds(*native, transform=a.transform).round_offsets().round_lengths()
            window = window.intersection(Window(0, 0, a.width, a.height))
            cells = int(window.width) * int(window.height)
            if not 100 <= cells <= MAX_COMPARE_CELLS:
                raise ValueError("comparison cell count outside fixed bound")
            # Both reads select the same integer native-grid window. No interpolation.
            arr_a = a.read(1, window=window, masked=True)
            arr_b = b.read(1, window=window, masked=True)
            valid = (~np.ma.getmaskarray(arr_a) & ~np.ma.getmaskarray(arr_b) &
                     np.isfinite(arr_a.data) & np.isfinite(arr_b.data))
            if int(valid.sum()) < 100:
                raise ValueError("fewer than 100 common valid raster cells")
            change = arr_b.data[valid].astype(np.float64) - arr_a.data[valid].astype(np.float64)
            return {
                "status": "completed",
                "method": "direct same-grid quality-masked native GeoTIFF cell comparison; no resampling",
                "crs": str(a.crs),
                "vertical_unit": unit_a or unit_b or "meters per official USGS 1 arc-second product specification",
                "vertical_datum_basis": "NAVD88, CONUS 1 arc-second USGS 3DEP collection specification" if archive else "not established as identical by catalog dates",
                "resolution": list(a.res),
                "grid_size": [a.width, a.height],
                "region_grid_cells": cells,
                "common_valid_cells": int(valid.sum()),
                "common_valid_fraction": round(float(valid.sum() / cells), 6),
                "median_new_minus_old": round(float(np.median(change)), 4),
                "rmse_change": round(float(np.sqrt(np.mean(change * change))), 4),
            }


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
        result["comparison"] = compare(*rasters, archive=True)
    except Exception as exc:
        result["comparison"] = {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"[:600]}
    return result


def collect(fetch_json=_json, read=_read, compare=_compare_bytes) -> dict:
    url = catalog_url()
    rows = []
    returned = 0
    catalog_status = "unavailable"
    catalog_error = None
    try:
        payload = fetch_json(url)
        rows = candidates(payload)
        returned = len(payload.get("items", []))
        catalog_status = "retrieved"
    except Exception as exc:
        catalog_error = f"{type(exc).__name__}: {exc}"[:400]
    # The current catalog does not establish historical survey dating. Always
    # attempt the bounded fixed archive, even when catalog access fails or only
    # one direct raster is eligible. The historical versions are documented by
    # USGS and share one fixed regional public tile.
    archive = _archive_compare(read, compare)
    return {
        "retrieved_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": "USGS TNMAccess 3DEP and historical 1 arc-second archive",
        "catalog_status": catalog_status,
        "catalog_error": catalog_error,
        "catalog_url": url,
        "broad_region": ROI,
        "returned_products": returned,
        "eligible_direct_rasters": len(rows),
        "archive": archive,
        "comparison": archive["comparison"],
        "limits": "Public broad-region data only. No private coordinates, requester-pays access, catalog-as-pixel claim, or terrain/hazard inference. Archive production-version differences may reflect newer source data, processing, or corrections; they are not proof of physical terrain change or current conditions.",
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
