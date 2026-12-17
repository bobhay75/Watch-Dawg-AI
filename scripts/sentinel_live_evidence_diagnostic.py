"""Read-only, bounded public-data diagnostic. No deployment or attribution."""
import datetime as dt
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

NOW = dt.datetime.now(dt.timezone.utc)

def read(url, limit, timeout=20):
    with urlopen(Request(url, headers={"User-Agent": "Watch-Dawg public evidence research"}), timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("response exceeds bounded size")
    return data

def emit(kind, result):
    print(kind.upper() + "_EVIDENCE", json.dumps(result, sort_keys=True))
    folder = os.environ.get("SENTINEL_EVIDENCE_DIR")
    if folder:
        destination = Path(folder)
        destination.mkdir(parents=True, exist_ok=True)
        (destination / (kind + ".json")).write_text(
            json.dumps(result, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def read_internet_with_retry(url, attempts):
    # Only retry transient public GET transport errors, never denied or invalid data.
    for n in range(1, 4):
        row = {"attempt": n, "started_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        attempts.append(row)
        try:
            raw = read(url, 5_000_000)
        except Exception as exc:
            row.update(status="failed", error_type=type(exc).__name__, finished_at=dt.datetime.now(dt.timezone.utc).isoformat())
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
            row.update(status="retrieved", finished_at=dt.datetime.now(dt.timezone.utc).isoformat())
            return raw


def internet():
    sources = {
        "atlas_connected": "https://atlas.ripe.net/api/v2/probes/?country_code=US&status=1&page_size=1",
        "atlas_disconnected": "https://atlas.ripe.net/api/v2/probes/?country_code=US&status=2&page_size=1",
        "cloudflare_services": "https://www.cloudflarestatus.com/api/v2/summary.json",
    }
    results = {}
    for name, url in sources.items():
        attempts = []
        try:
            raw = read_internet_with_retry(url, attempts)
            p = json.loads(raw)
            if name.startswith("atlas"):
                v = p["count"]
                if type(v) is not int or v < 0:
                    raise ValueError("invalid count")
            else:
                v = {"overall": p["status"], "page_updated_at": p["page"].get("updated_at"),
                     "incidents": [{"name": i.get("name"), "status": i.get("status")}
                                   for i in p["incidents"] if i.get("status") not in ("resolved", "postmortem")]}
            results[name] = {"status": "retrieved", "url": url, "value": v, "sha256": hashlib.sha256(raw).hexdigest(), "transport_attempts": attempts}
        except Exception as e:
            results[name] = {"status": "unavailable", "url": url, "error": str(e)[:250], "transport_attempts": attempts}
    emit("internet", {"retrieved_at": NOW.isoformat(), "sources": results,
          "limits": "US Atlas probe counts are sampled status, not local or population outage rates. Cloudflare service status is not national connectivity. No regional all-clear."})
    return all(v["status"] == "retrieved" for v in results.values())

def satellite():
    import numpy as np
    from netCDF4 import Dataset
    from pyproj import CRS, Transformer
    root = "https://noaa-goes19.s3.amazonaws.com/"
    roi = (-94.0, 36.4, -92.5, 37.5)
    def stamp(k):
        m = re.search(r"_s(\d{13})", k)
        if not m:
            raise ValueError("missing acquisition time")
        return dt.datetime.strptime(m.group(1), "%Y%j%H%M%S").replace(tzinfo=dt.timezone.utc)
    keys = set()
    for delta in (0, 1, 2):
        t = NOW - dt.timedelta(hours=delta)
        prefix = t.strftime("ABI-L2-CMIPC/%Y/%j/%H/")
        listing = ET.fromstring(read(root + "?" + urlencode({"list-type": 2, "prefix": prefix, "max-keys": 1000}), 3_000_000))
        keys.update(k.text for k in listing.findall(".//{*}Key") if k.text and re.search(r"M[0-9]C13_G19_", k.text))
    scenes = sorted((k for k in keys if stamp(k) <= NOW), key=stamp)
    if not scenes:
        raise RuntimeError("No NOAA GOES-19 band 13 scene returned")
    latest = scenes[-1]
    prior = [k for k in scenes if (stamp(latest) - stamp(k)).total_seconds() >= 1200]
    if not prior or (NOW - stamp(latest)).total_seconds() > 7200:
        raise RuntimeError("Fresh comparable two-scene coverage unavailable")
    def extract(key):
        url = root + quote(key, safe="/")
        raw = read(url, 65_000_000, 35)
        with Dataset("goes.nc", memory=raw) as ds:
            p = ds.variables["goes_imager_projection"]
            cf = {a: getattr(p, a) for a in p.ncattrs()}
            transform = Transformer.from_crs(CRS.from_cf(cf), 4326, always_xy=True)
            x = np.asarray(ds.variables["x"][:], dtype=float)
            y = np.asarray(ds.variables["y"][:], dtype=float)
            xx, yy = np.meshgrid(x * float(p.perspective_point_height), y * float(p.perspective_point_height))
            lon, lat = transform.transform(xx, yy)
            west, south, east, north = roi
            inside = (lon >= west) & (lon <= east) & (lat >= south) & (lat <= north)
            c = np.ma.filled(ds.variables["CMI"][:].astype(float), np.nan)
            d = np.ma.filled(ds.variables["DQF"][:].astype(float), -1)
            if c.shape != inside.shape or str(ds.variables["CMI"].units).lower() not in ("k", "kelvin"):
                raise ValueError("unexpected raster dimensions or units")
            valid = inside & (d == 0) & np.isfinite(c) & (c > 100) & (c < 400)
            if not valid.any():
                raise RuntimeError("No quality-controlled regional pixels")
            a = c[valid]
            summary = {"url": url, "sha256": hashlib.sha256(raw).hexdigest(),
                       "acquisition_utc": stamp(key).isoformat(), "regional_pixels": int(inside.sum()),
                       "valid_pixels": int(valid.sum()), "median_K": round(float(np.median(a)), 2),
                       "min_K": round(float(a.min()), 2), "max_K": round(float(a.max()), 2),
                       "below_250K_percent": round(float((a < 250).mean() * 100), 2)}
            return summary, c, valid, x, y, cf
    a, av, aq, ax, ay, ap = extract(prior[-1])
    b, bv, bq, bx, by, bp = extract(latest)
    if not np.array_equal(ax, bx) or not np.array_equal(ay, by) or ap != bp:
        raise ValueError("Scene grids do not align")
    common = aq & bq
    if not common.any():
        raise ValueError("No common valid pixels")
    change = bv[common] - av[common]
    result = {"retrieved_at": NOW.isoformat(), "product": "NOAA GOES-19 ABI-L2-CMIPC C13 infrared brightness temperature",
              "broad_region": roi, "scenes": [a, b], "common_pixels": int(common.sum()),
              "median_change_K": round(float(np.median(change)), 2),
              "absolute_change_5K_or_more_percent": round(float((np.abs(change) >= 5).mean() * 100), 2),
              "limits": "Cloud-top/surface brightness temperature, not terrain elevation or direct outage detection. No causal or hazard inference from pixel differences alone."}
    # Export actual masked pixels, not a synthetic illustration. Portable SVG
    # requires no additional scientific or plotting dependencies.
    folder = os.environ.get("SENTINEL_EVIDENCE_DIR")
    if folder:
        import html
        rows, cols = np.where(aq | bq)
        r0, r1, c0, c1 = rows.min(), rows.max(), cols.min(), cols.max()
        w, h = int(c1-c0+1), int(r1-r0+1)
        scale = 6
        for name, values, mask, label, lo, hi in (
            ("prior", av, aq, a["acquisition_utc"], 240, 290),
            ("latest", bv, bq, b["acquisition_utc"], 240, 290),
            ("change", bv-av, common, "Latest minus prior", -15, 15),
        ):
            parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{max(w*scale,440)}" height="{h*scale+80}">',
                     '<rect width="100%" height="100%" fill="#202020"/>',
                     f'<text x="8" y="18" fill="white" font-size="13">{html.escape(label)}</text>',
                     f'<text x="8" y="36" fill="white" font-size="12">GOES-19 C13 | {lo} to {hi} K | dark to light</text>']
            for rr, cc in zip(*np.where(mask)):
                shade = int(np.clip((values[rr,cc]-lo)/(hi-lo),0,1)*255)
                parts.append(f'<rect x="{(cc-c0)*scale}" y="{(rr-r0)*scale+44}" width="{scale}" height="{scale}" fill="rgb({shade},{shade},{shade})"/>')
            parts.append('</svg>')
            path = Path(folder) / ("goes-" + name + ".svg")
            path.write_text("".join(parts), encoding="utf-8")
    emit("satellite_pixel", result)
    return True

if __name__ == "__main__":
    try:
        ok = {"internet": internet, "satellite": satellite}[sys.argv[1]]()
    except Exception as e:
        emit("diagnostic_failure_" + (sys.argv[1] if len(sys.argv) == 2 and sys.argv[1] in ("internet", "satellite") else "invalid"),
             {"status": "unavailable", "retrieved_at": NOW.isoformat(), "error_type": type(e).__name__, "error": str(e)[:400]})
        sys.exit(1)
    sys.exit(0 if ok else 1)
