"""Public STAC scene discovery; metadata only, not pixel analysis."""
import json
from datetime import datetime, timedelta, timezone
from urllib.parse import urlencode
from urllib.request import Request, urlopen
from pathlib import Path
import argparse

BASE = "https://earth-search.aws.element84.com/v1/search"
BBOX = "-94,36.4,-92.5,37.5"

def collect(now, fetch):
    results = {}
    for collection in ("sentinel-2-l2a", "sentinel-1-grd"):
        url = BASE + "?" + urlencode({"collections": collection, "bbox": BBOX,
            "datetime": (now-timedelta(days=30)).isoformat()+"/"+now.isoformat(),
            "limit": 10, "sortby": "-datetime"})
        try:
            doc = fetch(url)
            if doc.get("type") != "FeatureCollection" or not isinstance(doc.get("features"), list):
                raise ValueError("invalid STAC response")
            scenes = []
            for item in doc["features"]:
                p = item["properties"]
                if item["collection"] != collection:
                    raise ValueError("collection mismatch")
                stamp = datetime.fromisoformat(p["datetime"].replace("Z","+00:00"))
                if not now-timedelta(days=30) <= stamp <= now:
                    raise ValueError("scene outside requested interval")
                scenes.append({"id": item["id"], "acquired": stamp.isoformat(),
                    "cloud_cover_percent": p.get("eo:cloud_cover"),
                    "assets": sorted(item.get("assets", {}))})
            results[collection] = {"status": "catalog_retrieved", "url": url,
                "scenes": scenes, "more_pages": any(x.get("rel")=="next" for x in doc.get("links", []))}
        except Exception as exc:
            results[collection] = {"status": "unavailable", "error": str(exc)[:200], "url": url}
    return {"retrieved_at": now.isoformat(), "sources": results,
            "limits": "Broad public region, bounded catalog only; no raster analysis or local all-clear."}

def fetch(url):
    with urlopen(Request(url, headers={"User-Agent":"GodsEye public research"}), timeout=20) as r:
        raw = r.read(4000001)
    if len(raw)>4000000:
        raise ValueError("response too large")
    return json.loads(raw)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    report = collect(datetime.now(timezone.utc), fetch)
    Path(args.output).write_text(json.dumps(report, indent=2))
    print(json.dumps(report))
    raise SystemExit(int(any(x["status"]=="unavailable" for x in report["sources"].values())))
