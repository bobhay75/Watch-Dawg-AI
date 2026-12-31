"""Read-only release checks, deliberately excluded from live observations."""
from datetime import datetime, timezone
from pathlib import Path
import argparse
import json
import time

from scripts import gods_eye_terrain_diagnostic as terrain, standby_sources as standby
from scripts.recovery_watch import identity, save


def run(directory):
    results = {}
    for key in ("elevation", "satellite"):
        start = time.monotonic()
        try:
            if key == "elevation":
                data = terrain.collect(catalog_only=True, disable_primary=True)
                doc = save(directory / "alternate-elevation.json", data)
                ok = (doc["mode"] == "canary" and not doc["catalog_attempts"] and
                      doc["catalog_route"] == "alternate" and terrain.replay_catalog(doc))
                details = {"sample": doc["verified_products"], "route": doc["catalog_route"],
                           "hash": doc["catalog_fallback"].get("sha256")}
            else:
                data = standby.satellite_canary(datetime.now(timezone.utc))
                doc = save(directory / "alternate-satellite.json", data)
                ok = (doc["mode"] == "canary" and doc["status"] == "retrieved"
                      and doc["route"] == "goes18" and doc["primary_disabled"] is True
                      and doc["record_count"] > 0 and doc["sha256"] == doc["attempts"][0]["sha256"])
                details = {"sample": doc["record_count"], "route": doc["route"], "hash": doc.get("sha256")}
        except Exception as exc:
            ok, details = False, {"error": type(exc).__name__}
        results[key] = {"passed": ok, "elapsed_ms": round((time.monotonic()-start)*1000), **details}
    receipt = save(directory / "canary.json", {"run": identity(), "observations_allowed": False,
                                            "mode": "canary", "primary_disabled": True, "checks": results})
    print("ALTERNATE_CANARY", json.dumps(receipt))
    return int(not all(r["passed"] for r in results.values()))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    raise SystemExit(run(p.parse_args().out))
