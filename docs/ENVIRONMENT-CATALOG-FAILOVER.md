# Environmental catalog resilience

Run `python scripts/gods_eye_nasa_eonet.py --output-dir local-data/gods-eye`.
NASA EONET is the primary open-event catalog. A failure (network, malformed
envelope or rejected records) invokes USGS's independent [past-day earthquake
GeoJSON feed](https://earthquake.usgs.gov/earthquakes/feed/v1.0/geojson.php).
The alternative covers earthquakes only, excluding other reported seismic
event types. It does not replace wildfire, flood, storm or volcanic coverage.
It is not proof of satellite detection or independent event corroboration.

The primary failure remains explicit: NASA events are null (never zero),
the process returns 1 even when the fallback works, and the latest NASA
dashboard shows unavailable. A legitimate empty primary response does not
trigger fallback. USGS freshness, metadata count, event types, time bounds,
coordinates and duplicate IDs are validated. Both providers use bounded
HTTPS reads with redirects rejected. Successful/rejected JSON responses are
retained where bytes are available, privately, with SHA-256 digests and unique
filenames. No synthetic raw receipt is made when the request cannot be read.
A malformed non-JSON response currently leaves no raw receipt.

USGS snapshots are stored in `local-data/gods-eye/usgs-fallback/` and never
enter the NASA event-correlation path. The cross-source audit verifies the
linked successful fallback receipt and exposes raw-receipt gaps for NOAA
national, NOAA Missouri and NASA. Digests establish local byte integrity only,
not publisher authentication. Reports must not be automatically published.
Keep the collection folders private and use a new folder for replay fixtures.
An offline primary fixture never triggers a live fallback; use
`--fixture FILE --fallback-fixture FILE` for dual-source replay.

Regression command: `python -m unittest discover -s tests -v`.

## Remaining gaps (not closed by this change)
- Missouri utility coverage, direct utility feeds, Ozarks internet probes,
  and Cloudflare authorization require actual provider/region verification.
- Public social/local-news coverage remains incomplete; this collector does
  not query social networks or news sites.
- Historical missing raw receipts cannot be reconstructed; recollect from
  authorized sources and retain exact response bytes.
- The private backend production acceptance gate in
  `docs/PRODUCTION-ACCEPTANCE-GATE-2026-12-08.md` remains in force.

## Public monitor and transport audit

The hourly infrastructure workflow runs the catalog in an independent job.
A transient read failure can make up to three NASA requests with bounded
backoff. Rejected schemas, credentials errors and offline fixtures get one
attempt. One transport receipt records all attempts and the backup outcome.
On release or manual runs where NASA succeeds, the runner also validates
the live standby, including re-reading its digest, in a separate temporary
directory. This readiness probe supplies no NASA observations. Public logs
contain aggregate metadata only. No raw snapshots leave the runner and the
runner's temporary files expire with it.

The separate private API image does not include the monitoring scripts.
A successful public monitor cannot establish private backend acceptance.
