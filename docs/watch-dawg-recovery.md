# Watch-Dawg recovery runbook

The production reference is a run of `.github/workflows/watch-dawg-public-monitor.yml` on `refs/heads/main`. Record the checked-out SHA, run ID, attempt and UTC interval. A diagnostic branch, older attempt or test workflow can help reproduce a fault. Only the deployed revision can demonstrate enforcement on the scheduled monitor.

## Run and inspect

From the repository root with Python 3.12, use a new output directory for each run. The monitor reads public sources. The workflow passes the optional approved read token from `WATCH_DAWG_RADAR_READ` or `CLOUDFLARE_RADAR_TOKEN` to the regional worker on main. Missing authorization remains a gap.

```sh
python -m unittest discover -s tests -v
python -m scripts.recovery_watch --out /tmp/proof --state /tmp/watch-dawg-state.json
```

Inspect the separate **Live receipts and evidence gate** and **Required coverage checks** jobs. A passing gate job can accompany a red coverage job. Check the exit code and the evidence together. Any gap should produce a nonzero exit. An absent or incomplete bundle is a failed verification. A zero exit covers the configured checks only. Every health view keeps incident release and all-clear disabled.

1. Download `monitor-recovery-<run_id>-<attempt>` from the workflow. Read `results.json` and the `RECOVERY_RESULT` log line. Compare run identity, elapsed time, rejection counts and remaining gaps. Treat any unexpected admission as a release blocker.
2. Use `ledger.json` and `receipts/<collector>.json` to trace the exact request, time, error type, validation, retries, fallback and next probe. Preserve unknown causes. A timeout describes the collector's experience and cannot establish an upstream outage.
3. Compare `observed`, `partial`, `unavailable` and `cooldown` separately. A cached retry deadline or prior observation cannot establish current conditions. Two consecutive unavailable runs start bounded backoff with jitter. Partial samples remain eligible for collection. The next scheduled invocation checks whether the delay has elapsed.
4. Keep diagnostic receipts and generated candidates separate from public output. The gate projects health to `health.json`, `health.csv`, `health-api.json` and `summary.md`. A loopback-only HTTP handler must serve the approved projection with HTTP 200 and reject a substituted fixture with HTTP 403. The API file and ephemeral handler do not demonstrate an externally hosted service or any unrelated publisher. The gate rejects publisher, alert and all-clear requests. No fake alerts should be sent.

## Source registry and limits

| Collector | Recovery route and coverage limits | Worker deadline |
| --- | --- | ---: |
| Elevation | USGS TNMAccess, up to three attempts, then eligible RockyWeb 1 m project metadata. Both originate with USGS. A verified alternate retains the primary gap. | 95 s |
| Regional | Missouri IODA BGP and ping series. Requery at most three affected two-hour windows per signal. Require every bin for the recent window and six prior matched UTC windows, allowing three hours of source lag. Never substitute a supplemental day, overlapping region, RIPE Atlas or Radar for missing bins. | 200 s |
| Feeds | Missouri Power Out Map aggregate and IODA alerts. Each source keeps its own failures. Incomplete power coverage, local probe shortfalls and unavailable Radar data stay visible. | 150 s |
| EONET | First 100 open NASA event records. A USGS past-day earthquake catalog can provide limited context while NASA is down. A successful digest check cannot restore other hazards. | 330 s |
| Standby | NWS Missouri alerts, Branson KBBG or Springfield KSGF station weather, USGS earthquake records, GOES-19 or GOES-18 channel 13 file listings. A different station or satellite retains the primary gap. NOAA feeds share lineage. Only file availability is measured. | 90 s |

Never bypass a denial or rate limit. A changed USGS manifest requires independent source review before changing its pinned digest. The controller limits each worker to 42 requests. Use the ledger's sample count, p50 and p95 elapsed milliseconds per collector and identify the time span. These measure invocation latency. To measure recovery time, pair the first failed attempt with a later verified restoration of the **same** metric and scope. Report unresolved cases separately. Count false admissions against challenged controls only. A single successful trial cannot estimate long-run reliability.

## Prove alternate retrieval and replay

Use a separate network canary to deliberately disable the elevation primary. Keep it outside the live evidence set. Push and manual runs also exercise the GOES-18 standby and store the results separately as `isolated-canary-<run_id>-<attempt>`. Both artifact types are retained for 14 days.

```sh
python -m scripts.gods_eye_terrain_diagnostic --catalog-only --disable-primary --output /tmp/alternate.json
python - <<'PY'
import json
from pathlib import Path
from scripts.gods_eye_terrain_diagnostic import replay_catalog
doc = json.loads(Path('/tmp/alternate.json').read_bytes())
if not (doc['mode'] == 'canary' and doc['catalog_route'] == 'alternate' and replay_catalog(doc)):
    raise SystemExit('Alternate product replay failed')
print(doc['verified_products'], doc['catalog_fallback']['sha256'])
PY
```

RockyWeb replay reconstructs a pinned Southwest Missouri 2021 project listing and checks the selected regional tile names. Primary replay checks the normalized product metadata against its saved digest. Neither proves current inventory completeness, raster downloads, survey dates, physical changes or safety. Canaries demonstrate a controlled failover. For a natural recovery require a real primary failure and a validated alternate in the same live receipt.

To replay a retained run, use the same code revision, extract the bundle to `/tmp/proof` and set `EXPECTED_DIGEST` from the trusted workflow log's `receipt_sha256`. The check below uses the original decision time and grants no current coverage. A digest alone does not authenticate a publisher.

```sh
python - <<'PY'
import json, os
from datetime import datetime
from pathlib import Path
from scripts.recovery_watch import check
from sentinel.monitor_gate import COLLECTORS, digest
root = Path('/tmp/proof')
decision = json.loads((root / 'decision.json').read_bytes())
if digest(decision) != os.environ['EXPECTED_DIGEST'] or set(decision['checks']) != set(COLLECTORS):
    raise SystemExit('Unexpected decision')
for name in COLLECTORS:
    row = json.loads((root / 'receipts' / (name + '.json')).read_bytes())
    if check(name, row, datetime.fromisoformat(decision['at'])) != decision['checks'][name]:
        raise SystemExit('Replay failed for ' + name)
print('Stored collector decisions reproduced')
PY
```

## Controlled adaptation and rollback

Inspect `review/` candidates as proposed routing rules. Compare each with its recorded gap and check its tests, request limits, lineage and authorization. The isolated template checks do not approve or deploy code. Review any change on a separate branch, run the regression suite and a non-public canary, then obtain human approval for production changes. Never give generated code write access to the gate, secrets or live workers.

If a release admits invalid evidence or regresses recovery, stop affected publication, retain the failed evidence and revert the offending commit on a review branch. Use `git revert -m 1 <merge-sha>` for a merge commit or `git revert <commit-sha>` for a regular commit. Revalidate the rollback before merging. Rotate the state cache key if the schema changed. Confirm the new production SHA and negative controls before restoring output. If the previous revision lacks the gate, keep publication disabled.

## Recurring failures

When a gap repeats across two consecutive runs, the main-only repair job searches open repository issues and files one tracked repair per affected collector. Only that job has issue-write permission. It has no source checkout, receives a fixed allowlist of collector names and does not forward feed text. The runner retains up to 100 observed resolutions. Duration is the time between detecting a gap and seeing it absent on a later check, including scheduler delay. It cannot prove when an upstream source actually recovered or whether a historical window has been backfilled. An empty recovery history has no percentiles.
