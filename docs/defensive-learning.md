# Watch-Dawg defensive learning

The isolated GitHub workflow runs collectors and regression tests. It cannot attest to anyone's installed defenses. A green run means the steps executed. Look at the source reviews and timestamps before using a result.

## Read the evidence

Open the workflow summary and the seven-day artifact named `sentinel-aggregate-evidence-<run>-<attempt>`. Confirm the branch, commit, successful job, ZIP digest, attempt and file hashes in `manifest.json`. A failed or missing baseline is never a change signal.

| File | What to inspect |
|---|---|
| `defense-learning.json` | Reviewed U.S. cases, cited by ID in [the case file](../evidence/defense_cases.json), exercises, new or withdrawn support, and separate disclosure windows |
| `utility_aggregate.json` | Conditions time, numeric and missing rows for the original eight and the expanded 45, provider indexes and secondary county estimates from [Power Out Map](https://poweroutmap.com/) |
| `regional-internet.json` | Local and wider overlapping RIPE samples, lagged IODA comparisons, county context, Cloudflare service status and Radar authorization |
| `trustworthy.json` | Source checks and unresolved gaps. An outage alone provides no evidence of cyber causation. |

The primary local sample requires at least ten probes. Never add overlapping samples. [Measurement Lab](https://github.com/m-lab/stats-pipeline/blob/main/docs/format-schema.md) counts self-selected speed tests by estimated county. The collector attempts to retrieve eight consistent buckets for the most recent completed day in the current UTC year. Counts repeat across buckets. Values over seven days old are stale and fewer than ten tests in either direction are sparse. They cannot measure household outages.

State values can be more than a day old. The state snapshot age limit is 36 hours and the secondary county limit is 90 minutes. Keep missing values unknown. Bulletin indexes cannot supply direct numerical utility coverage. Cloudflare's service page cannot supply Radar coverage.

## What the diagnostic can verify

- [White River](https://www.whiteriver.org/outages/) and [Ozark Electric](https://www.ozarkelectric.com/outages) publish separate public maps. The collector uses the default visible summary for each provider and rejects ambiguous counts, unexpected origins and stale timestamps. Each result stands alone. Count neither as regional coverage.
- If the full USGS 1-meter catalog has repeated gateway failures, the last request reduces the page size. After eligible transport failures the collector can query four parts of the same broad region. Only four valid pages with consistent, deduplicated product IDs qualify as a bounded catalog. A footprint alone provides availability context. The historical raster analysis compares two product editions. Differences can reflect production changes.
- The runner uses a dedicated optional Actions secret named `WATCH_DAWG_RADAR_READ` on the regional step only. Leave it unset without owner authorization. Follow [Cloudflare's Radar guide](https://developers.cloudflare.com/radar/get-started/first-request/) for Account / Radar / Read. Review which workflows and maintainers can use the secret before adding it. Never paste it into evidence, chat or source control. The diagnostic skips the denied public CSV.
- Archived speed test counts and the wider probe rectangle are context. The private local command `python3 -m scripts.county_internet_context --input counts.json --output summary.json` accepts only the documented aggregate shape in that module. Keep private observations outside the repository.

## Repeat the checks

Run from the diagnostic checkout with Python 3.12. The workflow supplies the optional scientific environment for the raster test and a separate browser environment for phone sizes and public utility counts.

```sh
python3 -m unittest discover -s tests -p 'test_sentinel_review.py'
python3 -m unittest discover -s tests -p 'test_resilience_index.py'
python3 scripts/resilience_index.py --output-dir research/resilience/v0.1.0
python3 scripts/sentinel_review.py --evidence-dir /path/to/verified-archive --output /tmp/new-review.json
```

Use a new output file. Supply an optional `--prior-dir` only after verifying its provenance. Replays beyond six hours correctly mark aging observations unknown. `sentinel-review.json` independently recomputes the seven local report summaries and compares them with the source review. Checking a second summary of the same material creates no new witness.

## Cite a record

The [research preview](../research/resilience/v0.1.0/index.json) contains reviewed historical cases only. Use the case ID, revision, edition, supporting public link and immutable Git commit. The [OpenAPI document](../research/resilience/v0.1.0/openapi.json) describes static reads. Additional cases and corrections require review and a new edition. The headline counts are a selected sample. No incident rates, current vulnerabilities or nationwide risk scores are inferred. The artifact contains no private pilot material or local detector inputs.
