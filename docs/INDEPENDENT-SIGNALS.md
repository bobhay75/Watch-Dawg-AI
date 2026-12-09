# Independent signal correlation (experimental)

This module implements **offline-first correlation**, not autonomous intelligence collection.
It accepts public/authorized observations already collected and reviewed by a human.
It never probes infrastructure, locates soldiers, attributes intent, or declares a coup.

## Run locally

```bash
python3 -m unittest discover -s tests -p 'test_independent_signals.py' -v
python3 -m sentinel.independent_signals signals.json --output review.json
```

Input is a JSON array of objects like:

```json
[
  {"timestamp":"2026-12-08T18:15:00Z","region":"MO","signal":"power","source_id":"utility-a","source_url":"https://example.org/power","description":"Illustrative outage observation","independent":true},
  {"timestamp":"2026-12-08T18:20:00Z","region":"MO","signal":"communications","source_id":"network-b","source_url":"https://example.org/network","description":"Illustrative internet disruption","independent":true}
]
```

Signal categories: `power`, `communications`, `military_public`, `emergency_action`.
Replace example URLs with genuine source URLs. `independent` is a **human-verified
source-independence assertion**, not a trust judgment calculated by the software.

Two different independent source IDs covering power and communications in the same
explicit region and UTC hour produce a **human review candidate**, not a threat alert.
No evidence of a conspiracy or planned blackout is inferred. Events straddling an
hour boundary may be missed; overlapping sources may be incorrectly treated as
independent if the operator mislabels them. Review the source chain.

Each normalized input record receives a SHA-256 receipt. These are **unsigned**
integrity checks, not provenance authentication or immutable timestamps. Keep source
snapshots and original artifacts separately with appropriate permission.

Next gates before any production monitoring: approved public feed adapters, source
licensing and rate limits, deduplication, signed receipts, historical backtesting,
false-positive measurement, review workflow, and an explicitly authorized scheduler.
No polling, notifications or production deployment are included in this change.

## Public feed ingestion (experimental, one-shot)

The added collector reads documented HTTPS APIs from [Power Out Map](https://poweroutmap.com/api/)
and [IODA at Georgia Tech](https://api.ioda.inetintel.cc.gatech.edu/v2/).
Run:

```bash
python3 -m sentinel.public_feeds --state MO --output /tmp/watch-dawg-public-feeds.json
python3 -m unittest discover -s tests -p 'test_public_feeds.py' -v
```

The collector retrieves a **single** current reading, never schedules background work,
and never sends alerts. Its output includes source URLs, collection timestamp, any
source errors, normalized evidence receipts, correlations and competing hypotheses.
A failed feed is reported as **incomplete**, not zero outages.

The Power Out Map state endpoint is used only when the measurement is recent, at
least 10,000 customers are out, and the share is at least 2%. These are tentative
filter thresholds, not evidence of sabotage. Credit Power Out Map in any public
display, link to the provider, and observe their API rate limits. Power Out Map is
not an official utility outage notice; source coverage may be incomplete.

IODA alert schemas and geographic codes need confirmation against the **live API**
before relying on its normalized output. This adapter deliberately rejects unknown
payloads and country-level alarms rather than infer state-level geography. Both
collectors mark `independent=false` until an operator has verified source independence.
Consequently, this collector intentionally does **not** autonomously issue a
correlated disruption finding.

Cloudflare Radar requires a Radar-read API token, so it is not yet connected.
No API credential should be committed. Real-world ingestion, scheduled polling,
calibrated baselines, geographic normalization, provenance verification and delivery
of notifications remain separate acceptance gates.

Relevant documentation:
- Power Out Map: https://poweroutmap.com/api/
- IODA: https://api.ioda.inetintel.cc.gatech.edu/v2/
- Cloudflare Radar: https://developers.cloudflare.com/radar/get-started/first-request/
