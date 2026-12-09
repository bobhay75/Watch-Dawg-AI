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
