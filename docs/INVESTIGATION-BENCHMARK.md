# Compare Watch-Dawg with a conventional product

Use this offline scorer **after** collecting both systems’ decisions on the same authorized cases. No external systems are queried. Each case represents one distinct incident or one control. Collapse duplicate reports, related observations and repeated exports into one case before assignment. Keep files in restricted storage outside Git. The scorer uses only Python’s standard library.

## 1. Commit to the study

Before labels are visible, the service owner and independent evaluator should record the service, products, exact versions, configurations, data access, time budgets, disposition mapping, sampling method and decision limits. The following `plan.json` is a **synthetic illustration**. Its thresholds have no operational standing.

```json
{
  "service": "Approval to posting reconciliation",
  "baseline_config": "Example control A v1, amount rule, archived setup A",
  "watch_dawg_config": "Example build B, archived setup B",
  "synthetic": true,
  "max_false_per_100": 1,
  "max_miss_rate": {"high": 0.02},
  "max_mean_minutes": 5,
  "min_gain": 0.05,
  "rounds": [
    {"r1a": "paired", "r1b": "paired", "r1c": "paired"},
    {"r2a": "paired", "r2b": "paired", "r2c": "paired", "r2d": "extra_data"}
  ]
}
```

Use opaque IDs. Each round needs fresh held-out cases, including ordinary operations, ambiguous records and incidents at every listed severity. Use lowercase severity names. Assign `extra_data` to supplementary cases where access differs. Their descriptive results stay separate from the decision. Reserve `synthetic: false` for independently verified operational studies.

```sh
python -m investigation.benchmark freeze plan.json
```

Archive the printed SHA-256 in an independently controlled, timestamped record before unblinding. Preserve the plan’s exact bytes. Recomputing a digest after learning the outcomes defeats precommitment.

## 2. Collect results and independent review

Run each system without ground truth. Record `confirmed`, `refuted` or `unresolved` using the predefined mapping, plus analyst minutes including triage and follow-up. Archive raw decisions and evidence. Build `results.json` as an object keyed by the exact case roster. This example produces one row from a preserved Watch-Dawg packet and an illustrative conventional result.

```python
import hashlib
import json
from pathlib import Path

raw = Path("r1a-packet.json").read_bytes()
results = {
    "r1a": {
        "watch_dawg": json.loads(raw)["disposition"],
        "packet_sha256": hashlib.sha256(raw).hexdigest(),
        "watch_dawg_minutes": 3.5,
        "baseline": "refuted",
        "baseline_minutes": 2
    }
}
```

An independent adjudicator should establish the truth from original records without reference to either system’s outputs. Keep `labels.json` separate until decisions are locked. Each value is a planned severity for a verified incident, `benign` for known normal activity or `ambiguous` for inconclusive records.

```json
{"r1a":"high","r1b":"benign","r1c":"ambiguous","r2a":"benign","r2b":"high","r2c":"ambiguous","r2d":"high"}
```

A reviewer must independently replay every Watch-Dawg confirmation and repeat the investigation without essential evidence. In `review.json`, map each confirmed ID to the replayed packet’s original SHA-256 in `reproduced` and to a boolean in `withheld` indicating whether removal prevented confirmation. Record the exact file digests from `sha256sum plan.json results.json labels.json` and the SHA-256 of the separate signed review record. The template below records no assurances. Set each value only after verifying the underlying records.

```json
{
  "inputs_sha256": {"plan":"plan digest", "results":"results digest", "labels":"labels digest"},
  "review_sha256": "replace with the 64 lowercase hex characters of the review digest",
  "reproduced": {},
  "withheld": {},
  "checks": {
    "plan_frozen_before_labels": false,
    "held_out_and_disjoint": false,
    "comparable_access_and_time": false,
    "independent_ground_truth": false,
    "independent_reproduction": false,
    "material_claims_supported": false,
    "authorized": false,
    "access_logs_checked": false,
    "redaction_checked": false,
    "no_unapproved_changes_or_disclosures": false
  }
}
```

## 3. Score and interpret

```sh
python -m investigation.benchmark score plan.json results.json labels.json review.json \
  --plan-sha256 "$PREVIOUSLY_ARCHIVED_DIGEST"
```

The report binds the input files by digest. Exit 2 signals invalid or incomplete inputs, exit 1 means **HOLD** and exit 0 means **REVIEW_REQUIRED**. A favorable result still needs a documented human decision. The scorer checks consistency of submitted evidence references and attestations. It cannot authenticate the reviewer, verify custody or prove case independence, blinding or label accuracy.

For each paired round, gain equals Watch-Dawg’s confirmation rate minus the baseline’s on verified incidents. Both systems earn credit only for confirmed incidents. An unresolved incident counts as a miss. Miss rates are fractions per severity. False alarms are confirmations per 100 benign cases. Ambiguous cases count toward workload and unresolved totals. A Watch-Dawg confirmation on an ambiguous case triggers a hold.

For independent incidents the paired difference is bounded between −1 and 1. A conservative one-sided Hoeffding lower bound subtracts `sqrt(2 × ln(20 × rounds) / incidents)` from gain, floored at −1. The Bonferroni adjustment gives at least 95% simultaneous coverage across the planned paired rounds. Correlated cases invalidate that assumption. Preplan adequate sample sizes and avoid retuning or repeated sampling until success. The lower bound must exceed `min_gain` in **each** of at least two rounds. Other limits apply to observed Watch-Dawg rates and workload. Synthetic runs always hold. Retain failures and archive fresh plans for retests.
