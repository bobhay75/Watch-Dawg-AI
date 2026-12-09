# Fraud Sentinel — reward-aligned evidence triage

Separate from Deep Sentinel and KEY-9. Offline-first, no external data access, no filings,
no accusations, and no promises of a reward. For each case it preserves SHA-256
fingerprints of input records, detects exact duplicate payment candidates,
asks what other explanations may exist, and displays reward-program **screening questions**.
A public expenditure anomaly is not a false claim and does not establish legal eligibility.

## Demo (fictional data only)
```sh
python -m fraud_sentinel.core fraud_sentinel/examples/fictional-duplicate.json \
  --output /tmp/fraud-review.json
python -m unittest discover -s tests -p 'test_fraud_sentinel.py' -v
```
Open `/tmp/fraud-review.json` and inspect `potential_irregularities` and `program_screen`.
The sample includes a *fictional* duplicate-looking $14,500 payment. The engine does not
assert it was fraud, nor that it involves federal funds.

## Reward gate
The engine considers three **possible** pathways: DOJ WHIP, False Claims Act/qui tam,
and DOJ Corporate Whistleblower Awards. These are separate programs with different
covered conduct, originality and outcome rules; the system cannot determine eligibility.
Validate current eligibility and submission procedure directly from the program's
official rules before any action, ideally with qualified whistleblower counsel.
The model does not calculate speculative reward amounts.

## Planned next steps
- Authorized USAspending / SAM.gov / official inspector-general source import, with
  real field-schema checks, pagination, terms compliance and entity resolution.
- Match obligations, payments, invoices, amendments, reversals and deliverables rather
  than treating one record's repetition as proof of a duplicate.
- Signed source snapshots and tamper-evident evidence ledger.
- Immutable reviewer decisions and an exportable case file.
- Separate eligibility checklists for each program maintained against official rules.
- Private encrypted case storage and explicit human approval for any disclosure.

Do not share confidential, privileged or personal third-party records without authority.

## Verified live federal award feed (read-only MVP)

```bash
python -m fraud_sentinel.usaspending --start 2026-10-01 --end 2026-11-30 --limit 5 --output /tmp/awards.json
python -m unittest discover -s tests -p 'test_fraud_usaspending.py' -v
```

The importer sends a single bounded POST to the official
[USAspending Spending by Award API](https://api.usaspending.gov/api/v2/search/spending_by_award/).
The contract award search retrieves no more than 25 items per request; the
example fetches five. Result entries include award IDs, recipient, agency,
amount, modification date, official source link and SHA-256 content fingerprints.
The report explicitly identifies awards as **not settled payments** and does
not generate fraud accusations, eligibility findings, or submissions.
A `has_more` flag is included; additional pages are not automatically scraped.

GitHub live acceptance run:
https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/48195728599

**Limitations:** This first live test samples only five contract award records
from the selected interval. Award amounts are not evidence of duplicate invoices
or fraud, and public data alone often cannot establish reward eligibility.
Current importer output is not wired to the duplicate-payment detector because
award obligations and settled payments are fundamentally different datasets.
A full case requires authoritative transactions/invoices or investigative records,
source authentication, attribution controls, program-specific legal screening,
private evidence handling, and human authorization before any submission.

## Transaction history cross-check (experimental)

USAspending offers a documented `POST /api/v2/transactions/` endpoint for
transaction history of one award, including obligation changes and modifications.
See https://api.usaspending.gov/docs/endpoints.

Run one bounded review:

```bash
python -m fraud_sentinel.transactions --start 2026-10-01 --end 2026-11-30 \
  --awards 3 --transactions 10 --output /tmp/award-transactions.json
python -m unittest discover -s tests -p test_fraud_transactions.py -v
```

The importer first obtains a small award sample, then queries each award's
history. It preserves record and response SHA-256 hashes, reports incomplete
pagination, and flags repeated transaction IDs **only as a data-quality issue**.

**Critical:** federal action obligations are not actual disbursements, settled
payments or duplicate invoices. An amendment, decrease, or repeated identifier
cannot establish fraud. No award is labeled fraudulent and no reward is claimed.
Do not publish suspected-party accusations or submit findings automatically.

## Multi-page investigation and case queue

```bash
python -m fraud_sentinel.paged_review --start 2026-10-01 --end 2026-11-30 \
  --awards 2 --page-size 10 --max-pages 3 --output /tmp/paged-review.json
python -m unittest discover -s tests -p 'test_fraud_paged_review.py' -v
```

The paged collector follows `page_metadata.hasNext` up to configured limits
(10 pages and 10 awards maximum, 100 transaction actions per page). It reports
whether each history completed, duplicates or contradictory IDs, the number of
pages and distinct actions, source digests and **review-only** case IDs. No
automatic accusations, tip submissions or reward eligibility determinations.

The December 8 live smoke on GitHub checked two awards across six pages,
identified 59 distinct transaction actions and one source-quality review flag,
with zero API failures. Neither award history was complete within the three-page
cap. The report correctly returned `incomplete`, even though the workflow
completed successfully.

- Live acceptance: https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/48196236510
- CI verification: https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/48196222953

This JSON is a **local research queue**, not secured case management or
whistleblower submission. Further work must include authenticated document
collection, secure encrypted case storage, provenance signatures, protected
report drafting, eligibility review against current rules, and a deliberate
human filing decision.
