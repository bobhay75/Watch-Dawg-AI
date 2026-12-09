"""Read-only USAspending award import for Fraud Sentinel.

Award obligations are NOT invoices, settled payments, or evidence of fraud.
This bounded public-source sampler captures provenance and asks for human review.
"""
from __future__ import annotations
import argparse
from datetime import date, timedelta
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import Request, urlopen

URL = "https://api.usaspending.gov/api/v2/search/spending_by_award/"
FIELDS = ["Award ID", "Recipient Name", "Award Amount", "Awarding Agency",
          "Description", "generated_internal_id", "Last Modified Date"]
CODES = ["A", "B", "C", "D"]
MAX_BYTES = 1_000_000

def query_body(start, end, limit=10):
    if not (1 <= limit <= 25):
        raise ValueError("limit must be 1..25")
    if date.fromisoformat(end) < date.fromisoformat(start):
        raise ValueError("invalid period")
    return {"filters": {"award_type_codes": CODES,
                        "time_period": [{"start_date": start, "end_date": end}]},
            "fields": FIELDS, "limit": limit, "page": 1, "sort": "Award Amount",
            "order": "desc"}

def fetch(body, opener=urlopen):
    encoded = json.dumps(body).encode()
    request = Request(URL, encoded, {"Accept": "application/json",
                 "Content-Type": "application/json",
                 "User-Agent": "Watch-Dawg-Fraud-Sentinel/0.1"}, method="POST")
    with opener(request, timeout=20) as response:
        if response.geturl() != URL:
            raise ValueError("unexpected API redirect")
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("response too large")
    return json.loads(raw)

def normalize(payload, *, body):
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("unknown USAspending response schema")
    if not isinstance(payload.get("page_metadata"), dict):
        raise ValueError("pagination metadata missing")
    rows = payload["results"]
    if len(rows) > body["limit"]:
        raise ValueError("unexpected response size")
    awards = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("award record must be object")
        award_id = row.get("Award ID")
        if not isinstance(award_id, str) or not award_id:
            raise ValueError("award identifier missing")
        identifier = str(row.get("generated_internal_id") or award_id)
        receipt = sha256(json.dumps(row, sort_keys=True, default=str,
                          separators=(",", ":")).encode()).hexdigest()
        awards.append({
            "award_id": award_id,
            "generated_internal_id": identifier,
            "recipient": row.get("Recipient Name"),
            "reported_award_amount": row.get("Award Amount"),
            "agency": row.get("Awarding Agency"),
            "description": row.get("Description"),
            "last_modified": row.get("Last Modified Date"),
            "source_url": "https://www.usaspending.gov/award/" + identifier,
            "raw_row_sha256": receipt,
            "classification": "public_award_record_not_a_payment",
        })
    return {"schema": "fraud-sentinel-usaspending-awards-v1",
            "origin": URL, "query": body,
            "raw_response_sha256": sha256(json.dumps(payload, sort_keys=True,
                separators=(",", ":")).encode()).hexdigest(),
            "awards": awards,
            "has_more": payload["page_metadata"].get("hasNext"),
            "review_note": "Award amounts are obligations, not invoice payments. No fraud or reward eligibility inferred.",
            "automatic_submissions": False}

def collect(start, end, *, limit=10, fetcher=fetch):
    body = query_body(start, end, limit=limit)
    return normalize(fetcher(body), body=body)

def main():
    p = argparse.ArgumentParser()
    today = date.today()
    p.add_argument("--start", default=(today - timedelta(days=30)).isoformat())
    p.add_argument("--end", default=today.isoformat())
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--output", type=Path)
    args=p.parse_args()
    out=json.dumps(collect(args.start, args.end, limit=args.limit),
                   indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(out, encoding="utf-8")
    else:
        print(out, end="")

if __name__ == "__main__":
    main()
