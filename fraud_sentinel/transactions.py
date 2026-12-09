"""One-shot, bounded USAspending transaction history cross-check.

Transaction obligations are accounting actions, NOT confirmed cash payments.
No allegation or reward eligibility is produced from these records.
"""
from __future__ import annotations
import argparse
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import Request, urlopen
from .usaspending import collect as collect_awards

URL = "https://api.usaspending.gov/api/v2/transactions/"
MAX_BYTES = 1_000_000

def history_body(award_id, limit=20):
    if not isinstance(award_id, str) or not (1 <= len(award_id) <= 200):
        raise ValueError("invalid natural award identifier")
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 100:
        raise ValueError("invalid history limit")
    return {"award_id": award_id, "page": 1, "limit": limit,
            "sort": "action_date", "order": "desc"}

def fetch_history(body, *, opener=urlopen):
    req = Request(URL, json.dumps(body).encode(), {
        "Accept": "application/json", "Content-Type": "application/json",
        "User-Agent": "Watch-Dawg-Fraud-Sentinel/0.2"}, method="POST")
    with opener(req, timeout=20) as response:
        if response.geturl() != URL:
            raise ValueError("unexpected redirect")
        raw = response.read(MAX_BYTES+1)
    if len(raw) > MAX_BYTES:
        raise ValueError("response exceeds safety limit")
    return json.loads(raw)

def normalize_history(payload, award_id, limit):
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        raise ValueError("unknown transaction response")
    page = payload.get("page_metadata")
    if not isinstance(page, dict) or not isinstance(page.get("hasNext"), bool):
        raise ValueError("missing pagination metadata")
    if len(payload["results"]) > limit:
        raise ValueError("unexpected transaction count")
    records, seen, repeated_ids = [], set(), []
    for row in payload["results"]:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not row["id"]:
            raise ValueError("missing transaction identifier")
        identifier = row["id"]
        if identifier in seen:
            repeated_ids.append(identifier)
        seen.add(identifier)
        amount = row.get("federal_action_obligation")
        if amount is not None:
            try:
                parsed = Decimal(str(amount))
            except (InvalidOperation, ValueError, TypeError) as exc:
                raise ValueError("invalid obligation") from exc
            if not parsed.is_finite():
                raise ValueError("non-finite obligation")
        records.append({
            "transaction_id": identifier,
            "action_date": row.get("action_date"),
            "modification_number": row.get("modification_number"),
            "action_type": row.get("action_type_description"),
            "federal_action_obligation": amount,
            "sha256": sha256(json.dumps(row,sort_keys=True,separators=(",",":"),default=str).encode()).hexdigest()
        })
    return {"award_id": award_id, "transactions":records,
            "has_more": page["hasNext"],
            "repeated_transaction_ids": sorted(set(repeated_ids)),
            "response_sha256": sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest(),
            "note": "Obligation adjustments and amendments are not necessarily payments or fraud."}

def collect(start, end, *, limit_awards=5, limit_transactions=20,
            awards_fetcher=collect_awards, history_fetcher=fetch_history):
    awards = awards_fetcher(start, end, limit=limit_awards)
    if not isinstance(awards, dict) or not isinstance(awards.get("awards"), list):
        raise ValueError("invalid award source")
    histories, failures = [], {}
    for award in awards["awards"]:
        award_id = award["generated_internal_id"]
        try:
            body = history_body(award_id, limit_transactions)
            histories.append(normalize_history(history_fetcher(body), award_id, limit_transactions))
        except (ValueError, OSError, TypeError, KeyError, json.JSONDecodeError) as exc:
            failures[award_id] = f"{type(exc).__name__}: {exc}"
    review = [
        {"award_id": h["award_id"], "type": "possible_duplicate_source_row",
         "transaction_ids": h["repeated_transaction_ids"],
         "interpretation": "Check source pagination and data quality; not evidence of duplicate payment."}
        for h in histories if h["repeated_transaction_ids"]
    ]
    return {
        "schema": "fraud-sentinel-award-transaction-review-v1",
        "status": "incomplete" if failures else "collected_unverified",
        "award_count": len(awards["awards"]),
        "transaction_count": sum(len(h["transactions"]) for h in histories),
        "source": URL,
        "awards_response_sha256": awards["raw_response_sha256"],
        "award_histories": histories,
        "errors": failures,
        "data_quality_review": review,
        "reward_eligibility": "not_established",
        "possible_fraud": "not_determined",
        "automatic_submissions": False,
        "limitations": ["Transactions represent obligation actions, not confirmed payments.",
                        "Only first page per award is requested; has_more signals incomplete history.",
                        "No allegation or whistleblower reward is inferred from this sample."],
    }

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--start",required=True)
    p.add_argument("--end",required=True)
    p.add_argument("--awards",type=int,default=5)
    p.add_argument("--transactions",type=int,default=20)
    p.add_argument("--output",type=Path)
    a=p.parse_args()
    report=json.dumps(collect(a.start,a.end,limit_awards=a.awards,
              limit_transactions=a.transactions),indent=2)+"\n"
    if a.output:
        a.output.write_text(report,encoding="utf-8")
    else:
        print(report,end="")

if __name__=="__main__":
    main()
