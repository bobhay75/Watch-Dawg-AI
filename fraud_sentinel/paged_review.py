"""Bounded multi-page federal award-history investigation.

Public USAspending transaction actions represent obligations, not bank disbursements.
Produces human review of source consistency only; never allegations or reward claims.
"""
from __future__ import annotations
import argparse
from datetime import date, timedelta
from hashlib import sha256
import json
from pathlib import Path
from .transactions import history_body, fetch_history, normalize_history
from .usaspending import collect as collect_awards

def investigate(start, end, *, award_limit=3, page_size=20, max_pages=5,
                award_fetcher=collect_awards, transaction_fetcher=fetch_history):
    if not isinstance(max_pages, int) or isinstance(max_pages, bool) or not 1 <= max_pages <= 10:
        raise ValueError("max_pages must be 1..10")
    if not isinstance(award_limit, int) or isinstance(award_limit, bool) or not 1 <= award_limit <= 10:
        raise ValueError("award_limit must be 1..10")
    awards = award_fetcher(start, end, limit=award_limit)
    if not isinstance(awards, dict) or not isinstance(awards.get("awards"), list):
        raise ValueError("invalid award response")
    cases, failures = [], {}
    for award in awards["awards"]:
        aid = award["generated_internal_id"]
        if not isinstance(aid, str):
            raise ValueError("invalid award identifier")
        unique, page_hashes, duplicate_ids = {}, [], set()
        complete, page_count = False, 0
        for page in range(1, max_pages + 1):
            try:
                body = history_body(aid, page_size)
                body["page"] = page
                raw = transaction_fetcher(body)
                normalized = normalize_history(raw, aid, page_size)
                digest = normalized["response_sha256"]
                if digest in page_hashes:
                    raise ValueError("repeated response across pages; pagination unreliable")
                page_hashes.append(digest)
                page_count += 1
                duplicate_ids.update(normalized["repeated_transaction_ids"])
                for item in normalized["transactions"]:
                    ident = item["transaction_id"]
                    if ident in unique:
                        if unique[ident]["sha256"] != item["sha256"]:
                            raise ValueError("same transaction ID has conflicting content")
                        duplicate_ids.add(ident)
                    unique[ident] = item
                if not normalized["has_more"]:
                    complete = True
                    break
                if not normalized["transactions"]:
                    raise ValueError("empty page with hasNext true")
            except (ValueError, TypeError, KeyError, OSError, json.JSONDecodeError) as exc:
                failures[aid] = f"{type(exc).__name__}: {exc}"
                break
        issues = []
        if duplicate_ids:
            issues.append({
                "type": "repeated_transaction_identifier",
                "transaction_ids": sorted(duplicate_ids),
                "interpretation": "Potential overlapping source rows or API pagination artifact; not duplicate payment evidence.",
            })
        cases.append({
            "case_id": "FS-AWARD-" + sha256(aid.encode()).hexdigest()[:16],
            "award_id": aid,
            "award_source_url": award["source_url"],
            "agency": award.get("agency"),
            "recipient": award.get("recipient"),
            "pages_read": page_count,
            "history_complete": complete,
            "transactions_examined": len(unique),
            "page_response_sha256": page_hashes,
            "source_quality_issues": issues,
            "review_state": "manual_source_review" if issues else "no_source_anomaly_detected",
            "reward_alignment": {
                "status": "not_established",
                "next_steps": [
                    "Verify potential false claim and federal funds with original records.",
                    "Establish originality and check disclosures, deadlines and program-specific eligibility.",
                    "Request qualified legal review before any report or filing.",
                ],
            },
            "data_type": "federal_obligation_action_not_payment",
        })
    incomplete = bool(failures) or any(not c["history_complete"] for c in cases)
    return {
        "schema": "fraud-sentinel-paged-review-v1",
        "status": "incomplete" if incomplete else "collected_unverified",
        "source": "https://api.usaspending.gov/api/v2/transactions/",
        "award_search_sha256": awards["raw_response_sha256"],
        "award_sample_has_more": awards.get("has_more"),
        "review_cases": cases,
        "failures": failures,
        "automatic_submission": False,
        "allegations": [],
        "limitations": [
            "Cases are indexing and source-quality reviews, not findings of fraud.",
            "USAspending transactions do not prove actual disbursement.",
            "Reward eligibility requires original evidence and current legal criteria.",
            "Award sampling and pagination are bounded; all records cannot be presumed covered.",
        ],
    }

def main():
    p = argparse.ArgumentParser(description="Review federal award transaction histories")
    today = date.today()
    p.add_argument("--start", default=(today-timedelta(days=45)).isoformat())
    p.add_argument("--end", default=today.isoformat())
    p.add_argument("--awards", type=int, default=3)
    p.add_argument("--page-size", type=int, default=20)
    p.add_argument("--max-pages", type=int, default=5)
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    result = investigate(a.start, a.end, award_limit=a.awards,
                         page_size=a.page_size, max_pages=a.max_pages)
    s = json.dumps(result, indent=2, ensure_ascii=False)+"\n"
    if a.output:
        a.output.write_text(s, encoding="utf-8")
    else:
        print(s, end="")

if __name__ == "__main__":
    main()
