"""Targeted public-record reconciliation for an identifier repeated across pages.

No claims of payment, fraud, motive, or whistleblower eligibility. Exact source
response fingerprints and page provenance are preserved for human review.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path

from .transactions import fetch_history, history_body, normalize_history

AWARD_ID = "CONT_AWD_DEAC0500OR22725_8900_-NONE-_-NONE-"
TARGET_ID = "CONT_TX_8900_-NONE-_DEAC0500OR22725_1396_-NONE-_0"


def reconcile(award_id=AWARD_ID, target_id=TARGET_ID, *, page_size=10, max_pages=5,
              fetcher=fetch_history):
    if not isinstance(target_id, str) or not (1 <= len(target_id) <= 250):
        raise ValueError("invalid target identifier")
    if not isinstance(max_pages, int) or isinstance(max_pages, bool) or not 1 <= max_pages <= 10:
        raise ValueError("max_pages must be between 1 and 10")
    appearances = defaultdict(list)
    seen_pages = set()
    pages = []
    complete = False
    for page in range(1, max_pages + 1):
        body = history_body(award_id, page_size)
        body["page"] = page
        response = fetcher(body)
        normalized = normalize_history(response, award_id, page_size)
        receipt = normalized["response_sha256"]
        if receipt in seen_pages:
            raise ValueError("identical response repeated on different pages")
        seen_pages.add(receipt)
        pages.append({"page": page, "sha256": receipt,
                      "record_count": len(normalized["transactions"]),
                      "has_more": normalized["has_more"]})
        for rec in normalized["transactions"]:
            appearances[rec["transaction_id"]].append({
                "page": page, "sha256": rec["sha256"],
                "action_date": rec["action_date"],
                "modification_number": rec["modification_number"],
                "obligation_action": rec["federal_action_obligation"],
            })
        if not normalized["has_more"]:
            complete = True
            break
        if not normalized["transactions"]:
            raise ValueError("empty page while more records indicated")
    target = appearances.get(target_id, [])
    hashes = {rec["sha256"] for rec in target}
    if len(target) == 0:
        status = "not_observed_in_bounded_sample"
    elif len(target) == 1:
        status = "observed_once_in_bounded_sample"
    elif len(hashes) == 1:
        status = "identical_transaction_reappeared"
    else:
        status = "conflicting_versions_or_mutable_source"
    return {
        "schema": "fraud-sentinel-source-reconciliation-v1",
        "award_id": award_id,
        "target_transaction_id": target_id,
        "status": status,
        "target_appearances": target,
        "unique_target_content_hashes": len(hashes),
        "pages": pages,
        "history_complete": complete,
        "source": "https://api.usaspending.gov/api/v2/transactions/",
        "assessment": ("Repeated API rows do not prove duplicate payment, fraud, or a false claim. "
                       "Source changes, date-tie sorting and pagination overlap must be excluded."),
        "reward_eligibility": "not_established",
        "automatic_submissions": False,
    }


def main():
    p = argparse.ArgumentParser(description="Reconcile one repeated public transaction ID")
    p.add_argument("--pages", type=int, default=5)
    p.add_argument("--size", type=int, default=10)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    result = json.dumps(reconcile(page_size=args.size, max_pages=args.pages),
                        sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
