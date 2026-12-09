"""Fraud Sentinel: offline, evidence-first, reward-aware case screening.

This module does not determine legal eligibility, accuse individuals, or submit tips.
Rules are *triage questions*, not a substitute for current program regulations.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import json

PROGRAMS = {
    "DOJ_WHIP": {
        "name": "DOJ Fraud Whistleblower Incentive Program",
        "official_url": "https://www.justice.gov/",
        "gate_questions": [
            "Does the alleged misconduct fall within the currently published WHIP covered categories?",
            "Is the information original and truthful, and not merely a republished allegation?",
            "Are there disqualifications, reporting deadlines, prior disclosures, or participation restrictions?",
            "Could information lead to the qualifying prosecutorial outcome specified by current rules?",
        ],
    },
    "FALSE_CLAIMS_ACT": {
        "name": "False Claims Act / qui tam",
        "official_url": "https://www.justice.gov/civil/false-claims-act",
        "gate_questions": [
            "Is there a materially false claim for federal money or property?",
            "Is there evidence connecting the claim to the alleged falsehood and required knowledge?",
            "Has the allegation already been publicly disclosed, litigated, or reported?",
            "Would counsel need to evaluate sealing, first-to-file, public-disclosure and anti-retaliation rules before any contact?",
        ],
    },
    "DOJ_CORPORATE": {
        "name": "DOJ Corporate Whistleblower Awards Pilot",
        "official_url": "https://www.justice.gov/criminal/criminal-division-corporate-whistleblower-awards-pilot-program",
        "gate_questions": [
            "Is this misconduct within a currently covered corporate crime category?",
            "Does the information meet originality, voluntariness and any role-based requirements?",
            "Does the action meet the program's forfeiture and other payment conditions?",
            "Is the information already known to authorities or derived entirely from public allegations?",
        ],
    },
}


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def money(value):
    try:
        d = Decimal(str(value))
    except (InvalidOperation, TypeError, ValueError):
        raise ValueError("invalid payment amount")
    if not d.is_finite() or d < 0 or d > Decimal("1000000000000"):
        raise ValueError("payment amount out of range")
    return d.quantize(Decimal(".01"))


def case_review(case):
    if not isinstance(case, dict):
        raise ValueError("case must be an object")
    required = ("case_id", "summary", "federal_nexus", "records", "independent_analysis")
    if any(k not in case for k in required):
        raise ValueError("missing required case fields")
    if not all(isinstance(case[k], str) and 0 < len(case[k].strip()) <= 2000
               for k in ("case_id", "summary")):
        raise ValueError("case metadata invalid")
    if case["federal_nexus"] not in ("yes", "no", "unknown"):
        raise ValueError("federal_nexus must be yes, no or unknown")
    if not isinstance(case["independent_analysis"], bool):
        raise ValueError("independent_analysis must be boolean")
    records = case["records"]
    if not isinstance(records, list) or len(records) > 500:
        raise ValueError("invalid records")
    receipts = []
    paid = {}
    discrepancies = []
    for r in records:
        if not isinstance(r, dict):
            raise ValueError("record must be object")
        if any(not isinstance(r.get(key), str) or not r[key].strip()
               for key in ("record_id", "source_url", "document_date", "kind")):
            raise ValueError("incomplete record")
        if not r["source_url"].startswith("https://"):
            raise ValueError("evidence source must use HTTPS")
        try:
            datetime.fromisoformat(r["document_date"])
        except ValueError as exc:
            raise ValueError("invalid document date") from exc
        digest = hashlib.sha256(canonical(r).encode("utf-8")).hexdigest()
        receipts.append({"record_id": r["record_id"], "sha256": digest,
                         "source_url": r["source_url"]})
        if r["kind"] == "payment":
            if not isinstance(r.get("recipient"), str) or not isinstance(r.get("invoice_id"), str):
                raise ValueError("payment needs recipient and invoice")
            amount = money(r.get("amount"))
            key = (r["recipient"].strip().casefold(), r["invoice_id"].strip().casefold(), amount)
            paid.setdefault(key, []).append(r["record_id"])
    for (recipient, invoice, amount), ids in sorted(paid.items()):
        if len(ids) > 1:
            discrepancies.append({
                "type": "potential_duplicate_payment",
                "record_ids": ids,
                "amount_each_usd": str(amount),
                "extra_payments_amount_usd": str(amount * (len(ids) - 1)),
                "explanation": "Matching payee, invoice and amount; may reflect legitimate corrections or split accounting.",
                "verification_needed": [
                    "Verify payments actually settled and were not reversals or corrected entries.",
                    "Compare invoices, purchase orders, deliverables and accounting ledger.",
                    "Determine whether federal funds and a false claim were involved.",
                ],
            })
    evidence_state = "review" if discrepancies else "insufficient_evidence"
    programs = []
    for code, program in PROGRAMS.items():
        programs.append({
            "program_id": code, "name": program["name"],
            "official_url": program["official_url"],
            "status": "potentially_relevant_review_required"
                      if discrepancies and case["federal_nexus"] == "yes"
                      else "eligibility_not_established",
            "gate_questions": program["gate_questions"],
            "originality_not_verified": True,
            "reward_not_guaranteed": True,
        })
    return {
        "schema": "watch-dawg-fraud-sentinel-v1",
        "case_id": case["case_id"],
        "summary": case["summary"],
        "evidence_status": evidence_state,
        "federal_nexus": case["federal_nexus"],
        "independent_analysis_asserted": case["independent_analysis"],
        "receipts": receipts,
        "potential_irregularities": discrepancies,
        "program_screen": programs,
        "missing_evidence": [
            "Primary source authentication and record completeness",
            "Independent payment confirmation, including reversals and refunds",
            "Legitimate alternative explanations and underlying contract terms",
            "Current program eligibility, originality and legal submission requirements",
        ],
        "recommendation": "Human investigation and legal eligibility review only. Do not accuse or submit automatically.",
        "automatic_submissions": False,
    }


def main():
    import argparse
    from pathlib import Path
    p = argparse.ArgumentParser(description="Screen a local fraud lead without submitting it")
    p.add_argument("case_json", type=Path)
    p.add_argument("--output", type=Path)
    a = p.parse_args()
    data = json.loads(a.case_json.read_text(encoding="utf-8"))
    rendered = json.dumps(case_review(data), indent=2, ensure_ascii=False) + "\n"
    if a.output:
        a.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
