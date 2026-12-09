"""Reward Opportunity Registry — offline eligibility triage, never a payout promise.

Only verified, sponsor-published programs belong in the registry. No scraping,
submissions, vulnerability testing or representation of legal eligibility.
"""
from __future__ import annotations
from datetime import date
from decimal import Decimal, InvalidOperation
import json

PROGRAMS = [
    {"id":"DOJ_WHIP","category":"whistleblower","sponsor":"US Department of Justice",
     "official_url":"https://www.justice.gov/opa/pr/justice-department-announces-innovative-whistleblower-rewards-program-combat-fraud",
     "requirements":["Original truthful actionable tip","Covered fraud category","Qualifying criminal charges","Current rules and exclusions"]},
    {"id":"SEC","category":"whistleblower","sponsor":"US Securities and Exchange Commission",
     "official_url":"https://www.sec.gov/enforcement-litigation/whistleblower-program/whistleblower-frequently-asked-questions",
     "requirements":["Original voluntarily submitted information","Securities law violation","Qualifying SEC enforcement and sanctions","Official submission requirements"]},
    {"id":"CFTC","category":"whistleblower","sponsor":"Commodity Futures Trading Commission",
     "official_url":"https://www.whistleblower.gov/overview/applyforanaward",
     "requirements":["Original voluntary information","Commodity Exchange Act violation","Qualifying enforcement action","Timely official forms"]},
    {"id":"FINCEN","category":"whistleblower","sponsor":"Financial Crimes Enforcement Network",
     "official_url":"https://www.fincen.gov/whistleblower-program",
     "requirements":["Covered BSA or sanctions-related violation","Original voluntary information","Qualifying monetary penalties","Current statutory eligibility"]},
    {"id":"FCA","category":"whistleblower","sponsor":"US Department of Justice",
     "official_url":"https://www.justice.gov/civil/false-claims-act",
     "requirements":["Evidence of false federal claim","Required knowledge and materiality","Disclosure/first-to-file review","Counsel review of filing procedures"]},
    {"id":"FEDERAL_PRIZES","category":"competition","sponsor":"US Government agencies",
     "official_url":"https://www.usa.gov/challenges",
     "requirements":["Specific active challenge","Eligibility of entrant","Official deadline","Compliant original submission"]},
    {"id":"AUTHORIZED_BUG_BOUNTIES","category":"security_bounty","sponsor":"Individual authorized program operators",
     "official_url":"https://www.hackerone.com/terms/disclosure-guidelines",
     "requirements":["Named live program with monetary bounty","Explicit in-scope authorization","Permitted test methods","First valid report and payout terms"]},
]
VALID_CATEGORIES = {p["category"] for p in PROGRAMS} | {"private_reward","recovery"}
STATUSES = {"unverified","research","candidate","ready_for_human_review","ineligible","closed"}

def register(entry):
    """Validate a candidate opportunity. No reward eligibility is inferred."""
    if not isinstance(entry,dict): raise ValueError("entry must be object")
    for key in ("id","title","category","sponsor","official_url","terms_checked_on"):
        if not isinstance(entry.get(key),str) or not entry[key].strip():
            raise ValueError("missing "+key)
    if entry["category"] not in VALID_CATEGORIES: raise ValueError("unsupported category")
    if not entry["official_url"].startswith("https://"): raise ValueError("official HTTPS link required")
    date.fromisoformat(entry["terms_checked_on"])
    if entry.get("status","unverified") not in STATUSES: raise ValueError("invalid status")
    reward = entry.get("reward_usd")
    if reward is not None:
        try: amount = Decimal(str(reward))
        except (InvalidOperation,TypeError,ValueError) as exc: raise ValueError("invalid reward") from exc
        if not amount.is_finite() or amount < 0: raise ValueError("invalid reward")
    return {
        "id":entry["id"],"title":entry["title"],"category":entry["category"],
        "sponsor":entry["sponsor"],"official_url":entry["official_url"],
        "terms_checked_on":entry["terms_checked_on"],
        "status":entry.get("status","unverified"),
        "reward_usd":reward,
        "deadline":entry.get("deadline"),
        "qualifications":entry.get("qualifications",[]),
        "eligibility_evidence":entry.get("eligibility_evidence",[]),
        "missing_requirements":entry.get("missing_requirements",[]),
        "human_approval_required":True,
        "award_guaranteed":False,
        "automatic_submissions":False,
    }

def screen(entry):
    e = register(entry)
    evidence=e["eligibility_evidence"]
    requirements=e["qualifications"]
    if not isinstance(evidence,list) or not isinstance(requirements,list) or not all(isinstance(x,str) for x in evidence+requirements):
        raise ValueError("invalid evidence or requirements")
    if e["status"]=="ineligible":
        classification="do_not_pursue"
    elif not requirements or not evidence or e["missing_requirements"]:
        classification="research_required"
    else:
        classification="human_eligibility_review"
    return {**e,"classification":classification,
            "explanation":"Published terms and independent eligibility verification are necessary; evidence alone never guarantees payment."}

def main():
    import argparse
    from pathlib import Path
    p=argparse.ArgumentParser()
    p.add_argument("--catalog",action="store_true")
    p.add_argument("--candidate",type=Path)
    args=p.parse_args()
    if args.candidate:
        result=screen(json.loads(args.candidate.read_text(encoding="utf-8")))
    else:
        result={"programs":PROGRAMS,"note":"Program families, not currently open, individually verified payable offers."}
    print(json.dumps(result,indent=2))

if __name__=="__main__":main()
