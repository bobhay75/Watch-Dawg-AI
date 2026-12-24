"""Defensive rehearsal and public notice review. No contact with monitored systems."""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zoneinfo import ZoneInfo

CATALOG = Path(__file__).resolve().parents[1] / "evidence" / "defense_cases.json"
SOURCE = "https://data.wa.gov/resource/sb4j-ca4h.json"
PUBLISHER = "https://data.wa.gov/d/sb4j-ca4h"
OFFICIAL = {"www.gao.gov", "www.hsgac.senate.gov", "www.finance.senate.gov", "www.sec.gov",
            "about.ascension.org", "www.portseattle.org", "docs.fcc.gov"}
DRILLS = {
    "mfa_gap": ("access", "Reconcile every in-scope access path against a current MFA enforcement report. Flag exceptions."),
    "ransomware": ("restore", "Restore a sample from an isolated backup. Verify integrity and elapsed time against the recovery target."),
    "service_interruption": ("continuity", "Exercise a manual fallback and reconcile records after service returns."),
    "data_acquisition": ("exposure", "Test the data-access audit trail. Track disclosure review independently of service restoration."),
    "configuration_error": ("change", "Rehearse rollback on a test system and verify service after the change."),
}
NOTICE_DRILLS = {"Ransomware": "restore", "Phishing": "access", "Malware": "restore"}
CHECKS = {"restore": ("isolated_copy", "restore_verified", "within_target"),
          "continuity": ("offline_exercised", "reconciled"),
          "exposure": ("audit_trail_verified", "exposure_reviewed"),
          "change": ("rollback_exercised", "service_verified")}
SCHEMA = "watch-dawg-defensive-learning/v1"
SECTORS = ("Health", "Government", "Finance")
WINDOW = 90


def assess(control, record, today):
    """Evaluate only supplied, dated drill evidence. No live control claims."""
    if not isinstance(record, dict):
        return "unknown"
    try:
        age = (today - date.fromisoformat(record["checked_on"])).days
    except (TypeError, KeyError, ValueError):
        return "unknown"
    if not 0 <= age <= 30:
        return "unknown"
    if control == "access":
        total, enforced = record.get("inventory"), record.get("enforced")
        if (type(total) is not int or type(enforced) is not int or total <= 0
                or not 0 <= enforced <= total or record.get("inventory_complete") is not True):
            return "unknown"
        return "pass" if enforced == total else "gap"
    values = [record.get(k) for k in CHECKS[control]]
    if any(v is False for v in values):
        return "gap"
    return "pass" if all(v is True for v in values) else "unknown"


def lessons(cases, today, evidence=None):
    if not isinstance(cases, list) or not cases:
        raise ValueError("empty or invalid case ledger")
    if evidence is not None and (not isinstance(evidence, dict) or not set(evidence) <= {"access", *CHECKS}):
        raise ValueError("invalid drill evidence")
    seen, sources = {}, {}
    for row in cases:
        case = row["id"]
        if case in seen:
            if row != seen[case]:
                raise ValueError("conflicting revisions require review")
            continue
        if (not re.fullmatch(r"US-[A-Z]+-\d{8}", case)
                or row["date_kind"] not in {"identified", "disclosed", "disruption"}
                or date.fromisoformat(row["date"]) > today or not row["summary"].strip()
                or not row["sector"].strip() or row["cause"] not in {"cyber", "non_cyber", "unknown"}
                or not isinstance(row["sources"], list) or not isinstance(row["observations"], list)
                or not row["sources"] or not row["observations"]
                or not set(row["observations"]) <= DRILLS.keys()):
            raise ValueError("invalid reviewed incident")
        for source in row["sources"]:
            u = urlsplit(source)
            if u.scheme != "https" or u.netloc not in OFFICIAL or not u.path.strip("/"):
                raise ValueError("unapproved citation")
            canonical = (u.netloc, u.path.rstrip("/"))
            if sources.setdefault(canonical, case) != case:
                raise ValueError("possible duplicate event requires review")
        if row["cause"] != "cyber" and set(row["observations"]) & {"mfa_gap", "ransomware", "data_acquisition"}:
            raise ValueError("unconfirmed classification")
        seen[case] = row
    counts = Counter(r["cause"] for r in seen.values())
    drills = []
    for tag, (control, action) in DRILLS.items():
        group = "non_cyber" if tag == "configuration_error" else "cyber"
        matches = [r for r in seen.values() if r["cause"] == group and tag in r["observations"]]
        if not matches:
            continue
        drills.append({"observed": tag, "case_group": group, "cases": sorted(r["id"] for r in matches),
                       "sectors": sorted(set(r["sector"] for r in matches)), "repeated": len(matches) >= 2,
                       "control": control, "recommended_drill": action,
                       "supplied_evidence": assess(control, (evidence or {}).get(control), today)})
    return {"unique_cases_by_class": dict(counts), "drills": drills,
            "limits": "Curated historical reports. Themes overlap. No inference about national frequency, attribution, or installed controls."}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("unexpected redirect")


def query(today):
    start = today - timedelta(days=2 * WINDOW)
    args = {"$select": "id,datesubmitted,databreachcause,cyberattacktype,industrytype",
            "$where": f"datesubmitted >= '{start}T00:00:00' AND datesubmitted < '{today}T00:00:00'",
            "$order": "datesubmitted,id", "$limit": 1001}
    return SOURCE + "?" + urlencode(args)


def read_feed(url):
    req = Request(url, headers={"Accept":"application/json","User-Agent":"Watch-Dawg public notice statistics/1"})
    with build_opener(NoRedirect).open(req, timeout=15) as r:
        if r.status != 200 or r.headers.get_content_type() != "application/json" or r.geturl() != url:
            raise ValueError("invalid notice response")
        raw = r.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("oversize notice response")
    return raw


def summarize_notices(rows, today):
    if not isinstance(rows, list) or not 0 < len(rows) <= 1000:
        raise ValueError("empty or truncated notification window")
    unique = {}
    for row in rows:
        if not isinstance(row, dict) or not re.fullmatch(r"[0-9]{1,20}", str(row.get("id", ""))):
            raise ValueError("invalid notification ID")
        d = datetime.fromisoformat(row["datesubmitted"]).date()
        if not today - timedelta(days=2*WINDOW) <= d < today:
            raise ValueError("date outside complete reporting days")
        sector, cause = row["industrytype"], row["databreachcause"]
        if not isinstance(sector, str) or not isinstance(cause, str) or not sector or not cause:
            raise ValueError("missing classification")
        method = row.get("cyberattacktype")
        if method not in {"Malware","Ransomware","Phishing","Other","Skimmers"}:
            method = "Unclassified"
        item = (d, sector, cause, method)
        if unique.setdefault(str(row["id"]), item) != item:
            raise ValueError("conflicting notification ID")
    latest = max(v[0] for v in unique.values())
    windows = []
    for offset in (0, WINDOW):
        end = today - timedelta(days=offset)
        start = end - timedelta(days=WINDOW)
        subset = [v for v in unique.values() if start <= v[0] < end and v[1] in SECTORS]
        types = Counter(v[3] for v in subset if v[2] == "Cyberattack")
        windows.append({"from": str(start), "through": str(end - timedelta(days=1)),
                        "total_notices": len(subset), "cyber_notices": sum(types.values()), "types": dict(types)})
    recent, prior = windows
    in_scope = max((v[0] for v in unique.values() if v[1] in SECTORS), default=None)
    eligible = (in_scope is not None and (today-in_scope).days <= 30
                and min(w["cyber_notices"] for w in windows) >= 5)
    # Queue drills for review only. Never treat filings as independent attacks or observed outages.
    prompts = []
    if eligible:
        for method, control in NOTICE_DRILLS.items():
            a,b = (w["types"].get(method,0) for w in windows)
            if a >= 3 and a >= b + 2 and a * prior["cyber_notices"] > b * recent["cyber_notices"]:
                prompts.append({"notice_category": method, "recent": a, "previous": b, "review_drill": control})
    return {"status": "observed" if eligible else "stale_or_sparse", "latest_submission_all_sectors":str(latest),
            "latest_in_scope": str(in_scope) if in_scope else None,
            "sectors":list(SECTORS), "windows":windows, "review_queue":prompts,
            "limits":"WA AG filings affecting Washington residents, by submission date. Shared breaches may produce many notices. Reporting lags and corrections apply. No national or Missouri attack counts."}


def comparable_prior(prior, now):
    """Reject incompatible or malformed reports even after transport verification."""
    try:
        stamp = datetime.fromisoformat(prior["generated_at"].replace("Z", "+00:00"))
        if stamp.tzinfo is None or not stamp < now or prior["schema"] != SCHEMA:
            return False
        previous = prior["notices"]
        end = stamp.astimezone(ZoneInfo("America/Los_Angeles")).date()
        windows = previous["windows"]
        if (previous["status"] != "observed" or previous["source"] != PUBLISHER
                or previous["sectors"] != list(SECTORS) or len(windows) != 2
                or previous["query"] != query(end)
                or not re.fullmatch("[a-f0-9]{64}", previous["sha256"])):
            return False
        for w in windows:
            start = end - timedelta(days=WINDOW)
            if (w["from"] != str(start) or w["through"] != str(end - timedelta(days=1))
                    or type(w["total_notices"]) is not int or type(w["cyber_notices"]) is not int
                    or not 5 <= w["cyber_notices"] <= w["total_notices"] <= 1000
                    or not all(type(v) is int and v > 0 for v in w["types"].values())
                    or sum(w["types"].values()) != w["cyber_notices"]):
                return False
            end = start
        return isinstance(previous["review_queue"], list) and all(
            item["notice_category"] in NOTICE_DRILLS for item in previous["review_queue"])
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OverflowError):
        return False


def compare_lessons(report, prior):
    """Detect new evidence and corrections independently of the filing service."""
    missing = {"status": "no_comparable_prior"}
    try:
        earlier = datetime.fromisoformat(prior["generated_at"])
        if (prior["schema"] != SCHEMA or earlier.tzinfo is None
                or earlier >= datetime.fromisoformat(report["generated_at"])
                or not re.fullmatch("[0-9a-f]{64}", prior["catalog_sha256"])):
            return missing

        def index(doc):
            signals = {tag: set() for tag in DRILLS}
            for row in doc["historical"]["drills"]:
                tag, cases = row["observed"], row["cases"]
                if (not isinstance(cases, list) or not cases or signals[tag]
                        or len(cases) != len(set(cases)) or row["control"] != DRILLS[tag][0]
                        or not all(re.fullmatch("US-[A-Z]+-[0-9]{8}", key) for key in cases)
                        or row["repeated"] is not (len(cases) >= 2)):
                    raise ValueError("invalid history")
                signals[tag].update(cases)
            return signals

        old, new = index(prior), index(report)
    except (KeyError, ValueError, TypeError, AttributeError):
        return missing
    changes = []
    for tag, (control, action) in DRILLS.items():
        if old[tag] == new[tag]:
            continue
        changes.append({"observation": tag, "control": control, "review": action,
                        "added_support": sorted(new[tag] - old[tag]),
                        "withdrawn_support": sorted(old[tag] - new[tag]),
                        "previously_repeated": len(old[tag]) >= 2, "now_repeated": len(new[tag]) >= 2})
    return {"status": "compared", "prior_generated_at": prior["generated_at"],
            "catalog_changed": prior["catalog_sha256"] != report["catalog_sha256"],
            "changes": changes}


def build(now, fetch=read_feed, prior=None, evidence=None):
    today = now.astimezone(ZoneInfo("America/Los_Angeles")).date()
    raw_cases = CATALOG.read_bytes()
    report = {"schema":SCHEMA, "generated_at":now.isoformat(), "catalog_sha256":sha256(raw_cases).hexdigest(),
              "historical": lessons(json.loads(raw_cases), today, evidence), "network_actions": "public statistics only"}
    url = query(today)
    try:
        if fetch is None:
            raise PermissionError("offline")
        raw = fetch(url)
        notice = summarize_notices(json.loads(raw), today)
        notice.update(sha256=sha256(raw).hexdigest(),source=PUBLISHER,query=url)
    except (OSError,ValueError,TypeError,KeyError,AttributeError) as exc:
        notice = {"status":"unavailable", "error_type":type(exc).__name__, "http_status":getattr(exc,"code",None),
                  "source":PUBLISHER, "query":url}
    if fetch is None:
        notice = {"status": "offline"}
        report["network_actions"] = "none"
    report["notices"] = notice
    report["status"] = "reviewed" if notice["status"]=="observed" else "coverage_incomplete"
    report["change"] = {"status":"no_comparable_prior"}
    if notice["status"] == "observed" and comparable_prior(prior, now):
        previous = prior["notices"]
        if previous.get("source")==PUBLISHER and previous.get("sectors")==list(SECTORS):
            old_keys = {x["notice_category"] for x in previous["review_queue"]}
            new_keys = {x["notice_category"] for x in notice["review_queue"]}
            report["change"] = {"status":"compared", "prior_generated_at":prior["generated_at"],
                                "window_moved":notice["windows"][0]["through"]!=previous["windows"][0]["through"],
                                "aggregate_changed":notice["windows"]!=previous["windows"],
                                "new_review_categories":sorted(new_keys-old_keys),
                                "removed_review_categories":sorted(old_keys-new_keys)}
    report["historical_change"] = compare_lessons(report, prior)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--prior-dir",type=Path)
    parser.add_argument("--offline",action="store_true",help="Skip the public notice feed.")
    parser.add_argument("--controls",type=Path,help="Optional private aggregate drill results. Never use in public workflows.")
    args=parser.parse_args()
    prior = None
    if args.prior_dir:
        path = args.prior_dir/"defense-learning.json"
        # The workflow copies this one prior file only after archive and retained file validation.
        if path.is_file():
            prior=json.loads(path.read_bytes())
    if args.controls and not args.offline:
        parser.error("--controls requires --offline")
    evidence=json.loads(args.controls.read_bytes()) if args.controls else None
    if args.controls and not isinstance(evidence, dict):
        parser.error("--controls requires a JSON object")
    result=build(datetime.now(timezone.utc),fetch=None if args.offline else read_feed,prior=prior,evidence=evidence)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print("DEFENSE_REVIEW",result["status"],result["change"]["status"])


if __name__=="__main__":
    main()
