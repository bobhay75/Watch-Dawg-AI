"""Read-only acceptance gate for a bounded set of official income sources.

This does not apply, enroll, create an account, or infer applicant eligibility.
An open public application page is not an employment contract, and the absence
of a fee statement is not proof there will never be an applicant expense.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
from html.parser import HTMLParser
import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


LIMIT_BYTES = 4_000_000
ALLOWED_HOSTS = frozenset({"joinhandshake.com", "osborneconstruction.discovered.ai"})
CLOSED = re.compile(r"\b(?:this (?:job|position|posting) is no longer available|(?:job|position) has been filled|applications are closed|job not found)\b", re.I)
UPFRONT = re.compile(r"\b(?:application fee|upfront fee|security deposit|purchase required|must purchase|pay for (?:your|the) (?:training|certification|equipment))\b", re.I)

# Each assertion is a conservative source-text contract, not an unrestricted
# crawler, search result, or a claim that Bob meets the requirements.
SOURCES = (
    {
        "id": "osborne-construction-pm",
        "url": "https://osborneconstruction.discovered.ai/job-details/75926",
        "provider": "The Osborne Company",
        "title": "Construction Project Manager",
        "kind": "salary_if_hired",
        "expected": {
            "pay": r"\$85,000(?:\.00)?\s*[-–—]\s*\$120,000(?:\.00)?\s*per year",
            "geography": r"remote within the continental U\.S\.",
            "experience": r"3\+ years of project management experience in construction",
            "application": r"apply to this job",
            "deadline": r"no application deadline",
            "expense_support": r"per diem and company[- ]booked travel[^.]{0,80}overnight travel",
            "equipment": r"company laptop and phone",
            "screening": r"background check and driving record check",
        },
        "cost_gate": "employer_support_documented_no_mandatory_applicant_expense_stated",
    },
    {
        "id": "osborne-traveling-superintendent",
        "url": "https://osborneconstruction.discovered.ai/job-details/75917",
        "provider": "The Osborne Company",
        "title": "Traveling Construction Superintendent",
        "kind": "salary_if_hired",
        "expected": {
            "pay": r"\$80,000(?:\.00)?\s*[-–—]\s*\$115,000(?:\.00)?\s*per year",
            "geography": r"anywhere in the continental U\.S\.",
            "experience": r"3\+ years as a Superintendent, Assistant Superintendent, or field lead",
            "application": r"apply to this job",
            "deadline": r"no application deadline",
            "expense_support": r"company[- ]booked hotels",
            "transport": r"(?:we book your flights and hotels|take[- ]home company vehicle)",
            "training": r"(?:paid OSHA 30|OSHA 30.{0,80}paid by Osborne)",
            "screening": r"background check, drug screen, driving record check, and physical capacity exam",
        },
        "cost_gate": "employer_support_documented_no_mandatory_applicant_expense_stated",
    },
    {
        "id": "handshake-construction-pm",
        "url": "https://joinhandshake.com/ai/opportunities/construction-project-manager/",
        "provider": "Handshake AI",
        "title": "Construction Project Manager",
        "kind": "project_dependent_hourly_ceiling",
        "expected": {
            "pay": r"up to\s*\$80\s*/\s*hr",
            "geography": r"fully remote",
            "experience": r"at least 2 years of professional experience in cost estimation or construction project management",
            "qualification": r"architectural plan review",
            "application": r"apply now",
            "availability": r"placement depends on current project needs",
            "education": r"associate['’]s",
        },
        "cost_gate": "no_mandatory_applicant_expense_stated_equipment_and_project_terms_unverified",
    },
    {
        "id": "handshake-generalist",
        "url": "https://joinhandshake.com/ai/opportunities/generalist-bachelor-s2/",
        "provider": "Handshake AI",
        "title": "Generalist",
        "kind": "project_dependent_hourly_ceiling",
        "expected": {
            "pay": r"up to\s*\$30\s*/\s*hr",
            "geography": r"remote(?:ly)?",
            "education": r"current students pursuing an associate[’']s, bachelor[’']s, or master[’']s degree",
            "training": r"provide a brief training",
            "application": r"apply now",
            "availability": r"short[- ]term AI training projects",
        },
        "cost_gate": "no_mandatory_applicant_expense_stated_equipment_and_project_terms_unverified",
    },
    {
        "id": "handshake-video-tasks",
        "url": "https://joinhandshake.com/ai/opportunities/everyday-tasks-video-contributor/",
        "provider": "Handshake AI",
        "title": "Everyday Tasks Video Contributor",
        "kind": "accepted_video_only_ceiling",
        "expected": {
            "pay": r"up to\s*\$15\s*per accepted hour of video",
            "geography": r"work remotely",
            "equipment": r"smartphone that can record and upload video",
            "expense_support": r"head mount, reimbursed up to\s*\$10",
            "application": r"sign up now",
            "qualification": r"must have US work authorization",
        },
        # Reimbursement is not the same as equipment supplied in advance.
        "cost_gate": "hold_required_equipment_reimbursement_may_require_upfront_purchase",
    },
)


class _VisibleText(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style", "template"):
            self.hidden_depth += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style", "template") and self.hidden_depth:
            self.hidden_depth -= 1

    def handle_data(self, data):
        if not self.hidden_depth:
            self.parts.append(data)


def visible_text(raw: bytes) -> str:
    parser = _VisibleText()
    parser.feed(raw.decode("utf-8", errors="replace"))
    return " ".join(html.unescape(" ".join(parser.parts)).replace("\xa0", " ").split())


def _allowed(url: str) -> bool:
    part = urlsplit(url)
    return part.scheme == "https" and part.hostname in ALLOWED_HOSTS and not part.username and not part.password and part.port in (None, 443)


class _StrictRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _allowed(newurl) or urlsplit(newurl).hostname != urlsplit(req.full_url).hostname:
            raise ValueError("redirect outside verified official source host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str) -> tuple[bytes, str]:
    if not _allowed(url):
        raise ValueError("source URL outside bounded official allowlist")
    opener = build_opener(_StrictRedirect())
    request = Request(url, headers={"User-Agent": "Watch-Dawg Prosper public opportunity validation"}, method="GET")
    with opener.open(request, timeout=15) as response:
        final = response.geturl()
        if not _allowed(final) or urlsplit(final).hostname != urlsplit(url).hostname:
            raise ValueError("unexpected final URL")
        raw = response.read(LIMIT_BYTES + 1)
    if len(raw) > LIMIT_BYTES:
        raise ValueError("official response exceeds bounded byte limit")
    return raw, final


def evaluate(source: dict, raw: bytes, final_url: str) -> dict:
    if not _allowed(final_url) or urlsplit(final_url).hostname != urlsplit(source["url"]).hostname:
        raise ValueError("final URL outside official source host")
    document = visible_text(raw)
    row = {
        "id": source["id"],
        "provider": source["provider"],
        "title": source["title"],
        "source_url": source["url"],
        "final_url": final_url,
        "response_sha256": hashlib.sha256(raw).hexdigest(),
        "response_bytes": len(raw),
        "pay_kind": source["kind"],
    }
    if CLOSED.search(document):
        row.update(status="closed_text_observed", evidence={}, missing_fields=list(source["expected"]))
        return row
    if source["title"].casefold() not in document.casefold():
        row.update(status="incomplete_wrong_or_dynamic_page", evidence={}, missing_fields=list(source["expected"]))
        return row
    evidence, missing = {}, []
    for field, pattern in source["expected"].items():
        match = re.search(pattern, document, re.I)
        if match:
            evidence[field] = match.group(0)[:240]
        else:
            missing.append(field)
    cost_gate = source["cost_gate"]
    if UPFRONT.search(document):
        cost_gate = "hold_possible_applicant_charge_or_purchase_language_requires_review"
    row.update(
        status="incomplete_source_terms_changed_or_missing" if missing else "live_public_terms_observed",
        evidence=evidence,
        missing_fields=missing,
        cost_gate=cost_gate,
        guaranteed_placement=False,
        applicant_fit="requires_independent_review_of_actual_experience_and_equipment",
    )
    return row


def signature(row: dict) -> str:
    """Do not issue a new alert for unrelated HTML changes or timestamps."""
    semantic = {key: row.get(key) for key in ("status", "pay_kind", "evidence", "missing_fields", "cost_gate")}
    # Date-independent; exact source URL and stable id already identify the lead.
    return hashlib.sha256(json.dumps(semantic, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def collect(fetcher=fetch, baseline=None, now=None):
    if now is None:
        now = dt.datetime.now(dt.timezone.utc)
    baseline = baseline or {}
    previous = {row["id"]: row.get("semantic_signature") for row in baseline.get("sources", []) if isinstance(row, dict) and "id" in row}
    rows = []
    for source in SOURCES:
        try:
            raw, final = fetcher(source["url"])
            row = evaluate(source, raw, final)
        except Exception as exc:
            row = {"id": source["id"], "provider": source["provider"], "title": source["title"], "source_url": source["url"], "status": "unavailable", "error_type": type(exc).__name__, "error": str(exc)[:180]}
        row["semantic_signature"] = signature(row)
        row["new_or_material_change"] = previous.get(source["id"]) != row["semantic_signature"]
        rows.append(row)
    return {
        "schema": "prosper-public-opportunity-evidence-v1",
        "collected_at_utc": now.isoformat(),
        "baseline_available": bool(previous),
        "status": "coverage_incomplete" if any(row["status"] != "live_public_terms_observed" for row in rows) else "public_terms_observed_not_individual_assignment",
        "sources": rows,
        "limits": "Curated direct public pages, not exhaustive income discovery; no login, account mutation, application, enrollment, payment, or guarantees of placement. Missing terms or applicant expenses require manual confirmation. All project pay is conditional on selection, accepted work, and project terms.",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--baseline", help="Optional previously retained aggregate public receipt")
    args = parser.parse_args()
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline else None
    report = collect(baseline=baseline)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("PROSPER_EVIDENCE " + json.dumps(report, sort_keys=True))
    raise SystemExit(int(report["status"] == "coverage_incomplete"))
