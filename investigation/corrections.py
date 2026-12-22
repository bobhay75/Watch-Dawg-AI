"""Independent reconstruction of one proposed correction from three scoped exports."""
from datetime import datetime
from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256
from importlib import import_module
import json
import os
from pathlib import Path
import re
import subprocess

from .logic import Rule

# The existing KEY-9 distribution lives under a hyphenated service directory.
history = import_module("key9.agent-service.key9_core.review_history")
HERE = Path(__file__).parent
SOURCES = ("proposal", "reviews", "ledger")
LINK = ("transactionId", "proposalId", "planDigest")
TERMS = ("job", "amount", "action", "window", "permission")
GOAL = "outstanding_discrepancy"
RULES = [
    Rule("Bind the original decision to the regenerated proposal",
         ("plan_replayed", "initial_terms_verified"), "bound"),
    Rule("Use only distinct origins covering this case through the cutoff",
         ("separate_origins", "coverage_complete", "linked_records"), "admissible"),
    Rule("Identify the effective terms at posting time",
         ("bound", "admissible", "ordered_history"), "effective_terms"),
    Rule("All five terms agree", tuple(f"{term}_matches" for term in TERMS), "compliant"),
    *[Rule(f"{term} differs", ("!" + term + "_matches",), "!compliant") for term in TERMS],
    Rule("Unreversed posting violates effective terms",
         ("effective_terms", "!compliant", "outstanding"), GOAL),
    Rule("Unreversed posting satisfies effective terms",
         ("effective_terms", "compliant", "outstanding"), "!" + GOAL),
    Rule("Exact reversal extinguishes the outstanding item",
         ("effective_terms", "!outstanding"), "!" + GOAL),
]


def digest(raw):
    return sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, allow_nan=False, separators=(",", ":")).encode()


def opaque(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value) is not None


def utc(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value):
        raise ValueError("expected UTC with milliseconds")
    return datetime.fromisoformat(value)


def check_authority(case, now):
    auth = case["authorization"]
    scope = auth["scope"]
    if not (auth["authority"] in ("owner", "contract", "synthetic")
            and auth["method"] == "read-correction-exports" and opaque(auth["recordId"])
            and utc(auth["expiresAt"]) > now >= utc(case["asOf"])
            and re.fullmatch("[0-9a-f]{64}", scope["planDigest"])
            and opaque(scope["proposalId"]) and opaque(scope["transactionId"])
            and scope["action"] in ("set-spend", "set-vault")):
        raise ValueError("invalid authority or scope")
    return scope


def screen(raw):
    """JS investigates the original plan. No model output enters verification."""
    result = subprocess.run(
        ["node", str(HERE / "screen.mjs")], input=raw, capture_output=True,
        check=True, timeout=10, env={"PATH": os.environ["PATH"]})
    return json.loads(result.stdout)


def initial_matches(proposal, first, scope):
    """Recalculate the approved amount independently using decimal cents."""
    plan, receipt = proposal["plan"], proposal["receipt"]
    item, = [p for p in plan["proposals"] if p["proposalId"] == scope["proposalId"]]
    tx = proposal["source"]["transactions"][item["transactionIndex"]]
    gross, rate = Decimal(str(tx["gross"])), Decimal(str(tx["rate"]))
    vault = (gross * rate).quantize(Decimal(".01"), rounding=ROUND_HALF_UP)
    amount = vault if scope["action"] == "set-vault" else gross - vault
    return (first["decision"] == receipt["decision"] == "APPROVE"
            and first["reviewerRef"] == receipt["approver"]
            and utc(plan["createdAt"]) <= utc(receipt["approvedAt"]) == utc(first["occurredAt"])
            and plan["planDigest"] == receipt["planDigest"] == scope["planDigest"]
            and tx["id"] == item["transactionId"] == scope["transactionId"]
            and first["jobId"] == tx["jobId"] and first["action"] == scope["action"]
            and first["amountCents"] == amount * 100 == Decimal(str(
                item["changes"][scope["action"][4:]])) * 100)


def validate_event(row, source):
    if source == "reviews":
        args = {re.sub(r"([A-Z])", r"_\1", k).lower(): v
                for k, v in row.items() if k != "schema"}
        if history.create_review_event(**args) != row:
            raise ValueError("invalid review")
        return
    fields = {*LINK, "kind", "eventId", "occurredAt", "jobId", "action",
              "amountCents", "instructionAction"}
    if row["kind"] == "reversal":
        fields.add("reverses")
    if not (set(row) == fields and opaque(row["eventId"]) and opaque(row["jobId"])
              and row["action"] in ("set-spend", "set-vault")
              and type(row["amountCents"]) is int
              and 0 <= row["amountCents"] <= history.MAX_SAFE_INTEGER
              and (row["kind"] == "posting" or
                   (row["kind"] == "reversal" and opaque(row["reverses"])))):
        raise ValueError("invalid ledger event")
    utc(row["occurredAt"])


def verify(case, scope, replayed, now):
    """Read original records again. The screen's candidate differences are never premises."""
    facts, gaps, timeline = {}, [], []
    records = {}
    origins = set()
    cutoff = utc(case["asOf"])
    for name in SOURCES:
        source = case.get(name)
        if not source:
            gaps.append(f"Supply the {name} export.")
            continue
        if not (opaque(source["origin"]) and opaque(source["collector"])):
            raise ValueError("invalid source")
        origins.add(source["origin"])
        through, collected = utc(source["completeThrough"]), utc(source["collectedAt"])
        if source["complete"] is not True or not cutoff <= through <= collected <= now:
            gaps.append(f"Refresh {name} with complete history through the cutoff.")
        if name == "proposal":
            continue
        if not isinstance(source["events"], list) or len(source["events"]) > 128:
            raise ValueError("invalid event collection")
        seen = {}
        for index, row in enumerate(source["events"]):
            ref = f"{name}.events.{index}"
            if any(row.get(k) != scope[k] for k in LINK) or (
                    name == "ledger" and row.get("instructionAction") != scope["action"]):
                gaps.append(f"Resolve absent or conflicting stable references in {ref}.")
                continue
            validate_event(row, name)
            if utc(row["occurredAt"]) > min(cutoff, collected):
                gaps.append(f"Resolve record outside the collection window in {ref}.")
                continue
            key = row["eventId"]
            if key in seen:
                if seen[key][0] != row:
                    gaps.append(f"Resolve conflicting copies of {seen[key][1]} and {ref}.")
                continue
            seen[key] = row, ref
            timeline.append({"record": ref, "utc": row["occurredAt"],
                             "type": row.get("kind") if name == "ledger" else row["decision"]})
        records[name] = sorted(seen.values(), key=lambda pair: pair[0]["occurredAt"])
    if len(origins) == 3:
        facts["separate_origins"] = list(SOURCES)
    else:
        gaps.append("Establish distinct upstream origins for all three exports.")
    if not gaps:
        facts["coverage_complete"] = list(SOURCES)
    if replayed:
        facts["plan_replayed"] = ["proposal.source", "proposal.plan", "proposal.receipt"]
    else:
        gaps.append("Recover the original source, plan and exact approval receipt.")
    reviews = records.get("reviews", [])
    if not reviews:
        gaps.append("Supply the original human review and its decision history.")
    else:
        prior = None
        for row, ref in reviews:
            if row["supersedes"] != (prior and prior["eventId"]) or (
                    prior and row["occurredAt"] <= prior["occurredAt"]):
                gaps.append(f"Resolve a missing predecessor, tie or branching review at {ref}.")
            if row["action"] != scope["action"] or row["amountCents"] != reviews[0][0]["amountCents"]:
                gaps.append(f"Obtain a new bound plan for changed action or amount at {ref}.")
            prior = row
        if replayed and initial_matches(case["proposal"], reviews[0][0], scope):
            facts["initial_terms_verified"] = [reviews[0][1], "proposal.source",
                                               "proposal.plan", "proposal.receipt"]
            timeline.append({"record": "proposal.plan", "utc": case["proposal"]["plan"]["createdAt"],
                             "type": "proposal"})
        else:
            gaps.append("Reconcile the first decision with the recorded approval and allocation.")
    ledger = records.get("ledger", [])
    postings = [(row, ref) for row, ref in ledger if row["kind"] == "posting"]
    reversals = [(row, ref) for row, ref in ledger if row["kind"] == "reversal"]
    if {row["eventId"] for row, _ in ledger} & {row["eventId"] for row, _ in reviews}:
        gaps.append("Resolve a shared event identifier across review and posting histories.")
    if len(postings) != 1 or len(reversals) > 1:
        gaps.append("Isolate exactly one posting and at most one full reversal for this instruction.")
    if not gaps:
        post, post_ref = postings[0]
        if post["occurredAt"] < case["proposal"]["plan"]["createdAt"]:
            gaps.append("Investigate how a posting could reference a plan before its creation.")
            return facts, gaps, sorted(timeline, key=lambda row: row["utc"])
        facts["linked_records"] = [ref for _, ref in reviews + ledger]
        facts["ordered_history"] = [ref for _, ref in reviews]
        # Later approvals cannot retroactively legitimize an earlier posting.
        active = [pair for pair in reviews if pair[0]["occurredAt"] <= post["occurredAt"]]
        review, review_ref = active[-1] if active else reviews[0]
        if not active:
            facts["precedes_approval"] = [post_ref, review_ref]
        if review != reviews[0][0]:
            facts["supersession_active"] = [reviews[0][1], review_ref, post_ref]
            if review["decision"] == "APPROVE" and review["jobId"] != reviews[0][0]["jobId"]:
                facts["job_reassigned"] = [reviews[0][1], review_ref]
        comparisons = {
            "job": review["jobId"] == post["jobId"],
            "amount": review["amountCents"] == post["amountCents"],
            "action": review["action"] == post["action"],
            "permission": review["decision"] == "APPROVE",
            "window": review["occurredAt"] <= post["occurredAt"] < review["expiresAt"],
        }
        for term, matches in comparisons.items():
            facts[("" if matches else "!") + term + "_matches"] = [review_ref, post_ref]
        if not reversals:
            facts["outstanding"] = [post_ref, "ledger"]
        else:
            undo, undo_ref = reversals[0]
            if (undo["reverses"] == post["eventId"] and undo["occurredAt"] > post["occurredAt"]
                    and all(undo[key] == post[key] for key in ("jobId", "amountCents", "action"))):
                facts["!outstanding"] = [post_ref, undo_ref]
            else:
                gaps.append("Verify the reversal target, terms and chronological order.")
    return facts, gaps, sorted(timeline, key=lambda row: row["utc"])
