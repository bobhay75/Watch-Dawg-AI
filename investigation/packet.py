"""Deterministic redacted review packet. Exact input bytes stay in private storage."""
import json
from pathlib import Path

from .corrections import (GOAL, HERE, RULES, SOURCES, TERMS, check_authority, digest,
                          encode, history, screen, verify)
from .logic import alternatives, infer


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous duplicate JSON field")
    return result


def code_receipt():
    files = [HERE / name for name in ("corrections.py", "screen.mjs", "logic.py",
                                      "packet.py", "__main__.py")]
    files.extend([HERE.parent / "watchdawg.js", Path(history.__file__)])
    return {path.name: digest(path.read_bytes()) for path in files}


def explain(facts, disposition):
    if disposition == "unresolved":
        return "The evidence cannot settle the claim. Review the gaps before drawing a conclusion."
    if "!outstanding" in facts:
        return "An exact later reversal removes the outstanding item. The original comparison remains visible."
    if disposition == "refuted":
        if "job_reassigned" in facts:
            return "A prior reassignment explains the job change. All effective terms match."
        return "The posting matches the effective approval and its time window."
    if "precedes_approval" in facts:
        return "The posting preceded the first approval and remains unreversed at the cutoff."
    differences = [term for term in TERMS if "!" + term + "_matches" in facts]
    return ("An unreversed posting disagrees with the effective approval on "
            + ", ".join(differences) + ". Review the cited records before intervening.")


def investigate(raw, now):
    case = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if set(case) - {"asOf", "authorization", *SOURCES}:
        raise ValueError("unexpected case inputs")
    scope = check_authority(case, now)
    # Reject non-finite numbers even in fields the decision does not consume.
    encode(case)
    candidate = screen(raw) if all(case.get(k) for k in ("proposal", "ledger")) else {
        "replay": "missing", "leads": []}
    replayed = candidate["replay"] == "matched"
    facts, gaps, timeline = verify(case, scope, replayed, now)
    proof = infer(facts, RULES, GOAL)
    # Re-run extraction and inference, not just the last rule. The missing
    # proposal cannot supply the JS replay predicate.
    withheld = {}
    for source in SOURCES:
        reduced = {k: v for k, v in case.items() if k != source}
        subset, _, _ = verify(reduced, scope, replayed and source != "proposal", now)
        withheld[source] = infer(subset, RULES, GOAL)["disposition"]
    if any(value != "unresolved" for value in withheld.values()):
        raise ValueError("policy failed an essential evidence test")
    metadata = {}
    for name in SOURCES:
        export = case.get(name)
        if not export:
            continue
        metadata[name] = {
            "sha256": digest(encode(export)),
            "origin_sha256": digest(encode(export["origin"])),
            "collector_sha256": digest(encode(export["collector"])),
            "complete": export["complete"] is True,
            "complete_through": export["completeThrough"],
            "collected_at": export["collectedAt"],
            "records": {f"{name}.events.{i}": digest(encode(row))
                        for i, row in enumerate(export.get("events", []))} if name != "proposal"
            else {f"proposal.{k}": digest(encode(export.get(k))) for k in ("plan", "source", "receipt")},
        }
    return {
        "schema": "watch-dawg.investigation.v1",
        "policy": "correction-review/1",
        "code_sha256": code_receipt(),
        "input_sha256": digest(raw),
        "authority": case["authorization"]["authority"],
        "authorization_sha256": digest(encode(case["authorization"])),
        "scope_sha256": digest(encode(scope)),
        "as_of": case["asOf"],
        "sources": metadata, "timeline": timeline,
        "claim": "At the cutoff an unreversed posting differs from the terms authorized at posting time.",
        "disconfirming_tests": [
            "Replay the exact proposal and receipt against the original source.",
            "Check whether the effective decision, including a reassignment, permits every posted term.",
            "Look for an exact later reversal through the cutoff.",
            "Check origin independence, coverage, stable references and conflicting copies.",
        ],
        "initial_screen": candidate,
        "explanation": explain(facts, proof["disposition"]),
        "hypothetical_changes_to_reverse_result": alternatives(
            facts, RULES, GOAL, [f"{term}_matches" for term in TERMS] + ["outstanding"]),
        "facts": facts, "inference": proof, "missing_or_conflicting_evidence": gaps,
        "without_source": withheld, "disposition": proof["disposition"],
        "limits": [
            "Conditional on the exported records, declared lineage and coverage.",
            "Unsigned hashes do not authenticate records or establish reviewer identity.",
            "No finding of intent, attribution, external settlement or contract readiness.",
        ],
        "human_review_required": True, "external_write_performed": False,
    }
