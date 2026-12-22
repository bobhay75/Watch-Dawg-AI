"""Offline export of existing KEY-9 human correction decisions."""

from __future__ import annotations

from datetime import datetime
import re


MAX_SAFE_INTEGER = (1 << 53) - 1


def _utc(value: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z", value
    ):
        raise ValueError("Expected UTC timestamp with milliseconds")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")


def create_review_event(
    *,
    event_id: str,
    occurred_at: str,
    expires_at: str,
    plan_digest: str,
    proposal_id: str,
    transaction_id: str,
    job_id: str,
    action: str,
    amount_cents: int,
    decision: str,
    reviewer_ref: str,
    supersedes: str | None = None,
) -> dict[str, object]:
    """Serialize a recorded decision without granting authority or performing a write.

    Use the same opaque reviewer reference as the correction receipt's approver.
    The investigator must verify source identity, receipt matching and event history.
    """
    identifiers = (event_id, proposal_id, transaction_id, job_id, reviewer_ref)
    if supersedes is not None:
        if supersedes == event_id:
            raise ValueError("A review cannot supersede itself")
        identifiers += (supersedes,)
    if any(
        not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value)
        for value in identifiers
    ):
        raise ValueError("Invalid review identifier")
    if not isinstance(plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_digest):
        raise ValueError("Invalid plan digest")
    if _utc(expires_at) <= _utc(occurred_at):
        raise ValueError("Review expiry must follow decision time")
    if action not in ("set-spend", "set-vault") or decision not in ("APPROVE", "DENY"):
        raise ValueError("Invalid correction action or decision")
    if type(amount_cents) is not int or not 0 <= amount_cents <= MAX_SAFE_INTEGER:
        raise ValueError("Invalid correction amount in cents")

    return {
        "schema": "key9.correction-review.v1",
        "eventId": event_id,
        "occurredAt": occurred_at,
        "expiresAt": expires_at,
        "planDigest": plan_digest,
        "proposalId": proposal_id,
        "transactionId": transaction_id,
        "jobId": job_id,
        "action": action,
        "amountCents": amount_cents,
        "decision": decision,
        "reviewerRef": reviewer_ref,
        "supersedes": supersedes,
    }
