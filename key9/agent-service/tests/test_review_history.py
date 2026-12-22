import unittest

from key9_core.review_history import create_review_event


class ReviewHistoryTests(unittest.TestCase):
    def setUp(self):
        self.fields = dict(
            event_id="R1",
            occurred_at="2026-10-01T00:00:00.000Z",
            expires_at="2026-10-01T01:00:00.000Z",
            plan_digest="ab" * 32,
            proposal_id="TX-0001",
            transaction_id="D1",
            job_id="A",
            action="set-spend",
            amount_cents=45000,
            decision="APPROVE",
            reviewer_ref="reviewer_1",
        )

    def test_exact_export(self):
        self.assertEqual(create_review_event(**self.fields), {
            "schema": "key9.correction-review.v1",
            "eventId": "R1",
            "occurredAt": "2026-10-01T00:00:00.000Z",
            "expiresAt": "2026-10-01T01:00:00.000Z",
            "planDigest": "ab" * 32,
            "proposalId": "TX-0001",
            "transactionId": "D1",
            "jobId": "A",
            "action": "set-spend",
            "amountCents": 45000,
            "decision": "APPROVE",
            "reviewerRef": "reviewer_1",
            "supersedes": None,
        })

    def test_explicit_reassignment_and_denial(self):
        for decision in ("APPROVE", "DENY"):
            event = create_review_event(**{
                **self.fields, "event_id": "R2", "supersedes": "R1",
                "occurred_at": "2026-10-01T00:01:00.000Z",
                "job_id": "B", "decision": decision,
            })
            self.assertEqual(event["supersedes"], "R1")
            self.assertEqual(event["decision"], decision)
            self.assertEqual(event["jobId"], "B")

    def test_vault_amount_boundaries(self):
        for cents in (0, 2**53 - 1):
            event = create_review_event(**{
                **self.fields, "action": "set-vault", "amount_cents": cents,
            })
            self.assertEqual(event["amountCents"], cents)

    def test_rejects_invalid_or_ambiguous_records(self):
        invalid = {
            "event_id": ("", "a" * 81, "é", None),
            "supersedes": ("R1", "", False),
            "reviewer_ref": ("a b", "owner@example.org"),
            "transaction_id": (1, "D1\n"),
            "proposal_id": ("TX/0001",),
            "job_id": (" A",),
            "plan_digest": ("AB" * 32, "a" * 63, "x" * 64, None),
            "amount_cents": (True, 1.5, 1.0, "45000", -1, 2**53),
            "decision": ("approve", "PENDING", None),
            "action": ("write", None),
            "occurred_at": (
                "2026-10-01T00:00:00Z", "2026-10-01T00:00:00.000+00:00",
                "2026-02-29T00:00:00.000Z", "2026-10-01T00:00:00.1Z", None,
            ),
            "expires_at": (self.fields["occurred_at"], "2026-09-30T23:59:59.999Z"),
        }
        for key, values in invalid.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    create_review_event(**{**self.fields, key: value})
