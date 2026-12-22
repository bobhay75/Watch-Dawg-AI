"""Offline product regressions. Expected outcomes stay outside investigator inputs."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from investigation.corrections import GOAL, RULES, TERMS
from investigation.logic import Rule, alternatives, infer
from investigation.packet import investigate

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "investigation/examples/synthetic.json"
NOW = datetime(2026, 1, 11, tzinfo=timezone.utc)


def at(minute):
    return f"2026-01-10T09:{minute:02}:00.000Z"


class LogicTests(unittest.TestCase):
    def test_all_four_valued_term_and_reversal_combinations(self):
        prerequisites = ("plan_replayed", "initial_terms_verified", "separate_origins",
                         "coverage_complete", "linked_records", "ordered_history")
        variables = [t + "_matches" for t in TERMS] + ["outstanding"]
        # Enumerate absent, positive, negative and conflicting evidence for
        # each of six predicates. Compare closure with the direct truth table.
        states = {(False, False): "unknown", (True, False): "supported",
                  (False, True): "opposed", (True, True): "conflict"}
        for values in product(range(4), repeat=len(variables)):
            facts = {key: ["fixture"] for key in prerequisites}
            for key, bits in zip(variables, values):
                if bits & 1:
                    facts[key] = ["fixture"]
                if bits & 2:
                    facts["!" + key] = ["fixture"]
            outstanding = bool(values[-1] & 1)
            reversed_post = bool(values[-1] & 2)
            support = outstanding and any(x & 2 for x in values[:-1])
            oppose = reversed_post or (outstanding and all(x & 1 for x in values[:-1]))
            expected = states[support, oppose]
            for rules in (RULES, RULES[::-1]):
                self.assertEqual(infer(facts, rules, GOAL)["state"], expected, values)
            if set(values) <= {1, 2}:
                for excluded in prerequisites:
                    subset = {k: v for k, v in facts.items() if k != excluded}
                    self.assertEqual(infer(subset, RULES, GOAL)["state"], "unknown", values)
                changes = alternatives(facts, RULES, GOAL, variables)
                self.assertTrue(changes)
                for group in changes:
                    trial = facts.copy()
                    for literal in group:
                        del trial[literal[1:] if literal.startswith("!") else "!" + literal]
                        trial[literal] = ["hypothetical"]
                    opposite = "supported" if expected == "opposed" else "opposed"
                    self.assertEqual(infer(trial, RULES, GOAL)["state"], opposite)


    def test_cycles_need_grounding_and_no_converse_or_contraposition_is_assumed(self):
        rules = [Rule("one", ("a",), "b"), Rule("two", ("b",), "a"),
                 Rule("three", ("a",), "c")]
        self.assertEqual(infer({"c": ["f"]}, rules, "a")["state"], "unknown")
        self.assertEqual(infer({"!c": ["f"]}, rules, "a")["state"], "unknown")
        self.assertEqual(infer({"b": ["f"]}, rules[::-1], "c")["state"], "supported")

    def test_competing_proofs_do_not_license_unrelated_conclusions(self):
        facts = {fact: ["x"] for fact in ("effective_terms", "outstanding", "job_matches",
                                         "!job_matches", "amount_matches", "action_matches",
                                         "permission_matches", "window_matches")}
        result = infer(facts, RULES, GOAL)
        self.assertEqual(result["state"], "conflict")
        self.assertEqual(result["disposition"], "unresolved")
        self.assertIn("compliant", result["contradictions"])
        self.assertEqual(infer(facts, RULES, "intent")["state"], "unknown")


class CorrectionTests(unittest.TestCase):
    def setUp(self):
        self.case = json.loads(SAMPLE.read_bytes())
        self.events = self.case["ledger"]["events"]
        self.post = self.events[0]
        self.history = self.case["reviews"]["events"]

    def check(self, expected):
        packet = investigate(json.dumps(self.case).encode(), NOW)
        self.assertEqual(packet["disposition"], expected, packet)
        self.assertTrue(packet["human_review_required"])
        self.assertFalse(packet["external_write_performed"])
        self.assertEqual(set(packet["without_source"].values()), {"unresolved"})
        self.assertEqual(bool(packet["missing_or_conflicting_evidence"]), expected == "unresolved")
        return packet

    def test_balanced_wrong_job_has_proof_and_redacted_evidence(self):
        packet = self.check("confirmed")
        self.assertEqual(packet["facts"]["!job_matches"], ["reviews.events.0", "ledger.events.0"])
        self.assertEqual(packet["initial_screen"]["leads"][0]["differences"], ["job"])
        self.assertEqual(packet["inference"]["steps"][-1]["conclusion"], GOAL)
        for private in ("reviewer-1", "job-A", "job-B", "deposit-7", "45000", "posting-1"):
            self.assertNotIn(f'"{private}"', json.dumps(packet))

    def test_minimal_counterfactuals_leave_actual_evidence_intact(self):
        self.post["amountCents"] += 1
        packet = self.check("confirmed")
        self.assertCountEqual(packet["hypothetical_changes_to_reverse_result"],
                              [["!outstanding"], ["job_matches", "amount_matches"]])
        self.assertIn("!amount_matches", packet["facts"])
        self.assertIn("!job_matches", packet["facts"])

    def test_correct_job_and_each_independent_discrepancy(self):
        self.post["jobId"] = "job-A"
        self.check("refuted")
        for key, value in (("amountCents", 45001), ("action", "set-vault"),
                           ("occurredAt", at(25)), ("occurredAt", at(0))):
            with self.subTest(key=key, value=value):
                old = self.post[key]
                self.post[key] = value
                self.check("confirmed")
                self.post[key] = old

    def test_independent_verifier_does_not_adopt_screen_summary(self):
        with patch("investigation.packet.screen", return_value={"replay": "matched", "leads": []}):
            self.check("confirmed")
            self.history[0]["amountCents"] = 1
            self.check("unresolved")

    def test_chain_reassignment_denial_and_later_decision(self):
        changed = dict(self.history[0], eventId="second", supersedes="review-1",
                       occurredAt=at(5), jobId="job-B")
        self.history.insert(0, changed)
        self.check("refuted")
        changed["occurredAt"] = at(11)
        self.check("confirmed")
        changed.update(occurredAt=at(5), decision="DENY")
        self.assertIn("!permission_matches", self.check("confirmed")["facts"])
        changed["supersedes"] = "missing"
        self.check("unresolved")
        changed.update(supersedes="review-1", occurredAt=at(1))
        self.check("unresolved")

    def test_reversal_must_be_exact_and_later(self):
        undo = dict(self.post, kind="reversal", eventId="undo", reverses="posting-1", occurredAt=at(11))
        self.events.append(undo)
        self.assertIn("!job_matches", self.check("refuted")["facts"])
        for field, value in (("amountCents", 10), ("occurredAt", at(9)), ("reverses", "other")):
            self.events[1] = dict(undo, **{field: value})
            self.check("unresolved")

    def test_copies_share_a_vote_and_conflicts_block(self):
        self.events.append(deepcopy(self.post))
        self.assertEqual(len(self.check("confirmed")["timeline"]), 3)
        self.events[1]["jobId"] = "job-A"
        self.check("unresolved")
        self.events[1]["eventId"] = "other"
        self.check("unresolved")

    def test_missing_sources_linkage_and_shared_origin(self):
        for name in ("proposal", "ledger", "reviews"):
            source = self.case.pop(name)
            self.check("unresolved")
            self.case[name] = source
        for key in ("planDigest", "transactionId", "proposalId"):
            value = self.post.pop(key)
            self.check("unresolved")
            self.post[key] = value
        self.case["ledger"]["origin"] = self.case["reviews"]["origin"]
        self.check("unresolved")

    def test_instruction_identity_is_distinct_from_observed_action(self):
        # Both fields belong to one proposal, but only one instruction is in scope.
        self.post.update(jobId="job-A", action="set-vault", instructionAction="set-vault",
                         amountCents=5000)
        self.check("unresolved")
        del self.post["instructionAction"]
        self.check("unresolved")
        self.post["instructionAction"] = "set-spend"
        self.check("confirmed")
        self.post["status"] = "pending"
        with self.assertRaises(ValueError):
            investigate(json.dumps(self.case).encode(), NOW)

    def test_unbound_change_requires_a_new_plan(self):
        self.post["amountCents"] = 20000
        self.history.append(dict(self.history[0], occurredAt=at(4), eventId="second",
                                 supersedes="review-1", amountCents=20000, jobId="job-B"))
        self.check("unresolved")

    def test_cutoff_stale_and_incomplete(self):
        self.post["occurredAt"] = at(31)
        self.check("unresolved")
        self.post["occurredAt"] = at(10)
        self.case["ledger"]["completeThrough"] = at(11)
        self.check("unresolved")
        self.case["ledger"]["completeThrough"] = at(30)
        self.case["reviews"]["complete"] = False
        self.check("unresolved")

    def test_recomputed_plan_and_receipt(self):
        proposal = self.case["proposal"]
        proposal["source"]["transactions"][0]["jobId"] = "job-B"
        self.check("unresolved")
        proposal["source"]["transactions"][0]["jobId"] = "job-A"
        proposal["receipt"]["resultDigest"] = "0" * 64
        self.check("unresolved")

    def test_malformed_and_unauthorized_inputs_stop(self):
        self.post["amountCents"] = True
        with self.assertRaises(ValueError):
            investigate(json.dumps(self.case).encode(), NOW)
        with self.assertRaises(ValueError):
            investigate(b'{"asOf":1,"asOf":2}', NOW)
        for key, value in (("expiresAt", at(25)), ("method", "write"), ("authority", "guest")):
            case = json.loads(SAMPLE.read_bytes())
            case["authorization"][key] = value
            with self.assertRaises(ValueError), patch("investigation.packet.screen") as screen:
                investigate(json.dumps(case).encode(), NOW)
            screen.assert_not_called()

    def test_original_and_packet_must_both_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "private"
            command = [sys.executable, "-m", "investigation"]
            run = command + ["run", str(SAMPLE), str(archive), "--authorized"]
            result = json.loads(subprocess.check_output(run, cwd=ROOT))
            original, packet = archive / "original.json", archive / "packet.json"
            self.assertEqual(original.read_bytes(), SAMPLE.read_bytes())
            self.assertEqual(sha256(packet.read_bytes()).hexdigest(), result["packet_sha256"])
            for path in (original, packet, archive):
                self.assertFalse(path.stat().st_mode & 0o077)
            replay = command + ["replay", str(archive), "--authorized",
                                "--packet-sha256", result["packet_sha256"]]
            self.assertEqual(json.loads(subprocess.check_output(replay, cwd=ROOT))["disposition"],
                             "confirmed")
            self.assertNotEqual(subprocess.run(run, cwd=ROOT, capture_output=True).returncode, 0)
            for path in (original, packet):
                data = path.read_bytes()
                path.write_bytes(data + b" ")
                self.assertNotEqual(subprocess.run(replay, cwd=ROOT, capture_output=True).returncode, 0)
                path.write_bytes(data)
