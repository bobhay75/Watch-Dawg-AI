"""Behavioral checks for local case normalization, correlation and replay."""

import hashlib
import json
import unittest
from copy import deepcopy

from watch_dawg_defense.engine import analyze_bytes, analyze_case, verify_report


DAY = "2026-12-22"
HOST = "lab-1"
ACTOR = "staff"
GOOD = "a" * 64
CHANGED = "b" * 64
POLICY = {"access": {HOST: [ACTOR]}, "files": {HOST: {"settings": GOOD}}}


def canonical_hash(data):
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def event(kind, key, clock, **fields):
    ts = clock if "T" in clock else f"{DAY}T{clock}Z"
    return {"id": key, "kind": kind, "ts": ts, "host": HOST, **fields}


def login(key, clock, outcome="success", actor=ACTOR, **fields):
    return event("auth", key, clock, actor=actor, outcome=outcome, **fields)


def change(key, clock, sha256=CHANGED, **fields):
    return event("file", key, clock, sha256=sha256, asset="settings", **fields)


def flow(key, clock):
    return event("flow", key, clock, bytes_in=256, bytes_out=512, connections=2, peer="192.0.2.1")


def case(*events, **overrides):
    return {"as_of": DAY, "events": list(events), "policy": deepcopy(POLICY), **overrides}


def rules(report):
    return [row["rule"] for row in report["findings"]]


class EvidenceTests(unittest.TestCase):
    def test_duplicate_ids_count_once_and_preserve_positions(self):
        failed = login("a", "03:01:00", "failure")
        prior = flow("old", "01:00:00")
        result = analyze_case(case(failed, dict(failed), dict(failed), login("b", "03:02:00"),
                                   baseline=[prior, dict(prior)]))
        self.assertEqual(result["evidence"]["duplicates"], [
            {"stream": "baseline", "id": "old", "index": 1},
            {"stream": "events", "id": "a", "index": 1},
            {"stream": "events", "id": "a", "index": 2},
        ])
        self.assertEqual(result["gaps"]["duplicate_observations"], 3)
        self.assertEqual(result["evidence"]["event_counts"], {"auth": 2})
        self.assertEqual(len(result["timeline"]), 2)
        self.assertNotIn("failures_then_success", rules(result))

    def test_conflicting_ids_and_reusing_baseline_ids_raise(self):
        first = login("a", "09:00:00")
        base = flow("b", "07:00:00")
        for data in (
            case(first, dict(first, actor="other")), case(first, dict(first, outcome="failure")),
            case(base, baseline=[base]), case(baseline=[base, dict(base, bytes_in=511)]),
            case(baseline=[first]),
        ):
            with self.subTest(data=data), self.assertRaises(ValueError):
                analyze_case(data)

    def test_absolute_timestamps_and_deterministic_chain(self):
        events = [
            login("z", "2026-12-21T18:00:00.1-06:00"),
            login("a", "2026-12-22T05:30:00.100000+05:30"),
            login("b", "2026-12-22T00:00:00.099999Z"),
        ]
        report = analyze_case(case(*events))
        reordered = analyze_case(case(*reversed(events)))
        timeline = report["timeline"]
        self.assertEqual([e["id"] for e in timeline], ["b", "a", "z"])
        self.assertEqual(timeline[1]["ts"], "2026-12-22T00:00:00.100000Z")
        self.assertEqual(timeline, reordered["timeline"])
        self.assertNotEqual(report["receipt_sha256"], reordered["receipt_sha256"])
        previous = "0" * 64
        for record in timeline:
            normalized = dict(record)
            token = normalized.pop("event_sha256")
            chain = normalized.pop("chain_sha256")
            original = next(item for item in events if item["id"] == record["id"])
            self.assertEqual(token, canonical_hash(original))
            previous = canonical_hash([previous, token, normalized])
            self.assertEqual(chain, previous)
        self.assertEqual(previous, report["evidence"]["timeline_head"])

    def test_invalid_timestamps_fields_and_counts(self):
        for stamp in ("2026-12-22T09:00:00", "2026-12-22T09:00:00-00:00",
                      "2026-12-22T09:00:00+01:60", "2026-12-22T09:00:00.0000001Z",
                      "2026-12-22T24:00:00Z", "0001-01-01T00:00:00+01:00"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                analyze_case(case(login("a", stamp)))
        for bad in ({"connections": True}, {"connections": 0}, {"bytes_in": -1},
                    {"bytes_out": 2**64}, {"bytes_in": 2.1}, {"bytes_out": "10"},
                    {"extra": 1}, {"source_line": False}, {"host": " lab"}, {"id": "a\nb"}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                analyze_case(case(dict(flow("f", "10:00:00"), **bad)))

    def test_source_skips_and_immutability(self):
        sources = [{"lines": 8, "skipped": 1, "source_sha256": GOOD},
                   {"lines": 3, "skipped": 2, "source_sha256": CHANGED}]
        data = case(login("a", "07:00:00"), sources=sources)
        before = deepcopy(data)
        report = analyze_case(data)
        self.assertEqual(data, before)
        self.assertEqual(report["gaps"]["skipped_input_lines"], 3)
        data["sources"][0]["skipped"] = 5
        data["sources"].clear()
        self.assertEqual(report["evidence"]["sources"], before["sources"])

    def test_bad_source_manifest_cannot_silently_undercount(self):
        for bad in ({"skipped": 3}, {"skipped": True}, {"lines": -1},
                    {"source_sha256": "abcd"}, {"extra": "ignored"}):
            source = dict({"lines": 2, "skipped": 1, "source_sha256": GOOD}, **bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                analyze_case(case(sources=[source]))


class CorrelationTests(unittest.TestCase):
    def test_absent_policy_is_a_gap_but_empty_actor_list_denies_everyone(self):
        event_row = login("a", "01:00:00")
        for policy in ({}, {"access": {}}, {"access": {"other": [ACTOR]}}):
            result = analyze_case(case(event_row, policy=policy))
            self.assertEqual(result["gaps"], {"login_without_policy": 1})
            self.assertFalse(result["findings"])
            self.assertEqual(result["verdict"], "incomplete")
        omitted = analyze_case({"events": [event_row], "as_of": DAY})
        self.assertEqual(omitted["gaps"], {"login_without_policy": 1})
        denied = analyze_case(case(event_row, policy={"access": {HOST: []}}))
        self.assertEqual(rules(denied), ["unauthorized_success"])
        self.assertEqual(denied["findings"][0]["event_ids"], ["a"])
        self.assertEqual(denied["verdict"], "review")
        self.assertEqual(analyze_case(case(event_row))["verdict"], "no_flags_in_supplied_data")

    def test_actor_match_is_exact_and_failed_auth_is_not_success(self):
        result = analyze_case(case(login("a", "01:00:01", "failure", actor="guest"),
                                   login("b", "01:00:02", actor="STAFF")))
        self.assertEqual(rules(result), ["unauthorized_success"])
        self.assertEqual(result["findings"][0]["event_ids"], ["b"])
        for policy in (None, {"access": {HOST: [ACTOR, ACTOR]}},
                       {"access": {HOST: ACTOR}}, {"allow": {}},
                       {"files": {HOST: {"settings": "not-a-digest"}}}):
            with self.subTest(policy=policy), self.assertRaises(ValueError):
                analyze_case(case(policy=policy))

    def test_retry_window_inclusive_and_cleared_after_success(self):
        first = login("a", "2026-12-22T04:00:00-06:00", "failure")
        others = [login("b", "10:05:00", "failure"), login("c", "10:09:30", "failure"),
                  login("d", "10:10:00"), login("e", "10:10:01")]
        report = analyze_case(case(*reversed([first, *others])))
        self.assertEqual(rules(report), ["failures_then_success"])
        self.assertEqual(report["findings"][0]["event_ids"], ["a", "b", "c", "d"])
        first["ts"] = "2026-12-22T09:59:59.999999Z"
        self.assertNotIn("failures_then_success", rules(analyze_case(case(first, *others))))

    def test_simultaneous_failures_neither_count_nor_displace_earlier_evidence(self):
        earlier = [login(f"a{i}", f"10:0{i}:00", "failure") for i in range(3)]
        tied = [login(f"c{i}", "10:05:00", "failure") for i in range(3)]
        for key in ("b", "d"):
            success = login(key, "10:05:00")
            with self.subTest(key=key):
                self.assertFalse(analyze_case(case(*tied, success))["findings"])
                report = analyze_case(case(*earlier, *tied, success))
                self.assertEqual(rules(report), ["failures_then_success"])
                self.assertEqual(report["findings"][0]["event_ids"], ["a0", "a1", "a2", key])

    def test_unrelated_failures_do_not_accumulate_across_host_or_actor(self):
        rows = [login("a", "11:00:00", "failure"), login("b", "11:01:00", "failure"),
                login("c", "11:02:00", "failure", host="other"),
                login("d", "11:03:00", "failure", actor="other"), login("e", "11:04:00")]
        self.assertFalse(analyze_case(case(*rows))["findings"])

    def test_only_changed_files_with_a_reference_are_flagged(self):
        rows = [change("a", "11:00:01", GOOD), change("b", "11:00:02"),
                change("c", "11:00:03", host="other")]
        original = analyze_case(case(*rows))
        self.assertEqual(original["gaps"], {"file_without_reference": 1})
        self.assertEqual(rules(original), ["file_changed"])
        self.assertEqual(original["findings"][0]["event_ids"], ["b"])
        updated = analyze_case(case(rows[0], dict(rows[1], sha256=GOOD), rows[2]))
        self.assertNotEqual(original["evidence"]["timeline_head"], updated["evidence"]["timeline_head"])
        self.assertEqual(updated["verdict"], "incomplete")
        with self.assertRaises(ValueError):
            analyze_case(case(change("bad", "11:01:00", "a" * 63)))

    def test_links_require_positive_order_same_actor_same_host_and_flagged_change(self):
        policy = deepcopy(POLICY)
        policy["files"]["other"] = {"settings": GOOD}
        rows = [
            login("a", "09:58:00"), login("b", "10:00:00"),
            change("x", "10:15:00", actor=ACTOR),
            change("late", "10:15:00.000001", actor=ACTOR),
            change("missing", "10:02:00"), change("host", "10:02:00", actor=ACTOR, host="other"),
            change("actor", "10:02:00", actor="different"),
            change("same", "10:02:00", GOOD, actor=ACTOR),
        ]
        result = analyze_case(case(*reversed(rows), policy=policy))
        self.assertEqual([link["event_ids"] for link in result["links"]], [["b", "x"]])
        self.assertEqual(result["links"][0]["elapsed_seconds"], 900)
        for outcome in ("success", "failure"):
            result = analyze_case(case(login("a", "10:01:00", outcome),
                                       change("z", "10:01:00", actor=ACTOR),
                                       change("y", "10:00:59", actor=ACTOR)))
            self.assertFalse(result["links"])


class CoverageAndReplayTests(unittest.TestCase):
    def test_missing_inventory_feed_missing_events_and_unscored_flow(self):
        row = {"host": HOST, "name": "example", "ecosystem": "PyPI", "version": "1.0"}
        report = analyze_case(case(inventory=[row]))
        self.assertEqual(report["inventory"]["coverage"]["status"], "no_snapshot")
        self.assertEqual(report["gaps"], {"no_events": 1, "inventory_without_snapshot": 1})
        self.assertEqual(report["verdict"], "incomplete")
        report = analyze_case(case(flow("a", "03:00:00")))
        self.assertEqual(report["gaps"]["unscored_flows"], 1)
        self.assertEqual(report["verdict"], "incomplete")

    def test_stale_feed_surfaces_gaps_even_when_a_record_matches(self):
        row = {"host": HOST, "name": "example", "ecosystem": "PyPI", "version": "1.0"}
        data = case(
            login("a", "03:00:00"),
            inventory=[row, dict(row, name="other"), dict(row, version="not-a-version")],
            advisories={"source": "synthetic", "as_of": "2026-10-01", "records": [{
                "name": "example", "ecosystem": "PyPI", "id": "EXAMPLE-1",
                "published": "2025-02-04", "severity": "medium", "url": "https://example.org/1",
                "ranges": [{"introduced": "0", "fixed": "1.1"}],
            }]},
        )
        report = analyze_case(data)
        self.assertEqual(report["gaps"], {"advisory_stale": 1, "advisory_unknown_count": 1,
                                          "advisory_uncovered_count": 1})
        self.assertEqual(report["verdict"], "review")
        self.assertEqual(rules(report), ["known_advisory"])
        self.assertEqual(report["findings"][0]["event_ids"], [])
        self.assertFalse(report["links"])

    def test_byte_identity_and_canonical_case_identity_are_distinct(self):
        data = case(login("a", "10:00:00", actor="Renée"))
        raw = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8") + b"\r\n"
        report = analyze_bytes(raw)
        other = analyze_bytes(raw.rstrip())
        canonical = analyze_case(data)
        self.assertEqual(report["evidence"]["input_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertIsNone(canonical["evidence"]["input_sha256"])
        for result in (other, canonical):
            self.assertEqual(result["evidence"]["case_sha256"], canonical_hash(data))
            self.assertEqual(result["timeline"], report["timeline"])
            self.assertNotEqual(result["receipt_sha256"], report["receipt_sha256"])
        self.assertTrue(verify_report(raw, report, report["receipt_sha256"]))
        self.assertFalse(verify_report(raw.rstrip(), report))
        self.assertFalse(verify_report(raw, canonical))

    def test_replay_detects_edit_rehash_and_full_replacement_when_pinned(self):
        raw = json.dumps(case(login("a", "02:00:00", actor="other"))).encode()
        report = analyze_bytes(raw)
        pin = report["receipt_sha256"]
        original = deepcopy(report)
        del original["receipt_sha256"]
        self.assertEqual(canonical_hash(original), pin)
        report["findings"].clear()
        self.assertFalse(verify_report(raw, report))
        del report["receipt_sha256"]
        report["receipt_sha256"] = canonical_hash(report)
        self.assertFalse(verify_report(raw, report))
        replacement = json.dumps(case(login("a", "02:00:00"))).encode()
        replaced_report = analyze_bytes(replacement)
        self.assertTrue(verify_report(replacement, replaced_report))
        self.assertFalse(verify_report(replacement, replaced_report, pin))

    def test_malformed_report_or_pin_never_validates(self):
        raw = json.dumps(case()).encode()
        report = analyze_bytes(raw)
        for malformed in (None, [], {}, dict(report, schema="other")):
            self.assertFalse(verify_report(raw, malformed))
        for pin in ("", "f" * 63, "é" * 64, 1, b"0" * 64):
            with self.subTest(pin=pin):
                self.assertFalse(verify_report(raw, report, pin))

    def test_duplicate_json_fields_and_nonfinite_numbers_are_rejected(self):
        for raw in (
            b'{"as_of":"2026-12-22","events":[],"events":[]}',
            b'{"as_of":"2026-12-22","policy":{"access":{},"access":{}}}',
            b'{"as_of":"2026-12-22","events":[NaN]}',
            b'{"as_of":"2026-12-22","events":[1e999]}', b'[]', b'\xff', b'{}',
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                analyze_bytes(raw)


if __name__ == "__main__":
    unittest.main()
