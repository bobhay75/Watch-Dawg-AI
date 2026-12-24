"""Offline incident and public-notice regression tests. No outside requests."""
import json
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

from scripts import defense_learning as dl


TODAY = date(2026, 12, 24)
NOW = datetime(2026, 12, 24, 14, tzinfo=timezone.utc)


def notice(key, days, method="Ransomware", sector="Health", cause="Cyberattack"):
    return {"id": str(key), "datesubmitted": f"{TODAY - timedelta(days=days)}T00:00:00.000",
            "industrytype": sector, "databreachcause": cause, "cyberattacktype": method}


def pair(recent=3, previous=1, new_size=5, old_size=5):
    rows = []
    for days, number, size in ((2, recent, new_size), (100, previous, old_size)):
        for index in range(size):
            rows.append(notice(len(rows) + 1, days, "Ransomware" if index < number else "Other"))
    return rows


def offline(rows, **kwargs):
    return dl.build(kwargs.pop("now", NOW), fetch=lambda _: json.dumps(rows).encode(), **kwargs)


class ReviewedCases(unittest.TestCase):
    def setUp(self):
        self.cases = json.loads(dl.CATALOG.read_bytes())
        self.example = next(c for c in self.cases if "ransomware" in c["observations"])

    def test_catalog_separates_cause_and_control_evidence(self):
        result = dl.lessons(self.cases, TODAY)
        self.assertGreaterEqual(result["unique_cases_by_class"]["cyber"], 6)
        by_control = {r["control"]: r for r in result["drills"]}
        self.assertEqual(set(by_control), {"access", "restore", "change", "exposure", "continuity"})
        self.assertTrue(all(d["supplied_evidence"] == "unknown" for d in by_control.values()))
        self.assertTrue(by_control["access"]["repeated"])
        self.assertTrue(by_control["restore"]["repeated"])
        self.assertEqual(by_control["change"]["case_group"], "non_cyber")
        self.assertTrue(set(by_control["change"]["cases"]).isdisjoint(by_control["continuity"]["cases"]))

    def test_three_copies_are_one_case_not_a_pattern(self):
        result = dl.lessons([self.example.copy() for _ in range(3)], TODAY)
        self.assertEqual(result["unique_cases_by_class"], {"cyber": 1})
        self.assertFalse(any(row["repeated"] for row in result["drills"]))

    def test_conflicts_and_renamed_duplicate_citations_require_review(self):
        altered = dict(self.example, summary="Correction pending")
        alias = dict(self.example, id="US-TEST-20210507",
                     sources=[self.example["sources"][0].rstrip("/") + "/?copy=1#section"])
        for variant in (altered, alias):
            with self.subTest(case=variant["id"]), self.assertRaises(ValueError):
                dl.lessons([self.example, variant], TODAY)

    def test_no_cyber_inference_from_outage_or_unknown(self):
        unknown = dict(self.example, cause="unknown", observations=["service_interruption"])
        self.assertEqual(dl.lessons([unknown], TODAY)["drills"], [])
        for cause in ("unknown", "non_cyber"):
            for tag in ("ransomware", "mfa_gap", "data_acquisition"):
                with self.subTest(cause=cause, tag=tag), self.assertRaises(ValueError):
                    dl.lessons([dict(unknown, cause=cause, observations=[tag])], TODAY)

    def test_unsupported_claims_and_citations_rejected(self):
        for changes in ({"observations": ["speculation"]}, {"sources": []}, {"summary": " "},
                        {"date": "2099-01-01"}, {"cause": "presumed"}, {"date_kind": "estimated"},
                        {"sources": ["http://www.gao.gov/report"]},
                        {"sources": ["https://www.gao.gov.example.org/report"]},
                        {"sources": ["https://www.sec.gov/"]}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                dl.lessons([dict(self.example, **changes)], TODAY)


class ControlEvidence(unittest.TestCase):
    def test_all_five_controls_require_recent_complete_results(self):
        records = {"access": {"inventory": 5, "enforced": 5, "inventory_complete": True},
                   "restore": {"isolated_copy": True, "restore_verified": True, "within_target": True},
                   "continuity": {"offline_exercised": True, "reconciled": True},
                   "change": {"rollback_exercised": True, "service_verified": True},
                   "exposure": {"audit_trail_verified": True, "exposure_reviewed": True}}
        for control, fields in records.items():
            record = dict(fields, checked_on=str(TODAY))
            with self.subTest(control=control):
                self.assertEqual(dl.assess(control, record, TODAY), "pass")
                self.assertEqual(dl.assess(control, dict(record, checked_on=str(TODAY-timedelta(days=30))), TODAY), "pass")
                for stamp in (str(TODAY-timedelta(days=31)), str(TODAY+timedelta(days=1)), "yesterday", None):
                    self.assertEqual(dl.assess(control, dict(record, checked_on=stamp), TODAY), "unknown")
                for key in fields:
                    self.assertEqual(dl.assess(control, dict(record, **{key: None}), TODAY), "unknown")
                    if control != "access":
                        self.assertEqual(dl.assess(control, dict(record, **{key: False}), TODAY), "gap")
                        self.assertEqual(dl.assess(control, dict(record, **{key: 1}), TODAY), "unknown")
                if control == "access":
                    self.assertEqual(dl.assess(control, dict(record, enforced=4), TODAY), "gap")
        report = offline(pair(), evidence={k: dict(v, checked_on=str(TODAY)) for k, v in records.items()})
        self.assertTrue(all(d["supplied_evidence"] == "pass" for d in report["historical"]["drills"]))
        self.assertNotIn("inventory_complete", json.dumps(report))

    def test_partial_or_impossible_access_counts_never_pass(self):
        record = dict(inventory=2, enforced=2, inventory_complete=True, checked_on=str(TODAY))
        for wrong in ({"inventory_complete": False}, {"inventory": 0}, {"enforced": 3},
                      {"enforced": -1}, {"enforced": True}, {"inventory": 2.0}):
            self.assertEqual(dl.assess("access", dict(record, **wrong), TODAY), "unknown")


class NoticeWindows(unittest.TestCase):
    def test_repeated_support_and_withdrawal_even_if_notice_feed_is_offline(self):
        prior = dl.build(NOW-timedelta(hours=1), fetch=None)
        control = next(row for row in prior["historical"]["drills"] if row["control"] == "access")
        added = control["cases"].pop()
        control["repeated"] = False
        prior["catalog_sha256"] = "a"*64
        new = dl.build(NOW, fetch=None, prior=prior)
        change, = new["historical_change"]["changes"]
        self.assertEqual(change["added_support"], [added])
        self.assertFalse(change["previously_repeated"])
        self.assertTrue(change["now_repeated"])
        self.assertEqual(new["change"]["status"], "no_comparable_prior")
        prior["generated_at"] = (NOW+timedelta(hours=1)).isoformat()
        removed, = dl.compare_lessons(prior, new)["changes"]
        self.assertEqual(removed["withdrawn_support"], [added])
        self.assertFalse(removed["now_repeated"])

    def test_no_repeated_alerts_or_guessing_on_malformed_history(self):
        prior = offline(pair(), now=NOW-timedelta(hours=1))
        current = offline(pair(), prior=prior)
        self.assertEqual(current["historical_change"]["changes"], [])
        for bad in [None, {}, current, dict(prior, historical={"drills":[{}]})]:
            self.assertEqual(dl.compare_lessons(current, bad)["status"], "no_comparable_prior")

    def test_query_only_complete_pacific_days_no_sensitive_columns(self):
        # 00:30 UTC is still the preceding local day.
        now = datetime(2026, 12, 25, 0, 30, tzinfo=timezone.utc)
        result = offline(pair(), now=now)
        url = result["notices"]["query"]
        self.assertEqual(url, dl.query(TODAY))
        params = parse_qs(urlsplit(url).query)
        self.assertEqual(set(params["$select"][0].split(",")),
                         {"id", "datesubmitted", "databreachcause", "cyberattacktype", "industrytype"})
        self.assertIn(str(TODAY-timedelta(days=180)), params["$where"][0])
        self.assertIn("< '2026-12-24T00:00:00'", params["$where"][0])
        self.assertEqual(params["$limit"], ["1001"])

    def test_adjacent_windows_partition_boundary_days_and_limit_scope(self):
        rows = [notice(i, day) for i, day in enumerate([1, 90, 91, 180], 1)]
        rows += [notice(5, 1, sector="Retail"), notice(6, 1, cause="Theft"),
                 notice(7, 90, method="withheld", sector="Government")]
        recent, old = dl.summarize_notices(rows, TODAY)["windows"]
        self.assertEqual((recent["total_notices"], recent["cyber_notices"]), (4, 3))
        self.assertEqual((old["total_notices"], old["cyber_notices"]), (2, 2))
        self.assertEqual(recent["types"], {"Ransomware": 2, "Unclassified": 1})
        self.assertEqual(date.fromisoformat(old["through"])+timedelta(days=1), date.fromisoformat(recent["from"]))

    def test_duplicate_id_never_inflates_aggregate_or_queue(self):
        rows = pair()
        duplicate = dict(rows[0], id=1)
        self.assertEqual(dl.summarize_notices(rows + [duplicate], TODAY), dl.summarize_notices(rows, TODAY))
        with self.assertRaises(ValueError):
            dl.summarize_notices(rows + [dict(duplicate, industrytype="Government")], TODAY)

    def test_empty_truncated_out_of_range_and_bad_payloads_fail_closed(self):
        for rows in ([], {}, [notice(1, 0)], [notice(1, 181)], [notice("bad", 3)],
                     [notice(1, 1)] * 1001, [None], [{"id": "2"}]):
            with self.subTest(size=len(rows)):
                result = offline(rows)
                self.assertEqual(result["status"], "coverage_incomplete")
                self.assertEqual(result["notices"]["status"], "unavailable")
                self.assertEqual(result["change"]["status"], "no_comparable_prior")

    def test_stale_or_sparse_windows_never_generate_prompts(self):
        stale = [notice(i, 31 if i < 5 else 110, "Ransomware" if i < 5 else "Other") for i in range(10)]
        for rows in (stale, pair(new_size=4), pair(old_size=4)):
            data = dl.summarize_notices(rows, TODAY)
            self.assertEqual(data["status"], "stale_or_sparse")
            self.assertEqual(data["review_queue"], [])

    def test_out_of_scope_submission_cannot_mask_stale_data(self):
        rows = [notice(i+1, 31 if i < 5 else 110, "Ransomware" if i < 5 else "Other") for i in range(10)]
        rows.append(notice(11, 1, sector="Retail"))
        data = dl.summarize_notices(rows, TODAY)
        self.assertEqual(data["status"], "stale_or_sparse")
        self.assertEqual(data["latest_in_scope"], str(TODAY-timedelta(days=31)))
        self.assertEqual(data["review_queue"], [])

    def test_counts_and_share_must_both_rise(self):
        for rows in (pair(2, 0), pair(3, 2), pair(4, 2, 10, 5), pair(4, 2, 15, 5)):
            self.assertEqual(dl.summarize_notices(rows, TODAY)["review_queue"], [])
        data = dl.summarize_notices(pair(), TODAY)
        self.assertEqual(data["review_queue"], [{"notice_category": "Ransomware", "recent": 3,
                                                  "previous": 1, "review_drill": "restore"}])

    def test_prior_change_suppression_and_removed_categories(self):
        before = offline(pair(1), now=NOW-timedelta(hours=2))
        first = offline(pair(), now=NOW-timedelta(hours=1), prior=before)
        self.assertEqual(first["change"]["new_review_categories"], ["Ransomware"])
        self.assertTrue(first["change"]["aggregate_changed"])
        self.assertFalse(first["change"]["window_moved"])
        same = offline(pair(), prior=first)
        self.assertEqual(same["change"]["new_review_categories"], [])
        self.assertFalse(same["change"]["aggregate_changed"])
        removed = offline(pair(1), now=NOW+timedelta(days=1), prior=same)
        self.assertEqual(removed["change"]["removed_review_categories"], ["Ransomware"])
        self.assertTrue(removed["change"]["window_moved"])

    def test_wrong_publisher_schema_or_sparse_prior_is_not_comparable(self):
        prior = offline(pair(), now=NOW-timedelta(hours=1))
        for wrong in (dict(prior, schema="different"), dict(prior, notices=dict(prior["notices"], source="other")),
                      dict(prior, notices=dict(prior["notices"], sectors=["Retail"])), offline([])):
            self.assertEqual(offline(pair(), prior=wrong)["change"]["status"], "no_comparable_prior")

    def test_future_simultaneous_naive_or_malformed_priors_are_rejected(self):
        prior = offline(pair(), now=NOW-timedelta(hours=1))
        self.assertTrue(dl.comparable_prior(prior, NOW))
        for stamp in (NOW, NOW+timedelta(seconds=1), (NOW-timedelta(hours=1)).replace(tzinfo=None)):
            row = dict(prior, generated_at=stamp.isoformat())
            self.assertEqual(offline(pair(), prior=row)["change"]["status"], "no_comparable_prior")
        for bad in ({"review_queue": [{}]}, {"sha256": "invalid"}, {"windows": []}, {"query": "wrong"}):
            row = dict(prior, notices=dict(prior["notices"], **bad))
            self.assertEqual(offline(pair(), prior=row)["change"]["status"], "no_comparable_prior")

    def test_cli_offline_skips_all_fetches(self):
        with patch("sys.argv", ["defense_learning.py", "--offline", "--output", "unused.json"]), \
                patch.object(dl, "read_feed", side_effect=AssertionError("unexpected fetch")), \
                patch.object(dl.Path, "mkdir"), patch.object(dl.Path, "write_text") as write, \
                patch("builtins.print"):
            dl.main()
        data = json.loads(write.call_args.args[0])
        self.assertEqual(data["network_actions"], "none")
        self.assertEqual(data["notices"]["status"], "offline")
        self.assertEqual(data["status"], "coverage_incomplete")
        self.assertTrue(data["historical"]["drills"])

    def test_cli_rejects_controls_in_network_mode(self):
        with patch("sys.argv", ["defense_learning.py", "--controls", "private.json", "--output", "unused.json"]), \
                patch.object(dl.Path, "read_bytes", return_value=b"{}"), \
                patch.object(dl, "read_feed", side_effect=AssertionError("unexpected fetch")), \
                patch("sys.stderr"), self.assertRaises(SystemExit) as exit_code:
            dl.main()
        self.assertEqual(exit_code.exception.code, 2)

    def test_disabled_or_unavailable_fetch_preserves_history_without_stale_replay(self):
        prior = offline(pair(), now=NOW-timedelta(hours=1))
        for error in (PermissionError("disabled"), TimeoutError(), HTTPError(dl.SOURCE, 403, "denied", {}, None)):
            def blocked(url):
                raise error
            result = dl.build(NOW, fetch=blocked, prior=prior)
            self.assertEqual(result["notices"]["status"], "unavailable")
            self.assertEqual(result["status"], "coverage_incomplete")
            self.assertEqual(result["change"]["status"], "no_comparable_prior")
            self.assertEqual(result["historical"], prior["historical"])
            self.assertNotIn("review_queue", result["notices"])
        self.assertEqual(prior["notices"]["sha256"], sha256(json.dumps(pair()).encode()).hexdigest())


if __name__ == "__main__":
    unittest.main()
