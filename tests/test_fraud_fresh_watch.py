import os
import unittest
from datetime import datetime, timezone
from unittest.mock import patch, Mock
from urllib.request import Request
from fraud_sentinel import fresh_watch as fw


class MonthTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_central_month(self):
        self.assertEqual(fw.window(datetime(2027,1,1,4,tzinfo=timezone.utc)), ("2026-12-01","2026-12-31"))
        self.assertEqual(fw.window(datetime(2027,1,1,6,tzinfo=timezone.utc)), ("2027-01-01","2027-01-01"))

    def test_no_response_cache(self):
        with patch.object(fw, 'urlopen') as opener:
            for _ in range(2):
                req = Request(fw.transactions.URL)
                fw.fresh_open(req)
                self.assertIn("no-cache", req.get_header("Cache-control"))
            self.assertEqual(opener.call_count, 2)

    def sample(self, fetch):
        return fw.live("2026-12-01","2026-12-23",lambda s,e,limit:
          {"awards":[{"generated_internal_id":"CONT_AWD_MOCK","source_url":"https://example.org"}],
           "raw_response_sha256":"1"*64,"has_more":True},fetch)

    def test_actual_dates_and_pagination(self):
        def fetch(body):
            rows = [("a","2026-12-01"),("b","2026-11-30")] if body["page"] == 1 else [
                ("a","2026-12-01"),("c","2026-12-23"),("d",None),("e","2026-12-24")]
            return {"results":[{"id":i,"action_date":d} for i,d in rows],
                    "page_metadata":{"hasNext":body["page"] == 1}}
        row=self.sample(fetch)["rows"][0]
        self.assertEqual([row[k] for k in ("received","distinct","in_window","older","later",
                          "undated","repeated_ids","repeated_in_window")], [6,5,2,1,1,1,1,1])
        self.assertTrue(row["history_complete"])

    def test_partial_history_failure(self):
        with self.assertRaises(OSError):
            self.sample(Mock(side_effect=TimeoutError()))

    @staticmethod
    def history(body, change=""):
        n, size = body["page"], body["limit"]
        ids = list(range((n-1)*size+1, n*size+1))
        if size == 50 and n == 2 and change != "clean":
            ids[0] = 52 if change == "same_page" else 50
        if size == 75 and n == 2:
            if change == "short":
                ids.pop()
            if change == "gap":
                ids[-1] = 151
            if change == "repeat":
                ids[0] = 75
            if change == "offline":
                raise OSError("unavailable")
        rows = [{"id":str(i), "action_date":"2026-12-15" if i <= 60 else "2026-11-24"}
                for i in ids]
        if size == 75 and n == 1 and change == "conflict":
            rows[0]["federal_action_obligation"] = 1
        return {"results":rows, "page_metadata":{"page":n, "hasNext":not (
            size == 75 and n == 2 and change == "ended")}}

    def test_unequal_page_sizes_recover_one_missing_action(self):
        fetch = Mock(side_effect=self.history)
        row = self.sample(fetch)["rows"][0]
        self.assertEqual([(c.args[0]["limit"], c.args[0]["page"]) for c in fetch.call_args_list],
                         [(50,1),(50,2),(50,3),(75,1),(75,2)])
        self.assertEqual([row[k] for k in ("received","raw_distinct","raw_in_window",
                         "distinct","in_window","older","repeated_ids")], [150,149,59,150,60,90,1])
        self.assertFalse(row["history_complete"])
        evidence = row["reconciliation"]
        self.assertEqual(evidence["shared_identical"], 149)
        self.assertEqual(evidence["additional"], 1)
        self.assertEqual(evidence["overlap"][0]["pages"], [1,2])
        self.assertEqual(len(evidence["page_sha256"]), 2)
        self.assertEqual(len(row["page_sha256"]), 3)

    def test_no_second_fetch_when_clean(self):
        fetch = Mock(side_effect=lambda body: self.history(body,"clean"))
        row = self.sample(fetch)["rows"][0]
        self.assertEqual(fetch.call_count, 3)
        self.assertEqual(row["distinct"], 150)
        self.assertIsNone(row["reconciliation"])

    def test_ambiguous_overlap_rejected(self):
        for change in ("gap","conflict","short","repeat","ended","same_page"):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.sample(lambda b: self.history(b,change))
        with self.assertRaises(OSError):
            self.sample(lambda b: self.history(b,"offline"))

    def test_no_infinite_fallback(self):
        fb = Mock()
        with patch.dict(os.environ, {"GITHUB_ACTIONS":"true"}), self.assertRaises(OSError):
            fw.run(Mock(side_effect=OSError()),fb)
        fb.assert_not_called()

    def test_fallback_after_source_failure_only(self):
        fb=Mock(return_value={"new":True})
        direct=Mock(side_effect=OSError())
        self.assertTrue(fw.run(direct,fb)["new"])
        self.assertEqual(fb.call_args, direct.call_args)
        with self.assertRaises(ValueError):
            fw.run(Mock(side_effect=ValueError()),fb)
        self.assertEqual(fb.call_count,1)

    def test_fail_closed(self):
        with self.assertRaises(RuntimeError):
            fw.run(Mock(side_effect=OSError()),Mock(side_effect=RuntimeError()))

    def test_repeated_invocation_fetches_again(self):
        primary = Mock(side_effect=[1,2])
        self.assertEqual([fw.run(primary),fw.run(primary)], [1,2])
