"""Offline checks use synthetic receipts and the public reviewed history."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import sentinel_review as sr

NOW = datetime(2026, 12, 25, 12, tzinfo=timezone.utc)
STAMP = NOW.isoformat()


def lesson(now=NOW, prior=None):
    notices = [{"id":i,"datesubmitted":str(now.date() - timedelta(days=2 if i<6 else 100)),
                "industrytype":"Health","databreachcause":"Cyberattack","cyberattacktype":"Ransomware"}
               for i in range(12)]
    return sr.dl.build(now, fetch=lambda _:json.dumps(notices).encode(), prior=prior)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.network = {"schema":"watch-dawg-regional-internet-evidence/1","retrieved_at_utc":STAMP,
                        "sources":{"cloudflare_radar_outages":{"api_status":"not_queried_auth_required"}}}
        self.trust = {"schema":"trust-worthy-public-evidence-review-v1", "reviewed_at_utc":STAMP,
                      "execution_kind":"standalone_read_only_review","public_release_approved":False,
                      "file_receipts":{"regional-internet.json":{"sha256":self.write("regional-internet.json",self.network)}},
                      "source_reviews":sr.tw.review_regional_internet(self.network, NOW)}
        self.write("trustworthy.json",self.trust)
        self.write("defense-learning.json",lesson())

    def write(self, name, obj):
        raw=json.dumps(obj).encode()
        (self.root/name).write_bytes(raw)
        return sr.tw.digest(raw)

    def test_missing_sources_never_become_success(self):
        result=sr.review(self.root,NOW)
        self.assertEqual(set(result["open_gaps"]),set(sr.GAPS))
        self.assertEqual(result["status"],"incomplete")
        self.assertEqual(result["gaps"]["cloudflare_radar_outages"]["reason"],"authorization_required")
        self.assertIsNone(result["gaps"]["atlas_ozarks"]["shortfall"])
        self.assertEqual(result["defense"]["notices"]["recent_cyber_filings"],6)
        self.assertFalse(result["public_release_approved"])
        self.assertFalse(result["infrastructure_all_clear"])
        self.assertEqual(result["open_media_gaps"],["public_social","local_news"])

    def test_radar_access_and_page_bounds(self):
        def gap(**item):
            return sr.gap_record("cloudflare_radar_outages",sr.tw._radar_review(item,STAMP))
        for code,reason in ((401,"authorization_denied"),(403,"authorization_denied"),
                           (429,"rate_limited"),(503,"api_unavailable")):
            row=gap(api_status="unavailable",radar_api_http_status=code)
            self.assertEqual((row["status"],row["reason"]),("open",reason))
        api = {"status":"retrieved","api_status":"retrieved","method":"radar_api","sha256":"a"*64,
               "url":"https://api.cloudflare.com/client/v4/radar/annotations/outages?location=US&dateRange=7d&limit=100",
               "us_observations_7d":1,"latest_us_start_utc":STAMP,"complete_window":False}
        for size in (True, 0, 100, 101, None):
            self.assertEqual(gap(api_rows=size,**api)["status"],"open")
        self.assertEqual(gap(api_rows=1,**api)["status"],"documented")
        self.assertFalse(gap(api_rows=1,**api)["complete_window"])

    def test_hash_and_summary_mismatch_do_not_pass(self):
        self.write("regional-internet.json",dict(self.network, private="keep out"))
        result=sr.review(self.root,NOW)
        self.assertNotIn("keep out",json.dumps(result))
        self.assertEqual(result["gaps"]["atlas_ozarks"]["status"],"unknown")
        self.write("regional-internet.json",self.network)
        self.trust["source_reviews"][0]["summary"]={"bad":True}
        self.write("trustworthy.json",self.trust)
        self.assertEqual(sr.review(self.root,NOW)["cross_checks"]["regional-internet.json"]["status"],"unknown")

    def test_duplicate_claim_and_stale_or_future_evidence(self):
        for age in (7,-1):
            d=sr.review(self.root,NOW+timedelta(hours=age))
            self.assertEqual(d["defense"]["catalog"],"unknown")
            self.assertTrue(all(g["status"]=="unknown" for g in d["gaps"].values()))
        self.trust["source_reviews"].append(self.trust["source_reviews"][0])
        self.write("trustworthy.json",self.trust)
        self.assertEqual(sr.review(self.root,NOW)["cross_checks"]["regional-internet.json"]["status"],"unknown")

    def test_forged_lesson_or_invalid_totals(self):
        data=lesson()
        data["catalog_sha256"]="0"*64
        self.write("defense-learning.json",data)
        self.assertEqual(sr.review(self.root,NOW)["defense"]["catalog"],"unknown")
        data=lesson()
        data["historical"]["drills"][0]["supplied_evidence"]="pass"
        self.write("defense-learning.json",data)
        self.assertEqual(sr.review(self.root,NOW)["defense"]["catalog"],"unknown")
        data=lesson()
        data["notices"]["windows"][0]["cyber_notices"]+=1
        self.write("defense-learning.json",data)
        d=sr.review(self.root,NOW)["defense"]
        self.assertEqual(d["notices"]["status"],"inconsistent")
        self.assertEqual(d["catalog"],"replayed")

    def test_prior_correction_recomputed(self):
        prior=lesson(NOW-timedelta(hours=1))
        data=lesson(prior=prior)
        self.assertEqual(sr.defense(data,NOW,prior)["corrections"]["status"],"replayed")
        data["historical_change"]["changes"]=[{"confidential":"hidden"}]
        d=sr.defense(data,NOW,prior)
        self.assertEqual(d["corrections"]["status"],"unverified")
        self.assertNotIn("hidden",json.dumps(d))

    def test_manifest_tampering_and_symlinks(self):
        self.write("manifest.json",{"files":{}})
        result=sr.review(self.root,NOW)
        self.assertEqual(result["defense"]["catalog"],"unknown")
        (self.root/"manifest.json").unlink()
        (self.root/"trustworthy.json").unlink()
        (self.root/"trustworthy.json").symlink_to(self.root/"defense-learning.json")
        result=sr.review(self.root,NOW)
        self.assertEqual(result["cross_checks"]["regional-internet.json"]["status"],"unknown")

    def test_cli_completes_without_network_when_missing(self):
        out=self.root/"review.json"
        with patch("sys.argv",["review","--evidence-dir",str(self.root/"none"),"--output",str(out)]), patch("builtins.print"):
            sr.main()
        self.assertEqual(json.loads(out.read_text())["status"],"incomplete")


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.tw = sr.tw
        self.trust = {"reviewed_at_utc": STAMP, "public_social": self.tw.collect_social(NOW, self.social),
                      "local_news": self.tw.collect_local_news(NOW, self.news)}

    def social(self, url):
        return {"posts": [{"record": {"createdAt": STAMP, "text": "Missouri power outage"},
                            "uri": "at://private", "author": {"did": "did:private"}}]}, "a"*64

    def news(self, url):
        if url in self.tw.NEWS_DISCOVERY:
            return f'<head><link rel="alternate" type="application/rss+xml" href="{self.tw.NEWS_DISCOVERY[url]}"></head>'.encode()
        return (f'<rss><channel><item><title>Missouri power outage</title><link>{url}private</link>'
                f'<pubDate>{STAMP}</pubDate></item></channel></rss>').encode()

    def test_bounded_receipts_never_disclose_links_or_verify_claims(self):
        result = sr.media_coverage(self.trust, NOW)
        for name, expected in (("public_social", len(self.tw.SOCIAL_QUERIES)), ("local_news", len(self.tw.LOCAL_NEWS_FEEDS))):
            self.assertEqual(result[name]["status"], "documented")
            self.assertEqual(result[name]["primary_retrieved"], expected)
            self.assertEqual(result[name]["supplemental_requested"], 0)
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn("verified_claims", json.dumps(result))

    def test_primary_denials_remain_open_even_with_successful_fallback(self):
        from urllib.error import HTTPError
        def social(url):
            if url in self.tw.PUBLIC_TAGS:
                return [{"visibility": "private"}], "a"*64
            raise HTTPError(url, 403, "private", {}, None)
        def news(url):
            if url == self.tw.LOCAL_NEWS_FEEDS["springfield_daily_citizen"]:
                raise HTTPError(url, 401, "private", {}, None)
            return self.news(url)
        self.trust.update(public_social=self.tw.collect_social(NOW, social), local_news=self.tw.collect_local_news(NOW, news))
        result = sr.media_coverage(self.trust, NOW)
        a, b = result["public_social"], result["local_news"]
        self.assertEqual((a["status"], a["primary_retrieved"], a["supplemental_retrieved"]), ("open", 0, len(self.tw.PUBLIC_TAGS)))
        self.assertEqual(a["denied_codes"]["bluesky_missouri_outage"], 403)
        self.assertEqual(b["denied_codes"], {"springfield_daily_citizen": 401})
        self.assertEqual(b["status"], "open")
        self.trust["public_social"]["query_receipts"].pop()
        self.assertEqual(sr.media_coverage(self.trust, NOW)["public_social"]["missing_receipts"], 1)

    def test_old_nonempty_pages_and_no_topic_match_are_distinct(self):
        for hours, status, fresh in ((25, "open", False), (-1, "open", False), (1, "documented", True)):
            def fetch(url):
                data, digest = self.social(url)
                data["posts"][0]["record"].update(createdAt=(NOW - timedelta(hours=hours)).isoformat(),
                                                   text="Ordinary local update")
                return data, digest
            self.trust["public_social"] = self.tw.collect_social(NOW, fetch)
            result = sr.media_coverage(self.trust, NOW)["public_social"]
            self.assertEqual(result["unique_candidates"], 0)
            self.assertEqual(result["status"], status)
            self.assertEqual(bool(result["pages_with_recent_publications"]), fresh)
            self.assertEqual(bool(result["no_recent_publications"]), not fresh)

    def test_bad_receipts_cannot_document_coverage(self):
        for scope, key, updates in (
            ("public_social", "query_receipts", ({"query": "private"}, {"returned": True}, {"returned": 21},
                                                 {"response_sha256": "bad"}, {"more_pages": "no"}, {"recent_publications": True}, {"recent_publications": 2})),
            ("local_news", "publisher_receipts", ({"publisher": "private"}, {"recent_publications": 2},
                                                   {"candidate_matches": -1}, {"examined": False}, {"truncated": 0}))):
            for update in (*updates, {"url": "https://private.invalid/"}):
                with self.subTest(scope=scope, update=update), patch.dict(self.trust[scope][key][0], update):
                    result = sr.media_coverage(self.trust, NOW)
                    self.assertEqual(result[scope]["status"], "unknown")
                    self.assertNotIn("private", json.dumps(result))
            rows = self.trust[scope][key]
            with patch.dict(self.trust[scope], {key: [rows[0], *rows[:-1]]}):
                self.assertEqual(sr.media_coverage(self.trust, NOW)[scope]["status"], "unknown")
            with patch.dict(self.trust[scope], {key: rows[:-1]}):
                self.assertNotEqual(sr.media_coverage(self.trust, NOW)[scope]["status"], "documented")
            with patch.dict(self.trust[scope], {"retrieved_at_utc": (NOW - timedelta(seconds=1)).isoformat()}):
                self.assertEqual(sr.media_coverage(self.trust, NOW)[scope]["status"], "unknown")

    def test_empty_truncated_missing_and_stale(self):
        for doc, clock in ((None, NOW), ({}, NOW), (self.trust, NOW + timedelta(hours=7)), (self.trust, NOW - timedelta(seconds=1))):
            self.assertTrue(all(x["status"] == "unknown" for x in sr.media_coverage(doc, clock).values()))
        self.trust["public_social"] = self.tw.collect_social(NOW, lambda _: ({"posts":[]}, "a"*64))
        row = self.trust["local_news"]["publisher_receipts"][0]
        row.update(truncated=True, examined=self.tw.NEWS_ITEM_LIMIT, returned=self.tw.NEWS_ITEM_LIMIT+1)
        self.assertTrue(all(r["reason"] == "empty_or_partial_sample" for r in sr.media_coverage(self.trust, NOW).values()))
        row = self.trust["local_news"]["publisher_receipts"][-1]
        row["discovery_sha256"] = "invalid"
        self.assertEqual(sr.media_coverage(self.trust, NOW)["local_news"]["status"], "unknown")
