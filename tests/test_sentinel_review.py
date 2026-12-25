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
