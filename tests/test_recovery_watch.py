"""Offline checks for the production health projection, controller and receipt rejection."""
from contextlib import redirect_stdout
from copy import deepcopy
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import recovery_watch as watch
from sentinel import monitor_gate as gate


NOW = datetime(2026, 12, 31, 3, 15, tzinfo=timezone.utc)
RUN = dict(sha="1"*40, run_id="42", run_attempt="3", ref="refs/heads/main")
HASH = "a"*64


def health():
    # A private synthetic input to exercise the renderer. No worker, external
    # transport, operational artifact path or actual incident is involved.
    checks = {name: {"state": "observed", "gaps": [], "sha256": gate.digest(name)}
              for name in gate.COLLECTORS}
    checks["regional"].update(state="partial", gaps=["ioda_bgp"])
    return dict(run=dict(RUN), at=NOW.isoformat(), mode="live", kind="health", checks=checks)


def renderer(doc):
    return gate.EvidenceGate(RUN, gate.digest(doc), clock=lambda: NOW)


class HealthProjectionTests(unittest.TestCase):
    def test_scoped_projection_across_private_channels(self):
        doc = health()
        boundary = renderer(doc)
        for channel in ("report", "api"):
            report = json.loads(boundary.render(doc, channel))
            self.assertEqual(report["scope"], "monitor_health_only")
            self.assertEqual(report["coverage"], "incomplete")
            for field in ("event_verified", "all_clear", "public_release_approved"):
                self.assertIs(report[field], False)
            self.assertEqual({item["collector"] for item in report["checks"]}, set(gate.COLLECTORS))
        rows = list(csv.DictReader(io.StringIO(boundary.render(doc, "export"))))
        self.assertEqual(len(rows), len(gate.COLLECTORS))
        self.assertTrue(all(row["coverage"] == "incomplete" for row in rows))
        dashboard = boundary.render(doc, "dashboard")
        self.assertIn("ioda_bgp", dashboard)
        self.assertIn("incomplete", dashboard.lower())

    def test_even_all_observed_has_no_release_authority(self):
        doc = health()
        doc["checks"]["regional"].update(state="observed", gaps=[])
        boundary = renderer(doc)
        for channel in ("publisher", "alert", "all_clear", "alternate"):
            with self.subTest(channel=channel), self.assertRaises(PermissionError):
                boundary.render(doc, channel)
        self.assertFalse(json.loads(boundary.render(doc, "api"))["all_clear"])

    def test_digest_valid_but_evidence_invalid(self):
        doc = health()
        invalid = [dict(doc, mode=mode) for mode in ("fixture", "canary", "replay")]
        invalid += [dict(doc, kind="incident"), dict(doc, extra="hidden"),
                    dict(doc, at=(NOW-timedelta(minutes=16)).isoformat()),
                    dict(doc, at=(NOW+timedelta(seconds=1)).isoformat()),
                    dict(doc, at=NOW.replace(tzinfo=None).isoformat()),
                    dict(doc, run=dict(RUN, run_attempt="4"))]
        for change in ({"state":"observed"}, {"gaps":[]}, {"gaps":["=untrusted"]},
                       {"sha256":"short"}, {"extra":"untrusted"}, {"state":"unrecognized"}):
            bad = deepcopy(doc)
            bad["checks"]["regional"].update(change)
            invalid.append(bad)
        bad = deepcopy(doc)
        del bad["checks"]["regional"]
        invalid.append(bad)
        for index, item in enumerate(invalid):
            boundary = renderer(item)
            for channel in gate.CHANNELS:
                with self.subTest(case=index, channel=channel), self.assertRaises(PermissionError):
                    boundary.render(item, channel)

    def test_malformed_run_identifiers_block_even_with_matching_digest(self):
        for identity in ({}, dict(RUN, run_attempt="0"), dict(RUN, sha="local"),
                         dict(RUN, ref="refs/tags/v1"), dict(RUN, run_id=-1)):
            doc = dict(health(), run=identity)
            boundary = gate.EvidenceGate(identity, gate.digest(doc), clock=lambda: NOW)
            with self.subTest(identity=identity), self.assertRaises(PermissionError):
                boundary.render(doc, "dashboard")

    def test_held_digest_catches_post_decision_edit(self):
        doc = health()
        boundary = renderer(doc)
        doc["checks"]["regional"].update(state="observed", gaps=[])
        with self.assertRaises(PermissionError):
            boundary.render(doc, "report")

    def test_loopback_health_projection_and_substitution(self):
        doc = health()
        result = gate.verify_http(renderer(doc), doc)
        self.assertEqual(result["health"], 200)
        self.assertEqual(result["substituted_fixture"], 403)

    def test_private_negative_controls_have_no_successful_release(self):
        control = gate.challenge(health(), NOW)
        self.assertGreaterEqual(control["rejections"], 7 * len(gate.CHANNELS))
        self.assertGreaterEqual(control["lineage_rejections"], 3)
        self.assertEqual(control["unexpected_admissions"], 0)
        self.assertIs(control["external_delivery"], False)

    def test_shared_lineage_copied_stale_missing_and_disagreeing_sources_blocked(self):
        row = dict(mode="live", source="ioda_bgp", verified=True, complete=True, sha256=HASH,
                   at=NOW.isoformat(), scope="MO", metric="regional_signal", value=10, window="utc-a")
        other = dict(row, source="atlas", sha256="b"*64)
        for change in ({"source":"ioda_ping"}, {"sha256":HASH}, {"source":"unknown"}, {"scope":"US"},
                       {"value":11}, {"value":[]}, {"source":{}}, {"scope":["MO"]}, {"window":"utc-b"}, {"complete":False}, {"value":None},
                       {"mode":"fixture"}, {"verified":False}, {"sha256":None},
                       {"at":(NOW-timedelta(hours=1)).isoformat()}):
            with self.subTest(change=change):
                self.assertTrue(gate.corroboration_blockers([row, dict(other, **change)], NOW))


class ControllerTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_receipt_rejects_missing_fixture_stale_and_over_budget(self):
        base = {"start": NOW.isoformat(), "end": NOW.isoformat(), "requests":1,
                "receipt": {"mode":"live", "status":"successful", "exit_code":0, "raw_sha256":HASH,
                            "finished_at":NOW.isoformat(), "replayed":True}}
        for item in (dict(base, receipt={}), dict(base, requests=0), dict(base, requests=True), dict(base, requests=43),
                     dict(base, receipt=dict(base["receipt"], exit_code=False)),
                     dict(base, start=(NOW-timedelta(hours=1)).isoformat()),
                     dict(base, receipt=dict(base["receipt"], mode="canary")),
                     dict(base, receipt=dict(base["receipt"], replayed=False)),
                     dict(base, receipt=dict(base["receipt"], raw_sha256=""))):
            with self.subTest(item=item):
                result = watch.check("eonet", item, NOW)
                self.assertNotEqual(result["state"], "observed")
                self.assertTrue(result["gaps"])

    def test_isolated_timeout_does_not_capture_secrets_or_permit_observation(self):
        expiry = subprocess.TimeoutExpired(["example", "secret-marker"], 1)
        with patch.dict(os.environ, WATCH_DAWG_RADAR_TOKEN="secret-marker", GITHUB_TOKEN="private"), \
                patch.object(watch.subprocess, "run", side_effect=expiry) as run:
            result = watch.invoke("eonet", self.folder / "dead.json")
        self.assertEqual(result["failure"], "TimeoutExpired")
        self.assertNotIn("secret-marker", json.dumps(result))
        self.assertNotIn("GITHUB_TOKEN", run.call_args.kwargs["env"])
        self.assertNotIn("WATCH_DAWG_RADAR_TOKEN", run.call_args.kwargs["env"])
        self.assertEqual(run.call_args.kwargs["timeout"], watch.BUDGET["eonet"])
        self.assertEqual(watch.check("eonet", result, NOW)["state"], "unavailable")

    def test_unresolved_gaps_survive_worker_failure_until_observed(self):
        first = {"start": NOW.isoformat(), "end": NOW.isoformat()}
        gaps = {"state":"partial", "gaps":["ioda_bgp"]}
        prior = watch.transition("regional", first, gaps, {}, NOW)
        outage = watch.transition("regional", first, {"state":"unavailable", "gaps":["collector_failure"]},
                                  {"regional":prior}, NOW+timedelta(minutes=2))
        self.assertEqual(outage["resolved_ms"], [])
        self.assertIn("ioda_bgp", outage["gap_since"])
        recovered = watch.transition("regional", first, {"state":"observed","gaps":[]},
                                     {"regional":outage}, NOW+timedelta(minutes=4))
        self.assertEqual(sorted(recovered["resolved_ms"]), [120000, 240000])

    def test_forged_probe_summary_and_unauthorized_radar_cannot_clear_gaps(self):
        from scripts.regional_internet_evidence import MIN_PROBES, OZARKS_BOX, atlas_url
        atlas = dict(status="retrieved_sample", sample_size=MIN_PROBES, scope_box=list(OZARKS_BOX),
                     status_snapshot=dict(status="retrieved", sha256=HASH, connected=3, disconnected=1),
                     sources={label.lower(): dict(status="retrieved", count=count, sha256=HASH,
                                                  url=atlas_url(OZARKS_BOX, label))
                              for label, count in [("Connected", 3), ("Disconnected", 1)]})
        doc = dict(mode="live", coverage_gaps=[], independent_regional_probe_sample_available=True,
                   local_coverage=dict(threshold_met=True, observed=MIN_PROBES, required=MIN_PROBES),
                   sources=dict(atlas_ozarks=atlas, cloudflare_radar_outages=dict(status="retrieved",
                                api_status="not_queried_auth_required")))
        row = dict(start=NOW.isoformat(), end=NOW.isoformat(), requests=5, receipt=doc)
        self.assertEqual(watch.check("regional", row, NOW)["gaps"],
                         ["atlas_ozarks", "cloudflare_radar_outages", "unverified_matched_windows"])

    def test_bounded_backoff_cooldown_then_recovery(self):
        result = {"start": (NOW-timedelta(seconds=1)).isoformat(), "end": NOW.isoformat()}
        failed = {"state":"unavailable", "gaps":["collector_failure"]}
        old = {}
        for i in range(105):
            item = watch.transition("regional", result, failed, old, NOW)
            if i == 0:
                self.assertEqual(item["retry_at"], 0)
            else:
                self.assertGreater(item["retry_at"], NOW.timestamp())
                self.assertLessEqual(item["retry_at"], NOW.timestamp()+7500)
            old = {"regional":item}
        self.assertLessEqual(item["failures"], 20)
        self.assertEqual(len(item["history_ms"]), 100)
        self.assertEqual(watch.transition("regional", result, {"state":"cooldown"}, old, NOW), item)
        reset = watch.transition("regional", result, {"state":"observed", "gaps":[]}, old, NOW)
        self.assertEqual((reset["failures"], reset["retry_at"]), (0,0))
        self.assertEqual(watch.metrics([1,3,2,4])["p95_ms"], 4)
        self.assertIsNone(watch.metrics([])["p50_ms"])

    def test_corrupt_stale_oversized_and_malformed_cache_forces_active_recheck(self):
        cache = self.folder / "state.json"
        state = {name: dict(failures=0, retry_at=0, history_ms=[1], last_gaps=[], last_state="observed")
                 for name in gate.COLLECTORS}
        original = dict(version=watch.STATE_VERSION, at=NOW.isoformat(), state=state, digest=gate.digest(state))
        watch.save(cache, original)
        self.assertEqual(watch.prior(cache, NOW), state)
        bad = deepcopy(state)
        bad["regional"]["failures"] = True
        for invalid in (dict(original, digest="f"*64), dict(original, at=(NOW-timedelta(days=2)).isoformat()),
                        dict(original, state=bad, digest=gate.digest(bad)), dict(original, padding="x"*60000)):
            watch.save(cache, invalid)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(watch.prior(cache, NOW), {})

    def test_checksum_correct_cooldown_without_prior_failures_is_rejected(self):
        cache = self.folder / "state.json"
        state = {name: dict(failures=0, retry_at=int(NOW.timestamp())+900, history_ms=[],
                            last_gaps=[], last_state="observed") for name in gate.COLLECTORS}
        watch.save(cache, dict(version=watch.STATE_VERSION, at=NOW.isoformat(), state=state,
                               digest=gate.digest(state)))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(watch.prior(cache, NOW), {})

    def test_simultaneous_regional_gaps_keep_separate_actions(self):
        gaps = ["atlas_ozarks", "cloudflare_radar_outages", "unverified_matched_windows"]
        item = watch.repair_candidate("regional", gaps, self.folder)
        self.assertFalse(item["deployed"])
        self.assertEqual(item["routes"], dict(atlas_ozarks="verify_local_probe_threshold",
                         cloudflare_radar_outages="request_approved_credentials",
                         unverified_matched_windows="requery_missing_bins"))
        self.assertEqual(item["route"], "review_each_gap")
        pair = watch.repair_candidate("regional", gaps[:2], self.folder)
        self.assertEqual(pair["route"], "review_each_gap")
        self.assertEqual(pair["tests"], 6)

    def test_partial_receipt_explains_both_blockers_without_disclosing_payload(self):
        doc = dict(sources=dict(atlas_ozarks=dict(status="retrieved_sparse_sample", sample_size=4),
                   cloudflare_radar_outages=dict(api_status="not_queried_auth_required", raw="private")))
        decision = dict(state="partial", gaps=sorted(doc["sources"]))
        self.assertEqual(watch.regional_blockers(dict(receipt=doc), decision), {
            "atlas_ozarks": dict(reason="insufficient_local_probes", observed=4, required=10),
            "cloudflare_radar_outages": dict(reason="radar_read_authorization_missing")})
        doc["sources"]["cloudflare_radar_outages"]["api_status"] = "unavailable"
        doc["sources"]["atlas_ozarks"]["status"] = "incomplete"
        self.assertEqual(watch.regional_blockers(dict(receipt=doc), decision), {})
        self.assertEqual(watch.regional_blockers({}, dict(state="unavailable")), {})

    def test_repair_is_offline_review_only_and_scoped(self):
        item = watch.repair_candidate("regional", ["cloudflare_radar_outages"], self.folder)
        self.assertFalse(item["deployed"])
        self.assertEqual(item["route"], "request_approved_credentials")
        path = self.folder / item["file"]
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), item["sha256"])
        self.assertGreaterEqual(item["tests"], 4)
        for name, gaps in (("../bad", ["failure"]), ("eonet", []), ("regional", ["user input\n"])):
            with self.assertRaises(ValueError):
                watch.repair_candidate(name, gaps, self.folder)

    def test_bad_worker_and_proposal_exceptions_do_not_discard_other_results(self):
        out = self.folder / "isolated"
        state = self.folder / "state.json"
        def faulty(name, path):
            timestamp = watch.utc().isoformat()
            if name == "regional":
                raise ValueError("sensitive-marker")
            if name == "elevation":
                return {"receipt": {"mode": "live"}, "end": timestamp}
            if name == "standby":
                return dict(start=timestamp, end=timestamp, requests=1, receipt={"reading":float("nan")})
            if name == "feeds":
                return dict(start=timestamp, end="unusable clock", requests=1)
            return dict(start=timestamp, end=timestamp, requests=1, failure="TimeoutExpired")

        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=""), patch.object(watch, "identity", return_value=RUN), \
                patch.object(watch, "invoke", side_effect=faulty), \
                patch.object(watch, "repair_candidate", side_effect=RuntimeError("sensitive-marker")), \
                redirect_stdout(io.StringIO()) as log:
            self.assertNotEqual(watch.main(out, state), 0)
        self.assertNotIn("sensitive-marker", log.getvalue())
        ledger = json.loads((out / "ledger.json").read_text())
        self.assertEqual(len(ledger), len(gate.COLLECTORS))
        self.assertTrue(all(row["state"] == "unavailable" for row in ledger))
        eonet = next(row for row in ledger if row["collector"] == "eonet")
        self.assertEqual(eonet["failure"], "TimeoutExpired")
        result = json.loads((out / "results.json").read_text())
        self.assertEqual(set(result["candidates"]), set(gate.COLLECTORS))
        for item in result["candidates"].values():
            self.assertEqual(item["proposal_failed"], "RuntimeError")
            self.assertFalse(item["deployed"])
        self.assertFalse(result["release_allowed"])
        self.assertNotIn("sensitive-marker", json.dumps(result))

    def test_controller_retains_all_receipts_during_timeout_and_emits_no_green(self):
        out = self.folder / "results"
        state = self.folder / "state.json"
        def offline(name, path):
            when = watch.utc().isoformat()
            return dict(start=when, end=when, requests=None,
                        failure="TimeoutExpired" if name == "eonet" else "OSError")
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=""), patch.object(watch, "identity", return_value=RUN), \
                patch.object(watch, "invoke", side_effect=offline), redirect_stdout(io.StringIO()):
            self.assertNotEqual(watch.main(out, state), 0)
        result = json.loads((out / "results.json").read_text())
        self.assertFalse(result["coverage_complete"])
        self.assertFalse(result["release_allowed"])
        self.assertEqual(set(result["gaps"]), set(gate.COLLECTORS))
        self.assertEqual(set(watch.prior(state, watch.utc())), set(gate.COLLECTORS))
        rows = json.loads((out / "ledger.json").read_text())
        self.assertEqual({row["collector"] for row in rows}, set(gate.COLLECTORS))
        for row in rows:
            raw = (out / "receipts" / (row["collector"]+".json")).read_bytes()
            self.assertEqual(row["sha256"], sha256(raw).hexdigest())
        api = json.loads((out/"health-api.json").read_text())
        self.assertFalse(api["event_verified"])
        self.assertFalse(api["all_clear"])


if __name__ == "__main__":
    unittest.main()
