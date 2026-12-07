"""Regression tests for local policy signing and release evidence checks."""

import base64
from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[2]


def load_tool(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    return tool


signer = load_tool("deep-sentinel/tools/sign-netguard-policy.py", "netguard_signer")
preflight = load_tool("android-sensor/scripts/ci/record-pixel-build.py", "pixel_preflight")
acceptance = load_tool("android-sensor/scripts/ci/verify-pixel-acceptance.py", "pixel_acceptance")
release = load_tool("android-sensor/scripts/ci/write-release-manifest.py", "release_manifest")


class NetGuardSigningTest(unittest.TestCase):
    def test_canonical_ipv6_policy_and_signature(self):
        rule = {
            "uid": 10123, "package": "org.example.udp", "signer_sha256": "a" * 64,
            "ip_version": 6, "address": "2001:db8::53", "protocol": 17, "port": 53,
            "allow_in_background": False, "dns_names": ["z.example", "a.example"], "require_dns_lease": True,
        }
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory)
            config = local / "input.json"
            key = local / "temporary.pem"
            config.write_text(json.dumps({"revision": 7, "rules": [rule]}), encoding="ascii")
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                            "ec_paramgen_curve:P-256", "-out", str(key)], check=True)
            payload = signer.read_policy(config)
            expected = (
                '{"format":"watch-dawg.netguard.rules.v1","revision":7,"rules":['
                '{"address":"2001:db8::53","allow_in_background":false,'
                '"dns_names":["a.example","z.example"],"ip_version":6,"package":"org.example.udp",'
                '"port":53,"protocol":17,"require_dns_lease":true,'
                f'"signer_sha256":"{"a" * 64}","uid":10123}}]}}'
            ).encode("ascii")
            self.assertEqual(payload, expected)
            receipt = signer.sign_policy(key, payload)
            self.assertEqual(receipt["policy_sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual(receipt["policy_json"].encode("ascii"), expected)
            public = local / "public.der"
            signature = local / "signature.der"
            public.write_bytes(base64.b64decode(receipt["signer_public_key"], validate=True))
            signature.write_bytes(base64.b64decode(receipt["signature"], validate=True))
            verify = ["openssl", "dgst", "-sha256", "-verify", str(public), "-keyform", "DER",
                      "-signature", str(signature)]
            subprocess.run(verify, input=expected, capture_output=True, check=True)
            rejected = subprocess.run(verify, input=expected.replace(b'"revision":7', b'"revision":8'),
                                      capture_output=True, check=False)
            self.assertNotEqual(rejected.returncode, 0)

    def test_udp_lease_requires_foreground_non_dns_rule(self):
        rule = {
            "uid": 10123, "package": "org.example.udp", "signer_sha256": "a" * 64,
            "ip_version": 4, "address": "192.0.2.5", "protocol": 17, "port": 51883,
            "allow_in_background": False, "require_udp_lease": True,
        }
        self.assertIs(signer.canonical_rule(rule, 1)["require_udp_lease"], True)
        for invalid in (dict(rule, port=53), dict(rule, protocol=6), dict(rule, allow_in_background=True)):
            with self.assertRaisesRegex(ValueError, "UDP leases"):
                signer.canonical_rule(invalid, 1)

    def test_tcp_lease_requires_foreground_tcp_rule(self):
        rule = {
            "uid": 10123, "package": "org.example.tcp", "signer_sha256": "a" * 64,
            "ip_version": 4, "address": "192.0.2.5", "protocol": 6, "port": 51884,
            "allow_in_background": False, "require_tcp_lease": True,
        }
        self.assertIs(signer.canonical_rule(rule, 1)["require_tcp_lease"], True)
        for invalid in (dict(rule, protocol=17), dict(rule, allow_in_background=True)):
            with self.assertRaisesRegex(ValueError, "TCP leases"):
                signer.canonical_rule(invalid, 1)

    def test_duplicate_policy_field_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "input.json"
            config.write_text('{"revision":1,"revision":2,"rules":[]}', encoding="ascii")
            with self.assertRaisesRegex(ValueError, "Duplicate"):
                signer.read_policy(config)


class PixelEvidenceTest(unittest.TestCase):
    def test_report_is_bound_to_the_isolated_apk_and_required_attachments(self):
        edition = "consumer-vpn-preview"
        package = "com.bobsome1.watchdawg.sensor.vpnpreview"
        installed = "/data/app/example/base.apk"
        with tempfile.TemporaryDirectory() as directory:
            local = Path(directory)
            apk = local / "synthetic.apk"
            apk.write_bytes(b"synthetic verifier input")
            observation = local / "synthetic-observation.txt"
            observation.write_text("Synthetic test input for the evidence checker.", encoding="ascii")
            preflight_record = local / "preflight.json"
            report = local / "report.json"
            arguments = ["record-pixel-build", "--serial", "mock-target", "--apk", str(apk),
                         "--expected-sha256", acceptance.digest(apk), "--edition", edition]
            properties = {"ro.product.model": "Pixel 7 Pro", "ro.product.device": "cheetah"}

            def mock_adb(serial, *args):
                self.assertEqual(serial, "mock-target")
                if args[:3] == ("shell", "pm", "path"):
                    self.assertEqual(args[-1], package)
                    return f"package:{installed}"
                if args[0] == "pull":
                    self.assertEqual(args[1], installed)
                    Path(args[2]).write_bytes(apk.read_bytes())
                    return ""
                if args[:2] == ("shell", "getprop"):
                    return properties.get(args[2], "")
                return ""

            mismatched = [*arguments[:6], "0" * 64, *arguments[7:]]
            with patch.object(preflight, "adb") as untouched, patch("sys.argv", mismatched):
                with self.assertRaisesRegex(SystemExit, "independently provided SHA-256"):
                    preflight.main()
                untouched.assert_not_called()

            properties["ro.boot.qemu"] = "1"
            with patch.object(preflight, "adb", side_effect=mock_adb), patch("sys.argv", arguments):
                with self.assertRaisesRegex(SystemExit, "Emulator evidence"):
                    preflight.main()
            properties.pop("ro.boot.qemu")

            def updating_adb(serial, *args):
                nonlocal installed
                result = mock_adb(serial, *args)
                if args[0] == "pull":
                    installed = "/data/app/replacement/base.apk"
                return result

            with patch.object(preflight, "adb", side_effect=updating_adb), patch("sys.argv", arguments):
                with self.assertRaisesRegex(SystemExit, "installed package changed"):
                    preflight.main()

            output = io.StringIO()
            with patch.object(preflight, "adb", side_effect=mock_adb), patch("sys.argv", arguments), redirect_stdout(output):
                preflight.main()
            self.assertNotIn("mock-target", output.getvalue())
            preflight_record.write_text(output.getvalue(), encoding="utf-8")
            attachment = {"path": observation.name, "sha256": acceptance.digest(observation)}
            cases = {name: {"status": "passed", "observed": "Synthetic", "evidence": [attachment]}
                     for name in acceptance.COMMON_CASES + acceptance.EDITION_CASES[edition]}
            results = {"schema": "watchdawg.pixel-acceptance.v1", "edition": edition,
                       "preflight_sha256": acceptance.digest(preflight_record), "cases": cases}
            report.write_text(json.dumps(results), encoding="ascii")
            verified = acceptance.verify(preflight_record, report, apk, edition)
            self.assertEqual(set(verified["required_cases_bound"]), set(cases))
            self.assertEqual(verified["report_sha256"], acceptance.digest(report))
            consumer_preflight = preflight_record.with_name("consumer-preflight.json")
            consumer_record = json.loads(output.getvalue())
            consumer_record.update(edition="consumer", package=acceptance.PACKAGES["consumer"])
            consumer_preflight.write_text(json.dumps(consumer_record), encoding="ascii")
            consumer_report = report.with_name("consumer-report.json")
            consumer_cases = {name: cases[name] for name in acceptance.COMMON_CASES}
            consumer_report.write_text(json.dumps({
                "schema": "watchdawg.pixel-acceptance.v1",
                "edition": "consumer",
                "preflight_sha256": acceptance.digest(consumer_preflight),
                "cases": consumer_cases,
            }), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "has not passed: fresh_install_and_onboarding"):
                acceptance.verify(consumer_preflight, consumer_report, apk, "consumer")

            managed_edition = "managed-preview"
            managed_preflight = json.loads(output.getvalue())
            managed_preflight.update(edition=managed_edition, package=acceptance.PACKAGES[managed_edition])
            managed_preflight_record = preflight_record.with_name("managed-preflight.json")
            managed_preflight_record.write_text(json.dumps(managed_preflight), encoding="ascii")
            managed_cases = {name: {"status": "passed", "observed": "Synthetic", "evidence": [attachment]}
                             for name in acceptance.COMMON_CASES + acceptance.EDITION_CASES[managed_edition]}
            containment = managed_cases.pop("managed_app_containment")
            managed_report = report.with_name("managed-report.json")
            managed_results = {"schema": "watchdawg.pixel-acceptance.v1", "edition": managed_edition,
                               "preflight_sha256": acceptance.digest(managed_preflight_record), "cases": managed_cases}
            managed_report.write_text(json.dumps(managed_results), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "has not passed: managed_app_containment"):
                acceptance.verify(managed_preflight_record, managed_report, apk, managed_edition)
            managed_cases["managed_app_containment"] = containment
            managed_report.write_text(json.dumps(managed_results), encoding="ascii")
            self.assertIn("managed_app_containment", acceptance.verify(
                managed_preflight_record, managed_report, apk, managed_edition)["required_cases_bound"])

            cases["vpn_dns"]["status"] = "unverified"
            report.write_text(json.dumps(results), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "has not passed: vpn_dns"):
                acceptance.verify(preflight_record, report, apk, edition)
            cases["vpn_dns"]["status"] = "passed"
            lease = cases.pop("vpn_temporary_lease")
            report.write_text(json.dumps(results), encoding="ascii")
            with self.assertRaisesRegex(ValueError, "vpn_temporary_lease"):
                acceptance.verify(preflight_record, report, apk, edition)
            cases["vpn_temporary_lease"] = lease
            report.write_text(json.dumps(results), encoding="ascii")
            observation.write_text("changed", encoding="ascii")
            with self.assertRaisesRegex(ValueError, "attachment checksum mismatch"):
                acceptance.verify(preflight_record, report, apk, edition)
            apk.write_bytes(b"wrong artifact")
            with self.assertRaisesRegex(ValueError, "Preflight must bind"):
                acceptance.verify(preflight_record, report, apk, edition)


class ReleaseBuildEvidenceTest(unittest.TestCase):
    def test_signed_payload_must_match_the_trusted_unsigned_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tree = "a" * 40
            sbom_sha256 = "b" * 64
            unsigned_apk, unsigned_aab = root / "unsigned.apk", root / "unsigned.aab"
            signed_apk, signed_aab = root / "signed.apk", root / "signed.aab"
            for path in (unsigned_apk, unsigned_aab, signed_apk, signed_aab):
                with ZipFile(path, "w") as archive:
                    archive.writestr("app/classes.dex", b"synthetic payload")
                    if path in (signed_apk, signed_aab):
                        archive.writestr("META-INF/FIXTURE.SF", b"synthetic metadata")
            (root / "BUILD-ORIGIN").write_text(
                f"artifact_status=unsigned-build-validation\nsource_tree={tree}\nsource_commit={'c' * 40}\n"
            )
            (root / "RELEASE-BUILD-SHA256SUMS").write_text(
                f"{acceptance.digest(unsigned_apk)}  outputs/apk/release/app-release-unsigned.apk\n"
                f"{acceptance.digest(unsigned_aab)}  outputs/bundle/release/app-release.aab\n"
                f"{sbom_sha256}  reports/deep-sentinel/release-sbom.json\n"
            )
            args = (root, tree, signed_apk, signed_aab, unsigned_apk, unsigned_aab, sbom_sha256)
            self.assertEqual(release.verify_build_payloads(*args)["source_tree"], tree)
            with self.assertRaisesRegex(ValueError, "identify the release tree"):
                release.verify_build_payloads(root, "d" * 40, *args[2:])
            with ZipFile(signed_apk, "w") as archive:
                archive.writestr("app/classes.dex", b"changed content")
            with self.assertRaisesRegex(ValueError, "Signed APK payload differs"):
                release.verify_build_payloads(*args)


class DistributionStagingTest(unittest.TestCase):
    def test_staging_publishes_complete_copy_and_rejects_corrupt_input(self):
        scripts = ROOT / "android-sensor/scripts/ci"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            artifacts = root / "inputs"
            artifacts.mkdir()
            manifest = {
                "schema": "watchdawg.release-manifest.v1",
                "edition": "consumer",
                "android_package": "com.bobsome1.watchdawg.sensor",
                "tag": "test-staging",
                "artifacts": {},
            }
            for kind in ("apk", "aab", "source", "sbom"):
                payload = f"Synthetic staging input {kind}".encode("ascii")
                name = f"fixture.{kind}"
                (artifacts / name).write_bytes(payload)
                manifest["artifacts"][kind] = {
                    "name": name, "bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(),
                }
            trusted = root / "trusted.json"
            trusted.write_text(json.dumps(manifest), encoding="ascii")
            stage = root / "stage"
            command = [sys.executable, str(scripts / "prepare-distribution-staging.py"),
                       str(trusted), str(artifacts)]
            missing_evidence = root / "missing-evidence"
            missing = subprocess.run([*command, str(missing_evidence)], capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("must bind Pixel acceptance", missing.stderr)
            self.assertFalse(missing_evidence.exists())

            manifest["pixel_acceptance"] = {
                "schema": "watchdawg.pixel-acceptance-evidence.v1",
                "scope": "report_completeness_and_checksums",
                "edition": "consumer",
                "apk_sha256": "0" * 64,
                "preflight_sha256": "1" * 64,
                "report_sha256": "2" * 64,
            }
            trusted.write_text(json.dumps(manifest), encoding="ascii")
            wrong_evidence = root / "wrong-evidence"
            wrong = subprocess.run([*command, str(wrong_evidence)], capture_output=True, text=True)
            self.assertNotEqual(wrong.returncode, 0)
            self.assertIn("must bind Pixel acceptance", wrong.stderr)
            self.assertFalse(wrong_evidence.exists())

            manifest["pixel_acceptance"]["apk_sha256"] = manifest["artifacts"]["apk"]["sha256"]
            trusted.write_text(json.dumps(manifest), encoding="ascii")
            subprocess.run([*command, str(stage)], capture_output=True, check=True)
            page = (stage / "index.html").read_text(encoding="utf-8")
            self.assertIn('<meta name="robots" content="noindex">', page)
            self.assertIn("Open the verified APK on Android", page)
            for entry in manifest["artifacts"].values():
                self.assertIn(f'downloads/{entry["name"]}', page)
                self.assertIn(entry["sha256"], page)
            subprocess.run([
                sys.executable, str(scripts / "verify-release-downloads.py"),
                str(trusted), str(stage / "downloads/manifest.json"), str(stage / "downloads"),
            ], capture_output=True, check=True)

            artifact = artifacts / manifest["artifacts"]["apk"]["name"]
            artifact.write_bytes(b"X" * artifact.stat().st_size)
            rejected = root / "rejected"
            result = subprocess.run([*command, str(rejected)], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SHA-256 mismatch", result.stderr)
            self.assertFalse(rejected.exists())


if __name__ == "__main__":
    unittest.main()
