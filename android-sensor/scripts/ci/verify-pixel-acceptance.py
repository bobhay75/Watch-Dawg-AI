"""Check completeness and artifact binding of a recorded Pixel 7 Pro acceptance report."""

import argparse
import hashlib
import json
import re
from pathlib import Path, PurePosixPath


COMMON_CASES = (
    "dashboard_authentication",
    "screen_lock",
    "deadbolt_recovery",
    "evidence_export_and_integrity",
    "evidence_deletion",
    "process_restart",
    "reboot_recovery",
    "accessibility_compatibility",
    "emergency_dialer_compatibility",
    "battery_and_performance",
)
EDITION_CASES = {
    "consumer": (
        "fresh_install_and_onboarding",
        "in_place_upgrade",
        "permission_denial_and_revocation",
        "offline_reconnect",
        "alert_accuracy",
    ),
    "consumer-vpn-preview": (
        "vpn_consent",
        "vpn_ipv4_udp",
        "vpn_ipv6_udp",
        "vpn_dns",
        "vpn_temporary_lease",
        "vpn_upstream_loss",
        "vpn_stop_and_service_revocation",
        "vpn_process_termination",
        "vpn_leakage_boundary",
    ),
    "managed-preview": (
        "managed_camera",
        "managed_screen_capture",
        "managed_location",
        "managed_microphone",
        "managed_policy_recovery",
        "managed_app_containment",
    ),
}
PACKAGES = {
    "consumer": "com.bobsome1.watchdawg.sensor",
    "consumer-vpn-preview": "com.bobsome1.watchdawg.sensor.vpnpreview",
    "managed-preview": "com.bobsome1.watchdawg.sensor.managed",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_fields(pairs):
    item = {}
    for key, value in pairs:
        require(key not in item, "Duplicate JSON field in evidence")
        item[key] = value
    return item


def load_record(path):
    with path.open("rb") as stream:
        raw = stream.read(256 * 1024 + 1)
    require(len(raw) <= 256 * 1024, "Evidence record exceeds the size limit")
    data = json.loads(raw, object_pairs_hook=unique_fields)
    require(isinstance(data, dict), "Evidence record must be a JSON object")
    return data, hashlib.sha256(raw).hexdigest()


def check_attachment(base, attachment):
    require(isinstance(attachment, dict) and set(attachment) == {"path", "sha256"},
            "Evidence attachment must contain a path and SHA-256")
    name, checksum = attachment["path"], attachment["sha256"]
    require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_./-]{1,255}", name),
            "Invalid evidence attachment path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and path.parts and ".." not in path.parts, "Evidence path must stay in the report folder")
    target = (base / path).resolve()
    require(target.is_relative_to(base) and target.is_file() and target.stat().st_size > 0,
            "Evidence attachment must be a nonempty file inside the report folder")
    require(isinstance(checksum, str) and re.fullmatch(r"[0-9a-f]{64}", checksum),
            "Invalid evidence attachment SHA-256")
    require(digest(target) == checksum, "Evidence attachment checksum mismatch")


def verify(preflight_file, report_file, apk, edition):
    preflight, preflight_hash = load_record(preflight_file)
    report, report_hash = load_record(report_file)
    apk_hash = digest(apk)
    require(preflight.get("schema") == "watchdawg.pixel-build-preflight.v1"
            and preflight.get("scope") == "device_and_installed_artifact"
            and preflight.get("model") == "Pixel 7 Pro" and preflight.get("device") == "cheetah"
            and preflight.get("edition") == edition and preflight.get("package") == PACKAGES[edition]
            and preflight.get("installed_apk_sha256") == apk_hash
            and preflight.get("independent_apk_checksum_checked") is True,
            "Preflight must bind the requested edition and APK to a checked Pixel 7 Pro build")
    require(report.get("schema") == "watchdawg.pixel-acceptance.v1" and report.get("edition") == edition
            and report.get("preflight_sha256") == preflight_hash,
            "Acceptance report must reference the exact preflight and edition")
    cases = report.get("cases")
    require(isinstance(cases, dict), "Acceptance report must contain a cases object")
    required_cases = COMMON_CASES + EDITION_CASES[edition]
    folder = report_file.resolve().parent
    for name in required_cases:
        outcome = cases.get(name)
        require(isinstance(outcome, dict) and outcome.get("status") == "passed",
                f"Required physical case is missing or has not passed: {name}")
        details = outcome.get("observed")
        require(isinstance(details, str) and details.strip(), f"Missing observation for {name}")
        attachments = outcome.get("evidence")
        require(isinstance(attachments, list) and 1 <= len(attachments) <= 16,
                f"Missing or invalid evidence attachments for {name}")
        for attachment in attachments:
            check_attachment(folder, attachment)
    return {
        "schema": "watchdawg.pixel-acceptance-evidence.v1",
        "scope": "report_completeness_and_checksums",
        "edition": edition,
        "apk_sha256": apk_hash,
        "preflight_sha256": preflight_hash,
        "report_sha256": report_hash,
        "required_cases_bound": list(required_cases),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--edition", required=True, choices=EDITION_CASES)
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--preflight", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.preflight, args.report, args.apk, args.edition)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Pixel evidence check failed: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
