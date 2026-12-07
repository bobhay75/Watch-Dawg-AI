"""Record a read-only Pixel 7 Pro preflight for a specifically authorized ADB target."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory


PACKAGES = {
    "consumer": "com.bobsome1.watchdawg.sensor",
    "consumer-vpn-preview": "com.bobsome1.watchdawg.sensor.vpnpreview",
    "managed-preview": "com.bobsome1.watchdawg.sensor.managed",
}


def adb(serial, *args):
    try:
        result = subprocess.run(["adb", "-s", serial, *args], capture_output=True, text=True,
                                check=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        raise SystemExit("The selected ADB target could not complete the read-only preflight") from None
    return result.stdout.strip()


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True, help="ADB selector for the authorized physical device")
    parser.add_argument("--apk", required=True, type=Path, help="Exact single APK installed for this test")
    parser.add_argument("--expected-sha256", help="APK SHA-256 from the independently trusted test artifact")
    parser.add_argument("--edition", choices=PACKAGES, default="consumer",
                        help="Match the installed build edition and package")
    args = parser.parse_args()
    package = PACKAGES[args.edition]
    if args.expected_sha256 is not None and not re.fullmatch(r"[0-9a-fA-F]{64}", args.expected_sha256):
        parser.error("--expected-sha256 must be 64 hexadecimal characters")
    expected_hash = sha256(args.apk)
    if args.expected_sha256 is not None and expected_hash != args.expected_sha256.lower():
        raise SystemExit("The supplied APK does not match the independently provided SHA-256")
    model = adb(args.serial, "shell", "getprop", "ro.product.model")
    device = adb(args.serial, "shell", "getprop", "ro.product.device")
    if model != "Pixel 7 Pro" or device != "cheetah":
        raise SystemExit("The selected device must identify as a Google Pixel 7 Pro")
    for flag in ("ro.boot.qemu", "ro.kernel.qemu"):
        if adb(args.serial, "shell", "getprop", flag) not in {"", "0"}:
            raise SystemExit("Emulator evidence cannot satisfy this preflight")
    package_path_command = ("shell", "pm", "path", "--user", "0", package)
    package_paths = adb(args.serial, *package_path_command).splitlines()
    if len(package_paths) != 1 or not package_paths[0].startswith("package:"):
        raise SystemExit("Expected one base APK installed for the primary Android user")
    installed = package_paths[0].removeprefix("package:")
    if (not re.fullmatch(r"/data/app/[A-Za-z0-9_~+/=.-]+/base\.apk", installed)
            or ".." in PurePosixPath(installed).parts):
        raise SystemExit("ADB did not report a supported installed APK path")

    with TemporaryDirectory(prefix="watch-dawg-pixel-") as temporary:
        base_apk = Path(temporary, "base.apk")
        adb(args.serial, "pull", installed, str(base_apk))
        if sha256(base_apk) != expected_hash:
            raise SystemExit("The installed APK does not match the supplied artifact")

    def property_value(name):
        return adb(args.serial, "shell", "getprop", name) or None

    # Some Android builds do not ship getconf. Preserve that as unavailable evidence.
    page_size = adb(args.serial, "shell", "getconf PAGE_SIZE 2>/dev/null || true")

    record = {
        "schema": "watchdawg.pixel-build-preflight.v1",
        "scope": "device_and_installed_artifact",
        "model": model,
        "device": device,
        "manufacturer": property_value("ro.product.manufacturer"),
        "abi": property_value("ro.product.cpu.abi"),
        "verified_boot_state": property_value("ro.boot.verifiedbootstate"),
        "page_size_bytes": int(page_size) if re.fullmatch(r"[1-9][0-9]{0,6}", page_size) else None,
        "edition": args.edition,
        "android_release": adb(args.serial, "shell", "getprop", "ro.build.version.release"),
        "android_sdk": adb(args.serial, "shell", "getprop", "ro.build.version.sdk"),
        "android_build_id": adb(args.serial, "shell", "getprop", "ro.build.id"),
        "security_patch": adb(args.serial, "shell", "getprop", "ro.build.version.security_patch"),
        "package": package,
        "installed_apk_sha256": expected_hash,
        "independent_apk_checksum_checked": args.expected_sha256 is not None,
    }
    if adb(args.serial, *package_path_command).splitlines() != package_paths:
        raise SystemExit("The installed package changed during preflight")
    print(json.dumps(record, indent=2))


if __name__ == "__main__":
    main()
