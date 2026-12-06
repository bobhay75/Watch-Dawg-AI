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
    parser.add_argument("--edition", choices=PACKAGES, default="consumer",
                        help="Match the installed Consumer or Managed preview package")
    args = parser.parse_args()
    package = PACKAGES[args.edition]
    expected_hash = sha256(args.apk)
    model = adb(args.serial, "shell", "getprop", "ro.product.model")
    device = adb(args.serial, "shell", "getprop", "ro.product.device")
    if model != "Pixel 7 Pro" or device != "cheetah":
        raise SystemExit("The selected device must identify as a Google Pixel 7 Pro")
    for flag in ("ro.boot.qemu", "ro.kernel.qemu"):
        if adb(args.serial, "shell", "getprop", flag) not in {"", "0"}:
            raise SystemExit("Emulator evidence cannot satisfy this preflight")
    package_paths = adb(args.serial, "shell", "pm", "path", "--user", "0", package).splitlines()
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

    print(json.dumps({
        "schema": "watchdawg.pixel-build-preflight.v1",
        "scope": "device_and_installed_artifact",
        "model": model,
        "device": device,
        "android_release": adb(args.serial, "shell", "getprop", "ro.build.version.release"),
        "android_sdk": adb(args.serial, "shell", "getprop", "ro.build.version.sdk"),
        "android_build_id": adb(args.serial, "shell", "getprop", "ro.build.id"),
        "security_patch": adb(args.serial, "shell", "getprop", "ro.build.version.security_patch"),
        "package": package,
        "installed_apk_sha256": expected_hash,
    }, indent=2))


if __name__ == "__main__":
    main()
