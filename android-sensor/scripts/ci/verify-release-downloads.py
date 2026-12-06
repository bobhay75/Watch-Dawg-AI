"""Compare downloaded Deep Sentinel files with an independently trusted manifest."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit


def expected_artifacts(trusted):
    manifest = json.loads(trusted)
    if (manifest.get("schema"), manifest.get("edition"), manifest.get("android_package")) != (
        "watchdawg.release-manifest.v1", "consumer", "com.bobsome1.watchdawg.sensor"
    ):
        raise ValueError("Unexpected release manifest schema, edition, or package")
    artifacts = manifest["artifacts"]
    if set(artifacts) != {"apk", "aab", "source", "sbom"}:
        raise ValueError("Manifest must include all four release artifacts")
    expected = {}
    for info in artifacts.values():
        name, size, digest = info["name"], info["bytes"], info["sha256"]
        if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
                or name == "manifest.json" or name in expected or type(size) is not int or size <= 0
                or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("Invalid release artifact metadata")
        expected[name] = (size, digest)
    acceptance = manifest.get("pixel_acceptance")
    if (not isinstance(acceptance, dict)
            or acceptance.get("schema") != "watchdawg.pixel-acceptance-evidence.v1"
            or acceptance.get("scope") != "report_completeness_and_checksums"
            or acceptance.get("edition") != "consumer"
            or acceptance.get("apk_sha256") != artifacts["apk"]["sha256"]
            or not all(isinstance(acceptance.get(key), str)
                       and re.fullmatch(r"[0-9a-f]{64}", acceptance[key])
                       for key in ("preflight_sha256", "report_sha256"))):
        raise ValueError("Manifest must bind Pixel acceptance evidence to its Consumer APK")
    return expected


def verify_files(trusted, downloaded_manifest, directory, expected):
    if downloaded_manifest.read_bytes() != trusted:
        raise ValueError("Downloaded manifest differs from the trusted release manifest")
    for name, (size, digest) in expected.items():
        path = directory / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
            raise ValueError(f"Missing or wrong-sized release artifact: {name}")
        with path.open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
            measured_size = stream.tell()
        if actual != digest or measured_size != size:
            raise ValueError(f"Release artifact SHA-256 mismatch: {name}")


def download(origin, directory, name, expected_size):
    path = directory / name
    status = subprocess.check_output([
        "curl", "--disable", "--proto", "=https", "--tlsv1.2", "--fail", "--silent",
        "--show-error", "--max-time", "60", "--max-filesize", str(expected_size),
        "--output", str(path), "--write-out", "%{http_code}", "--", f"{origin}/{name}",
    ], text=True)
    if status != "200" or path.stat().st_size != expected_size:
        raise ValueError(f"Unexpected HTTPS response or file size: {name}")
    return path


def verify_https(url, trusted, expected):
    target = urlsplit(url)
    if (target.scheme != "https" or not target.hostname or target.username is not None
            or target.password is not None or target.query or target.fragment
            or any(character.isspace() for character in url)):
        raise ValueError("Supply a direct HTTPS downloads directory without credentials, query, or fragment")
    origin = target.geturl().rstrip("/")
    with TemporaryDirectory(prefix="watch-dawg-download-check-") as temporary:
        directory = Path(temporary)
        manifest = download(origin, directory, "manifest.json", len(trusted))
        if manifest.read_bytes() != trusted:
            raise ValueError("Downloaded manifest differs from the trusted release manifest")
        for name, (size, _) in expected.items():
            download(origin, directory, name, size)
        verify_files(trusted, manifest, directory, expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trusted_manifest", type=Path)
    parser.add_argument("downloaded_manifest", type=Path, nargs="?")
    parser.add_argument("downloads", type=Path, nargs="?")
    parser.add_argument("--https", metavar="DOWNLOAD_DIRECTORY_URL")
    args = parser.parse_args()
    if args.https is not None:
        if args.downloaded_manifest is not None or args.downloads is not None:
            parser.error("Use either HTTPS or local file comparison")
    elif args.downloaded_manifest is None or args.downloads is None:
        parser.error("Provide both the downloaded manifest and local download directory")

    try:
        trusted = args.trusted_manifest.read_bytes()
        expected = expected_artifacts(trusted)
        if args.https is not None:
            verify_https(args.https, trusted, expected)
        else:
            verify_files(trusted, args.downloaded_manifest, args.downloads, expected)
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{error}\n")

    print("Downloaded manifest and all four release artifacts match the trusted release")


if __name__ == "__main__":
    main()
