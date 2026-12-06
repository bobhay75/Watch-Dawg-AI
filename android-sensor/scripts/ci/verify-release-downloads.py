"""Compare downloaded Deep Sentinel files with an independently trusted manifest."""

import argparse
import hashlib
import json
import re
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trusted_manifest", type=Path)
    parser.add_argument("downloaded_manifest", type=Path)
    parser.add_argument("downloads", type=Path)
    args = parser.parse_args()

    try:
        trusted = args.trusted_manifest.read_bytes()
        if args.downloaded_manifest.read_bytes() != trusted:
            raise ValueError("Downloaded manifest differs from the trusted release manifest")
        manifest = json.loads(trusted)
        if (manifest.get("schema"), manifest.get("edition"), manifest.get("android_package")) != (
            "watchdawg.release-manifest.v1", "consumer", "com.bobsome1.watchdawg.sensor"
        ):
            raise ValueError("Unexpected release manifest schema, edition, or package")
        artifacts = manifest["artifacts"]
        if set(artifacts) != {"apk", "aab", "source", "sbom"}:
            raise ValueError("Manifest must include all four release artifacts")
        names = set()
        for info in artifacts.values():
            name = info["name"]
            size = info["bytes"]
            digest = info["sha256"]
            if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
                    or name in names or type(size) is not int or size <= 0
                    or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                raise ValueError("Invalid release artifact metadata")
            names.add(name)
            path = args.downloads / name
            if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
                raise ValueError(f"Missing or wrong-sized release artifact: {name}")
            with path.open("rb") as stream:
                actual = hashlib.file_digest(stream, "sha256").hexdigest()
                measured_size = stream.tell()
            if actual != digest or measured_size != size:
                raise ValueError(f"Release artifact SHA-256 mismatch: {name}")
    except (AttributeError, KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(1, f"{error}\n")

    print("Downloaded manifest and all four release artifacts match the trusted release")


if __name__ == "__main__":
    main()
