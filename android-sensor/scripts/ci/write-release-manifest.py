"""Verify signed Android artifacts and emit a release manifest to stdout."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


PACKAGE = "com.bobsome1.watchdawg.sensor"


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def artifact(path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"name": path.name, "bytes": stream.tell(), "sha256": digest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    parser.add_argument("--version-name", required=True)
    for name in ("apk", "aab", "source", "sbom"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--apk-cert-sha256", required=True)
    parser.add_argument("--aab-cert-sha256", required=True)
    parser.add_argument("--pixel-preflight", type=Path, required=True)
    parser.add_argument("--pixel-report", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,79}", args.tag):
        parser.error("Use a versioned tag name")
    files = {name: artifact(getattr(args, name)) for name in ("apk", "aab", "source", "sbom")}
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", item["name"])
           or item["name"] == "manifest.json" or item["bytes"] <= 0 for item in files.values()):
        parser.error("Use non-empty artifacts with portable release filenames")
    if len({item["name"] for item in files.values()}) != len(files):
        parser.error("Artifact filenames must be distinct")
    sbom = json.loads(args.sbom.read_text(encoding="utf-8"))
    component = sbom.get("metadata", {}).get("component", {})
    if (sbom.get("bomFormat"), component.get("type"), component.get("name"), component.get("version")) != (
        "CycloneDX", "application", PACKAGE, args.version_name
    ):
        raise SystemExit("SBOM package or version does not match the expected release")
    tag_ref = f"refs/tags/{args.tag}"
    commit = run("git", "rev-parse", "--verify", f"{tag_ref}^{{commit}}")
    tree = run("git", "rev-parse", "--verify", f"{commit}^{{tree}}")
    root = run("git", "rev-parse", "--show-toplevel")
    git_args = ("git", "-C", root, "-c", "tar.umask=0022", "archive", "--format=tar",
                "--prefix=watch-dawg-deep-sentinel/", commit)
    with subprocess.Popen(git_args, stdout=subprocess.PIPE) as archive:
        with subprocess.Popen(("gzip", "-n", "-9"), stdin=archive.stdout, stdout=subprocess.PIPE) as gzip:
            archive.stdout.close()
            source_digest = hashlib.file_digest(gzip.stdout, "sha256").hexdigest()
            if gzip.wait() != 0 or archive.wait() != 0:
                raise SystemExit("Could not reproduce the tagged source archive")
    if files["source"]["sha256"] != source_digest:
        raise SystemExit("Source archive does not match the tagged commit")
    verifier = Path(__file__).with_name("verify-signed-release.sh")
    subprocess.run(["bash", str(verifier), str(args.apk), str(args.aab), args.apk_cert_sha256,
                    args.aab_cert_sha256, str(args.version_code), args.version_name],
                   check=True, stdout=sys.stderr)
    pixel_verifier = Path(__file__).with_name("verify-pixel-acceptance.py")
    acceptance = json.loads(run(sys.executable, str(pixel_verifier), "--edition", "consumer",
                                "--apk", str(args.apk), "--preflight", str(args.pixel_preflight),
                                "--report", str(args.pixel_report)))
    if acceptance["apk_sha256"] != files["apk"]["sha256"]:
        raise SystemExit("Pixel acceptance does not match the signed APK")
    if any(artifact(getattr(args, name)) != info for name, info in files.items()):
        raise SystemExit("An artifact changed during verification")
    print(json.dumps({
        "schema": "watchdawg.release-manifest.v1",
        "edition": "consumer",
        "tag": args.tag,
        "source_commit": commit,
        "source_tree": tree,
        "android_package": PACKAGE,
        "version_code": args.version_code,
        "version_name": args.version_name,
        "apk_cert_sha256": args.apk_cert_sha256.lower(),
        "aab_cert_sha256": args.aab_cert_sha256.lower(),
        "artifacts": files,
        "pixel_acceptance": acceptance,
    }, indent=2))


if __name__ == "__main__":
    main()
