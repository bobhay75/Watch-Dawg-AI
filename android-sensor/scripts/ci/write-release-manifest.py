"""Verify signed Android artifacts and emit a release manifest to stdout."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile


PACKAGE = "com.bobsome1.watchdawg.sensor"


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def artifact(path):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        return {"name": path.name, "bytes": stream.tell(), "sha256": digest}



def archive_payload(path):
    entries = {}
    seen = set()
    with ZipFile(path) as archive:
        for entry in archive.infolist():
            if entry.filename in seen:
                raise ValueError(f"{path.name} contains duplicate archive entries")
            seen.add(entry.filename)
            if entry.is_dir() or re.fullmatch(
                r"META-INF/(?:MANIFEST\.MF|[^/]+\.(?:SF|RSA|DSA|EC))", entry.filename, re.IGNORECASE
            ):
                continue
            with archive.open(entry) as stream:
                entries[entry.filename] = hashlib.file_digest(stream, "sha256").hexdigest()
    return entries


def verify_build_payloads(evidence, tree, apk, aab, unsigned_apk, unsigned_aab, sbom_sha256):
    origin = dict(line.split("=", 1) for line in (evidence / "BUILD-ORIGIN").read_text().splitlines())
    if (origin.get("artifact_status") != "unsigned-build-validation" or origin.get("source_tree") != tree
            or not re.fullmatch(r"[0-9a-f]{40}", origin.get("source_commit", ""))):
        raise ValueError("Trusted unsigned build evidence must identify the release tree")
    sums = {}
    for line in (evidence / "RELEASE-BUILD-SHA256SUMS").read_text().splitlines():
        checksum, name = line.split(maxsplit=1)
        if name in sums or not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError("Invalid unsigned build checksum record")
        sums[name] = checksum
    if sums.get("reports/deep-sentinel/release-sbom.json") != sbom_sha256:
        raise ValueError("Release SBOM differs from the trusted build")
    result = {"source_commit": origin["source_commit"], "source_tree": tree}
    for kind, signed, unsigned, name in (
        ("apk", apk, unsigned_apk, "outputs/apk/release/app-release-unsigned.apk"),
        ("aab", aab, unsigned_aab, "outputs/bundle/release/app-release.aab"),
    ):
        expected = sums.get(name)
        if artifact(unsigned)["sha256"] != expected:
            raise ValueError(f"Unsigned {kind.upper()} differs from the trusted build")
        if archive_payload(signed) != archive_payload(unsigned) or artifact(unsigned)["sha256"] != expected:
            raise ValueError(f"Signed {kind.upper()} payload differs from the trusted unsigned build")
        result[f"unsigned_{kind}_sha256"] = expected
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--version-code", required=True, type=int)
    parser.add_argument("--version-name", required=True)
    for name in ("apk", "aab", "source", "sbom"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--apk-cert-sha256", required=True)
    parser.add_argument("--aab-cert-sha256", required=True)
    parser.add_argument("--unsigned-build-evidence", type=Path, required=True,
                        help="Directory extracted from the independently verified CI evidence archive")
    parser.add_argument("--unsigned-apk", type=Path, required=True)
    parser.add_argument("--unsigned-aab", type=Path, required=True)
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
    try:
        build = verify_build_payloads(args.unsigned_build_evidence, tree, args.apk, args.aab,
                                      args.unsigned_apk, args.unsigned_aab, files["sbom"]["sha256"])
    except ValueError as error:
        parser.exit(1, f"{error}\n")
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
        "unsigned_build": build,
    }, indent=2))


if __name__ == "__main__":
    main()
