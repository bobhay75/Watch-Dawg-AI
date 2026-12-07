"""Build an isolated noindex distribution directory from verified release files."""

import argparse
import html
import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trusted_manifest", type=Path)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("output", type=Path, help="New directory under an existing parent")
    args = parser.parse_args()
    if args.output.exists() or args.output.is_symlink():
        parser.error("The staging output directory must not exist")

    scripts = Path(__file__).resolve().parent
    verifier = scripts / "verify-release-downloads.py"

    def verify(trusted, manifest, directory):
        subprocess.run([sys.executable, str(verifier), str(trusted),
                        str(manifest), str(directory)], check=True)

    template = scripts.parents[2] / "deep-sentinel/site/index.html"
    page = template.read_text(encoding="utf-8")
    marker = "<!-- verified-staging-downloads -->"
    if page.count(marker) != 1 or '<meta name="robots" content="noindex">' not in page:
        raise SystemExit("The staging page template is missing its staging marker or noindex")
    labels = {"apk": "Android APK", "aab": "Android App Bundle",
              "source": "Source archive", "sbom": "Software bill of materials"}
    with TemporaryDirectory(prefix=".deep-sentinel-staging-", dir=args.output.parent) as temporary:
        trusted = Path(temporary) / "trusted.json"
        shutil.copyfile(args.trusted_manifest, trusted)
        verify(trusted, trusted, args.artifacts)
        manifest = json.loads(trusted.read_bytes())
        if any(info["name"] == "manifest.json" for info in manifest["artifacts"].values()):
            raise SystemExit("The staging manifest filename is reserved")
        stage = Path(temporary) / "stage"
        downloads = stage / "downloads"
        downloads.mkdir(parents=True)
        items = []
        for kind, label in labels.items():
            info = manifest["artifacts"][kind]
            name = info["name"]
            shutil.copyfile(args.artifacts / name, downloads / name)
            items.append(f'        <li><a href="downloads/{name}">{label}</a>'
                         f'<br>SHA-256 <code>{info["sha256"]}</code></li>')
        shutil.copyfile(trusted, downloads / "manifest.json")
        verify(trusted, downloads / "manifest.json", downloads)
        version = html.escape(manifest["tag"])
        content = f"""<h3>Staging downloads for {version}</h3>
      <p>For authorized acceptance testing. Download the Android APK and compare its SHA-256 with the value shown below. Open the verified APK on Android and follow the system installer. Open Deep Sentinel and confirm your Android screen lock.</p>
      <p>If Android rejects the update because its signer differs from your installed Watch-Dawg app, keep your current installation and contact the owner. The App Bundle is for Android distribution tools.</p>
      <ul>
{chr(10).join(items)}
      </ul>
      <a href="downloads/manifest.json">Release manifest</a>"""
        (stage / "index.html").write_text(page.replace(marker, content), encoding="utf-8")
        if args.output.exists() or args.output.is_symlink():
            raise SystemExit("The staging output directory already exists")
        stage.rename(args.output)


if __name__ == "__main__":
    main()
