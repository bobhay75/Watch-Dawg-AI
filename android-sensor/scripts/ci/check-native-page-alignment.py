"""Check 16 KiB ELF load-segment alignment in Android release archives."""

import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile


PAGE_SIZE = 16 * 1024
LIBRARY = re.compile(r"(?:[^/]+/)?lib/[^/]+/[^/]+\.so")


def check(artifact):
    with ZipFile(artifact) as archive, TemporaryDirectory(prefix="watch-dawg-elf-") as directory:
        library = Path(directory) / "library.so"
        for entry in archive.infolist():
            if not LIBRARY.fullmatch(entry.filename):
                continue
            with archive.open(entry) as source, library.open("wb") as destination:
                shutil.copyfileobj(source, destination)
            headers = subprocess.check_output(
                [os.environ.get("READELF", "readelf"), "-lW", library],
                env={**os.environ, "LC_ALL": "C"},
                text=True,
            )
            load = [fields for line in headers.splitlines()
                    if (fields := line.split()) and fields[0] == "LOAD"]
            if not load or any(
                int(fields[-1], 16) < PAGE_SIZE
                or (int(fields[1], 16) - int(fields[2], 16)) % PAGE_SIZE
                for fields in load
            ):
                raise SystemExit(f"{artifact}: {entry.filename} has an incompatible ELF LOAD segment")
            print(f"{artifact}: {entry.filename} supports 16 KiB ELF alignment")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", nargs="+")
    for artifact in parser.parse_args().artifacts:
        check(artifact)
