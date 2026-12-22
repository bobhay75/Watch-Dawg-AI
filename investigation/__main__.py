"""Run a local investigation or reproduce a packet from its private archive."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import subprocess

from .packet import digest, investigate

LIMIT = 2 * 1024 * 1024


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("regular file required")
        data = stream.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("oversized evidence")
        return data


def save(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run")
    run.add_argument("snapshot", type=Path)
    replay = commands.add_parser("replay")
    for command in (run, replay):
        command.add_argument("archive", type=Path)
        command.add_argument("--authorized", action="store_true", required=True,
                             help="I am authorized to use these local records")
    replay.add_argument("--packet-sha256", required=True)
    args = parser.parse_args()
    archive = args.archive
    original, report = archive / "original.json", archive / "packet.json"
    try:
        if args.command == "replay":
            if archive.is_symlink() or not archive.is_dir():
                raise ValueError("invalid archive")
            saved = read_file(report)
            if digest(saved) != args.packet_sha256:
                raise ValueError("packet digest mismatch")
            raw = read_file(original)
        else:
            raw = read_file(args.snapshot)
        packet = investigate(raw, datetime.now(timezone.utc))
        rendered = (json.dumps(packet, indent=2, sort_keys=True) + "\n").encode()
        if args.command == "replay":
            if rendered != saved:
                raise ValueError("replay failed")
        else:
            archive.mkdir(mode=0o700)
            save(original, raw)
            save(report, rendered)
        print(json.dumps({"explanation": packet["explanation"], "disposition": packet["disposition"], "packet_sha256": digest(rendered),
                          "command": args.command, "human_review_required": True}))
    except (ValueError, TypeError, KeyError, AttributeError, IndexError, ArithmeticError,
            OSError, RecursionError, subprocess.SubprocessError):
        parser.error("HOLD — check authority, input schema, runtime, archive access and integrity")


if __name__ == "__main__":
    main()
