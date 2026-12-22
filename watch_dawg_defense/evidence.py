"""Bounded local evidence I/O. Receipts bind bytes, not authorship or truth."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

CASE_BYTES = 16 * 1024**2
REPORT_BYTES = 64 * 1024**2
SCHEMA = "watch-dawg/defense-v1"
DIGEST = re.compile(r"[a-f0-9]{64}")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])")


def encode(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def digest(value):
    return sha256(encode(value)).hexdigest()


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON field")
    return obj


def _bad_number(_):
    raise ValueError("non-finite JSON number")


def decode(raw):
    item = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_bad_number)
    if not isinstance(item, dict):
        raise ValueError("expected JSON object")
    encode(item)  # reject non-finite floats and unpaired surrogate characters
    return item


def read_local(path, limit=CASE_BYTES):
    """Open an explicitly selected regular local file, never a pipe or link."""
    path = Path(path)
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError("regular files only")
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) |
                 getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not os.path.samestat(before, info):
            raise ValueError("input changed during open")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("input exceeds local limit")
        if info.st_mtime_ns != os.fstat(fd).st_mtime_ns or len(raw) != info.st_size:
            raise ValueError("input changed during read")
        return raw


def save_new(path, value, limit=REPORT_BYTES):
    data = encode(value) + b"\n"
    if len(data) > limit:
        raise ValueError("output exceeds local limit")
    fd = os.open(path, os.O_EXCL | os.O_WRONLY | os.O_CREAT | getattr(os, 'O_BINARY', 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(fd)


def label(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 160 or
            not value.isprintable() or value != value.strip()):
        raise ValueError("invalid evidence identifier")
    return value


def utc(stamp):
    if not isinstance(stamp, str) or not STAMP.fullmatch(stamp) or stamp.endswith('-00:00'):
        raise ValueError("explicit known timestamp offset required")
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc)
    except OverflowError:
        raise ValueError("timestamp outside supported range") from None


def _event(row):
    if not isinstance(row, dict):
        raise ValueError("expected event object")
    out = {k: label(row.get(k)) for k in ("kind", "id", "host")}
    kind = out["kind"]
    out["ts"] = utc(row.get("ts")).isoformat(timespec="microseconds").replace("+00:00", "Z")
    for key in ("actor", "peer", "source"):
        if key in row:
            out[key] = label(row[key])
    if "source_line" in row:
        if type(row["source_line"]) is not int or row["source_line"] < 1:
            raise ValueError("invalid source line")
        out["source_line"] = row["source_line"]
    if kind == "auth":
        if "actor" not in out or row.get("outcome") not in ("success", "failure"):
            raise ValueError("authentication event requires actor and outcome")
        out["outcome"] = row["outcome"]
    elif kind == "flow":
        if "peer" not in out:
            raise ValueError("flow requires peer")
        for field in ("bytes_in", "bytes_out", "connections"):
            value = row.get(field)
            if type(value) is not int or not int(field == "connections") <= value < 2**64:
                raise ValueError("invalid network count")
            out[field] = value
    elif kind == "file":
        out["asset"] = label(row.get("asset"))
        out["sha256"] = label(row.get("sha256"))
        if not DIGEST.fullmatch(out["sha256"]):
            raise ValueError("invalid file fingerprint")
    else:
        raise ValueError("unsupported event type")
    if row.keys() - out.keys():
        raise ValueError("unexpected event field")
    return out


def normalize(case):
    """Reject conflicting IDs. Suppress identical repeats, retaining their input positions."""
    seen, repeats, baseline, observations = {}, [], [], []
    for key, dest in (("baseline", baseline), ("events", observations)):
        rows = case.get(key, [])
        if not isinstance(rows, list) or len(rows) > 20000:
            raise ValueError("expected at most 20000 events per input")
        for i, raw in enumerate(rows):
            event = _event(raw)
            event_id = event["id"]
            if key == "baseline" and event["kind"] != "flow":
                raise ValueError("expected flow baseline")
            token = digest(raw)
            if event_id in seen:
                origin, old_token = seen[event_id]
                if origin != key or old_token != token:
                    raise ValueError("conflicting or reused event ID")
                repeats.append({"stream": key, "id": event_id, "index": i})
                continue
            seen[event_id] = key, token
            dest.append(event)
    observations.sort(key=lambda event: (event["ts"], event["id"]))
    previous = "0" * 64
    timeline = []
    for event in observations:
        token = seen[event["id"]][1]
        previous = digest([previous, token, event])
        timeline.append(dict(event, event_sha256=token, chain_sha256=previous))
    return baseline, observations, timeline, previous, repeats
