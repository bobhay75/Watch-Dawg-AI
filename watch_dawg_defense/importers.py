"""Convert an owner's prefiltered, single-host exports offline.

openssh: RFC 3339 date/time, optional machine, sshd or sshd-session tag, then
Accepted/Failed authentication with a one-token account, IP and port. Other
messages are skipped. Drop password/key details and process IDs.
zeek: one conn.log JSON object per line, Unix seconds, id.orig_h, id.resp_h,
orig_bytes and resp_bytes. The caller must prefilter for *one originating IP*.
The supplied host is a label, not direction evidence. Skip local_orig=false
and unavailable byte counters. Do not infer absent counters as zero.
All: UTF-8, LF or CRLF, size and line limits below. Physical line numbers
start at 1. Bad recognized records abort the batch with content-free errors.
"""
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from hashlib import sha256
from ipaddress import ip_address
import json
import re

MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 20_000
MAX_LINE_BYTES = 64 * 1024
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_STAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:[.][0-9]{1,9})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
_HEADER = re.compile(
    r"^(?P<stamp>\S{1,64})[ \t]+(?:(?P<machine>\S{1,255})[ \t]+)?"
    r"sshd(?:-session)?(?:\[[0-9]{1,12}\])?:[ \t]+(?P<state>Accepted|Failed)\b"
)
_ACCOUNT = re.compile(
    r"[ \t]+\S{1,64}[ \t]+for[ \t]+(?:invalid[ \t]+user[ \t]+)?"
    r"(?P<actor>\S{1,128})[ \t]+from[ \t]+(?P<peer>\S{1,64})"
    r"[ \t]+port[ \t]+(?P<port>[0-9]{1,5})(?:[ \t]|$)"
)


def _ip(value):
    if not isinstance(value, str) or "%" in value or len(value) > 45:
        raise ValueError
    return str(ip_address(value))


def _utc(stamp):
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _openssh(text):
    match = _HEADER.match(text)
    if match is None:
        return None
    stamp = match["stamp"]
    fields = _ACCOUNT.match(text, match.end())
    if (not _STAMP.fullmatch(stamp) or not fields or
            not 1 <= int(fields["port"]) <= 65535 or not fields["actor"].isprintable()):
        raise ValueError
    ts = _utc(datetime.fromisoformat(stamp.replace("Z", "+00:00")))
    event = {"ts": ts, "kind": "auth", "actor": fields["actor"],
             "peer": _ip(fields["peer"]),
             "outcome": "success" if match["state"] == "Accepted" else "failure"}
    return match["machine"], event


def _reject(*_):
    raise ValueError


def _unique_keys(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError
        obj[k] = v
    return obj


def _zeek(text):
    obj = json.loads(text, parse_float=Decimal, parse_constant=_reject,
                     object_pairs_hook=_unique_keys)
    if not isinstance(obj, dict) or type(obj.get("local_orig", True)) is not bool:
        raise ValueError
    if obj.get("local_orig") is False:
        return None
    orig = _ip(obj["id.orig_h"])
    dest = _ip(obj["id.resp_h"])
    seconds = obj["ts"]
    if (type(seconds) not in (int, Decimal) or not 0 <= seconds < 253402300800
            or (isinstance(seconds, Decimal) and len(seconds.as_tuple().digits) > 24)):
        raise ValueError
    micros = int(seconds * 1_000_000)
    stamp = _utc(_EPOCH + timedelta(microseconds=micros))
    sent, received = obj.get("orig_bytes"), obj.get("resp_bytes")
    if sent is None or received is None:
        return None
    if any(type(n) is not int or not 0 <= n < 2**63 for n in (sent, received)):
        raise ValueError
    return orig, {"ts": stamp, "kind": "flow", "peer": dest,
                  "bytes_in": received, "bytes_out": sent, "connections": 1}


def parse_logs(format_name, raw: bytes, *, host: str):
    """Return canonical events, SHA-256 of exact input, skipped and line counts."""
    if format_name not in ("openssh", "zeek"):
        raise ValueError("unsupported log format")
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", host):
        raise ValueError("invalid owner host label")
    if not isinstance(raw, bytes) or len(raw) > MAX_BYTES:
        raise ValueError("log must be bytes within size limit")
    lines = raw.count(b"\n") + int(bool(raw) and not raw.endswith(b"\n"))
    if lines > MAX_LINES:
        raise ValueError("too many log lines")
    digest = sha256(raw).hexdigest()
    prefix = sha256(f"{format_name}|{host}|{digest}".encode("ascii")).hexdigest()[:24]
    parser = _openssh if format_name == "openssh" else _zeek
    source = None
    events = []
    for n, line in enumerate(raw.split(b"\n"), start=1):
        if n > lines:
            break
        line = line.removesuffix(b"\r")
        if len(line) > MAX_LINE_BYTES:
            raise ValueError(f"log line {n} exceeds size limit")
        try:
            text = line.decode("utf-8-sig" if n == 1 else "utf-8")
            if "\x00" in text or "\r" in text:
                raise ValueError
            if not text.strip() or text.startswith("#"):
                continue
            record = parser(text)
        except (ValueError, KeyError, TypeError, RecursionError, OverflowError, InvalidOperation):
            raise ValueError(f"invalid {format_name} record on line {n}") from None
        if record is None:
            continue
        current, event = record
        if current is not None:
            if source is not None and current != source:
                raise ValueError(f"mixed source hosts on line {n}")
            source = current
        events.append({"id": f"log-{prefix}-{n}", "host": host, "source_line": n, **event})
    return {"events": events, "source_sha256": digest,
            "skipped": lines - len(events), "lines": lines}
