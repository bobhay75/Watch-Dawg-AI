"""Controlled local integration check using measured UNIX socket and file I/O.

Run with python -m validation.defense_local. Requires POSIX and AF_UNIX.
All files are temporary. The two endpoints belong to this process.
"""

from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import socket
import stat
from tempfile import TemporaryDirectory

from watch_dawg_defense import analyze_bytes, verify_report
from watch_dawg_defense.evidence import REPORT_BYTES, decode, read_local, save_new
from watch_dawg_defense.remediation import secure_report


def _require(condition, message):
    if not condition:
        raise RuntimeError(message)


def _utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _transfer(source, sink, data):
    """Count actual send and receive results, keeping only one small block in flight."""
    sent = received = 0
    view = memoryview(data)
    while sent < len(view):
        count = source.send(view[sent:sent + 4096])
        _require(count > 0, "Socket stopped sending")
        sent += count
        while received < sent:
            block = sink.recv(sent - received)
            _require(block and block == view[received:received + len(block)],
                     "Local payload mismatch")
            received += len(block)
    _require(sent == received == len(data), "Incomplete transfer")
    return sent


def _flow(key, payload):
    client, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    with client, peer:
        _require(client.family == peer.family == socket.AF_UNIX, "Expected local UNIX sockets")
        client.settimeout(3)
        peer.settimeout(3)
        outgoing = _transfer(client, peer, payload)
        incoming = _transfer(peer, client, b"OK")
    return {"id": key, "kind": "flow", "host": "local-proof", "peer": "socketpair.invalid",
            "ts": _utc_now(), "connections": 1, "bytes_out": outgoing, "bytes_in": incoming}


def run():
    with TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        asset = root / "sample.txt"
        asset.write_bytes(b"Local integration check, revision one.\n")
        original = sha256(read_local(asset)).hexdigest()
        baseline = [_flow(f"reference-{i}", b"W" * (4096 + 256 * (i % 8))) for i in range(32)]
        observation = _flow("large-transfer", b"W" * (4 * 1024 * 1024))

        asset.write_bytes(b"Local integration check, revision two.\n")
        modified = sha256(read_local(asset)).hexdigest()
        _require(original != modified, "File contents were unchanged")
        change = {"kind": "file", "host": "local-proof", "id": "file-update",
                  "asset": "sample", "ts": _utc_now(), "sha256": modified}
        case_path = root / "case.json"
        save_new(case_path, {"as_of": change["ts"][:10], "baseline": baseline,
                             "events": [observation, change],
                             "policy": {"files": {"local-proof": {"sample": original}}}})
        raw = read_local(case_path)
        result = analyze_bytes(raw)
        pin = result["receipt_sha256"]
        found = {(f["rule"], key) for f in result["findings"] for key in f["event_ids"]}
        expected = {("net_ml_novelty", "large-transfer"), ("net_outbound_spike", "large-transfer"),
                    ("file_changed", "file-update")}
        _require(expected <= found, "Expected local findings missing")

        report_path = root / "report.json"
        save_new(report_path, result)
        # This is our disposable report inside a private temporary directory.
        report_path.chmod(0o644)
        before = read_local(report_path, REPORT_BYTES)
        report = decode(before)
        _require(verify_report(raw, report, pinned=pin), "Replay failed")
        wrong = ("1" if pin[0] == "0" else "0") + pin[1:]
        _require(not verify_report(raw, report, pinned=wrong), "Wrong pin accepted")
        _require(not verify_report(raw, dict(report, findings=[]), pinned=pin),
                 "Modified findings accepted")
        _require(not verify_report(raw + b" ", report, pinned=pin), "Changed input bytes accepted")

        preview = secure_report(report_path)
        _require(not preview["changed"] and stat.S_IMODE(report_path.stat().st_mode) == 0o644,
                 "Preview changed report permissions")
        outcome = secure_report(report_path, approve=preview["approval_sha256"])
        after = read_local(report_path, REPORT_BYTES)
        _require(outcome["changed"] and outcome["verified"]
                 and stat.S_IMODE(report_path.stat().st_mode) == 0o600 and after == before,
                 "Permission hardening failed or modified the report")
        _require(verify_report(raw, decode(after), pinned=pin), "Final replay failed")
        sizes = [f["bytes_out"] for f in baseline]
        return {
            "status": "passed",
            "scope": "Controlled local I/O only. No network capture or third-party traffic.",
            "transport": "AF_UNIX socketpair",
            "measurement": {"started_utc": baseline[0]["ts"], "last_event_utc": change["ts"],
                            "baseline_transfers": len(sizes), "baseline_min_bytes_out": min(sizes),
                            "baseline_max_bytes_out": max(sizes), "baseline_total_bytes_out": sum(sizes),
                            "observed_bytes_out": observation["bytes_out"],
                            "observed_bytes_in": observation["bytes_in"],
                            "sent_and_received_bytes_matched": True},
            "file_digest_changed": original != modified,
            "rules": sorted({rule for rule, _ in found}),
            "receipt_sha256": pin, "replay_verified": True,
            "modified_report_rejected": True, "wrong_pin_rejected": True,
            "changed_input_rejected": True,
            "remediation": {"before_mode": outcome["before_mode"], "after_mode": outcome["after_mode"],
                            "verified": outcome["verified"], "bytes_preserved": before == after,
                            "final_replay_verified": True},
        }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True, allow_nan=False))
