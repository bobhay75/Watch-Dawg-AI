"""Explicit file commands. Analysis has no write access to monitored assets."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from .engine import analyze_bytes, verify_report
from .evidence import CASE_BYTES, REPORT_BYTES, decode, read_local, save_new
from .importers import MAX_BYTES, parse_logs
from .remediation import secure_report


def run(args):
    if args.command == "harden":
        return secure_report(args.report, approve=args.approve)
    raw = read_local(args.case)
    if args.command in ("verify", "guard"):
        report_bytes = read_local(args.report, REPORT_BYTES)
        report = decode(report_bytes)
        if not verify_report(raw, report, args.receipt):
            raise ValueError("verification failed")
        if args.command == "guard":
            # Explicit one-shot policy. Even a valid different report cannot
            # inherit this approval. A replacement between checks fails closed.
            plan = secure_report(args.report)
            if plan["content_sha256"] != sha256(report_bytes).hexdigest():
                raise ValueError("report changed after replay")
            fixed = secure_report(args.report, approve=plan["approval_sha256"])
            return {**fixed, "replayed": True, "external_pin_checked": True}
        return {"replayed": True, "external_pin_checked": args.receipt is not None,
                "receipt_sha256": report["receipt_sha256"]}
    if args.command == "import-log":
        case = decode(raw)
        batch = parse_logs(args.format, read_local(args.log, MAX_BYTES), host=args.host)
        if not batch["events"] or (args.baseline and args.format != "zeek"):
            raise ValueError("no usable records or unsupported baseline")
        stream = "baseline" if args.baseline else "events"
        rows = batch.pop("events")
        events = case.setdefault(stream, [])
        sources = case.setdefault("sources", [])
        if not isinstance(events, list) or not isinstance(sources, list):
            raise ValueError("invalid manifest")
        if any(not isinstance(s, dict) or s.get("source_sha256") == batch["source_sha256"]
               for s in sources):
            raise ValueError("duplicate source")
        events.extend(dict(r, source=batch["source_sha256"]) for r in rows)
        sources.append(batch)
        from .engine import analyze_case
        analyze_case(case)
        save_new(args.output, case, CASE_BYTES)
        return {**batch, "added": len(rows), "stream": stream}
    report = analyze_bytes(raw)
    save_new(args.output, report)
    return {"verdict": report["verdict"], "events": len(report["timeline"]),
            "findings": len(report["findings"]), "links": len(report["links"]),
            "gaps": report["gaps"], "receipt_sha256": report["receipt_sha256"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("analyze", "verify", "guard", "import-log"):
        cmd = commands.add_parser(command)
        cmd.add_argument("case", type=Path)
        if command not in ("verify", "guard"):
            cmd.add_argument("--output", type=Path, required=True)
        else:
            cmd.add_argument("report", type=Path)
            cmd.add_argument("--receipt", required=command == "guard", help="Previously retained report SHA-256")
        if command == "import-log":
            cmd.add_argument("log", type=Path)
            cmd.add_argument("--host", required=True)
            cmd.add_argument("--format", choices=["openssh", "zeek"], required=True)
            cmd.add_argument("--baseline", action="store_true", help="Use reviewed historical data only")
    secure = commands.add_parser("harden", help="Preview or approve owner-only report permissions")
    secure.add_argument("report", type=Path)
    secure.add_argument("--approve", help="Exact approval_sha256 from the preview")
    args = parser.parse_args(argv)
    try:
        result = run(args)
    except (OSError, ValueError, OverflowError, TypeError, RecursionError, ImportError) as exc:
        # Never echo file names, raw evidence or stack traces.
        reason = "missing dependency" if isinstance(exc, ImportError) else type(exc).__name__
        print(f"{args.command} failed ({reason}). Check local inputs, receipt and file permissions.",
              file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
