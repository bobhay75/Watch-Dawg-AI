"""Deterministic offline correlation. Sequence is evidence of timing, not causation."""
from collections import Counter, defaultdict, deque
from datetime import date
from hashlib import sha256
from hmac import compare_digest

from .evidence import (CASE_BYTES, DIGEST, SCHEMA, decode, digest, encode, label,
                       normalize, utc)
from .network import analyze_network


def _policy(value):
    if not isinstance(value, dict) or value.keys() - {"access", "files"}:
        raise ValueError("unsupported policy")
    access, files = value.get("access", {}), value.get("files", {})
    if not isinstance(access, dict) or not isinstance(files, dict):
        raise ValueError("expected policy maps")
    for host, allowed in access.items():
        label(host)
        if not isinstance(allowed, list) or len({label(a) for a in allowed}) != len(allowed):
            raise ValueError("expected unique actors for each host")
    for host, expected in files.items():
        label(host)
        if not isinstance(expected, dict):
            raise ValueError("invalid asset policy")
        for asset, fingerprint in expected.items():
            label(asset)
            if not DIGEST.fullmatch(label(fingerprint)):
                raise ValueError("invalid expected sha256")
    return {k: set(v) for k, v in access.items()}, files


def _investigate(events, policy, flagged):
    access, files = _policy(policy)
    findings, links = [], []
    unknown = Counter()
    failed, successes = defaultdict(lambda: deque(maxlen=5)), {}
    # At identical timestamps process observations against prior sign-ins
    # first, then successful logins against prior failures, then new failures.
    # A lexical ID cannot advance or evict earlier authentication history.
    def phase(row):
        return (row["ts"], {"success": 1, "failure": 2}.get(row.get("outcome"), 0))

    for row in sorted(events, key=phase):
        now = utc(row["ts"])
        host, actor, key = row["host"], row.get("actor"), row["id"]
        identity = host, actor

        def flag(rule, level, summary, ids=None):
            findings.append(dict(rule=rule, severity=level, host=host,
                                 summary=summary, event_ids=ids or [key]))

        if row["kind"] == "auth":
            if row["outcome"] == "failure":
                failed[identity].append((now, key))
                continue
            if host not in access:
                unknown["login_without_policy"] += 1
            elif actor not in access[host]:
                flag("unauthorized_success", "high",
                     "Successful sign-in conflicts with the supplied host allowlist.")
            history = failed.pop(identity, ())
            recent = [i for when, i in history if 0 < (now - when).total_seconds() <= 600]
            if len(recent) >= 3:
                flag("failures_then_success", "medium",
                     "Success after at least three failures within ten minutes. Check for retries.",
                     [*recent, key])
            successes[identity] = now, key
            continue

        if row["kind"] == "file":
            expected = files.get(host, {}).get(row["asset"])
            if expected is None:
                unknown["file_without_reference"] += 1
                continue
            if row["sha256"] == expected:
                continue
            flag("file_changed", "high", "File digest differs from the supplied reference. Check approved changes.")
        elif key not in flagged:
            continue

        if actor and identity in successes:
            start, auth_id = successes[identity]
            delta = (now - start).total_seconds()
            if 0 < delta <= 900:
                links.append({"host": host, "event_ids": [auth_id, key], "elapsed_seconds": delta,
                              "basis": "same host and actor within 15 minutes, no causation inferred"})
    return findings, links, unknown


def _inventory(case, as_of, gaps):
    inventory = case.get("inventory", [])
    records = case.get("advisories")
    if not isinstance(inventory, list) or len(inventory) > 5000:
        raise ValueError("unsupported inventory")
    if records is None:
        if inventory:
            gaps["inventory_without_snapshot"] = len(inventory)
        return {"coverage": {"inventory_count": len(inventory), "record_count": 0,
                             "status": "no_snapshot"}, "checks": [], "findings": []}
    if not isinstance(records, dict) or not isinstance(records.get("records"), list):
        raise ValueError("invalid snapshot")
    if len(records["records"]) * max(1, len(inventory)) > 50000:
        raise ValueError("split large inventory or snapshot")
    from .advisories import review_inventory
    result = review_inventory(inventory, records, as_of=as_of)
    coverage = result["coverage"]
    for key in ("stale", "unknown_count", "uncovered_count"):
        if coverage[key]:
            gaps["advisory_" + key] = int(coverage[key])
    return result


def analyze_case(case):
    """Review a JSON case in memory. Hashes use canonical JSON unless reading file bytes."""
    return _analyze(case, None)


def analyze_bytes(raw):
    if not isinstance(raw, bytes) or len(raw) > CASE_BYTES:
        raise ValueError("invalid case size")
    return _analyze(decode(raw), sha256(raw).hexdigest())


def _analyze(case, raw_digest):
    if (not isinstance(case, dict) or len(encode(case)) > CASE_BYTES or
            set(case) - {"events", "baseline", "policy", "inventory", "advisories", "as_of", "sources"}):
        raise ValueError("unexpected case fields or size")
    as_of = date.fromisoformat(label(case.get("as_of")))
    baseline, events, timeline, head, repeats = normalize(case)
    network = analyze_network(baseline, [row for row in events if row["kind"] == "flow"])
    net_flags = network.pop("findings")
    flagged = {eid for finding in net_flags for eid in finding["event_ids"]}
    flags, links, gaps = _investigate(events, case.get("policy", {}), flagged)
    flags.extend(net_flags)
    if not events:
        gaps["no_events"] = 1
    if network["model"]["unscored"]:
        gaps["unscored_flows"] = len(network["model"]["unscored"])
    if repeats:
        gaps["duplicate_observations"] = len(repeats)
    sources = case.get("sources", [])
    if not isinstance(sources, list):
        raise ValueError("invalid source manifest")
    for src in sources:
        if (not isinstance(src, dict) or set(src) != {"source_sha256", "lines", "skipped"}
                or not DIGEST.fullmatch(label(src.get("source_sha256")))
                or type(src["skipped"]) is not int or type(src["lines"]) is not int
                or not 0 <= src["skipped"] <= src["lines"]):
            raise ValueError("invalid source metadata")
        if src["skipped"]:
            gaps["skipped_input_lines"] += src["skipped"]
    inventory = _inventory(case, as_of, gaps)
    flags.extend(inventory.pop("findings"))
    for flag in flags:
        flag["interpretation"] = "review_signal" if (
            flag["rule"].startswith("net_") or flag["rule"] == "failures_then_success"
        ) else "record_comparison"
    result = {
        "schema": SCHEMA, "as_of": as_of.isoformat(),
        "verdict": "review" if flags else "incomplete" if gaps else "no_flags_in_supplied_data",
        "evidence": {"input_sha256": raw_digest, "case_sha256": digest(case),
                     "timeline_head": head, "duplicates": repeats, "sources": [dict(s) for s in sources],
                     "event_counts": dict(Counter(row["kind"] for row in events))},
        "timeline": timeline, "findings": flags, "links": links, "gaps": dict(gaps),
        "network": network, "inventory": inventory,
        "scope": "Supplied evidence only. No identity attribution or compromise determination.",
    }
    return dict(result, receipt_sha256=digest(result))


def verify_report(raw, report, pinned=None):
    """Replay from the original bytes. Pin the first digest separately to detect full replacement."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA:
        return False
    expected = analyze_bytes(raw)
    if pinned is not None and (not isinstance(pinned, str) or not DIGEST.fullmatch(pinned)
                               or not compare_digest(expected["receipt_sha256"], pinned)):
        return False
    return compare_digest(encode(expected), encode(report))
