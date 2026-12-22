"""Offline comparison of a supplied software inventory with selected advisories.

This is a small exchange format, not an OSV or package-manager range parser.
A record describes one package with one or more [introduced, fixed) intervals.
An introduced value of "0" means all earlier releases. A null fixed endpoint
means no fix was listed. The caller is responsible for vetting the snapshot.
Nothing here fetches, installs, executes or inspects the listed software.
"""

import re
from collections import Counter, defaultdict
from datetime import date
from urllib.parse import urlsplit

from packaging.utils import canonicalize_name
from packaging.version import Version


_STALE_DAYS = 30
_ECOSYSTEMS = {"pypi": "PyPI", "npm": "npm"}
_NPM_NAME = re.compile(r"(?:@[a-z0-9_~-][a-z0-9_.~-]*/)?[a-z0-9_~-][a-z0-9_.~-]*")
_NPM_STABLE = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:\+[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)?"
)


def _field(row, key):
    value = row.get(key) if isinstance(row, dict) else None
    if not isinstance(value, str) or not value.strip() or len(value) > 512 or not value.isprintable():
        raise ValueError(f"Missing or invalid {key}")
    return value.strip()


def _date(row, key):
    value = _field(row, key)
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError(f"Expected an ISO calendar date in {key}")
    return date.fromisoformat(value)


def _package(row):
    ecosystem = _ECOSYSTEMS.get(_field(row, "ecosystem").lower())
    name = _field(row, "name")
    if ecosystem == "PyPI":
        name = str(canonicalize_name(name, validate=True))
    elif ecosystem == "npm" and (len(name) > 214 or not _NPM_NAME.fullmatch(name)):
        raise ValueError("Invalid npm package name")
    return ecosystem, name


def _version(ecosystem, value):
    if ecosystem == "PyPI":
        return Version(value)
    # A prerelease can require explicit inclusion under npm range rules.
    # Treat it as unknown instead of guessing with a lexical or PEP 440 sort.
    match = _NPM_STABLE.fullmatch(value)
    if not match:
        raise ValueError("Expected an exact stable npm version")
    return tuple(map(int, match.groups()))


def _ranges(record, ecosystem):
    endpoints = record.get("ranges")
    if not isinstance(endpoints, list) or not endpoints:
        raise ValueError("Missing affected version ranges")
    intervals = []
    for item in endpoints:
        start = _field(item, "introduced")
        if "fixed" not in item:
            raise ValueError("A fixed version or explicit null is required")
        fixed = None if item["fixed"] is None else _field(item, "fixed")
        lower = None if start == "0" else _version(ecosystem, start)
        upper = None if fixed is None else _version(ecosystem, fixed)
        if lower is not None and upper is not None and lower >= upper:
            raise ValueError("Invalid affected version interval")
        for left, right, _ in intervals:
            before = upper is not None and left is not None and upper <= left
            after = right is not None and lower is not None and lower >= right
            if not (before or after):
                raise ValueError("Overlapping ranges for one advisory and package")
        intervals.append((lower, upper, fixed))
    return intervals


def _index(advisories, snapshot_date):
    records = advisories.get("records")
    if not isinstance(records, list):
        raise ValueError("Expected a list of advisory records")
    index = defaultdict(list)
    seen = set()
    for position, record in enumerate(records):
        try:
            package = _package(record)
            if package[0] is None:
                raise ValueError("Unsupported advisory ecosystem")
            key = _field(record, "id")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", key):
                raise ValueError("Invalid advisory ID")
            if (package, key) in seen:
                raise ValueError("Duplicate record for one advisory and package")
            seen.add((package, key))
            if _date(record, "published") > snapshot_date:
                raise ValueError("Publication is later than the snapshot")
            if _field(record, "severity") not in ("low", "medium", "high"):
                raise ValueError("Expected low, medium or high severity")
            url = urlsplit(_field(record, "url"))
            if url.scheme != "https" or not url.hostname or url.username is not None:
                raise ValueError("Expected an HTTPS advisory reference")
            index[package].append((record, _ranges(record, package[0])))
        except ValueError as exc:
            raise ValueError(f"Invalid advisory record {position}: {exc}") from exc
    return index


def _check(item, index):
    host, raw_version = _field(item, "host"), _field(item, "version")
    package = _package(item)
    ecosystem, name = package
    checked = {"host": host, "name": name, "version": raw_version,
               "ecosystem": ecosystem or _field(item, "ecosystem")}
    if ecosystem is None:
        return dict(checked, status="uncovered", reason="Unsupported ecosystem"), []
    try:
        version = _version(ecosystem, raw_version)
    except ValueError:
        return dict(checked, status="unknown", reason="Invalid or unsupported version"), []
    if package not in index:
        return dict(checked, status="uncovered", reason="No records for this package"), []

    matches = []
    for record, intervals in index[package]:
        for lower, upper, fixed in intervals:
            if (lower is not None and version < lower) or (upper is not None and version >= upper):
                continue
            guidance = (
                f"The first fixed version in this interval is {fixed}. "
                "Select a supported release with current fixes, test it and recheck the inventory."
                if fixed else
                "No fixed release was listed. Consult the maintainer for current mitigations."
            )
            key = record["id"].strip()
            matches.append({
                **checked, "rule": "known_advisory", "severity": record["severity"].strip(),
                "event_ids": [], "advisory_id": key, "published": record["published"].strip(),
                "url": record["url"].strip(), "fixed_version": fixed, "remediation": guidance,
                "summary": f"{ecosystem} {name} {raw_version} matches {key}. {guidance}",
            })
            break
    checked.update(status="affected" if matches else "no_match",
                   advisory_ids=[row["advisory_id"] for row in matches])
    return checked, matches


def review_inventory(inventory, advisories, *, as_of):
    """Return one check per item and findings for supplied ranges only.

    Pass a UTC calendar date as as_of. Malformed or future snapshots are
    rejected. A stale snapshot still reports matches with an explicit warning.
    Invalid inventory entries never count as an unaffected package.
    """
    if type(as_of) is not date:
        raise ValueError("as_of must be a calendar date")
    if not isinstance(inventory, list):
        raise ValueError("Expected a list of installed packages")
    source = _field(advisories, "source")
    snapshot_date = _date(advisories, "as_of")
    age = (as_of - snapshot_date).days
    if age < 0:
        raise ValueError("Snapshot is newer than the review date")
    index = _index(advisories, snapshot_date)
    findings, checks = [], []
    for position, item in enumerate(inventory):
        try:
            check, matches = _check(item, index)
        except ValueError:
            check = {"status": "unknown", "reason": "Invalid inventory fields"}
            matches = []
        checks.append({"index": position, **check})
        findings.extend(matches)
    counts = Counter(check["status"] for check in checks)
    coverage = {
        "source": source, "as_of": snapshot_date.isoformat(), "reviewed_on": as_of.isoformat(),
        "age_days": age, "stale": age > _STALE_DAYS, "stale_after_days": _STALE_DAYS,
        "inventory_count": len(checks), "record_count": len(advisories["records"]),
        "matched_count": counts["affected"], "no_match_count": counts["no_match"],
        "uncovered_count": counts["uncovered"], "unknown_count": counts["unknown"],
        "limitations": (
            "Only supplied package versions and advisory intervals were compared. "
            "No match cannot establish safety. Verify package origin and any backported fixes. "
            "Refresh stale records before making patch decisions."
        ),
    }
    return {"findings": findings, "checks": checks, "coverage": coverage}
