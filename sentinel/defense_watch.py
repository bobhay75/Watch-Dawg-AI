"""Local Sentinel adapter. Keep identifiers and raw events out of Sentinel state."""
from collections import defaultdict
from pathlib import Path

from .core import Finding, Observation, SEVERITY_WEIGHTS


class DefenseCaseWatchPack:
    kind = "defense_case"
    allowed_authorization_modes = {"owner"}

    def __init__(self, case_root):
        self.root = Path(case_root).resolve()

    def observe(self, target):
        from watch_dawg_defense import analyze_bytes
        from watch_dawg_defense.evidence import digest, read_local
        try:
            name = target["path"]
            if (not isinstance(name, str) or not name.endswith(".json") or
                    Path(name).name != name or "\\" in name):
                raise ValueError("invalid case name")
            report = analyze_bytes(read_local(self.root / name))
        except Exception:
            raise ValueError("Local defense case could not be reviewed") from None

        groups = defaultdict(list)
        for flag in report["findings"]:
            groups[flag["rule"]].append(flag)
        # One active group per rule. Evidence changes trigger an extra event.
        tokens = {item["id"]: item["event_sha256"] for item in report["timeline"]}
        aggregates = {rule: {"count": len(items),
                             "severity": max((x["severity"] for x in items), key=SEVERITY_WEIGHTS.get),
                             "evidence_hash": digest(
                                 [(item, [tokens[i] for i in item["event_ids"]]) for item in items])}
                      for rule, items in sorted(groups.items())}
        return Observation(target_id=str(target["id"]), kind=self.kind, ok=True,
                           facts={"rules": aggregates, "gaps": report["gaps"],
                                  "receipt": report["receipt_sha256"],
                                  "events": len(report["timeline"]), "links": len(report["links"])},
                           evidence=["Local case SHA-256 " + report["evidence"]["input_sha256"]])

    def evaluate(self, target, current, previous):
        prior = previous.facts if previous and previous.kind == self.kind else {}
        flags = []
        # Missing data never proves remediation. Carry forward unresolved
        # groups, except for exact owner acknowledgments on complete input.
        # The resulting observation is persisted by the Sentinel state store.
        acknowledged = target.get("reviewed_absent", {})
        if not isinstance(acknowledged, dict):
            raise ValueError("reviewed_absent requires a rule-to-digest mapping")
        carried = []
        for rule, info in prior.get("rules", {}).items():
            if rule in current.facts["rules"]:
                continue
            if not current.facts["gaps"] and acknowledged.get(rule) == info["evidence_hash"]:
                continue
            current.facts["rules"][rule] = dict(info)
            carried.append(rule)
        current.facts["carried"] = carried
        for rule, info in current.facts["rules"].items():
            old = prior.get("rules", {}).get(rule)
            if old and old != info:
                flags.append(Finding(target_id=current.target_id,
                                     code="DEFENSE_CHANGE_" + rule.upper(),
                                     severity="info", title="Review evidence changed",
                                     detail="Review the updated local case.",
                                     evidence=info, stateful=False))
            flags.append(Finding(target_id=current.target_id, code="DEFENSE_" + rule.upper(),
                                 severity=info["severity"], title=rule.replace("_", " ").capitalize(),
                                 detail=("Prior finding still requires review. Absent from the latest case."
                                         if rule in carried else
                                         f'{info["count"]} observation(s) need local review.'),
                                 truth="INFERENCE", confidence=50, evidence_grade="C",
                                 evidence=info))
        if current.facts["gaps"]:
            flags.append(Finding(target_id=current.target_id, code="DEFENSE_COVERAGE_GAP",
                                 severity="medium", title="Incomplete local evidence",
                                 detail="Review missing or unscored evidence before drawing conclusions.",
                                 evidence=current.facts["gaps"]))
        return flags
