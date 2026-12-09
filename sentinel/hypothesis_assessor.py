"""Evidence-driven hypothesis assessment; no attribution without direct corroboration."""
from __future__ import annotations

from collections import Counter
from typing import Any


HYPOTHESES = {
    "routine_incident": "Unrelated local incidents or planned maintenance",
    "common_cause": "Shared weather, utility or upstream infrastructure cause",
    "coordinated_disruption": "A coordinated disruption spanning power and communications",
}
# These are questions, not claims of actual events.
QUESTIONS = {
    "routine_incident": (
        "Are there independent maintenance notices or ordinary outage causes?",
        "Do the observations span different providers and locations?",
    ),
    "common_cause": (
        "Do weather, upstream interconnection, or physical incidents explain both outages?",
        "Is the affected infrastructure shared?",
    ),
    "coordinated_disruption": (
        "Are there independently authenticated artifacts linking the incidents?",
        "Do credible incident investigations exclude simpler explanations?",
    ),
}


def assess(correlation: dict[str, Any]) -> dict[str, Any]:
    """Generate reviewable explanations from an existing correlation report.

    Avoid numeric likelihoods: these inputs do not support calibrated probabilities.
    A reviewer must examine source integrity and competing causal explanations.
    """
    if correlation.get("schema") != "watch-dawg-independent-signals-v1":
        raise ValueError("unsupported correlation schema")
    candidates = correlation.get("review_candidates")
    receipts = correlation.get("receipts")
    if not isinstance(candidates, list) or not isinstance(receipts, list):
        raise ValueError("invalid correlation report")
    assessments: list[dict[str, Any]] = []
    for candidate in candidates:
        if candidate.get("classification") != "review_required":
            continue
        hashes = candidate.get("receipt_sha256", [])
        if not isinstance(hashes, list):
            raise ValueError("invalid receipt references")
        source_records = [
            r["observation"] for r in receipts
            if isinstance(r, dict) and r.get("sha256") in hashes
            and isinstance(r.get("observation"), dict)
        ]
        signal_counts = dict(sorted(Counter(
            x.get("signal", "unknown") for x in source_records
        ).items()))
        explanations = [
            {
                "hypothesis_id": key,
                "description": description,
                "status": "not_determined",
                "questions_to_test": list(QUESTIONS[key]),
            }
            for key, description in HYPOTHESES.items()
        ]
        assessments.append({
            "region": candidate.get("region"),
            "window_start_utc": candidate.get("window_start_utc"),
            "signal_counts": signal_counts,
            "observation_receipts": sorted(set(hashes)),
            "assessment": "An overlapping disruption merits review; intent and cause remain unknown.",
            "hypotheses": explanations,
            "limits": [
                "Temporal correlation cannot establish common cause or intent.",
                "Source independence is asserted by collectors, not independently proven.",
                "Missing observations and publication delays can distort the pattern.",
                "No covert operation, military action, or foreign deployment can be inferred.",
            ],
            "review_required": True,
        })
    return {
        "schema": "watch-dawg-hypothesis-assessment-v1",
        "policy": "Separate observations, hypotheses and conclusions; do not invent evidence.",
        "assessments": assessments,
    }


def main():
    """Run both offline stages from a collector-supplied JSON observation file."""
    import argparse
    import json
    from pathlib import Path
    from .independent_signals import analyze

    parser = argparse.ArgumentParser(description="Review independent signal hypotheses")
    parser.add_argument("observations", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    observations = json.loads(args.observations.read_text(encoding="utf-8"))
    correlation = analyze(observations)
    result = {
        "correlation": correlation,
        "hypothesis_assessment": assess(correlation),
    }
    rendered = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


if __name__ == "__main__":
    main()
