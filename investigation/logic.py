"""Finite, ground Horn rules with explicit negation and a proof graph.

A negative literal starts with '!'. It must be observed or derived just like a
positive one. Nothing runs code from the evidence. Only policy defines rules.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    premises: tuple[str, ...]
    conclusion: str


def infer(facts: dict[str, list[str]], rules: list[Rule], goal: str):
    """Compute the least fixed point. Cycles cannot provide their own evidence."""
    known = {literal for literal, refs in facts.items() if refs}
    steps = []
    while True:
        # Collect a whole layer before adding conclusions. Retain alternative
        # proofs at the same depth, independent of rule order.
        layer = [rule for rule in rules if rule.conclusion not in known
                 and rule.premises and known.issuperset(rule.premises)]
        if not layer:
            break
        for rule in layer:
            steps.append(dict(rule=rule.name, premises=list(rule.premises),
                              conclusion=rule.conclusion))
            known.add(rule.conclusion)
    states = {(True, False): "supported", (False, True): "opposed",
              (True, True): "conflict", (False, False): "unknown"}
    state = states[goal in known, "!" + goal in known]
    return {
        "goal": goal, "state": state, "steps": steps,
        "disposition": {"supported": "confirmed", "opposed": "refuted"}.get(state, "unresolved"),
        "contradictions": sorted(x for x in known if "!" + x in known),
    }


def alternatives(facts, rules, goal, variables):
    """Find inclusion-minimal hypothetical changes that reverse a settled result.

    Enumerate only the small, policy-selected set of mutable predicates. Hold
    admissibility fixed. Never insert the counterfactuals into observed evidence.
    """
    from itertools import combinations

    if len(variables) > 8:
        raise ValueError("counterfactual search exceeds policy limit")
    actual = infer(facts, rules, goal)["state"]
    opposite = {"supported": "opposed", "opposed": "supported"}.get(actual)
    if not opposite:
        return []
    mutable = [x for x in variables if (x in facts) != ("!" + x in facts)]
    changes = []
    for size in range(1, len(mutable) + 1):
        for subset in combinations(mutable, size):
            if any(set(smaller).issubset(subset) for smaller in changes):
                continue
            trial = facts.copy()
            for var in subset:
                before, after = (var, "!" + var) if var in facts else ("!" + var, var)
                del trial[before]
                trial[after] = ["hypothetical"]
            if infer(trial, rules, goal)["state"] == opposite:
                changes.append(subset)
    return [[("!" + x if x in facts else x) for x in group] for group in changes]
