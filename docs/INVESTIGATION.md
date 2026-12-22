# Investigate a correction across records

**Contract status — HOLD.** The [baseline audit](INVESTIGATIVE-BASELINE.md) found a specific gap. A $450 posting to job B could pass an arithmetic audit even though the reviewer approved job A. The new investigator asks whether an outstanding discrepancy remained at a particular UTC cutoff. It tests one instruction per case. A confirmed discrepancy does not identify its cause or the person responsible.

## Run and replay

Use Python 3.12 and Node.js 22 or later on a private POSIX workstation. The investigator needs no network, provider, credentials or database. Run from the repository root. Use only authorized records. The following [synthetic snapshot](../investigation/examples/synthetic.json) contains no answer label.

```sh
work=$(mktemp -d)
python -m investigation run investigation/examples/synthetic.json "$work/case" --authorized
cat "$work/case/packet.json"
```

Record the printed packet SHA-256 **separately** under reviewer control. Keep the exact Git revision and tool versions with it. The archive directory must be new. Its permissions are 0700 and both files are 0600. The program preserves the submitted bytes in `original.json` and writes `packet.json` last. Treat partial output as incomplete. Keep real archives outside the checkout on protected storage.

A second reviewer can inspect each referenced record and rerun the calculation with the same code and valid authorization. Supply the independently retained digest.

```sh
python -m investigation replay "$work/case" --packet-sha256 "$RECORDED_DIGEST" --authorized
```

Replay verifies the packet against the digest, rebuilds the finding from the preserved input, then compares the entire packet byte for byte. Exit 0 means calculation or replay succeeded. Read `disposition` for the finding. A rejected input, code change, expired authority, existing output directory or failed verification stops with a nonzero exit. If access expires, obtain renewed authorization and record a new run, preserving the prior record separately.

## Reason through the example

1. The [JS screen](../investigation/screen.mjs) rebuilds the plan from the original ledger using Watch-Dawg's existing engine. It replays the recorded human decision on an in-memory copy, checks the receipt and flags the job mismatch.
2. The [Python verifier](../investigation/corrections.py) uses the integrity check from JS. It ignores the screen's proposed differences. It independently recomputes $500 × 10% = $50 allocated and $450 spendable in decimal arithmetic. It matches the first reviewer, timestamp, job, action and amount to the original terms.
3. The posting refers to that exact spend instruction. The review journal shows job A, the ledger shows job B and the remaining terms match. The complete journal through the cutoff shows no reversal. The rule for job disagreement derives `!compliant`. Bound evidence, a valid history and an outstanding item then imply `outstanding_discrepancy`.
4. A prior approved reassignment to B could explain the difference. A full reversal could extinguish the outstanding item. The packet lists these as hypothetical ways to overturn the result. Neither is an observation in the sample.

### Explicit logic

The [inference engine](../investigation/logic.py) repeatedly applies rules whose premises are all established, until no new conclusion follows. A negative literal such as `!job_matches` requires evidence. Missing information supplies neither sign. A circular chain cannot establish itself. Support for a claim and its opposite can coexist without licensing unrelated conclusions.

| Proof for claim | Proof against | State | Disposition |
| --- | --- | --- | --- |
| Yes | No | supported | confirmed |
| No | Yes | opposed | refuted |
| Yes | Yes | conflict | unresolved |
| No | No | unknown | unresolved |

Each step names its rule, premises and conclusion. Look up leaf premises in `facts` and resolve the paths against `original.json`. Array indices start at zero. Source and record hashes use sorted compact Python JSON with ASCII escaping. The original input digest covers exact bytes. `code_sha256` binds the implementation. The packet withholds names, identifiers, amounts and free text. Timestamps, hashes and correlations can still be sensitive.

The engine also enumerates inclusion-minimal changes to the five comparison predicates and reversal status that would reverse a settled result, holding evidence quality fixed. Each inner list is a conjunction. Different lists are alternatives. These logical possibilities may require new documentation or be impossible in practice. They never modify the case. A separate test removes each source and reruns fact extraction and deduction. Every removal must yield unresolved.

## Prepare one input

Use the fixture as the field template. Export only authorized data and preserve upstream originals, access history, source identity checks and the mapping to the submitted snapshot separately. The program reads a single local JSON file up to 2 MiB. It rejects duplicate JSON keys. Use opaque identifiers, nonnegative integer USD cents for events and UTC timestamps with milliseconds ending in Z.

- **Authority** — Specify owner, contract or synthetic, the authorization record ID, expiry, permitted method and exact scope. The CLI also requires the operator's explicit attestation. These declarations cannot establish legal authority.
- **Coverage** — Each source declares its upstream origin, collector reference, completeness, inclusive cutoff and collection time. Require three distinct origins and complete history through `asOf`. Copies from one origin add no corroboration. The operator must establish independence and verify clock alignment. The finding covers only the declared period.
- **Proposal** — Use the actual source ledger, `createCorrectionPlan` result and `applyApprovedCorrectionPlan` receipt. The transaction needs a stable unique ID and job ID. Preserve original digest-bound fields. The receipt records a local calculation and proves no external settlement.
- **Reviews** — Supply chronological human decisions in [KEY-9 review export format](../key9/agent-service/key9_core/review_history.py). The export helper validates a previously recorded decision. It cannot grant access or authenticate a person. The existing sandbox connector receipt alone is insufficient. The first decision must match the approval. Each later decision explicitly supersedes its predecessor, with a strictly later timestamp. A changed action or amount requires a newly bound plan. An approved job reassignment can change the job. The latest decision at posting time controls, including a denial. Windows include the start and exclude expiry. Later decisions have no retroactive effect.
- **Ledger** — Supply one settled posting and optionally one full reversal. Link by plan digest, proposal ID, transaction ID and intended `instructionAction`. Keep the actual `action` separate. A single plan may change both spend and vault. Do not derive the intended field from the observed action. A reversal must identify the exact earlier posting and match its job, amount and action. A reversal refutes the outstanding claim while preserving the original comparison.

Each event list allows up to 128 entries. Identical copies of one event count once. Conflicting versions, broken chains, stale coverage, ambiguous postings or missing linkage block a conclusion. Invalid formats stop processing. Exporters must preserve contrary evidence. Never select one of several plausible postings merely to obtain an answer.

## What has been demonstrated

Run `python -m unittest discover -s tests -p 'test_investigation*.py' -v`. The [case regressions](../tests/test_investigation.py) separate expected outcomes from input data. They cover a match, wrong job, reassignment, denial, reversal, stale export, conflicting copies, source removal, tampering and replay. A separate truth-table check exhausts all 4,096 combinations of positive, negative, conflicting or missing evidence for the five comparisons and outstanding status, in both rule orders. This checks formal behavior with fixed prerequisites. It cannot validate how real-world evidence was collected. The [benchmark tests](../tests/test_investigation_benchmark.py) use fabricated studies to exercise the decision rules.

These checks establish synthetic behavior only. This version requires scoped exports and does not collect production history, authenticate the source assertions, run a persistent evidence vault, or compare live products. Use the [paired benchmark](INVESTIGATION-BENCHMARK.md) and [investigative standard](INVESTIGATIVE-STANDARD.md) before pursuing contracts. Production acceptance remains a [separate decision](PRODUCTION-ACCEPTANCE-GATE-2026-12-08.md). No deployment or intervention is authorized by this tool.
