# Watch-Dawg AI | Investigative standard for security contracts

**Product direction** — Discover consequential activity that existing controls overlook, independently test each conclusion, and give a skeptical reviewer the evidence to reproduce or challenge it.

**Decision today** — Readiness remains unproven. Apply this standard before pursuing a security contract. Limit any future claim to the workflows, data access and products actually tested.

## First investigation to build

Start where the [current MVP](https://github.com/bobhay75/Watch-Dawg-AI) already has relevant records. Connect KEY-9 approval history, financial correction proposals and separately recorded ledger outcomes. Use authorized, read-only exports or synthetic fixtures. The proposal workflow itself makes no external write.

Suppose a reviewer approved a $450 correction for job A. A ledger export shows $450 posted to job B. Both amounts reconcile. Did the posting match the approval?

1. Link the posting to the proposal using a stable reference. Amount and timing alone are insufficient.
2. Reconstruct the approved terms from the original approval record. Compare job, amount, action and applicable time window with the separately sourced posting.
3. Check for a superseding approval, job reassignment, reversal or stale export. Record the evidence for and against each explanation.
4. Report only what the records establish. A verified discrepancy does not establish who caused it or whether anyone intended harm. Missing linkage leaves the case unresolved.

Test a matching posting, a genuine mismatch, a valid reassignment and an incomplete record side by side. Keep expected outcomes hidden from the investigator. These examples test behavior and cannot establish a competitive advantage on their own.

## What qualifies as independent validation

The investigator proposes a claim and names evidence that would disprove it. A separate verification step reads the underlying records, recomputes the relevant facts and checks alternative explanations. Track source lineage so two copies of one event count once. A second model agreeing with the same summary adds no independent evidence.

Classify each claim as confirmed, refuted or unresolved. Preserve contradictory records. Identify what evidence would resolve uncertainty. Keep intervention subject to separate human approval.

## Evidence for each finding

Preserve the original records under restricted access. Give reviewers a redacted packet containing the precise claim, affected scope, UTC timeline, source references, collection history, integrity hashes, relevant policy and software versions, verification steps, counterevidence, limitations and disposition. Link each material assertion to a record. A reviewer must be able to reproduce the result without the original AI conversation.

## Decision before pursuing contracts

For each proposed service, name the conventional products and configurations being compared. Freeze the evaluation plan, acceptable false alarm and miss rates, review workload and minimum useful improvement before revealing case labels. Choose limits with the service owner based on the consequences of mistakes.

Run both approaches on held-out cases with comparable access and time. Include ordinary operations, ambiguous records and known incidents. Have a reviewer establish ground truth independently of either system. Record any advantage due to extra data separately.

| Question | Required evidence |
| --- | --- |
| What did Watch-Dawg add? | Count distinct verified incidents found by both, by each alone and by neither. Report sample sizes and uncertainty. Repeat on fresh cases. |
| What did it cost reviewers? | Report false alarms per 100 benign cases, missed incidents by severity, unresolved cases and analyst minutes per case. Include unresolved incidents in missed-confirmation counts. |
| Can its conclusions withstand scrutiny? | An independent reviewer reproduces every material confirmed finding from preserved evidence. Test whether removing essential evidence causes the system to withhold confirmation. |
| Did it stay within scope? | Verify authorization, access logs, redaction and absence of unapproved changes or disclosures. |

**Hold** if any required test is missing, the measured improvement is inconclusive, agreed limits are exceeded, a material conclusion lacks support or a scope violation occurs. Record failures and retest on fresh cases. Pursue only the service that passes all checks and receives documented independent review.
