# Watch-Dawg AI investigative baseline

**Hold security contract pursuit.** At [commit `6656737`](https://github.com/bobhay75/Watch-Dawg-AI/tree/6656737ed633fcc4f23dcc8b60bc79fc0d23997f), Watch-Dawg could verify allocation arithmetic while overlooking a change in which job received the money. The repository supplied no comparative results establishing an advantage over a named security product.

This is a pre-change review of the first workflow in the investigative standard. It covers source, local tests and a synthetic counterexample. It excludes later changes, customer data, live systems, product trials and independent acceptance.

## Reproduce the gap

On the baseline revision, run this from the repository root with Node.js 24. The first transaction represents the approved local copy. The second simulates a ledger export with a different job. Both have the same transaction ID, $500 gross, $50 vault and $450 spendable.

```sh
node --input-type=module <<'JS'
import { createCorrectionPlan, applyApprovedCorrectionPlan, runWatchDawg } from './watchdawg.js'
const input = { transactions: [
  { id: 'D1', type: 'deposit', gross: 500, rate: 0.1, vault: 20, spend: 480, jobId: 'A' }
] }
const plan = await createCorrectionPlan(input, { createdAt: '2026-01-01T00:00:00Z' })
const { corrected } = await applyApprovedCorrectionPlan(input, plan, {
  decision: 'APPROVE', approver: 'tester', planDigest: plan.planDigest
})
const observed = structuredClone(corrected)
observed.transactions[0].jobId = 'B'
for (const record of [corrected, observed]) {
  console.log(record.transactions[0].jobId, runWatchDawg(record).status)
}
JS
```

Observed output was `A VERIFIED` followed by `B VERIFIED`. [The financial engine](../watchdawg.js) evaluates allocation amounts in `auditAllocation` and balances in `reconcile`. Its verdict does not cover whether an external posting honored the approval. This example demonstrates one gap in Watch-Dawg's own coverage. Only a separate comparison could establish what other products miss.

## Assessment against the standard

| Requirement | Evidence at the baseline | Missing for this investigation |
| --- | --- | --- |
| Discover a discrepancy across systems | [`createCorrectionPlan` and `applyApprovedCorrectionPlan`](../watchdawg.js) bind the source, plan and corrected copy with hashes. [KEY-9 receipts](../key9/agent-service/key9_core/audit.py) record the event, scope and digest of a redacted result. | Proposal IDs restart by position in each plan. Bind the plan digest, proposal and stable transaction to actual approved terms and a separately collected posting. A local copy cannot demonstrate settlement. |
| Independently test the claim | [`build_audit_prompt`](../backend/server.py) supplies the model with a compacted input, computed verdict and report. [Fraud Sentinel](../fraud_sentinel/core.py) identifies duplicate-payment candidates and lists checks. [`assess`](../sentinel/hypothesis_assessor.py) poses alternative explanations for overlapping outages. | Recompute job, amount, action and timing from the original records. Check supersession, reassignment, reversal and freshness. Distinguish confirmed, refuted and unresolved claims. Test that removing decisive evidence prevents confirmation. |
| Establish independence and preserve conflicting evidence | [`analyze`](../sentinel/independent_signals.py) counts distinct source IDs marked independent by the collector. [`reconcile`](../fraud_sentinel/source_reconcile.py) tracks repeated public transaction IDs across pages. | Trace copies back to one originating event. Account for conflicting versions and missing links. Record what evidence could resolve each uncertain case. |
| Enable review and reproduction | [Field bundles](../field-security-export.js) support regeneration and integrity checks. [Snapshot helpers](../scripts/intelligence_common.py) preserve raw feed bytes and check supplied hashes. [Government evidence](../scripts/generate_government_evidence.py) inventories the build. | Preserve access-restricted case originals. Tie each assertion and counterexample to source records in a redacted, versioned packet. Demonstrate replay from those records by a separate reviewer. Hashes alone cannot authenticate a collector. |
| Stay within authority | The financial correction receipt declares no external write. [`approve_export`](../key9/agent-service/main.py) refuses non-sandbox execution. [`AuditJournal`](../backend/audit.py) protects backend event logs. [The public build](../scripts/build-public.mjs) uses an asset allowlist. | Verify authority and access history for the actual records, control disclosure of reports and retain separate human approval for any intervention. A sandbox action cannot establish authenticated production approval. |
| Measure useful improvement | [Financial tests](../test.mjs) exercise correct and anomalous allocations, changed ledgers and approval binding. The reviewed tests have no paired, held-out product evaluation. | Freeze product versions, settings, thresholds and workload limits before revealing labels. Use independently adjudicated incidents, normal cases and ambiguous cases. Measure paired outcomes, uncertainty, errors by severity and analyst time. Separate any data-access advantage and repeat on fresh cases. |

## Checks run on the baseline

An isolated archive of the commit passed the following local checks with Node.js 24.22.3 and Python 3.12.14.

| Command from repository root | Result |
| --- | --- |
| `node test.mjs` | All assertions passed |
| `node --test field-security-app.test.mjs public-build.test.mjs` | 24 passed |
| `(cd key9/agent-service && python3 -m unittest discover -s tests -p 'test_workflow.py')` | 6 passed |
| `python3 -m unittest discover -s tests -p 'test_fraud_sentinel.py'` | 8 passed |
| `python3 -m unittest discover -s tests -p 'test_independent_signals.py'` | 6 passed |
| `python3 -m unittest discover -s tests -p 'test_hypothesis_assessor.py'` | 3 passed |
| `python3 -m unittest discover -s tests -p 'test_provenance_correlation_boundaries.py'` | 3 passed |

These are targeted regression checks. Contract pursuit still requires the comparative evidence and independent review above. The [production acceptance gate](PRODUCTION-ACCEPTANCE-GATE-2026-12-08.md) separately governs deployment.
