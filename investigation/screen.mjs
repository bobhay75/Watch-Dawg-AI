// Read the preserved input only. Replay an already recorded decision on a
// local copy. No approval endpoint, credentials or connector calls.
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
import { createCorrectionPlan, applyApprovedCorrectionPlan } from '../watchdawg.js';

async function screen({ proposal, ledger, authorization: { scope } }) {
  const { source, plan, receipt } = proposal;
  if (!source || !plan || !receipt) return { replay: 'missing', leads: [] };
  const rebuilt = await createCorrectionPlan(source, { createdAt: plan.createdAt });
  const item = rebuilt.proposals.find(p => p.proposalId === scope.proposalId);
  const field = scope.action.slice(4);
  if (!isDeepStrictEqual(plan, rebuilt) || plan.planDigest !== scope.planDigest ||
      item?.transactionId !== scope.transactionId ||
      source.transactions.filter(t => t.id === scope.transactionId).length !== 1 ||
      !Object.hasOwn(item.changes, field) || !receipt.approvedAt) {
    return { replay: 'inconsistent', leads: [] };
  }
  const applied = await applyApprovedCorrectionPlan(source, plan, receipt);
  if (!isDeepStrictEqual(receipt, applied.receipt)) return { replay: 'inconsistent', leads: [] };
  const original = source.transactions[item.transactionIndex];
  const leads = [];
  const seen = new Set();
  for (const [index, row] of ledger.events.entries()) {
    if (row.kind !== 'posting' || row.instructionAction !== scope.action || row.transactionId !== scope.transactionId ||
        row.planDigest !== scope.planDigest || row.proposalId !== scope.proposalId) continue;
    if (seen.has(row.eventId)) continue;
    seen.add(row.eventId);
    const differences = [];
    if (row.jobId !== original.jobId) differences.push('job');
    if (row.amountCents !== Math.round(item.changes[field] * 100)) differences.push('amount');
    if (row.action !== scope.action) differences.push('action');
    if (Date.parse(row.occurredAt) < Date.parse(receipt.approvedAt)) differences.push('before_approval');
    leads.push({ record: 'ledger.events.' + index, differences });
  }
  return { replay: 'matched', leads };
}

try {
  const result = await screen(JSON.parse(readFileSync(0, 'utf8')));
  process.stdout.write(JSON.stringify(result));
} catch {
  process.stdout.write(JSON.stringify({ replay: 'inconsistent', leads: [] }));
}
