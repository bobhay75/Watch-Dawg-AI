import {createHash} from 'node:crypto';

export const MAX_RECORDS = 10000;
const identity = v => typeof v === 'string' && v.trim().length > 0 && v.length <= 256;
const currency = v => typeof v === 'string' && /^[A-Z]{3}$/.test(v);
const money = v => Number.isSafeInteger(v) && v > 0;
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const key = (...parts) => JSON.stringify(parts.map(p => p.trim()));
const canonical = v => Array.isArray(v) ? v.map(canonical) : object(v)
  ? Object.fromEntries(Object.keys(v).sort().map(k => [k,canonical(v[k])])) : v;

// JSON-only, authorized exports; no external access or account mutations.
export function auditFraudRecords(input) {
  if (!object(input) || !Array.isArray(input.records) || !input.records.length || input.records.length > MAX_RECORDS) {
    throw new TypeError('Expected 1–10000 records in a JSON object');
  }
  const findings = [];
  const payments = new Map();
  const invoices = new Map();
  const add = (code, indexes, reason) => findings.push({code,recordIndexes:indexes,reason});
  const group = (map,k,index) => {
    if (!map.has(k)) map.set(k,[]);
    map.get(k).push(index);
  };
  input.records.forEach((r,i) => {
    if (!object(r)) { add('INVALID_RECORD',[i],'Record must be an object'); return; }
    const scoped = ['organization_id','source_id','account_id','payment_id'].every(k => identity(r[k]));
    if (!scoped) add('MISSING_PAYMENT_IDENTITY',[i],'Payment identity or scope is missing');
    else group(payments,key(r.organization_id,r.source_id,r.account_id,r.payment_id),i);
    if (!identity(r.evidence_ref)) add('MISSING_EVIDENCE',[i],'Original evidence reference is required');
    if (!money(r.amount_cents) || !currency(r.currency)) add('INVALID_AMOUNT',[i],'Positive integer minor units and uppercase currency code required');
    if (!['completed','pending','refunded','failed'].includes(r.status)) add('UNKNOWN_STATUS',[i],'Unrecognized payment status');
    else if (r.status !== 'completed') add('NON_COMPLETED',[i],'Record does not show a completed payment');
    const invoiceIdentity = ['organization_id','vendor_id','invoice_id'].every(k => identity(r[k]));
    if (!invoiceIdentity) add('MISSING_INVOICE_IDENTITY',[i],'Vendor or invoice scope missing');
    if (invoiceIdentity && r.status === 'completed' && scoped) group(invoices,key(r.organization_id,r.vendor_id,r.invoice_id),i);
    if (r.status === 'completed') {
      if (!object(r.expected) || !identity(r.expected.evidence_ref) || !money(r.expected.amount_cents) || !currency(r.expected.currency) || !identity(r.expected.merchant_id)) {
        add('MISSING_APPROVAL_EVIDENCE',[i],'Independent approved payment amount, currency, recipient and evidence reference required');
      } else {
        if (r.amount_cents !== r.expected.amount_cents || r.currency !== r.expected.currency) add('AMOUNT_OR_CURRENCY_MISMATCH',[i],'Payment differs from approved amount or currency');
        if (!identity(r.merchant_id) || r.merchant_id.trim() !== r.expected.merchant_id.trim()) add('RECIPIENT_MISMATCH',[i],'Recipient does not match approved recipient');
        if (r.evidence_ref === r.expected.evidence_ref) add('SHARED_EVIDENCE_REFERENCE',[i],'Payment and approval references should identify separate records');
      }
    }
  });
  for (const rows of payments.values()) if (rows.length > 1) add('DUPLICATE_PAYMENT_ID',rows,'Same scoped payment identifier appears multiple times; distinguish repeated exports from real payments');
  for (const rows of invoices.values()) if (rows.length > 1) add('REPEATED_INVOICE_PAYMENT',rows,'Multiple completed rows reference the same invoice; check duplicate exports, split payments, credits and independent settlement records');
  return {
    version:1,status:findings.length?'REVIEW':'NO_RULE_MATCHES',
    recordCount:input.records.length, findings,
    inputDigest:createHash('sha256').update(JSON.stringify(canonical(input))).digest('hex'),
    externalWritePerformed:false,
    limitations:'A rule match is not proof of fraud. No match is not proof of legitimacy. Evidence references and source authenticity are not independently verified. Input digest is not a signature.'
  };
}
