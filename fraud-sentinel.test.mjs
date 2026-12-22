import assert from 'node:assert/strict';
import {test} from 'node:test';
import {runWatchDawg,createCorrectionPlan,applyApprovedCorrectionPlan} from './watchdawg.js';

const ledger = (ids=['same','same'], bad=false) => ({opening:{spendable:200,vaulted:0},transactions:ids.map(id=>({id,type:'deposit',gross:100,rate:.1,vault:bad?0:10,spend:bad?100:90}))});
test('duplicate ledger IDs flag every row without changing observed records',()=>{
  const input=ledger(); const before=JSON.stringify(input); const report=runWatchDawg(input);
  assert.equal(report.status,'REVIEW');
  assert.ok(report.score<100);
  assert.equal(report.summary.entries.filter(e=>e.status==='REVIEW').length,2);
  assert.equal(report.summary.spendable,380);
  assert.equal(JSON.stringify(input),before);
});
test('duplicate IDs cannot produce correction proposals',async()=>{
  const plan=await createCorrectionPlan(ledger(undefined,true));
  assert.equal(plan.proposals.length,0);
  assert.equal(plan.unhandledReviews.length,2);
});
test('unique IDs and legacy missing IDs remain compatible',()=>{
  assert.equal(runWatchDawg(ledger(['a','b'])).status,'VERIFIED');
  assert.equal(runWatchDawg(ledger([undefined,undefined])).status,'VERIFIED');
});
test('legacy approved duplicate correction plans fail closed',async()=>{
  const input=ledger(undefined,true);
  const {createHash}=await import('node:crypto');
  const canonical=o=>Array.isArray(o)?o.map(canonical):o&&typeof o==='object'?Object.fromEntries(Object.keys(o).sort().map(k=>[k,canonical(o[k])])):o;
  const digest=o=>createHash('sha256').update(JSON.stringify(canonical(o))).digest('hex');
  const plan={version:1,createdAt:'2026-01-01T00:00:00Z',sourceDigest:digest(input),proposals:[{proposalId:'TX-0001',transactionIndex:0,transactionId:'same',changes:{vault:10,spend:90}}],unhandledReviews:[],requiresHumanApproval:true,externalWritePerformed:false};
  plan.planDigest=digest(plan);
  await assert.rejects(()=>applyApprovedCorrectionPlan(input,plan,{decision:'APPROVE',approver:'test',planDigest:plan.planDigest}),/duplicate/i);
});

import {auditFraudRecords} from './fraud-sentinel.mjs';
const payment=(changes={})=>({organization_id:'private-org',source_id:'processor',account_id:'private-account',payment_id:'pay1',vendor_id:'vendor',invoice_id:'inv1',merchant_id:'merchant',amount_cents:1000,currency:'USD',status:'completed',evidence_ref:'payment-proof',expected:{amount_cents:1000,currency:'USD',merchant_id:'merchant',evidence_ref:'approval-proof'},...changes});
const audit=(...records)=>auditFraudRecords({records});
const has=(report,code)=>report.findings.some(f=>f.code===code);
test('clean evidence-shaped payment returns no rule matches, not verified fraud-free',()=>{
  const r=audit(payment()); assert.equal(r.status,'NO_RULE_MATCHES'); assert.equal(r.externalWritePerformed,false);
});
test('duplicate payment IDs flag both rows even with different amounts',()=>{
  const r=audit(payment(),payment({amount_cents:1200})); assert.equal(r.status,'REVIEW');
  assert.deepEqual(r.findings.find(f=>f.code==='DUPLICATE_PAYMENT_ID').recordIndexes,[0,1]);
  assert.ok(has(r,'AMOUNT_OR_CURRENCY_MISMATCH'));
});
test('separate account scopes do not falsely collide',()=>{
  const r=audit(payment(),payment({account_id:'another',invoice_id:'inv2'}));
  assert.equal(r.status,'NO_RULE_MATCHES');
});
test('repeated invoice across sources is reviewed without alleging fraud',()=>{
  const r=audit(payment(),payment({source_id:'bank',payment_id:'pay2'}));
  assert.ok(has(r,'REPEATED_INVOICE_PAYMENT')); assert.ok(!has(r,'DUPLICATE_PAYMENT_ID'));
});
test('separate organizations do not collide',()=>{
  assert.equal(audit(payment(),payment({organization_id:'different'})).status,'NO_RULE_MATCHES');
});
test('currency or recipient differences and missing evidence are reviewable',()=>{
  const r=audit(payment({currency:'EUR',merchant_id:'other',evidence_ref:''}));
  for(const code of ['AMOUNT_OR_CURRENCY_MISMATCH','RECIPIENT_MISMATCH','MISSING_EVIDENCE']) assert.ok(has(r,code));
});
test('pending, refunded and failed not classified as completed duplicates',()=>{
  const r=audit(payment(),payment({payment_id:'pay2',status:'pending'}),payment({payment_id:'pay3',status:'refunded'}),payment({payment_id:'pay4',status:'failed'}));
  assert.ok(has(r,'NON_COMPLETED')); assert.ok(!has(r,'REPEATED_INVOICE_PAYMENT'));
});
test('malformed input fails closed',()=>{
  assert.throws(()=>auditFraudRecords({records:[]})); assert.throws(()=>auditFraudRecords({records:Array(10001).fill(null)}));
  for(const v of [0,-1,10.1,'1000',NaN]) assert.ok(has(audit(payment({amount_cents:v})),'INVALID_AMOUNT'));
  assert.ok(has(audit(null),'INVALID_RECORD')); assert.ok(has(audit(payment({status:'odd'})),'UNKNOWN_STATUS'));
});
test('missing independent approval and shared references flagged',()=>{
  assert.ok(has(audit(payment({expected:null})),'MISSING_APPROVAL_EVIDENCE'));
  assert.ok(has(audit(payment({evidence_ref:'approval-proof'})),'SHARED_EVIDENCE_REFERENCE'));
});
test('report omits private raw identifiers, digest deterministic, input unchanged',()=>{
  const p=payment(); const before=JSON.stringify(p); const r=audit(p,p);
  assert.equal(JSON.stringify(p),before); assert.ok(!JSON.stringify(r).includes('private-account'));
  assert.ok(!JSON.stringify(r).includes('payment-proof')); assert.equal(r.inputDigest,audit(p,p).inputDigest);
  assert.notEqual(r.inputDigest,audit(payment({amount_cents:1001})).inputDigest);
});
