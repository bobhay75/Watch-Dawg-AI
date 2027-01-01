import test from "node:test";
import assert from "node:assert/strict";
import {reviewResponse} from "./response-guard.mjs";
const a={sourceId:"log",reference:"private-log-id",status:"verified"};
const b={sourceId:"endpoint",reference:"private-alert-id",status:"verified"};
const plan={id:"plan1",scope:"one authorized system",rollback:"restore tested baseline",backupReference:"backup-test",impactAssessment:"documented impact"};
test("panic rewrite blocked after fake alert",()=>assert.equal(reviewResponse({action:"rewrite_code",evidence:[{...a,status:"unverified"}]}).decision,"hold_broad_change"));
test("duplicate source does not count twice",()=>assert.equal(reviewResponse({action:"bulk_credential_reset",evidence:[a,{...a,reference:"copy"}]}).decision,"hold_broad_change"));
test("contradictory evidence blocks broad changes",()=>assert.equal(reviewResponse({action:"wipe_system",evidence:[a,b,{...a,status:"contradicted"}]}).decision,"hold_broad_change"));
test("broad change needs exact human review and recovery",()=>{const input={action:"disable_service",evidence:[a,b],plan};assert.equal(reviewResponse(input).decision,"require_change_review");assert.equal(reviewResponse({...input,approval:{planId:"wrong",action:input.action,reviewer:"owner"}}).decision,"require_change_review");assert.equal(reviewResponse({...input,approval:{planId:"plan1",action:input.action,reviewer:"owner"}}).decision,"recommend_human_change_review");});
test("urgent legitimate response is not deferred",()=>assert.equal(reviewResponse({action:"scope_containment",emergency:true}).decision,"escalate_emergency_now"));
test("targeted credential response needs scoped review",()=>{const input={action:"rotate_exposed_credential",evidence:[a],plan};assert.equal(reviewResponse(input).decision,"require_scoped_review");assert.equal(reviewResponse({...input,approval:{planId:"plan1",action:input.action,reviewer:"owner"}}).decision,"recommend_scoped_human_action");});
test("read-only evidence preservation recommended",()=>assert.equal(reviewResponse({action:"preserve_evidence"}).decision,"recommend_read_only"));

import { generateKeyPairSync, sign } from "node:crypto";
import { approvalSigningBytes, createSignedReviewer, evidenceSigningBytes } from "./response-guard.mjs";

test("duplicate refs, aliases and transitive links count once", () => {
  const evidence = [a, { ...b, reference: "  PRIVATE-log-id  " }, b];
  const result = reviewResponse({action:"rewrite_code", evidence});
  assert.equal(result.verifiedSourceCount, 1);
  assert.equal(result.decision, "hold_broad_change");
  assert.equal(result.verification, "assertions_only");
  assert.equal(result.executable, false);
});

test("an emergency bypasses advisory validation even for read-only or malformed requests", () => {
  for (const action of ["observe", "unknown", "wipe_system"]) {
    const r = reviewResponse({action, evidence: null, emergency:true});
    assert.equal(r.decision, "escalate_emergency_now");
    assert.equal(r.executable, false);
  }
});

test("malformed or excessive evidence and ambiguous emergency flags fail validation", () => {
  for (const input of [
    {evidence:Array(129).fill(a)}, {evidence:[{...a, sourceId:"\u200B"}]},
    {plan:null}, {evidence:new Array(1)}, {emergency:"false"}, {approval:{reviewer:"\n"}},
    {plan:{unknown:true}}, {evidence:[{...a, reference:"a".repeat(513)}]}
  ]) {
    assert.throws(() => reviewResponse({action:"observe", ...input}), TypeError);
  }
});

function fixture({sameGroup = false, claimOnce} = {}) {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + 60_000;
  const registry = ["log", "endpoint", "operator"].map(id => ({id, ...generateKeyPairSync("ed25519")}));
  const options = {
    tenant:"example", clock:() => issuedAt,
    sources:registry.slice(0, 2).map(({id, publicKey}) => ({id, publicKey, group:sameGroup ? "shared" : id})),
    reviewers:[{id:"operator",publicKey:registry[2].publicKey}],
    claimOnce:claimOnce ?? (() => {
      const receipts = new Set();
      return key => !receipts.has(key) && Boolean(receipts.add(key));
    })()
  };
  const req = {
    tenant:options.tenant, incident:"case-9", action:"disable_service", plan:{...plan},
    evidence:[a,b].map(row => ({...row, issuedAt, expiresAt})),
    approval:{planId:plan.id, action:"disable_service", reviewer:"operator", issuedAt, expiresAt, nonce:"one-use"}
  };
  function resign() {
    req.evidence.forEach((row, index) => {
      row.signature = sign(null, evidenceSigningBytes(req, index), registry[index].privateKey).toString("base64url");
    });
    req.approval.signature = sign(null, approvalSigningBytes(req), registry[2].privateKey).toString("base64url");
  }
  resign();
  return {req, options, resign, review:createSignedReviewer(options)};
}

test("signed observations and exact review support one recommendation per receipt", () => {
  const {req, review} = fixture();
  const first = review(req);
  assert.equal(first.decision, "recommend_human_change_review");
  assert.equal(first.verification, "signatures_checked");
  assert.equal(first.executable, false);
  assert.equal(review(req).verification, "unverified");
});

test("changing scope, approval, evidence, action, incident or tenant invalidates signed advice", () => {
  const {req, review} = fixture();
  for (const update of [
    {plan:{...req.plan, scope:"different asset"}}, {plan:{...req.plan, rollback:"different recovery"}},
    {approval:{...req.approval, nonce:"other"}}, {evidence:[{...req.evidence[0], reference:"other"},req.evidence[1]]},
    {action:"wipe_system", approval:{...req.approval, action:"wipe_system"}},
    {incident:"other case"}, {tenant:"other tenant"}, {approval:{...req.approval, reviewer:"unknown"}}
  ]) assert.equal(review({...req, ...update}).verification, "unverified");
  assert.equal(review(req).verification, "signatures_checked");
});

test("correlated reporters and duplicated references do not meet the independent source threshold", () => {
  const {req, review} = fixture({sameGroup:true});
  assert.equal(review(req).decision, "hold_broad_change");
  const other = fixture();
  other.req.evidence[1].reference = other.req.evidence[0].reference;
  other.resign();
  assert.equal(other.review(other.req).decision, "hold_broad_change");
});

test("reject expired or future signatures, excessive validity and reused signer keys", () => {
  const {req, options, resign, review} = fixture();
  for (const clock of [() => req.approval.issuedAt-1, () => req.approval.expiresAt]) {
    assert.equal(createSignedReviewer({...options, clock})(req).verification, "unverified");
  }
  req.approval.expiresAt += 900_000;
  resign();
  assert.equal(review(req).verification, "unverified");
  assert.throws(() => createSignedReviewer({...options, reviewers:[options.sources[0]]}), TypeError);
});

test("missing or unavailable replay storage cannot enable positive advice", () => {
  for (const claimOnce of [() => {throw new Error("down");}, () => false, () => undefined, () => "true"]) {
    const {review, req} = fixture({claimOnce});
    assert.equal(review(req).verification, "unverified");
    assert.equal(review({emergency:true, evidence:null}).decision, "escalate_emergency_now");
  }
});

test("signed review keeps untrusted data and signatures out of the result", () => {
  const {review, req} = fixture();
  const output = JSON.stringify(review(req));
  for (const sensitive of [req.plan.scope, req.approval.signature, req.incident, req.evidence[0].reference]) {
    assert.ok(!output.includes(sensitive));
  }
});

test("the signed reviewer refuses a previously consumed review after a store restart", async t => {
  const {createReceiptStore}=await import("./receipt-store.mjs");
  const fs=await import("node:fs");
  const {join}=await import("node:path");
  const {tmpdir}=await import("node:os");
  const dir=fs.realpathSync(fs.mkdtempSync(join(tmpdir(),"wd-review-")));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const {req, options}=fixture();
  for (const expected of ["signatures_checked", "unverified"]) {
    const store=createReceiptStore(dir);
    try {
      const review=createSignedReviewer({...options,claimOnce:store.claimOnce});
      assert.equal(review(req).verification,expected);
    } finally {store.close();}
  }
});
