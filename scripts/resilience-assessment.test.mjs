import test from "node:test";
import assert from "node:assert/strict";
import {assessResilience} from "./resilience-assessment.mjs";
const drill = {date:"2026-12-20",result:"passed",reference:"synthetic-drill-1",reviewer:"fictional reviewer",recoveryMinutes:15,dataLossMinutes:3};
const fn = {id:"booking",critical:true,owner:"manager",rtoMinutes:30,rpoMinutes:10,offlineProcedure:"Use controlled paper register",dependencies:[{id:"identity",owner:"IT",healthCheck:"local status",independentFallback:true}],drills:{restore:drill,failover:drill,offline:drill}};
const input = {asOf:"2026-12-22",functions:[fn]};
test("documented controls not certification",()=>{const r=assessResilience(input);assert.equal(r.status,"no_manifest_gaps_detected");assert.match(r.limitations,/not independently verified/);});
test("availability and data compromise remain independent",()=>{const r=assessResilience({...input,incident:{availability:{status:"operational",evidence:"agency statement"},dataCompromise:{status:"suspected",evidence:"unverified claim"},causes:{malicious_cyber:{status:"confirmed"}}}});assert.equal(r.availability,"operational");assert.equal(r.dataCompromise,"suspected");assert.equal(r.causes.malicious_cyber,"unknown");});
test("shared dependencies identified",()=>{const r=assessResilience({...input,functions:[fn,{...fn,id:"payments"}]});assert.equal(r.concentration.length,1);assert.equal(r.status,"priority_review");});
test("no fallback, missing drills and objectives",()=>{const r=assessResilience({...input,functions:[{...fn,offlineProcedure:"",rtoMinutes:null,drills:{},dependencies:[{id:"cloud"}]}]});assert.equal(r.status,"priority_review");assert.ok(r.flags.some(x=>x.control.includes("offline/manual")));});
test("failed, stale, future or over-target drills do not pass",()=>{for(const d of [{...drill,result:"failed"},{...drill,date:"2025-01-01"},{...drill,date:"2027-01-01"},{...drill,recoveryMinutes:31},{...drill,dataLossMinutes:11}]){assert.equal(assessResilience({...input,functions:[{...fn,drills:{...fn.drills,restore:d}}]}).status,"priority_review");}});
test("invalid manifest and duplicate ids rejected",()=>{assert.throws(()=>assessResilience({}));assert.throws(()=>assessResilience({...input,functions:[fn,fn]}));});

function reviewFunction(overrides, topLevel = {}) {
  return assessResilience({...input, ...topLevel, functions: [{...fn, ...overrides}]});
}
function reviewRestore(overrides, topLevel = {}) {
  return reviewFunction({drills: {...fn.drills, restore: {...drill, ...overrides}}}, topLevel);
}

test("invalid calendar days and implicit local times cannot establish a review date", () => {
  for (const asOf of ["2026-02-29", "2026-12-22T00:00:00", "2026-12-21T24:00:00Z",
    "12/22/2026", 2026, ["2026-12-22"], null]) {
    assert.throws(() => assessResilience({...input, asOf}), TypeError);
  }
});

test("impossible dates and coercible arrays cannot establish a successful drill", () => {
  for (const date of ["2026-11-31", "2026-12-19T24:00:00Z", "December 20, 2026", ["2026-12-20"]]) {
    assert.equal(reviewRestore({date}).status, "priority_review");
  }
});

test("freshness handles leap days and inclusive UTC boundaries with offsets", () => {
  const top = {asOf:"2028-03-01T00:00:00Z", maxDrillAgeDays:1};
  const all = date => {
    const record = {...drill, date};
    return reviewFunction({drills:{restore:record, failover:record, offline:record}}, top).status;
  };
  assert.equal(all("2028-02-29T01:00:00+01:00"), "no_manifest_gaps_detected");
  assert.equal(all("2028-02-29T00:59:59.999+01:00"), "priority_review");
  assert.equal(all("2028-03-01T00:00:00.001Z"), "priority_review");
});

test("missing dependencies, empty lists, and a missing required fallback raise concerns", () => {
  const missing = {id:"identity", owner:"IT", healthCheck:"local status"};
  for (const dependencies of [undefined, [], [missing]]) {
    assert.equal(reviewFunction({dependencies}).status, "priority_review");
  }
});

test("malformed dependency arrays, booleans and unrecognized keys fail validation", () => {
  const dep = fn.dependencies[0];
  for (const dependencies of [null, {}, [null], [{...dep, required:"false"}],
    [{...dep, independentFallback:"true"}], [{...dep, independantFallback:true}]]) {
    assert.throws(() => reviewFunction({dependencies}), TypeError);
  }
});

test("shared dependencies match case variants, duplicate and unsafe ids are rejected", () => {
  const dep = {...fn.dependencies[0], id:"IDENTITY"};
  const r = assessResilience({...input, functions:[fn, {...fn,id:"pay",dependencies:[dep]}]});
  assert.deepEqual(r.concentration, [{dependencyId:"identity", functions:["booking","pay"]}]);
  assert.throws(() => reviewFunction({dependencies:[...fn.dependencies, dep]}), TypeError);
  assert.throws(() => assessResilience({...input, functions:[fn,{...fn,id:"Booking"}]}), TypeError);
  for (const id of ["*", " spaced", "a".repeat(129), "row\ncontrol"]) {
    assert.throws(() => reviewFunction({id}), TypeError);
  }
});

test("oversized manifests, unrecognized causes and invalid policy windows are rejected", () => {
  assert.throws(() => assessResilience({...input, functions:Array(257).fill(fn)}), /256/);
  assert.throws(() => reviewFunction({dependencies:Array(4097).fill(fn.dependencies[0])}), /4096/);
  assert.throws(() => assessResilience({...input, incident:{causes:{software_failre:{status:"confirmed"}}}}), TypeError);
  for (const maxDrillAgeDays of [0, null, 1.01, "30", Infinity]) {
    assert.throws(() => assessResilience({...input, maxDrillAgeDays}), TypeError);
  }
});

test("unsupported incident claims stay unknown and prompt review", () => {
  const incident = {availability:{status:"operational"}, dataCompromise:{status:"ruled_out", evidence:" "}};
  const result = assessResilience({...input, incident});
  assert.equal(result.status, "review");
  assert.equal(result.availability, "unknown");
  assert.equal(result.dataCompromise, "unknown");
});

test("a reported outage or suspected exposure overrides a clean manifest summary", () => {
  for (const incident of [
    {availability:{status:"unavailable", evidence:"status-report"}},
    {availability:{status:"operational", evidence:"health-report"},
      dataCompromise:{status:"suspected", evidence:"incident-report"}},
    {causes:{software_failure:{status:"confirmed", evidence:"vendor-report"}}}
  ]) {
    assert.equal(assessResilience({...input, incident}).status, "priority_review");
  }
});

test("invisible text, invalid recovery metrics and missing reviewer force review", () => {
  for (const record of [{reference:"\u200b"}, {reviewer:""}, {dataLossMinutes:-1}, {recoveryMinutes:"0"}]) {
    assert.equal(reviewRestore(record).status, "priority_review");
  }
  assert.equal(reviewFunction({critical:false, owner:"\u200b"}).status, "review");
});
