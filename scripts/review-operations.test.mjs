import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { reviewJobs } from './review-operations.mjs';

const run = 51071925020;
const raw = readFileSync(new URL('../tests/fixtures/validation-51071925020.json', import.meta.url));
const fixture = () => JSON.parse(raw);
const cli = fileURLToPath(new URL('./review-operations-cli.mjs', import.meta.url));
const runCLI = (args, input) => spawnSync(process.execPath, [cli, ...args], {input, encoding:'utf8'});
const args = ['--authorized','jobs',String(run)];

test('recorded PR job export contains both successes and two scan failures', () => {
  const result = reviewJobs(fixture(), run);
  assert.equal(result.decision, 'hold');
  assert.equal(result.productionApproved, false);
  assert.deepEqual(result.jobs.filter(x=>x.result==='success').map(x=>x.name), ['node','python']);
  const checks = result.jobs.flatMap(x=>x.checks);
  assert.deepEqual(checks.filter(c=>c.result==='failure').map(c=>c.check),
    ['Scan backend OS and Python artifacts','Scan the exact disposable MongoDB runtime']);
  assert.equal(checks.filter(c=>c.result==='skipped').length, 2);
});

test('job identity, total, run ID and unique steps are mandatory', () => {
  for (const edit of [
    x=>x.jobs.push(x.jobs[0]), x=>x.jobs[1].id=x.jobs[0].id,
    x=>x.jobs[0].run_id++, x=>x.jobs[0].name='other', x=>x.total_count=50,
    x=>x.jobs[0].steps.push(x.jobs[0].steps[0])
  ]) {
    const x=fixture(); edit(x);
    assert.throws(()=>reviewJobs(x,run),TypeError);
  }
});

test('a missing job or missing required step never yields a pass', () => {
  const x=fixture();
  for (const j of x.jobs) {
    j.conclusion='success';
    for (const s of j.steps) s.conclusion='success';
  }
  const pass=reviewJobs(x,run);
  assert.equal(pass.decision,'checks_passed');
  assert.equal(pass.productionApproved,false);
  const y=structuredClone(x);
  y.jobs.pop();
  assert.equal(reviewJobs(y,run).decision,'incomplete');
  x.jobs[0].steps=x.jobs[0].steps.filter(s=>!s.name.includes('Scan backend'));
  assert.equal(reviewJobs(x,run).decision,'incomplete');
});

test('CLI never renders arbitrary input text, credentials or job URLs', () => {
  const x=fixture();
  x.jobs[0].steps[0].name='<script>private-credential</script>';
  const p=runCLI([...args,'--html'],JSON.stringify(x));
  assert.equal(p.status,2);
  assert.match(p.stdout,/Hold for review/);
  assert.doesNotMatch(p.stdout+p.stderr,/private-credential|<script>|https?:\/\//);
  assert.match(JSON.parse(p.stderr).inputSha256,/^[a-f0-9]{64}$/);
});

test('local reviewer requires consent and limits size and malformed data', () => {
  for (const [argv, input] of [[args.slice(1),raw],[args,'private-bad-input'],[args,Buffer.alloc(1048577)]]) {
    const p=runCLI(argv,input);
    assert.equal(p.status,1);
    assert.equal(p.stdout,'');
    assert.doesNotMatch(p.stderr,/private-bad-input/);
  }
});

test('response mode handles an operator emergency and designates its advisory scope', () => {
  const p=runCLI(['--authorized','response'],'{"emergency":true}');
  assert.equal(p.status,0);
  assert.equal(JSON.parse(p.stdout).decision,'escalate_emergency_now');
  assert.equal(JSON.parse(p.stdout).executable,false);
});
test('resilience review requests evidence for undocumented fallback', () => {
  const p=runCLI(['--authorized','resilience'],JSON.stringify({
    asOf:'2026-12-22',functions:[{id:'office',critical:true,dependencies:[{id:'provider'}]}]
  }));
  assert.equal(p.status,0);
  assert.equal(JSON.parse(p.stdout).status,'priority_review');
});
test('patched image run has evidence for all required checks and stays advisory', () => {
  const data=readFileSync(new URL('../tests/fixtures/validation-51075914150.json',import.meta.url));
  const p=runCLI(['--authorized','jobs','51075914150','--text'],data);
  assert.equal(p.status,0);
  assert.match(p.stdout,/Workflow checks passed/);
  assert.match(p.stdout,/No approval issued/);
});

test('duplicate keys and extreme depth are rejected before triage', () => {
  for (const input of [
    '{"action":"observe","emergency":true,"emer\\u0067ency":false}',
    '['.repeat(33) + ']'.repeat(33)
  ]) assert.equal(runCLI(['--authorized','response'],input).status,1);
});
