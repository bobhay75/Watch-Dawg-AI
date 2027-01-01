// Watch-Dawg AI validation workflow profile. Never infers an intrusion from a build failure.
const PROFILE = new Map([
  ['node', ['Deterministic engine regression tests', 'Frontend server syntax']],
  ['python', ['Offline intelligence regressions', 'Backend syntax', 'Backend lint']],
  ['backend-integration', [
    'Run all Python suites with real disposable MongoDB',
    'Audit backend runtime and development dependencies',
    'Build private backend container locally',
    'Scan backend OS and Python artifacts',
    'Verify image contains only runtime Python files',
    'Exercise packaged API with synthetic provider and disposable database'
  ]],
  ['operations-recovery', [
    'Lint and test offline recovery boundaries', 'Audit operational dependencies',
    'Build isolated backend and TLS proxy (never publish images)',
    'Scan TLS proxy OS artifacts', 'Synthetic TLS, least privilege, failover and encrypted restore',
    'Verify non-root MongoDB server/shell without unused helpers',
    'Scan the exact disposable MongoDB runtime'
  ]]
]);
const validID = v => Number.isSafeInteger(v) && v > 0;
function status(row) {
  if (!row || row.status !== 'completed') return 'unknown';
  return ['success', 'failure', 'skipped', 'cancelled', 'timed_out'].includes(row.conclusion)
    ? row.conclusion : 'unknown';
}
export function reviewJobs(data, runId) {
  if (!validID(runId) || !Array.isArray(data?.jobs) || !data.jobs.length ||
    data.jobs.length > 100 || (data.total_count !== undefined && data.total_count !== data.jobs.length)) {
    throw new TypeError('Expected one complete validation run');
  }
  const jobs = new Map(), ids = new Set();
  for (const job of data.jobs) {
    if (!job || job.run_id !== runId || !validID(job.id) || ids.has(job.id) ||
        !PROFILE.has(job.name) || jobs.has(job.name) ||
        !Array.isArray(job.steps) || job.steps.length > 250) {
      throw new TypeError('Unexpected workflow, mixed runs or duplicate job');
    }
    ids.add(job.id);
    const seen = new Set(), names = new Map();
    for (const step of job.steps) {
      if (!validID(step?.number) || seen.has(step.number) || typeof step.name !== 'string' ||
          !step.name.trim() || names.has(step.name)) throw new TypeError('Ambiguous step');
      seen.add(step.number);
      names.set(step.name, step);
    }
    jobs.set(job.name, {job, names});
  }
  const results = [];
  for (const [name, checks] of PROFILE) {
    const {job, names} = jobs.get(name) || {};
    const rows = checks.map(check => ({check, result: status(names?.get(check))}));
    const extra = job?.steps.filter(step => !checks.includes(step.name) && status(step) !== 'success') ?? [];
    results.push({name, id: job?.id ?? null, result: status(job), checks: rows,
      otherIssues: extra.length, otherFailed: extra.some(step => status(step) === 'failure')});
  }
  const failures = results.some(j => j.result === 'failure' || j.otherFailed ||
    j.checks.some(c => c.result === 'failure'));
  const complete = results.every(j => j.result === 'success' && !j.otherIssues &&
    j.checks.every(c => c.result === 'success'));
  return {runId, decision: failures ? 'hold' : complete ? 'checks_passed' : 'incomplete',
    jobs: results, productionApproved: false,
    limits: 'Offline review of supplied job records. Verify their origin and the deployed environment separately.'};
}
