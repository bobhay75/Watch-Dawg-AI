// Only reviewJobs profile labels, enumerated states, integers and a local digest reach this page.
const esc = v => String(v).replace(/[&<>"']/g, c => ({
  '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;'
})[c]);
const titles = {hold:'Hold for review', incomplete:'Missing evidence',checks_passed:'Workflow checks passed'};
const states = {success:'Passed', failure:'Failed', skipped:'Skipped', timed_out:'Timed out',cancelled:'Cancelled',unknown:'Unverified'};
const styles = `
:root{color-scheme:light;--ink:#112b37;--sub:#496371;--line:#d1dedd;--positive:#086957;--caution:#a6381a}
*{box-sizing:border-box}body{background:#f4f7f6;margin:0;font:17px/1.45 Arial,sans-serif;color:var(--ink)}
main,header{max-width:930px;margin:auto;padding:0 28px}header,summary,.row,.top{display:flex;align-items:center;justify-content:space-between;gap:14px}
header{padding-top:23px;padding-bottom:21px;border-bottom:2px solid var(--ink)}header b{font-size:21px;letter-spacing:-.7px}
header span,.tag,small,footer{font:14px/1.4 monospace;color:var(--sub)}.tag{font-weight:bold;letter-spacing:1.4px;text-transform:uppercase}
.hero{padding:33px 0 25px}h1{font-size:clamp(32px,5vw,47px);letter-spacing:-1.8px;line-height:1.1;margin:9px 0 12px}
p{margin:5px 0 0;color:var(--sub);max-width:700px}h2{font-size:21px;letter-spacing:-.4px;margin:20px 0 12px}
.top{align-items:baseline}.list{border:1px solid var(--line);background:white;border-radius:10px;overflow:hidden}
.row,summary{padding:15px 20px;border-top:1px solid var(--line)}.list>.row:first-child,.list>details:first-child summary{border-top:0}
summary{cursor:pointer;list-style:none;font-weight:bold}summary::before{content:'+';font:20px monospace}details[open] summary::before{content:'−'}
summary span{flex:1}details[open] summary{background:#e8eeec}details .row{padding-left:52px;font-size:16px}
strong{display:inline-flex;align-items:center;gap:8px;white-space:nowrap;font-size:16px;color:#6f5722}strong:before{content:'';border-radius:6px;display:block;background:currentColor;width:9px;height:9px}
.failure,.hold{color:var(--caution)}.success,.checks_passed{color:var(--positive)}footer{margin:30px 0;padding:20px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}footer p{margin-bottom:8px}
@media(max-width:550px){body{font-size:15px}main,header{padding-left:16px;padding-right:16px}header span,small{font-size:12px}summary,.row,details .row{padding:13px 10px}strong{font-size:14px}summary{gap:6px}.top{flex-wrap:wrap;gap:0}}
@media print{details{break-inside:avoid}body{background:white}}
`;
export function renderReview(report, digest) {
  const {runId, decision, jobs} = report;
  const status = s => `<strong class="${esc(s)}">${esc(states[s])}</strong>`;
  const row = c => `<div class="row"><span>${esc(c.check)}</span>${status(c.result)}</div>`;
  const issues = jobs.flatMap(j => j.checks).filter(c => c.result !== 'success');
  const other = jobs.reduce((n,j)=> n+j.otherIssues,0);
  const summary = decision === 'hold' ? 'At least one job or step failed. Inspect the failures and rerun the affected checks.' :
    decision === 'incomplete' ? 'Required evidence is incomplete. Obtain a complete run before proceeding.' :
    'All four jobs and their required checks passed. Production sign-off is separate.';
  return `<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Watch-Dawg | Review ${esc(runId)}</title>
<style>${styles}</style><header><b>Watch-Dawg</b><span>GitHub Actions / ${esc(runId)}</span></header>
<main><section class="hero"><div class="tag">Offline validation review</div><h1 class="${esc(decision)}">${esc(titles[decision])}</h1>
<p>${esc(summary)}</p></section><div class="top"><h2>Validation jobs</h2><small>Expand a job to inspect its checks</small></div>
<div class="list">${jobs.map(j => `<details><summary><span>${esc(j.name)}</span>${status(j.result)}</summary>${j.checks.map(row).join('')}
<div class="row"><small>Job ${esc(j.id ?? 'unavailable')} · Additional steps needing review: ${j.otherIssues}</small></div></details>`).join('')}</div>
${issues.length ? '<h2>Required checks needing attention</h2><div class="list">'+issues.map(row).join('')+'</div>':''}
${other ? '<p>Other steps needing review, including cleanup: '+other+'</p>':''}
<footer><p>${esc(report.limits)}</p><p>Production approval is outside this report.</p>Input SHA-256<br>${esc(digest)}</footer></main></html>`;
}

export function renderText(report) {
  const list = report.jobs.flatMap(j => j.checks);
  const scans = list.filter(c => c.check.startsWith('Scan '));
  const lines = [
    'Watch-Dawg  /  Validation review',
    'GitHub Actions  #' + report.runId,
    '', ...report.jobs.map(j=>j.name.padEnd(23) + states[j.result]),
    '', ...scans.map(c => c.check.replace('Scan ', '').padEnd(40) + states[c.result]),
    '', 'Decision    ' + titles[report.decision],
    'Deployment  No approval issued'
  ];
  return lines.join('\n') + '\n';
}
