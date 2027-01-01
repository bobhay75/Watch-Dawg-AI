import { createHash } from 'node:crypto';
import { reviewJobs } from './review-operations.mjs';
import { assessResilience } from './resilience-assessment.mjs';
import { reviewResponse } from './response-guard.mjs';
import { parseReviewJSON } from './review-json.mjs';
import { renderReview, renderText } from './review-report.mjs';

// Process one authorized data set per invocation. No network, history or persistent settings.
async function main() {
  const [consent, mode, id, format, ...extra] = process.argv.slice(2);
  const jobs = mode === 'jobs';
  if (consent !== '--authorized' || !['jobs','resilience','response'].includes(mode) ||
    (jobs ? (!/^[1-9][0-9]{0,15}$/.test(id) || ![undefined, '--html', '--text'].includes(format)) : id !== undefined) || extra.length) {
    throw new TypeError('Invalid arguments');
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 1048576) throw new TypeError('Input too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks);
  const data = parseReviewJSON(new TextDecoder('utf-8',{fatal:true}).decode(raw));
  const report = jobs ? reviewJobs(data, Number(id)) :
    mode === 'resilience' ? assessResilience(data) : reviewResponse(data);
  const receipt = {mode, inputSha256:createHash('sha256').update(raw).digest('hex'),
    outcome:report.decision ?? report.status};
  process.stderr.write(JSON.stringify(receipt) + '\n');
  process.stdout.write(format === '--html' ? renderReview(report, receipt.inputSha256) :
    format === '--text' ? renderText(report) : JSON.stringify(report, null, 2) + '\n');
  if (jobs && report.decision !== 'checks_passed') process.exitCode = 2;
}
main().catch(() => {
  process.stderr.write('Review refused. Check authorization, mode and input. For emergencies follow your incident plan immediately.\n');
  process.exitCode = 1;
});
