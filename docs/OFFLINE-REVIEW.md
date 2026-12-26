# Offline operations review

This operator tool reads one authorized, locally supplied JSON record from standard input. It uses Node.js 22 or later. No service credentials, network requests, third-party packages or live integrations are required. Each invocation is isolated. Keep each customer's inputs and outputs in a separate private working directory on an access-controlled machine. Use opaque IDs and exclude raw logs, personal data and secrets. The authorization switch records operator intent only. The host controls access.

## Replay two recorded builds

From the repository root on Linux, run the commands below. The first command intentionally exits 2 and the second exits 0. Do not chain them with &&. Use --html instead of --text for an expandable report, or leave the format out for JSON. Standard error carries a compact audit record with a SHA-256 digest of the exact input bytes and the result. Keep the audit stream private. The digest helps compare files. Verify the source separately.

```sh
umask 077
node scripts/review-operations-cli.mjs --authorized jobs 51071925020 --text < tests/fixtures/validation-51071925020.json
node scripts/review-operations-cli.mjs --authorized jobs 51075914150 --text < tests/fixtures/validation-51075914150.json
```

The two fixtures are GitHub connector job and step exports for the [original validation](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/51071925020) and [container update](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/51075914150). The tool was developed after these runs. It replays the records and takes no action against the runner or deployment. Check the repository, workflow, attempt, head commit and run ID at the source. Never treat a supplied file as signed testimony.

The built-in profile covers four jobs in Validate Watch-Dawg AI. It expects GitHub Actions job fields id, name, run_id, status, conclusion and steps with name, number, status and conclusion. It rejects mixed runs, ambiguous steps, duplicates and unknown jobs. Missing jobs or required checks prevent a passing result. Other unsuccessful steps also prevent a passing result. Review the profile when workflow names change. Keep the original scan reports and review outstanding findings separately even if the workflow passes. The reader does not inspect vulnerabilities or certify infrastructure.

## Review other records

```sh
node scripts/review-operations-cli.mjs --authorized resilience < private-inventory.json
node scripts/review-operations-cli.mjs --authorized response < private-review.json
```

The input limit is 1 MiB and 32 nested levels. Duplicate JSON keys are rejected. Exit 1 indicates invalid input or a processing error. For job reviews exit 2 indicates failure or incomplete checks. In the other modes exit 0 means processing completed. Inspect the decision before taking action. Follow the authorized incident plan immediately during an emergency, even if this tool fails.

See [inventory schema](RESILIENCE-ASSESSMENT.md) and [response policy](RESPONSE-GUARD.md). The command-line response mode is for unsigned tabletop analysis. It never issues execution permission. Production callers must use their own trusted signer registry and the signed API.

## Single-host signed review

Provision a stable private 0700 directory under a trusted parent on a local persistent Linux volume. All workers for the same authority must share the same directory. Use a trusted host clock. Pass the configured signing keys in application code, separate from every incident. A minimal integration follows.

```js
import {createReceiptStore} from "./scripts/receipt-store.mjs";
import {createSignedReviewer} from "./scripts/response-guard.mjs";
const store = createReceiptStore(privateDirectory);
try {
  const review = createSignedReviewer({tenant, sources, reviewers, claimOnce:store.claimOnce});
  const advisory = review(request);
  // Route the advisory to the authorized operator.
} finally {
  store.close();
}
```

The store uses exclusive file creation and syncs empty markers named by digest. On Linux it requires /proc/self/fd. Disk errors and unsafe permissions prevent a positive signed recommendation. Monitor free inodes and capacity. Spent markers persist. A privileged deletion, old backup restore, network filesystem or separate host can defeat the single-host guarantee. Use a shared transactional store with rollback protection for distributed use.

## Verification and rollback

Run npm test on a complete checkout. Run node --test scripts/receipt-store.test.mjs scripts/resilience-assessment.test.mjs scripts/response-guard.test.mjs scripts/review-operations.test.mjs for this component only. Run the authored scenario-benchmark.mjs in an empty private directory, since it writes scenario-results.json. Its cases are synthetic.

For a failed candidate, stop promotion, preserve evidence and return to a previously reviewed build in staging. Preserve audit events and spent receipt markers across rollback. Rebuild and scan the selected images, then rerun the packaged API, recovery and access checks before any subsequent release. The project [production acceptance record](PRODUCTION-ACCEPTANCE-GATE-2026-12-08.md) lists remaining deployment requirements.
