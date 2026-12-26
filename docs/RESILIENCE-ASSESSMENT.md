# Watch-Dawg continuity assessment

Use `assessResilience(manifest)` from `scripts/resilience-assessment.mjs` to review a business continuity inventory offline. The function reads a supplied JSON record and returns findings. It never connects to a service, runs a drill or changes a system. Keep customer inventories private. Use stable, non-secret IDs in place of credentials, customer names, hostnames and raw logs.

## Run the tests

Use `node --test scripts/resilience-assessment.test.mjs` from the repository root. The test file includes a complete fictional input. To assess a local JSON file with Node.js, run the following command in a private workspace.

```sh
node --input-type=module -e '
  import {readFileSync} from "node:fs";
  import {assessResilience} from "./scripts/resilience-assessment.mjs";
  const manifest = JSON.parse(readFileSync(process.argv[1], "utf8"));
  console.log(JSON.stringify(assessResilience(manifest), null, 2));
' /path/to/private-manifest.json
```

## Input rules

- Pass a plain parsed JSON object. Limit request size before parsing in any host application. The module rejects unrecognized fields, malformed record structures and invalid IDs with a TypeError. Callers must display a validation failure and avoid publishing a successful outcome on exception.
- Set `asOf` to the assessment date. Dates accept YYYY-MM-DD at UTC midnight or a timestamp such as 2026-12-22T13:00:00Z with seconds, optional milliseconds and explicit UTC or numeric offset. A drill must fall on or before that instant and within `maxDrillAgeDays` (positive integer, default 90, inclusive). The caller supplies the reference time and freshness policy.
- Supply 1 to 256 `functions` with unique `id`, boolean `critical`, `owner`, numeric `rtoMinutes` and `rpoMinutes`, `offlineProcedure`, `dependencies` and `drills`. The two objectives express the maximum recovery time and data loss in minutes. Zero is a valid target.
- Each dependency has an `id`, `owner`, `healthCheck`, optional boolean `required` (default true) and boolean `independentFallback`. Limit the total to 4,096 dependency entries. An empty inventory needs review. IDs use up to 128 ASCII letters, digits, dots, underscores, colons or hyphens, starting with a letter or digit. The assessor compares IDs without regard to case. Use the same ID for the same provider across functions. A shared provider serving multiple critical functions requires review, even if a fallback is documented.
- Each of `drills.restore`, `drills.failover` and `drills.offline` needs a valid `date`, `result` of `passed`, `reviewer`, `reference`, `recoveryMinutes` and `dataLossMinutes`. Durations and objectives must be finite and nonnegative. Text evidence and descriptions must include visible content and fit within 4,096 UTF-16 code units.
- The optional `incident` record accepts independent `availability`, `dataCompromise` and `causes` fields. Each observation requires a `status` and a non-secret `evidence` reference for any substantive claim. Availability accepts operational, degraded, unavailable or unknown. Data compromise and the four causes (malicious_cyber, software_failure, third_party_failure, physical_hazard) accept confirmed, suspected, unknown or ruled_out.

## Interpret findings

`priority_review` means a critical control has a gap, multiple critical functions share a dependency, or a reported incident condition warrants attention. `review` covers other findings, including explicit unknown or unsupported claims. Missing incident fields stay unknown. The result `no_manifest_gaps_detected` concerns submitted fields only. It makes no assurance of safety or uptime.

A human reviewer must verify records and evidence, confirm that dependency inventories are complete, check that IDs describe distinct systems consistently and evaluate the quality of recovery exercises. For a customer pilot, obtain written scope and keep any live recovery exercise separate from the offline assessment.
