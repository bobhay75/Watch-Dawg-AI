# Watch-Dawg continuity assessment v1

This offline, manifest-only module supports authorized reviews for contractors, resorts and small businesses. It neither scans nor modifies systems. Its findings reflect submitted assertions and evidence references, not independent verification, regulatory certification or proof of recovery.

## Why
On December 21, 2026 Reuters reported USPS acknowledged a cyber incident while reporting services operational. Alleged data theft and a relationship to recent government software vulnerability incidents were unverified. USPS's FY2026 10-K describes third-party assessment and response drills. Separate availability from data compromise and cause.

Sources:
- https://www.reuters.com/world/us/us-postal-service-tackles-cyber-incident-wake-hacking-group-claims-2026-12-21/
- https://about.usps.com/what/financials/10k-reports/fy2026.pdf#page=18

## Use
Import `assessResilience(manifest)` from `scripts/resilience-assessment.mjs`. See the synthetic test fixture in `scripts/resilience-assessment.test.mjs`.
Run `node --test scripts/resilience-assessment.test.mjs`.

Supply an explicit asOf timestamp, optional maxDrillAgeDays (default 90), and functions with unique IDs, critical flag, owner, RTO and RPO in minutes, safe offline procedure, and dependencies with ID, owner, healthCheck, required (defaults to required) and independentFallback. For each function supply a drills object for restore, failover and offline with date, result, reviewer, reference, recoveryMinutes and dataLossMinutes. References should be internal non-secret IDs; do not include credentials or private customer data.

Optional incident fields: availability {status, evidence}; dataCompromise {status,evidence}; causes {malicious_cyber,software_failure,third_party_failure,physical_hazard}, each {status,evidence}. Cause states: confirmed, suspected, unknown, ruled_out. Availability: operational, degraded, unavailable, unknown. Evidence references are required before non-unknown status is retained; the reviewer must decide evidence quality independently.

The result flags missing objectives, concentration, fallback, stale or failed drills, exceeding objectives, and unclear ownership. No-manifest-gaps-detected is not a safety guarantee. Shared dependencies may still have useful independent fallbacks, so concentration is a human review finding.

## Pilot
Use with the existing $499 pilot: asset inventory, vulnerability prioritization, resilience gaps and remediation verification report. Scope to agreed functions; assess software and vendor incidents in addition to attacks. Run controlled, non-disruptive tabletop exercises; obtain approval before any real failover. Keep client manifests private.
Future work: integrate field desk UI and approved status sources; independently validate evidence; add safe local persistence and report export, explicit consent and retention controls. This prototype does not perform those functions yet.
