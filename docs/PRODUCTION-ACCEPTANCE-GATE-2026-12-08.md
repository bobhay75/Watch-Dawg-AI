# Watch-Dawg AI: production acceptance gate (2026-12-08)

**Release disposition: HOLD — do not treat the public GitHub Pages demo as the private production backend.**

## Evidence already verified

- Main integration commit `1ecb3b3fbc8f39a89d6e2af0644aaff69b1bf027` merged Deep Sentinel and Fraud Sentinel.
- [Validate Watch-Dawg AI run 48199549972](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/48199549972) completed successfully: Node, Python, backend-integration and operations-recovery jobs. Within those jobs, backend final-image OS/Python scan, TLS proxy OS scan, disposable MongoDB final-image scan, synthetic TLS/failover/encrypted restore, packaged API with synthetic provider/database and Python regression tests passed.
- [GitHub Pages run 48199549913](https://github.com/bobhay75/Watch-Dawg-AI/actions/runs/48199549913) deployed the **static public demo only**.
- These tests use synthetic credentials and disposable databases. They do not establish installation, secret custody, live backend availability, operator acceptance or an Android production release.

## Required acceptance evidence (all required before production release)

| Gate | Evidence to record privately | Blocking condition |
| --- | --- | --- |
| G1: owner-designated host | Intended operator, host/platform, OS, ownership, isolation design, domain/DNS and hosting capacity; documented approval | No designated authorized backend environment |
| G2: host security | Firewall + IPv6 + Docker-forwarding rules, internal-only API/DB network, deny-by-default proxy egress, host hardening and non-root containers verified **on the actual target** | Any unreviewed public API/DB port or unapproved outbound route |
| G3: PKI and credentials | Trusted production certificates with proper SAN, tested renewal, trusted mTLS, independent CA escrow; scoped owner/monitor/analyst principals; secret storage permissions verified without disclosing secret values | Synthetic/expired certificates, token leakage or missing credential recovery plan |
| G4: database durability | Production database provisioning and role denials; independent failure domains or explicitly documented lower-availability deployment; quorum, storage, retention, capacity and monitoring | Unprovisioned DB, untested quorum recovery or undeclared single-host risk |
| G5: restore/recovery | Owner-selected RPO/RTO; encrypted backup key separately escrowed; actual consistent backup and isolated restore drill; signed receipts and audit checkpoint custody | No recoverable backup or unapproved access to real evidence |
| G6: application integration | Validated health/auth API, KEY-9 enforcement, Deep Sentinel and Fraud Sentinel ingest/correlation, evidence isolation, least privilege, user alerts, rate limits, fail-closed network/credential behavior and rollback in the approved environment | Only isolated/unit tests or any data crossing privacy boundaries |
| G7: Android acceptance | Exact APK/version/hash and signing identity; installation on owner Pixel 7 Pro, permissions, sensor/GPS lifecycle, offline behavior, reconnection, notification handling, evidence retention and battery/thermal evaluation | Only emulator/CI checks; debug APK represented as a production-signed app |
| G8: release decision | Security findings triaged without bypassing scans, signed operator acceptance, rollback rehearsal, public/private surface separation, post-launch monitoring and incident owner | Unresolved critical/high production risk or missing owner acceptance |

## Execution sequence

1. Preserve the successful merged CI evidence, pinned Dockerfiles and image-scanning gates. Re-run all security and regression jobs if production code, base images or dependencies change.
2. Have the owner designate the **private backend target environment** and authorize production access/credential installation in an appropriate approval channel. Do **not** put passwords, keys, private coordinates or evidence in GitHub issues, PRs, workflow artifacts, email, or chat output.
3. Use `docs/SECURE-OPERATIONS-RUNBOOK.md` with the operator to provision real host isolation, certificates, private principal policies, database, storage, audits, backup and recovery. Test against that environment using synthetic fixtures before any private evidence.
4. Record gate-by-gate results and exact build/hash in a **private** acceptance record. A CI green check may be linked, but cannot substitute for target-host verification.
5. Test the candidate Android APK on the Pixel 7 Pro without uninstalling any previous app containing unsynced evidence. Use the Android reconciliation document for compatibility and signing constraints.
6. Promote a reviewed, immutable version only after all eight gates pass. Keep a rollback image, tested recovery path and a named operator; do not automate publication of unreviewed intelligence.

## Current limitations

- The GitHub Pages deployment is not a secure private backend installation.
- The secure Compose definition under `deployment/secure/` is a review template, not proof of a real installation.
- The configured private backend disables live providers by design; an authorized, constrained provider-egress architecture requires separate review.
- The Android preview is not production-signed or device-accepted merely because CI passes.
- No claim of zero vulnerabilities, disaster-resilient availability or enterprise certification follows from the disposable test suite.

**Production status remains HOLD until the exact real environment and Pixel acceptance evidence are available.**
