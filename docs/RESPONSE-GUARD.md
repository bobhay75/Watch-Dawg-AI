# Response Guard

The guard recommends what a human should review before changing a system. It has no executor. All responses carry `executable: false`. An explicit boolean emergency flag returns `escalate_emergency_now` before reading evidence or evaluating approval, including on malformed or read-only requests. This advises an operator to use the authorized incident plan. The caller must route that advice and decide how to act.

## Run locally

Use Node.js 22+ and run `node --test scripts/response-guard.test.mjs`. The tests generate ephemeral Ed25519 keys and exercise real signature verification on controlled records. The example receipt store lives only in process memory. No VPN service, production credentials or customer traffic is involved.

## Two entry points

- `reviewResponse(input)` is the compatible offline exercise path. It labels caller-supplied status and approval fields as `assertions_only`. A reviewer name and matching plan ID cannot establish identity. Use this entry point only to explore how declared facts affect a recommendation.
- `createSignedReviewer({tenant, sources, reviewers, claimOnce, clock})` returns a function for a single trusted tenant. Use this path when authenticated recommendations are needed. Bind it in trusted application code. Never accept a client-selected verification mode, caller-supplied registry, clock or storage callback. Keep private signing keys outside this module.

Both paths accept a plain JSON record. Apply request size limits before parsing. Reject duplicate JSON object keys at the ingestion boundary. The unsigned path throws a TypeError for malformed input. The signed path escalates failed validation and untrusted signatures for investigation. It returns no raw evidence, names, signatures or private plan details.

## Evidence and operator review

The normal input fields are `action`, optional boolean `emergency`, `plan`, `evidence` and `approval`. An evidence item has `sourceId`, `reference` and `status` (verified, unverified or contradicted). Supply only non-secret reference IDs. Up to 128 items are accepted. Shared sources or references link reports into one evidence group, including indirect copies. Identifiers are normalized for grouping using NFKC, trimming and lowercase. Choose opaque reference IDs that tolerate this normalization. Treat unresolved contradictory evidence as a reason to investigate.

Read-only actions are `observe` and `preserve_evidence`. Scoped actions are `scope_containment` and `rotate_exposed_credential`. These need one verified evidence group, a plan with `id`, `scope` and `rollback`, and a review naming the correct `planId`, `action` and `reviewer`. Broad actions are `rewrite_code`, `disable_service`, `bulk_credential_reset` and `wipe_system`. The policy asks for two independent evidence groups, plus `backupReference` and `impactAssessment`. A recommendation for human review always leaves the actual decision with the operator.

## Signed review contract

1. Configure trusted `sources` as an array of records with `id`, `group` and `publicKey`. Put copied feeds and related sources in the same group. Configure trusted `reviewers` with `id` and `publicKey`. Use canonical lowercase signer IDs, separate Ed25519 public KeyObjects for each identity and a trusted system clock. The registry rejects key reuse. A deployment must control key enrollment, revocation and tenant access.
2. Include the configured `tenant` and an `incident` ID in the input. Each evidence row and approval needs numeric `issuedAt` and `expiresAt` values in Unix milliseconds. Each validity window may span at most 15 minutes. Future, expired and overlong windows fail verification. Use a new high-entropy `approval.nonce` for each review.
3. Sign each row with the relevant source key over `evidenceSigningBytes(input, index)` and put the unpadded base64url signature in that row's `signature`. The signature covers tenant, incident, source ID, reference, status and times. The source remains responsible for the underlying observation.
4. After reviewing the exact action, plan and signed evidence list, the operator signs `approvalSigningBytes(input)` and supplies `approval.signature` in the same encoding. The signed payload binds an SHA-256 digest of the tenant, incident, action, fixed-order plan fields and ordered signed evidence. It also covers the reviewer's ID, action, plan ID, nonce and validity window. Reordering evidence requires another review.
5. Supply a trusted synchronous `claimOnce(receipt, expiresAt)` callback that atomically reserves the opaque receipt across all workers until at least its expiration. It must return boolean true exclusively on the first reservation. Storage errors and replays withhold positive advice. Use durable storage, an accurate clock and a reviewed policy for clock rollback. For a single Linux host, see the local replay store in [the operator guide](OFFLINE-REVIEW.md).

Inspect both the decision and verification label. `signatures_checked` means the supplied evidence and matching operator review were authenticated and a receipt reserved. `evidence_only` means the decision did not need approval and only the supplied evidence signatures were checked, possibly on an empty list. `unverified` signals a failed check. Emergency escalation bypasses verification. Signatures cannot establish that an alert is truthful, that two feeds are independent, or that an operator has carried out a response. Production integrations still need independently managed provenance, identity controls, durable storage and an audit trail.

The two-group threshold and 15-minute window are project policy choices. See [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) for broader incident response guidance.
