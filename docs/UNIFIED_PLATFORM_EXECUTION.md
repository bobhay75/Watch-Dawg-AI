# Trust-Worthy AI execution ledger

## 2026-12-05 · Source audit and identity increment

- Integration baseline: `9f6591208b309dddc2867ebd92f09d741ee5dd38` on `integration/unified-agentic-platform`. Earlier commits added the isolated registry, prototype identities, peer loader and fixed-endpoint adapter. This work continues from that branch.
- Identity increment: `2a0c538` adds SQLite accounts, hashed opaque sessions, one-time recovery codes, an owner-only bootstrap, member and administrator roles, explicit capability grants, rate limiting and identity event records. Recovery, disablement, session expiry and logout revoke access. Administrator role alone conveys no dispatch capability.
- The loopback HTTP API checks the canonical Host and exact Origin on mutations, uses secure, strict, HttpOnly cookies and bounds JSON input. Dispatch uses the session principal and runs the checked-in deterministic Watch-Dawg audit through an explicit capability. It has no remote effect.
- Files: `integration/unified/{bootstrap-owner,identity-store,persistent-service,identity-http,server}.mjs`, the unified registry, two regression files, and the unified CI workflow.
- SQLite is used for this increment and tested locally with Node 24.22.3. Production runtime and database selection depend on verified hosting capabilities. The unified CI workflow uses Node 22 and SHA-pinned actions.
- Identity events reside in the same database. Tamper-evident audit anchoring, MFA, finer-grained abuse controls and an authenticated dashboard remain open.

## Repository inventory

| Source found | Observed interface or disposition |
| --- | --- |
| [Watch-Dawg-AI](https://github.com/bobhay75/Watch-Dawg-AI) | Integrated local deterministic auditor through `watch-dawg:audit`. |
| [Trust](https://github.com/bobhay75/Trust) | README identifies an historical mirror of the legacy development core. Excluded from canonical verification. |
| [trust-ai-core](https://github.com/bobhay75/trust-ai-core) | Private legacy core. README documents a deterministic stub with an in-memory ledger and a separate production evidence project. |
| [Project-Unveiled](https://github.com/bobhay75/Project-Unveiled) | README documents the public reader, Trust-Worthy claim-mapping lab, store and Apache/PHP production hosting. No authenticated module was validated. |
| [Grow-Vault](https://github.com/bobhay75/Grow-Vault) | README documents a simulation with Watch-Dawg-compatible ledger records. No custody or external money movement was integrated. |
| [Recovery-Shield-Releases](https://github.com/bobhay75/Recovery-Shield-Releases) | Documents an Android local VPN beta and pending APK publication. Server adapter and private device controls require further evidence. |
| [me-u-reflection-agent](https://github.com/bobhay75/me-u-reflection-agent) | Public local-only worksheet and separate Node/Gemini prototype. No authenticated live cloud interface was verified. |
| [prosper-hybrid-demo](https://github.com/bobhay75/prosper-hybrid-demo) | Private source documents a loopback-only SQLite gateway and standalone Firebase browser build. Keep the Python gateway private. |
| [prophecytrackerai](https://github.com/bobhay75/prophecytrackerai) | Documents public USGS observations and an optional PHP/SQLite workspace with PayPal one-time purchase. No merchant or live API credentials were exercised. |
| Trust-Worthy AI, Operation PROOF, God's Eye / OOIS | No separate matching source was verified in the 15 repositories returned by authenticated owner listing and repository search. Project Unveiled includes the public lab. Watch-Dawg's worldwide-intelligence plan mentions God's Eye. Canonical source links and implementation contracts are still needed. |

## Agentic Web upstream

- [Latest inspected main revision](https://github.com/cognizant-ai-labs/agentic-web/commit/973af218c654c3da30b013b7361a5f002bad2f94) is `973af218c654c3da30b013b7361a5f002bad2f94`. Highest tag observed was `0.2.2` at `3130406592209a6bd8116d10abedbbd9578fbe98`. Upstream uses Apache-2.0. These are inspection references. Runtime vendoring and attribution are pending.
- [MVP specification](https://github.com/cognizant-ai-labs/agentic-web/blob/973af218c654c3da30b013b7361a5f002bad2f94/docs/worldwide_agentic_web_mvp_spec.md) defines published manifests, resolved browser network definitions, peer origin policy, explicit cross-origin consent, caller-owned model routing and MCP. WebMCP appears in extensions. The existing peer loader handles a bounded JSON subset and rejects external capabilities; it is not an upstream browser engine.
- Pending: integrate the pinned runtime, publish valid network definitions, exercise browser consent and agent calls, validate invocation and response schemas, demonstrate MCP, and document WebMCP and private provider compatibility.

## Test and security evidence

| Command | Actual result |
| --- | --- |
| `npm test` in Watch-Dawg | Deterministic audit script passed and 58 further checks passed. |
| `node --test integration/unified/*.test.mjs` | 10 passed. Real SQLite and loopback HTTP. The Watch-Dawg audit executes the production source against a synthetic transaction. |
| `node --test 'tests/**/*.test.mjs'` in upstream | 203 passed, 3 skipped, no failures. Upstream linking uses scripted inference and test site fixtures. |
| `npm audit --audit-level=high` in Watch-Dawg | 0 vulnerabilities reported by the installed npm audit client for the Node lock. |
| `git diff --cached --check` | Passed for the identity increment. |

The initial isolated command sandbox prevented several subprocess/loopback tests from executing. Reruns with loopback and subprocess access passed. Browser interoperability against the unified app, full dependency and history secret scans, backup/restore, rollback and staging smoke tests remain pending.

## Hosting and staging

Public HTTPS returned HTTP 200 for `https://bobsome1.com/` and the cPanel sign-in page at `https://server249.web-hosting.com:2083/`. The proposed `https://bobsome1.com/ai/` returned HTTP 404. These checks used TLS verification. No authenticated cPanel access, runtime inventory, site mapping, staging deployment, backup, production change or payment occurred. Cloud reported no secret or identity bindings.

[Namecheap's Node.js guide](https://www.namecheap.com/support/knowledgebase/article/10853/27/how-to-host-a-nodejs-app-on-shared-hosting-cpanel/) documents a shared-hosting deployment option. Account access is needed to verify available application managers, Node minor versions, SQLite support, isolated staging and private storage, scheduled jobs, outbound networking and backups before selecting deployment settings.

### Local administrator setup

Use a private directory writable only by the service account. Use a recent Node 22 with `node:sqlite`, or Node 24 as tested locally. The application origin is the exact HTTPS origin and excludes `/ai/`.

```bash
umask 077
mkdir -p "$HOME/.local/share/trust-worthy"
export TRUST_IDENTITY_DB="$HOME/.local/share/trust-worthy/accounts.sqlite"
read -rsp 'Initial administrator password: ' trust_initial_password
printf '\n'
printf '%s\n' "$trust_initial_password" | node integration/unified/bootstrap-owner.mjs owner
unset trust_initial_password
```

Save the emitted one-time recovery code in the owner password manager. Run the server with `TRUST_PUBLIC_ORIGIN` set to the actual HTTPS origin and bind the configured reverse proxy to its loopback port. The proxy must preserve the canonical Host, strip unused forwarding headers and route only the intended prefix. The API defaults to `/ai/api` and port 3100. Clients register and log in through the API. Administrators grant `watch-dawg:audit` explicitly. HTTPS, session cookie handling and origin isolation on a hosting account still need staging verification.

## Outstanding work

- Browser dashboard, provider routing and budgets, provenance/corroboration engine, tamper-evident audit, emergency shutdown and production orchestration.
- Verified live adapters for specialized modules. Obtain canonical repositories and authentication contracts before binding endpoints. Require explicit consent for private Me+U content and keep device-local controls on the device.
- PayPal sandbox credentials and approved product configuration, then payment verification, idempotent webhooks, fulfillment, subscriptions and reporting. Existing checkout has not been modified.
- Account-scoped cPanel or SSH access via a secure connection, an isolated HTTPS staging origin, and service/provider credentials in secret management. Verify backups and rollback before production changes. These remain owner-dependent alongside any private module access missing from GitHub.

## Outbound receipts

The owner requires an accountable record for every outbound transfer. The fixed-endpoint server adapter now requires a receipt writer and an authenticated principal. It commits a pending record before fetching; if recording fails, the adapter sends nothing. The receipt identifies the sending principal, configured recipient, exact HTTPS destination, time, policy purpose, data category, serialized byte count and SHA-256 digest. It excludes raw payload and bearer credential. Destination configuration for this adapter must use a stable path without embedded secrets, URL credentials, queries or redirects.

The adapter updates the record with the observed HTTP status or marks delivery unconfirmed after a transport error. A pending receipt after interruption means the outcome is unknown. An HTTP response is an observation at the configured HTTPS endpoint. It cannot prove that a person saw the data, that a service stored it, or that it was not forwarded. A cooperating destination can provide stronger evidence with a signed, timestamped acknowledgement binding the receipt ID and payload digest. Signed acknowledgement verification, audit anchoring and end-user receipt access remain pending.

The new regression test runs against real SQLite and a scripted HTTP transport. It verifies pre-send persistence, fail-closed behavior when the write fails, metadata, response status, uncertain delivery and exclusion of secrets. This is one server transport. The browser, other direct device routes, providers, checkout and external modules still need enforcement at their own outbound boundaries.

### Device coverage and privacy

- The browser application needs a restrictive Content Security Policy and a single approved request path, with controls also covering navigation, forms, media, WebRTC, third-party scripts and service workers. Device-to-platform receipts must be distinguished from platform-to-provider receipts. Private content should stay local when cloud processing is unnecessary.
- Per-device enforcement on enrolled Android and managed Chromebook fleets requires owner-approved OS or enterprise controls. Availability varies by OS, enrollment, application and management policy. Device network metadata can identify a destination and traffic volume, while encryption generally limits payload visibility outside the originating app. Device controls require independent validation before any enforcement claim.
- Within Trust-Worthy AI, authenticated access and application display events can record which protected record was opened, by whom and when. They cannot establish whether a person actually read it or what an independent camera, compromised OS, remote viewer or unsupported mirroring tool saw.
- User-facing receipts should be access-controlled and minimize metadata. Access, retention, export, redaction and shared-device policies are needed before device activity collection. Avoid collecting screenshots or keystrokes to infer third-party viewing.

### Account-scoped receipt history

- `GET /ai/api/receipts` returns the signed-in account’s receipts as JSON. `GET /ai/api/receipts/view` renders a responsive browser view for the same session. Both use the configured API prefix and page in groups of up to 25. Cursors are bound to the account. Receipts persist in the private identity SQLite database, and administrator status does not grant visibility into other accounts.
- Programmatic server configuration can supply a fixed operator-owned adapter through `createUnifiedServer({ configureAdapters })`. The callback receives the service’s durable receipt writer. Only explicitly registered and granted capabilities can dispatch. The standalone server configures the local Watch-Dawg audit. Production remote adapters still need verified endpoints and credentials.
- Receipt views use no scripts or third-party resources, escape operator-supplied metadata, disable caching and block framing. The view uses the existing session cookie. Browser sign-in and integration into a unified dashboard remain open.
- Verification uses real loopback HTTP and SQLite, a scripted upstream response, an account-scope test including administrators and foreign cursors, pagination, restart persistence and HTML escaping. Signed acknowledgements and device-wide controls remain open.
