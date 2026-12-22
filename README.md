# Watch-Dawg AI

**Watch-Dawg AI is a financial-loss prevention, audit, and secure-agent control layer for small contractors and field-service businesses.** It is built to catch money, documentation, transaction, and credential-use problems before they become lost revenue, missed deductions, disputes, bad records, or unsafe automation.

The product principle is simple: **work happens in the field, Watch-Dawg watches the records, and the DAWG flags what needs human attention.** The repository combines a deterministic audit core, an optional AI explanation layer, and the KEY-9 secure agentic credential broker.

## Investigative direction and security contracts

**Hold security contract pursuit** until the [investigative standard](docs/INVESTIGATIVE-STANDARD.md)
is demonstrated for the proposed service. The [baseline audit](docs/INVESTIGATIVE-BASELINE.md)
shows how correct arithmetic can hide a posting to the wrong job.

The [offline investigator](docs/INVESTIGATION.md) compares a correction plan,
recorded KEY-9 human decisions and a separate posting journal. It shows its
premises, rules, alternative explanations and the evidence that would change
its finding. Reproduce the synthetic case with Python 3.12 and Node.js 22 or later.

```sh
work=$(mktemp -d)
python -m investigation run investigation/examples/synthetic.json "$work/case" --authorized
cat "$work/case/packet.json"
```

The sandbox demonstrates one workflow. The [comparison protocol](docs/INVESTIGATION-BENCHMARK.md)
requires independently labeled cases, matched product trials and independent review.
Live effectiveness and readiness remain unproven.

## Current MVP

- Deterministic transaction-allocation audit for gross amount, allocation rate, protected/vaulted amount, and spendable amount.
- Ledger reconciliation for deposits, purchases, withdrawals, and unknown transaction types.
- DAW health score, anomaly review queue, audit trail, and plain-English report.
- Optional AI analysis with recommended next actions and a review-ready summary.
- MongoDB persistence for AI audit messages in the full-stack runtime.
- Built-in verified, ledger, and anomaly scenarios for reproducible testing.
- KEY-9 agentic credential broker with explicit policy gates, sandboxing, human approval, and redacted audit proof.
- Authorized, explicit-port service exposure checks without banners, exploits,
  or credential attempts.
- Redacted local secret-exposure checks that never return matched credential
  values.
- SHA-256-bound financial correction proposals that require exact human
  approval and produce no external write.
- A government evaluator evidence bundle with source hashes, SPDX SBOM, test
  commands, and a candid control-gap crosswalk.
- Authorized, manifest-only AI-system risk review for immutable model revisions,
  remote-code trust, high-impact tool approval, prompt-injection defenses,
  output validation, brokered secrets, recovery objectives, and cryptographic
  migration ownership. It never invokes the reviewed model.
- A CI supply-chain gate that requires full commit-SHA pins for GitHub Actions,
  exact Python dependency versions, and Node lockfiles, while reporting
  container bases that still need digest pins.

## Contractor direction

Watch-Dawg is being developed around a specific operating problem: small contractors often lose money because the work gets done faster than the paperwork gets captured.

The intended contractor workflow connects the audit core to jobsite records so Watch-Dawg can identify issues such as:

- purchases not assigned to the correct job;
- missing or unmatched receipts;
- labor lacking supporting daily documentation;
- customer-requested extra work without an approved change order;
- transaction or job-cost records that do not reconcile;
- exceptions that require owner or administrator review.

The operating rule is **detect first, explain why, and give the human a clear next action** rather than silently changing financial records.

The field-security pilot scope extends that contractor workflow into jobsites, open-boundary zones, incident capture, evidence receipts, and human-reviewed reports. See [`docs/FIELD-SECURITY-PILOT.md`](docs/FIELD-SECURITY-PILOT.md).

### Field-security desk

Run `npm run field:preview` with Node.js 22 or later and open
`http://127.0.0.1:4173`. This serves only the field-desk assets on loopback; it
does not change the production frontend or deploy the app. The GitHub Pages
artifact also includes the field desk at `field/`, linked from the demo homepage.
Build that public artifact with `npm run build:public`. The Pages workflow runs
the Node test suite before publishing the explicit static-file allowlist.

The local app at [`field-security-demo.html`](field-security-demo.html) supports
site and zone setup, searchable incident records, editable incident details,
evidence notes, optional on-device originals and file fingerprints, explicit human review, and a
separate resolution action. Edits and added evidence reopen an incident for
review and preserve prior values in local activity history.

Export a readable report or a JSON evidence bundle containing the site record,
history, deterministic audit, report, and an **unsigned SHA-256 integrity
receipt**. Check or restore a bundle through the app, or independently check it:

```sh
node scripts/verify-field-bundle.mjs /path/to/watch-dawg-field-bundle.json
```

The bundle includes file metadata and fingerprints, **not original file bytes**.
Download saved originals separately and keep them alongside the JSON backup. Reconnect originals after restoring a record; each file is checked against its fingerprint. Browser storage can be cleared or lost. An integrity check detects content inconsistent with
the receipt; it cannot detect someone rebuilding an entire unsigned bundle and
does not authenticate authorship, dates, or truth.

One site is stored per browser origin using the existing v1 storage key. Existing
valid v1 records load without invented reviewer details. Writes validate first,
report storage failures, and reject stale-tab overwrites. Corrupt saved values
are preserved for recovery. Export a backup before replacing a site, changing
the preview port, or clearing browser data. This is not cloud backup,
authenticated multi-user storage, or an immutable evidence repository.

See [`docs/FIELD-DESK.md`](docs/FIELD-DESK.md) for the workflow, limits, and test
commands. No live scanning, camera access, external fonts, AI API, or autonomous
remediation is used by this local app.

## KEY-9 secure agentic credential broker

KEY-9 extends Watch-Dawg into secure agent execution. It is designed so an agent can request access to a protected capability without receiving the underlying secret directly.

The contest implementation includes:

- isolated broker and policy boundary;
- allow/deny policy evaluation;
- explicit human approval gates for sensitive actions;
- sandboxed execution path;
- redacted audit evidence that proves what happened without exposing credentials;
- executable trust-boundary security gates;
- Cloud Run deployment helpers and smoke tests.

The design goal is **use the credential without revealing the credential**.

Government-readiness evidence and the limits on all compliance claims are in
[`docs/GOVERNMENT-READINESS.md`](docs/GOVERNMENT-READINESS.md).
The draft customer-facing pilot scope is in
[`docs/CAPABILITY-STATEMENT.md`](docs/CAPABILITY-STATEMENT.md).

The AI control manifest is a review aid, not an assurance that a model is safe.
It records evidence for human review and deliberately excludes autonomous
exploitation, credential guessing, unrestricted tool use, and automatic
financial correction.

## Reproducible testing

The deterministic Watch-Dawg audit core can be reproduced without MongoDB, an LLM key, or any external service.

### Prerequisite

Use a current Node.js release with ES module support.

### 1. Clone

```bash
git clone https://github.com/bobhay75/Watch-Dawg-AI.git
cd Watch-Dawg-AI
```

### 2. Run the audit-core tests

```bash
npm test
```

Expected final output:

```text
Watch-Dawg tests passed
```

The suite verifies that:

- a correct 10% allocation is `VERIFIED`;
- incorrect protected/vaulted and spendable allocations are sent to `REVIEW`;
- invalid numeric values and out-of-range allocation rates are rejected for review;
- deposits, purchases, and withdrawals reconcile against opening balances;
- unknown transaction types are flagged instead of silently accepted;
- a clean ledger produces a DAW score of `100`;
- the built-in anomaly scenario produces a `REVIEW` verdict, multiple human-review findings, and a DAW score below `100`;
- the plain-English audit report includes the review queue when anomalies exist;
- the field-security pilot flags open restricted-zone incidents, missing evidence, and unreviewed incidents; and
- the field-security receipt path creates SHA-256 content-addressed evidence receipts.

### 3. Reproduce the browser demo

Install backend dependencies:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r backend/requirements.txt
```

Set backend variables:

```bash
export MONGO_URL='YOUR_MONGODB_URL'
export DB_NAME='watchdawg'
# Real provider access stays disabled until explicitly configured.
export LLM_PROVIDER='disabled'
# See docs/LEGACY-BACKEND-REMEDIATION.md for provider migration and safe tests.
```

Set frontend variables:

```bash
export HOST='0.0.0.0'
export PORT='3000'
export REACT_APP_BACKEND_URL='http://localhost:8001'
```

Never commit `.env` files, API keys, credentials, or service-account secrets.

The backend now requires a private service-token policy and scoped credentials,
including for health checks. See [backend security configuration](docs/BACKEND-SECURITY.md)
to bootstrap private credentials, configure approved networks/CORS/TLS, and deliver
tokens to authorized clients. There is no authentication-off production mode.

Start the backend after configuring `BACKEND_SECURITY_FILE` and approved transport:

```bash
uvicorn backend.server:app --host 127.0.0.1 --port 8001 --no-proxy-headers --no-access-log
```

Start the frontend in another terminal from the repository root:

```bash
cd frontend
npm start
```

Open `http://localhost:3000`.

### 4. Reproduce the anomaly shown in the demo

1. Click **Load Anomaly**.
2. Click **Run Watch-Dawg**.
3. Confirm the verdict changes to **REVIEW**.
4. Confirm the DAW score drops below 100.
5. Confirm the human-review queue flags allocation mismatches and the unknown transaction type.
6. Confirm the explanation reports the findings instead of silently correcting records.

## Deployment model

The full Watch-Dawg AI application requires a runtime that can run the Node frontend proxy and FastAPI backend, plus MongoDB and the required environment variables. The original MVP used a vendor-hosted SDK. The remediated backend uses an explicit provider boundary and PyMongo async driver; see [backend migration notes](docs/LEGACY-BACKEND-REMEDIATION.md).

GitHub Pages intentionally publishes **only** the deterministic browser demo (`index.html` and `watchdawg.js`). Backend code, tests, deployment helpers, and security internals are not included in the Pages artifact.

KEY-9 has a separate Cloud Run deployment path documented in the repository. The public Cloud Run contest service is intended to demonstrate the broker boundary and policy-controlled agent execution without exposing actual secrets.

## Validation

GitHub Actions now validates both runtime surfaces on pull requests and main-branch pushes:

```bash
npm test
node --check frontend/server.mjs
python -m compileall -q backend
python -m flake8 backend/server.py backend/tests/test_ai_audit_api.py
```

## Competition story

Watch-Dawg is strongest when presented as one system with two defensible layers:

1. **Operational audit:** detect financial and documentation loss before it compounds.
2. **Agent trust boundary:** let AI systems perform authorized work without handing them unrestricted secrets or silent authority.

That combination turns Watch-Dawg from a single-purpose demo into a broader **trust and control layer for AI-assisted small-business operations**.

Backend operational security and synthetic disaster-recovery templates: [private operations runbook](docs/SECURE-OPERATIONS-RUNBOOK.md). These templates do not deploy services or authorize intelligence publication.

Validation results and remaining deployment blockers: [secure operations validation](docs/SECURE-OPERATIONS-VALIDATION.md).

Current PR #31 security review, image findings and integration gates: [PR31-OPERATIONS-REVIEW.md](docs/PR31-OPERATIONS-REVIEW.md).
