// Offline advisory API. No decision here authorizes execution.
import { createHash, verify } from "node:crypto";

const READ_ONLY = new Set(["preserve_evidence", "observe"]);
const SCOPED = new Set(["scope_containment", "rotate_exposed_credential"]);
const BROAD = new Set(["bulk_credential_reset", "rewrite_code", "wipe_system", "disable_service"]);
const STATES = new Set(["verified", "unverified", "contradicted"]);
const MAX_EVIDENCE = 128;
const MAX_LIFETIME_MS = 15 * 60 * 1000;
const PLAN_FIELDS = ["id", "scope", "rollback", "backupReference", "impactAssessment"];
const EVIDENCE_FIELDS = ["sourceId", "reference", "status"];
const APPROVAL_FIELDS = ["planId", "action", "reviewer"];
const SIGNATURE_FIELDS = ["issuedAt", "expiresAt", "signature"];
const REQUEST_FIELDS = ["action", "evidence", "plan", "emergency", "approval"];
const signedFields = fields => [...fields, ...SIGNATURE_FIELDS];

function check(condition, message) {
  if (!condition) throw new TypeError(message);
}

function record(value, fields) {
  check(value !== null && typeof value === "object" &&
    [Object.prototype, null].includes(Object.getPrototypeOf(value)), "Expected a plain record");
  const result = Object.create(null);
  for (const key of Reflect.ownKeys(value)) {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    check(fields.includes(key) && Object.hasOwn(descriptor, "value"), "Unexpected field or accessor");
    result[key] = descriptor.value;
  }
  return result;
}

function text(v, limit = 2048) {
  return typeof v === "string" && v.length <= limit && v.trim() !== "" &&
    !/[\p{Cc}\p{Cf}\p{Cs}]/u.test(v);
}

function key(value) {
  return value.normalize("NFKC").trim().toLowerCase();
}

// A repeated ref links the same observation across different reporters.
// A repeated source links different refs, including transitive duplicates.
function sourceCount(evidence) {
  const parent = new Map();
  function root(id) {
    if (!parent.has(id)) parent.set(id, id);
    while (id !== parent.get(id)) id = parent.get(id);
    return id;
  }
  for (const item of evidence) {
    if (item.status !== "verified") continue;
    const source = root("source/" + key(item.sourceId));
    parent.set(root("ref/" + key(item.reference)), source);
  }
  return new Set([...parent.keys()].map(root)).size;
}

function result(decision, reason, evidence = [], verification = "assertions_only") {
  return {
    decision, reasons: [reason], executable: false, verification,
    verifiedSourceCount: sourceCount(evidence),
    conflicting: evidence.some(e => e.status === "contradicted"),
    limitations: verification === "signatures_checked"
      ? "Signatures establish the origin of assertions. Review their truth and source independence separately."
      : "Advisory only. No independently authenticated decision or authority to change systems."
  };
}

function isEmergency(input) {
  return input != null && Object.getOwnPropertyDescriptor(input, "emergency")?.value === true;
}

function emergency() {
  return result("escalate_emergency_now",
    "Escalate immediately under the authorized incident plan. Preserve evidence when feasible.",
    [], "bypassed_for_escalation");
}

function parse(input, signed = false) {
  const request = record(input, signed ? [...REQUEST_FIELDS, "tenant", "incident"] : REQUEST_FIELDS);
  const { action, emergency = false, evidence = [], approval = {}, plan = {} } = request;
  check(READ_ONLY.has(action) || SCOPED.has(action) || BROAD.has(action), "Unknown action");
  check(typeof emergency === "boolean", "Emergency must be boolean");
  check(Array.isArray(evidence) && evidence.length <= MAX_EVIDENCE, "Invalid evidence list");
  const rows = [];
  for (let i = 0; i < evidence.length; i++) {
    const item = record(Object.getOwnPropertyDescriptor(evidence, i)?.value,
      signed ? signedFields(EVIDENCE_FIELDS) : EVIDENCE_FIELDS);
    check(text(item.sourceId, 128) && text(item.reference, 512) && STATES.has(item.status),
      "Invalid evidence record");
    rows.push(item);
  }
  const p = record(plan, PLAN_FIELDS);
  const a = record(approval, signed ? [...signedFields(APPROVAL_FIELDS), "nonce"] : APPROVAL_FIELDS);
  for (const field of Object.keys(p)) {
    if (!signed && p[field] === "") delete p[field];
    else check(text(p[field], field === "id" ? 128 : 2048), "Invalid plan field");
  }
  for (const field of APPROVAL_FIELDS) {
    if (Object.hasOwn(a, field)) check(text(a[field], 128), "Invalid approval field");
  }
  return { ...request, action, evidence: rows, plan: p, approval: a };
}

function assess({ action, evidence, plan, approval }, verification = "assertions_only") {
  const respond = (decision, reason) => result(decision, reason, evidence, verification);
  if (READ_ONLY.has(action)) return respond("recommend_read_only", "Preserve evidence and review baseline data.");
  const scoped = SCOPED.has(action);
  const enough = sourceCount(evidence) >= (scoped ? 1 : 2);
  if (!enough || evidence.some(e => e.status === "contradicted")) {
    return respond(scoped ? "investigate_and_escalate" : "hold_broad_change",
      "Investigate unresolved conflicts or insufficient independent evidence.");
  }
  const reviewed = plan.id && approval.planId === plan.id && approval.action === action &&
    approval.reviewer && plan.scope && plan.rollback;
  if (!reviewed || (!scoped && !(plan.backupReference && plan.impactAssessment))) {
    return respond(scoped ? "require_scoped_review" : "require_change_review",
      "Obtain a matching review with scope, recovery plan and applicable impact and backup records.");
  }
  return respond(scoped ? "recommend_scoped_human_action" : "recommend_human_change_review",
    "Ask the responsible operator to check necessity, scope and recovery before acting.");
}

// For existing offline what-if calculations only.
export function reviewResponse(input) {
  return isEmergency(input) ? emergency() : assess(parse(input));
}

// Fixed-order UTF-8 arrays form the signing contract. The verifier accepts
// only these fields, so serialized inputs cannot carry unbound plan fields.
function bytes(values) {
  return Buffer.from(JSON.stringify(values), "utf8");
}
function evidenceBytes(req, row) {
  return bytes(["watch-dawg/evidence/v1", req.tenant, req.incident, row.sourceId,
    row.reference, row.status, row.issuedAt, row.expiresAt]);
}
function approvalBytes(req) {
  const { tenant, incident, action, plan, evidence, approval: a } = req;
  const digest = createHash("sha256").update(bytes(["watch-dawg/plan/v1", tenant, incident,
    action, PLAN_FIELDS.map(field => plan[field] ?? null),
    evidence.map(row => [evidenceBytes(req, row).toString("base64url"), row.signature])])).digest("hex");
  return bytes(["watch-dawg/reviewer/v1", digest, a.planId, a.action, a.reviewer,
    a.nonce, a.issuedAt, a.expiresAt]);
}

export function evidenceSigningBytes(input, index) {
  const request = parse(input, true);
  return evidenceBytes(request, request.evidence[index]);
}
export function approvalSigningBytes(input) {
  return approvalBytes(parse(input, true));
}

function validSignature(entry, publicKey, data, now) {
  const { issuedAt, expiresAt, signature } = entry;
  if (!publicKey || !Number.isSafeInteger(issuedAt) || !Number.isSafeInteger(expiresAt) ||
      issuedAt < 0 || issuedAt > now || expiresAt <= now || expiresAt - issuedAt > MAX_LIFETIME_MS ||
      typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return false;
  const raw = Buffer.from(signature, "base64url");
  return raw.toString("base64url") === signature && verify(null, data, publicKey, raw);
}

// Configure this factory in trusted host code. Never read trust settings,
// key registries, clock or replay-store implementation from incident JSON.
export function createSignedReviewer({ tenant, sources, reviewers, claimOnce, clock = Date.now }) {
  check(text(tenant, 128) && typeof claimOnce === "function" && typeof clock === "function",
    "Invalid trusted configuration");
  const fingerprints = new Set();
  function registry(entries, source) {
    const output = new Map();
    check(Array.isArray(entries) && entries.length > 0, "Missing key registry");
    for (const { id, publicKey, group } of entries) {
      check(text(id, 128) && id === key(id) && !output.has(id) && (!source || text(group, 128)),
        "Invalid signer or source group");
      check(publicKey?.type === "public" && publicKey.asymmetricKeyType === "ed25519",
        "An Ed25519 public key is required");
      const fingerprint = publicKey.export({type: "spki", format: "der"}).toString("base64");
      check(!fingerprints.has(fingerprint), "Duplicate signing key");
      fingerprints.add(fingerprint);
      output.set(id, {publicKey, group});
    }
    return output;
  }
  const reporters = registry(sources, true);
  const operators = registry(reviewers, false);
  const failed = () => result("investigate_and_escalate",
    "Review the input, trusted signer, validity window and one-use receipt.", [], "unverified");
  return function reviewSigned(input) {
    if (isEmergency(input)) return emergency();
    try {
      const req = parse(input, true);
      const now = clock();
      if (!Number.isSafeInteger(now) || req.tenant !== tenant || !text(req.incident, 128)) return failed();
      const grouped = [];
      for (const row of req.evidence) {
        const issuer = reporters.get(row.sourceId);
        if (!validSignature(row, issuer?.publicKey, evidenceBytes(req, row), now)) return failed();
        grouped.push({ ...row, sourceId: issuer.group });
      }
      const advice = assess({ ...req, evidence: grouped }, "signatures_checked");
      if (!["recommend_scoped_human_action", "recommend_human_change_review"].includes(advice.decision)) {
        return { ...advice, verification: "evidence_only", limitations:
          "Only the supplied evidence signatures were checked. Approval was not evaluated." };
      }
      const a = req.approval;
      const signer = operators.get(a.reviewer);
      if (!text(a.nonce, 128) || !validSignature(a, signer?.publicKey, approvalBytes(req), now) ||
          req.evidence.some(row => row.issuedAt > a.issuedAt)) return failed();
      // The host must atomically reserve this key until expiration. Async,
      // unavailable or ambiguous stores cannot yield a positive recommendation.
      const receipt = JSON.stringify([tenant, a.reviewer, a.nonce]);
      if (claimOnce(receipt, a.expiresAt) !== true) return failed();
      return advice;
    } catch {
      return failed();
    }
  };
}
