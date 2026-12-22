// Advisory-only response guard. Never executes actions or authenticates evidence.
const ACTIONS = new Set(["preserve_evidence","observe","scope_containment","rotate_exposed_credential","bulk_credential_reset","rewrite_code","wipe_system","disable_service"]);
const LOWER = new Set(["preserve_evidence","observe"]);
const SCOPED = new Set(["scope_containment","rotate_exposed_credential"]);
const text = x => typeof x === "string" && x.trim().length > 0;
export function reviewResponse({action, evidence = [], emergency = false, approval = {}, plan = {}} = {}) {
  if (!ACTIONS.has(action)) throw new TypeError("Unknown action");
  if (!Array.isArray(evidence)) throw new TypeError("Evidence must be an array");
  for (const e of evidence) {
    if (!e || !text(e.sourceId) || !text(e.reference) || !["verified","unverified","contradicted"].includes(e.status))
      throw new TypeError("Evidence requires sourceId, reference, and status");
  }
  const verified = new Set(evidence.filter(e => e.status === "verified").map(e => e.sourceId));
  const conflicting = evidence.some(e => e.status === "contradicted");
  const exact = text(plan.id) && approval.planId === plan.id && approval.action === action && text(approval.reviewer);
  const response = (decision, reasons) => ({decision, reasons, verifiedSourceCount: verified.size, conflicting,
    limitations:"Advisory only; evidence classifications and approvals are supplied assertions, not independently authenticated. Never runs a response action."});
  if (LOWER.has(action)) return response("recommend_read_only",["Preserve evidence and establish a known-good baseline without changing production."]);
  if (emergency === true) return response("escalate_emergency_now",["Follow the authorized incident response plan immediately; use proportionate containment, preserve evidence where feasible and document decisions. This tool grants no execution authority."]);
  if (SCOPED.has(action)) {
    if (!verified.size || conflicting) return response("investigate_and_escalate",["Validate the signal and resolve contradictory evidence before non-emergency changes."]);
    if (!exact || !text(plan.scope) || !text(plan.rollback)) return response("require_scoped_review",["Require exact human approval, scope and rollback or recovery plan."]);
    return response("recommend_scoped_human_action",["Verified evidence was asserted and an exact scoped review recorded."]);
  }
  if (verified.size < 2 || conflicting) return response("hold_broad_change",["Unverified, single-source or conflicting alerts do not justify blanket irreversible action. Escalate for investigation."]);
  if (!exact || !text(plan.scope) || !text(plan.rollback) || !text(plan.backupReference) || !text(plan.impactAssessment))
    return response("require_change_review",["Require exact approval, scoped impact assessment, backup evidence and rollback/recovery plan."]);
  return response("recommend_human_change_review",["Review the necessity and proportionality of broad changes. Never auto-execute."]);
}
