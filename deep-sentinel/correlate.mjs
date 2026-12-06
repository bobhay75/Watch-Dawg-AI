// Deterministic correlation over explicitly verified metadata observations.
// This produces risk findings only; it does not establish compromise or attribution.
const ALLOWED_SOURCES = new Set(['android_os', 'device_owner', 'vpn_service', 'owner_confirmation']);
const ALLOWED_TYPES = new Set([
  'sensor_access', 'outbound_connection', 'background_activity', 'unusual_upload',
  'accessibility_permission_added', 'remote_access_indicator', 'sim_changed',
  'communications_config_changed', 'screen_sharing', 'policy_violation'
]);

function validObservation(event) {
  return event && typeof event.id === 'string' && event.id.length > 0 &&
    typeof event.appId === 'string' && event.appId.length > 0 &&
    ALLOWED_TYPES.has(event.type) && Number.isSafeInteger(event.atMs) && event.atMs >= 0 &&
    event.verified === true && ALLOWED_SOURCES.has(event.source);
}

/**
 * @param {Array<object>} observations Metadata only. Payloads are ignored.
 * @param {{windowMs?: number, violationThreshold?: number}} options
 * @returns {Array<{id:string,rule:string,severity:string,classification:string,appId:string,observationIds:string[],occurredAtMs:number}>}
 */
export function correlate(observations, { windowMs = 300_000, violationThreshold = 3 } = {}) {
  if (!Array.isArray(observations) || !Number.isSafeInteger(windowMs) || windowMs <= 0 ||
      !Number.isSafeInteger(violationThreshold) || violationThreshold < 2) return [];

  const events = observations.filter(validObservation)
    .sort((a, b) => a.atMs - b.atMs || a.id.localeCompare(b.id));
  const findings = [];
  const rules = [
    ['sensor_then_egress', 'sensor_access', 'outbound_connection', 'medium'],
    ['background_then_upload', 'background_activity', 'unusual_upload', 'medium'],
    ['accessibility_then_remote_access', 'accessibility_permission_added', 'remote_access_indicator', 'high'],
    ['sim_then_comms_change', 'sim_changed', 'communications_config_changed', 'medium'],
    ['screen_share_then_egress', 'screen_sharing', 'outbound_connection', 'medium']
  ];

  for (const [rule, firstType, secondType, severity] of rules) {
    for (const second of events.filter(e => e.type === secondType)) {
      const first = events.find(e => e.appId === second.appId && e.type === firstType &&
        e.atMs <= second.atMs && second.atMs - e.atMs <= windowMs);
      if (first) findings.push(makeFinding(rule, severity, second.appId, [first, second], second.atMs));
    }
  }

  const violationsByApp = new Map();
  for (const event of events.filter(e => e.type === 'policy_violation')) {
    const list = violationsByApp.get(event.appId) ?? [];
    list.push(event);
    violationsByApp.set(event.appId, list);
  }
  for (const [appId, list] of violationsByApp) {
    for (let start = 0; start + violationThreshold <= list.length; start++) {
      const group = list.slice(start, start + violationThreshold);
      if (group.at(-1).atMs - group[0].atMs <= windowMs) {
        findings.push(makeFinding('repeated_policy_violations', 'medium', appId,
          group, group.at(-1).atMs));
        start += violationThreshold - 1;
      }
    }
  }
  return findings.sort((a, b) => a.occurredAtMs - b.occurredAtMs || a.id.localeCompare(b.id));
}

function makeFinding(rule, severity, appId, events, occurredAtMs) {
  const observationIds = events.map(e => e.id);
  return {
    id: `${rule}:${observationIds.join(':')}`,
    rule,
    severity,
    classification: 'inferred_risk',
    appId,
    observationIds,
    occurredAtMs
  };
}
