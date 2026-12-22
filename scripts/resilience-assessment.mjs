// Offline, manifest-only assessment. No network calls or external writes.
const STATES = new Set(["confirmed", "suspected", "unknown", "ruled_out"]);
const CAUSES = ["malicious_cyber", "software_failure", "third_party_failure", "physical_hazard"];
const AVAILABILITY = new Set(["operational","degraded","unavailable","unknown"]);
const isText = v => typeof v === "string" && v.trim().length > 0;
const isTime = v => typeof v === "number" && Number.isFinite(v) && v >= 0;
const asArray = v => Array.isArray(v) ? v : [];
export function assessResilience(manifest) {
  if (!manifest || typeof manifest !== "object" || !Array.isArray(manifest.functions) || !manifest.functions.length)
    throw new TypeError("At least one business function is required");
  const asOf = Date.parse(manifest.asOf);
  if (!Number.isFinite(asOf)) throw new TypeError("asOf must be a valid date");
  const maxAge = manifest.maxDrillAgeDays ?? 90;
  if (!isTime(maxAge) || maxAge === 0) throw new TypeError("maxDrillAgeDays must be positive");
  const flags = [];
  const add = (fn, severity, control) => flags.push({functionId: fn, severity, control});
  const names = new Set();
  const usage = new Map();
  for (const f of manifest.functions) {
    if (!f || !isText(f.id) || names.has(f.id) || typeof f.critical !== "boolean")
      throw new TypeError("Each function needs a unique id and critical boolean");
    names.add(f.id);
    const sev = f.critical ? "high" : "medium";
    if (!isText(f.owner)) add(f.id, sev, "Assign accountable recovery owner");
    if (!isTime(f.rtoMinutes) || !isTime(f.rpoMinutes)) add(f.id, sev, "Define recovery time and data-loss objectives");
    const ids = new Set();
    const deps = asArray(f.dependencies);
    if (!deps.length) add(f.id, sev, "Document dependencies and independently verify dependency inventory");
    for (const d of deps) {
      if (!d || !isText(d.id) || ids.has(d.id)) throw new TypeError("Dependency ids must be unique per function");
      ids.add(d.id);
      if (f.critical) {
        const users = usage.get(d.id) ?? [];
        users.push(f.id);
        usage.set(d.id, users);
      }
      if (!isText(d.owner) || !isText(d.healthCheck)) add(f.id, sev, "Assign dependency owner and health indicator: " + d.id);
      if (d.required !== false && d.independentFallback !== true) add(f.id, sev, "Validate independent fallback for " + d.id);
    }
    if (!isText(f.offlineProcedure)) add(f.id, sev, "Document safe offline/manual procedure");
    for (const kind of ["restore", "failover", "offline"]) {
      const evidence = f.drills?.[kind];
      const when = Date.parse(evidence?.date);
      const fresh = Number.isFinite(when) && when <= asOf && (asOf - when) / 86400000 <= maxAge;
      if (!fresh || evidence?.result !== "passed" || !isText(evidence?.reference) || !isText(evidence?.reviewer)) {
        add(f.id, sev, "Obtain recent reviewed " + kind + " drill evidence");
        continue;
      }
      if (!isTime(evidence.recoveryMinutes) || !isTime(f.rtoMinutes) || evidence.recoveryMinutes > f.rtoMinutes)
        add(f.id, sev, "Demonstrate " + kind + " within recovery time objective");
      if (!isTime(evidence.dataLossMinutes) || !isTime(f.rpoMinutes) || evidence.dataLossMinutes > f.rpoMinutes)
        add(f.id, sev, "Demonstrate " + kind + " within data-loss objective");
    }
  }
  const concentration = [...usage].filter(([,fs]) => fs.length > 1).map(([dependencyId,functions]) => ({dependencyId,functions}));
  for (const d of concentration) add("*", "high", "Review shared critical dependency: " + d.dependencyId);
  const incident = manifest.incident ?? {};
  const supported = entry => entry && STATES.has(entry.status) && (entry.status === "unknown" || isText(entry.evidence));
  const causes = Object.fromEntries(CAUSES.map(k => [k, supported(incident.causes?.[k]) ? incident.causes[k].status : "unknown"]));
  const availability = AVAILABILITY.has(incident.availability?.status) && isText(incident.availability?.evidence) ? incident.availability.status : "unknown";
  const dataCompromise = supported(incident.dataCompromise) ? incident.dataCompromise.status : "unknown";
  return {asOf: manifest.asOf, availability, dataCompromise, causes, concentration, flags,
    status: flags.some(x => x.severity === "high") ? "priority_review" : flags.length ? "review" : "no_manifest_gaps_detected",
    limitations: "Manifest review only. Evidence references and assertions are not independently verified; no certification or live testing."};
}
