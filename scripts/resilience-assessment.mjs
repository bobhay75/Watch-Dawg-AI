// Offline review of a JSON manifest. No system access or external writes.
const CAUSES = ["malicious_cyber", "software_failure", "third_party_failure", "physical_hazard"];
const STATES = ["confirmed", "suspected", "unknown", "ruled_out"];
const AVAILABILITY = ["operational", "degraded", "unavailable", "unknown"];
const DRILLS = ["restore", "failover", "offline"];
const DAY_MS = 86_400_000;
const isText = value => typeof value === "string" && value.length <= 4096 &&
  /[^\s\p{Cf}\p{Cc}]/u.test(value);
const isTime = value => Number.isFinite(value) && value >= 0 && value <= Number.MAX_SAFE_INTEGER;

// Accept calendar dates (UTC midnight), or timestamps with an explicit zone.
// Date.parse alone silently rolls some impossible dates into the next month.
function timestamp(value) {
  if (typeof value !== "string" || value.length > 29 ||
      !/^\d{4}-\d{2}-\d{2}(?:T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d))?$/.test(value)) return NaN;
  const day = value.slice(0, 10);
  const date = new Date(day);
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== day) return NaN;
  return Date.parse(value);
}

function fields(value, allowed, label) {
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value)) ||
      Object.keys(value).some(key => !allowed.includes(key))) {
    throw new TypeError("Invalid " + label + " record or unexpected field");
  }
  return value;
}

function recordId(value, seen, label) {
  if (typeof value !== "string" || !/^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/.test(value)) {
    throw new TypeError("Expected a short, non-secret " + label + " identifier");
  }
  const key = value.toLowerCase();
  if (seen.has(key)) throw new TypeError("Duplicate " + label + " identifier");
  seen.add(key);
  return key;
}

function assessIncident(input, add) {
  const incident = fields(input, ["availability", "dataCompromise", "causes"], "incident");
  const rawCauses = fields(incident.causes === undefined ? {} : incident.causes, CAUSES, "causes");
  function classify(entry, label, options = STATES) {
    if (entry === undefined) return "unknown";
    fields(entry, ["status", "evidence"], label);
    if (!options.includes(entry.status) || entry.status === "unknown" || !isText(entry.evidence)) {
      add("*", "medium", "Verify status and evidence for " + label);
      return "unknown";
    }
    if (["confirmed", "suspected", "unavailable", "degraded"].includes(entry.status)) {
      add("*", "high", "Review reported incident condition for " + label);
    }
    return entry.status;
  }
  const availability = classify(incident.availability, "availability", AVAILABILITY);
  const dataCompromise = classify(incident.dataCompromise, "dataCompromise");
  const causes = Object.fromEntries(CAUSES.map(key => [key, classify(rawCauses[key], key)]));
  return {availability, dataCompromise, causes};
}

export function assessResilience(manifest) {
  fields(manifest, ["asOf", "maxDrillAgeDays", "functions", "incident"], "manifest");
  if (!Array.isArray(manifest.functions) || !manifest.functions.length || manifest.functions.length > 256)
    throw new TypeError("Supply 1 to 256 business functions");
  const asOf = timestamp(manifest.asOf);
  if (!Number.isFinite(asOf)) throw new TypeError("asOf requires a valid ISO date or zoned timestamp");
  const maxAge = manifest.maxDrillAgeDays === undefined ? 90 : manifest.maxDrillAgeDays;
  if (!Number.isSafeInteger(maxAge) || maxAge <= 0)
    throw new TypeError("maxDrillAgeDays must be a positive integer");

  const flags = [];
  const add = (fn, severity, control) => flags.push({functionId: fn, severity, control});
  const names = new Set();
  const usage = new Map();
  let dependencyCount = 0;
  for (const f of manifest.functions) {
    fields(f, ["id", "critical", "owner", "rtoMinutes", "rpoMinutes", "dependencies",
      "offlineProcedure", "drills"], "function");
    recordId(f.id, names, "function");
    if (typeof f.critical !== "boolean") throw new TypeError("Function critical must be boolean");
    const sev = f.critical ? "high" : "medium";
    if (!isText(f.owner)) add(f.id, sev, "Assign accountable recovery owner");
    if (!isTime(f.rtoMinutes) || !isTime(f.rpoMinutes))
      add(f.id, sev, "Define recovery time and data-loss objectives");
    const ids = new Set();
    const deps = f.dependencies === undefined ? [] : f.dependencies;
    if (!Array.isArray(deps) || (dependencyCount += deps.length) > 4096)
      throw new TypeError("Supply dependency arrays with at most 4096 entries per manifest");
    if (!deps.length) add(f.id, sev, "Document dependencies and independently verify dependency inventory");
    for (const d of deps) {
      fields(d, ["id", "owner", "healthCheck", "required", "independentFallback"], "dependency");
      const key = recordId(d.id, ids, "dependency");
      for (const prop of ["required", "independentFallback"]) {
        if (Object.hasOwn(d, prop) && typeof d[prop] !== "boolean")
          throw new TypeError("Dependency " + prop + " must be boolean");
      }
      if (f.critical) {
        const shared = usage.get(key) ?? {dependencyId: d.id, functions: []};
        shared.functions.push(f.id);
        usage.set(key, shared);
      }
      if (!isText(d.owner) || !isText(d.healthCheck))
        add(f.id, sev, "Assign dependency owner and health indicator: " + d.id);
      if (d.required !== false && d.independentFallback !== true)
        add(f.id, sev, "Validate independent fallback for " + d.id);
    }
    if (!isText(f.offlineProcedure)) add(f.id, sev, "Document safe offline/manual procedure");
    const drills = fields(f.drills == null ? {} : f.drills, DRILLS, "drills");
    for (const kind of DRILLS) {
      const evidence = drills[kind];
      if (evidence != null) fields(evidence, ["date", "result", "reference", "reviewer",
        "recoveryMinutes", "dataLossMinutes"], kind);
      const when = timestamp(evidence?.date);
      const fresh = Number.isFinite(when) && when <= asOf && (asOf - when) / DAY_MS <= maxAge;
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
  const concentration = [...usage.values()].filter(entry => entry.functions.length > 1);
  for (const d of concentration) add("*", "high", "Review shared critical dependency: " + d.dependencyId);
  const incident = assessIncident(manifest.incident === undefined ? {} : manifest.incident, add);
  return {
    asOf: manifest.asOf, ...incident, concentration, flags,
    status: flags.some(x => x.severity === "high") ? "priority_review" :
      flags.length ? "review" : "no_manifest_gaps_detected",
    limitations: "Manifest review only. Evidence references and assertions are not independently verified; no certification or live testing."
  };
}
