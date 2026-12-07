import { createHash, createPublicKey, verify } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const maxExportBytes = 128 * 1024;
const fingerprint = /^[0-9a-f]{64}$/;
const genesis = "0".repeat(64);
const postureFormat = "watchdawg.deep-sentinel.posture.v1";
const containmentFormat = "watchdawg.deep-sentinel.posture.v2";
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

function base64(value) {
  requireEvidence(typeof value === "string" && value.length > 0, "Missing binary field");
  const bytes = Buffer.from(value, "base64");
  requireEvidence(bytes.toString("base64") === value, "Non-canonical base64");
  return bytes;
}

function canonicalRecord(record) {
  const entries = Object.keys(record).sort().map((key) => [key, record[key]]);
  return JSON.stringify(Object.fromEntries(entries));
}

export function verifyPostureExport(json, expectedKeyId, checkpoint) {
  requireEvidence(typeof expectedKeyId === "string" && fingerprint.test(expectedKeyId),
    "An independently enrolled key fingerprint is required");
  requireEvidence(typeof json === "string" && Buffer.byteLength(json) <= maxExportBytes,
    "Evidence export exceeds the input limit");
  const envelope = JSON.parse(json);
  requireEvidence(envelope && envelope.algorithm === "SHA256withECDSA", "Unsupported signature algorithm");
  const key = base64(envelope.public_key_der_base64);
  requireEvidence(envelope.key_id === expectedKeyId && sha256(key) === expectedKeyId,
    "Evidence signing key does not match the enrolled key");
  const signer = createPublicKey({ key, format: "der", type: "spki" });
  requireEvidence(signer.asymmetricKeyType === "ec" && signer.asymmetricKeyDetails.namedCurve === "prime256v1",
    "Unsupported signing key");
  const payload = base64(envelope.signed_payload);
  requireEvidence(verify("sha256", payload, signer, base64(envelope.signature)), "Invalid evidence signature");

  const decoded = JSON.parse(payload);
  const format = decoded?.format;
  requireEvidence((format === postureFormat || format === containmentFormat) && Array.isArray(decoded.records) &&
    decoded.records.length >= 1 && decoded.records.length <= 128, "Unsupported evidence format");
  const records = decoded.records;
  let previous;
  for (const record of records) {
    requireEvidence(record && !Array.isArray(record) && typeof record === "object",
      "Invalid evidence record");
    const { sequence, recorded_at_ms, policy_version, credential_configured,
      accessibility_services, device_admins, previous_hash, hash } = record;
    const hasContainment = Object.hasOwn(record, "managed_containment");
    requireEvidence(Object.keys(record).length === (hasContainment ? 9 : 8) &&
      (!hasContainment || (format === containmentFormat &&
        ["available", "suspended"].includes(record.managed_containment))) &&
      Number.isSafeInteger(sequence) && sequence >= 1 &&
      Number.isSafeInteger(recorded_at_ms) && recorded_at_ms > 0 &&
      policy_version === 1 && typeof credential_configured === "boolean" &&
      Number.isSafeInteger(accessibility_services) && accessibility_services >= 0 &&
      Number.isSafeInteger(device_admins) && device_admins >= 0 &&
      typeof previous_hash === "string" && fingerprint.test(previous_hash) &&
      typeof hash === "string" && fingerprint.test(hash), "Invalid evidence record");
    requireEvidence((sequence === 1) === (previous_hash === genesis), "Invalid chain anchor");
    if (previous) {
      requireEvidence(sequence === previous.sequence + 1 && previous_hash === previous.hash,
        "Broken evidence chain");
    }
    const fields = { ...record };
    delete fields.hash;
    requireEvidence(sha256(canonicalRecord(fields)) === hash, "Evidence record hash mismatch");
    previous = record;
  }
  const canonicalPayload = `{"format":"${format}","records":[${records.map(canonicalRecord).join(",")}]}`;
  requireEvidence(payload.equals(Buffer.from(canonicalPayload)), "Non-canonical evidence payload");
  if (checkpoint !== undefined) {
    const { sequence, hash } = checkpoint ?? {};
    requireEvidence(Number.isSafeInteger(sequence) && sequence >= 1 &&
      typeof hash === "string" && fingerprint.test(hash), "Invalid evidence checkpoint");
    requireEvidence(previous.sequence > sequence, "Evidence does not extend the checkpoint");
    const first = records[0];
    requireEvidence(sequence >= first.sequence - 1, "Evidence has a gap after the checkpoint");
    const linkedHash = sequence === first.sequence - 1
      ? first.previous_hash
      : records[sequence - first.sequence].hash;
    requireEvidence(linkedHash === hash, "Evidence does not link to the checkpoint");
  }
  return {
    keyId: expectedKeyId,
    records: records.length,
    firstSequence: records[0].sequence,
    firstPreviousHash: records[0].previous_hash,
    lastSequence: previous.sequence,
    lastHash: previous.hash,
  };
}

async function cli(args) {
  const [flag, keyId, ...rest] = args;
  const withCheckpoint = rest.length === 5 && rest[0] === "--after-sequence" &&
    /^[1-9][0-9]*$/.test(rest[1]) && rest[2] === "--after-hash";
  requireEvidence(flag === "--key-id" && (rest.length === 1 || withCheckpoint),
    "Usage: node deep-sentinel/verify-evidence.mjs --key-id ENROLLED_SHA256 [--after-sequence N --after-hash SHA256] EXPORT.json");
  const pathname = rest.at(-1);
  const checkpoint = withCheckpoint ? { sequence: Number(rest[1]), hash: rest[3] } : undefined;
  const file = await open(pathname, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    requireEvidence(info.isFile() && info.size <= maxExportBytes, "Expected a bounded evidence file");
    const buffer = Buffer.alloc(maxExportBytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset, null);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    requireEvidence(offset <= maxExportBytes, "Evidence export exceeds the input limit");
    console.log(JSON.stringify(verifyPostureExport(buffer.subarray(0, offset).toString("utf8"), keyId, checkpoint)));
  } finally {
    await file.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  cli(process.argv.slice(2)).catch((error) => {
    console.error(error instanceof SyntaxError ? "Malformed evidence JSON" : error.message);
    process.exitCode = 1;
  });
}
