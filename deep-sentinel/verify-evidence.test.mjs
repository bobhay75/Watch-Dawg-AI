import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";
import { verifyPostureExport } from "./verify-evidence.mjs";

const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const key = publicKey.export({ format: "der", type: "spki" });
const sha256 = (value) => createHash("sha256").update(value).digest("hex");
const keyId = sha256(key);
const fields = {
  accessibility_services: 2,
  credential_configured: true,
  device_admins: 1,
  policy_version: 1,
  previous_hash: "0".repeat(64),
  recorded_at_ms: 1_000,
  sequence: 1,
};

function record(values) {
  const { accessibility_services, credential_configured, device_admins, ...rest } = values;
  return { accessibility_services, credential_configured, device_admins,
    hash: sha256(JSON.stringify(values)), ...rest };
}

function envelope(records) {
  const payload = Buffer.from(JSON.stringify({ format: "watchdawg.deep-sentinel.posture.v1", records }));
  return {
    algorithm: "SHA256withECDSA",
    key_id: keyId,
    public_key_der_base64: key.toString("base64"),
    signed_payload: payload.toString("base64"),
    signature: sign("sha256", payload, privateKey).toString("base64"),
  };
}

test("verifies a signed retained suffix and reports the checkpoint", () => {
  const previous = record(fields);
  const current = record({ ...fields, previous_hash: previous.hash, sequence: 2 });
  assert.deepEqual(verifyPostureExport(JSON.stringify(envelope([current])), keyId), {
    keyId, records: 1, firstSequence: 2, firstPreviousHash: previous.hash, lastSequence: 2, lastHash: current.hash,
  });
});

test("rejects an unpinned key and a modified payload", () => {
  const signed = envelope([record(fields)]);
  assert.throws(() => verifyPostureExport(JSON.stringify(signed), "a".repeat(64)), /enrolled key/);
  signed.signed_payload = Buffer.from("{}").toString("base64");
  assert.throws(() => verifyPostureExport(JSON.stringify(signed), keyId), /signature/);
});

test("rejects a signed discontinuity and aliased record fields", () => {
  const previous = record(fields);
  const current = record({ ...fields, previous_hash: previous.hash, sequence: 3 });
  assert.throws(() => verifyPostureExport(JSON.stringify(envelope([previous, current])), keyId), /Broken evidence chain/);
  const malformed = record({ ...fields, credential_configured: 1 });
  assert.throws(() => verifyPostureExport(JSON.stringify(envelope([malformed])), keyId), /Invalid evidence record/);
});

test("requires a signed export to extend an independently saved checkpoint", () => {
  const first = record(fields);
  const second = record({ ...fields, previous_hash: first.hash, sequence: 2 });
  const third = record({ ...fields, previous_hash: second.hash, sequence: 3 });
  const checkpoint = { sequence: 2, hash: second.hash };
  const verifyAfter = (records, anchor = checkpoint) =>
    verifyPostureExport(JSON.stringify(envelope(records)), keyId, anchor);

  assert.equal(verifyAfter([third]).lastHash, third.hash);
  assert.equal(verifyAfter([first, second, third]).lastHash, third.hash);
  assert.throws(() => verifyAfter([first, second]), /does not extend/);
  assert.throws(() => verifyAfter([third], { sequence: 1, hash: first.hash }), /gap/);
  assert.throws(() => verifyAfter([third], { sequence: 2, hash: "a".repeat(64) }), /does not link/);
  assert.throws(() => verifyAfter([third], { sequence: -1, hash: first.hash }), /Invalid evidence checkpoint/);
});
