import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { createEgressReceipts } from "./egress-receipts.mjs";
import { createLiveRead } from "./live-adapter.mjs";

test("agent transport records destination and intent before sending and records the observed result", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "egress-receipts-"));
  const db = new DatabaseSync(join(directory, "test.sqlite"));
  t.after(() => {
    db.close();
    rmSync(directory, { recursive: true, force: true });
  });
  let when = 100;
  const receipts = createEgressReceipts(db, { now: () => when++ });
  const url = "https://agent.example/status";
  const rows = () => db.prepare("SELECT * FROM egress_receipts ORDER BY initiated_at").all();
  const config = {
    url, token: "test-secret", allowedUrls: [url], recipient: "PROOF operator",
    purpose: "Check evidence service status", dataCategory: "evidence query"
  };
  assert.throws(() => createLiveRead(config), /Egress receipts required/);

  let sends = 0;
  const adapter = createLiveRead({
    ...config, receipts,
    async fetcher(destination, options) {
      sends += 1;
      const row = rows().at(-1);
      assert.equal(row.state, "pending");
      assert.equal(row.destination, destination);
      assert.equal(row.body_sha256, createHash("sha256").update(options.body).digest("hex"));
      assert.equal(row.bytes, Buffer.byteLength(options.body));
      if (sends === 2) throw new Error("transport failed");
      return new Response('{"available":true}', { status: 200 });
    }
  });
  await assert.rejects(adapter.run("data without identity"), /attribution/);
  assert.equal(sends, 0);
  assert.deepEqual(await adapter.run("private test input", { principal: "alice" }), { available: true });
  await assert.rejects(adapter.run("private test input", { principal: "alice" }), /transport failed/);
  const [response, unconfirmed] = rows();
  assert.equal(response.actor, "alice");
  assert.equal(response.recipient, "PROOF operator");
  assert.equal(response.purpose, "Check evidence service status");
  assert.equal(response.data_category, "evidence query");
  assert.deepEqual([response.state, response.http_status, response.initiated_at, response.concluded_at],
    ["http_response", 200, 100, 101]);
  assert.deepEqual([unconfirmed.state, unconfirmed.http_status], ["unconfirmed", null]);
  assert.doesNotMatch(JSON.stringify(rows()), /private test input|test-secret/);
  for (let index = 0; index < 26; index += 1) {
    receipts.begin({
      principal: "alice", recipient: config.recipient, destination: url, purpose: config.purpose,
      dataCategory: config.dataCategory, body: String(index)
    });
  }
  const first = receipts.list("alice");
  assert.equal(first.receipts.length, 25);
  assert.ok(first.nextCursor);
  const second = receipts.list("alice", first.nextCursor);
  assert.equal(second.receipts.length, 3);
  assert.equal(second.nextCursor, null);
  assert.equal(new Set([...first.receipts, ...second.receipts].map(({ id }) => id)).size, 28);
  assert.throws(() => receipts.list("bob", first.nextCursor), /Invalid receipt cursor/);
  db.exec("DROP TABLE egress_receipts");
  await assert.rejects(adapter.run("blocked", { principal: "alice" }));
  assert.equal(sends, 2);
});
