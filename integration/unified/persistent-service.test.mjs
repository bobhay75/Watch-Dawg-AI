import assert from "node:assert/strict";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { openPersistentService } from "./persistent-service.mjs";

const password = "example password for identity tests";
const replacement = "example replacement password";

test("identities, authorization and security events survive reopening the service", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "unified-identity-"));
  const path = join(directory, "accounts.sqlite");
  let time = 2_000_000;
  const request = { module: "proof", action: "status", principal: "owner" };
  const options = {
    path, now: () => time, sessionMs: 1000,
    adapters: { proof: { status: { effect: "read", run: (_, context) => context.principal } } }
  };
  let service = openPersistentService(options);
  t.after(() => {
    service.close();
    rmSync(directory, { recursive: true, force: true });
  });

  const initializations = await Promise.allSettled([
    service.bootstrap("owner", password), service.bootstrap("other", password)
  ]);
  assert.equal(initializations.filter((result) => result.status === "fulfilled").length, 1);
  const administrator = initializations[0].status === "fulfilled" ? "owner" : "other";
  const owner = await service.login(administrator, password);
  const recovery = await service.register("member", password);
  const member = await service.login("member", password);
  await assert.rejects(service.dispatch(member, request), /Denied/);
  await assert.rejects(service.dispatch(owner, request), /Denied/);
  assert.throws(() => service.setCapability(member, "member", "proof:status", true), /Denied/);
  service.setCapability(owner, "member", "proof:status", true);
  const receipt = service.receiptWriter.begin({
    principal: "member", recipient: "Evidence operator", destination: "https://proof.example/status",
    purpose: "Check availability", dataCategory: "status query", body: "test request"
  });

  service.close();
  service = openPersistentService(options);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(service.listReceipts(member).receipts[0].id, receipt);
  assert.equal(service.listReceipts(member).receipts[0].state, "pending");
  assert.deepEqual(service.listReceipts(owner).receipts, []);
  assert.equal(await service.dispatch(member, request), "member");
  service.setCapability(owner, "member", "proof:status", false);
  await assert.rejects(service.dispatch(member, request), /Denied/);

  const recoveries = await Promise.allSettled([
    service.recover("member", recovery, replacement),
    service.recover("member", recovery, replacement)
  ]);
  assert.equal(recoveries.filter((result) => result.status === "fulfilled").length, 1);
  await assert.rejects(service.dispatch(member, request), /Unauthorized/);
  await assert.rejects(service.login("member", password), /Invalid credentials/);
  const recovered = await service.login("member", replacement);
  assert.equal(service.principal(recovered).name, "member");
  service.setDisabled(owner, "member", true);
  assert.equal(service.principal(recovered), null);
  await assert.rejects(service.login("member", replacement), /Invalid credentials/);
  service.setDisabled(owner, "member", false);
  const reenabled = await service.login("member", replacement);
  service.logout(reenabled);
  assert.equal(service.principal(reenabled), null);
  const expiring = await service.login("member", replacement);
  time += 1000;
  assert.equal(service.principal(expiring), null);

  const inspection = new DatabaseSync(path, { readOnly: true });
  try {
    const events = inspection.prepare("SELECT event FROM identity_events").all().map(({ event }) => event);
    for (const event of ["bootstrap", "register", "login", "grant", "revoke_grant", "recover", "disable", "enable", "logout"]) {
      assert.ok(events.includes(event), event);
    }
    const storedSessions = inspection.prepare("SELECT digest FROM sessions").all();
    assert.equal(storedSessions.some(({ digest }) => digest === expiring), false);
  } finally {
    inspection.close();
  }
});

test("login limit survives reopening and expires after its window", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "unified-identity-limit-"));
  let now = 100_000;
  const options = { path: join(directory, "accounts.sqlite"), now: () => now };
  let service = openPersistentService(options);
  t.after(() => {
    service.close();
    rmSync(directory, { recursive: true, force: true });
  });
  for (let index = 0; index < 20; index += 1) {
    await assert.rejects(service.login("", ""), /Invalid credentials/);
  }
  service.close();
  service = openPersistentService(options);
  await assert.rejects(service.login("", ""), /Rate limited/);
  now += 60_000;
  await assert.rejects(service.login("", ""), /Invalid credentials/);
});
