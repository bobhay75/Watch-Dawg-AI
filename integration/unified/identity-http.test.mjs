import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createLiveRead } from "./live-adapter.mjs";
import { createUnifiedServer } from "./server.mjs";

test("same-origin account API gates real Watch-Dawg audits and revokes cookies", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "unified-http-"));
  const origin = "https://trust.example";
  const endpoint = "https://proof.example/status";
  const { server, service } = createUnifiedServer({
    origin,
    path: join(directory, "identity.sqlite"),
    configureAdapters: (receipts) => ({
      proof: { status: createLiveRead({
        receipts, url: endpoint, allowedUrls: [endpoint], token: "fixture",
        recipient: "Evidence operator", purpose: "Check <availability>", dataCategory: "status query",
        fetcher: async () => new Response('{"available":true}')
      }) }
    })
  });
  server.listen(0, "127.0.0.1");
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    rmSync(directory, { recursive: true, force: true });
  });
  await once(server, "listening");
  const password = "a long test password for the HTTP routes";

  function call(route, { input, cookie, caller = origin, host = "trust.example" } = {}) {
    const payload = input === undefined ? undefined : JSON.stringify(input);
    return new Promise((resolve, reject) => {
      const req = request({
        hostname: "127.0.0.1", port: server.address().port, path: "/ai/api" + route,
        method: payload === undefined ? "GET" : "POST",
        headers: {
          Host: host, Origin: caller,
          ...(payload === undefined ? {} : { "Content-Type": "application/json" }),
          ...(cookie ? { Cookie: cookie } : {})
        }
      }, (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => resolve({
          status: res.statusCode, headers: res.headers,
          data: res.headers["content-type"].startsWith("text/html")
            ? Buffer.concat(chunks).toString("utf8") : JSON.parse(Buffer.concat(chunks))
        }));
        res.on("error", reject);
      });
      req.on("error", reject);
      req.end(payload);
    });
  }
  await service.bootstrap("owner", password);
  const audit = {
    module: "watch-dawg", action: "audit",
    input: { gross: 500, rate: 0.1, vault: 50, spend: 450 }
  };
  assert.equal((await call("/dispatch", { input: audit })).status, 401);
  assert.equal((await call("/register", { input: {}, caller: "https://other.example" })).status, 403);
  assert.equal((await call("/session", { host: "other.example" })).status, 421);
  assert.equal((await call("/bootstrap", { input: {} })).status, 404);
  assert.equal((await call("/register", { input: { name: "x".repeat(9000) } })).status, 413);
  const registered = await call("/register", { input: { name: "member", password, role: "admin" } });
  assert.equal(registered.status, 200);
  assert.match(registered.data.recoveryCode, /^[0-9a-f]{64}$/);
  const login = await call("/login", { input: { name: "member", password } });
  assert.equal(login.status, 200);
  assert.deepEqual(login.data, { ok: true });
  assert.equal(login.headers["cache-control"], "no-store");
  const [cookie, ...attributes] = login.headers["set-cookie"][0].split("; ");
  assert.deepEqual(attributes, ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"]);
  assert.equal((await call("/session", { cookie })).data.role, "member");
  assert.equal((await call("/dispatch", { cookie, input: audit })).status, 403);
  const grant = { name: "member", capability: "watch-dawg:audit", enabled: true };
  assert.equal((await call("/admin/capability", { cookie, input: grant })).status, 403);
  const ownerLogin = await call("/login", { input: { name: "owner", password } });
  const ownerCookie = ownerLogin.headers["set-cookie"][0].split("; ")[0];
  assert.equal((await call("/admin/capability", { cookie: ownerCookie, input: grant })).status, 200);
  assert.equal((await call("/dispatch", { cookie, input: audit })).data.result.status, "VERIFIED");
  assert.equal((await call("/receipts")).status, 401);
  assert.deepEqual((await call("/receipts", { cookie })).data, { receipts: [], nextCursor: null });
  assert.equal((await call("/admin/capability", {
    cookie: ownerCookie, input: { ...grant, capability: "proof:status" }
  })).status, 200);
  const proof = { module: "proof", action: "status", input: "private test body" };
  assert.equal((await call("/dispatch", { cookie, input: proof })).status, 200);
  const receipt = (await call("/receipts", { cookie })).data.receipts[0];
  assert.equal(receipt.actor, "member");
  assert.equal(receipt.destination, endpoint);
  assert.equal(receipt.http_status, 200);
  const view = await call("/receipts/view", { cookie });
  assert.equal(view.status, 200);
  assert.match(view.headers["content-security-policy"], /default-src 'none'/);
  assert.match(view.data, /Check &lt;availability&gt;/);
  assert.doesNotMatch(view.data, /Check <availability>/);
  assert.doesNotMatch(JSON.stringify(receipt), /private test body|fixture/);
  assert.deepEqual((await call("/receipts", { cookie: ownerCookie })).data.receipts, []);
  assert.equal((await call("/receipts?before=" + receipt.id, { cookie: ownerCookie })).status, 400);
  assert.equal((await call("/logout", { cookie, input: {}, caller: "https://other.example" })).status, 403);
  assert.equal((await call("/logout", { cookie, input: {} })).status, 200);
  assert.equal((await call("/session", { cookie })).status, 401);
});
