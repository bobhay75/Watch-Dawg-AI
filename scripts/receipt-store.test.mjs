import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, realpathSync,
  renameSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { createReceiptStore } from "./receipt-store.mjs";

function fixture(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "wd-receipts-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, "claims");
  mkdirSync(dir, {mode: 0o700});
  return dir;
}

test("a fresh store rejects replays and retains only opaque empty files", t => {
  const path = fixture(t);
  const first = createReceiptStore(path);
  const expiry = Date.now() + 60_000;
  const receipt = JSON.stringify(["lab", "operator", "one-use"]);
  assert.equal(first.claimOnce(receipt, expiry), true);
  assert.equal(first.claimOnce(receipt, expiry), false);
  first.close();
  first.close();
  assert.equal(first.claimOnce("other", expiry), false);
  const second = createReceiptStore(path);
  t.after(second.close);
  assert.equal(second.claimOnce(receipt, expiry + 1000), false);
  const files = readdirSync(path);
  assert.equal(files.length, 1);
  assert.match(files[0], /^[a-f0-9]{64}$/);
  const stat = lstatSync(join(path, files[0]));
  assert.ok(stat.isFile());
  assert.equal(stat.mode & 0o077, 0);
  assert.equal(stat.size, 0);
  assert.equal(second.claimOnce("other", expiry), true);
});

test("concurrent writers have exactly one winner", async t => {
  const dir = fixture(t);
  const module = new URL("./receipt-store.mjs", import.meta.url).href;
  const source = new URL("data:text/javascript," + encodeURIComponent(`
    import { workerData, parentPort } from "node:worker_threads";
    const { createReceiptStore } = await import(workerData.module);
    const store = createReceiptStore(workerData.dir);
    const flag = new Int32Array(workerData.barrier);
    parentPort.postMessage("ready");
    Atomics.wait(flag, 0, 0, 10000);
    const result = store.claimOnce("one-use", Date.now()+60000);
    store.close();
    parentPort.postMessage(result);
  `));
  const barrier = new SharedArrayBuffer(4);
  const signal = new Int32Array(barrier);
  let ready = 0;
  const count = 6;
  const outputs = await Promise.all(Array.from({length: count}, () =>
    new Promise((resolve, reject) => {
      const w = new Worker(source, {workerData: {module, dir, barrier}});
      w.on("error", reject);
      w.on("message", value => {
        if (value !== "ready") return resolve(value);
        if (++ready === count) {
          Atomics.store(signal, 0, 1);
          Atomics.notify(signal, 0);
        }
      });
      w.on("exit", () => reject(new Error("Worker exited without returning a decision")));
    })));
  assert.equal(outputs.filter(x => x === true).length, 1);
  assert.equal(outputs.filter(x => x === false).length, count - 1);
  assert.equal(readdirSync(dir).length, 1);
});

test("reject missing, public, redirected and replaced storage", t => {
  const dir = fixture(t);
  assert.throws(() => createReceiptStore("relative"));
  assert.throws(() => createReceiptStore(join(dir, "missing")));
  symlinkSync(dir, dir + "-link");
  assert.throws(() => createReceiptStore(dir + "-link"));
  chmodSync(dir, 0o755);
  assert.throws(() => createReceiptStore(dir));
  chmodSync(dir, 0o700);
  const store = createReceiptStore(dir);
  t.after(store.close);
  chmodSync(dir, 0o750);
  assert.equal(store.claimOnce("A", Date.now()+60000), false);
  chmodSync(dir, 0o700);
  renameSync(dir, dir + "-old");
  mkdirSync(dir, {mode: 0o700});
  assert.equal(store.claimOnce("B", Date.now()+60000), false);
  assert.deepEqual(readdirSync(dir), []);
});

test("bad input, invalid time and expiration during sync fail closed", t => {
  const dir = fixture(t);
  let now = 0;
  const store = createReceiptStore(dir, {clock: () => now++});
  t.after(store.close);
  assert.equal(store.claimOnce("", 9), false);
  assert.equal(store.claimOnce("A", Infinity), false);
  assert.equal(store.claimOnce("A", 0), false);
  assert.equal(store.claimOnce("A", 2), false);
  assert.equal(store.claimOnce("A", 100), false);
  const broken = createReceiptStore(dir, {clock: () => NaN});
  t.after(broken.close);
  assert.equal(broken.claimOnce("B", 100), false);
});
