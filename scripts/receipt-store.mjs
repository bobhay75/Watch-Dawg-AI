// Single-host replay protection for createSignedReviewer. The operator provisions
// a private directory on persistent local POSIX storage under a trusted parent.
// A spent identifier stays spent. Never delete receipts during a validity window.
import { createHash } from "node:crypto";
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, openSync, realpathSync
} from "node:fs";
import { isAbsolute, join, resolve } from "node:path";

const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW, O_CREAT, O_WRONLY, O_EXCL } = constants;

export function createReceiptStore(directory, { clock = Date.now } = {}) {
  if (typeof process.geteuid !== "function" || !O_DIRECTORY || !O_NOFOLLOW ||
      typeof directory !== "string" || !isAbsolute(directory) || typeof clock !== "function") {
    throw new TypeError("A private absolute POSIX receipt directory is required");
  }
  const root = resolve(directory);
  const fd = openSync(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
  let closed = false;
  function checkDirectory() {
    const held = fstatSync(fd);
    const current = lstatSync(root);
    if (!held.isDirectory() || !current.isDirectory() || held.uid !== process.geteuid() ||
        (held.mode & 0o7777) !== 0o700 || held.dev !== current.dev ||
        held.ino !== current.ino || realpathSync.native(root) !== root) {
      throw new Error("Receipt directory must be stable, owner-controlled and mode 0700");
    }
  }
  try {
    checkDirectory();
    fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    throw error;
  }
  // Linux anchors creation to the open directory even if its path is renamed.
  // Other POSIX deployments must keep all ancestor directories trusted and stable.
  const base = process.platform === "linux" ? "/proc/self/fd/" + fd : root;
  function claimOnce(receipt, expiresAt) {
    if (closed || typeof receipt !== "string" || !receipt || receipt.length > 2048 ||
        !Number.isSafeInteger(expiresAt)) return false;
    try {
      const now = clock();
      if (!Number.isSafeInteger(now) || now < 0 || now >= expiresAt) return false;
      checkDirectory();
      const id = createHash("sha256").update("watch-dawg/replay/v1\0").update(receipt).digest("hex");
      const marker = openSync(join(base, id), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600);
      try {
        fsyncSync(marker);
      } finally {
        closeSync(marker);
      }
      fsyncSync(fd);
      checkDirectory();
      const completed = clock();
      return Number.isSafeInteger(completed) && completed >= now && completed < expiresAt;
    } catch {
      // Leave any marker in place on ambiguous I/O failures.
      return false;
    }
  }
  function close() {
    if (closed) return;
    closed = true;
    closeSync(fd);
  }
  return { claimOnce, close };
}
