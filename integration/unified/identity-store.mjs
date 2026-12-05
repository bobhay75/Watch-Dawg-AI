import { createEgressReceipts } from "./egress-receipts.mjs";
import { randomBytes, createHash, scrypt, timingSafeEqual } from "node:crypto";
import { chmodSync, openSync, closeSync, constants, fstatSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { promisify } from "node:util";

const derive = promisify(scrypt);
const token = () => randomBytes(32).toString("hex");
const digest = (value) => createHash("sha256").update(value).digest("hex");
const validToken = (value) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const validName = (value) => typeof value === "string" && /^[a-z0-9][a-z0-9._-]{2,63}$/.test(value);
const validPassword = (value) => typeof value === "string" && Buffer.byteLength(value) <= 1024;
const capabilityPattern = /^[a-z][a-z0-9-]{0,63}:[a-z][a-z0-9-]{0,63}$/;
const scryptOptions = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };

async function passwordHash(password, salt) {
  return derive(password, salt, 64, scryptOptions);
}

export function openIdentityStore({ path, now = Date.now, sessionMs = 900_000 }) {
  if (typeof path !== "string" || !path || path === ":memory:") {
    throw new TypeError("A persistent database path is required");
  }
  if (!Number.isSafeInteger(sessionMs) || sessionMs <= 0) throw new TypeError("Invalid session duration");

  // The parent directory must be private to the service account.
  const fd = openSync(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW, 0o600);
  try {
    if (!fstatSync(fd).isFile()) throw new Error("Identity database must be a regular file");
    chmodSync(path, 0o600);
  } finally {
    closeSync(fd);
  }
  const db = new DatabaseSync(path);
  let receipts;
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA foreign_keys = ON;
      CREATE TABLE IF NOT EXISTS identities (
        name TEXT PRIMARY KEY, salt TEXT NOT NULL, password_hash BLOB NOT NULL,
        recovery_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('member', 'admin')),
        disabled INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      CREATE TABLE IF NOT EXISTS sessions (
        digest TEXT PRIMARY KEY, name TEXT NOT NULL REFERENCES identities(name), expires INTEGER NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS sessions_name ON sessions(name);
      CREATE INDEX IF NOT EXISTS sessions_expires ON sessions(expires);
      CREATE TABLE IF NOT EXISTS grants (
        name TEXT NOT NULL REFERENCES identities(name), capability TEXT NOT NULL,
        PRIMARY KEY(name, capability)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS identity_limits (
        action TEXT PRIMARY KEY, resets INTEGER NOT NULL, count INTEGER NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS identity_events (
        id INTEGER PRIMARY KEY, time INTEGER NOT NULL, event TEXT NOT NULL, actor TEXT, subject TEXT
      ) STRICT;
    `);
    receipts = createEgressReceipts(db, { now });
  } catch (error) {
    db.close();
    throw error;
  }

  const audit = (event, actor = null, subject = null) =>
    db.prepare("INSERT INTO identity_events(time,event,actor,subject) VALUES(?,?,?,?)")
      .run(now(), event, actor, subject);
  const transaction = (work) => {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  };
  function limit(action, maximum) {
    const time = now();
    const result = db.prepare(`
      INSERT INTO identity_limits(action,resets,count) VALUES(?,?,1)
      ON CONFLICT(action) DO UPDATE SET
        count = CASE WHEN resets <= ? THEN 1 ELSE count + 1 END,
        resets = CASE WHEN resets <= ? THEN excluded.resets ELSE resets END
      WHERE resets <= ? OR count < ?
      RETURNING count
    `).get(action, time + 60_000, time, time, time, maximum);
    if (!result) throw new Error("Rate limited");
  }
  const identity = (name) => db.prepare("SELECT * FROM identities WHERE name=?").get(name);
  const principal = (session) => validToken(session) ? db.prepare(`
    SELECT identities.name, role FROM sessions JOIN identities USING(name)
    WHERE digest=? AND expires>? AND disabled=0
  `).get(digest(session), now()) ?? null : null;
  const revokeAll = (name) => db.prepare("DELETE FROM sessions WHERE name=?").run(name);
  function requireAdmin(session) {
    const actor = principal(session);
    if (actor?.role !== "admin") throw new Error("Denied");
    return actor.name;
  }
  async function credentials(password) {
    if (!validPassword(password) || [...password].length < 15) throw new Error("Invalid password");
    const salt = randomBytes(16).toString("hex");
    return { salt, hash: await passwordHash(password, salt), recovery: token() };
  }
  async function create(name, password, role) {
    if (!validName(name)) throw new Error("Invalid account name");
    limit(role === "admin" ? "bootstrap" : "register", 6);
    const { salt, hash, recovery } = await credentials(password);
    return transaction(() => {
      if (role === "admin" && db.prepare("SELECT 1 FROM identities WHERE role='admin'").get()) {
        throw new Error("Administrator already initialized");
      }
      const result = db.prepare(`
        INSERT INTO identities(name,salt,password_hash,recovery_hash,role) VALUES(?,?,?,?,?)
        ON CONFLICT(name) DO NOTHING
      `).run(name, salt, hash, digest(recovery), role);
      if (!result.changes) throw new Error("Account unavailable");
      audit(role === "admin" ? "bootstrap" : "register", name, name);
      return recovery;
    });
  }

  return Object.freeze({
    receiptWriter: Object.freeze({ begin: receipts.begin, conclude: receipts.conclude }),
    listReceipts(session, before) {
      const actor = principal(session);
      if (!actor) throw new Error("Unauthorized");
      return receipts.list(actor.name, before);
    },
    // Keep bootstrap in owner-operated code. Public callers may only register members.
    bootstrap: (name, password) => create(name, password, "admin"),
    register: (name, password) => create(name, password, "member"),
    async login(name, password) {
      limit("login", 20);
      if (!validName(name) || !validPassword(password)) throw new Error("Invalid credentials");
      const record = identity(name);
      const actual = await passwordHash(password, record?.salt ?? "invalid-user-salt");
      const matches = timingSafeEqual(actual, record?.password_hash ?? Buffer.alloc(64));
      if (!matches || !record || record.disabled) {
        audit("login_failed", null, record?.name ?? null);
        throw new Error("Invalid credentials");
      }
      return transaction(() => {
        const current = identity(name);
        if (current.disabled || !timingSafeEqual(current.password_hash, record.password_hash)) {
          throw new Error("Invalid credentials");
        }
        db.prepare("DELETE FROM sessions WHERE expires<=?").run(now());
        if (db.prepare("SELECT count(*) AS count FROM sessions WHERE name=?").get(name).count >= 10) {
          throw new Error("Session capacity");
        }
        const session = token();
        db.prepare("INSERT INTO sessions VALUES(?,?,?)").run(digest(session), name, now() + sessionMs);
        audit("login", name, name);
        return session;
      });
    },
    principal,
    logout(session) {
      transaction(() => {
        const actor = principal(session);
        if (!actor) return;
        db.prepare("DELETE FROM sessions WHERE digest=?").run(digest(session));
        audit("logout", actor.name, actor.name);
      });
    },
    async recover(name, recoveryCode, password) {
      limit("recover", 10);
      if (!validName(name) || !validToken(recoveryCode)) throw new Error("Invalid recovery");
      const { salt, hash, recovery } = await credentials(password);
      return transaction(() => {
        const result = db.prepare(`
          UPDATE identities SET salt=?, password_hash=?, recovery_hash=?
          WHERE name=? AND recovery_hash=? AND disabled=0
        `).run(salt, hash, digest(recovery), name, digest(recoveryCode));
        if (!result.changes) throw new Error("Invalid recovery");
        revokeAll(name);
        audit("recover", name, name);
        return recovery;
      });
    },
    setCapability(session, name, capability, enabled) {
      transaction(() => {
        const actor = requireAdmin(session);
        if (!validName(name) || typeof capability !== "string" || !capabilityPattern.test(capability) ||
            typeof enabled !== "boolean" || !identity(name)) throw new Error("Invalid grant");
        if (enabled) db.prepare("INSERT OR IGNORE INTO grants VALUES(?,?)").run(name, capability);
        else db.prepare("DELETE FROM grants WHERE name=? AND capability=?").run(name, capability);
        audit(enabled ? "grant" : "revoke_grant", actor, name);
      });
    },
    setDisabled(session, name, disabled) {
      transaction(() => {
        const actor = requireAdmin(session);
        if (!validName(name) || name === actor || typeof disabled !== "boolean" || !identity(name)) {
          throw new Error("Invalid account change");
        }
        db.prepare("UPDATE identities SET disabled=? WHERE name=?").run(Number(disabled), name);
        if (disabled) revokeAll(name);
        audit(disabled ? "disable" : "enable", actor, name);
      });
    },
    isAllowed(name, capability) {
      return Boolean(db.prepare(`
        SELECT 1 FROM grants JOIN identities USING(name) WHERE name=? AND capability=? AND disabled=0
      `).get(name, capability));
    },
    close: () => db.close()
  });
}
