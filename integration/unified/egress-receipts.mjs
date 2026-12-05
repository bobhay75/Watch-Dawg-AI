import { createHash, randomUUID } from "node:crypto";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const publicField = (value) => typeof value === "string" && value.length > 0 &&
  value.length <= 160 && !/[\u0000-\u001f\u007f]/u.test(value);

// Use a database opened in the private service data directory.
export function createEgressReceipts(db, { now = Date.now, newId = randomUUID } = {}) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS egress_receipts (
      id TEXT PRIMARY KEY, initiated_at INTEGER NOT NULL, actor TEXT NOT NULL,
      recipient TEXT NOT NULL, destination TEXT NOT NULL, purpose TEXT NOT NULL,
      data_category TEXT NOT NULL, bytes INTEGER NOT NULL, body_sha256 TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('pending', 'http_response', 'unconfirmed')),
      concluded_at INTEGER, http_status INTEGER
    ) STRICT;
    CREATE INDEX IF NOT EXISTS egress_receipts_actor ON egress_receipts(actor);
  `);
  const insert = db.prepare(`
    INSERT INTO egress_receipts (id, initiated_at, actor, recipient, destination, purpose,
                                 data_category, bytes, body_sha256, state)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
  `);
  const finish = db.prepare(`
    UPDATE egress_receipts SET state=?, concluded_at=?, http_status=?
    WHERE id=? AND state='pending'
  `);
  const pageSize = 25;
  const page = db.prepare(`
    SELECT id, initiated_at, actor, recipient, destination, purpose, data_category,
           bytes, body_sha256, state, concluded_at, http_status
    FROM egress_receipts WHERE actor=? AND rowid<=coalesce(
      (SELECT rowid-1 FROM egress_receipts WHERE actor=? AND id=?), 9223372036854775807
    )
    ORDER BY rowid DESC LIMIT ?
  `);
  const hasCursor = db.prepare("SELECT 1 FROM egress_receipts WHERE actor=? AND id=?");
  return Object.freeze({
    list(principal, before = null) {
      if (before !== null && !hasCursor.get(principal, before)) throw new Error("Invalid receipt cursor");
      const receipts = page.all(principal, principal, before, pageSize + 1);
      const more = receipts.length > pageSize;
      if (more) receipts.pop();
      return { receipts, nextCursor: more ? receipts.at(-1).id : null };
    },
    begin({ principal, recipient, destination, purpose, dataCategory, body }) {
      if (![principal, recipient, purpose, dataCategory].every(publicField) || typeof body !== "string") {
        throw new Error("Complete egress attribution is required");
      }
      const url = new URL(destination);
      if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
        throw new Error("Invalid receipt destination");
      }
      const id = newId();
      insert.run(id, now(), principal, recipient, url.href, purpose, dataCategory,
        Buffer.byteLength(body), hash(body));
      return id;
    },
    conclude(id, status) {
      const validStatus = Number.isInteger(status) && status >= 100 && status <= 599;
      const result = finish.run(validStatus ? "http_response" : "unconfirmed", now(),
        validStatus ? status : null, id);
      if (result.changes !== 1) throw new Error("Receipt finalization failed");
    }
  });
}
