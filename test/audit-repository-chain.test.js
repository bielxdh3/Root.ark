"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-audit-chain-"));
const previousEnv = Object.fromEntries(["DB_ENABLED", "DATABASE_URL", "NODE_ENV", "AUDIT_HMAC_KEY"]
  .map((key) => [key, process.env[key]]));
process.env.DB_ENABLED = "true";
process.env.DATABASE_URL = path.join(directory, "rootark.sqlite");
process.env.NODE_ENV = "test";
process.env.AUDIT_HMAC_KEY = "synthetic-audit-repository-key-for-tests";

const { closeDb, getDb } = require("../db");
const { runMigrations } = require("../db/migrations");
const auditRepository = require("../repositories/auditRepository");

test("SQLite audit rows retain their HMAC chain and reject a changed event", (t) => {
  t.after(() => {
    closeDb();
    for (const [key, value] of Object.entries(previousEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });

  runMigrations({ backup: false });
  const deferredEvent = {
    id: "audit-deferred-first",
    timestamp: "2026-01-01T00:00:00.000Z",
    eventType: "auth.login.failed",
    severity: "warning",
    actor: { username: "synthetic-user" },
    action: "login",
    result: "failure",
    details: {},
  };
  auditRepository.deferAuditLog(deferredEvent);
  const pending = auditRepository.loadAuditLogs();
  assert.deepEqual(pending.logs.map(({ id }) => id), [deferredEvent.id]);
  auditRepository.saveAuditLogs(pending);
  assert.deepEqual(auditRepository.loadAuditLogs().logs.map(({ id }) => id), [deferredEvent.id],
    "promoting a first deferred event to SQLite must preserve its normalized HMAC signature");

  const events = ["audit-first", "audit-second"].map((id, index) => ({
    id,
    timestamp: `2026-01-01T00:00:0${index}.000Z`,
    eventType: "file.view",
    severity: "info",
    actor: { username: "synthetic-user" },
    target: { type: "file", id: "synthetic-file" },
    action: "read",
    result: "success",
    details: { fixture: true },
  }));
  auditRepository.saveAuditLogs({ logs: events });

  const db = getDb();
  const rows = db.prepare("SELECT id, seq, prev_hash, hmac FROM audit_logs ORDER BY seq").all();
  assert.deepEqual(rows.map(({ seq }) => seq), [1, 2, 3]);
  assert.equal(rows[0].prev_hash, "0".repeat(64));
  assert.equal(rows[1].prev_hash, rows[0].hmac);
  assert.equal(rows[2].prev_hash, rows[1].hmac);
  assert.match(rows[2].hmac, /^[a-f0-9]{64}$/);
  assert.deepEqual(db.prepare("SELECT seq, head_hash, head_id FROM audit_chain_state WHERE id=1").get(), {
    seq: 3, head_hash: rows[2].hmac, head_id: rows[2].id,
  });
  assert.equal(db.prepare("SELECT initialized FROM audit_chain_enrollment WHERE id=1").get().initialized, 1);
  assert.equal(auditRepository.loadAuditLogs().logs.length, 3);

  db.prepare("UPDATE audit_logs SET action = ? WHERE id = ?").run("forged", rows[0].id);
  assert.throws(() => auditRepository.loadAuditLogs(), (error) => error?.code === "AUDIT_INTEGRITY_FAILED");
  db.prepare("UPDATE audit_logs SET action = ? WHERE id = ?").run("read", rows[0].id);
  db.prepare("DELETE FROM audit_chain_state WHERE id=1").run();
  assert.throws(() => auditRepository.loadAuditLogs(), (error) => error?.code === "AUDIT_INTEGRITY_FAILED");
});
