"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { closeDb, getDb } = require("../db");
const { runMigrations } = require("../db/migrations");
const auditRepository = require("../repositories/auditRepository");

const ENV_KEYS = ["DB_ENABLED", "DATABASE_URL", "NODE_ENV", "AUDIT_HMAC_KEY"];
const VALID_KEY = "synthetic-audit-startup-key-for-tests-only";

function openFixture(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-audit-startup-"));
  const previous = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = path.join(directory, "rootark.sqlite");
  process.env.NODE_ENV = "test";
  process.env.AUDIT_HMAC_KEY = VALID_KEY;
  runMigrations({ backup: false });
  t.after(() => {
    closeDb();
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });
  return { db: getDb(), directory };
}

test("SQLite startup rejects missing and incompatible audit HMAC keys", (t) => {
  const { db } = openFixture(t);
  assert.equal(typeof auditRepository.validateAuditHmacChainAtStartup, "function");
  auditRepository.validateAuditHmacChainAtStartup();
  auditRepository.saveAuditLogs({ logs: [{
    id: "startup-key-check",
    timestamp: "2026-12-16T00:00:00.000Z",
    eventType: "auth.login.failed",
    severity: "warning",
    actor: { username: "synthetic-user" },
    action: "login",
    result: "failure",
    details: {},
  }] });

  process.env.NODE_ENV = "production";
  delete process.env.AUDIT_HMAC_KEY;
  assert.throws(() => auditRepository.validateAuditHmacChainAtStartup(), {
    code: "AUDIT_HMAC_KEY_INVALID",
  });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 1);

  process.env.AUDIT_HMAC_KEY = "synthetic-different-startup-key-for-tests";
  assert.throws(() => auditRepository.validateAuditHmacChainAtStartup(), {
    code: "AUDIT_INTEGRITY_FAILED",
  });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM audit_logs").get().count, 1);
});

test("SQLite append checks the authenticated head while full reads detect earlier tampering", (t) => {
  const { db } = openFixture(t);
  assert.equal(typeof auditRepository.validateAuditHmacChainAtStartup, "function");
  assert.equal(typeof auditRepository.appendAuditLogs, "function");
  auditRepository.validateAuditHmacChainAtStartup();
  const events = ["append-first", "append-second"].map((id, index) => ({
    id,
    timestamp: `2026-12-16T00:00:0${index}.000Z`,
    eventType: "file.view",
    severity: "info",
    actor: { username: "synthetic-user" },
    action: "read",
    result: "success",
    details: {},
  }));
  auditRepository.saveAuditLogs({ logs: events });
  const tailBeforeAppend = db.prepare("SELECT hmac FROM audit_logs WHERE id=?").get(events[1].id).hmac;

  db.prepare("UPDATE audit_logs SET action=? WHERE id=?").run("forged", events[0].id);
  assert.doesNotThrow(() => auditRepository.appendAuditLogs([{
    ...events[1], id: "append-third", timestamp: "2026-12-16T00:00:02.000Z",
  }]));
  const appended = db.prepare("SELECT seq, prev_hash, hmac FROM audit_logs WHERE id=?").get("append-third");
  assert.equal(appended.seq, 3);
  assert.equal(appended.prev_hash, tailBeforeAppend);
  assert.match(appended.hmac, /^[a-f0-9]{64}$/);
  assert.deepEqual(db.prepare("SELECT seq, head_hash, head_id FROM audit_chain_state WHERE id=1").get(), {
    seq: 3, head_hash: appended.hmac, head_id: "append-third",
  });
  assert.throws(() => auditRepository.loadAuditLogs(), { code: "AUDIT_INTEGRITY_FAILED" });

  db.prepare("UPDATE audit_logs SET action=? WHERE id=?").run("read", events[0].id);
  assert.equal(auditRepository.loadAuditLogs().logs.length, 3);
});
