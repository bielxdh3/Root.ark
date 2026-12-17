"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const ROOT = path.resolve(__dirname, "..");

test("issue 392 F169 stale audit snapshots preserve concurrent committed events", { timeout: 20_000 }, () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-audit-snapshot-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const assert = require("node:assert/strict");
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
    const stale = audit.loadAuditLogs();
    const db = database.getDb();
    db.prepare("INSERT INTO audit_logs (id,event_type,severity,actor_username,actor_ip,target_type,target_id,action,result,timestamp,details_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
      .run("concurrent-event", "auth.login.success", "info", "fixture-user", null, "auth", "login", "attempted", "success", "2026-12-16T00:00:00.000Z", "{}");
    audit.saveAuditLogs(stale);
    assert.ok(db.prepare("SELECT id FROM audit_logs WHERE id=?").get("concurrent-event"),
      "persisting an older audit snapshot must not delete a newer committed event");
    database.closeDb();
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: {
        ...process.env,
        DB_ENABLED: "true",
        DB_WRITE_LEGACY_JSON: "false",
        DATABASE_URL: databasePath,
      },
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("issue 392 non-strict audit retention prunes archived rows and preserves concurrent events", { timeout: 20_000 }, () => {
  const directory = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-issue392-audit-archive-${crypto.randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-audit-archive-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(directory);
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const assert = require("node:assert/strict");
    const Database = require("better-sqlite3");
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
    const db = database.getDb();
    const expired = { id: "expired-event", eventType: "auth.login.failed", severity: "warning",
      actor: { username: "fixture-user" }, action: "login", result: "failure",
      timestamp: "2020-01-01T00:00:00.000Z", details: { reason: "fixture" } };
    audit.saveAuditLogs({ logs: [expired] });
    const stale = audit.loadAuditLogs();
    assert.equal(stale.logs.length, 1);
    db.prepare("INSERT INTO audit_logs (id,event_type,severity,actor_username,actor_ip,target_type,target_id,action,result,timestamp,details_json) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
      .run("concurrent-event", "auth.login.success", "info", "fixture-user", null, "auth", "login", "attempted", "success", "2026-12-17T00:00:00.000Z", "{}");
    audit.archiveAuditLogs(stale.logs);
    assert.equal(db.prepare("SELECT id FROM audit_logs WHERE id=?").get("expired-event"), undefined,
      "non-strict retention must prune the primary row after its durable archive commit");
    assert.ok(db.prepare("SELECT id FROM audit_logs WHERE id=?").get("concurrent-event"),
      "selective archive pruning must retain unrelated concurrent audit writes");
    audit.saveAuditLogs(stale);
    assert.equal(db.prepare("SELECT id FROM audit_logs WHERE id=?").get("expired-event"), undefined,
      "a stale snapshot must not reinsert an ID already held by the durable archive");
    assert.ok(db.prepare("SELECT id FROM audit_logs WHERE id=?").get("concurrent-event"),
      "saving a stale snapshot must not remove a newer committed event");
    audit.saveAuditLogs({ logs: [{ id: "collision-event", eventType: "auth.login.failed", severity: "warning",
      actor: { username: "fixture-user" }, action: "login", result: "failure",
      timestamp: "2026-12-17T00:00:01.000Z", details: { reason: "original" } }] });
    const collision = audit.loadAuditLogs().logs.find(({ id }) => id === "collision-event");
    assert.ok(collision);
    assert.throws(() => audit.archiveAuditLogs([{ ...collision, eventType: "auth.login.success" }]), /collision|divergent/i);
    assert.equal(db.prepare("SELECT event_type FROM audit_logs WHERE id=?").get("collision-event")?.event_type,
      "auth.login.failed");
    const archive = new Database(database.getDatabasePath() + ".audit-private/pending.sqlite", { readonly: true, fileMustExist: true });
    try {
      const archived = archive.prepare("SELECT event FROM archived_audit WHERE id=?").get("expired-event");
      assert.equal(JSON.parse(archived.event).id, "expired-event");
      assert.equal(archive.prepare("SELECT id FROM archived_audit WHERE id=?").get("collision-event"), undefined,
        "divergent same-ID evidence must be rejected before it contaminates the durable archive");
    } finally { archive.close(); }
    database.closeDb();
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: {
        ...process.env,
        DB_ENABLED: "true",
        DB_WRITE_LEGACY_JSON: "false",
        DATABASE_URL: databasePath,
      },
      encoding: "utf8",
      timeout: 15_000,
      windowsHide: true,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});
