"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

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
