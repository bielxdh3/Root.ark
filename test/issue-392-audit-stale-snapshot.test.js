"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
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
    audit.appendAuditLogs([{ id: "concurrent-event", eventType: "auth.login.success", severity: "info",
      actor: { username: "fixture-user" }, target: { type: "auth", id: "login" }, action: "attempted",
      result: "success", timestamp: "2026-12-16T00:00:00.000Z", details: {} }]);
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
    audit.appendAuditLogs([{ id: "concurrent-event", eventType: "auth.login.success", severity: "info",
      actor: { username: "fixture-user" }, target: { type: "auth", id: "login" }, action: "attempted",
      result: "success", timestamp: "2026-12-17T00:00:00.000Z", details: {} }]);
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

test("issue 392 archive retention serializes stale snapshots with concurrent archive writers", { timeout: 30_000 }, async () => {
  const directory = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-issue392-audit-race-${crypto.randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-audit-race-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(directory);
  const databasePath = path.join(directory, "main.sqlite");
  const readyPath = path.join(directory, "snapshot-query-ready");
  const releasePath = path.join(directory, "continue-snapshot-save");
  const log = { id: "overlap-event", eventType: "auth.login.failed", severity: "warning",
    actor: { username: "fixture-user" }, action: "login", result: "failure",
    timestamp: "2020-01-01T00:00:00.000Z", details: { reason: "fixture" } };
  const env = {
    ...process.env,
    DB_ENABLED: "true",
    DB_WRITE_LEGACY_JSON: "false",
    DATABASE_URL: databasePath,
  };
  const saverScript = `
    const assert = require("node:assert/strict");
    const fs = require("node:fs");
    const Database = require("better-sqlite3");
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
    audit.ensurePendingAuditDatabase();
    database.getDb();
    const log = ${JSON.stringify(log)};
    audit.saveAuditLogs({ logs: [log] });
    const stale = audit.loadAuditLogs();
    const originalPrepare = Database.prototype.prepare;
    let paused = false;
    Database.prototype.prepare = function (sql, ...args) {
      const statement = originalPrepare.call(this, sql, ...args);
      if (!paused && String(sql).trim() === "SELECT id FROM archived_audit WHERE id=?") {
        paused = true;
        const originalGet = statement.get.bind(statement);
        return new Proxy(statement, {
          get(target, property) {
            if (property === "get") return (...values) => {
              const result = originalGet(...values);
              fs.writeFileSync(${JSON.stringify(readyPath)}, "ready");
              const deadline = Date.now() + 15000;
              while (!fs.existsSync(${JSON.stringify(releasePath)})) {
                if (Date.now() >= deadline) throw new Error("Timed out waiting to release stale audit snapshot");
                Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
              }
              return result;
            };
            const value = Reflect.get(target, property, target);
            return typeof value === "function" ? value.bind(target) : value;
          },
        });
      }
      return statement;
    };
    try { audit.saveAuditLogs(stale); }
    finally { Database.prototype.prepare = originalPrepare; database.closeDb(); }
    assert.equal(paused, true, "the saver paused after checking the archive and before persisting its stale snapshot");
  `;
  const archiveScript = `
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
    try {
      audit.archiveAuditLogs([${JSON.stringify(log)}]);
      process.stdout.write("archived");
    } catch (error) {
      if (error?.code !== "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") throw error;
      process.stdout.write("busy");
    } finally { database.closeDb(); }
  `;
  const verifyScript = `
    const assert = require("node:assert/strict");
    const Database = require("better-sqlite3");
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const main = database.getDb();
    assert.equal(main.prepare("SELECT id FROM audit_logs WHERE id=?").get("overlap-event"), undefined,
      "an archived audit ID must not be reinserted by a stale concurrent snapshot");
    const archive = new Database(database.getDatabasePath() + ".audit-private/pending.sqlite", { readonly: true, fileMustExist: true });
    try { assert.equal(archive.prepare("SELECT id FROM archived_audit WHERE id=?").get("overlap-event")?.id, "overlap-event"); }
    finally { archive.close(); database.closeDb(); }
  `;

  let saver;
  let output = "";
  let errorOutput = "";
  try {
    saver = spawn(process.execPath, ["-e", saverScript], {
      cwd: ROOT,
      env,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    saver.stdout.setEncoding("utf8").on("data", (chunk) => { output += chunk; });
    saver.stderr.setEncoding("utf8").on("data", (chunk) => { errorOutput += chunk; });
    const waitForReady = async () => {
      const deadline = Date.now() + 15_000;
      while (!fs.existsSync(readyPath)) {
        if (saver.exitCode !== null) throw new Error(`Audit saver exited before the race barrier: ${errorOutput || output}`);
        if (Date.now() >= deadline) throw new Error("Timed out waiting for stale audit snapshot query");
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    };
    await waitForReady();
    const firstArchive = spawnSync(process.execPath, ["-e", archiveScript], {
      cwd: ROOT,
      env,
      encoding: "utf8",
      timeout: 10_000,
      windowsHide: true,
    });
    assert.equal(firstArchive.status, 0, firstArchive.stderr || firstArchive.stdout);
    const firstArchiveStatus = firstArchive.stdout.trim().split(/\r?\n/).pop();
    assert.ok(["archived", "busy"].includes(firstArchiveStatus), firstArchive.stdout);
    fs.writeFileSync(releasePath, "continue");
    const saverResult = await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`Audit saver did not exit: ${errorOutput || output}`)), 15_000);
      saver.once("error", (error) => { clearTimeout(timer); reject(error); });
      saver.once("exit", (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    });
    assert.equal(saverResult.code, 0, errorOutput || output || saverResult.signal);
    if (firstArchiveStatus === "busy") {
      const retry = spawnSync(process.execPath, ["-e", archiveScript], {
        cwd: ROOT,
        env,
        encoding: "utf8",
        timeout: 10_000,
        windowsHide: true,
      });
      assert.equal(retry.status, 0, retry.stderr || retry.stdout);
      assert.equal(retry.stdout.trim().split(/\r?\n/).pop(), "archived");
    }
    const verified = spawnSync(process.execPath, ["-e", verifyScript], {
      cwd: ROOT,
      env,
      encoding: "utf8",
      timeout: 10_000,
      windowsHide: true,
    });
    assert.equal(verified.status, 0, verified.stderr || verified.stdout);
  } finally {
    if (saver && saver.exitCode === null) {
      fs.writeFileSync(releasePath, "continue");
      const exited = new Promise((resolve) => saver.once("exit", resolve));
      saver.kill();
      await exited;
    }
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});

test("issue 392 retention keeps a pending audit event readable when archive commit fails", { timeout: 20_000 }, () => {
  const directory = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-issue392-audit-rollback-${crypto.randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-audit-rollback-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(directory);
  const databasePath = path.join(directory, "main.sqlite");
  const event = { id: "pending-retention-event", eventType: "auth.login.failed", severity: "warning",
    actor: { username: "fixture-user" }, action: "login", result: "failure",
    timestamp: "2026-12-18T00:00:00.000Z", details: { reason: "fixture" } };
  const script = `
    const assert = require("node:assert/strict");
    const Database = require("better-sqlite3");
    const database = require(${JSON.stringify(path.join(ROOT, "db"))});
    require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))}).runMigrations({ backup: false });
    const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
    const event = ${JSON.stringify(event)};
    audit.ensurePendingAuditDatabase();
    audit.deferAuditLog(event);
    const journalPath = database.getDatabasePath() + ".audit-private/pending.sqlite";
    const journal = new Database(journalPath);
    journal.exec("CREATE TRIGGER reject_archive BEFORE INSERT ON archived_audit "
      + "BEGIN SELECT RAISE(ABORT, 'fixture archive failure'); END");
    journal.close();

    assert.throws(() => audit.archiveAuditLogs([event], { appendOnly: true }), /fixture archive failure/);
    database.closeDb();

    const reopened = database.getDb();
    assert.equal(reopened.prepare("SELECT id FROM audit_logs WHERE id=?").get(event.id)?.id, event.id,
      "a committed primary append must remain the durable copy when the later archive transaction rolls back");
    assert.equal(audit.loadAuditLogs().logs.filter(({ id }) => id === event.id).length, 1,
      "the event must remain readable after reopening the SQLite connections");
    const pending = new Database(journalPath, { readonly: true, fileMustExist: true });
    try {
      assert.equal(pending.prepare("SELECT COUNT(*) AS count FROM pending_audit WHERE id=?").get(event.id).count, 0);
      assert.equal(pending.prepare("SELECT COUNT(*) AS count FROM archived_audit WHERE id=?").get(event.id).count, 0);
    } finally { pending.close(); }

    const writableJournal = new Database(journalPath);
    writableJournal.exec("DROP TRIGGER reject_archive");
    writableJournal.close();
    audit.archiveAuditLogs([event], { appendOnly: true });
    database.closeDb();
    assert.equal(audit.loadArchivedAuditLogs().logs.filter(({ id }) => id === event.id).length, 1,
      "retrying retention must archive the already-committed event once");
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
