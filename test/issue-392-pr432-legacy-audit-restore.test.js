"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const CHILD_NODE_PATH = [path.join(__dirname, "..", "node_modules"), process.env.NODE_PATH]
  .filter(Boolean).join(path.delimiter);

test("restore accepts a valid SQLite backup whose audit schema predates migration 12", { timeout: 90_000 }, (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-pre-v12-restore-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(root);

  const project = path.resolve(__dirname, "..");
  const script = `
    const assert = require("node:assert/strict");
    const fs = require("node:fs");
    const path = require("node:path");
    const Database = require("better-sqlite3");
    const unzipper = require("unzipper");
    const { runMigrations } = require(${JSON.stringify(path.join(project, "db", "migrations"))});
    const { getDb } = require(${JSON.stringify(path.join(project, "db"))});
    const backup = require(${JSON.stringify(path.join(project, "services", "backupService"))});
    const backupRepository = require(${JSON.stringify(path.join(project, "repositories", "backupRepository"))});
    const auditRepository = require(${JSON.stringify(path.join(project, "repositories", "auditRepository"))});
    const restore = require(${JSON.stringify(path.join(project, "services", "restoreService"))});

    (async () => {
      runMigrations({ backup: false });
      const saved = await backup.createBackup({ createdBy: "fixture" });
      const legacyPath = path.join(process.cwd(), "legacy-pre-v12.sqlite");
      await getDb().backup(legacyPath);

      const legacy = new Database(legacyPath);
      try {
        legacy.exec("DROP INDEX IF EXISTS idx_audit_logs_seq");
        legacy.exec("ALTER TABLE audit_logs DROP COLUMN hmac");
        legacy.exec("ALTER TABLE audit_logs DROP COLUMN prev_hash");
        legacy.exec("ALTER TABLE audit_logs DROP COLUMN seq");
        legacy.exec("DROP TABLE audit_chain_state");
        legacy.exec("DROP TABLE audit_chain_enrollment");
        legacy.prepare("DELETE FROM schema_migrations WHERE version = 12").run();
        legacy.prepare("INSERT INTO audit_logs "
          + "(id,event_type,severity,actor_username,actor_ip,target_type,target_id,action,result,timestamp,details_json) "
          + "VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(
            "pre-v12-audit-row", "auth.login.failed", "warning", "fixture", null, null, null,
            "login", "failure", "2026-12-17T00:00:00.000Z",
            JSON.stringify({ details: {}, actorRole: null, userAgent: null, targetMetadata: null }),
          );
        const legacyColumns = new Set(legacy.pragma("table_info(audit_logs)").map(({ name }) => name));
        assert.equal(legacyColumns.has("seq"), false);
        assert.equal(legacyColumns.has("prev_hash"), false);
        assert.equal(legacyColumns.has("hmac"), false);
      } finally {
        legacy.close();
      }

      const legacyBytes = fs.readFileSync(legacyPath);
      const sourceArchive = await unzipper.Open.file(backup.getArchivePath(saved.filename));
      const manifestEntry = sourceArchive.files.find(({ path: entryPath }) => entryPath === "backup-manifest.json");
      assert.ok(manifestEntry, "backup manifest must be present");
      const manifest = JSON.parse((await manifestEntry.buffer()).toString("utf8"));
      const databaseEntryPath = "data/rootark.sqlite";
      let replacedDatabase = false;
      const files = [];
      for (const entry of sourceArchive.files) {
        if (entry.type === "Directory" || entry.path === "backup-manifest.json") continue;
        const contents = entry.path === databaseEntryPath ? legacyBytes : await entry.buffer();
        if (entry.path === databaseEntryPath) replacedDatabase = true;
        files.push({ entryPath: entry.path, size: contents.length, contents });
      }
      assert.equal(replacedDatabase, true, "backup must contain its SQLite primary");
      manifest.included_files = manifest.included_files.map((entry) =>
        entry.path === databaseEntryPath ? { ...entry, size: legacyBytes.length } : entry);
      manifest.total_size = manifest.included_files.reduce((total, entry) => total + entry.size, 0);

      const filename = "rootark-backup-2000-01-01-00-00-00-000-" + saved.id.slice(0, 8) + ".zip";
      const archivePath = path.join(backup.BACKUPS_DIR, filename);
      await backup.createZipArchive(archivePath, manifest, files);
      backupRepository.saveBackup({
        ...saved,
        filename,
        checksum: await backup.calculateFileHash(archivePath),
        sizeBytes: fs.statSync(archivePath).size,
        metadata: { ...saved.metadata, manifest },
      });

      const registeredBackup = backupRepository.getBackup(saved.id);
      assert.equal(registeredBackup?.filename, filename, "restore history must reference the rebuilt archive");
      assert.equal(backup.getArchivePath(filename), archivePath, "rebuilt archive must use a production-approved filename");
      assert.equal(fs.existsSync(archivePath), true, "rebuilt archive must exist at its registered path");

      const outcome = await restore.restoreBackup(saved.id, { confirmation: "RESTORE" });
      assert.equal(outcome.restartRecommended, true);
      assert.equal(outcome.restoreOutcomeRecorded, true, "restore outcome must reach the durable audit sidecar");
      const restored = new Database(process.env.DATABASE_URL, { readonly: true, fileMustExist: true });
      try {
        const row = restored.prepare("SELECT id,event_type FROM audit_logs WHERE id=?").get("pre-v12-audit-row");
        assert.deepEqual(row, { id: "pre-v12-audit-row", event_type: "auth.login.failed" });
        const restoredColumns = new Set(restored.pragma("table_info(audit_logs)").map(({ name }) => name));
        assert.equal(restoredColumns.has("seq"), false, "startup migrations must handle the restored legacy schema");
      } finally {
        restored.close();
      }
      const coordinatorPath = path.join(process.cwd(), "data", ".rootark-restore-coordinator.json");
      const coordinator = JSON.parse(fs.readFileSync(coordinatorPath, "utf8"));
      assert.equal(coordinator.phase, "restart_required");
      assert.equal(auditRepository.persistTerminalRestoreAudit(coordinator),
        "restore-outcome-" + coordinator.transactionId, "terminal audit persistence must be idempotent");
      getDb().prepare("INSERT INTO schema_migrations (version,name,applied_at) VALUES (?,?,?)")
        .run(12, "audit_event_hmac_chain", "2026-12-17T00:00:00.000Z");
      assert.throws(() => auditRepository.persistTerminalRestoreAudit(coordinator),
        /Audit integrity chain schema is missing after migration 12/);
      getDb().prepare("DELETE FROM schema_migrations WHERE version=12").run();
      getDb().exec("CREATE TABLE rootark_strict_sync_audit_mode (id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL CHECK(mode='append_only'));"
        + "INSERT INTO rootark_strict_sync_audit_mode VALUES (1,'append_only')");
      assert.throws(() => auditRepository.persistTerminalRestoreAudit(coordinator),
        /Strict SQLite restore is missing its audit chain schema/);
      console.log("PRE_V12_AUDIT_RESTORE_OK");
    })().catch((error) => { console.error(error); process.exitCode = 1; });
  `;

  const result = spawnSync(process.execPath, ["-e", script], {
    cwd: root,
    env: {
      ...process.env,
      NODE_PATH: CHILD_NODE_PATH,
      DATABASE_URL: path.join(root, "data", "rootark.sqlite"),
      DB_ENABLED: "true",
      BACKUP_ENABLED: "true",
      BACKUP_INCLUDE_UPLOADS: "false",
      BACKUP_INCLUDE_TEMP: "false",
      BACKUP_RETENTION_COUNT: "20",
      AUDIT_HMAC_KEY: crypto.randomBytes(32).toString("base64url"),
      ROOTARK_RESTORE_INSTANCE_COUNT: "1",
      ROOTARK_INSTANCE_ID: "pre-migration-restore-fixture",
    },
    encoding: "utf8",
    timeout: 85_000,
    windowsHide: true,
  });
  assert.equal(result.status, 0, `${result.error?.message || ""}\n${result.stderr || ""}\n${result.stdout || ""}`);
  assert.match(result.stdout, /PRE_V12_AUDIT_RESTORE_OK/);
});
