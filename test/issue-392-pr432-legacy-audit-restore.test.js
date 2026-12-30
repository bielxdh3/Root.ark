"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const Database = require("better-sqlite3");
const auditRepository = require("../repositories/auditRepository");
const auditHmacChain = require("../src/services/auditHmacChain");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const CHILD_NODE_PATH = [path.join(__dirname, "..", "node_modules"), process.env.NODE_PATH]
  .filter(Boolean).join(path.delimiter);

function createStrictPreV12Database(migrationVersion = 11) {
  const db = new Database(":memory:");
  db.exec("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);");
  db.prepare("INSERT INTO schema_migrations (version,name,applied_at) VALUES (?,?,?)")
    .run(migrationVersion, "fixture", "2026-12-17T00:00:00.000Z");
  db.exec("CREATE TABLE rootark_strict_sync_audit_mode (id INTEGER PRIMARY KEY, mode TEXT NOT NULL);");
  db.prepare("INSERT INTO rootark_strict_sync_audit_mode (id,mode) VALUES (1,'append_only')").run();
  db.exec(`CREATE TABLE audit_logs (
    id TEXT PRIMARY KEY, event_type TEXT NOT NULL, severity TEXT NOT NULL,
    actor_username TEXT, actor_ip TEXT, target_type TEXT, target_id TEXT,
    action TEXT NOT NULL, result TEXT NOT NULL, timestamp TEXT NOT NULL, details_json TEXT NOT NULL
  )`);
  db.prepare(`INSERT INTO audit_logs
    (id,event_type,severity,actor_username,actor_ip,target_type,target_id,action,result,timestamp,details_json)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)`).run(
    "pre-v12-event", "auth.login.failed", "warning", "fixture", null, null, null,
    "login", "failure", "2026-12-17T00:00:00.000Z", JSON.stringify({ details: {} }),
  );
  return db;
}

test("strict pre-migration 12 audit projection supplies absent chain columns and rejects broken v12 schema", () => {
  const legacy = createStrictPreV12Database();
  const invalidV12 = createStrictPreV12Database(12);
  try {
    const projection = auditRepository.mainAuditProjectionForRestore(legacy);
    const row = legacy.prepare(`SELECT ${projection} FROM audit_logs WHERE id=?`).get("pre-v12-event");
    assert.equal(row.seq, null);
    assert.equal(row.prev_hash, null);
    assert.equal(row.hmac, null);
    assert.throws(() => auditRepository.mainAuditProjectionForRestore(invalidV12),
      /Audit integrity chain schema is missing after migration 12/);
  } finally {
    invalidV12.close();
    legacy.close();
  }
});

test("audit restore reconciliation rejects a signed head that disagrees with selected history", () => {
  const previousKey = process.env.AUDIT_HMAC_KEY;
  process.env.AUDIT_HMAC_KEY = crypto.randomBytes(32).toString("base64url");
  const key = auditHmacChain.getAuditHmacKey();
  const db = new Database(":memory:");
  try {
    db.exec(`CREATE TABLE audit_logs (
      id TEXT PRIMARY KEY, event_type TEXT NOT NULL, severity TEXT NOT NULL,
      actor_username TEXT, actor_ip TEXT, target_type TEXT, target_id TEXT,
      action TEXT NOT NULL, result TEXT NOT NULL, timestamp TEXT NOT NULL, details_json TEXT NOT NULL,
      seq INTEGER NOT NULL, prev_hash TEXT NOT NULL, hmac TEXT NOT NULL
    );
    CREATE TABLE audit_chain_state (
      id INTEGER PRIMARY KEY, seq INTEGER NOT NULL, head_hash TEXT NOT NULL,
      head_id TEXT, state_hmac TEXT NOT NULL
    );
    CREATE TABLE audit_chain_enrollment (
      id INTEGER PRIMARY KEY, initialized INTEGER NOT NULL, enrollment_hmac TEXT
    );`);
    const event = auditHmacChain.signAuditEvent({
      id: "restore-source-event",
      timestamp: "2026-12-17T00:00:00.000Z",
      eventType: "auth.login.failed",
      severity: "warning",
      actor: { username: "fixture", role: null, ip: null, userAgent: null },
      target: null,
      action: "login",
      result: "failure",
      details: {},
    }, 1, auditHmacChain.GENESIS_HASH, key);
    db.prepare(`INSERT INTO audit_logs
      (id,event_type,severity,actor_username,actor_ip,target_type,target_id,action,result,timestamp,details_json,seq,prev_hash,hmac)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      event.id, event.eventType, event.severity, event.actor.username, event.actor.ip,
      null, null, event.action, event.result, event.timestamp,
      JSON.stringify({ details: {}, actorRole: null, userAgent: null, targetMetadata: null }),
      event.seq, event.prevHash, event.hmac,
    );
    const wrongHead = auditHmacChain.signAuditChainState({
      seq: 1, headHash: auditHmacChain.GENESIS_HASH, headId: "different-event",
    }, key);
    db.prepare(`INSERT INTO audit_chain_state (id,seq,head_hash,head_id,state_hmac)
      VALUES (1,?,?,?,?)`).run(wrongHead.seq, wrongHead.headHash, wrongHead.headId, wrongHead.stateHmac);
    db.prepare(`INSERT INTO audit_chain_enrollment (id,initialized,enrollment_hmac)
      VALUES (1,1,?)`).run(auditHmacChain.signAuditChainEnrollment(key));

    for (const options of [undefined, { allowVerifiedExtension: true }]) {
      assert.throws(() => auditRepository.reconcileAuditHmacChainState(db, [], [], options),
        (error) => error.code === "AUDIT_INTEGRITY_FAILED");
    }
  } finally {
    db.close();
    if (previousKey === undefined) delete process.env.AUDIT_HMAC_KEY;
    else process.env.AUDIT_HMAC_KEY = previousKey;
  }
});

test("restore accepts an uninitialized migration-12 audit chain only without strict authority", () => {
  const db = new Database(":memory:");
  try {
    db.exec(`
      CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
      INSERT INTO schema_migrations VALUES (12, 'audit_event_hmac_chain', '2026-12-17T00:00:00.000Z');
      CREATE TABLE audit_logs (
        id TEXT PRIMARY KEY, event_type TEXT NOT NULL, severity TEXT NOT NULL,
        actor_username TEXT, actor_ip TEXT, target_type TEXT, target_id TEXT,
        action TEXT NOT NULL, result TEXT NOT NULL, timestamp TEXT NOT NULL,
        details_json TEXT NOT NULL, seq INTEGER, prev_hash TEXT, hmac TEXT
      );
      CREATE TABLE audit_chain_state (
        id INTEGER PRIMARY KEY CHECK (id = 1), seq INTEGER NOT NULL,
        head_hash TEXT NOT NULL, head_id TEXT, state_hmac TEXT NOT NULL
      );
      CREATE TABLE audit_chain_enrollment (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        initialized INTEGER NOT NULL CHECK (initialized IN (0, 1)), enrollment_hmac TEXT
      );
      INSERT INTO audit_chain_enrollment (id, initialized, enrollment_hmac) VALUES (1, 0, NULL);
    `);
    assert.equal(auditRepository.verifyAuditHmacChainForRestore(db), null);

    db.exec(`CREATE TABLE rootark_strict_sync_audit_mode (
      id INTEGER PRIMARY KEY CHECK (id = 1), mode TEXT NOT NULL CHECK (mode = 'append_only')
    ); INSERT INTO rootark_strict_sync_audit_mode VALUES (1, 'append_only');`);
    assert.throws(() => auditRepository.verifyAuditHmacChainForRestore(db),
      (error) => error.code === "AUDIT_INTEGRITY_FAILED");
  } finally {
    db.close();
  }
});

test("restore accepts a valid SQLite backup whose audit schema predates migration 12", { timeout: 90_000 }, (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-pre-v12-restore-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(root);

  const project = path.resolve(__dirname, "..");
  const script = `
    const assert = require("node:assert/strict");
    const fs = require("node:fs");
    const path = require("node:path");
    const crypto = require("node:crypto");
    const Database = require("better-sqlite3");
    const unzipper = require("unzipper");
    const { runMigrations } = require(${JSON.stringify(path.join(project, "db", "migrations"))});
    const { getDb } = require(${JSON.stringify(path.join(project, "db"))});
    const backup = require(${JSON.stringify(path.join(project, "services", "backupService"))});
    const backupRepository = require(${JSON.stringify(path.join(project, "repositories", "backupRepository"))});
    const auditRepository = require(${JSON.stringify(path.join(project, "repositories", "auditRepository"))});
    const auditHmacChain = require(${JSON.stringify(path.join(project, "src", "services", "auditHmacChain"))});
    const restore = require(${JSON.stringify(path.join(project, "services", "restoreService"))});

    (async () => {
      runMigrations({ backup: false });
      auditRepository.validateAuditHmacChainAtStartup();
      auditRepository.saveAuditLogs({ logs: [{
        id: "strict-source-audit-row",
        timestamp: "2026-12-17T00:00:00.000Z",
        eventType: "auth.login.failed",
        severity: "warning",
        actor: { username: "fixture" },
        action: "login",
        result: "failure",
        details: {},
      }] });
      auditRepository.ensurePendingAuditDatabase();
      getDb().exec("CREATE TABLE rootark_strict_sync_audit_mode (id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL CHECK(mode='append_only'));"
        + "INSERT INTO rootark_strict_sync_audit_mode (id,mode) VALUES (1,'append_only');");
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
        legacy.exec("DROP TABLE account_shares");
        legacy.exec("ALTER TABLE folders DROP COLUMN group_ids_json");
        legacy.prepare("DELETE FROM schema_migrations WHERE version = 14").run();
        legacy.prepare("DELETE FROM schema_migrations WHERE version = 13").run();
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
      assert.equal(manifest.strict_audit_sidecar, true, "the fixture must use a strict coordinated backup");
      assert.match(manifest.strict_audit_sha256, /^[a-f0-9]{64}$/, "strict sidecar digest must be present");
      const sidecarEntry = sourceArchive.files.find(({ path: entryPath }) =>
        entryPath === "data/rootark.sqlite.audit-private/pending.sqlite");
      assert.ok(sidecarEntry, "strict backup sidecar must be present");
      assert.equal(crypto.createHash("sha256").update(await sidecarEntry.buffer()).digest("hex"),
        manifest.strict_audit_sha256, "strict sidecar must match its manifest digest");
      const databaseEntryPath = "data/rootark.sqlite";
      const sourceFiles = [];
      for (const entry of sourceArchive.files) {
        if (entry.type === "Directory" || entry.path === "backup-manifest.json") continue;
        const contents = await entry.buffer();
        sourceFiles.push({ entryPath: entry.path, size: contents.length, contents });
      }
      const sourceDatabase = sourceFiles.find(({ entryPath }) => entryPath === databaseEntryPath);
      assert.ok(sourceDatabase, "backup must contain its SQLite primary");
      const tamperedPrimaryPath = path.join(process.cwd(), "tampered-v12.sqlite");
      fs.writeFileSync(tamperedPrimaryPath, sourceDatabase.contents);
      const tamperedPrimary = new Database(tamperedPrimaryPath);
      try {
        const originalState = tamperedPrimary.prepare("SELECT seq,head_hash,head_id FROM audit_chain_state WHERE id=1").get();
        assert.ok(originalState, "v12 backup must have an enrolled chain state");
        const wrongHeadHash = originalState.head_hash === "a".repeat(64) ? "b".repeat(64) : "a".repeat(64);
        const wrongState = auditHmacChain.signAuditChainState({
          seq: originalState.seq, headHash: wrongHeadHash, headId: originalState.head_id,
        }, auditHmacChain.getAuditHmacKey());
        tamperedPrimary.prepare("UPDATE audit_chain_state SET head_hash=?,state_hmac=? WHERE id=1")
          .run(wrongState.headHash, wrongState.stateHmac);
      } finally {
        tamperedPrimary.close();
      }
      const tamperedBytes = fs.readFileSync(tamperedPrimaryPath);
      const tamperedId = crypto.randomUUID();
      const tamperedFilename = "rootark-backup-2000-01-01-00-00-00-000-" + tamperedId.slice(0, 8) + ".zip";
      const tamperedArchivePath = path.join(backup.BACKUPS_DIR, tamperedFilename);
      const tamperedFiles = sourceFiles.map((file) => file.entryPath === databaseEntryPath
        ? { ...file, size: tamperedBytes.length, contents: tamperedBytes } : file);
      const tamperedManifest = { ...manifest, backup_id: tamperedId };
      tamperedManifest.included_files = tamperedFiles.map(({ entryPath, size }) => ({ path: entryPath, size }));
      tamperedManifest.total_size = tamperedManifest.included_files.reduce((total, entry) => total + entry.size, 0);
      await backup.createZipArchive(tamperedArchivePath, tamperedManifest, tamperedFiles);
      backupRepository.saveBackup({
        ...saved,
        id: tamperedId,
        filename: tamperedFilename,
        checksum: await backup.calculateFileHash(tamperedArchivePath),
        sizeBytes: fs.statSync(tamperedArchivePath).size,
        metadata: { ...saved.metadata, manifest: tamperedManifest },
      });
      await assert.rejects(restore.restoreBackup(tamperedId, { confirmation: "RESTORE" }),
        (error) => error.code === "BACKUP_ARCHIVE_INVALID",
        "restore must reject a signed chain head that disagrees with its selected history");
      assert.equal(fs.existsSync(path.join(process.cwd(), "data", ".rootark-restore-coordinator.json")), false,
        "invalid chain state must be rejected before a durable restore barrier remains");

      let replacedDatabase = false;
      const files = sourceFiles.map((file) => file.entryPath === databaseEntryPath
        ? { ...file, size: legacyBytes.length, contents: legacyBytes } : file);
      replacedDatabase = files.some(({ entryPath }) => entryPath === databaseEntryPath);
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
      assert.equal(getDb().prepare("SELECT mode FROM rootark_strict_sync_audit_mode WHERE id=1").get()?.mode,
        "append_only", "the restored pre-v12 backup must retain its strict authority marker");
      assert.equal(auditRepository.persistTerminalRestoreAudit(coordinator),
        "restore-outcome-" + coordinator.transactionId,
        "a valid strict pre-v12 backup remains eligible for terminal audit persistence");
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
