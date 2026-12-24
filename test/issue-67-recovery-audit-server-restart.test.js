"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const { SyncObjectStore } = require("../src/routes/sync");

function createServerAuditBatchSink(auditRepository, directory, getDb) {
  const source = fs.readFileSync(path.join(__dirname, "../server.js"), "utf8");
  const appendStart = source.indexOf("function archiveAuditLogs(");
  const createStart = source.indexOf("function createAuditLogRecord(", appendStart);
  const end = source.indexOf("function addActionHistory(", createStart);
  assert.ok(appendStart >= 0 && createStart > appendStart && end > createStart,
    "production audit batch sink must be present");
  const context = vm.createContext({
    AUDIT_EVENTS: {},
    AUDIT_LOGS_FILE: path.join(directory, "audit-logs.json"),
    AUDIT_RETENTION_MS: 24 * 60 * 60 * 1000,
    MAX_AUDIT_LOGS: 100_000,
    auditRepository,
    broadcastDataChanged() {},
    crypto,
    dbConfig: { isStrictSyncModeObserved: () => false },
    fs,
    loadAuditLogs(_file, _strictJson, options = {}) {
      const logs = getDb().prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
        target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
        FROM audit_logs ORDER BY timestamp ASC`).all().map(auditRepository.rowToLog);
      return { logs, legacyJsonFallback: false };
    },
    path,
    sanitizeAuditValue: (value) => value,
    shouldReadJsonFallback: () => false,
    shouldUseDatabase: () => true,
    shouldWriteLegacyJson: () => false,
  });
  vm.runInContext(source.slice(appendStart, createStart) + source.slice(createStart, end), context,
    { filename: "server.js/recovery-audit-sink" });
  return context.auditLogBatch;
}

test("issue 67 recovery audit retry after SQLite append and before outbox acknowledgement", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue67-audit-restart-"));

  const envKeys = ["DB_ENABLED", "DATABASE_URL", "NODE_ENV", "AUDIT_HMAC_KEY", "DB_WRITE_LEGACY_JSON"];
  const previousEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = path.join(root, "rootark.sqlite");
  process.env.NODE_ENV = "test";
  process.env.AUDIT_HMAC_KEY = "synthetic-audit-restart-key-for-tests";
  process.env.DB_WRITE_LEGACY_JSON = "false";

  const { closeDb, getDb } = require("../db");
  const { runMigrations } = require("../db/migrations");
  const auditRepository = require("../repositories/auditRepository");
  t.after(() => {
    closeDb();
    for (const [key, value] of Object.entries(previousEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 });
  });

  runMigrations({ backup: false });
  const store = await new SyncObjectStore(path.join(root, "sync-objects.json")).open();
  const event = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    eventType: "sync.recovery.expired",
    username: "alice",
    role: "user",
    deviceId: "device-a",
    action: "expire",
    result: "success",
    details: { objectId: "object-a", versionCount: 1 },
  };
  await store.transact((state) => {
    state.recoveryAuditOutbox = { [event.id]: event };
  });

  let crashAfterAppend = true;
  const firstSink = createServerAuditBatchSink(auditRepository, root, getDb);
  const crashAfterDurableAcceptance = (batch) => {
    const accepted = firstSink(batch);
    assert.deepEqual(accepted, [event.id]);
    if (crashAfterAppend) {
      crashAfterAppend = false;
      throw new Error("simulated restart after SQLite append and before outbox acknowledgement");
    }
    return accepted;
  };
  await assert.rejects(
    store.deliverRecoveryAudits(null, { force: true, auditLogBatch: crashAfterDurableAcceptance }),
    /simulated restart after SQLite append/,
  );
  assert.deepEqual(store.pendingRecoveryAudits().map(({ id }) => id), [event.id]);
  const persisted = getDb().prepare("SELECT seq, hmac FROM audit_logs WHERE id=?").all(event.id);
  assert.equal(persisted.length, 1);
  assert.ok(Number.isSafeInteger(persisted[0].seq));
  assert.match(persisted[0].hmac, /^[a-f0-9]{64}$/);

  closeDb();
  const restartedStore = await new SyncObjectStore(store.filePath).open();
  const restartedSink = createServerAuditBatchSink(auditRepository, root, getDb);
  await assert.doesNotReject(restartedStore.deliverRecoveryAudits(null, {
    force: true,
    auditLogBatch: restartedSink,
  }));

  auditRepository.validateAuditHmacChainAtStartup();
  assert.equal(getDb().prepare("SELECT COUNT(*) AS count FROM audit_logs WHERE id=?").get(event.id).count, 1);
  assert.deepEqual(await restartedStore.pendingRecoveryAudits(), []);
});
