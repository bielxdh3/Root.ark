"use strict";

// The recovery outbox must drain through the real strict audit repository
// after releasing the SQLite authorization writer reservation.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const project = path.resolve(__dirname, "..");
const nodePath = [path.join(project, "node_modules"), process.env.NODE_PATH]
  .filter(Boolean).join(path.delimiter);

test("issue 67 route: recovery audit batches drain outside the SQLite account fence", {
  timeout: 180_000,
}, (t) => {
  const root = fs.mkdtempSync(path.join(process.env.ROOTARK_TEST_TMP_DIR || os.tmpdir(),
    "rootark-issue67-audit-fence-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 }));
  if (process.platform === "win32") {
    ensureWindowsChunkUploadRoot(root);
  }

  const script = String.raw`
"use strict";
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const express = require("express");
const Database = require("better-sqlite3");
const project = process.env.ROOTARK_ISSUE67_AUDIT_TEST_PROJECT;
const { runMigrations } = require(path.join(project, "db", "migrations"));
const { getDb, closeDb } = require(path.join(project, "db"));
const audit = require(path.join(project, "repositories", "auditRepository"));
const protocol = require(path.join(project, "sync-client", "rootark-sync-protocol"));
const { createAuthorizationProof } = require(path.join(project, "sync-client", "rootark-sync-authorization"));
const { registerSyncRoutes } = require(path.join(project, "src", "routes", "sync"));
const retentionMs = 24 * 60 * 60 * 1000;
const key = crypto.randomBytes(32);
function operation(index, counter, previous, kind) {
  kind = kind || (previous ? "update" : "create");
  return protocol.createOperation({
    operation: kind, objectId: "object-" + index, fileId: "file-" + index,
    versionId: "version-" + index + "-" + counter, operationId: "op-" + index + "-" + counter,
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter, deviceId: "device-a" },
    ...(previous ? { baseRevision: previous.revision } : {}),
    metadata: { path: "f" + index + ".txt", name: "f" + index + ".txt", size: 300 },
    plaintext: Buffer.alloc(300, counter), fileKey: key,
  });
}
const recordBytes = (record) => Buffer.byteLength(JSON.stringify(record), "utf8");
function request(port, body) {
  return new Promise((resolve, reject) => {
    const data = Buffer.from(JSON.stringify(body));
    const req = http.request({ host: "127.0.0.1", port, path: "/sync/v1/objects", method: "POST",
      headers: { "content-type": "application/json", "content-length": data.length } }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode,
        body: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
    });
    req.once("error", reject);
    req.end(data);
  });
}
function eventLog(eventType, actor, target, action, result, details, options) {
  return {
    id: options.id,
    timestamp: options.timestamp,
    eventType,
    severity: "info",
    actor: { username: actor.username || "system", role: actor.role || null },
    target,
    action,
    result,
    details,
  };
}
let deferredAuditCalls = 0;
let appendedAuditCalls = 0;
const auditBatchSizes = [];
function auditLog(eventType, actor, target, action, result, details, options) {
  const log = eventLog(eventType, actor, target, action, result, details, options);
  try {
    if (audit.deferIfStrictSyncWriter(log)) {
      deferredAuditCalls += 1;
      return log.id;
    }
    appendedAuditCalls += 1;
    audit.appendAuditLogs([log]);
    return log.id;
  } catch (error) {
    const causeText = [error?.cause?.message, error?.cause?.cause?.message].filter(Boolean).join(" ");
    process.stderr.write("AUDIT_LOG_FAILURE "
      + JSON.stringify({ code: error?.code || null, causeCode: error?.cause?.code || null,
        deferredAuditCalls, appendedAuditCalls,
        causeClass: /Unsafe pending audit|owner-only/i.test(causeText) ? "journal-permissions"
          : /HMAC|integrity|authenticated append/i.test(causeText) ? "audit-integrity"
            : /capacity/i.test(causeText) ? "journal-capacity"
              : causeText ? "other" : "none",
        messageClass: /capacity/i.test(error?.message || "") ? "capacity"
          : /writer|locked/i.test(error?.message || "") ? "writer"
            : /journal/i.test(error?.message || "") ? "journal" : "other",
        message: String(error?.message || "").split(process.env.ROOTARK_ISSUE67_AUDIT_ROOT).join("<test-root>") }) + "\n");
    throw error;
  }
}
function auditLogBatch(events) {
  const logs = events.map(({ eventType, actor, target, action, result, details, options }) =>
    eventLog(eventType, actor, target, action, result, details, options));
  auditBatchSizes.push(logs.length);
  appendedAuditCalls += logs.length;
  audit.appendAuditLogs(logs);
  return logs.map((log) => log.id);
}
(async () => {
  runMigrations({ backup: false });
  const db = getDb();
  const stamp = new Date().toISOString();
  db.prepare("INSERT INTO users (username,password_hash,role,permissions_json,created_at,updated_at) "
    + "VALUES ('alice','fixture','user',?,?,?)")
    .run(JSON.stringify({ upload: true, delete: true }), stamp, stamp);

  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  const input = operation(99, 1, null, "create");
  input.authorization = await createAuthorizationProof(input, {
    username: "alice", publicKey, privateKey: signer.privateKey, expiresAt: Date.now() + 60000,
  });
  const objectCount = 3;
  const pendingAuditCount = 4095;
  let bytesBefore = 0;
  let reclaimableBytes = 0;
  const histories = {};
  const now = Date.now();
  for (let index = 1; index <= objectCount; index += 1) {
    const first = operation(index, 1, null, "create");
    const second = operation(index, 2, first, "update");
    histories["object-" + index] = { first, second };
    bytesBefore += recordBytes(first) + 2 * recordBytes(second);
    reclaimableBytes += recordBytes(first);
  }
  process.env.SYNC_RECOVERY_MAX_BYTES = String(bytesBefore - reclaimableBytes + 2 * recordBytes(input));

  const app = express();
  app.use("/sync/v1", express.json({ limit: "9mb" }));
  const authenticate = (req, _res, next) => {
    req.user = { username: "alice", role: "user", permissions: { upload: true, delete: true }, sessionVersion: 0 };
    next();
  };
  const requirePermission = () => (_req, _res, next) => next();
  const route = registerSyncRoutes({ app, authenticate, requirePermission,
    storagePath: path.join(process.env.ROOTARK_ISSUE67_AUDIT_ROOT, "sync-objects.json"),
    requireDeviceAuthorization: true, atomicDeviceRegistry: true, auditLog, auditLogBatch });
  await route.ready;
  await route.store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });

  const state = JSON.parse(fs.readFileSync(route.store.filePath, "utf8"));
  const user = { objects: {}, versions: {}, revisions: {}, seen: {}, versionTimes: {} };
  const recoveryAuditOutbox = {};
  for (const [objectId, pair] of Object.entries(histories)) {
    user.objects[objectId] = pair.second;
    user.versions[objectId] = [pair.first, pair.second];
    user.revisions[objectId] = pair.second.revision;
    user.seen[pair.first.operationId] = true;
    user.seen[pair.second.operationId] = true;
    user.versionTimes[objectId] = [now - retentionMs - 2000, now - retentionMs - 1000];
  }
  for (let index = 1; index <= pendingAuditCount; index += 1) {
    const id = crypto.randomUUID();
    const objectId = "prior-object-" + index;
    const timestamp = new Date(now).toISOString();
    const details = { objectId, versionCount: 1 };
    const event = { id, timestamp, eventType: "sync.recovery.expired", username: "prior-account",
      role: null, deviceId: "device-a", action: "expire", result: "success", details };
    recoveryAuditOutbox[id] = event;
  }
  state.users.alice = user;
  state.recoveryAuditOutbox = recoveryAuditOutbox;
  fs.writeFileSync(route.store.filePath, JSON.stringify(state));

  audit.ensurePendingAuditDatabase();
  const sidecarPath = process.env.DATABASE_URL + ".audit-private/pending.sqlite";
  const sidecarBefore = new Database(sidecarPath, { readonly: true, fileMustExist: true });
  try {
    assert.equal(sidecarBefore.prepare("SELECT COUNT(*) AS n FROM pending_audit").get().n, 0);
  } finally { sidecarBefore.close(); }

  const server = await new Promise((resolve) => {
    const value = app.listen(0, "127.0.0.1", () => resolve(value));
  });
  try {
    const response = await request(server.address().port, input);
    assert.equal(response.status, 201, JSON.stringify(response.body));
    assert.equal(route.store.history("alice", input.objectId).at(-1).versionId, input.versionId);
    assert.equal(route.store.pendingRecoveryAudits().length, 0);
    const sidecarAfter = new Database(sidecarPath, { readonly: true, fileMustExist: true });
    try {
      assert.equal(sidecarAfter.prepare("SELECT COUNT(*) AS n FROM pending_audit").get().n, 0);
    } finally { sidecarAfter.close(); }
    assert.ok(db.prepare("SELECT COUNT(*) AS n FROM audit_logs WHERE event_type='sync.recovery.expired'")
      .get().n >= pendingAuditCount + objectCount);
    assert.equal(deferredAuditCalls, 0, "the audit sink must not defer while the SQLite account fence is held");
    assert.equal(appendedAuditCalls, pendingAuditCount + objectCount,
      "all existing and reclaimed events pass through the strict audit repository");
    assert.deepEqual(auditBatchSizes, [4096, 2], "the bounded outbox drains in repository-sized batches");
    process.stdout.write("SYNC_AUDIT_FENCE_DRAIN_OK\n");
  } finally {
    await new Promise((resolve) => server.close(resolve));
    closeDb();
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });
`;
  const childEnv = { ...process.env, NODE_PATH: nodePath, NODE_ENV: "test",
    ROOTARK_ISSUE67_AUDIT_TEST_PROJECT: project,
    ROOTARK_ISSUE67_AUDIT_ROOT: root,
    DATABASE_URL: path.join(root, "rootark.sqlite"),
    DB_ENABLED: "true", DB_WRITE_LEGACY_JSON: "false", BACKUP_ENABLED: "false" };
  delete childEnv.AUDIT_HMAC_KEY;
  const result = spawnSync(process.execPath, ["-e", script], {
    cwd: root, encoding: "utf8", timeout: 165_000, windowsHide: true,
    env: childEnv,
  });
  assert.equal(result.status, 0,
    result.error?.message || result.stderr || result.stdout);
  assert.match(result.stdout, /SYNC_AUDIT_FENCE_DRAIN_OK/);
});
