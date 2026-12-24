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
const SAFE_AUDIT_DIAGNOSTIC_CODES = new Set(["ERR_ASSERTION", "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
  "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE", "SYNC_ATOMIC_ACCOUNT_AUTH_REJECTED", "SYNC_ATOMIC_REGISTRY_STORAGE_UNSAFE",
  "SQLITE_BUSY", "SQLITE_BUSY_SNAPSHOT",
  "SQLITE_LOCKED", "SQLITE_IOERR_LOCK", "ETIMEDOUT", "EACCES", "EPERM", "ENOENT", "AUDIT_INTEGRITY_FAILED",
  "AUDIT_HMAC_KEY_INVALID", "SYNC_RECOVERY_AUDIT_OUTBOX_FULL", "SYNC_COMMIT_INDETERMINATE", "OTHER", "NONE"]);
const SAFE_CHILD_ERROR_TYPES = new Set(["AssertionError", "Error", "TypeError", "RangeError", "ReferenceError",
  "SyntaxError", "TimeoutError", "other"]);
const SAFE_ASSERTION_OPERATORS = new Set(["strictEqual", "deepStrictEqual", "throws", "rejects", "match", "ok",
  "notStrictEqual", "none"]);
const SAFE_CHILD_MESSAGE_CLASSES = new Set(["atomic-registry-storage-unsafe", "windows-acl-untrusted-ancestor", "private-journal-permissions",
  "private-journal-inode", "private-journal-unavailable", "audit-schema", "sqlite-configuration", "sqlite-lock",
  "filesystem-missing", "timeout", "audit-integrity", "other"]);
const SAFE_ASSERTION_VALUE_PATTERN = /^(?:null|undefined|boolean:(?:true|false)|number:-?(?:0|[1-9][0-9]{0,18})|string-length:(?:0|[1-9][0-9]{0,5})|array-length:(?:0|[1-9][0-9]{0,5})|object|number-list:(?:empty|(?:0|[1-9][0-9]{0,8})(?:,(?:0|[1-9][0-9]{0,8})){0,7}))$/;

function diagnosticValue(value) {
  if (value === null || value === undefined) return String(value);
  if (typeof value === "boolean") return `boolean:${value}`;
  if (typeof value === "number") return Number.isSafeInteger(value) ? `number:${value}` : "object";
  if (typeof value === "string") return `string-length:${Math.min(value.length, 999999)}`;
  if (Array.isArray(value)) {
    if (value.length <= 8 && value.every((entry) => Number.isSafeInteger(entry) && entry >= 0)) {
      return `number-list:${value.length ? value.join(",") : "empty"}`;
    }
    return `array-length:${Math.min(value.length, 999999)}`;
  }
  return "object";
}

function parseSafeChildStderr(stderr) {
  const result = {
    audit: { code: "NONE", causeCode: "NONE", deferredAuditCalls: 0, appendedAuditCalls: 0,
      causeClass: "none", messageClass: "other" },
    assertion: { type: "other", code: "NONE", operator: "none", expected: "undefined", actual: "undefined",
      messageClass: "other", frame: "none" },
  };
  let foundAudit = false;
  let foundAssertion = false;
  for (const line of String(stderr || "").split(/\r?\n/).slice(0, 64)) {
    if (line.length > 2048) continue;
    if (!foundAudit && line.startsWith("AUDIT_LOG_FAILURE ")) {
      try {
        const value = JSON.parse(line.slice("AUDIT_LOG_FAILURE ".length));
        const count = (entry) => Number.isSafeInteger(entry) && entry >= 0 && entry <= 1_000_000;
        if (SAFE_AUDIT_DIAGNOSTIC_CODES.has(value.code || "NONE")
          && SAFE_AUDIT_DIAGNOSTIC_CODES.has(value.causeCode || "NONE")
          && count(value.deferredAuditCalls) && count(value.appendedAuditCalls)
          && ["none", "journal-permissions", "audit-integrity", "journal-capacity", "other"].includes(value.causeClass)
          && ["capacity", "writer", "journal", "other"].includes(value.messageClass)) {
          result.audit = { code: value.code || "NONE", causeCode: value.causeCode || "NONE",
            deferredAuditCalls: value.deferredAuditCalls, appendedAuditCalls: value.appendedAuditCalls,
            causeClass: value.causeClass, messageClass: value.messageClass };
          foundAudit = true;
        }
      } catch {}
    }
    if (!foundAssertion) {
      const match = /^ROOTARK_ISSUE67_AUDIT_FENCE_ASSERT_V1 type=(AssertionError|Error|TypeError|RangeError|ReferenceError|SyntaxError|TimeoutError|other) code=([A-Z0-9_]{1,64}) operator=(none|strictEqual|deepStrictEqual|throws|rejects|match|ok|notStrictEqual) expected=([^ ]{1,64}) actual=([^ ]{1,64}) messageClass=([a-z-]{1,80}) frame=(none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6})$/.exec(line);
      if (match && SAFE_CHILD_ERROR_TYPES.has(match[1]) && SAFE_AUDIT_DIAGNOSTIC_CODES.has(match[2])
        && SAFE_ASSERTION_OPERATORS.has(match[3])
        && SAFE_ASSERTION_VALUE_PATTERN.test(match[4]) && SAFE_ASSERTION_VALUE_PATTERN.test(match[5])
        && SAFE_CHILD_MESSAGE_CLASSES.has(match[6])) {
        result.assertion = { type: match[1], code: match[2], operator: match[3],
          expected: match[4], actual: match[5], messageClass: match[6], frame: match[7] };
        foundAssertion = true;
      }
    }
  }
  return result;
}

function childFailureDiagnostic(result) {
  const status = Number.isSafeInteger(result.status) && result.status >= 0 && result.status <= 0xffffffff
    ? String(result.status) : "none";
  const safeSignals = new Set(["SIGABRT", "SIGINT", "SIGKILL", "SIGQUIT", "SIGSEGV", "SIGTERM", "SIGBREAK"]);
  const signal = result.signal === null || result.signal === undefined ? "none"
    : safeSignals.has(result.signal) ? result.signal : "other";
  const spawnCodes = new Set(["ETIMEDOUT", "ENOENT", "EACCES", "EPERM", "EPIPE", "EAGAIN", "EINTR",
    "EMFILE", "ENOBUFS", "ENOMEM"]);
  const spawn = !result.error ? "none" : spawnCodes.has(result.error.code) ? result.error.code : "other";
  const stderr = typeof result.stderr === "string" ? result.stderr : "";
  const stderrBytes = Buffer.byteLength(stderr, "utf8");
  const details = parseSafeChildStderr(stderr);
  return [
    `ROOTARK_ISSUE67_AUDIT_FENCE_PROCESS_V1 exit=${status} signal=${signal} spawn=${spawn} stderrBytes=${Math.min(stderrBytes, 10000000)}`,
    `ROOTARK_ISSUE67_AUDIT_FENCE_STDERR_V1 code=${details.audit.code} causeCode=${details.audit.causeCode} deferredAuditCalls=${details.audit.deferredAuditCalls} appendedAuditCalls=${details.audit.appendedAuditCalls} causeClass=${details.audit.causeClass} messageClass=${details.audit.messageClass}`,
    `ROOTARK_ISSUE67_AUDIT_FENCE_ASSERT_V1 type=${details.assertion.type} code=${details.assertion.code} operator=${details.assertion.operator} expected=${details.assertion.expected} actual=${details.assertion.actual} messageClass=${details.assertion.messageClass} frame=${details.assertion.frame}`,
  ].join("\n");
}

test("issue 67 route: recovery audit batches drain outside the SQLite account fence", {
  timeout: 180_000,
}, (t) => {
  const root = fs.mkdtempSync(path.join(process.env.ROOTARK_TEST_TMP_DIR || os.tmpdir(),
    "rootark-issue67-audit-fence-"));
  const syncRoot = path.join(root, "sync-registry");
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 }));
  if (process.platform === "win32") {
    ensureWindowsChunkUploadRoot(root);
    ensureWindowsChunkUploadRoot(syncRoot);
  } else {
    fs.mkdirSync(syncRoot, { mode: 0o700 });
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
const { createSyncBurstGuard } = require(path.join(project, "src", "services", "syncBurstGuard"));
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
function childDiagnosticValue(value) {
  if (value === null || value === undefined) return String(value);
  if (typeof value === "boolean") return "boolean:" + value;
  if (typeof value === "number") return Number.isSafeInteger(value) ? "number:" + value : "object";
  if (typeof value === "string") return "string-length:" + Math.min(value.length, 999999);
  if (Array.isArray(value)) {
    if (value.length <= 8 && value.every((entry) => Number.isSafeInteger(entry) && entry >= 0)) {
      return "number-list:" + (value.length ? value.join(",") : "empty");
    }
    return "array-length:" + Math.min(value.length, 999999);
  }
  return "object";
}
function childErrorMessageClass(error) {
  const message = String(error?.message || "");
  if (error?.code === "SYNC_ATOMIC_REGISTRY_STORAGE_UNSAFE"
    || /Atomic sync registry requires a separately protected storage directory/.test(message)) {
    return "atomic-registry-storage-unsafe";
  }
  if (/Untrusted principal can replace chunk staging path/.test(message)) return "windows-acl-untrusted-ancestor";
  if (/Private audit journal directory is not owner-only|Unsafe pending audit file owner or mode/.test(message)) {
    return "private-journal-permissions";
  }
  if (/Unsafe pending audit database \/ WAL \/ SHM inode/.test(message)) return "private-journal-inode";
  if (/audit journal.*(?:unavailable|corrupt|missing)|(?:unavailable|corrupt|missing).*audit journal/i.test(message)) {
    return "private-journal-unavailable";
  }
  if (/Invalid durable audit table|audit table .*schema/i.test(message)) return "audit-schema";
  if (/trusted_schema|WAL\/FULL|strict Sync requires authoritative SQLite/i.test(message)) return "sqlite-configuration";
  if (/SQLITE_(?:BUSY|LOCKED)|writer|locked/i.test(message)) return "sqlite-lock";
  if (/ENOENT|not found|missing/i.test(message)) return "filesystem-missing";
  if (/ETIMEDOUT|timeout|timed out/i.test(message)) return "timeout";
  if (/integrity|HMAC/i.test(message)) return "audit-integrity";
  return "other";
}
function childErrorFrame(error) {
  const frames = String(error?.stack || "").split(/\r?\n/).slice(1, 21);
  for (const entry of frames) {
    const match = /(?:^|[\\/])([A-Za-z0-9_.-]{1,80}\.js):([1-9][0-9]{0,6}):[0-9]{1,6}\)?$/.exec(entry.trim());
    if (match) return match[1] + ":" + match[2];
  }
  return "none";
}
function childErrorDiagnostic(error) {
  const types = new Set(["AssertionError", "Error", "TypeError", "RangeError", "ReferenceError",
    "SyntaxError", "TimeoutError"]);
  const operators = new Set(["strictEqual", "deepStrictEqual", "throws", "rejects", "match", "ok", "notStrictEqual"]);
  const codes = new Set(["ERR_ASSERTION", "SYNC_RECOVERY_AUDIT_UNAVAILABLE", "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    "SYNC_ATOMIC_ACCOUNT_AUTH_REJECTED", "SQLITE_BUSY", "SQLITE_BUSY_SNAPSHOT", "SQLITE_LOCKED",
    "SQLITE_IOERR_LOCK", "ETIMEDOUT", "EACCES", "EPERM", "ENOENT", "AUDIT_INTEGRITY_FAILED",
    "AUDIT_HMAC_KEY_INVALID", "SYNC_RECOVERY_AUDIT_OUTBOX_FULL", "SYNC_COMMIT_INDETERMINATE"]);
  const type = types.has(error?.name) ? error.name : "other";
  const code = codes.has(error?.code) ? error.code : "OTHER";
  const operator = operators.has(error?.operator) ? error.operator : "none";
  return "ROOTARK_ISSUE67_AUDIT_FENCE_ASSERT_V1 type=" + type + " code=" + code
    + " operator=" + operator + " expected=" + childDiagnosticValue(error?.expected)
    + " actual=" + childDiagnosticValue(error?.actual)
    + " messageClass=" + childErrorMessageClass(error) + " frame=" + childErrorFrame(error);
}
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
            : /journal/i.test(error?.message || "") ? "journal" : "other" }) + "\n");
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
  const input = operation(1, 3, histories["object-1"].second, "update");
  input.authorization = await createAuthorizationProof(input, {
    username: "alice", publicKey, privateKey: signer.privateKey, expiresAt: Date.now() + 60000,
  });
  process.env.SYNC_RECOVERY_MAX_BYTES = String(bytesBefore - reclaimableBytes + 2 * recordBytes(input)
    - recordBytes(histories["object-1"].second));

  const app = express();
  app.use("/sync/v1", express.json({ limit: "9mb" }));
  const authenticate = (req, _res, next) => {
    req.user = { username: "alice", role: "user", permissions: { upload: true, delete: true }, sessionVersion: 0 };
    next();
  };
  const requirePermission = () => (_req, _res, next) => next();
  const route = registerSyncRoutes({ app, authenticate, requirePermission,
    storagePath: path.join(process.env.ROOTARK_ISSUE67_AUDIT_SYNC_ROOT, "sync-objects.json"),
    requireDeviceAuthorization: true, atomicDeviceRegistry: true, auditLog, auditLogBatch,
    burstGuard: createSyncBurstGuard({ env: {}, maxDestructive: 16, maxPerObject: 100 }) });
  await route.ready;
  await route.store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });

  const state = JSON.parse(fs.readFileSync(route.store.filePath, "utf8"));
  const user = { objects: {}, versions: {}, revisions: {}, seen: {}, versionTimes: {},
    burstCounters: { "d:device-a": { events: Array(15).fill(now), objects: {} } } };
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
    const durableUser = route.store.readSnapshot().users.alice;
    assert.equal(durableUser.burstCounters["d:device-a"].events.length, 16,
      "the route counts one destructive attempt across the audit-drain re-entry");
    assert.equal(durableUser.pausedDevices?.["d:device-a"], undefined,
      "re-entry must not turn one request into a burst pause");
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
})().catch((error) => {
  process.stderr.write(childErrorDiagnostic(error) + "\n");
  process.exitCode = 1;
});
`;
  const childEnv = { ...process.env, NODE_PATH: nodePath, NODE_ENV: "test",
    ROOTARK_ISSUE67_AUDIT_TEST_PROJECT: project,
    ROOTARK_ISSUE67_AUDIT_ROOT: root,
    ROOTARK_ISSUE67_AUDIT_SYNC_ROOT: syncRoot,
    DATABASE_URL: path.join(root, "rootark.sqlite"),
    DB_ENABLED: "true", DB_WRITE_LEGACY_JSON: "false", BACKUP_ENABLED: "false" };
  delete childEnv.AUDIT_HMAC_KEY;
  const result = spawnSync(process.execPath, ["-e", script], {
    cwd: root, encoding: "utf8", timeout: 165_000, windowsHide: true,
    env: childEnv,
  });
  assert.equal(result.status, 0,
    `Account-fence child process failed; safe diagnostics follow:\n${childFailureDiagnostic(result)}`);
  assert.match(result.stdout, /SYNC_AUDIT_FENCE_DRAIN_OK/);
});
