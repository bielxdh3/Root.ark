"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const protocol = require("../sync-client/rootark-sync-protocol");
const { createAuthorizationProof } = require("../sync-client/rootark-sync-authorization");
const { SyncObjectStore } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

async function tempStore(t, options = {}) {
  const dir = process.platform === "win32" && options.atomicDeviceRegistry
    ? path.join(process.env.LOCALAPPDATA, `rootark-recovery-audit-outbox-${crypto.randomBytes(8).toString("hex")}`)
    : await fs.mkdtemp(path.join(os.tmpdir(), "rootark-recovery-audit-outbox-"));
  if (process.platform === "win32" && options.atomicDeviceRegistry) ensureWindowsChunkUploadRoot(dir);
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  return { dir, storagePath, store: await new SyncObjectStore(storagePath, options).open() };
}

function unsignedOperation({ operation, objectId, counter, baseRevision, metadata, fileKey, operationId }) {
  return protocol.createOperation({
    operation,
    objectId,
    fileId: `file-${objectId}`,
    versionId: `${objectId}-v${counter}`,
    operationId: operationId || `${operation}-${objectId}-${counter}`,
    deviceId: "device-a",
    keyEpoch: "epoch-1",
    compartmentId: "private",
    revision: { counter, deviceId: "device-a" },
    baseRevision,
    metadata,
    plaintext: Buffer.from("disposable test content"),
    fileKey,
  });
}

async function deliverWithCrashAfterSinkAccept(store, delivered) {
  let crashAfterAccept = true;
  const auditLog = (eventType, actor, target, action, result, details, options) => {
    const previous = delivered.get(options.id);
    const event = { eventType, actor, target, action, result, details, ...options };
    if (previous) assert.deepEqual(previous, event, "retry must preserve the exact audit record");
    else delivered.set(options.id, event);
    if (crashAfterAccept) {
      crashAfterAccept = false;
      throw new Error("simulated crash after durable audit acceptance");
    }
    return options.id;
  };
  await assert.rejects(store.deliverRecoveryAudits(auditLog), /simulated crash/);
  const restarted = await new SyncObjectStore(store.filePath, {
    atomicDeviceRegistry: store.atomicDeviceRegistry,
    retentionMs: store.retentionMs,
    now: store.now,
  }).open();
  await restarted.deliverRecoveryAudits(auditLog);
  await restarted.deliverRecoveryAudits(auditLog);
  return restarted;
}

test("sync put commits prune and restore audit intents with replay state and redelivers after restart", async (t) => {
  let now = 10000;
  const { store } = await tempStore(t, {
    retentionMs: 1000, now: () => now,
    burstGuard: createSyncBurstGuard({ maxDestructive: 100, maxPerObject: 100, windowMs: 600000, env: {} }),
  });
  const fileKey = crypto.randomBytes(32);
  let previous = unsignedOperation({
    operation: "create", objectId: "object-a", counter: 1, baseRevision: null,
    metadata: { path: "a.txt" }, fileKey,
  });
  assert.equal((await store.put("alice", previous)).kind, "stored");
  for (let counter = 2; counter <= 32; counter += 1) {
    previous = unsignedOperation({
      operation: "update", objectId: "object-a", counter, baseRevision: previous.revision,
      metadata: { path: "a.txt" }, fileKey,
    });
    assert.equal((await store.put("alice", previous)).kind, "stored");
  }

  now = 12000;
  const restored = unsignedOperation({
    operation: "update", objectId: "object-a", counter: 33, baseRevision: previous.revision,
    operationId: "histrestore-outbox-restart", metadata: { path: "a.txt" }, fileKey,
  });
  assert.equal((await store.put("alice", restored, { actorRole: "user" })).kind, "stored");
  const durableState = JSON.parse(await fs.readFile(store.filePath, "utf8"));
  assert.equal(durableState.users.alice.seen[restored.operationId], true);
  assert.equal(durableState.users.alice.versions["object-a"].length, 32,
    "pruning one excess version should retain the full per-object history cap");
  assert.equal(Object.keys(durableState.recoveryAuditOutbox || {}).length, 2,
    "the pruning and restore intents must commit with the operation replay marker");
  const pending = await store.pendingRecoveryAudits();
  assert.deepEqual(pending.map((event) => event.eventType).sort(), [
    "sync.recovery.expired", "sync.recovery.restore_operation",
  ]);
  assert.equal(pending.find((event) => event.eventType === "sync.recovery.expired").details.versionCount, 1);
  assert.equal(pending.find((event) => event.eventType === "sync.recovery.restore_operation").details.operationId,
    "histrestore-outbox-restart");
  assert.doesNotMatch(JSON.stringify(pending), /disposable test content|ciphertext|nonce|tag|fileKey/);

  const delivered = new Map();
  const restarted = await deliverWithCrashAfterSinkAccept(store, delivered);
  assert.equal((await restarted.put("alice", restored)).kind, "replay");
  assert.deepEqual([...delivered.values()].map((event) => event.eventType).sort(), [
    "sync.recovery.expired", "sync.recovery.restore_operation",
  ]);
  assert.equal((await restarted.pendingRecoveryAudits()).length, 0);
});

test("sync signed batch commits each pruned-history audit intent with both objects and replays delivery idempotently", async (t) => {
  let now = 10000;
  const { store } = await tempStore(t, {
    atomicDeviceRegistry: true,
    retentionMs: 1000,
    now: () => now,
    burstGuard: createSyncBurstGuard({ maxDestructive: 200, maxPerObject: 200, windowMs: 600000, env: {} }),
  });
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  await store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });
  const fileKeys = new Map([["object-a", crypto.randomBytes(32)], ["object-b", crypto.randomBytes(32)]]);
  const make = async (operation, objectId, counter, baseRevision, metadata) => {
    const input = unsignedOperation({
      operation, objectId, counter, baseRevision, metadata, fileKey: fileKeys.get(objectId),
    });
    input.authorization = await createAuthorizationProof(input, {
      username: "alice",
      publicKey,
      privateKey: signer.privateKey,
      expiresAt: Date.now() + 60000,
    });
    return input;
  };

  const latest = new Map();
  for (const [objectId, filename] of [["object-a", "a.txt"], ["object-b", "b.txt"]]) {
    let previous = await make("create", objectId, 1, null, { path: filename });
    assert.equal((await store.put("alice", previous)).kind, "stored");
    for (let counter = 2; counter <= 32; counter += 1) {
      previous = await make("update", objectId, counter, previous.revision, { path: filename });
      assert.equal((await store.put("alice", previous)).kind, "stored");
    }
    latest.set(objectId, previous);
  }

  now = 12000;
  const deleted = await make("delete", "object-a", 33, latest.get("object-a").revision, { path: "a.txt" });
  const moved = await make("move", "object-b", 33, latest.get("object-b").revision,
    { path: "a.txt", sourcePath: "b.txt" });
  const batch = await store.putSignedBatch("alice", [deleted, moved], { actorRole: "user" });
  assert.equal(batch.historyPruned.length, 2);
  const durableState = JSON.parse(await fs.readFile(store.filePath, "utf8"));
  assert.equal(durableState.users.alice.seen[deleted.operationId], true);
  assert.equal(durableState.users.alice.seen[moved.operationId], true);
  assert.equal(Object.keys(durableState.recoveryAuditOutbox || {}).length, 2,
    "both prune intents must commit with the atomic batch replay markers");
  assert.deepEqual((await store.pendingRecoveryAudits()).map((event) => event.details.objectId).sort(), [
    "object-a", "object-b",
  ]);

  const delivered = new Map();
  const restarted = await deliverWithCrashAfterSinkAccept(store, delivered);
  assert.equal(delivered.size, 2, "a process restart may redeliver, but stable audit IDs make sink acceptance idempotent");
  assert.ok([...delivered.values()].every((event) => event.eventType === "sync.recovery.expired"));
  assert.equal((await restarted.pendingRecoveryAudits()).length, 0);
});
