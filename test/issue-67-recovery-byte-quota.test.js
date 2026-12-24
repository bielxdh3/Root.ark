"use strict";

// Issue #67: protected history needs an aggregate byte limit per account, not only a
// per-object version cap. Without it, creates (never counted as destructive) can grow
// the shared sync store without bound.

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const protocol = require("../sync-client/rootark-sync-protocol");
const { createAuthorizationProof } = require("../sync-client/rootark-sync-authorization");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");
const { SyncObjectStore } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");

const RETENTION_MS = 24 * 60 * 60 * 1000;
const key = crypto.randomBytes(32);

function operation(index, counter, previous = null, kind = previous ? "update" : "create") {
  return protocol.createOperation({
    operation: kind, objectId: `object-${index}`, fileId: `file-${index}`,
    versionId: `version-${index}-${counter}`, operationId: `op-${index}-${counter}`,
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter, deviceId: "device-a" },
    ...(previous ? { baseRevision: previous.revision } : {}),
    metadata: kind === "delete" ? { path: `f${index}.txt` } : { path: `f${index}.txt`, name: `f${index}.txt`, size: 300 },
    ...(kind === "delete" ? {} : { plaintext: Buffer.alloc(300, counter) }),
    fileKey: key,
  });
}

// The limit is measured on the stored bytes (each current record is kept twice), so two objects fit and three do not.
const recordBytes = (record) => Buffer.byteLength(JSON.stringify(record), "utf8");
const MAX_BYTES = Math.floor(4.5 * recordBytes(operation(1, 1)));

async function openStore(t, clock, options = {}) {
  // The atomic registry audits NTFS ACLs, so on Windows it needs a private directory outside tmp.
  const privateDir = options.atomicDeviceRegistry && process.platform === "win32";
  const dir = privateDir
    ? path.join(process.env.LOCALAPPDATA, `rootark-issue67-quota-${crypto.randomBytes(8).toString("hex")}`)
    : await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-quota-"));
  if (privateDir) ensureWindowsChunkUploadRoot(dir);
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  return new SyncObjectStore(path.join(dir, "objects.json"), {
    burstGuard: createSyncBurstGuard({ env: {} }), retentionMs: RETENTION_MS,
    maxBytes: MAX_BYTES, now: () => clock.now, ...options,
  }).open();
}

async function reopenStore(store) {
  return new SyncObjectStore(store.filePath, {
    burstGuard: store.burstGuard,
    retentionMs: store.retentionMs,
    now: store.now,
    atomicDeviceRegistry: store.atomicDeviceRegistry,
    maxBytes: store.maxBytes,
    tombstoneReserveBytes: store.tombstoneReserveBytes,
  }).open();
}

async function seedExpiredAccountHistories(store, clock, count, pendingAuditCount = 0) {
  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  const user = { objects: {}, versions: {}, revisions: {}, seen: {}, versionTimes: {} };
  const targets = new Map();
  const recoveryAuditOutbox = {};
  let bytesBefore = 0;
  let reclaimableBytes = 0;
  for (let index = 1; index <= count; index += 1) {
    const first = operation(index, 1);
    const second = operation(index, 2, first);
    user.objects[first.objectId] = second;
    user.versions[first.objectId] = [first, second];
    user.revisions[first.objectId] = second.revision;
    user.seen[first.operationId] = true;
    user.seen[second.operationId] = true;
    user.versionTimes[first.objectId] = [clock.now - 2, clock.now - 1];
    bytesBefore += recordBytes(first) + 2 * recordBytes(second);
    reclaimableBytes += recordBytes(first);
    if (index <= 2) targets.set(index, { first, second });
  }
  for (let index = 1; index <= pendingAuditCount; index += 1) {
    const id = crypto.randomUUID();
    recoveryAuditOutbox[id] = {
      id,
      timestamp: new Date(clock.now).toISOString(),
      eventType: "sync.recovery.expired",
      username: "prior-account",
      role: null,
      deviceId: "device-a",
      action: "expire",
      result: "success",
      details: { objectId: `prior-object-${index}`, versionCount: 1 },
    };
  }
  state.users.alice = user;
  state.recoveryAuditOutbox = recoveryAuditOutbox;
  await fsp.writeFile(store.filePath, JSON.stringify(state));
  return { bytesBefore, reclaimableBytes, targets };
}

test("issue 67 quota: a write past the account byte limit is refused and keeps every version", async (t) => {
  const clock = { now: 1700000000000 };
  const store = await openStore(t, clock);
  const first = operation(1, 1);
  const second = operation(2, 1);
  assert.equal((await store.put("alice", first)).kind, "stored");
  assert.equal((await store.put("alice", second)).kind, "stored");

  assert.equal((await store.put("alice", operation(3, 1))).kind, "retention_capacity",
    "creates must not grow protected storage past the limit");
  assert.equal((await store.put("alice", operation(1, 2, first))).kind, "retention_capacity",
    "in-window history must not be evicted to accept an overwrite");
  assert.equal(store.list("alice").length, 2);
  assert.equal(store.history("alice", "object-1").length, 1);

  assert.equal((await store.put("alice", operation(1, 2, first, "delete"))).kind, "stored",
    "a tombstone adds no payload and stays possible at the limit");
  assert.equal(store.history("alice", "object-1")[0].versionId, first.versionId);
  assert.equal((await store.put("bob", operation(3, 1))).kind, "stored", "the limit is per account");
});

test("issue 67 quota: reduced-account cleanup continues when the recovery-audit outbox has one slot", async (t) => {
  const clock = { now: 1700000000000 };
  let store = await openStore(t, clock, {
    maxBytes: Number.MAX_SAFE_INTEGER,
    burstGuard: createSyncBurstGuard({ env: {}, maxDestructive: 16, maxPerObject: 100 }),
  });
  const objectCount = 3;
  const pendingAuditCount = 4095;
  const seeded = await seedExpiredAccountHistories(store, clock, objectCount, pendingAuditCount);
  clock.now += RETENTION_MS + 1;
  const preparedState = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  preparedState.users.alice.burstCounters = { "d:device-a": { events: Array(15).fill(clock.now), objects: {} } };
  await fsp.writeFile(store.filePath, JSON.stringify(preparedState));
  store = await reopenStore(store);
  assert.equal(store.pendingRecoveryAudits().length, pendingAuditCount);
  const input = operation(1, 3, seeded.targets.get(1).second);
  store.maxBytes = seeded.bytesBefore - seeded.reclaimableBytes + 2 * recordBytes(input)
    - recordBytes(seeded.targets.get(1).second);

  const delivered = [];
  const auditLog = (_eventType, _actor, _target, _action, _result, details, { id }) => {
    delivered.push({ id, objectId: details.objectId });
    return id;
  };
  const result = await store.put("alice", input, { auditLog });
  assert.equal(result.kind, "stored");
  await store.deliverRecoveryAudits(auditLog);

  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  assert.equal(state.users.alice.versions["object-1"].length, 2,
    "the written object keeps its latest pre-window checkpoint and new current version");
  assert.equal(["object-2", "object-3"].every((objectId) => state.users.alice.versions[objectId].length === 1), true,
    "each expired first version may be reclaimed while its latest pre-window checkpoint stays");
  assert.equal(store.history("alice", input.objectId).at(-1).versionId, input.versionId);
  assert.equal(state.users.alice.burstCounters["d:device-a"].events.length, 16,
    "one destructive write that internally drains multiple audit batches counts once");
  assert.equal(state.users.alice.pausedDevices?.["d:device-a"], undefined,
    "re-entering the write after audit delivery must not pause the device");
  assert.equal(delivered.length, pendingAuditCount + objectCount);
  assert.equal(new Set(delivered.map((event) => event.objectId)).size, pendingAuditCount + objectCount);
  assert.equal((await store.pendingRecoveryAudits()).length, 0);
});

test("issue 67 quota: signed batch recovery drains audit batches before its atomic client commit", async (t) => {
  const clock = { now: 1700000000000 };
  let store = await openStore(t, clock, {
    atomicDeviceRegistry: true,
    maxBytes: Number.MAX_SAFE_INTEGER,
  });
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  await store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });
  const objectCount = 3;
  const pendingAuditCount = 4095;
  const seeded = await seedExpiredAccountHistories(store, clock, objectCount, pendingAuditCount);
  store = await reopenStore(store);
  assert.equal(store.pendingRecoveryAudits().length, pendingAuditCount);
  const first = seeded.targets.get(1).second;
  const second = seeded.targets.get(2).second;
  clock.now += RETENTION_MS + 1;
  const deletedInput = protocol.createOperation({
    operation: "delete", objectId: first.objectId, fileId: first.fileId,
    versionId: "version-1-3", operationId: "op-delete-1-3", deviceId: "device-a",
    keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 3, deviceId: "device-a" }, baseRevision: first.revision,
    metadata: { path: first.metadata.path }, fileKey: key,
  });
  const movedInput = protocol.createOperation({
    operation: "move", objectId: second.objectId, fileId: second.fileId,
    versionId: "version-2-3", operationId: "op-move-2-3", deviceId: "device-a",
    keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 3, deviceId: "device-a" }, baseRevision: second.revision,
    metadata: { path: first.metadata.path, sourcePath: second.metadata.path },
    plaintext: Buffer.from("disposable replacement"), fileKey: key,
  });
  const sign = async (input) => ({ ...input, authorization: await createAuthorizationProof(input, {
    username: "alice", publicKey, privateKey: signer.privateKey, expiresAt: Date.now() + 60000,
  }) });
  const inputs = await Promise.all([sign(deletedInput), sign(movedInput)]);
  store.maxBytes = seeded.bytesBefore - seeded.reclaimableBytes
    + 2 * recordBytes(inputs[0]) - recordBytes(first)
    + 2 * recordBytes(inputs[1]) - recordBytes(second);

  await assert.rejects(store.putSignedBatch("alice", inputs, {
    auditLog: () => false,
  }), { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
  const afterAuditFailure = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  assert.equal(afterAuditFailure.users.alice.objects[first.objectId].versionId, first.versionId);
  assert.equal(afterAuditFailure.users.alice.objects[second.objectId].versionId, second.versionId);
  assert.equal(afterAuditFailure.users.alice.seen[inputs[0].operationId], undefined);
  assert.equal(afterAuditFailure.users.alice.seen[inputs[1].operationId], undefined);
  assert.deepEqual(afterAuditFailure.users.alice.burstCounters["d:device-a"].events,
    [clock.now, clock.now], "both operations in the signed batch count once despite audit backpressure");
  assert.equal(Object.keys(afterAuditFailure.recoveryAuditOutbox).length, 4096);

  const delivered = [];
  const auditLog = (_eventType, _actor, _target, _action, _result, details, { id }) => {
    delivered.push({ id, objectId: details.objectId });
    return id;
  };
  const records = await store.putSignedBatch("alice", inputs, { auditLog });
  assert.equal(records.length, 2);
  assert.equal(store.history("alice", first.objectId).at(-1).versionId, inputs[0].versionId);
  assert.equal(store.history("alice", second.objectId).at(-1).versionId, inputs[1].versionId);
  assert.equal(store.readSnapshot().users.alice.seen[inputs[0].operationId], true);
  assert.equal(store.readSnapshot().users.alice.seen[inputs[1].operationId], true);
  assert.deepEqual(store.readSnapshot().users.alice.burstCounters["d:device-a"].events,
    [clock.now, clock.now, clock.now, clock.now],
    "both operations in each batch count once, including internal audit-drain re-entry");
  await store.deliverRecoveryAudits(auditLog);

  assert.equal(delivered.length, pendingAuditCount + objectCount);
  assert.equal(new Set(delivered.map((event) => event.objectId)).size, pendingAuditCount + objectCount);
  assert.equal((await store.pendingRecoveryAudits()).length, 0);
});

test("issue 67 quota: audit backpressure preserves destructive attempt counters during reclaim", async (t) => {
  const clock = { now: 1700000000000 };
  let store = await openStore(t, clock, { maxBytes: Number.MAX_SAFE_INTEGER });
  const seeded = await seedExpiredAccountHistories(store, clock, 2, 4096);
  store = await reopenStore(store);
  const previous = seeded.targets.get(1).second;
  const input = operation(1, 3, previous);
  store.maxBytes = seeded.bytesBefore;
  clock.now += RETENTION_MS + 1;

  await assert.rejects(store.put("alice", input), { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });

  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  assert.deepEqual(state.users.alice.burstCounters?.["d:device-a"]?.events, [clock.now],
    "a failed audit drain must preserve the destructive attempt counter");
  assert.equal(state.users.alice.objects[input.objectId].versionId, previous.versionId);
  assert.equal(state.users.alice.seen[input.operationId], undefined);
  assert.equal(Object.keys(state.recoveryAuditOutbox).length, 4096);
});

test("issue 67 quota: expired superseded versions are reclaimed, audited, and the checkpoint survives", async (t) => {
  const clock = { now: 1700000000000 };
  const store = await openStore(t, clock);
  const v1 = operation(1, 1);
  const v2 = operation(1, 2, v1);
  assert.equal((await store.put("alice", v1)).kind, "stored");
  clock.now += 1;
  assert.equal((await store.put("alice", v2)).kind, "stored");
  clock.now += RETENTION_MS + 1;

  assert.equal((await store.put("alice", operation(2, 1))).kind, "stored");
  assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId), [v2.versionId]);
  const expired = store.pendingRecoveryAudits().filter((event) => event.eventType === "sync.recovery.expired");
  assert.deepEqual(expired.map((event) => event.details), [{ objectId: "object-1", versionCount: 1 }]);
});

test("issue 67 quota: a signed batch past the limit commits neither member", async (t) => {
  const options = { atomicDeviceRegistry: true };
  const store = await openStore(t, { now: 1700000000000 }, options);
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  await store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });
  const sign = async (input) => ({ ...input, authorization: await createAuthorizationProof(input,
    { username: "alice", publicKey, privateKey: signer.privateKey, expiresAt: Date.now() + 60000 }) });
  const destination = operation(1, 1);
  const source = operation(2, 1);
  const signedDestination = await sign(destination);
  store.maxBytes = Math.floor(4.5 * recordBytes(signedDestination));
  assert.equal((await store.put("alice", signedDestination)).kind, "stored");
  assert.equal((await store.put("alice", await sign(source))).kind, "stored");

  const deleted = await sign(operation(1, 2, destination, "delete"));
  const moved = await sign(protocol.createOperation({
    operation: "move", objectId: "object-2", fileId: "file-2", versionId: "version-2-2", operationId: "op-2-2",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: source.revision,
    metadata: { path: "f1.txt", sourcePath: "f2.txt" }, plaintext: Buffer.alloc(300, 2), fileKey: key,
  }));
  assert.equal((await store.putSignedBatch("alice", [deleted, moved])).kind, "retention_capacity");
  assert.equal(store.history("alice", "object-1").length, 1);
  assert.equal(store.history("alice", "object-2").length, 1);
});

test("issue 67 quota: the written object's own expired versions are reclaimed", async (t) => {
  const clock = { now: 1700000000000 };
  const store = await openStore(t, clock);
  const v1 = operation(1, 1);
  const v2 = operation(1, 2, v1);
  const v3 = operation(1, 3, v2);
  store.maxBytes = Math.floor(3.5 * recordBytes(v1)); // v1, v2 and the current copy fit; v3 does not.
  assert.equal((await store.put("alice", v1)).kind, "stored");
  clock.now += 1;
  assert.equal((await store.put("alice", v2)).kind, "stored");
  clock.now += RETENTION_MS + 1;

  assert.equal((await store.put("alice", v3)).kind, "stored");
  assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId), [v2.versionId, v3.versionId]);
  const expired = store.pendingRecoveryAudits().filter((event) => event.eventType === "sync.recovery.expired");
  assert.deepEqual(expired.map((event) => event.details), [{ objectId: "object-1", versionCount: 1 }]);
});

test("issue 67 quota: empty files cannot grow the store past the limit", async (t) => {
  const store = await openStore(t, { now: 1700000000000 });
  const empty = (index) => protocol.createOperation({
    operation: "create", objectId: `object-${index}`, fileId: `file-${index}`,
    versionId: `version-${index}`, operationId: `op-${index}`, deviceId: "device-a",
    keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 1, deviceId: "device-a" },
    metadata: { path: `f${index}.txt`, name: "n".repeat(512), size: 0 }, plaintext: Buffer.alloc(0), fileKey: key,
  });
  store.maxBytes = Math.floor(4.5 * recordBytes(empty(1)));
  assert.equal((await store.put("alice", empty(1))).kind, "stored");
  assert.equal((await store.put("alice", empty(2))).kind, "stored");
  assert.equal((await store.put("alice", empty(3))).kind, "retention_capacity",
    "stored metadata counts even when the payload is empty");
});

const multibyte = () => protocol.createOperation({
  operation: "create", objectId: "object-1", fileId: "file-1", versionId: "version-1", operationId: "op-1",
  deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 1, deviceId: "device-a" },
  metadata: { path: `${"漢".repeat(300)}.txt`, name: `${"漢".repeat(300)}.txt`, size: 0 },
  plaintext: Buffer.alloc(0), fileKey: key,
});

test("issue 67 quota: multibyte metadata is measured in the UTF-8 bytes written to disk", async (t) => {
  const store = await openStore(t, { now: 1700000000000 });
  const record = multibyte();
  // Above both stored copies counted in UTF-16 units, below them counted in UTF-8 bytes.
  store.maxBytes = 2 * JSON.stringify(record).length + 100;
  assert.ok(store.maxBytes < 2 * Buffer.byteLength(JSON.stringify(record), "utf8"));
  assert.equal((await store.put("alice", record)).kind, "retention_capacity");
});

test("issue 67 quota: the stored current copy of an object counts too", async (t) => {
  const store = await openStore(t, { now: 1700000000000 });
  const record = operation(1, 1);
  // Each record is written under both `objects` and `versions`.
  store.maxBytes = Math.floor(1.5 * recordBytes(record));
  assert.equal((await store.put("alice", record)).kind, "retention_capacity");
});

test("issue 67 quota: a short encrypted delete payload is not a bare tombstone", async (t) => {
  const store = await openStore(t, { now: 1700000000000 });
  const first = operation(1, 1);
  assert.equal(operation(1, 2, first, "delete").ciphertext.length, 3,
    "the default empty tombstone has the expected opaque envelope length");
  assert.equal((await store.put("alice", first)).kind, "stored");
  const loaded = protocol.createOperation({
    operation: "delete", objectId: "object-1", fileId: "file-1", versionId: "version-1-2", operationId: "op-1-2",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: first.revision,
    metadata: { path: "f1.txt" }, plaintext: Buffer.alloc(30, 7), fileKey: key,
  });
  assert.equal(loaded.ciphertext.length, 40, "30 plaintext bytes produce a short opaque base64url ciphertext");
  store.maxBytes = 2 * recordBytes(first);
  const requiredReserve = recordBytes(first) + 2 * recordBytes(loaded) - store.maxBytes;
  assert.ok(requiredReserve > 0);
  store.tombstoneReserveBytes = requiredReserve;
  assert.equal((await store.put("alice", loaded)).kind, "retention_capacity");
  assert.equal(store.history("alice", "object-1").length, 1);
});

test("issue 67 quota: a delete's stored record is measured and only a bounded reserve goes past the limit", async (t) => {
  const store = await openStore(t, { now: 1700000000000 });
  const first = operation(1, 1);
  const second = operation(2, 1);
  assert.equal((await store.put("alice", first)).kind, "stored");
  assert.equal((await store.put("alice", second)).kind, "stored");
  // A delete without content whose metadata makes the record larger than the room left.
  const remove = (index, previous) => protocol.createOperation({
    operation: "delete", objectId: `object-${index}`, fileId: `file-${index}`, versionId: `version-${index}-2`,
    operationId: `op-${index}-2`, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: previous.revision,
    metadata: { path: `${"n".repeat(200)}/${"m".repeat(200)}/f${index}.txt` }, fileKey: key,
  });
  const tombstone = remove(1, first);
  // Stored afterwards: the first version, the tombstone twice, and both copies of the second object.
  const after = recordBytes(first) + 2 * recordBytes(tombstone) + 2 * recordBytes(second);
  assert.ok(after > store.maxBytes);

  store.tombstoneReserveBytes = after - store.maxBytes - 1;
  assert.equal((await store.put("alice", tombstone)).kind, "retention_capacity");
  assert.equal(store.history("alice", "object-1").length, 1);

  store.tombstoneReserveBytes = after - store.maxBytes;
  assert.equal((await store.put("alice", tombstone)).kind, "stored", "a delete stays possible at the limit");
  assert.equal((await store.put("alice", remove(2, second))).kind, "retention_capacity",
    "deletes cannot grow the account past the reserve");
});

test("issue 67 quota: after a clock rollback each version's own store time decides expiry", async (t) => {
  const start = 1700000000000;
  const clock = { now: start + RETENTION_MS };
  const store = await openStore(t, clock);
  const v1 = operation(1, 1);
  const v2 = operation(1, 2, v1);
  const v3 = operation(1, 3, v2);
  store.maxBytes = Math.floor(5.5 * recordBytes(v1)); // room after reclaiming one version, not before.
  assert.equal((await store.put("alice", v1)).kind, "stored");
  clock.now = start; // the server clock is adjusted backwards.
  assert.equal((await store.put("alice", v2)).kind, "stored");
  assert.equal((await store.put("alice", v3)).kind, "stored");
  clock.now = start + RETENTION_MS + 1; // v2 and v3 are past the window, v1 is still inside it.

  assert.equal((await store.put("alice", operation(2, 1))).kind, "stored");
  assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId), [v1.versionId, v3.versionId]);
  const expired = store.pendingRecoveryAudits().filter((event) => event.eventType === "sync.recovery.expired");
  assert.deepEqual(expired.map((event) => event.details), [{ objectId: "object-1", versionCount: 1 }]);
});

test("issue 67 quota: a version without a usable store time is never reclaimed as expired", async (t) => {
  const clock = { now: 1700000000000 };
  const store = await openStore(t, clock);
  const v1 = operation(1, 1);
  const v2 = operation(1, 2, v1);
  assert.equal((await store.put("alice", v1)).kind, "stored");
  assert.equal((await store.put("alice", v2)).kind, "stored");
  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  state.users.alice.versionTimes["object-1"][0] = null; // how JSON stores a non-finite time.
  await fsp.writeFile(store.filePath, JSON.stringify(state));
  clock.now += RETENTION_MS + 1;
  store.maxBytes = Math.floor(4.5 * recordBytes(v1));

  assert.equal((await store.put("alice", operation(2, 1))).kind, "retention_capacity");
  assert.equal(store.history("alice", "object-1").length, 2);
});

test("issue 67 quota: account reclaim preserves versions with absent, partial, or legacy-zero store times", async (t) => {
  for (const shape of ["absent", "partial", "legacy zero"]) {
    await t.test(shape, async (t) => {
      const clock = { now: 1700000000000 };
      const store = await openStore(t, clock);
      const v1 = operation(1, 1);
      const v2 = operation(1, 2, v1);
      assert.equal((await store.put("alice", v1)).kind, "stored");
      assert.equal((await store.put("alice", v2)).kind, "stored");
      const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
      if (shape === "absent") delete state.users.alice.versionTimes["object-1"];
      else if (shape === "partial") state.users.alice.versionTimes["object-1"] = state.users.alice.versionTimes["object-1"].slice(1);
      else state.users.alice.versionTimes["object-1"][0] = 0;
      await fsp.writeFile(store.filePath, JSON.stringify(state));
      clock.now += RETENTION_MS + 1;
      store.maxBytes = Math.floor(4.5 * recordBytes(v1));

      assert.equal((await store.put("alice", operation(2, 1))).kind, "retention_capacity");
      assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId), [v1.versionId, v2.versionId]);
    });
  }
});

test("issue 67 quota: at the version cap, an unknown legacy time and latest expired checkpoint survive", async (t) => {
  const start = 1700000000000;
  const clock = { now: start };
  const store = await openStore(t, clock, { burstGuard: createSyncBurstGuard({ env: {}, maxPerObject: 100 }) });
  store.maxBytes = Number.MAX_SAFE_INTEGER;
  const versions = [];
  for (let counter = 1; counter <= 32; counter += 1) {
    const previous = versions.at(-1) || null;
    const record = operation(1, counter, previous);
    assert.equal((await store.put("alice", record)).kind, "stored");
    versions.push(record);
  }

  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  const times = state.users.alice.versionTimes["object-1"];
  state.users.alice.versionTimes["object-1"] = times.slice(1);
  await fsp.writeFile(store.filePath, JSON.stringify(state));
  clock.now = start + RETENTION_MS + 1;
  const current = operation(1, 33, versions.at(-1));

  assert.equal((await store.put("alice", current)).kind, "stored");
  const history = store.history("alice", "object-1").map((entry) => entry.versionId);
  assert.equal(history.length, 32);
  assert.ok(history.includes(versions[0].versionId), "the history with an unknown legacy time stays");
  assert.ok(history.includes(versions[31].versionId), "the latest expired checkpoint across the full history stays");
  assert.ok(!history.includes(versions[1].versionId), "an older expired version can be reclaimed");
  assert.ok(history.includes(current.versionId), "the current version stays");
  const updated = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  const retainedTimes = updated.users.alice.versionTimes["object-1"];
  assert.equal(retainedTimes.length, history.length);
  assert.equal(retainedTimes[0], null);
  assert.equal(retainedTimes.at(-1), clock.now);
  const expired = store.pendingRecoveryAudits().filter((event) => event.eventType === "sync.recovery.expired");
  assert.deepEqual(expired.map((event) => event.details), [{ objectId: "object-1", versionCount: 1 }]);
});

test("issue 67 quota: a later write keeps missing legacy times aligned as unknown", async (t) => {
  const clock = { now: 1700000000000 };
  const store = await openStore(t, clock);
  const v1 = operation(1, 1);
  const v2 = operation(1, 2, v1);
  const v3 = operation(1, 3, v2);
  assert.equal((await store.put("alice", v1)).kind, "stored");
  assert.equal((await store.put("alice", v2)).kind, "stored");
  const state = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  const times = state.users.alice.versionTimes["object-1"];
  state.users.alice.versionTimes["object-1"] = times.slice(1);
  await fsp.writeFile(store.filePath, JSON.stringify(state));

  assert.equal((await store.put("alice", v3)).kind, "stored");
  const updated = JSON.parse(await fsp.readFile(store.filePath, "utf8"));
  assert.deepEqual(updated.users.alice.versionTimes["object-1"], [null, times[1], clock.now]);
});

test("issue 67 quota: at the version cap, a clock rollback cannot discard the only expired checkpoint", async (t) => {
  const start = 1700000000000;
  const clock = { now: start + 2 };
  const store = await openStore(t, clock, { burstGuard: createSyncBurstGuard({ env: {}, maxPerObject: 100 }) });
  store.maxBytes = Number.MAX_SAFE_INTEGER;
  const versions = [];
  for (let counter = 1; counter <= 10; counter += 1) {
    const previous = versions.at(-1) || null;
    const record = operation(1, counter, previous);
    assert.equal((await store.put("alice", record)).kind, "stored");
    versions.push(record);
  }

  clock.now = start; // This later sequence entry is the only timestamp that will be expired.
  const checkpoint = operation(1, 11, versions.at(-1));
  assert.equal((await store.put("alice", checkpoint)).kind, "stored");
  versions.push(checkpoint);
  clock.now = start + 2;
  for (let counter = 12; counter <= 32; counter += 1) {
    const previous = versions.at(-1);
    const record = operation(1, counter, previous);
    assert.equal((await store.put("alice", record)).kind, "stored");
    versions.push(record);
  }

  clock.now = start + RETENTION_MS + 2; // All other old entries are exactly at the cutoff, so none are expired.
  const current = operation(1, 33, versions.at(-1));
  assert.equal((await store.put("alice", current)).kind, "retention_capacity");
  assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId),
    versions.map((entry) => entry.versionId));
});
