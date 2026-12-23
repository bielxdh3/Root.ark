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

// One 300-byte payload is 400 base64url characters, so three of them exceed this limit.
const MAX_BYTES = 1000;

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
  const store = await openStore(t, { now: 1700000000000 }, { atomicDeviceRegistry: true });
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  await store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });
  const sign = async (input) => ({ ...input, authorization: await createAuthorizationProof(input,
    { username: "alice", publicKey, privateKey: signer.privateKey, expiresAt: Date.now() + 60000 }) });
  const destination = operation(1, 1);
  const source = operation(2, 1);
  assert.equal((await store.put("alice", await sign(destination))).kind, "stored");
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
