"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const express = require("express");
const fsp = require("node:fs/promises");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const protocol = require("../sync-client/rootark-sync-protocol");
const { createAuthorizationProof } = require("../sync-client/rootark-sync-authorization");
const { SyncObjectStore, registerSyncRoutes } = require("../src/routes/sync");
const { applySyncResumeAccountProof } = require("../src/services/syncResumeAccountProof");
const { DEFAULT_MAX_DESTRUCTIVE, DEFAULT_WINDOW_MS, createSyncBurstGuard } = require("../src/services/syncBurstGuard");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

// ---- unit tests of the metadata-only guard ----

test("issue 67 guard: defaults and env overrides", () => {
  const defaults = createSyncBurstGuard({ env: {} });
  assert.equal(defaults.config.maxDestructive, 200);
  assert.equal(defaults.config.windowMs, 600000);
  assert.equal(DEFAULT_MAX_DESTRUCTIVE, 200);
  assert.equal(DEFAULT_WINDOW_MS, 600000);
  const fromEnv = createSyncBurstGuard({ env: { SYNC_BURST_MAX_DESTRUCTIVE: "5", SYNC_BURST_WINDOW_MS: "1000" } });
  assert.equal(fromEnv.config.maxDestructive, 5);
  assert.equal(fromEnv.config.windowMs, 1000);
  const invalid = createSyncBurstGuard({ env: { SYNC_BURST_MAX_DESTRUCTIVE: "-3", SYNC_BURST_WINDOW_MS: "abc" } });
  assert.equal(invalid.config.maxDestructive, 200);
  assert.equal(invalid.config.windowMs, 600000);
});

test("issue 67 guard: trips on the operation after the limit inside the window", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 3, windowMs: 1000, env: {} });
  assert.equal(guard.recordDestructive("alice", "dev", null, 0).exceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev", null, 1).exceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev", null, 2).exceeded, false);
  const tripped = guard.recordDestructive("alice", "dev", null, 3);
  assert.equal(tripped.exceeded, true);
  assert.equal(tripped.limit, 3);
});

test("issue 67 guard: old entries leave the sliding window", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 2, windowMs: 100, env: {} });
  guard.recordDestructive("alice", "dev", null, 0);
  guard.recordDestructive("alice", "dev", null, 10);
  // At t=200 the first two entries are outside (100, 200], so a new burst starts fresh.
  assert.equal(guard.recordDestructive("alice", "dev", null, 200).exceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev", null, 201).exceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev", null, 202).exceeded, true);
});

test("issue 67 guard: counters are isolated per user and per device", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 1, windowMs: 1000, env: {} });
  guard.recordDestructive("alice", "dev-a", null, 0);
  assert.equal(guard.recordDestructive("alice", "dev-b", null, 1).exceeded, false);
  assert.equal(guard.recordDestructive("bob", "dev-a", null, 2).exceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev-a", null, 3).exceeded, true);
});

test("issue 67 guard: reset clears a device counter and memory stays bounded", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 2, windowMs: 1000, maxKeys: 4, env: {} });
  for (let i = 0; i < 50; i += 1) guard.recordDestructive("alice", "dev", null, i);
  assert.equal(guard.recordDestructive("alice", "dev", null, 50).exceeded, true);
  guard.reset("alice", "dev");
  assert.equal(guard.recordDestructive("alice", "dev", null, 51).exceeded, false);
  for (let i = 0; i < 100; i += 1) guard.recordDestructive(`user-${i}`, "dev", null, 60);
  assert.ok(guard.trackedKeys() <= 4);
});

// ---- route-level tests through the real sync router ----

function request(port, requestPath, options = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, ...options }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    req.once("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

function jsonRequest(port, requestPath, method, value) {
  const body = value === undefined ? undefined : Buffer.from(JSON.stringify(value));
  const headers = { "content-type": "application/json" };
  if (body) headers["content-length"] = body.length;
  return request(port, requestPath, { method, headers, body });
}

const PASSWORD = "correct-horse-battery";
const bcrypt = require("bcryptjs");
const { encryptSecret, generateRecoveryCodes, generateSecret, hotp } = require("../src/services/totp");
const ALICE_HASH = bcrypt.hashSync(PASSWORD, 4);

function resumeRequest(port, body = { password: PASSWORD }) {
  return jsonRequest(port, "/sync/v1/devices/device-a/resume", "POST", body);
}

// Builds a 2FA account: encrypted seed plus two single-use recovery codes.
function twoFactorAccount() {
  const secret = generateSecret();
  const recovery = generateRecoveryCodes(2);
  const user = {
    username: "alice", password: ALICE_HASH, totpEnabled: true, sessionVersion: 0,
    totpSecret: encryptSecret(secret, TEST_TOTP_KEY, "Root.ark/TOTP/alice"),
    totpRecoveryHashes: recovery.hashes, totpLastUsedStep: null,
  };
  return { users: [user], secret, recoveryCodes: recovery.codes };
}

function codeAt(secret, stepOffset = 0) {
  return hotp(secret, Math.floor(Date.now() / 1000 / 30) + stepOffset);
}

// Pauses device-a: with a per-device limit of 1, the second delete of a fresh pair trips the pause.
async function pauseDeviceA(port, key, first, second) {
  const a = createFor(first, key);
  const b = createFor(second, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", a)).status, 201);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", b)).status, 201);
  assert.equal((await jsonRequest(port, `/sync/v1/objects/object-${first}`, "DELETE", deleteFor(first, a, key))).status, 200);
  assert.equal((await jsonRequest(port, `/sync/v1/objects/object-${second}`, "DELETE", deleteFor(second, b, key))).status, 423);
}

const TEST_TOTP_KEY = crypto.randomBytes(32);

// Account state persists through load/save like the users file does, so replay state and consumed
// recovery codes are real. Each load returns a fresh copy.
async function startServer(t, { storagePath, burstGuard, auditEvents = [], auditLogImpl = null, bcryptImpl = bcrypt, accountUsers = null, totpKey = TEST_TOTP_KEY, atomicResumeAvailable = true, username = "alice", allowListFiles = true, sessionVersion = undefined }) {
  const accountState = { users: accountUsers || [{ username: "alice", password: ALICE_HASH }] };
  const app = express();
  app.use("/sync/v1", express.json({ limit: "9mb" }));
  // Route tests exercise legitimately authorized deletes, then assert burst fencing.
  const authenticate = (req, _res, next) => {
    req.user = { username, role: "user", permissions: { delete: true },
      ...(Number.isSafeInteger(sessionVersion) && sessionVersion >= 0 ? { sessionVersion } : {}) };
    next();
  };
  const requirePermission = (permission) => (_req, res, next) => permission === "listFiles" && !allowListFiles
    ? res.status(403).json({ error: "Not authorized" }) : next();
  const auditLog = auditLogImpl || ((eventType, actor, target, action, result, details) => auditEvents.push({ eventType, actor, target, action, result, details }));
  const loadUsers = () => JSON.parse(JSON.stringify(accountState.users));
  const saveUsers = (users) => { accountState.users = JSON.parse(JSON.stringify(users)); };
  const commitSyncResumeProof = (claim) => {
    const current = loadUsers();
    const user = current.find((entry) => entry?.username === claim.username);
    const outcome = applySyncResumeAccountProof(user, claim);
    if (outcome === "already") {
      const ticket = user?.syncResumeGrants?.[claim.expectedReplayDigest];
      return ticket?.codeMac === claim.codeMac && ticket?.deviceId === claim.deviceId
        && ticket?.pauseFence === claim.pauseFence ? "already" : "conflict";
    }
    if (outcome === "committed") {
      user.syncResumeGrants ||= {};
      user.syncResumeGrants[claim.expectedReplayDigest] = {
        codeMac: claim.codeMac, deviceId: claim.deviceId, pauseFence: claim.pauseFence,
      };
      saveUsers(current);
    }
    return outcome;
  };
  const getTotpKey = () => totpKey;
  const route = registerSyncRoutes({ app, authenticate, requirePermission, storagePath, burstGuard, auditLog, bcrypt: bcryptImpl, loadUsers, saveUsers,
    commitSyncResumeProof: atomicResumeAvailable ? commitSyncResumeProof : null, getTotpKey });
  route.accountState = accountState;
  const server = await new Promise((resolve) => { const value = app.listen(0, "127.0.0.1", () => resolve(value)); });
  let closePromise;
  const close = () => {
    if (!closePromise) closePromise = new Promise((resolve, reject) => {
      if (!server.listening) return resolve();
      server.close((error) => error && error.code !== "ERR_SERVER_NOT_RUNNING" ? reject(error) : resolve());
    });
    return closePromise;
  };
  t.after(close);
  await route.ready;
  return { port: server.address().port, route, close };
}

function createFor(index, fileKey) {
  return protocol.createOperation({
    operation: "create", objectId: `object-${index}`, fileId: `file-${index}`, versionId: `version-${index}-1`,
    operationId: `create-${index}`, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 1, deviceId: "device-a" }, metadata: { path: `f${index}.txt`, name: `f${index}.txt`, size: 4 },
    plaintext: Buffer.from("data"), fileKey,
  });
}

function deleteFor(index, created, fileKey, deviceId = "device-a") {
  return protocol.createOperation({
    operation: "delete", objectId: `object-${index}`, fileId: `file-${index}`, versionId: `version-${index}-2`,
    operationId: `delete-${index}-${deviceId}`, deviceId, keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: created.revision, metadata: { path: `f${index}.txt` }, fileKey,
  });
}

test("issue 67 route: destructive burst pauses the device with 423 while reads and creates keep working", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-route-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const auditEvents = [];
  const burstGuard = createSyncBurstGuard({ maxDestructive: 2, windowMs: 600000, env: {} });
  const { port, route } = await startServer(t, { storagePath, burstGuard, auditEvents, sessionVersion: 7 });
  const key = crypto.randomBytes(32);

  const created = [1, 2, 3, 4, 5].map((index) => createFor(index, key));
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);

  // Two destructive operations are inside the limit.
  for (const index of [1, 2]) {
    const deleted = await jsonRequest(port, `/sync/v1/objects/object-${index}`, "DELETE", deleteFor(index, created[index - 1], key));
    assert.equal(deleted.status, 200);
  }
  // The third destructive operation trips the pause and is not applied.
  const tripped = await jsonRequest(port, "/sync/v1/objects/object-3", "DELETE", deleteFor(3, created[2], key));
  assert.equal(tripped.status, 423);
  assert.equal(tripped.body.error, "sync_burst_paused");
  assert.equal(tripped.body.code, "sync_burst_paused");
  assert.equal(auditEvents.length, 1);
  assert.equal(auditEvents[0].eventType, "sync.burst.paused");
  assert.equal(auditEvents[0].actor.username, "alice");
  assert.equal(auditEvents[0].actor.role, "user");
  assert.equal(auditEvents[0].actor.sessionVersion, 7,
    "the pause audit keeps the authenticated session epoch that triggered the burst");
  assert.equal(auditEvents[0].details.sessionVersion, 7,
    "the durable audit representation keeps session provenance with event details");
  const reopenedStore = await new SyncObjectStore(storagePath).open();
  assert.equal(reopenedStore.readSnapshot().users.alice.pausedDevices["d:device-a"].sessionVersion, 7,
    "session provenance survives reopening the durable pause state");
  assert.equal(auditEvents[0].target.type, "sync_device");
  assert.equal(auditEvents[0].target.id, "device-a");
  assert.equal(auditEvents[0].action, "paused");
  assert.equal(auditEvents[0].result, "partial");
  assert.equal(JSON.stringify(auditEvents[0]).includes("data"), false);

  // Further destructive operations from the paused device are rejected.
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-4", "DELETE", deleteFor(4, created[3], key))).status, 423);
  // Reads and non-destructive writes still work.
  assert.equal((await request(port, "/sync/v1/objects/object-4", { method: "GET" })).status, 200);
  assert.equal((await request(port, "/sync/v1/objects", { method: "GET" })).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", createFor(6, key))).status, 201);
  // Object-3 was not deleted by the rejected operation.
  assert.equal((await request(port, "/sync/v1/objects/object-3", { method: "GET" })).status, 200);

  // Another device of the same user is not paused.
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-4", "DELETE", deleteFor(4, created[3], key, "device-b"))).status, 200);
});

test("issue 67 pause review: object-burst reason reports the per-object threshold", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-object-review-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"),
    burstGuard: createSyncBurstGuard({ maxDestructive: 100, maxPerObject: 1, windowMs: 600000, env: {} }),
  });
  const key = crypto.randomBytes(32);
  const original = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", original)).status, 201);
  let previous = original;
  for (const counter of [2, 3]) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1",
      versionId: `object-review-${counter}`, operationId: `object-review-op-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f1.txt", name: "f1.txt", size: 4 },
      plaintext: Buffer.from("private update"), fileKey: key,
    });
    const result = await jsonRequest(port, "/sync/v1/objects", "POST", update);
    assert.equal(result.status, counter === 2 ? 201 : 423);
    previous = update;
  }
  const response = await fetch(`http://127.0.0.1:${port}/sync/v1/devices/device-a/pause-review`);
  assert.equal(response.status, 200);
  const review = await response.json();
  assert.equal(review.reason, "object_burst");
  assert.equal(review.limit, 1, "review shows the per-object limit that actually tripped");
  assert.equal(review.evidenceAvailable, true);
  assert.equal(review.destructiveEvents, 2);
  assert.deepEqual(review.affectedObjects, [{ objectId: "object-1", count: 2 }]);
  for (const deviceId of [".", ".."]) {
    const specialDeviceResponse = await fetch(`http://127.0.0.1:${port}/sync/v1/devices/pause-review?deviceId=${encodeURIComponent(deviceId)}`);
    assert.equal(specialDeviceResponse.status, 200);
    assert.deepEqual(await specialDeviceResponse.json(), {
      protocolVersion: 2, deviceId, paused: false,
    });
  }
});

test("issue 67 P3: legacy object-burst pause review hides an unrecoverable threshold and preserves the pause", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-legacy-object-review-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port, route } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"),
    burstGuard: createSyncBurstGuard({ maxDestructive: 200, maxPerObject: 16, windowMs: 600000, env: {} }),
  });
  await route.store.transact((next) => {
    const user = route.store.user(next, "alice");
    user.pausedDevices ||= {};
    user.pausedDevices["d:device-a"] = {
      pausedAt: "2026-12-20T12:00:00.000Z", pauseNonce: "legacy-pause",
      reason: "object_burst", limit: 200, windowMs: 600000,
    };
  });

  const response = await fetch(`http://127.0.0.1:${port}/sync/v1/devices/device-a/pause-review`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "object_burst", limit: null, windowMs: 600000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  });
  assert.equal(route.store.isDevicePaused("alice", "device-a"), true,
    "pause review must not release the legacy pause");
});

test("issue 67 pause review keeps evidence after capacity pruning expires the live bucket", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-pause-evidence-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let clock = 1000;
  const burstGuard = createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 10, windowMs: 100, maxKeys: 1, env: {} });
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), { burstGuard, now: () => clock }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");

  let previous = created;
  for (const counter of [2, 3]) {
    clock = 999 + counter;
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1",
      versionId: `pause-evidence-${counter}`, operationId: `pause-evidence-op-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f1.txt", name: "f1.txt", size: 4 },
      plaintext: Buffer.from("private update"), fileKey: key,
    });
    assert.equal((await store.put("alice", update)).kind, counter === 2 ? "stored" : "paused");
    previous = update;
  }

  const beforePruning = store.pauseReview("alice", "device-a");
  assert.equal(beforePruning.destructiveEvents, 2);
  assert.deepEqual(beforePruning.affectedObjects, [{ objectId: "object-1", count: 2 }]);

  // A different device needs a new durable bucket, so capacity pressure prunes
  // device-a's expired live counters while its sticky pause remains active.
  const reopened = await new SyncObjectStore(path.join(dir, "objects.json"), { burstGuard, now: () => clock }).open();
  clock = 1103;
  assert.equal(reopened.state.users.alice.pausedDevices["d:device-a"].reviewSummary.destructiveEvents, 2);
  await reopened.transact((next) => reopened.recordDurableBurst(reopened.user(next, "alice"), "device-b", "object-2", clock));
  assert.equal(reopened.state.users.alice.burstCounters["d:device-a"], undefined);

  const afterPruning = reopened.pauseReview("alice", "device-a");
  assert.equal(afterPruning.paused, true);
  assert.equal(afterPruning.evidenceAvailable, true);
  assert.equal(afterPruning.destructiveEvents, 2);
  assert.equal(afterPruning.affectedObjectCount, 1);
  assert.deepEqual(afterPruning.affectedObjects, [{ objectId: "object-1", count: 2 }]);

  await reopened.resumeDevice("alice", "device-a");
  assert.equal(reopened.pauseReview("alice", "device-a").paused, false);
  assert.equal(reopened.state.users.alice.pausedDevices["d:device-a"], undefined);
});

test("issue 67 pause review stores only the bounded affected-object summary", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-bounded-pause-evidence-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let clock = 1000;
  const burstGuard = createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 10, windowMs: 100, maxKeys: 64, env: {} });
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), { burstGuard, now: () => clock }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");

  await store.transact((next) => {
    const user = store.user(next, "alice");
    for (let index = 1; index <= 40; index += 1) {
      store.recordDurableBurst(user, "device-a", `object-${index}`, 1001);
    }
  });
  clock = 1002;
  const update = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1",
    versionId: "bounded-pause-evidence", operationId: "bounded-pause-evidence-op",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: created.revision,
    metadata: { path: "f1.txt", name: "f1.txt", size: 4 },
    plaintext: Buffer.from("private update"), fileKey: key,
  });
  assert.equal((await store.put("alice", update)).kind, "paused");

  const summary = store.state.users.alice.pausedDevices["d:device-a"].reviewSummary;
  assert.equal(summary.affectedObjectCount, 40);
  assert.equal(summary.affectedObjects.length, 32);
  assert.equal(summary.truncated, true);
});

test("issue 67 route: recoverable ciphertext history is readable by its owner only", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-history-http-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const { port } = await startServer(t, { storagePath });
  const key = crypto.randomBytes(32);
  const first = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", first)).status, 201);
  const second = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-2", operationId: "update-history-2",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: first.revision,
    metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("new data"), fileKey: key,
  });
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", second)).status, 201);

  const ownerResponse = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-1/history`);
  assert.equal(ownerResponse.status, 200, "the authorized owner can enumerate retained versions");
  const ownerHistory = await ownerResponse.json();
  assert.deepEqual(ownerHistory.versions.map((record) => record.versionId), [first.versionId, second.versionId]);
  assert.equal(ownerHistory.versions[0].ciphertext, first.ciphertext);
  assert.equal(ownerHistory.versions[0].nonce, first.nonce);
  assert.equal(ownerHistory.versions[0].tag, first.tag);
  assert.equal(JSON.stringify(ownerHistory).includes("new data"), false, "plaintext never appears in the response");

  const deleted = protocol.createOperation({
    operation: "delete", objectId: "object-1", fileId: "file-1", versionId: "version-1-3", operationId: "delete-history-3",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 3, deviceId: "device-a" }, baseRevision: second.revision,
    metadata: { path: "f1.txt" }, fileKey: key,
  });
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleted)).status, 200);
  const afterDelete = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-1/history`);
  assert.equal(afterDelete.status, 200, "delete cannot hide the surviving recovery history");
  const deletedHistory = await afterDelete.json();
  assert.equal(deletedHistory.versions[0].versionId, first.versionId);
  assert.equal(deletedHistory.versions.at(-1).operation, "delete");
  assert.equal((await fetch(`http://127.0.0.1:${port}/sync/v1/objects/no-such-object/history`)).status, 404);

  const { port: otherPort } = await startServer(t, { storagePath, username: "bob" });
  assert.equal((await fetch(`http://127.0.0.1:${otherPort}/sync/v1/objects/object-1/history`)).status, 404);
  const { port: forbiddenPort } = await startServer(t, { storagePath, allowListFiles: false });
  assert.equal((await fetch(`http://127.0.0.1:${forbiddenPort}/sync/v1/objects/object-1/history`)).status, 403);
});

test("issue 67 route: historical restore-shaped updates emit a content-free audit event", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-restore-audit-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const auditEvents = [];
  const { port } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"), auditEvents, sessionVersion: 11,
  });
  const key = crypto.randomBytes(32);
  const original = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", original)).status, 201);
  const restored = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1",
    versionId: "restore-version-2", operationId: `histrestore-${crypto.randomUUID()}`,
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: original.revision,
    metadata: { path: "f1.txt", name: "f1.txt", size: 17 },
    plaintext: Buffer.from("recovered private bytes"), fileKey: key,
  });
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", restored)).status, 201);
  const event = auditEvents.find((entry) => entry.eventType === "sync.recovery.restore_operation");
  assert.ok(event, "a committed historical restore operation must be auditable");
  assert.equal(event.target.id, "device-a");
  assert.equal(event.actor.sessionVersion, 11,
    "the durable restore audit keeps the authenticated session epoch");
  assert.equal(event.details.sessionVersion, 11,
    "the durable restore audit stores the session epoch in integrity-protected details");
  assert.equal(event.action, "restore_operation");
  assert.equal(event.result, "success");
  assert.equal(event.details.objectId, "object-1");
  assert.equal(event.details.versionId, "restore-version-2");
  assert.equal(event.details.operationId, restored.operationId);
  assert.doesNotMatch(JSON.stringify(event), /recovered private bytes|f1\.txt|ciphertext|nonce|tag|fileKey/);
});

test("issue 67 route: expiry and restore audit intents survive a committed write and restart", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-recovery-audit-restart-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const auditEvents = [];
  let failNextAudit = true;
  const auditLogImpl = (eventType, actor, target, action, result, details, options) => {
    if (failNextAudit) {
      failNextAudit = false;
      return false;
    }
    auditEvents.push({ eventType, actor, target, action, result, details, ...options });
    return options?.id;
  };
  let now = 10000;
  const firstRun = await startServer(t, {
    storagePath,
    auditEvents,
    auditLogImpl,
    burstGuard: createSyncBurstGuard({ maxDestructive: 100, maxPerObject: 100, env: {} }),
  });
  firstRun.route.store.now = () => now;
  firstRun.route.store.retentionMs = 1000;
  const key = crypto.randomBytes(32);
  let previous = createFor(9, key);
  assert.equal((await jsonRequest(firstRun.port, "/sync/v1/objects", "POST", previous)).status, 201);
  for (let counter = 2; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-9", fileId: "file-9",
      versionId: `version-9-${counter}`, operationId: `crash-recovery-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f9.txt", name: "f9.txt", size: 4 },
      plaintext: Buffer.from("private expired bytes"), fileKey: key,
    });
    assert.equal((await jsonRequest(firstRun.port, "/sync/v1/objects", "POST", update)).status, 201);
    previous = update;
  }

  now = 12000;
  const restored = protocol.createOperation({
    operation: "update", objectId: "object-9", fileId: "file-9",
    versionId: "version-9-33", operationId: "histrestore-crash-recovery",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 33, deviceId: "device-a" }, baseRevision: previous.revision,
    metadata: { path: "f9.txt", name: "f9.txt", size: 4 },
    plaintext: Buffer.from("current private bytes"), fileKey: key,
  });
  const committedButUnaudited = await jsonRequest(firstRun.port, "/sync/v1/objects", "POST", restored);
  assert.equal(committedButUnaudited.status, 503, "the committed write reports that its durable audit intent is still pending");
  assert.equal(firstRun.route.store.history("alice", "object-9").length, 32,
    "the object mutation and replay marker commit with the audit intents");
  assert.equal(auditEvents.length, 0);
  await firstRun.close();

  const restarted = await startServer(t, { storagePath, auditEvents, auditLogImpl });
  await restarted.route.recoveryAuditReady;
  assert.deepEqual(auditEvents.map((entry) => entry.eventType).sort(), [
    "sync.recovery.expired", "sync.recovery.restore_operation",
  ]);
  const retry = await jsonRequest(restarted.port, "/sync/v1/objects", "POST", restored);
  assert.equal(retry.status, 409, "replay stays rejected after restart");
  assert.equal(auditEvents.length, 2, "replay does not duplicate either recovered audit event");
  assert.equal(new Set(auditEvents.map((entry) => entry.id)).size, 2,
    "each durably queued audit intent retains a stable sink identity");
});

test("issue 67 route: oversized history rejects unpaginated reads with 413 and paginates safely with cursor", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-history-page-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const key = crypto.randomBytes(32);
  const bigPlaintext = Buffer.alloc(6 * 1024 * 1024, "A");
  const versions = [1, 2, 3].map((n) => protocol.createOperation({
    operation: n === 1 ? "create" : "update",
    objectId: "object-big",
    fileId: "file-big",
    versionId: n === 2 ? "ver-1" : `ver-${n}`,
    operationId: `op-${n}`,
    deviceId: "device-a",
    keyEpoch: "epoch-1",
    compartmentId: "private",
    revision: { counter: n, deviceId: "device-a" },
    ...(n > 1 ? { baseRevision: { counter: n - 1, deviceId: "device-a" } } : {}),
    metadata: { path: "big.bin", name: "big.bin", size: bigPlaintext.length },
    plaintext: bigPlaintext,
    fileKey: key,
  }));
  // Legacy stores can contain repeated versionIds. The opaque cursor must
  // identify the exact position rather than findIndex()'s first match.
  await fsp.writeFile(storagePath, JSON.stringify({
    version: 1,
    users: { alice: { objects: { "object-big": versions[2] }, versions: { "object-big": versions } } },
  }), "utf8");
  const { port, route } = await startServer(t, { storagePath });
  let snapshotReads = 0;
  const readSnapshot = route.store.readSnapshot.bind(route.store);
  route.store.readSnapshot = () => { snapshotReads += 1; return readSnapshot(); };

  const unpaginated = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history`);
  assert.equal(unpaginated.status, 413);
  assert.equal((await unpaginated.json()).code, "SYNC_HISTORY_TOO_LARGE");
  snapshotReads = 0;

  const page1Res = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history?limit=1`);
  assert.equal(page1Res.status, 200);
  const page1 = await page1Res.json();
  assert.deepEqual(page1.versions.map((v) => v.versionId), ["ver-1"]);
  assert.equal(typeof page1.nextCursor, "string");
  const page1Cursor = JSON.parse(Buffer.from(page1.nextCursor, "base64url").toString("utf8"));
  assert.equal(page1Cursor.version, 3);
  assert.equal(page1Cursor.after, "ver-1");
  assert.equal(page1Cursor.index, 0);
  assert.match(page1Cursor.snapshot, /^[a-f0-9]{32}$/);
  const historyCacheEntry = route.store.historySnapshotCache.get("alice\0object-big");
  assert.ok(historyCacheEntry, "the first page caches its snapshot digest");

  const page2Res = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history?limit=5&cursor=${encodeURIComponent(page1.nextCursor)}`);
  assert.equal(page2Res.status, 200);
  const page2 = await page2Res.json();
  // Each 6 MiB plaintext expands to ~8 MiB base64 JSON, so the 16 MiB cap admits one entry despite limit=5.
  assert.deepEqual(page2.versions.map((v) => v.versionId), ["ver-1"]);
  assert.equal(typeof page2.nextCursor, "string");

  const page3Res = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history?cursor=${encodeURIComponent(page2.nextCursor)}`);
  assert.equal(page3Res.status, 200);
  const page3 = await page3Res.json();
  assert.deepEqual(page3.versions.map((v) => v.versionId), ["ver-3"]);
  assert.equal(page3.nextCursor, null);
  assert.equal(snapshotReads, 1, "the history snapshot is read/hashed once, not once per page");
  assert.equal(route.store.historySnapshotCache.get("alice\0object-big"), historyCacheEntry,
    "subsequent pages reuse the same bounded digest cache entry");

  assert.equal((await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history?limit=0`)).status, 400);
  assert.equal((await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-big/history?cursor=bad`)).status, 400);

  assert.deepEqual(page1.versionRetention, [{
    nominalExpiresAt: null,
    retentionExpired: false,
    retainedByPausedDevice: false,
  }]);
  assert.equal(page2.versionRetention.length, page2.versions.length);
  assert.equal(page3.versionRetention.length, page3.versions.length);
});

test("issue 67 history route: reports when the protected window ends without implying deletion", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-expiry-metadata-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json") });
  let now = 10000;
  route.store.now = () => now;
  route.store.retentionMs = 1000;
  const key = crypto.randomBytes(32);
  const created = createFor(8, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", created)).status, 201);
  const shortened = await jsonRequest(port, "/sync/v1/objects", "POST",
    { ...created, retentionMs: 1, nominalExpiresAt: 1 });
  assert.equal(shortened.status, 400, "client-supplied retention values are outside the signed operation schema");
  assert.deepEqual(route.store.history("alice", "object-8").map((entry) => entry.versionId), [created.versionId],
    "a rejected client retention claim cannot change protected history");

  now = 12000;
  const response = await fetch(`http://127.0.0.1:${port}/sync/v1/objects/object-8/history`);
  assert.equal(response.status, 200);
  const history = await response.json();
  assert.equal(history.versions.length, 1, "the nominal time does not promise server-side deletion");
  assert.ok(Array.isArray(history.versionRetention), "the route provides per-version retention metadata");
  assert.equal(history.versions[0].ciphertext, created.ciphertext, "the existing response boundary remains intact");
  assert.deepEqual(history.versionRetention, [{
    nominalExpiresAt: 11000,
    retentionExpired: true,
    retainedByPausedDevice: false,
  }]);
  assert.equal(history.versions[0].retention, undefined, "metadata stays outside attested version records");
  assert.deepEqual(Object.keys(history.versionRetention[0]).sort(), ["nominalExpiresAt", "retainedByPausedDevice", "retentionExpired"]);
  assert.equal(typeof history.versionRetention[0].nominalExpiresAt, "number");
  assert.equal(typeof history.versionRetention[0].retainedByPausedDevice, "boolean");
});

test("issue 67 route: service pruning of expired history emits a content-free audit event", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-expiry-audit-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const auditEvents = [];
  const { port, route } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"), auditEvents,
    burstGuard: createSyncBurstGuard({ maxDestructive: 100, maxPerObject: 100, windowMs: 600000, env: {} }),
  });
  let now = 10000;
  route.store.now = () => now;
  route.store.retentionMs = 1000;
  const key = crypto.randomBytes(32);
  let previous = createFor(9, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", previous)).status, 201);
  for (let counter = 2; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-9", fileId: "file-9",
      versionId: `version-9-${counter}`, operationId: `expiry-audit-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f9.txt", name: "f9.txt", size: 4 },
      plaintext: Buffer.from("private expired bytes"), fileKey: key,
    });
    assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", update)).status, 201);
    previous = update;
  }
  now = 12000;
  const next = protocol.createOperation({
    operation: "update", objectId: "object-9", fileId: "file-9",
    versionId: "version-9-33", operationId: "expiry-audit-33",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 33, deviceId: "device-a" }, baseRevision: previous.revision,
    metadata: { path: "f9.txt", name: "f9.txt", size: 4 },
    plaintext: Buffer.from("current private bytes"), fileKey: key,
  });
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", next)).status, 201);
  const event = auditEvents.find((entry) => entry.eventType === "sync.recovery.expired");
  assert.ok(event, "service pruning must be visible in the audit log");
  assert.equal(event.details.objectId, "object-9");
  assert.equal(event.details.versionCount, 1);
  assert.doesNotMatch(JSON.stringify(event), /f9\.txt|private expired bytes|current private bytes|ciphertext|nonce|tag|fileKey/);
  const history = route.store.history("alice", "object-9");
  assert.equal(history.length, 32);
  assert.equal(history[0].versionId, "version-9-2");
  assert.ok(history.some((entry) => entry.versionId === "version-9-32"),
    "the latest expired checkpoint across the full history remains available");
  assert.equal(history.at(-1).versionId, "version-9-33");
});

test("issue 67 history route: preserves paused-device retention and rejects over-cap writes", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-paused-expiry-metadata-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const burstGuard = createSyncBurstGuard({ maxDestructive: 31, maxPerObject: 31, windowMs: 600000, env: {} });
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard });
  let now = 10000;
  route.store.now = () => now;
  route.store.retentionMs = 1000;
  const key = crypto.randomBytes(32);

  const first = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", first)).status, 201);
  let previous = first;
  for (let counter = 2; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`,
      operationId: `expiry-update-${counter}`, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("updated"), fileKey: key,
    });
    assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", update)).status, 201);
    previous = update;
  }

  const pauseTrigger = createFor(2, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", pauseTrigger)).status, 201);
  now = 13000;
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, pauseTrigger, key))).status, 423);

  now = 13001;
  const otherDeviceUpdate = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-33",
    operationId: "expiry-update-device-b", deviceId: "device-b", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 33, deviceId: "device-b" }, baseRevision: previous.revision,
    metadata: { path: "f1.txt", name: "f1.txt", size: 7 }, plaintext: Buffer.from("updated"), fileKey: key,
  });
  const rejected = await jsonRequest(port, "/sync/v1/objects", "POST", otherDeviceUpdate);
  assert.equal(rejected.status, 507);
  assert.equal(rejected.body.code, "SYNC_RECOVERY_CAPACITY");

  const response = await fetch("http://127.0.0.1:" + port + "/sync/v1/objects/object-1/history");
  assert.equal(response.status, 200);
  const history = await response.json();
  assert.equal(history.versions.length, 32, "paused-device protection must not exceed the history cap");
  assert.ok(Array.isArray(history.versionRetention), "the route provides per-version retention metadata");
  assert.equal(history.versions[0].versionId, first.versionId);
  assert.deepEqual(history.versionRetention[0], {
    nominalExpiresAt: 11000,
    retentionExpired: true,
    retainedByPausedDevice: true,
  });
  assert.deepEqual(Object.keys(history.versionRetention[0]).sort(), ["nominalExpiresAt", "retainedByPausedDevice", "retentionExpired"]);
  assert.deepEqual(history.versionRetention.at(-1), {
    nominalExpiresAt: 11000,
    retentionExpired: true,
    retainedByPausedDevice: true,
  });
});

test("issue 67 route: a pending destructive count survives restart and pauses before a later delete", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-burst-restart-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const key = crypto.randomBytes(32);
  const first = createFor(301, key);
  const second = createFor(302, key);
  const guard = () => createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} });

  const opened = await startServer(t, { storagePath, burstGuard: guard() });
  assert.equal((await jsonRequest(opened.port, "/sync/v1/objects", "POST", first)).status, 201);
  assert.equal((await jsonRequest(opened.port, "/sync/v1/objects", "POST", second)).status, 201);
  assert.equal((await jsonRequest(opened.port, "/sync/v1/objects/object-301", "DELETE", deleteFor(301, first, key))).status, 200);
  assert.equal(opened.route.store.isDevicePaused("alice", "device-a"), false,
    "one in-window delete is still below the configured limit");
  const firstHistoryBeforeRestart = (await request(opened.port, "/sync/v1/objects/object-301/history", { method: "GET" }))
    .body.versions.map((record) => record.versionId);
  assert.deepEqual(firstHistoryBeforeRestart, ["version-301-1", "version-301-2"]);

  await opened.close();
  const restarted = await startServer(t, { storagePath, burstGuard: guard() });
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), false,
    "restart does not turn the pending count into an existing pause");
  assert.equal((await jsonRequest(restarted.port, "/sync/v1/objects/object-302", "DELETE", deleteFor(302, second, key))).status, 423,
    "the second delete must trip the persisted per-device limit");
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), true);
  const refusedObject = await request(restarted.port, "/sync/v1/objects/object-302", { method: "GET" });
  assert.equal(refusedObject.status, 200, "the refused delete leaves the object live");
  assert.equal(refusedObject.body.tombstone, false, "the refused delete does not tombstone the object");
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-301/history", { method: "GET" }))
    .body.versions.map((record) => record.versionId), firstHistoryBeforeRestart,
  "the earlier recoverable history remains unchanged");
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-302/history", { method: "GET" }))
    .body.versions.map((record) => record.versionId), ["version-302-1"],
  "the refused delete does not add a tombstone to the second object's history");
});

test("issue 67 route: pause survives restart and resume lifts it without touching data", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-resume-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2, 3].map((index) => createFor(index, key));
  let preservedState;
  {
    const { port } = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
    for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
    const objectBeforePause = await request(port, "/sync/v1/objects/object-2", { method: "GET" });
    assert.equal(objectBeforePause.status, 200);
    assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
    assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);
    const historyBeforeRestart = await request(port, "/sync/v1/objects/object-1/history", { method: "GET" });
    assert.equal(historyBeforeRestart.status, 200);
    preservedState = { object: objectBeforePause.body, versions: historyBeforeRestart.body.versions };
  }
  // Restart with a fresh in-memory guard: the persisted pause must still block.
  const restarted = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 100, windowMs: 600000, env: {} }), auditEvents });
  assert.equal((await jsonRequest(restarted.port, "/sync/v1/objects/object-3", "DELETE", deleteFor(3, created[2], key))).status, 423);
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-2", { method: "GET" })).body, preservedState.object,
    "the pause and restart leave the refused object unchanged");
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-1/history", { method: "GET" })).body.versions, preservedState.versions,
    "the recoverable history remains unchanged across the pause and restart");

  // Resume needs re-authentication and leaves current data untouched.
  const resumed = await resumeRequest(restarted.port);
  assert.equal(resumed.status, 200);
  assert.equal(resumed.body.paused, false);
  assert.equal(resumed.body.wasPaused, true);
  const resumedAudit = auditEvents.find((event) => event.eventType === "sync.device.resumed");
  assert.ok(resumedAudit);
  assert.equal(resumedAudit.actor.username, "alice");
  assert.equal(resumedAudit.actor.role, "user");
  assert.equal(resumedAudit.target.type, "sync_device");
  assert.equal(resumedAudit.target.id, "device-a");
  assert.equal(resumedAudit.action, "resumed");
  assert.equal(resumedAudit.result, "success");
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-2", { method: "GET" })).body, preservedState.object,
    "resume changes pause state without changing the refused object's data");
  assert.deepEqual((await request(restarted.port, "/sync/v1/objects/object-1/history", { method: "GET" })).body.versions, preservedState.versions,
    "resume leaves the recoverable history unchanged");
  // Resume is idempotent.
  assert.equal((await resumeRequest(restarted.port)).body.wasPaused, false);
  // After resume the device can perform destructive operations again.
  assert.equal((await jsonRequest(restarted.port, "/sync/v1/objects/object-3", "DELETE", deleteFor(3, created[2], key))).status, 200);
});

test("issue 67 resume: re-authentication is required and the paused device cannot resume itself", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-reauth-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2].map((index) => createFor(index, key));
  const { port } = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);

  // Missing password is a client error and does not change the pause.
  assert.equal((await resumeRequest(port, {})).status, 400);
  assert.equal(auditEvents.filter((event) => event.details?.reason === "missing_password").length, 1);
  // Wrong password is rejected.
  const wrong = await resumeRequest(port, { password: "not-the-password" });
  assert.equal(wrong.status, 401);
  const failedReauthAudit = auditEvents.find((event) => event.eventType === "sync.device.resume.failed");
  assert.ok(failedReauthAudit);
  assert.equal(failedReauthAudit.actor.username, "alice");
  assert.equal(failedReauthAudit.actor.role, "user");
  assert.equal(failedReauthAudit.target.type, "sync_device");
  assert.equal(failedReauthAudit.target.id, "device-a");
  assert.equal(failedReauthAudit.action, "resume");
  assert.equal(failedReauthAudit.result, "failure");
  // The paused device cannot resume itself, even with the correct password.
  const self = await resumeRequest(port, { password: PASSWORD, deviceId: "device-a" });
  assert.equal(self.status, 403);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);
  // Correct password from another context (a different device identifies itself) succeeds.
  const other = await resumeRequest(port, { password: PASSWORD, deviceId: "device-b" });
  assert.equal(other.status, 200);
  assert.equal(other.body.wasPaused, true);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 200);
  assert.ok(auditEvents.some((event) => event.eventType === "sync.device.resume.failed"));
});

test("issue 67 resume: five wrong passwords in 15 minutes lock resume for the user", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-limit-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const auditEvents = [];
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ env: {} }), auditEvents });
  for (let i = 0; i < 5; i += 1) assert.equal((await resumeRequest(port, { password: "wrong" })).status, 401);
  const limited = await resumeRequest(port, { password: PASSWORD });
  assert.equal(limited.status, 429);
  assert.equal((await resumeRequest(port, { password: PASSWORD })).status, 429);
  const lockouts = auditEvents.filter((event) => event.details?.reason === "rate_limited");
  assert.equal(lockouts.length, 1, "the lockout is audited once per window");
  assert.equal(lockouts[0].eventType, "sync.device.resume.failed");
  assert.equal(lockouts[0].result, "failure");

  assert.equal(JSON.stringify(auditEvents).includes(PASSWORD), false);
});

test("issue 67 resume: parallel wrong passwords start at most five password checks", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-race-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let checks = 0;
  const countingBcrypt = { compare: async (...args) => { checks += 1; return bcrypt.compare(...args); } };
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ env: {} }), bcryptImpl: countingBcrypt });
  const responses = await Promise.all(Array.from({ length: 20 }, () => resumeRequest(port, { password: "wrong" })));
  const statuses = responses.map((response) => response.status);
  assert.equal(statuses.filter((status) => status === 401).length, 5);
  assert.equal(statuses.filter((status) => status === 429).length, 15);
  assert.equal(checks, 5);
  // The lockout also holds for the correct password after the burst.
  assert.equal((await resumeRequest(port, { password: PASSWORD })).status, 429);
});

test("issue 67 guard: repeated overwrites of one object trip the per-object limit before the device total", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 200, maxPerObject: 16, windowMs: 600000, env: {} });
  let last = null;
  for (let i = 0; i < 16; i += 1) last = guard.recordDestructive("alice", "dev", "object-1", i);
  assert.equal(last.objectExceeded, false);
  last = guard.recordDestructive("alice", "dev", "object-1", 16);
  assert.equal(last.exceeded, true);
  assert.equal(last.objectExceeded, true);
  assert.equal(last.deviceExceeded, false);
});

test("issue 67 guard: reset clears per-object counters for that device only", () => {
  const guard = createSyncBurstGuard({ maxDestructive: 200, maxPerObject: 2, windowMs: 600000, env: {} });
  for (let i = 0; i < 3; i += 1) guard.recordDestructive("alice", "dev-a", "object-1", i);
  for (let i = 0; i < 2; i += 1) guard.recordDestructive("alice", "dev-b", "object-1", i);
  guard.reset("alice", "dev-a");
  assert.equal(guard.recordDestructive("alice", "dev-a", "object-1", 10).objectExceeded, false);
  assert.equal(guard.recordDestructive("alice", "dev-b", "object-1", 10).objectExceeded, true);
});

test("issue 67 route: after a per-object pause and password resume the next overwrite of that object succeeds", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-object-resume-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ env: {} }) });
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", created)).status, 201);
  let previous = created;
  const update = (counter) => protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-${counter}`,
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-a" },
    baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`v${counter}`), fileKey: key,
  });
  for (let counter = 2; counter <= 17; counter += 1) {
    const operation = update(counter);
    assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
    previous = operation;
  }
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", update(18))).status, 423);
  assert.equal((await resumeRequest(port)).status, 200);
  // The next normal overwrite of the same object is not refused by the pre-resume per-object counter.
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", update(18))).status, 201);
});

test("issue 67 store: in-window history is retained and overflow waits for safe pruning", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-anchor-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let clock = 1700000000000;
  const retentionMs = 24 * 60 * 60 * 1000;
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), {
    burstGuard: createSyncBurstGuard({ maxDestructive: 100000, maxPerObject: 100000, env: {} }),
    retentionMs,
    now: () => clock,
  }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");
  let previous = created;
  for (let counter = 2; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-a" },
      baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`v${counter}`), fileKey: key,
    });
    assert.equal((await store.put("alice", update)).kind, "stored");
    previous = update;
  }
  const overflow = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-33", operationId: "update-33",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 33, deviceId: "device-a" },
    baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("v33"), fileKey: key,
  });
  assert.equal((await store.put("alice", overflow)).kind, "retention_capacity");
  const history = store.history("alice", "object-1");
  assert.equal(history.length, 32);
  assert.equal(history[0].versionId, created.versionId);
  assert.equal(history[history.length - 1].versionId, previous.versionId);
  assert.equal(store.list("alice", "object-1")[0].versionId, previous.versionId);

  clock += retentionMs + 2;
  assert.equal((await store.put("alice", overflow)).kind, "stored");
  assert.equal(store.history("alice", "object-1").length, 32);
  assert.equal(store.history("alice", "object-1")[0].versionId, "version-1-2");
  assert.ok(store.history("alice", "object-1").some((entry) => entry.versionId === "version-1-32"),
    "the latest expired checkpoint is retained inside the newest 32 entries");
  assert.equal(store.history("alice", "object-1").at(-1).versionId, overflow.versionId);
});

test("issue 67 route: returns recoverable capacity without replacing current data", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-retention-http-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port, route } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"),
    burstGuard: createSyncBurstGuard({ maxDestructive: 1000, maxPerObject: 1000, env: {} }),
  });
  let clock = 1700000000000;
  const retentionMs = 24 * 60 * 60 * 1000;
  route.store.retentionMs = retentionMs;
  route.store.now = () => clock;
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", created)).status, 201);
  let previous = created;
  for (let counter = 2; counter <= 32; counter += 1) {
    clock += 1000;
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-" + counter,
      operationId: "http-update-" + counter, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("v" + counter), fileKey: key,
    });
    assert.equal((await route.store.put("alice", update)).kind, "stored");
    previous = update;
  }
  const overflow = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-33",
    operationId: "http-update-33", deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 33, deviceId: "device-a" }, baseRevision: previous.revision,
    metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("v33"), fileKey: key,
  });

  clock += 1000;
  const rejected = await jsonRequest(port, "/sync/v1/objects", "POST", overflow);
  assert.equal(rejected.status, 507);
  assert.equal(rejected.body.code, "SYNC_RECOVERY_CAPACITY");
  const current = await request(port, "/sync/v1/objects/object-1", { method: "GET" });
  assert.equal(current.body.versionId, previous.versionId);
  const history = await request(port, "/sync/v1/objects/object-1/history", { method: "GET" });
  assert.equal(history.body.versions.length, 32);
  assert.equal(history.body.versions[0].versionId, created.versionId);

  clock += retentionMs + 2;
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", overflow)).status, 201,
    "the same operation proceeds after the configured retention window expires");
  assert.equal(route.store.list("alice", "object-1")[0].versionId, overflow.versionId);
  assert.ok(route.store.history("alice", "object-1").length <= 32);
});

test("issue 67 route: rapid overwrites of one object pause the device before the pre-attack version is pruned", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-object-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ env: {} }) });
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", created)).status, 201);
  let previous = created;
  const statuses = [];
  for (let counter = 2; counter <= 101; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-a" },
      baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`v${counter}`), fileKey: key,
    });
    const response = await jsonRequest(port, "/sync/v1/objects", "POST", update);
    statuses.push(response.status);
    if (response.status === 201) previous = update;
  }
  // 16 overwrites are accepted; the 17th trips the per-object pause and every later attempt is refused.
  assert.equal(statuses.filter((status) => status === 201).length, 16);
  assert.equal(statuses[16], 423);
  assert.ok(statuses.slice(16).every((status) => status === 423));
  // The pre-attack version is still retained with its ciphertext and crypto metadata; history stays within cap + 1.
  const history = route.store.history("alice", "object-1");
  assert.ok(history.length <= 33);
  assert.equal(history[0].versionId, created.versionId);
  assert.equal(history[0].ciphertext, created.ciphertext);
  assert.equal(history[0].nonce, created.nonce);
  assert.equal(history[0].tag, created.tag);
});

test("issue 67 store: the newest expired checkpoint survives safe pruning", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-checkpoint-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let clock = 1700000000000;
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), {
    burstGuard: createSyncBurstGuard({ maxDestructive: 100000, maxPerObject: 100000, env: {} }),
    retentionMs: 24 * 60 * 60 * 1000,
    now: () => clock,
  }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");
  clock += 25 * 60 * 60 * 1000;
  let previous = created;
  for (let counter = 2; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-a" },
      baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`v${counter}`), fileKey: key,
    });
    assert.equal((await store.put("alice", update)).kind, "stored");
    previous = update;
  }
  const overflow = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-33", operationId: "update-33",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 33, deviceId: "device-a" },
    baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("v33"), fileKey: key,
  });
  assert.equal((await store.put("alice", overflow)).kind, "retention_capacity",
    "the expired checkpoint and all 31 in-window versions must remain recoverable");

  clock += 24 * 60 * 60 * 1000 + 2;
  assert.equal((await store.put("alice", overflow)).kind, "stored",
    "expired unpaused history can be pruned to make room");
  const history = store.history("alice", "object-1");
  assert.equal(history.length, 32);
  assert.equal(history[0].versionId, "version-1-2");
  assert.ok(history.some((entry) => entry.versionId === "version-1-32"),
    "the latest expired checkpoint across the full history remains available");
  assert.equal(history[history.length - 1].versionId, overflow.versionId);
});

test("issue 67 store: paused-device versions return to ordinary pruning after resume", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-paused-prune-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  let clock = 1700000000000;
  const retentionMs = 24 * 60 * 60 * 1000;
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), {
    burstGuard: createSyncBurstGuard({ maxDestructive: 100000, maxPerObject: 100000, env: {} }),
    retentionMs,
    now: () => clock,
  }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");
  let previous = created;
  for (let counter = 2; counter <= 3; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-a" },
      baseRevision: previous.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`v${counter}`), fileKey: key,
    });
    assert.equal((await store.put("alice", update)).kind, "stored");
    previous = update;
  }
  // Pause device-a directly (the same persisted pause record the guard writes).
  await store.transact((next) => {
    const user = store.user(next, "alice");
    user.pausedDevices = { "d:device-a": { pausedAt: new Date().toISOString(), reason: "test", limit: 1, windowMs: 1 } };
  });
  // Expired versions from the paused device remain protected; they may force
  // capacity rejection until resume removes the pause exception.
  clock += retentionMs + 1;
  let prior = previous;
  for (let counter = 4; counter <= 32; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1", versionId: `version-1-${counter}`, operationId: `update-b-${counter}`,
      deviceId: "device-b", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter, deviceId: "device-b" },
      baseRevision: prior.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from(`b${counter}`), fileKey: key,
    });
    assert.equal((await store.put("alice", update)).kind, "stored");
    prior = update;
  }
  const pausedHistory = store.history("alice", "object-1");
  const versionIds = pausedHistory.map((entry) => entry.versionId);
  assert.ok(versionIds.includes("version-1-1"));
  assert.ok(versionIds.includes("version-1-2"));
  assert.ok(versionIds.includes("version-1-3"));
  const overflow = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-33", operationId: "update-b-33",
    deviceId: "device-b", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 33, deviceId: "device-b" },
    baseRevision: prior.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("b33"), fileKey: key,
  });
  assert.equal((await store.put("alice", overflow)).kind, "retention_capacity");
  assert.deepEqual(store.history("alice", "object-1").map((entry) => entry.versionId), versionIds,
    "capacity rejection must preserve paused-device history and current data");

  assert.deepEqual(await store.resumeDevice("alice", "device-a"), { wasPaused: true });
  assert.equal(store.history("alice", "object-1").length, pausedHistory.length,
    "resume alone keeps every recoverable version intact");
  assert.ok(store.historyWithRetention("alice", "object-1").versionRetention.every((entry) => !entry.retainedByPausedDevice),
    "resumed-device versions no longer use the pause exception");

  assert.equal((await store.put("alice", overflow)).kind, "stored");
  const resumedHistory = store.history("alice", "object-1").map((entry) => entry.versionId);
  assert.equal(resumedHistory.length, 32);
  assert.ok(resumedHistory.includes("version-1-2"), "the recent window remains at full capacity after pruning");
  assert.ok(!resumedHistory.includes("version-1-1"), "ordinary pruning can remove an expired version after resume");
  assert.ok(resumedHistory.includes("version-1-3"), "the latest expired checkpoint remains recoverable");
  assert.equal(resumedHistory.at(-1), "version-1-33");
});

test("issue 67 resume 2FA: password alone is refused, a wrong TOTP is refused, the correct TOTP resumes", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-2fa-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(port, key, 1, 2);
  assert.equal((await resumeRequest(port)).status, 401);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: "000000" })).status, 401);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: codeAt(account.secret, 10) })).status, 401);
  const ok = await resumeRequest(port, { password: PASSWORD, code: codeAt(account.secret) });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.wasPaused, true);
  // The accepted TOTP step is persisted for replay protection.
  assert.equal(typeof route.accountState.users[0].totpLastUsedStep, "number");
});

test("issue 67 resume 2FA: the same TOTP code cannot be replayed to resume again", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-2fa-replay-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(port, key, 1, 2);
  const code = codeAt(account.secret);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code })).status, 200);
  await pauseDeviceA(port, key, 3, 4);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code })).status, 401);
});

test("issue 67 resume 2FA: a recovery code works once", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-2fa-recovery-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(port, key, 1, 2);
  const recovery = account.recoveryCodes[0];
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: recovery })).status, 200);
  // Persisted removal: exactly one recovery hash remains.
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 1);
  await pauseDeviceA(port, key, 3, 4);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: recovery })).status, 401);
});

test("issue 65 resume: indeterminate sync persistence rejects re-auth before spending a recovery code", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-indeterminate-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const storagePath = path.join(dir, "objects.json");
  const { port, route } = await startServer(t, {
    storagePath, accountUsers: account.users,
  });
  const recovery = account.recoveryCodes[0];
  route.store.commitIndeterminate = true;

  const missingPassword = await resumeRequest(port, {});
  assert.equal(missingPassword.status, 503);
  assert.equal(missingPassword.body.code, "SYNC_COMMIT_INDETERMINATE");
  const rejected = await resumeRequest(port, { password: PASSWORD, code: recovery });
  assert.equal(rejected.status, 503);
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 2);

  // A newly opened store reads the persisted JSON rather than bypassing the quarantine flag.
  const reopened = await startServer(t, { storagePath, accountUsers: route.accountState.users });
  assert.equal((await resumeRequest(reopened.port, { password: PASSWORD, code: recovery })).status, 200);
  assert.equal(reopened.route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 65 resume: an already locked sync store cannot consume a recovery code", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-locked-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"), accountUsers: account.users,
  });
  const recovery = account.recoveryCodes[0];
  const originalTransact = route.store.transact.bind(route.store);
  route.store.transact = async () => {
    throw Object.assign(new Error("storage busy"), { code: "EACCES" });
  };
  const locked = await resumeRequest(port, { password: PASSWORD, code: recovery });
  assert.equal(locked.status, 503);
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 2,
    "no recovery factor may be spent when the sync storage cannot persist");
  route.store.transact = originalTransact;
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: recovery })).status, 200,
    "the same code works after storage becomes writable");
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 65 resume: post-consumption sync failure leaves durable same-factor resume grant across restart", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-journal-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(opened.port, key, 210, 211);
  const recovery = account.recoveryCodes[0];
  const originalTransact = opened.route.store.transact.bind(opened.route.store);
  let writes = 0;
  opened.route.store.transact = async (mutator) => {
    writes += 1;
    if (writes === 3) throw Object.assign(new Error("storage blocked after factor commit"), { code: "EACCES" });
    return originalTransact(mutator);
  };
  const failed = await resumeRequest(opened.port, { password: PASSWORD, code: recovery });
  assert.equal(failed.status, 503);
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 1);
  assert.equal(opened.route.store.isDevicePaused("alice", "device-a"), true);
  const persisted = JSON.parse(await fsp.readFile(storagePath, "utf8"));
  assert.equal(JSON.stringify(persisted).includes(recovery), false, "never persist a raw recovery code");
  opened.route.store.transact = originalTransact;
  const restarted = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: opened.route.accountState.users });
  const recovered = await resumeRequest(restarted.port, { password: PASSWORD, code: recovery });
  assert.equal(recovered.status, 200, "a verified-but-consumed factor must retain a restart-safe finish path");
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), false);
  await pauseDeviceA(restarted.port, key, 212, 213);
  assert.equal((await resumeRequest(restarted.port, { password: PASSWORD, code: recovery })).status, 401,
    "completed grant cannot reactivate a subsequent pause");
});

test("issue 65 resume: failure persisting staged authorization cannot spend the recovery code", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-stage-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), accountUsers: account.users });
  const originalTransact = route.store.transact.bind(route.store);
  let writes = 0;
  route.store.transact = async (mutator) => {
    writes += 1;
    if (writes === 2) throw Object.assign(new Error("sync store rejected staging"), { code: "EACCES" });
    return originalTransact(mutator);
  };
  const code = account.recoveryCodes[0];
  assert.equal((await resumeRequest(port, { password: PASSWORD, code })).status, 503);
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 2);
  route.store.transact = originalTransact;
  assert.equal((await resumeRequest(port, { password: PASSWORD, code })).status, 200);
});

test("issue 65 resume: a forged on-disk pending replay proof cannot finish a paused device", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-tamper-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath, accountUsers: account.users, burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }) });
  await pauseDeviceA(opened.port, crypto.randomBytes(32), 220, 221);
  const code = account.recoveryCodes[0];
  const originalTransact = opened.route.store.transact.bind(opened.route.store);
  let writes = 0;
  opened.route.store.transact = async (mutator) => {
    if (++writes === 3) throw Object.assign(new Error("no final write"), { code: "EACCES" });
    return originalTransact(mutator);
  };
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code })).status, 503);
  const tampered = JSON.parse(await fsp.readFile(storagePath, "utf8"));
  tampered.users.alice.resumeIntent.proof.hash = account.users[0].totpRecoveryHashes[1];
  await fsp.writeFile(storagePath, JSON.stringify(tampered));
  const restarted = await startServer(t, { storagePath, accountUsers: opened.route.accountState.users });
  assert.equal((await resumeRequest(restarted.port, { password: PASSWORD, code })).status, 401);
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), true,
    "forged grant cannot lift the durable paused-device fence");
});

test("issue 65 resume: administrative revocation while durable staging waits cannot be overwritten by stale account snapshot", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-revoked-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath: path.join(dir, "objects.json"), accountUsers: account.users });
  const realStage = opened.route.store.stageResume.bind(opened.route.store);
  let release;
  const staged = new Promise((resolve) => { release = resolve; });
  let stagedReady;
  const staging = new Promise((resolve) => { stagedReady = resolve; });
  opened.route.store.stageResume = async (username, intent) => {
    await realStage(username, intent);
    stagedReady();
    await staged;
  };
  const code = account.recoveryCodes[0];
  const resume = resumeRequest(opened.port, { password: PASSWORD, code });
  await staging;
  const revoked = opened.route.accountState.users[0];
  revoked.disabled = true;
  revoked.sessionVersion += 1;
  const expectedVersion = revoked.sessionVersion;
  release();
  assert.equal((await resume).status, 401);
  assert.equal(opened.route.accountState.users[0].disabled, true);
  assert.equal(opened.route.accountState.users[0].sessionVersion, expectedVersion);
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 2,
    "admin revocation must not accidentally consume or resurrect a recovery factor");
});

test("issue 65 resume: permission-only admin revocation during staging denies reactivation", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-permission-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  account.users[0].role = "user";
  account.users[0].permissions = { upload: true };
  const opened = await startServer(t, { storagePath: path.join(dir, "objects.json"), accountUsers: account.users });
  const originalStage = opened.route.store.stageResume.bind(opened.route.store);
  let release, signal;
  const wait = new Promise((resolve) => { release = resolve; });
  const ready = new Promise((resolve) => { signal = resolve; });
  opened.route.store.stageResume = async (username, intent) => {
    await originalStage(username, intent);
    signal();
    await wait;
  };
  const response = resumeRequest(opened.port, { password: PASSWORD, code: account.recoveryCodes[0] });
  await ready;
  opened.route.accountState.users[0].permissions = { upload: false };
  release();
  assert.equal((await response).status, 401);
  assert.deepEqual(opened.route.accountState.users[0].permissions, { upload: false });
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 2);
});

test("issue 65 resume: a store becoming indeterminate during bcrypt fails before second-factor consumption", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-race-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const storagePath = path.join(dir, "objects.json");
  let route;
  let quarantineNext = true;
  const bcryptImpl = {
    compare: async (...args) => {
      const result = await bcrypt.compare(...args);
      if (quarantineNext) {
        route.store.commitIndeterminate = true;
        quarantineNext = false;
      }
      return result;
    },
  };
  const opened = await startServer(t, {
    storagePath, accountUsers: account.users, bcryptImpl,
  });
  route = opened.route;
  const recovery = account.recoveryCodes[0];

  const rejected = await resumeRequest(opened.port, { password: PASSWORD, code: "000000" });
  assert.equal(rejected.status, 503);
  assert.equal(rejected.body.code, "SYNC_COMMIT_INDETERMINATE");
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 2);

  const reopened = await startServer(t, { storagePath, accountUsers: route.accountState.users });
  assert.equal((await resumeRequest(reopened.port, { password: PASSWORD, code: recovery })).status, 200);
  assert.equal(reopened.route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 203 sync resume: recovery verification does not call synchronous scrypt", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue203-sync-recovery-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(port, key, 1, 2);
  const recovery = account.recoveryCodes[0];
  const originalScryptSync = crypto.scryptSync;
  crypto.scryptSync = () => { throw new Error("synchronous recovery-code scrypt is forbidden on the request path"); };
  let response;
  try {
    response = await resumeRequest(port, { password: PASSWORD, code: recovery });
  } finally {
    crypto.scryptSync = originalScryptSync;
  }
  assert.equal(response.status, 200);
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 67 resume 2FA: without the TOTP key the resume fails closed with 503", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-2fa-nokey-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }), accountUsers: account.users, totpKey: null });
  const key = crypto.randomBytes(32);
  await pauseDeviceA(port, key, 1, 2);
  assert.equal((await resumeRequest(port, { password: PASSWORD, code: codeAt(account.secret) })).status, 503);
});

test("issue 65 resume: unsupported legacy account authority rejects before staging intent or spending factor", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-no-atomic-account-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const account = twoFactorAccount();
  const { port, route } = await startServer(t, {
    storagePath, accountUsers: account.users,
    burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }),
    atomicResumeAvailable: false,
  });
  await pauseDeviceA(port, crypto.randomBytes(32), 340, 341);
  const recovery = account.recoveryCodes[0];
  for (const code of [recovery, account.recoveryCodes[1]]) {
    const rejected = await resumeRequest(port, { password: PASSWORD, code });
    assert.equal(rejected.status, 503);
    assert.equal(rejected.body.error, "Sync re-authentication unavailable");
    assert.equal(route.store.pendingResume("alice"), null, "unsupported mode must not stage a durable intent");
    assert.equal(route.store.isDevicePaused("alice", "device-a"), true);
    assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 2, "no factor may be spent");
  }
  const disk = JSON.parse(await fsp.readFile(storagePath, "utf8"));
  assert.equal(disk.users.alice.resumeIntent, undefined, "restart must not inherit a poisoned intent");
});

test("issue 67 store: a paused device is blocked at the store boundary and history is not trimmed by rejected operations", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-store-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const store = await new SyncObjectStore(storagePath, { burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }) }).open();
  const key = crypto.randomBytes(32);
  const created = createFor(1, key);
  assert.equal((await store.put("alice", created)).kind, "stored");
  const update = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-2", operationId: "update-1",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 2, deviceId: "device-a" },
    baseRevision: created.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("more"), fileKey: key,
  });
  assert.equal((await store.put("alice", update)).kind, "stored");
  const historyBefore = store.history("alice", "object-1").length;
  const tombstone = protocol.createOperation({
    operation: "delete", objectId: "object-1", fileId: "file-1", versionId: "version-1-4", operationId: "delete-1",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 3, deviceId: "device-a" },
    baseRevision: update.revision, metadata: { path: "f1.txt" }, fileKey: key,
  });
  assert.equal((await store.put("alice", tombstone)).kind, "paused");
  assert.equal(store.isDevicePaused("alice", "device-a"), true);
  const rejected = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1", versionId: "version-1-3", operationId: "update-2",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private", revision: { counter: 3, deviceId: "device-a" },
    baseRevision: update.revision, metadata: { path: "f1.txt", name: "f1.txt", size: 4 }, plaintext: Buffer.from("x"), fileKey: key,
  });
  assert.equal((await store.put("alice", rejected)).kind, "paused");
  assert.equal(store.history("alice", "object-1").length, historyBefore);
});

test("issue 67 store: durable device-key capacity returns a pause decision without evicting live counters", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-device-capacity-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const burstGuard = createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 1, windowMs: 600000, maxKeys: 1, env: {} });
  const store = await new SyncObjectStore(storagePath, { burstGuard }).open();
  const record = (deviceId, objectId, at) => store.transact((next) =>
    store.recordDurableBurst(store.user(next, "alice"), deviceId, objectId, at));

  assert.equal((await record("device-a", "object-a", 1000)).exceeded, false);
  const full = await record("device-b", "object-b", 1001);
  assert.equal(full.exceeded, true);
  assert.equal(full.objectExceeded, false);
  assert.equal(full.reason, "capacity_limit");
  assert.equal(full.limit, 1);

  const restarted = await new SyncObjectStore(storagePath, { burstGuard }).open();
  const buckets = restarted.state.users.alice.burstCounters;
  assert.deepEqual(Object.keys(buckets), ["d:device-a"]);
  assert.deepEqual(buckets["d:device-a"].objects, { "o:object-a": [1000] });
});

test("issue 67 store: durable object-key capacity returns a pause decision without evicting live history", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-object-capacity-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const burstGuard = createSyncBurstGuard({ maxDestructive: 2, maxPerObject: 1, windowMs: 600000, maxKeys: 1, env: {} });
  const store = await new SyncObjectStore(storagePath, { burstGuard }).open();
  const record = (objectId, at) => store.transact((next) =>
    store.recordDurableBurst(store.user(next, "alice"), "device-a", objectId, at));

  assert.equal((await record("object-a", 1000)).exceeded, false);
  const full = await record("object-b", 1001);
  assert.equal(full.exceeded, true);
  assert.equal(full.objectExceeded, false, "capacity exhaustion did not cross the per-object burst threshold");
  assert.equal(full.reason, "capacity_limit");
  assert.equal(full.limit, 1);

  const restarted = await new SyncObjectStore(storagePath, { burstGuard }).open();
  const bucket = restarted.state.users.alice.burstCounters["d:device-a"];
  assert.deepEqual(bucket.events, [1000, 1001]);
  assert.deepEqual(bucket.objects, { "o:object-a": [1000] });
});

test("issue 67 store: capacity pauses report the capacity reason and key limit", async (t) => {
  for (const scenario of [
    { name: "device table", overflowingDevice: "device-b", overflowingObject: "object-2" },
    { name: "object table", overflowingDevice: "device-a", overflowingObject: "object-2" },
  ]) {
    await t.test(scenario.name, async (child) => {
      const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-capacity-review-"));
      child.after(() => fsp.rm(dir, { recursive: true, force: true }));
      const burstGuard = createSyncBurstGuard({
        maxDestructive: 8, maxPerObject: 16, windowMs: 600000, maxKeys: 1, env: {},
      });
      const store = await new SyncObjectStore(path.join(dir, "objects.json"), { burstGuard }).open();
      const key = crypto.randomBytes(32);
      const first = createFor(1, key);
      const second = createFor(2, key);
      assert.equal((await store.put("alice", first)).kind, "stored");
      assert.equal((await store.put("alice", second)).kind, "stored");

      const update = (created, deviceId) => protocol.createOperation({
        operation: "update", objectId: created.objectId, fileId: created.fileId,
        versionId: `${created.objectId}-v2`, operationId: `${created.objectId}-${deviceId}-update`,
        deviceId, keyEpoch: "epoch-1", compartmentId: "private",
        revision: { counter: 2, deviceId }, baseRevision: created.revision,
        metadata: { path: created.metadata.path, name: created.metadata.name, size: 4 },
        plaintext: Buffer.from("updated"), fileKey: key,
      });

      assert.equal((await store.put("alice", update(first, "device-a"))).kind, "stored");
      const attempted = await store.put("alice", update(second, scenario.overflowingDevice));
      assert.equal(attempted.kind, "paused", "capacity pressure must remain fail-closed");
      assert.equal(store.list("alice", scenario.overflowingObject)[0].revision.counter, 1,
        "the rejected destructive operation must not change the current object");

      const review = store.pauseReview("alice", scenario.overflowingDevice);
      assert.equal(review.paused, true);
      assert.equal(review.reason, "capacity_limit");
      assert.equal(review.limit, 1, "the review must report the configured key capacity, not a burst threshold");
    });
  }
});

test("issue 67 signed batch: capacity pauses retain the capacity reason and limit", async (t) => {
  const dir = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA, `rootark-issue67-signed-capacity-${crypto.randomBytes(8).toString("hex")}`)
    : await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-signed-capacity-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(dir);
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const burstGuard = createSyncBurstGuard({
    maxDestructive: 8, maxPerObject: 16, windowMs: 600000, maxKeys: 1, env: {},
  });
  const store = await new SyncObjectStore(path.join(dir, "objects.json"), {
    atomicDeviceRegistry: true, burstGuard,
  }).open();
  const signers = new Map(["device-a", "device-b"].map((deviceId) => [
    deviceId, crypto.generateKeyPairSync("ed25519"),
  ]));
  const fileKeys = new Map(["object-a", "object-b"].map((objectId) => [
    objectId, crypto.randomBytes(32),
  ]));
  const publicKey = (deviceId) => signers.get(deviceId).publicKey
    .export({ format: "der", type: "spki" }).toString("base64url");
  let epoch = (await store.enrollDevice({
    username: "alice", deviceId: "device-a", publicKey: publicKey("device-a"), expectedEpoch: 0,
  })).epoch;
  epoch = (await store.enrollDevice({
    username: "alice", deviceId: "device-b", publicKey: publicKey("device-b"), expectedEpoch: epoch,
  })).epoch;

  const make = async (operation, objectId, deviceId, counter, baseRevision, metadata) => {
    const input = protocol.createOperation({
      operation, objectId, fileId: `file-${objectId}`, versionId: `${objectId}-v${counter}`,
      operationId: `${operation}-${objectId}-${deviceId}-${counter}`,
      deviceId, keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId }, baseRevision,
      metadata, plaintext: Buffer.from("disposable ciphertext"), fileKey: fileKeys.get(objectId),
    });
    const signer = signers.get(deviceId);
    input.authorization = await createAuthorizationProof(input, {
      username: "alice", publicKey: publicKey(deviceId), privateKey: signer.privateKey,
      expiresAt: Date.now() + 60000,
    });
    return input;
  };

  const createA = await make("create", "object-a", "device-a", 1, null, { path: "a.txt" });
  const createB = await make("create", "object-b", "device-a", 1, null, { path: "b.txt" });
  assert.equal((await store.put("alice", createA)).kind, "stored");
  assert.equal((await store.put("alice", createB)).kind, "stored");
  const updateA = await make("update", "object-a", "device-a", 2, createA.revision, { path: "a.txt" });
  assert.equal((await store.put("alice", updateA)).kind, "stored");
  const before = store.list("alice");

  const deleted = await make("delete", "object-a", "device-b", 3, updateA.revision, { path: "a.txt" });
  const moved = await make("move", "object-b", "device-b", 2, createB.revision,
    { path: "a.txt", sourcePath: "b.txt" });
  assert.equal((await store.putSignedBatch("alice", [deleted, moved])).kind, "paused");
  assert.deepEqual(store.list("alice"), before, "capacity rejection must preserve both batch objects");

  const review = store.pauseReview("alice", "device-b");
  assert.equal(review.reason, "capacity_limit");
  assert.equal(review.limit, 1);
});

test("issue 67 signed batch: pruned history audit intent survives restart and idempotent delivery", async (t) => {
  const dir = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA, `rootark-issue67-batch-audit-${crypto.randomBytes(8).toString("hex")}`)
    : await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-batch-audit-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(dir);
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  let now = 10000;
  const store = await new SyncObjectStore(storagePath, {
    atomicDeviceRegistry: true, retentionMs: 1000, now: () => now,
    burstGuard: createSyncBurstGuard({ maxDestructive: 200, maxPerObject: 200, windowMs: 600000, env: {} }),
  }).open();
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  await store.enrollDevice({ username: "alice", deviceId: "device-a", publicKey, expectedEpoch: 0 });
  const fileKeys = new Map([["object-a", crypto.randomBytes(32)], ["object-b", crypto.randomBytes(32)]]);
  const make = async (operation, objectId, counter, baseRevision, metadata) => {
    const input = protocol.createOperation({
      operation, objectId, fileId: `file-${objectId}`, versionId: `${objectId}-v${counter}`,
      operationId: `${operation}-${objectId}-${counter}`, deviceId: "device-a",
      keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision, metadata,
      plaintext: Buffer.from("disposable encrypted input"), fileKey: fileKeys.get(objectId),
    });
    input.authorization = await createAuthorizationProof(input, {
      username: "alice", publicKey, privateKey: signer.privateKey,
      expiresAt: Date.now() + 60000,
    });
    return input;
  };
  const latest = new Map();
  for (const [objectId, filename] of [["object-a", "a.txt"], ["object-b", "b.txt"]]) {
    let previous = await make("create", objectId, 1, null, { path: filename });
    assert.equal((await store.put("alice", previous)).kind, "stored");
    for (let counter = 2; counter <= 32; counter += 1) {
      const update = await make("update", objectId, counter, previous.revision, { path: filename });
      assert.equal((await store.put("alice", update)).kind, "stored");
      previous = update;
    }
    latest.set(objectId, previous);
  }

  now = 12000;
  const deleted = await make("delete", "object-a", 33, latest.get("object-a").revision, { path: "a.txt" });
  const moved = await make("move", "object-b", 33, latest.get("object-b").revision,
    { path: "a.txt", sourcePath: "b.txt" });
  const batch = await store.putSignedBatch("alice", [deleted, moved], { actorRole: "user" });
  assert.equal(batch.historyPruned.length, 2);
  const pending = await store.pendingRecoveryAudits();
  assert.deepEqual(pending.map((event) => event.details.objectId).sort(), ["object-a", "object-b"]);

  const delivered = new Map();
  let crashAfterSinkAccept = true;
  const auditLog = (...args) => {
    const options = args[6];
    if (!delivered.has(options.id)) {
      delivered.set(options.id, { eventType: args[0], details: args[5] });
    }
    if (crashAfterSinkAccept) {
      crashAfterSinkAccept = false;
      throw new Error("simulated process loss after idempotent sink acceptance");
    }
    return options.id;
  };
  await assert.rejects(store.deliverRecoveryAudits(auditLog), /simulated process loss/);
  const restarted = await new SyncObjectStore(storagePath, {
    atomicDeviceRegistry: true, retentionMs: 1000, now: () => now,
  }).open();
  await restarted.deliverRecoveryAudits(auditLog);
  await restarted.deliverRecoveryAudits(auditLog);
  assert.equal(delivered.size, 2, "retry after restart does not duplicate an accepted event");
  assert.equal((await restarted.pendingRecoveryAudits()).length, 0);
  assert.ok([...delivered.values()].every((event) => event.eventType === "sync.recovery.expired"));
});

async function raceTwoDeviceResumes(t, codeForAccount) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-concurrent-resume-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const pending = [];
  // Release both password checks together to exercise the stale-snapshot boundary.
  const bcryptImpl = {
    compare: () => new Promise((resolve) => {
      pending.push(resolve);
      if (pending.length === 2) pending.forEach((release) => release(true));
    }),
  };
  const { port, route } = await startServer(t, {
    storagePath: path.join(dir, "objects.json"),
    bcryptImpl,
    accountUsers: account.users,
  });
  await route.store.transact((next) => {
    const user = route.store.user(next, "alice");
    user.pausedDevices = {
      "d:device-a": { pausedAt: new Date().toISOString(), reason: "test" },
      "d:device-b": { pausedAt: new Date().toISOString(), reason: "test" },
    };
  });
  const code = codeForAccount(account);
  const body = { password: PASSWORD, code };
  const results = await Promise.all([
    resumeRequest(port, body),
    jsonRequest(port, "/sync/v1/devices/device-b/resume", "POST", body),
  ]);
  assert.deepEqual(results.map((result) => result.status).sort((a, b) => a - b), [200, 401]);
  assert.equal(["device-a", "device-b"].filter((device) => route.store.isDevicePaused("alice", device)).length, 1);
  return { route, account };
}

test("issue 67 resume 2FA: concurrent requests cannot reuse the same TOTP step", { timeout: 30_000 }, async (t) => {
  const { route } = await raceTwoDeviceResumes(t, (account) => codeAt(account.secret));
  assert.equal(typeof route.accountState.users[0].totpLastUsedStep, "number");
});

test("issue 67 resume 2FA: concurrent requests cannot reuse the same recovery code", { timeout: 30_000 }, async (t) => {
  const { route } = await raceTwoDeviceResumes(t, (account) => account.recoveryCodes[0]);
  assert.equal(route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 65 resume: a failed account CAS and password rotation allow replacement using a fresh factor", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-replace-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath, accountUsers: account.users,
    burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }) });
  await pauseDeviceA(opened.port, crypto.randomBytes(32), 500, 501);
  const originalStage = opened.route.store.stageResume.bind(opened.route.store);
  const changedPassword = "new-password-after-rotation";
  let rotated = false;
  opened.route.store.stageResume = async (...args) => {
    await originalStage(...args);
    if (!rotated) {
      rotated = true;
      const current = opened.route.accountState.users[0];
      current.password = bcrypt.hashSync(changedPassword, 4);
      current.sessionVersion += 1;
    }
  };
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code: account.recoveryCodes[0] })).status, 401);
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 2);
  assert.equal(opened.route.store.isDevicePaused("alice", "device-a"), true);
  const obsolete = opened.route.store.pendingResume("alice");
  assert.ok(obsolete);
  const bobIntent = { version: 2, deviceId: "device-b", pauseFence: null, codeMac: "a".repeat(64) };
  await opened.route.store.stageResume("bob", bobIntent);
  const restarted = await startServer(t, { storagePath, accountUsers: opened.route.accountState.users });
  const tryResume = (password, code) => resumeRequest(restarted.port, { password, code });
  assert.equal((await tryResume(PASSWORD, account.recoveryCodes[1])).status, 401);
  assert.equal((await tryResume(changedPassword, "invalid-code")).status, 401);
  assert.equal((await tryResume(changedPassword, account.recoveryCodes[0])).status, 401);
  assert.deepEqual(restarted.route.store.pendingResume("alice"), obsolete);
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), true);
  assert.equal((await tryResume(changedPassword, account.recoveryCodes[1])).status, 200);
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), false);
  assert.equal(restarted.route.store.pendingResume("alice"), null);
  assert.deepEqual(restarted.route.store.pendingResume("bob"), bobIntent);
  assert.deepEqual(restarted.route.accountState.users[0].totpRecoveryHashes,
    [account.users[0].totpRecoveryHashes[0]]);
  assert.equal((await tryResume(changedPassword, account.recoveryCodes[1])).status, 401);
});

test("issue 65 resume: consumed factor cannot finish a stale intent after rotation", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-consumed-rotation-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath, accountUsers: account.users,
    burstGuard: createSyncBurstGuard({ maxDestructive: 1, env: {} }) });
  await pauseDeviceA(opened.port, crypto.randomBytes(32), 510, 511);
  const originalTransact = opened.route.store.transact.bind(opened.route.store);
  let writes = 0;
  opened.route.store.transact = async (mutator) => {
    if (++writes === 3) throw Object.assign(new Error("final persistence rejected"), { code: "EACCES" });
    return originalTransact(mutator);
  };
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code: account.recoveryCodes[0] })).status, 503);
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 1);
  assert.ok(opened.route.store.pendingResume("alice"));
  const newPassword = "new-password-after-consumption";
  const current = opened.route.accountState.users[0];
  current.password = bcrypt.hashSync(newPassword, 4);
  current.sessionVersion += 1;
  const restarted = await startServer(t, { storagePath, accountUsers: opened.route.accountState.users });
  assert.equal((await resumeRequest(restarted.port, { password: newPassword, code: account.recoveryCodes[0] })).status, 401);
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), true);
  assert.equal((await resumeRequest(restarted.port, { password: newPassword, code: account.recoveryCodes[1] })).status, 200);
  assert.equal(restarted.route.accountState.users[0].totpRecoveryHashes.length, 0);
  assert.equal(restarted.route.store.isDevicePaused("alice", "device-a"), false);
});

test("issue 65 resume: staged TOTP step is not fresh after session rotation", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-totp-rotation-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const account = twoFactorAccount();
  const opened = await startServer(t, { storagePath: path.join(dir, "objects.json"), accountUsers: account.users });
  const originalStage = opened.route.store.stageResume.bind(opened.route.store);
  opened.route.store.stageResume = async (...args) => {
    await originalStage(...args);
    opened.route.accountState.users[0].sessionVersion += 1;
  };
  const totp = codeAt(account.secret);
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code: totp })).status, 401);
  opened.route.store.stageResume = originalStage;
  const pending = opened.route.store.pendingResume("alice");
  assert.equal(pending.proof.type, "totp");
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code: totp })).status, 401);
  assert.deepEqual(opened.route.store.pendingResume("alice"), pending);
  assert.equal((await resumeRequest(opened.port, { password: PASSWORD, code: account.recoveryCodes[0] })).status, 200);
  assert.equal(opened.route.store.pendingResume("alice"), null);
  assert.equal(opened.route.accountState.users[0].totpRecoveryHashes.length, 1);
});

test("issue 65 resume: stale CAS cannot overwrite a newer durable intent or another user", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue65-resume-cas-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const store = await new SyncObjectStore(path.join(dir, "objects.json")).open();
  const old = { version: 2, deviceId: "device-a", pauseFence: null, codeMac: "a".repeat(64) };
  const newer = { ...old, codeMac: "b".repeat(64) };
  const stale = { ...old, codeMac: "c".repeat(64) };
  await store.stageResume("alice", old);
  await store.stageResume("bob", old);
  await store.stageResume("alice", newer, old);
  await assert.rejects(store.stageResume("alice", stale, old), { code: "SYNC_RESUME_PENDING" });
  await assert.rejects(store.finishStagedResume("alice", old), /intent mismatch/);
  assert.deepEqual(store.pendingResume("alice"), newer);
  assert.deepEqual(store.pendingResume("bob"), old);
  const restarted = await new SyncObjectStore(path.join(dir, "objects.json")).open();
  assert.deepEqual(restarted.pendingResume("alice"), newer);
  assert.deepEqual(restarted.pendingResume("bob"), old);
});

test("issue 67 route: SYNC_RECOVERY_MAX_BYTES caps an account's protected storage with 507", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-route-quota-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const previous = process.env.SYNC_RECOVERY_MAX_BYTES;
  const key = crypto.randomBytes(32);
  // One stored record fits, two do not.
  process.env.SYNC_RECOVERY_MAX_BYTES = String(Math.floor(2.5 * Buffer.byteLength(JSON.stringify(createFor(1, key)), "utf8")));
  t.after(() => {
    if (previous === undefined) delete process.env.SYNC_RECOVERY_MAX_BYTES;
    else process.env.SYNC_RECOVERY_MAX_BYTES = previous;
  });
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json") });

  assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", createFor(1, key))).status, 201);
  const rejected = await jsonRequest(port, "/sync/v1/objects", "POST", createFor(2, key));
  assert.equal(rejected.status, 507);
  assert.equal(rejected.body.code, "SYNC_RECOVERY_CAPACITY");
});

test("issue 67 resume: unknown device ids cannot hide a paused device's first lockout", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-lockout-audit-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2].map((index) => createFor(index, key));
  const { port } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);

  const resume = (deviceId) => jsonRequest(port, `/sync/v1/devices/${deviceId}/resume`, "POST", { password: "wrong" });
  for (let i = 0; i < 5; i += 1) assert.equal((await resume("device-b")).status, 401);
  for (let i = 0; i < 40; i += 1) assert.equal((await resume(`made-up-${i}`)).status, 429);
  for (let i = 0; i < 2; i += 1) assert.equal((await resume("device-a")).status, 429);
  assert.deepEqual(auditEvents.filter((event) => event.details?.reason === "rate_limited").map((event) => event.target.id), ["made-up-0", "device-a"]);
});

test("issue 67 resume: repeated lockout rejections do not reread the inventory until it changes", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-lockout-index-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2].map((index) => createFor(index, key));
  const { port, route } = await startServer(t, { storagePath: path.join(dir, "objects.json"), burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);

  const resume = (deviceId) => jsonRequest(port, `/sync/v1/devices/${deviceId}/resume`, "POST", { password: "wrong" });
  for (let i = 0; i < 5; i += 1) assert.equal((await resume("device-b")).status, 401);
  assert.equal((await resume("device-a")).status, 429);
  let reads = 0;
  const readSnapshot = route.store.readSnapshot.bind(route.store);
  route.store.readSnapshot = () => { reads += 1; return readSnapshot(); };
  for (const deviceId of ["device-a", "device-a", "made-up-1", "made-up-2"]) assert.equal((await resume(deviceId)).status, 429);
  assert.equal(reads, 0, "an unchanged inventory is not read again");

  // A pause that happens after the lockout started must still get its own record.
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);
  reads = 0;
  for (let i = 0; i < 3; i += 1) assert.equal((await resume("device-a")).status, 429);
  assert.equal(reads, 1, "the changed inventory is read once");
  assert.equal(auditEvents.filter((event) => event.details?.reason === "rate_limited").length, 2);
});

test("issue 67 resume: a busy inventory is not taken as proof that a device is not paused", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-lockout-busy-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2].map((index) => createFor(index, key));
  const storagePath = path.join(dir, "objects.json");
  const { port, route } = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);

  const resume = (deviceId) => jsonRequest(port, `/sync/v1/devices/${deviceId}/resume`, "POST", { password: "wrong" });
  const recorded = () => auditEvents.filter((event) => event.details?.reason === "rate_limited").map((event) => event.target.id);
  for (let i = 0; i < 5; i += 1) assert.equal((await resume("device-b")).status, 401);
  const busy = async (deviceIds) => {
    await fsp.writeFile(`${storagePath}.writer-lock`, "");
    for (const deviceId of deviceIds) assert.equal((await resume(deviceId)).status, 429);
    await fsp.rm(`${storagePath}.writer-lock`);
  };

  // A pause this process does not know about yet, as when a sibling process is writing it.
  const { pausedDevices } = route.store.state.users.alice;
  route.store.state.users.alice.pausedDevices = {};
  await busy(["device-a", "made-up-1", "made-up-2"]);
  assert.deepEqual(recorded(), ["device-a"], "unknown attempts share one record");
  for (const deviceId of ["device-a", "made-up-3", "made-up-4"]) assert.equal((await resume(deviceId)).status, 429);
  assert.deepEqual(recorded(), ["device-a", "made-up-3"], "no duplicate, and the confirmed-unpaused record was not consumed");
  route.store.state.users.alice.pausedDevices = pausedDevices;
});

test("issue 67 resume: a known pause keeps its record while the inventory is busy", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-lockout-known-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const key = crypto.randomBytes(32);
  const auditEvents = [];
  const created = [1, 2].map((index) => createFor(index, key));
  const storagePath = path.join(dir, "objects.json");
  const { port } = await startServer(t, { storagePath, burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }), auditEvents });
  for (const operation of created) assert.equal((await jsonRequest(port, "/sync/v1/objects", "POST", operation)).status, 201);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-1", "DELETE", deleteFor(1, created[0], key))).status, 200);
  assert.equal((await jsonRequest(port, "/sync/v1/objects/object-2", "DELETE", deleteFor(2, created[1], key))).status, 423);

  const resume = (deviceId) => jsonRequest(port, `/sync/v1/devices/${deviceId}/resume`, "POST", { password: "wrong" });
  for (let i = 0; i < 5; i += 1) assert.equal((await resume("device-b")).status, 401);
  await fsp.writeFile(`${storagePath}.writer-lock`, "");
  // The shared unknown record is used up first; the known pause still gets its own.
  const recorded = () => auditEvents.filter((event) => event.details?.reason === "rate_limited").map((event) => event.target.id);
  for (const deviceId of ["made-up-1", "device-a"]) assert.equal((await resume(deviceId)).status, 429);
  // Checked before any retry: a client that honours Retry-After never sends one.
  assert.deepEqual(recorded(), ["made-up-1", "device-a"]);
  await fsp.rm(`${storagePath}.writer-lock`);
  assert.equal((await resume("device-a")).status, 429);
  assert.deepEqual(recorded(), ["made-up-1", "device-a"]);
});
