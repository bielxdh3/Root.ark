"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const test = require("node:test");
const { Readable } = require("node:stream");
const express = require("express");
const bcrypt = require("bcryptjs");

const protocol = require("../sync-client/rootark-sync-protocol");
const { SyncObjectStore, registerSyncRoutes } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");
const { createOpaqueSyncAdapter } = require("../public/client/rootark-sync-adapter");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");
const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
const { readResumeCredentials, resume, reviewPause } = require("../sync-client/rootark-sync-v2");

const CLI = path.resolve(__dirname, "../sync-client/rootark-sync-v2.js");
const PASSWORD = "secret-resume-password";

function runResume(config, target, credentials, extraArgs = []) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, "resume", "--config", config,
      "--device-id", target, ...extraArgs, "--credentials-stdin"], {
      windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timeout = setTimeout(() => child.kill(), 12000);
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.stdin.on("error", (error) => {
      // Rejected argv can close stdin before this fixture finishes writing.
      if (error.code !== "EPIPE" && error.code !== "ERR_STREAM_DESTROYED") reject(error);
    });
    child.once("error", (error) => { clearTimeout(timeout); reject(error); });
    child.once("close", (status) => {
      clearTimeout(timeout);
      resolve({ status, stdout, stderr });
    });
    child.stdin.end(credentials);
  });
}

function runPauseReview(config, target, extraArgs = []) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [CLI, "review-pause", "--config", config,
      "--device-id", target, ...extraArgs], {
      windowsHide: true, stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timeout = setTimeout(() => child.kill(), 12000);
    child.stdout.on("data", (chunk) => { stdout += chunk.toString(); });
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    child.once("error", (error) => { clearTimeout(timeout); reject(error); });
    child.once("close", (status) => {
      clearTimeout(timeout);
      resolve({ status, stdout, stderr });
    });
  });
}

function operation(index, kind, parent, key) {
  return protocol.createOperation({
    operation: kind, objectId: `object-${index}`, fileId: `file-${index}`,
    versionId: `version-${index}-${kind}`, operationId: `${kind}-${index}`,
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: kind === "create" ? 1 : 2, deviceId: "device-a" },
    baseRevision: parent?.revision || null, metadata: { path: `file-${index}.txt` },
    plaintext: kind === "create" ? Buffer.from("owner data") : undefined, fileKey: key,
  });
}

test("#67: real burst pause can be reviewed and resumed by other device through CLI without leaking credentials", async (t) => {
  const root = createPrivateAuthorityFixture("rootark-67-resume-client-");
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const storagePath = path.join(root, "objects.json");
  const auditEvents = [];
  const app = express();
  app.use("/sync/v1", express.json());
  let resumeHttpRequests = 0;
  app.use("/sync/v1/devices/:deviceId/resume", (_req, _res, next) => {
    resumeHttpRequests += 1;
    next();
  });
  const passwordHash = bcrypt.hashSync(PASSWORD, 4);
  const user = { username: "alice", password: passwordHash, sessionVersion: 0 };
  const authenticate = (req, res, next) => {
    if (req.get("authorization") !== "Bearer test-resume-token") {
      return res.status(401).json({ error: "Denied" });
    }
    req.user = { username: "alice", permissions: { upload: true, delete: true, listFiles: true } };
    next();
  };
  const routes = registerSyncRoutes({ app, storagePath, authenticate,
    requirePermission: () => (_req, _res, next) => next(), bcrypt,
    loadUsers: () => [{ ...user }], saveUsers: () => {},
    auditLog: (eventType, actor, target, action, result, details) => auditEvents.push({ eventType, actor, target, action, result, details }),
    burstGuard: createSyncBurstGuard({ maxDestructive: 1, windowMs: 600000, env: {} }),
  });
  await routes.ready;
  const server = await new Promise((resolve) => {
    const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const adapter = createOpaqueSyncAdapter({ baseUrl,
    fetchImpl: (url, options) => fetch(url, { ...options,
      headers: { ...options.headers, Authorization: "Bearer test-resume-token" } }),
  });
  const key = crypto.randomBytes(32);
  for (const i of [1, 2]) {
    const created = operation(i, "create", null, key);
    assert.equal((await adapter.push(created)).protocolVersion, 2);
    const deleted = operation(i, "delete", created, key);
    if (i === 1) assert.equal((await adapter.push(deleted)).protocolVersion, 2);
    else await assert.rejects(adapter.push(deleted), (error) => error.status === 423);
  }
  const config = path.join(root, "sync-config.json");
  await writePrivateSyncConfig(config, JSON.stringify({ serverUrl: baseUrl,
    username: "alice", token: "test-resume-token", deviceId: "device-b" }));
  const objectBeforeReview = routes.store.list("alice", "object-2")[0];
  const historyBeforeReview = routes.store.history("alice", "object-2");
  const review = await runPauseReview(config, "device-a");
  assert.equal(review.status, 0, review.stderr);
  const pauseReview = JSON.parse(review.stdout);
  assert.deepEqual(pauseReview, {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 1, windowMs: 600000,
    evidenceAvailable: true,
    destructiveEvents: 2, affectedObjectCount: 2,
    affectedObjects: [
      { objectId: "object-1", count: 1 },
      { objectId: "object-2", count: 1 },
    ], truncated: false,
  });
  assert.doesNotMatch(review.stdout + review.stderr,
    /f1\.txt|f2\.txt|owner data|password|token|authorization/i);
  assert.deepEqual(routes.store.list("alice", "object-2")[0], objectBeforeReview,
    "review is read-only and leaves the current encrypted object unchanged");
  assert.deepEqual(routes.store.history("alice", "object-2"), historyBeforeReview,
    "review does not remove or rewrite protected history");
  assert.ok(auditEvents.some((event) => event.eventType === "sync.burst.reviewed"
    && event.target.id === "device-a"));
  const credentials = JSON.stringify({ password: PASSWORD });
  const denied = await runResume(config, "device-a", JSON.stringify({ password: "wrong-password" }));
  assert.notEqual(denied.status, 0);
  assert.doesNotMatch(denied.stderr + denied.stdout, /wrong-password|test-resume-token/);
  assert.equal(routes.store.pauseFence("alice", "device-a") !== null, true);

  // On the original parser, a second --device-id overrides the visible first
  // target and releases the wrong durable pause with otherwise valid stdin.
  const beforeAmbiguousRequests = resumeHttpRequests;
  const ambiguous = await runResume(config, "device-b", credentials, ["--device-id", "device-a"]);
  assert.notEqual(routes.store.pauseFence("alice", "device-a"), null,
    "ambiguous targets must not lift the unexpected device's pause");
  assert.equal(resumeHttpRequests, beforeAmbiguousRequests,
    "ambiguous argv must be rejected before any HTTP request");
  assert.notEqual(ambiguous.status, 0);
  assert.match(ambiguous.stderr, /Unsupported resume option/i);
  assert.doesNotMatch(ambiguous.stdout + ambiguous.stderr,
    /secret-resume-password|test-resume-token/);

  const stray = await runResume(config, "device-a", credentials, ["unexpected-positional"]);
  assert.notEqual(stray.status, 0, "extra positional arguments must be rejected");
  assert.match(stray.stderr, /Unsupported resume option/i);
  assert.equal(resumeHttpRequests, beforeAmbiguousRequests,
    "stray positional arguments must not trigger HTTP or consume credentials");

  for (const extras of [["--password=secret-on-argv"], ["--code=123456"],
    ["--credentialsStream", "secret-json-on-argv"], ["--path", "other-file"],
    ["--once"], ["--plan-stdin"], ["--unrecognized"]]) {
    const forbidden = await runResume(config, "device-a", credentials, extras);
    assert.notEqual(forbidden.status, 0, "unsupported CLI options must fail");
    assert.match(forbidden.stderr, /Unsupported resume option/i);
    assert.doesNotMatch(forbidden.stdout + forbidden.stderr,
      /secret-on-argv|123456|secret-json-on-argv|secret-resume-password|test-resume-token/);
    assert.equal(resumeHttpRequests, beforeAmbiguousRequests,
      "unsupported CLI options must not contact the server");
  }

  const resumed = await runResume(config, "device-a", credentials);
  assert.equal(resumed.status, 0, resumed.stderr);
  assert.deepEqual(JSON.parse(resumed.stdout), {
    protocolVersion: 2, deviceId: "device-a", paused: false, wasPaused: true,
  });
  assert.doesNotMatch(resumed.stdout + resumed.stderr, /secret-resume-password|test-resume-token/);
  assert.equal(routes.store.pauseFence("alice", "device-a"), null);
  const again = await runResume(config, "device-a", credentials);
  assert.equal(JSON.parse(again.stdout).wasPaused, false);
  const embedded = await resume({ config, "device-id": "device-a",
    "credentials-stdin": true,
    credentialsStream: Readable.from([JSON.stringify({ password: PASSWORD })]),
  });
  assert.equal(embedded.wasPaused, false,
    "the existing programmatic credentials stream must remain supported");
  await assert.rejects(reviewPause({ config, "device-id": "device-b", unexpected: true }),
    /Unsupported pause review option/i);
});

test("#67 P3: pause review handles current and legacy evidence after reopening with a lower device limit", async (t) => {
  const root = createPrivateAuthorityFixture("rootark-67-lowered-burst-limit-");
  const storagePath = path.join(root, "objects.json");
  const token = crypto.randomBytes(32).toString("base64url");
  const unusedReauthSecret = crypto.randomBytes(32).toString("base64url");
  const user = { username: "alice", password: bcrypt.hashSync(unusedReauthSecret, 4), sessionVersion: 0 };
  const authenticate = (req, res, next) => {
    if (req.get("authorization") !== `Bearer ${token}`) return res.status(401).json({ error: "Denied" });
    req.user = { username: "alice", permissions: { upload: true, delete: true, listFiles: true } };
    next();
  };
  const servers = [];
  t.after(async () => {
    for (const server of servers) {
      if (server.listening) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
    fs.rmSync(root, { recursive: true, force: true });
  });

  const startServer = async (maxDestructive) => {
    const app = express();
    app.use("/sync/v1", express.json());
    const routes = registerSyncRoutes({ app, storagePath, authenticate,
      requirePermission: () => (_req, _res, next) => next(), bcrypt,
      loadUsers: () => [{ ...user }], saveUsers: () => {}, auditLog: () => {},
      burstGuard: createSyncBurstGuard({ maxDestructive, maxPerObject: 10, windowMs: 600000, env: {} }),
    });
    await routes.ready;
    const server = await new Promise((resolve, reject) => {
      const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
      listening.once("error", reject);
    });
    servers.push(server);
    return { server, routes, baseUrl: `http://127.0.0.1:${server.address().port}` };
  };
  const adapterFor = (baseUrl) => createOpaqueSyncAdapter({ baseUrl,
    fetchImpl: (url, options) => fetch(url, { ...options,
      headers: { ...options.headers, Authorization: `Bearer ${token}` },
    }),
  });

  const initial = await startServer(8);
  const initialAdapter = adapterFor(initial.baseUrl);
  const key = crypto.randomBytes(32);
  for (let index = 1; index <= 4; index += 1) {
    const created = operation(index, "create", null, key);
    assert.equal((await initialAdapter.push(created)).protocolVersion, 2);
    assert.equal((await initialAdapter.push(operation(index, "delete", created, key))).protocolVersion, 2);
  }
  await new Promise((resolve, reject) => initial.server.close((error) => error ? reject(error) : resolve()));

  const reopened = await startServer(2);
  const adapter = adapterFor(reopened.baseUrl);
  const created = operation(5, "create", null, key);
  assert.equal((await adapter.push(created)).protocolVersion, 2);
  await assert.rejects(adapter.push(operation(5, "delete", created, key)), (error) => error.status === 423);

  const config = path.join(root, "sync-config.json");
  await writePrivateSyncConfig(config, JSON.stringify({ serverUrl: reopened.baseUrl,
    username: "alice", token, deviceId: "device-b" }));
  const review = await runPauseReview(config, "device-a");
  assert.equal(review.status, 0, review.stderr);
  const pauseReview = JSON.parse(review.stdout);
  assert.deepEqual({ ...pauseReview, affectedObjects: undefined }, {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 2, windowMs: 600000,
    evidenceAvailable: true, destructiveEvents: 5, affectedObjectCount: 5,
    affectedObjects: undefined, truncated: false,
  });
  assert.deepEqual(pauseReview.affectedObjects
    .map((entry) => ({ objectId: entry.objectId, count: entry.count }))
    .sort((left, right) => left.objectId.localeCompare(right.objectId)),
  [1, 2, 3, 4, 5].map((index) => ({ objectId: `object-${index}`, count: 1 })));
  assert.doesNotMatch(review.stdout + review.stderr, /file-[1-5]\.txt|owner data|token|authorization/i);

  // Model a pause persisted by the old implementation: its device-wide event
  // list was clipped to the lowered threshold, while per-object evidence was
  // retained independently and no durable review summary existed yet.
  const legacyState = JSON.parse(fs.readFileSync(storagePath, "utf8"));
  const legacyUser = legacyState.users.alice;
  delete legacyUser.pausedDevices["d:device-a"].reviewSummary;
  legacyUser.burstCounters["d:device-a"].events =
    legacyUser.burstCounters["d:device-a"].events.slice(-3);
  fs.writeFileSync(storagePath, JSON.stringify(legacyState));
  await new Promise((resolve, reject) => reopened.server.close((error) => error ? reject(error) : resolve()));

  const legacyReopened = await startServer(2);
  await writePrivateSyncConfig(config, JSON.stringify({ serverUrl: legacyReopened.baseUrl,
    username: "alice", token, deviceId: "device-b" }));
  const legacyReview = await runPauseReview(config, "device-a");
  assert.equal(legacyReview.status, 0, legacyReview.stderr);
  assert.deepEqual(JSON.parse(legacyReview.stdout), {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 2, windowMs: 600000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  });
  assert.doesNotMatch(legacyReview.stdout + legacyReview.stderr,
    /file-[1-5]\.txt|owner data|token|authorization/i);
});

test("#67 P3: pause review marks partially pruned legacy destructive-burst evidence unavailable", () => {
  const pausedAt = Date.parse("2026-12-17T00:00:00.000Z");
  const retainedEvents = [pausedAt - 1000, pausedAt - 500];
  const store = Object.create(SyncObjectStore.prototype);
  store.readSnapshot = () => ({ users: { alice: {
    pausedDevices: { "d:device-a": {
      pausedAt: new Date(pausedAt).toISOString(), reason: "destructive_burst", limit: 2, windowMs: 60000,
    } },
    burstCounters: { "d:device-a": {
      events: [...retainedEvents], objects: { "o:object-a": [...retainedEvents] },
    } },
  } } });

  assert.deepEqual(store.pauseReview("alice", "device-a"), {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 2, windowMs: 60000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  });
});

test("#67: resume adapter refuses self-resume, unsafe ids, missing password and forged success", async () => {
  const requests = [];
  const adapter = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async (url, options) => {
      requests.push({ url, options });
      return { ok: true, status: 200, json: async () => ({
        protocolVersion: 2, deviceId: "other-device", paused: false, wasPaused: true,
      }) };
    },
  });
  await assert.rejects(adapter.resumeDevice("../device", { deviceId: "me", password: PASSWORD }), /id/i);
  await assert.rejects(adapter.resumeDevice("me", { deviceId: "me", password: PASSWORD }), /device|self/i);
  await assert.rejects(adapter.resumeDevice("other-device", { deviceId: "me" }), /password/i);
  assert.equal(requests.length, 0);
  assert.deepEqual(await adapter.resumeDevice("other-device", { deviceId: "me", password: PASSWORD }), {
    protocolVersion: 2, deviceId: "other-device", paused: false, wasPaused: true,
  });
  assert.equal(requests[0].options.redirect, "error");
  assert.equal(requests[0].options.method, "POST");
  const body = JSON.parse(requests[0].options.body);
  assert.deepEqual(body, { deviceId: "me", password: PASSWORD });
  await adapter.resumeDevice("other-device", { deviceId: "me", password: PASSWORD, code: "123456" });
  assert.deepEqual(JSON.parse(requests[1].options.body), {
    deviceId: "me", password: PASSWORD, code: "123456",
  });
  const forged = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({
      protocolVersion: 2, deviceId: "different-device", paused: false, wasPaused: true,
    }) }),
  });
  await assert.rejects(forged.resumeDevice("other-device", {
    deviceId: "me", password: PASSWORD,
  }), /resume response/i);
});

test("#67: pause-review adapter rejects a server response that includes filenames", async () => {
  const adapter = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async () => new Response(JSON.stringify({
      protocolVersion: 2, deviceId: "device-a", paused: true,
      reason: "destructive_burst", limit: 10, windowMs: 60000,
      evidenceAvailable: true,
      destructiveEvents: 2, affectedObjectCount: 1,
      affectedObjects: [{ objectId: "object-a", count: 2 }],
      truncated: false, path: "private-name.txt",
    }), { status: 200, headers: { "content-type": "application/json" } }),
  });
  await assert.rejects(adapter.pauseReview("device-a"), /Unknown sync pause review response field/i);
});

test("#67 P3: pause-review adapter accepts capacity-triggered pause reviews", async () => {
  const expected = {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "capacity_limit", limit: 1, windowMs: 60000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  };
  const adapter = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async () => new Response(JSON.stringify(expected),
      { status: 200, headers: { "content-type": "application/json" } }),
  });
  assert.deepEqual(await adapter.pauseReview("device-a"), expected);
});

test("#67 P3: pause-review adapter accepts an unknown threshold for a legacy object-burst pause", async () => {
  const expected = {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "object_burst", limit: null, windowMs: 60000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  };
  const adapter = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async () => new Response(JSON.stringify(expected),
      { status: 200, headers: { "content-type": "application/json" } }),
  });
  assert.deepEqual(await adapter.pauseReview("device-a"), expected);
});

test("#67: pause-review adapter reports when legacy pause evidence is unavailable", async () => {
  const payload = {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 10, windowMs: 60000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  };
  const responses = [payload, { ...payload, evidenceAvailable: undefined }];
  const adapter = createOpaqueSyncAdapter({ baseUrl: "https://example.invalid",
    fetchImpl: async () => new Response(JSON.stringify(responses.shift()),
      { status: 200, headers: { "content-type": "application/json" } }),
  });
  const expected = {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "destructive_burst", limit: 10, windowMs: 60000,
    evidenceAvailable: false, destructiveEvents: 0, affectedObjectCount: 0,
    affectedObjects: [], truncated: false,
  };
  assert.deepEqual(await adapter.pauseReview("device-a"), expected);
  assert.deepEqual(await adapter.pauseReview("device-a"), expected);
});

test("#67 P3: pause-review transport preserves dot-only device ids", async (t) => {
  const requestedIds = [];
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    const deviceId = url.searchParams.get("deviceId");
    if (req.method !== "GET" || url.pathname !== "/sync/v1/devices/pause-review"
      || deviceId === null) {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }
    requestedIds.push(deviceId);
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      protocolVersion: 2, deviceId, paused: true,
      reason: "destructive_burst", limit: 1, windowMs: 600000,
      evidenceAvailable: true, destructiveEvents: 2, affectedObjectCount: 1,
      affectedObjects: [{ objectId: "object-a", count: 2 }], truncated: false,
    }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));

  const adapter = createOpaqueSyncAdapter({
    baseUrl: `http://127.0.0.1:${server.address().port}`,
  });
  for (const deviceId of [".", ".."]) {
    await t.test(`preserves ${JSON.stringify(deviceId)} as the pause-review device id`, async () => {
      assert.deepEqual(await adapter.pauseReview(deviceId), {
        protocolVersion: 2, deviceId, paused: true,
        reason: "destructive_burst", limit: 1, windowMs: 600000,
        evidenceAvailable: true, destructiveEvents: 2, affectedObjectCount: 1,
        affectedObjects: [{ objectId: "object-a", count: 2 }], truncated: false,
      });
    });
  }
  assert.deepEqual(requestedIds, [".", ".."]);
});

test("#67: private credential stdin rejects oversize, unexpected keys and malformed JSON", async () => {
  await assert.rejects(readResumeCredentials(Readable.from([Buffer.alloc(2049, 32)])), /credentials/i);
  await assert.rejects(readResumeCredentials(Readable.from(['{"password":"ok","key":"leak"}'])), /credentials/i);
  await assert.rejects(readResumeCredentials(Readable.from(['{"password":42}'])), /credentials/i);
  await assert.rejects(readResumeCredentials(Readable.from(['broken-json'])), /credentials/i);
  assert.deepEqual(await readResumeCredentials(Readable.from(['{"password":"ok","code":"123456"}'])),
    { password: "ok", code: "123456" });
});

test("#67 P3: pause review preserves the active per-object window after reopening with a lower limit", async (t) => {
  const root = createPrivateAuthorityFixture("rootark-67-lowered-object-limit-");
  const storagePath = path.join(root, "objects.json");
  const token = crypto.randomBytes(32).toString("base64url");
  const user = { username: "alice", password: bcrypt.hashSync("unused-review-password", 4), sessionVersion: 0 };
  const authenticate = (req, res, next) => {
    if (req.get("authorization") !== `Bearer ${token}`) return res.status(401).json({ error: "Denied" });
    req.user = { username: "alice", permissions: { upload: true, delete: true, listFiles: true } };
    next();
  };
  const servers = [];
  t.after(async () => {
    for (const server of servers) {
      if (server.listening) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
    }
    fs.rmSync(root, { recursive: true, force: true });
  });

  const startServer = async (maxPerObject) => {
    const app = express();
    app.use("/sync/v1", express.json());
    const routes = registerSyncRoutes({ app, storagePath, authenticate,
      requirePermission: () => (_req, _res, next) => next(), bcrypt,
      loadUsers: () => [{ ...user }], saveUsers: () => {}, auditLog: () => {},
      burstGuard: createSyncBurstGuard({ maxDestructive: 20, maxPerObject, windowMs: 600000, env: {} }),
    });
    await routes.ready;
    const server = await new Promise((resolve, reject) => {
      const listening = app.listen(0, "127.0.0.1", () => resolve(listening));
      listening.once("error", reject);
    });
    servers.push(server);
    return { server, baseUrl: `http://127.0.0.1:${server.address().port}` };
  };
  const adapterFor = (baseUrl) => createOpaqueSyncAdapter({ baseUrl,
    fetchImpl: (url, options) => fetch(url, { ...options,
      headers: { ...options.headers, Authorization: `Bearer ${token}` },
    }),
  });

  const initial = await startServer(10);
  const initialAdapter = adapterFor(initial.baseUrl);
  const key = crypto.randomBytes(32);
  let previous = operation(1, "create", null, key);
  assert.equal((await initialAdapter.push(previous)).protocolVersion, 2);
  for (let counter = 2; counter <= 5; counter += 1) {
    const update = protocol.createOperation({
      operation: "update", objectId: "object-1", fileId: "file-1",
      versionId: `lowered-object-limit-${counter}`, operationId: `lowered-object-limit-op-${counter}`,
      deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
      revision: { counter, deviceId: "device-a" }, baseRevision: previous.revision,
      metadata: { path: "file-1.txt" }, plaintext: Buffer.from("owner update"), fileKey: key,
    });
    assert.equal((await initialAdapter.push(update)).protocolVersion, 2);
    previous = update;
  }
  await new Promise((resolve, reject) => initial.server.close((error) => error ? reject(error) : resolve()));

  const reopened = await startServer(2);
  const adapter = adapterFor(reopened.baseUrl);
  const update = protocol.createOperation({
    operation: "update", objectId: "object-1", fileId: "file-1",
    versionId: "lowered-object-limit-6", operationId: "lowered-object-limit-op-6",
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 6, deviceId: "device-a" }, baseRevision: previous.revision,
    metadata: { path: "file-1.txt" }, plaintext: Buffer.from("owner update"), fileKey: key,
  });
  await assert.rejects(adapter.push(update), (error) => error.status === 423);

  const config = path.join(root, "sync-config.json");
  await writePrivateSyncConfig(config, JSON.stringify({ serverUrl: reopened.baseUrl,
    username: "alice", token, deviceId: "device-b" }));
  const review = await runPauseReview(config, "device-a");
  assert.equal(review.status, 0, review.stderr);
  assert.deepEqual(JSON.parse(review.stdout), {
    protocolVersion: 2, deviceId: "device-a", paused: true,
    reason: "object_burst", limit: 2, windowMs: 600000,
    evidenceAvailable: true, destructiveEvents: 5, affectedObjectCount: 1,
    affectedObjects: [{ objectId: "object-1", count: 5 }], truncated: false,
  });
  assert.doesNotMatch(review.stdout + review.stderr, /file-1\.txt|owner update|token|authorization/i);
});
