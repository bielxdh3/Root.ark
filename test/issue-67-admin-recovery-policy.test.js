"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const express = require("express");
const fsp = require("node:fs/promises");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const protocol = require("../sync-client/rootark-sync-protocol");
const { SyncObjectStore, registerSyncRoutes } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");
const { createRequirePermission } = require("../src/middlewares/permissions");

const HOUR = 60 * 60 * 1000;
const DEFAULT_RETENTION = 24 * HOUR;
const key = crypto.randomBytes(32);

function operation(counter, previous, { deviceId = "device-a", objectId = "object-1" } = {}) {
  return protocol.createOperation({
    operation: counter === 1 ? "create" : "update",
    objectId,
    fileId: "file-1",
    versionId: `version-${counter}`,
    operationId: `policy-op-${objectId}-${counter}`,
    deviceId,
    keyEpoch: "epoch-1",
    compartmentId: "private",
    revision: { counter, deviceId },
    ...(previous ? { baseRevision: previous.revision } : {}),
    metadata: { path: "file.txt", name: "file.txt", size: 4 },
    plaintext: Buffer.from(`v${counter}`),
    fileKey: key,
  });
}

async function tempDir(t, prefix) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  return dir;
}

function startHttpServer(app) {
  return new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => resolve(server));
  });
}

async function request(port, route, { method = "GET", body, role = "admin", manageUsers = true } = {}) {
  const response = await fetch(`http://127.0.0.1:${port}${route}`, {
    method,
    headers: {
      "content-type": "application/json",
      "x-test-role": role,
      "x-test-manage-users": manageUsers ? "true" : "false",
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch { payload = text; }
  return { status: response.status, body: payload };
}

test("issue 67 admin policy: only an administrator can read or change sync recovery settings", async (t) => {
  const dir = await tempDir(t, "rootark-issue67-admin-policy-");
  const storagePath = path.join(dir, "objects.json");
  const auditEvents = [];
  const app = express();
  app.use(express.json());
  const route = registerSyncRoutes({
    app,
    storagePath,
    burstGuard: createSyncBurstGuard({ env: {}, maxDestructive: 200, maxPerObject: 16, windowMs: 600000 }),
    auditLog: (eventType, actor, target, action, result, details) => {
      auditEvents.push({ eventType, actor, target, action, result, details });
      return "test-audit-id";
    },
    authenticate: (req, _res, next) => {
      const role = req.headers["x-test-role"] === "admin" ? "admin" : "user";
      req.user = {
        username: role === "admin" ? "admin" : "delegated-manager",
        role,
        // A delegated manager has manageUsers but must still be refused by the admin-only gate.
        permissions: { manageUsers: req.headers["x-test-manage-users"] !== "false" },
        sessionVersion: 0,
      };
      next();
    },
    requirePermission: createRequirePermission(),
  });
  await route.ready;
  const server = await startHttpServer(app);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  const validPolicy = {
    recoveryRetentionMs: 2 * HOUR,
    maxDestructive: 50,
    maxPerObject: 8,
    burstWindowMs: 120_000,
  };

  for (const caller of [
    { role: "user", manageUsers: true },
    { role: "user", manageUsers: false },
    { role: "admin", manageUsers: false },
  ]) {
    assert.equal((await request(port, "/admin/sync-recovery", caller)).status, 403);
    assert.equal((await request(port, "/admin/sync-recovery", { method: "PUT", body: validPolicy, ...caller })).status, 403);
    assert.equal(auditEvents.length, 0, "refused callers never produce a policy change audit");
  }
  const defaults = (await request(port, "/admin/sync-recovery")).body;
  assert.equal(defaults.maxDestructive, 200);
  assert.equal(defaults.maxPerObject, 16);
  assert.equal(defaults.burstWindowMs, 600000);
  assert.equal(defaults.defaults.maxDestructive, 200);
  assert.equal(defaults.defaults.maxPerObject, 16);
  assert.equal(defaults.minimums.recoveryRetentionMs, HOUR);

  for (const invalid of [
    {},
    { ...validPolicy, extra: true },
    { ...validPolicy, recoveryRetentionMs: HOUR - 1 },
    { ...validPolicy, recoveryRetentionMs: 365 * 24 * HOUR + 1 },
    { ...validPolicy, recoveryRetentionMs: "7200000" },
    { ...validPolicy, recoveryRetentionMs: HOUR + 0.5 },
    { ...validPolicy, maxDestructive: 0 },
    { ...validPolicy, maxPerObject: 10001 },
    { ...validPolicy, burstWindowMs: 59999 },
  ]) {
    assert.equal((await request(port, "/admin/sync-recovery", { method: "PUT", body: invalid })).status, 400,
      `invalid policy must be rejected server-side: ${JSON.stringify(invalid)}`);
  }
  assert.equal(auditEvents.length, 0, "rejected input never persists or audits a policy change");

  const updated = await request(port, "/admin/sync-recovery", { method: "PUT", body: validPolicy });
  assert.equal(updated.status, 200);
  assert.deepEqual(updated.body, {
    ...validPolicy,
    defaults: defaults.defaults,
    minimums: defaults.minimums,
  });
  assert.equal(auditEvents.length, 1);
  assert.equal(auditEvents[0].eventType, "sync.recovery.policy_changed");
  assert.equal(auditEvents[0].action, "updated");
  assert.equal(auditEvents[0].result, "success");
  assert.equal(auditEvents[0].actor.username, "admin");
  assert.equal(auditEvents[0].actor.role, "admin");
  assert.deepEqual(auditEvents[0].details.previous, {
    recoveryRetentionMs: defaults.recoveryRetentionMs,
    maxDestructive: 200,
    maxPerObject: 16,
    burstWindowMs: 600000,
  });
  assert.deepEqual(auditEvents[0].details.current, validPolicy);
  assert.doesNotMatch(JSON.stringify(auditEvents[0]), /ciphertext|plaintext|fileKey|secret/);

  const restarted = await new SyncObjectStore(storagePath, {
    burstGuard: createSyncBurstGuard({ env: {}, maxDestructive: 200, maxPerObject: 16, windowMs: 600000 }),
    retentionMs: DEFAULT_RETENTION,
  }).open();
  const effective = restarted.effectiveRecoveryPolicy(restarted.readSnapshot());
  assert.equal(effective.recoveryRetentionMs, validPolicy.recoveryRetentionMs);
  assert.equal(effective.maxDestructive, validPolicy.maxDestructive);
  assert.equal(effective.maxPerObject, validPolicy.maxPerObject);
  assert.equal(effective.burstWindowMs, validPolicy.burstWindowMs);
});

test("issue 67 admin policy: PUT returns the committed policy even while another writer holds the lock", async (t) => {
  const dir = await tempDir(t, "rootark-issue67-admin-policy-lock-");
  const storagePath = path.join(dir, "objects.json");
  const app = express();
  app.use(express.json());
  const route = registerSyncRoutes({
    app,
    storagePath,
    burstGuard: createSyncBurstGuard({ env: {}, maxDestructive: 200, maxPerObject: 16, windowMs: 600000 }),
    authenticate: (req, _res, next) => {
      req.user = { username: "admin", role: "admin", permissions: { manageUsers: true }, sessionVersion: 0 };
      next();
    },
    requirePermission: createRequirePermission(),
  });
  await route.ready;
  const server = await startHttpServer(app);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  const lockPath = `${storagePath}.writer-lock`;
  const originalSet = route.store.setRecoveryPolicy.bind(route.store);
  route.store.setRecoveryPolicy = async (policy) => {
    const change = await originalSet(policy);
    await fsp.writeFile(lockPath, "another-writer");
    return change;
  };
  const policy = {
    recoveryRetentionMs: 2 * HOUR,
    maxDestructive: 50,
    maxPerObject: 8,
    burstWindowMs: 120_000,
  };
  const updated = await request(port, "/admin/sync-recovery", { method: "PUT", body: policy });
  assert.equal(updated.status, 200, "the committed PUT succeeds while a concurrent writer owns the lock");
  assert.deepEqual(updated.body, {
    ...policy,
    defaults: { recoveryRetentionMs: DEFAULT_RETENTION, maxDestructive: 200, maxPerObject: 16, burstWindowMs: 600000 },
    minimums: { recoveryRetentionMs: HOUR, maxDestructive: 1, maxPerObject: 1, burstWindowMs: 60000 },
  }, "the response carries the policy the PUT committed, not a later reread");
  assert.equal((await request(port, "/admin/sync-recovery")).status, 503,
    "the lock really blocks a follow-up snapshot read");
});

test("issue 67 admin policy: lowering retention never shortens existing versions and applies to new writes", async (t) => {
  const dir = await tempDir(t, "rootark-issue67-policy-retention-");
  const storagePath = path.join(dir, "objects.json");
  let clock = 1_700_000_000_000;
  const burstGuard = createSyncBurstGuard({ env: {}, maxDestructive: 1000, maxPerObject: 1000, windowMs: 600000 });
  const store = await new SyncObjectStore(storagePath, {
    burstGuard, retentionMs: DEFAULT_RETENTION, now: () => clock,
  }).open();
  const versions = [];
  for (let counter = 1; counter <= 32; counter += 1) {
    const record = operation(counter, versions.at(-1) || null);
    assert.equal((await store.put("alice", record)).kind, "stored");
    versions.push(record);
  }
  const lowered = {
    recoveryRetentionMs: HOUR,
    maxDestructive: 1000,
    maxPerObject: 1000,
    burstWindowMs: 600000,
  };
  await store.setRecoveryPolicy(lowered);
  // Lower values persist across a restart even when the new process is configured with the old default.
  const reopened = await new SyncObjectStore(storagePath, {
    burstGuard, retentionMs: DEFAULT_RETENTION, now: () => clock,
  }).open();
  assert.equal(reopened.effectiveRecoveryPolicy(reopened.readSnapshot()).recoveryRetentionMs, HOUR);

  clock += 2 * HOUR;
  const beforeOldWindow = operation(33, versions.at(-1));
  assert.equal((await reopened.put("alice", beforeOldWindow)).kind, "retention_capacity",
    "the shorter window cannot free versions stored under the former 24h protection");
  assert.equal(reopened.historyWithRetention("alice", "object-1").versions.length, 32);
  assert.deepEqual(reopened.historyWithRetention("alice", "object-1").versionRetention[0], {
    nominalExpiresAt: 1_700_000_000_000 + DEFAULT_RETENTION,
    retentionExpired: false,
    retainedByPausedDevice: false,
  });

  clock = 1_700_000_000_000 + DEFAULT_RETENTION + 1;
  assert.equal((await reopened.put("alice", beforeOldWindow)).kind, "stored");
  const after = reopened.historyWithRetention("alice", "object-1");
  assert.equal(after.versions.length, 32);
  assert.equal(after.versions[0].versionId, "version-2", "only the old window's expired oldest version is pruned");
  assert.equal(after.versions.at(-1).versionId, beforeOldWindow.versionId);
  assert.deepEqual(after.versionRetention.at(-1), {
    nominalExpiresAt: clock + HOUR,
    retentionExpired: false,
    retainedByPausedDevice: false,
  });
  assert.equal(after.versionRetention.some((entry) => entry.nominalExpiresAt === clock + DEFAULT_RETENTION), false,
    "versions written after the change use the new shorter protection deadline");
});

test("issue 67 admin policy: raising retention extends existing versions and a later reduction keeps that extension", async (t) => {
  const dir = await tempDir(t, "rootark-issue67-policy-raise-");
  const storagePath = path.join(dir, "objects.json");
  const start = 1_700_000_000_000;
  let clock = start;
  const burstGuard = createSyncBurstGuard({ env: {}, maxDestructive: 1000, maxPerObject: 1000, windowMs: 600000 });
  const store = await new SyncObjectStore(storagePath, {
    burstGuard, retentionMs: DEFAULT_RETENTION, now: () => clock,
  }).open();
  const versions = [];
  for (let counter = 1; counter <= 32; counter += 1) {
    const record = operation(counter, versions.at(-1) || null);
    assert.equal((await store.put("alice", record)).kind, "stored");
    versions.push(record);
  }
  const week = 7 * 24 * HOUR;
  clock += 2 * DEFAULT_RETENTION;
  const raised = {
    recoveryRetentionMs: week,
    maxDestructive: 1000,
    maxPerObject: 1000,
    burstWindowMs: 600000,
  };
  await store.setRecoveryPolicy(raised);
  const beforeOverflow = store.historyWithRetention("alice", "object-1");
  assert.equal(beforeOverflow.versionRetention.length, 32);
  assert.ok(beforeOverflow.versionRetention.every((entry) =>
    entry.nominalExpiresAt === start + week && entry.retentionExpired === false),
  "the raised window protects existing versions even after their old 24h deadline passed");
  const next = operation(33, versions.at(-1));
  assert.equal((await store.put("alice", next)).kind, "retention_capacity",
    "in-window versions cannot be pruned after raising the retention window");
  assert.equal(store.historyWithRetention("alice", "object-1").versions.length, 32);

  await store.setRecoveryPolicy({ ...raised, recoveryRetentionMs: HOUR });
  const afterReduction = store.historyWithRetention("alice", "object-1");
  assert.ok(afterReduction.versionRetention.every((entry) =>
    entry.nominalExpiresAt === start + week && entry.retentionExpired === false),
  "lowering again does not shorten protection already extended for existing versions");
  assert.equal((await store.put("alice", next)).kind, "retention_capacity");

  clock = start + week + 1;
  assert.equal((await store.put("alice", next)).kind, "stored");
  const after = store.historyWithRetention("alice", "object-1");
  assert.equal(after.versions.length, 32);
  assert.equal(after.versions[0].versionId, "version-2");
  assert.equal(after.versionRetention.at(-1).nominalExpiresAt, clock + HOUR,
    "new writes use the active shorter policy deadline");
});

test("issue 67 admin policy: changed pause limits govern future pauses and never clear an existing pause", async (t) => {
  const dir = await tempDir(t, "rootark-issue67-policy-burst-");
  const storagePath = path.join(dir, "objects.json");
  let clock = 1_700_000_000_000;
  const store = await new SyncObjectStore(storagePath, {
    burstGuard: createSyncBurstGuard({ env: {} }),
    retentionMs: DEFAULT_RETENTION,
    now: () => clock,
  }).open();
  const created = operation(1);
  assert.equal((await store.put("alice", created)).kind, "stored");
  await store.setRecoveryPolicy({
    recoveryRetentionMs: DEFAULT_RETENTION,
    maxDestructive: 100,
    maxPerObject: 1,
    burstWindowMs: 60_000,
  });
  const second = operation(2, created);
  const third = operation(3, second);
  assert.equal((await store.put("alice", second)).kind, "stored");
  const paused = await store.put("alice", third);
  assert.equal(paused.kind, "paused");
  assert.equal(paused.newlyPaused, true);
  assert.equal(paused.limit, 1);
  assert.equal(paused.windowMs, 60_000);
  assert.ok(store.readSnapshot().users.alice.pausedDevices["d:device-a"]);

  await store.setRecoveryPolicy({
    recoveryRetentionMs: DEFAULT_RETENTION,
    maxDestructive: 200,
    maxPerObject: 16,
    burstWindowMs: 600_000,
  });
  assert.ok(store.readSnapshot().users.alice.pausedDevices["d:device-a"],
    "raising limits must not silently clear an existing device pause");
  const stillPaused = await store.put("alice", operation(3, second));
  assert.equal(stillPaused.kind, "paused");
  assert.equal(stillPaused.newlyPaused, false);

  assert.deepEqual(await store.resumeDevice("alice", "device-a"), { wasPaused: true });
  clock += 1;
  assert.equal((await store.put("alice", operation(3, second))).kind, "stored",
    "after explicit resume, the raised limit admits new destructive operations");
});


test("issue 67 admin policy: admin UI renders recovery settings only for role admin", async () => {
  const source = await fsp.readFile(path.join(__dirname, "..", "public", "client", "rootark-management.js"), "utf8");
  async function render(user, options = {}) {
    const elements = new Map();
    const policyRequests = [];
    const putPolicies = [];
    let resolvePut = null;
    const putGate = options.deferPut ? new Promise((resolve) => { resolvePut = resolve; }) : null;
    const policyDefaults = {
      recoveryRetentionMs: DEFAULT_RETENTION, maxDestructive: 200, maxPerObject: 16, burstWindowMs: 600000,
    };
    const policyMinimums = { recoveryRetentionMs: HOUR, maxDestructive: 1, maxPerObject: 1, burstWindowMs: 60000 };
    const element = (id) => {
      if (!elements.has(id)) {
        elements.set(id, {
          id,
          innerHTML: "",
          hidden: false,
          disabled: false,
          textContent: "",
          className: "",
          listeners: {},
          value: id === "new-role" ? "user" : "",
          addEventListener(type, handler) { (this.listeners[type] ||= []).push(handler); },
          setAttribute(name, value) { this[name] = value; },
          querySelector() { return null; },
          reset() {},
        });
      }
      return elements.get(id);
    };
    const target = { innerHTML: "", addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; } };
    const context = {
      FormData: class { get() { return null; } },
      document: {
        body: { dataset: { rootarkView: "admin" } },
        getElementById(id) {
          if (id === "page-content") return target;
          if (id.startsWith("sync-recovery") && user.role !== "admin") return null;
          return element(id);
        },
      },
      window: {
        setInterval: () => 0,
        addEventListener() {},
        RootarkApi: {
          async get(route) {
            if (route === "/admin/sync-recovery") {
              policyRequests.push(route);
              return { ...policyDefaults, defaults: { ...policyDefaults }, minimums: { ...policyMinimums } };
            }
            if (route === "/users") return [user];
            return [];
          },
          async put(route, body) {
            if (route !== "/admin/sync-recovery") return {};
            putPolicies.push(JSON.parse(JSON.stringify(body)));
            const response = { ...body, defaults: { ...policyDefaults }, minimums: { ...policyMinimums } };
            if (putGate) await putGate;
            return response;
          },
          query(route) { return route; },
        },
        RootarkUI: {
          async getSession() { return user; },
          mount() { return target; },
          escape: (value) => String(value),
          roleLabel: (role) => String(role),
          formatDate: () => "",
          formatBytes: () => "",
          toast() {},
          redirectToLogin() {},
        },
      },
    };
    vm.runInNewContext(source, context);
    await new Promise((resolve) => setTimeout(resolve, 20));
    return { target, policyRequests, putPolicies, elements, resolvePut };
  }

  const admin = await render({ username: "admin", role: "admin", permissions: { manageUsers: true } });
  const section = admin.target.innerHTML.match(/<section[^>]*id="sync-recovery-section"[\s\S]*?<\/section>/)?.[0];
  assert.ok(section, "the admin screen includes the recovery settings section");
  assert.deepEqual(admin.policyRequests, ["/admin/sync-recovery"]);
  assert.doesNotMatch(section, /<p(?![^>]*\bhidden\b)/, "recovery section has no visible filler text");
  assert.doesNotMatch(section, /feedback-warning|notice|alert/, "weaker-value warning is plain text with no nested alert border");
  assert.match(section, /<p id="sync-recovery-warning"[^>]*aria-live="polite"/,
    "the weaker-value warning is announced to assistive technology");
  assert.match(section, /<p id="sync-recovery-feedback"[^>]*aria-live="polite"/);

  const submit = admin.elements.get("sync-recovery-form").listeners.submit?.[0];
  assert.equal(typeof submit, "function");
  await submit({ preventDefault() {} });
  assert.deepEqual(admin.putPolicies, [{
    recoveryRetentionMs: DEFAULT_RETENTION,
    maxDestructive: 200,
    maxPerObject: 16,
    burstWindowMs: 600000,
  }]);
  const savedFeedback = admin.elements.get("sync-recovery-feedback");
  assert.equal(savedFeedback.textContent, "Política salva.", "saving announces confirmation to screen readers");
  assert.equal(savedFeedback.className, "visually-hidden", "confirmation stays out of the visible UI");
  assert.equal(savedFeedback.hidden, false);
  assert.equal(savedFeedback.role, "status");

  const pending = await render({ username: "admin", role: "admin", permissions: { manageUsers: true } }, { deferPut: true });
  const pendingSubmit = pending.elements.get("sync-recovery-form").listeners.submit?.[0];
  const pendingSave = pendingSubmit({ preventDefault() {} });
  const recoveryFields = ["sync-recovery-retention-hours", "sync-recovery-window-minutes", "sync-recovery-max-destructive", "sync-recovery-max-per-object"];
  for (const id of recoveryFields) {
    assert.equal(pending.elements.get(id).disabled, true, `${id} is locked while the policy save is pending`);
  }
  pending.resolvePut();
  await pendingSave;
  for (const id of recoveryFields) {
    assert.equal(pending.elements.get(id).disabled, false, `${id} is editable again after the save settles`);
  }
  assert.equal(pending.elements.get("sync-recovery-feedback").textContent, "Política salva.");

  const delegated = await render({ username: "manager", role: "user", permissions: { manageUsers: true } });
  assert.doesNotMatch(delegated.target.innerHTML, /id="sync-recovery-section"/);
  assert.doesNotMatch(delegated.target.innerHTML, /id="sync-recovery-form"/);
  assert.deepEqual(delegated.policyRequests, [], "non-admin UI never requests admin recovery policy");
});
