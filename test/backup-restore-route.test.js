const assert = require("node:assert/strict");
const express = require("express");
const http = require("node:http");
const { once } = require("node:events");
const { rateLimit } = require("express-rate-limit");
const test = require("node:test");
const registerBackupRoutesImpl = require("../src/routes/backups");
const testRestoreRequestBudget = rateLimit({ windowMs: 60_000, limit: 1_000 });

function registerBackupRoutes(app, context) {
  assert.equal(typeof context.restoreRequestBudget, "function",
    "every backup route test must provide its restore request budget");
  const validatingApp = new Proxy(app, {
    get(target, method, receiver) {
      const register = Reflect.get(target, method, receiver);
      if (!new Set(["get", "post", "delete"]).has(method)) return register;
      return (route, ...handlers) => {
        assert.ok(handlers.every((handler) => typeof handler === "function"),
          `${route} must register only callable handlers`);
        return register.call(target, route, ...handlers);
      };
    },
  });
  return registerBackupRoutesImpl(validatingApp, context);
}

test("restore route applies its request budget after the existing authorization gates", () => {
  const routes = new Map();
  const authenticate = () => {};
  const requireBackupAccess = () => {};
  const backupCreateRequestBudget = () => {};
  const restoreRequestBudget = () => {};
  registerBackupRoutes({
    get() {},
    post(route, ...handlers) { routes.set(route, handlers); },
    delete() {},
  }, {
    auditLog() {},
    authenticate,
    backupService: {},
    backupCreateRequestBudget,
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess,
    restoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });

  const handlers = routes.get("/backups/:id/restore");
  assert.equal(handlers[0], authenticate);
  assert.equal(handlers[1], requireBackupAccess);
  assert.equal(typeof handlers[2], "function", "the existing strict-mode deny gate remains in place");
  assert.equal(handlers[3], restoreRequestBudget);
  assert.equal(typeof handlers[4], "function", "the restore handler remains after the budget");

  const createHandlers = routes.get("/backups");
  assert.equal(createHandlers[0], authenticate);
  assert.equal(createHandlers[1], requireBackupAccess);
  assert.equal(createHandlers[3], backupCreateRequestBudget,
    "manual backup creation must have a dedicated operation budget after authorization");
  assert.equal(typeof createHandlers[4], "function", "the create handler remains after its request budget");
});

test("restore request budget follows authorization and preserves success and refusal responses", async (t) => {
  const app = express();
  app.use(express.json());
  const restoreRequestBudget = rateLimit({
    windowMs: 60_000,
    limit: 2,
    standardHeaders: true,
    legacyHeaders: false,
  });
  registerBackupRoutes(app, {
    auditLog() {},
    authenticate(req, res, next) {
      if (req.get("authorization") !== "Bearer fixture") return res.status(401).json({ error: "unauthorized" });
      req.user = { username: "fixture-manager" };
      return next();
    },
    backupService: {},
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess(req, res, next) {
      if (req.user?.username !== "fixture-manager") return res.status(403).json({ error: "forbidden" });
      return next();
    },
    restoreRequestBudget,
    restoreService: {
      async restoreBackup(id, options) {
        if (options.confirmation !== "RESTORE") {
          throw Object.assign(new Error("Confirmacao invalida. Digite RESTORE para restaurar."), {
            code: "RESTORE_CONFIRMATION_INVALID",
          });
        }
        return { backup: { id }, preRestore: { id: "pre-restore" }, restartRecommended: true };
      },
      getWholeRestorePhase() { return null; },
    },
    waitForRequestQuiescence: async () => true,
  });

  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const port = server.address().port;
  async function request(authorization, confirmation) {
    const body = confirmation === undefined ? null : JSON.stringify({ confirmation });
    return new Promise((resolve, reject) => {
      const req = http.request({
        host: "127.0.0.1",
        port,
        path: "/backups/fixture/restore",
        method: "POST",
        headers: {
          ...(authorization ? { authorization } : {}),
          ...(body ? { "content-type": "application/json", "content-length": Buffer.byteLength(body) } : {}),
        },
      }, (res) => {
        res.resume();
        res.once("end", () => resolve({ status: res.statusCode, headers: res.headers }));
      });
      req.once("error", reject);
      req.end(body);
    });
  }

  const denied = await Promise.all([request(null), request(null), request(null)]);
  assert.deepEqual(denied.map((response) => response.status), [401, 401, 401]);
  assert.equal((await request("Bearer fixture", "RESTORE")).status, 200,
    "the authorized normal restore path remains available within budget");
  assert.equal((await request("Bearer fixture", "NO")).status, 400,
    "an authorized invalid confirmation retains its existing refusal");
  const limited = await request("Bearer fixture", "NO");
  assert.equal(limited.status, 429);
  assert.equal(limited.headers["ratelimit-limit"], "2");
});

test("created backup with a post-processing failure returns a structured warning", async () => {
  let createHandler;
  const auditEvents = [];
  const backup = { id: "00000000-0000-4000-8000-000000000001", filename: "fixture.zip", status: "success" };
  const failure = Object.assign(new Error("internal storage path and failure details"), {
    backup,
    backupHistoryState: "durable",
    backupOperationState: "created-post-processing-failed",
    code: "RETENTION_LOCK_FAILED",
  });
  registerBackupRoutes({
    get() {},
    post(route, ...handlers) {
      if (route === "/backups") createHandler = handlers.at(-1);
    },
    delete() {},
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: { async createBackup() { throw failure; } },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });

  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await createHandler({ body: {}, user: { username: "fixture-manager" } }, response);

  assert.equal(response.statusCode, 201);
  assert.equal(response.body.backup.id, backup.id);
  assert.equal(response.body.backupOperationState, "created-post-processing-failed");
  assert.match(response.body.warning, /backup criado/i);
  assert.equal(JSON.stringify(response.body).includes("internal storage path"), false);
  assert.equal(auditEvents.at(-1)[0], "backup.created");
  assert.equal(auditEvents.at(-1)[4], "partial");
  assert.equal(JSON.stringify(auditEvents.at(-1)[5]).includes("internal storage path"), false);
});

test("failed backup creation returns a stable error without filesystem details in response or audit", async () => {
  let createHandler;
  const auditEvents = [];
  const internalPath = "E:\\private-runtime\\data\\backup-history.json";
  const failure = Object.assign(new Error(`EACCES: permission denied, opening '${internalPath}'`), { code: "EACCES" });
  registerBackupRoutes({
    get() {},
    post(route, ...handlers) { if (route === "/backups") createHandler = handlers.at(-1); },
    delete() {},
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: { async createBackup() { throw failure; } },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });

  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await createHandler({ body: {}, user: { username: "fixture-manager" } }, response);

  assert.equal(response.statusCode, 500);
  assert.deepEqual(response.body, { error: "Não foi possível criar o backup." });
  assert.equal(auditEvents.at(-1)[0], "backup.failed");
  assert.deepEqual(auditEvents.at(-1)[5], { errorCode: "EACCES" });
  assert.equal(JSON.stringify(response.body).includes(internalPath), false);
  assert.equal(JSON.stringify(auditEvents.at(-1)).includes(internalPath), false);
});

test("committed restore cleanup failure returns restart-required service unavailable", async () => {
  let restoreHandler;
  const auditEvents = [];
  registerBackupRoutes({
    get() {},
    post(route, ...handlers) {
      if (route === "/backups/:id/restore") restoreHandler = handlers.at(-1);
    },
    delete() {},
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: {},
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {
      async restoreBackup() { throw new Error("injected staging cleanup failure"); },
      getWholeRestorePhase() { return "restart_required"; },
    },
    waitForRequestQuiescence: async () => true,
  });

  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await restoreHandler({ params: { id: "00000000-0000-4000-8000-000000000000" }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }, response);

  assert.equal(response.statusCode, 503);
  assert.equal(response.body.restartRequired, true);
  assert.equal(response.body.cleanupPending, true);
  assert.match(response.body.error, /limpeza temporária falhou/);
  assert.deepEqual(auditEvents.map(([type]) => type), ["backup.restore.started"],
    "a committed restore must never emit a forged failure audit while its coordinator remains active");
});

test("backup restore revalidates current authorization after request quiescence", async (t) => {
  const cases = [
    { name: "revoked session", status: 401, error: "Sessao invalida ou expirada" },
    { name: "removed backup permission", status: 403, error: "Permissao negada: manageBackups" },
    { name: "unavailable authorization store", status: 503, error: "Autorizacao indisponivel" },
  ];

  for (const scenario of cases) {
    await t.test(scenario.name, async () => {
      let restoreHandler;
      let releaseQuiescence;
      let markQuiescenceEntered;
      let authorizationRevoked = false;
      let restoreContinuedPastQuiescence = false;
      const quiescence = new Promise((resolve) => { releaseQuiescence = resolve; });
      const quiescenceEntered = new Promise((resolve) => { markQuiescenceEntered = resolve; });
      const auditEvents = [];

      registerBackupRoutes({
        get() {},
        post(route, ...handlers) {
          if (route === "/backups/:id/restore") restoreHandler = handlers.at(-1);
        },
        delete() {},
      }, {
        auditLog(...event) { auditEvents.push(event); },
        authenticate() {},
        backupService: {},
        getAuditActor() { return { username: "fixture-manager" }; },
        requireBackupAccess() {},
        restoreRequestBudget: testRestoreRequestBudget,
        revalidateBackupAccess() {
          return authorizationRevoked ? scenario : null;
        },
        restoreService: {
          async restoreBackup(_id, options) {
            await options.waitForRequestQuiescence();
            await options.revalidateAuthorization();
            restoreContinuedPastQuiescence = true;
            return {
              backup: { id: "selected-backup" },
              preRestore: { id: "pre-restore-backup" },
              restartRecommended: true,
            };
          },
          getWholeRestorePhase() { return null; },
        },
        waitForRequestQuiescence: async () => {
          markQuiescenceEntered();
          await quiescence;
        },
      });

      const response = {
        statusCode: null,
        body: null,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return this; },
      };
      const restore = restoreHandler({
        params: { id: "selected-backup" },
        body: { confirmation: "RESTORE" },
        user: { username: "fixture-manager", permissions: { manageBackups: true }, sessionVersion: 0 },
      }, response);

      await quiescenceEntered;
      authorizationRevoked = true;
      releaseQuiescence();
      await restore;

      assert.equal(response.statusCode, scenario.status);
      assert.deepEqual(response.body, { error: scenario.error });
      assert.equal(restoreContinuedPastQuiescence, false, "restore must stop before its first mutation if current authorization cannot be confirmed");
      assert.equal(auditEvents.at(-1)[0], "backup.restore.failed");
      assert.equal(auditEvents.at(-1)[5].error, "RESTORE_AUTHORIZATION_REVOKED");
      assert.equal(auditEvents.some((event) => event[0] === "backup.restore.completed"), false);
    });
  }
});

test("backup restore reports a sanitized 503 when authorization cleanup is pending", async () => {
  let restoreHandler;
  const auditEvents = [];
  registerBackupRoutes({
    get() {},
    post(route, ...handlers) { if (route === "/backups/:id/restore") restoreHandler = handlers.at(-1); },
    delete() {},
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: {},
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    revalidateBackupAccess() { return null; },
    restoreService: {
      async restoreBackup() {
        throw Object.assign(new Error("Autorizacao revogada; a limpeza do backup temporario esta pendente"), {
          code: "RESTORE_AUTHORIZATION_REVOKED",
          statusCode: 503,
          authorizationCleanupPending: true,
        });
      },
      getWholeRestorePhase() { return null; },
    },
    waitForRequestQuiescence: async () => {},
  });

  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await restoreHandler({ params: { id: "selected-backup" }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }, response);

  assert.equal(response.statusCode, 503);
  assert.deepEqual(response.body, {
    error: "Autorizacao revogada; a limpeza do backup temporario esta pendente",
    cleanupPending: true,
  });
  assert.equal(auditEvents.at(-1)[5].error, "RESTORE_AUTHORIZATION_REVOKED");
  assert.equal(auditEvents.at(-1)[5].cleanupPending, true);
  assert.doesNotMatch(JSON.stringify(auditEvents), /private cleanup failure|EIO/i);
});

test("backup responses do not expose archive paths or pending restore metadata", async () => {
  const gets = new Map();
  const posts = new Map();
  const deletes = new Map();
  const stored = {
    id: "00000000-0000-4000-8000-000000000001",
    filename: "fixture.zip",
    type: "manual",
    status: "success",
    createdBy: "fixture-manager",
    createdAt: "2026-01-01T00:00:00.0000000Z",
    finishedAt: "2026-01-01T00:00:05.0000000Z",
    sizeBytes: 12,
    checksum: "a".repeat(64),
    metadata: {
      manifest: { included_files: [{ path: "uploads/root/alice-private.txt", size: 1 }] },
      restoreSync: { state: "pending", entries: [{ folderId: "root", name: "alice-private.txt" }] },
    },
  };
  registerBackupRoutes({
    get(route, ...routeHandlers) { gets.set(route, routeHandlers.at(-1)); },
    post(route, ...routeHandlers) { posts.set(route, routeHandlers.at(-1)); },
    delete(route, ...routeHandlers) { deletes.set(route, routeHandlers.at(-1)); },
  }, {
    auditLog() {},
    authenticate() {},
    backupService: {
      listBackups() { return [stored]; },
      latestStatus() { return stored; },
      async createBackup() { return stored; },
      async deleteBackup() { return stored; },
    },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    revalidateBackupAccess() { return null; },
    restoreService: {
      async restoreBackup() { return { backup: stored, preRestore: stored, restartRecommended: false }; },
      getWholeRestorePhase() { return null; },
    },
    waitForRequestQuiescence: async () => true,
  });
  const response = () => ({
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { if (this.statusCode === null) this.statusCode = 200; this.body = body; return this; },
  });
  for (const [label, handler, request] of [
    ["GET /backups", gets.get("/backups"), {}],
    ["GET /backups/latest-status", gets.get("/backups/latest-status"), {}],
    ["POST /backups", posts.get("/backups"), { body: {}, user: { username: "fixture-manager" } }],
    ["POST /backups/:id/restore", posts.get("/backups/:id/restore"), { params: { id: stored.id }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }],
    ["DELETE /backups/:id", deletes.get("/backups/:id"), { params: { id: stored.id }, user: { username: "fixture-manager" } }],
  ]) {
    const res = response();
    await handler(request, res);
    assert.ok([200, 201].includes(res.statusCode), label + " answered " + res.statusCode);
    assert.equal(JSON.stringify(res.body).includes("alice-private.txt"), false, label + " must not expose file names");
    assert.equal(JSON.stringify(res.body).includes("restoreSync"), false, label + " must not expose pending restore metadata");
  }
});

test("a post-processing backup warning also omits stored metadata", async () => {
  let createHandler;
  const stored = {
    id: "00000000-0000-4000-8000-000000000002",
    filename: "fixture.zip",
    status: "success",
    metadata: { restoreSync: { entries: [{ folderId: "root", name: "alice-private.txt" }] } },
  };
  const failure = Object.assign(new Error("internal failure"), {
    backup: stored,
    backupHistoryState: "durable",
    backupOperationState: "created-history-durability-uncertain",
    code: "RETENTION_LOCK_FAILED",
  });
  registerBackupRoutes({
    get() {},
    post(route, ...routeHandlers) { if (route === "/backups") createHandler = routeHandlers.at(-1); },
    delete() {},
  }, {
    auditLog() {},
    authenticate() {},
    backupService: { async createBackup() { throw failure; } },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });
  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await createHandler({ body: {}, user: { username: "fixture-manager" } }, response);
  assert.equal(response.statusCode, 201);
  assert.equal(response.body.backup.id, stored.id);
  assert.equal(JSON.stringify(response.body).includes("alice-private.txt"), false);
});

test("whole-instance archive downloads are denied for GET and HEAD", async () => {
  let downloadHandler;
  const auditEvents = [];
  let lookupCalls = 0;
  registerBackupRoutes({
    get(route, ...handlers) {
      if (route === "/backups/:id/download") downloadHandler = handlers.at(-1);
    },
    post() {},
    delete() {},
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: {
      getBackupOrThrow(id) { lookupCalls += 1; return { backup: { id, filename: "fixture.zip" }, archivePath: "/fixture.zip" }; },
    },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });

  for (const method of ["HEAD", "GET"]) {
    const response = {
      statusCode: null,
      headers: {},
      body: null,
      status(code) { this.statusCode = code; return this; },
      set(name, value) { this.headers[name.toLowerCase()] = value; return this; },
      json(body) { this.body = body; return this; },
    };
    await downloadHandler({ method, params: { id: "fixture-id" } }, response);
    assert.equal(response.statusCode, 403);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.deepEqual(response.body, { error: "Download de backup integral indisponivel pelo aplicativo." });
  }
  assert.equal(lookupCalls, 0, "denial happens before opening the whole-instance archive");
  assert.equal(auditEvents.filter((event) => event[0] === "backup.download.blocked").length, 2);
});

test("backup route failures return generic server errors and retain sanitized diagnostics", async () => {
  const handlers = new Map();
  const auditEvents = [];
  const diagnostics = [];
  const internalPath = "C:\\Users\\Jane Doe\\Root.ark\\data\\backup.zip";
  const internalUncPath = "\\\\fixture-host\\private-share\\Jane Doe\\Root.ark\\data\\backup.zip";
  let restoreFailure = null;
  const fail = (statusCode) => Object.assign(new Error(`mocked EIO while reading ${internalPath} and ${internalUncPath}`), {
    code: "EIO",
    ...(statusCode ? { statusCode } : {}),
  });
  registerBackupRoutes({
    get(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    post(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    delete(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
  }, {
    auditLog(...event) { auditEvents.push(event); },
    authenticate() {},
    backupService: {
      async createBackup() { throw fail(); },
      getBackupOrThrow() { throw fail(); },
      async deleteBackup() { throw fail(); },
    },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    revalidateBackupAccess() { return null; },
    restoreService: {
      async getBackupManifest() { throw fail(503); },
      async restoreBackup() { throw restoreFailure || fail(); },
      getWholeRestorePhase() { return null; },
    },
    waitForRequestQuiescence: async () => true,
  });

  const requests = [
    ["POST", "/backups", { body: {}, user: { username: "fixture-manager" } }, 500, "Não foi possível criar o backup."],
    ["GET", "/backups/:id/manifest", { params: { id: "fixture-id" } }, 503, "Nao foi possivel carregar o manifesto do backup."],
    ["POST", "/backups/:id/restore", { params: { id: "fixture-id" }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }, 500, "Nao foi possivel restaurar o backup."],
    ["DELETE", "/backups/:id", { params: { id: "fixture-id" } }, 500, "Nao foi possivel excluir o backup."],
  ];
  const originalConsoleError = console.error;
  console.error = (...args) => diagnostics.push(args.join(" "));
  try {
    for (const [_method, route, request, expectedStatus, expectedError] of requests) {
      const response = {
        statusCode: null,
        body: null,
        status(code) { this.statusCode = code; return this; },
        json(body) { this.body = body; return this; },
      };
      await handlers.get(route)(request, response);
      assert.equal(response.statusCode, expectedStatus, `${route} must preserve its internal failure status`);
      assert.deepEqual(response.body, { error: expectedError });
      assert.equal(JSON.stringify(response.body).includes(internalPath), false);
    }
  } finally {
    console.error = originalConsoleError;
  }

  restoreFailure = Object.assign(new Error("Confirmacao invalida. Digite RESTORE para restaurar."), {
    code: "RESTORE_CONFIRMATION_INVALID",
  });
  const rejectedRestore = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await handlers.get("/backups/:id/restore")({
    params: { id: "fixture-id" },
    body: { confirmation: "wrong" },
    user: { username: "fixture-manager" },
  }, rejectedRestore);
  assert.equal(rejectedRestore.statusCode, 400, "expected client errors must keep their existing status");
  assert.deepEqual(rejectedRestore.body, { error: "Confirmacao invalida. Digite RESTORE para restaurar." });

  assert.equal(diagnostics.length, requests.length, "every internal failure must retain a server-side diagnostic");
  assert(diagnostics.every((entry) => entry.includes("EIO")), "diagnostics should retain the safe error code");
  assert.equal(diagnostics.join(" ").includes(internalPath), false, "diagnostics must redact private absolute paths");
  assert.doesNotMatch(diagnostics.join(" "), /Jane Doe|Root\.ark|fixture-host|private-share/,
    "diagnostics must not retain path fragments with spaces or UNC roots");
  assert.equal(JSON.stringify(auditEvents).includes(internalPath), false, "audit events must not retain private absolute paths");
  assert.equal(JSON.stringify(auditEvents).includes(internalUncPath), false, "audit events must not retain UNC paths");
});

test("unresolved provider baseline deletion keeps its client error contract", async () => {
  let deleteHandler;
  const failure = Object.assign(new Error("Backup is the unresolved provider inventory baseline and cannot be deleted"), {
    code: "BACKUP_PROVIDER_BASELINE_UNRESOLVED",
  });
  registerBackupRoutes({
    get() {},
    post() {},
    delete(route, ...handlers) { if (route === "/backups/:id") deleteHandler = handlers.at(-1); },
  }, {
    auditLog() {},
    authenticate() {},
    backupService: { async deleteBackup() { throw failure; } },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: {},
    waitForRequestQuiescence: async () => true,
  });

  const response = {
    statusCode: null,
    body: null,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await deleteHandler({ params: { id: "fixture-id" } }, response);

  assert.equal(response.statusCode, 400);
  assert.deepEqual(response.body, { error: failure.message });
});

test("backup lookup client failures retain their existing route statuses", async () => {
  const handlers = new Map();
  const notFound = Object.assign(new Error("Backup nao encontrado"), { code: "BACKUP_NOT_FOUND" });
  registerBackupRoutes({
    get(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    post(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    delete(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
  }, {
    auditLog() {},
    authenticate() {},
    backupService: {
      getBackupOrThrow() { throw notFound; },
      async deleteBackup() { throw notFound; },
    },
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: { async getBackupManifest() { throw notFound; } },
    waitForRequestQuiescence: async () => true,
  });

  for (const [route, request, expectedStatus] of [
    ["/backups/:id/manifest", { params: { id: "fixture-id" } }, 400],
    ["/backups/:id", { params: { id: "fixture-id" } }, 400],
  ]) {
    const response = {
      statusCode: null,
      body: null,
      status(code) { this.statusCode = code; return this; },
      json(body) { this.body = body; return this; },
    };
    await handlers.get(route)(request, response);
    assert.equal(response.statusCode, expectedStatus);
    assert.deepEqual(response.body, { error: "Backup nao encontrado" });
  }
});

test("issue 392 F045 keeps backup manifest client errors allowlisted", async () => {
  let manifestHandler;
  const internalPath = "C:\\private-runtime\\data\\backup.zip";
  const failure = Object.assign(new Error(`Backup nao encontrado while reading ${internalPath}`), {
    code: "BACKUP_NOT_FOUND",
  });
  registerBackupRoutes({
    get(route, ...routeHandlers) {
      if (route === "/backups/:id/manifest") manifestHandler = routeHandlers.at(-1);
    },
    post() {},
    delete() {},
  }, {
    auditLog() {},
    authenticate() {},
    backupService: {},
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    restoreService: { async getBackupManifest() { throw failure; } },
    waitForRequestQuiescence: async () => true,
  });

  const response = {
    statusCode: null,
    body: null,
    headers: {},
    status(code) { this.statusCode = code; return this; },
    set(name, value) { this.headers[name.toLowerCase()] = value; return this; },
    json(body) { this.body = body; return this; },
  };
  await manifestHandler({ method: "GET", params: { id: "fixture-id" } }, response);

  assert.equal(response.statusCode, 400);
  assert.deepEqual(response.body, { error: "Backup nao encontrado" });
  assert.equal(JSON.stringify(response.body).includes(internalPath), false);
});

test("restore and manifest validation rejections remain actionable client errors", async () => {
  const handlers = new Map();
  const archiveFailure = Object.assign(new Error("unsafe archive path: C:\\private\\backup.zip"), {
    code: "BACKUP_ARCHIVE_INVALID",
  });
  const inventoryFailure = Object.assign(new Error("Cloud provider inventory is unknown after restore; reconciliation is required"), {
    code: "PROVIDER_INVENTORY_UNKNOWN",
  });
  const restoreFailures = [inventoryFailure, archiveFailure];
  registerBackupRoutes({
    get(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    post(route, ...routeHandlers) { handlers.set(route, routeHandlers.at(-1)); },
    delete() {},
  }, {
    auditLog() {},
    authenticate() {},
    backupService: {},
    getAuditActor() { return { username: "fixture-manager" }; },
    requireBackupAccess() {},
    restoreRequestBudget: testRestoreRequestBudget,
    revalidateBackupAccess() { return null; },
    restoreService: {
      async getBackupManifest() { throw archiveFailure; },
      async restoreBackup() { throw restoreFailures.shift(); },
      getWholeRestorePhase() { return null; },
    },
    waitForRequestQuiescence: async () => true,
  });

  for (const [route, request, expectedError] of [
    ["/backups/:id/manifest", { params: { id: "fixture-id" } }, "Nao foi possivel validar o arquivo do backup."],
    ["/backups/:id/restore", { params: { id: "fixture-id" }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }, inventoryFailure.message],
    ["/backups/:id/restore", { params: { id: "fixture-id" }, body: { confirmation: "RESTORE" }, user: { username: "fixture-manager" } }, "Nao foi possivel validar o arquivo do backup."],
  ]) {
    const response = {
      statusCode: null,
      body: null,
      status(code) { this.statusCode = code; return this; },
      json(body) { this.body = body; return this; },
    };
    await handlers.get(route)(request, response);
    assert.equal(response.statusCode, 400);
    assert.deepEqual(response.body, { error: expectedError });
    assert.equal(JSON.stringify(response.body).includes("C:\\private"), false);
  }
});
