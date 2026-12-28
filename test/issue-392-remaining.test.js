"use strict";

const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");
const { waitForFixtureListen, stop } = require("./support/realtime-server-readiness");

const ROOT = path.resolve(__dirname, "..");

function request(port, requestPath, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let data = "";
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.once("error", reject);
    req.end(body);
  });
}

async function startServer(t, users, extraEnv = {}, files = {}) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-392-remaining-"));
  fs.mkdirSync(path.join(cwd, "data"));
  fs.writeFileSync(path.join(cwd, "data", "users.json"), JSON.stringify(users));
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(cwd, name)), { recursive: true });
    fs.writeFileSync(path.join(cwd, name), content);
  }
  fs.symlinkSync(path.join(ROOT, "public"), path.join(cwd, "public"), "junction");
  const child = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    cwd,
    env: { ...process.env, ...extraEnv, PORT: "0", DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: ["ignore", "pipe", "ignore"],
    windowsHide: true,
  });
  t.after(async () => {
    try { await stop(child); } finally { fs.rmSync(cwd, { recursive: true, force: true }); }
  });
  const port = await waitForFixtureListen(child, 0, t.signal);
  const origin = `http://127.0.0.1:${port}`;
  return {
    port,
    async login(username, password) {
      const body = JSON.stringify({ username, password });
      const res = await request(port, "/auth/login", { method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) }, body });
      assert.equal(res.status, 200, res.body);
      const cookies = res.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
      const csrf = cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1];
      const send = (method, url, payload) => {
        const json = payload === undefined ? undefined : JSON.stringify(payload);
        const headers = { cookie: cookies.join("; "), origin, "x-csrf-token": csrf };
        if (json !== undefined) Object.assign(headers, { "content-type": "application/json", "content-length": Buffer.byteLength(json) });
        return request(port, url, { method, headers, body: json });
      };
      return send;
    },
  };
}

test("F002/F187/F193: user delegation, audit trail and audit filters", { timeout: 60_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const next = () => crypto.randomBytes(24).toString("base64url");
  const hash = bcrypt.hashSync(password, 10);
  const server = await startServer(t, [
    { username: "admin", password: hash, role: "admin", permissions: {}, sessionVersion: 0 },
    { username: "delegate", password: hash, role: "user", permissions: { manageUsers: true }, sessionVersion: 0 },
    { username: "plain", password: hash, role: "user", permissions: { listFiles: true, viewAuditLogs: true }, sessionVersion: 0 },
  ]);
  const delegate = await server.login("delegate", password);
  const create = (body) => delegate("POST", "/users", { password: next(), role: "user", ...body });

  assert.equal((await create({ username: "forged", permissions: { manageBackups: true } })).status, 403);
  const peerPassword = next();
  assert.equal((await create({ username: "peer", password: peerPassword, permissions: { manageUsers: true } })).status, 201);
  assert.equal((await delegate("PUT", "/users/peer", { permissions: { viewAuditLogs: true } })).status, 403);
  // Re-sending what the account already holds is not a new grant.
  assert.equal((await delegate("PUT", "/users/plain", { permissions: { listFiles: true, viewAuditLogs: true } })).status, 200);

  // Taking over a stronger account would hand the delegate its permissions.
  assert.equal((await delegate("PUT", "/users/plain", { password: next() })).status, 403);
  assert.equal((await delegate("POST", "/users/plain/2fa/reset", { password })).status, 403);
  assert.equal((await delegate("PUT", "/users/peer", { password: next() })).status, 403);
  await server.login("peer", peerPassword);

  const session = await server.login("delegate", password);
  assert.equal((await session("POST", "/auth/logout")).status, 204);

  const admin = await server.login("admin", password);
  const logs = JSON.parse((await admin("GET", "/audit/logs?eventType=auth.logout")).body);
  assert.equal(logs.total, 1);
  const backup = await admin("POST", "/backups", {});
  assert.equal(backup.status, 201, backup.body);
  const { id } = JSON.parse(backup.body).backup;
  assert.equal((await admin("GET", `/backups/${id}/manifest`)).status, 200);
  assert.equal(JSON.parse((await admin("GET", "/audit/logs?eventType=backup.manifest.viewed")).body).total, 1);
  assert.equal((await admin("GET", "/audit/logs?startDate=not-a-date")).status, 400);
  assert.equal((await admin("GET", "/audit/logs?endDate=2026-13-45")).status, 400);
  assert.equal((await admin("GET", "/audit/logs?startDate=2020-01-01&endDate=2099-01-01")).status, 200);
});

test("F002: delegated manager cannot grant a truthy legacy permission without holding it", { timeout: 60_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const hash = bcrypt.hashSync(password, 10);
  const server = await startServer(t, [
    { username: "delegate", password: hash, role: "user", permissions: { manageUsers: true }, sessionVersion: 0 },
    { username: "legacy", password: hash, role: "user", permissions: { manageBackups: "true" }, sessionVersion: 0 },
  ]);
  const delegate = await server.login("delegate", password);

  const response = await delegate("PUT", "/users/legacy", { permissions: { manageBackups: true } });
  assert.equal(response.status, 403, response.body);
  const users = JSON.parse((await delegate("GET", "/users")).body);
  assert.equal(users.find((entry) => entry.username === "legacy").permissions.manageBackups, false);
});

test("F187: logout stays available and revokes its session after the IP auth budget is exhausted", { timeout: 60_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const hash = bcrypt.hashSync(password, 10);
  const server = await startServer(t, [
    { username: "delegate", password: hash, role: "user", permissions: {}, sessionVersion: 0 },
  ], { AUTH_RATE_LIMIT_MAX: "1000", API_RATE_LIMIT_MAX: "600", ROUTE_RATE_LIMIT_WINDOW_MS: "900000" });
  const session = await server.login("delegate", password);
  const body = JSON.stringify({ username: "", password: "" });
  const loginAttempt = () => request(server.port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    body,
  });

  for (let count = 0; count < 599; count += 1) {
    assert.equal((await loginAttempt()).status, 400);
  }
  assert.equal((await loginAttempt()).status, 429);
  assert.equal((await session("POST", "/auth/logout")).status, 204);
  assert.equal((await session("POST", "/auth/logout")).status, 401);
});

// Runs restore code in a throwaway working directory, never against repository data.
function runInSandbox(script) {
  const cwd = createPrivateAuthorityFixture("rootark-392-restore-");
  try {
    const run = spawnSync(process.execPath, ["-e", script], {
      cwd,
      env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, TEMP: cwd, TMP: cwd, DB_ENABLED: "false" },
      encoding: "utf8",
      timeout: 60_000,
    });
    assert.equal(run.status, 0, `${run.stderr}${run.stdout}`);
    return run.stdout.trim().split("\n").pop();
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
}

test("F223: restore refuses key material planted under data/", () => {
  const { assertSafeZipPath } = require("../services/restoreService");
  for (const name of ["data/tls.pem", "data/nested/private.key", "data/client.p12"]) {
    assert.throws(() => assertSafeZipPath(name), { code: "BACKUP_ARCHIVE_INVALID" }, name);
  }
  // User uploads may legitimately carry these extensions.
  assert.doesNotThrow(() => assertSafeZipPath("uploads/root/certificate.pem"));
});

test("F219: a backup recorded as failed cannot be restored", () => {
  const outcome = runInSandbox(`
    const fs = require("node:fs");
    fs.mkdirSync("data"); fs.writeFileSync("data/users.json", "[]");
    const backupService = require(${JSON.stringify(path.join(ROOT, "services", "backupService"))});
    const restoreService = require(${JSON.stringify(path.join(ROOT, "services", "restoreService"))});
    const repository = require(${JSON.stringify(path.join(ROOT, "repositories", "backupRepository"))});
    (async () => {
      const backup = await backupService.createBackup({ type: "manual" });
      repository.saveBackup({ ...repository.getBackup(backup.id), status: "failed" });
      try { await restoreService.restoreBackup(backup.id, { confirmation: "RESTORE" }); console.log("restored"); }
      catch (error) { console.log(error.code + " " + error.message); }
      process.exit(0);
    })();
  `);
  assert.match(outcome, /^BACKUP_ARCHIVE_INVALID Backup nao concluido/);
});

test("F174: DATABASE_URL rejects connection strings instead of creating a junk file", () => {
  const env = { ...process.env, DATABASE_URL: "postgres://db.invalid/rootark" };
  const run = spawnSync(process.execPath, ["-e", `require(${JSON.stringify(path.join(ROOT, "db"))}).getDatabasePath()`], { env, encoding: "utf8" });
  assert.notEqual(run.status, 0);
  assert.match(run.stderr, /DATABASE_URL/);
});

test("F118: runtime key and database material cannot be committed by accident", () => {
  for (const name of ["server.key", "certs/tls.pem", "bundle.p12", "rootark.sqlite", "tmp/x.sqlite-wal"]) {
    assert.equal(spawnSync("git", ["check-ignore", "-q", name], { cwd: ROOT }).status, 0, name);
  }
});

test("F057: the unused auth bootstrap script is no longer shipped", () => {
  assert.equal(fs.existsSync(path.join(ROOT, "public", "auth-bootstrap.js")), false);
});

test("F224: trash folder restore rejects a tampered folder id before touching the filesystem", () => {
  const { restoreFolder } = require("../services/trashService");
  for (const id of ["../outside", "a/b", "a\\b", "..", ""]) {
    assert.throws(() => restoreFolder({
      item: { id: "item", originalFolderId: "x", metadata: {}, restoreMetadata: { folder: { id } } },
      loaders: { loadFolders: () => [] },
    }), /Invalid trashed folder id/, JSON.stringify(id));
  }
});

test("F002/F187: the admin screen only offers grantable permissions", async () => {
  const source = fs.readFileSync(path.join(ROOT, "public", "client", "rootark-management.js"), "utf8");
  const delegate = { username: "delegate", role: "user", permissions: { manageUsers: true, listFiles: true, viewAuditLogs: true } };
  const plain = { username: "plain", role: "user", permissions: { listFiles: true, upload: true } };
  async function render(view, user) {
    const elements = new Map();
    const element = (id) => {
      if (!elements.has(id)) elements.set(id, { id, innerHTML: "", value: id === "new-role" ? "user" : "", addEventListener() {}, setAttribute() {}, querySelector() { return null; } });
      return elements.get(id);
    };
    const target = { innerHTML: "", addEventListener() {}, querySelector: () => element("any"), querySelectorAll: () => [] };
    vm.runInNewContext(source, {
      document: { body: { dataset: { rootarkView: view } }, getElementById: (id) => (id === "page-content" ? target : element(id)) },
      window: {
        setInterval: () => 0, addEventListener() {},
        RootarkApi: { async get(route) { return route === "/users" ? [delegate, plain] : []; }, query: (route) => route },
        RootarkUI: { async getSession() { return user; }, mount: () => target, escape: String, roleLabel: String, formatDate: () => "", formatBytes: () => "", toast() {}, redirectToLogin() {} },
      },
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    return { target, element };
  }

  const admin = await render("admin", delegate);
  const create = admin.element("create-permissions").innerHTML;
  assert.match(create, /id="create-perm-manageBackups"[^>]*disabled/);
  assert.doesNotMatch(create, /id="create-perm-viewAuditLogs"[^>]*disabled/);
  const rows = admin.element("users-body").innerHTML;
  const chip = (index, key) => rows.match(new RegExp(`<button[^>]*data-user-index="${index}" data-permission="${key}"[^>]*>`))[0];
  assert.match(chip(1, "manageBackups"), /disabled/);
  assert.doesNotMatch(chip(1, "upload"), /disabled/, "revoking stays available");
  assert.doesNotMatch(chip(1, "viewAuditLogs"), /disabled/);
  const visibleTableText = rows.replace(/<[^>]*>/g, " ");
  assert.match(visibleTableText, /Você só pode conceder permissões que possui\./);
});

test("versions of a trashed file are never served as ordinary files", { timeout: 60_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const id = crypto.randomUUID();
  const server = await startServer(t, [
    { username: "admin", password: bcrypt.hashSync(password, 10), role: "admin", permissions: { listFiles: true }, sessionVersion: 0 },
  ], { TRASH_ENABLED: "true" }, {
    "data/trash-items.json": JSON.stringify([{ id, itemType: "file", originalFolderId: "root", originalFileName: "secret.txt",
      trashPath: `files/${id}/secret.txt`, status: "trashed",
      restoreMetadata: { versions: { versions: [{ version: 1, storedAs: "secret.txt.v1" }, { version: 2, storedAs: "secret.txt" }] } } }]),
    "uploads/secret.txt.v1": "OLD SECRET",
    "uploads/plain.txt": "plain",
  });
  const admin = await server.login("admin", password);
  const listing = await admin("GET", "/list?folderId=root");
  assert.equal(listing.status, 200, listing.body);
  const names = JSON.parse(listing.body).map((file) => file.name);
  assert.ok(names.includes("plain.txt"), listing.body);
  assert.ok(!names.includes("secret.txt.v1"), listing.body);
  const download = await admin("GET", "/files/secret.txt.v1?folderId=root");
  assert.notEqual(download.status, 200);
  assert.ok(!download.body.includes("OLD SECRET"));
});
