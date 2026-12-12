const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const test = require("node:test");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const PUBLIC = path.join(ROOT, "public");
const ALL_PERMISSIONS = {
  upload: true,
  approve: true,
  delete: true,
  listFiles: true,
  listPending: true,
  manageUsers: true,
  createFolders: true,
  viewAnalytics: true,
  viewAuditLogs: true,
  manageBackups: true,
  manageTrash: true,
};

function getUnusedPort() {
  return new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address();
      probe.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

function request(port, requestPath, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let responseBody = "";
      res.on("data", (chunk) => { responseBody += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, body: responseBody, headers: res.headers }));
    });
    req.once("error", reject);
    if (body) req.end(body);
    else req.end();
  });
}

async function waitForServer(port) {
  const deadline = Date.now() + 10_000;
  let lastError;
  while (Date.now() < deadline) {
    try {
      return await request(port, "/login.html");
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw lastError;
}

async function startServer(t, users) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-400-"));
  fs.mkdirSync(path.join(cwd, "data"));
  fs.writeFileSync(path.join(cwd, "data", "users.json"), JSON.stringify(users));
  fs.symlinkSync(PUBLIC, path.join(cwd, "public"), "junction");
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  assert.equal((await waitForServer(port)).status, 200);
  return { cwd, port };
}

async function login(port, username, password) {
  const body = JSON.stringify({ username, password });
  const response = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    body,
  });
  assert.equal(response.status, 200);
  const cookies = response.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
  return {
    cookie: cookies.join("; "),
    csrf: cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1],
  };
}

function sendJson(port, session, method, requestPath, payload) {
  const body = JSON.stringify(payload);
  return request(port, requestPath, {
    method,
    headers: {
      cookie: session.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": session.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    },
    body,
  });
}

function seedUser(username, password, role, permissions) {
  return { username, password: bcrypt.hashSync(password, 10), role, permissions, sessionVersion: 0 };
}

function readPersistedUser(cwd, username) {
  return JSON.parse(fs.readFileSync(path.join(cwd, "data", "users.local.json"), "utf8")).find((user) => user.username === username);
}

test("permission values must be booleans: mutations reject other values and stored non-booleans grant nothing", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const { cwd, port } = await startServer(t, [
    seedUser("operator", password, "admin", { ...ALL_PERMISSIONS }),
    seedUser("member", password, "user", { listFiles: true }),
    seedUser("legacy", password, "user", { listFiles: true, manageUsers: "true" }),
  ]);
  const operator = await login(port, "operator", password);

  const update = await sendJson(port, operator, "PUT", "/users/member", { permissions: { manageUsers: "false" } });
  assert.equal(update.status, 400);
  assert.equal(readPersistedUser(cwd, "member")?.permissions?.manageUsers ?? false, false);

  const unknownKey = await sendJson(port, operator, "PUT", "/users/member", { permissions: { superuser: true } });
  assert.equal(unknownKey.status, 400);

  const create = await sendJson(port, operator, "POST", "/users", { username: "fresh", password, permissions: { upload: 1 } });
  assert.equal(create.status, 400);

  const legacy = await login(port, "legacy", password);
  assert.equal((await request(port, "/users", { headers: { cookie: legacy.cookie } })).status, 403);
});

test("user mutations accept only the admin and user roles", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const { cwd, port } = await startServer(t, [
    seedUser("operator", password, "admin", { ...ALL_PERMISSIONS }),
    seedUser("member", password, "user", { listFiles: true }),
  ]);
  const operator = await login(port, "operator", password);

  const update = await sendJson(port, operator, "PUT", "/users/member", { role: "superuser" });
  assert.equal(update.status, 400);
  assert.equal(readPersistedUser(cwd, "member")?.role ?? "user", "user");

  const create = await sendJson(port, operator, "POST", "/users", { username: "fresh", password, role: ["admin"] });
  assert.equal(create.status, 400);

  const valid = await sendJson(port, operator, "PUT", "/users/member", { role: "user", permissions: { upload: true } });
  assert.equal(valid.status, 200);
  assert.equal(readPersistedUser(cwd, "member").permissions.upload, true);
});
