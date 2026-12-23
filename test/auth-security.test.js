const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const test = require("node:test");
const fs = require("node:fs");
const http = require("node:http");
const jwt = require("jsonwebtoken");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const WebSocket = require("ws");
const { createAuthenticate, getClientIp, getExpectedOrigin } = require("../src/middlewares/auth");
const { classifyIssue394StartupStderr, issue394StartupStderrDetails } = require("../scripts/run-windows-canonical-tests");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");
const { privateAuthorityDirectory } = require("./support/issue-65-private-authority-directory");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const PUBLIC = path.join(ROOT, "public");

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
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: responseBody }));
    });
    req.once("error", reject);
    if (body) req.end(body);
    else req.end();
  });
}

async function waitForServer(port, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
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

async function login(port, username, password) {
  const body = JSON.stringify({ username, password });
  const response = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    body,
  });
  assert.equal(response.status, 200);
  const cookies = response.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
  const sessionCookie = cookies.find((cookie) => cookie.startsWith("rootark_session="));
  return {
    cookie: cookies.join("; "),
    csrf: cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1],
    sessionVersion: jwt.decode(sessionCookie.split("=", 2)[1]).sessionVersion,
  };
}

function waitForWebSocketEvent(socket, event, timeout = 2_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for ${event}`)), timeout);
    socket.on("message", (rawMessage) => {
      const message = JSON.parse(rawMessage.toString());
      if (message.event !== event) return;
      clearTimeout(timer);
      resolve(message);
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function waitForWebSocketClose(socket, timeout = 2_000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("Timed out waiting for WebSocket close")), timeout);
    socket.once("close", (code, reason) => {
      clearTimeout(timer);
      resolve({ code, reason: reason.toString() });
    });
    socket.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function createSandbox(users, dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-permission-removal-")),
  { protectDataDirectory = false } = {}) {
  const dataDirectory = path.join(dir, "data");
  // The JSON audit lock creates a restricted directory below data on Windows.
  // Give this disposable fixture ancestor an explicit trusted ACL first.
  if (protectDataDirectory && process.platform === "win32") ensureWindowsChunkUploadRoot(dataDirectory);
  else fs.mkdirSync(dataDirectory);
  fs.writeFileSync(path.join(dir, "data", "users.json"), JSON.stringify(users));
  fs.symlinkSync(PUBLIC, path.join(dir, "public"), "junction");
  return dir;
}

function createIssue394Sandbox(t, users, fixture, cwd, { protectDataDirectory = true } = {}) {
  fixture.cwd = cwd;
  t.after(async () => {
    try {
      if (fixture.child) {
        if (fixture.child.pid !== undefined && fixture.child.exitCode === null && fixture.child.signalCode === null)
          fixture.child.kill();
        if (fixture.childClosed) await fixture.childClosed;
      }
    } finally {
      if (fixture.cwd) fs.rmSync(fixture.cwd, { recursive: true, force: true });
      fixture.cleaned = true;
    }
  });
  createSandbox(users, cwd, { protectDataDirectory });
  return cwd;
}

test("issue 394 sandbox preparation removes its directory when setup fails", async (t) => {
  const fixture = { cwd: null, child: null, childClosed: null, cleaned: false };
  let fixtureDirectory;
  try {
    await t.test("setup", async (subtest) => {
      fixtureDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-394-setup-failure-"));
      const circularUsers = [];
      circularUsers.push(circularUsers);
      assert.throws(() => createIssue394Sandbox(subtest, circularUsers, fixture, fixtureDirectory,
        { protectDataDirectory: false }), /circular/i);
    });
  } finally {
    if (!fixture.cleaned && fixtureDirectory) fs.rmSync(fixtureDirectory, { recursive: true, force: true });
  }
  assert.ok(fixtureDirectory);
  assert.equal(fixture.cleaned, true);
  assert.equal(fs.existsSync(fixtureDirectory), false);
});

function authenticateRequest({ headers = {}, method = "GET", user = { username: "alice", role: "user", permissions: {}, sessionVersion: 2 } } = {}) {
  const middleware = createAuthenticate({
    jwt: { verify: () => ({ username: "alice", sessionVersion: 2 }) },
    jwtSecret: "test",
    loadUser: () => user,
    normalizeUserPermissions: (current) => current.permissions,
  });
  const req = { headers, method, protocol: "http", get: () => "localhost" };
  let result;
  const res = { status: (code) => ({ json: (body) => { result = { code, body }; } }) };
  middleware(req, res, () => { result = { user: req.user, authType: req.authType }; });
  return result;
}

test("cookie session requires CSRF for state changes", () => {
  assert.equal(authenticateRequest({ method: "POST", headers: { cookie: "rootark_session=t; rootark_csrf=c" } }).code, 403);
  assert.equal(authenticateRequest({ method: "POST", headers: { cookie: "rootark_session=t; rootark_csrf=c", "x-csrf-token": "c", origin: "http://localhost" } }).authType, "cookie");
  assert.equal(authenticateRequest({ method: "POST", headers: { cookie: "rootark_session=t; rootark_csrf=c", "x-csrf-token": "c", origin: "https://localhost", "x-forwarded-proto": "https" } }).code, 403);
});

test("origin and client IP use the Express trusted-proxy decision, never raw forwarded headers", () => {
  assert.equal(getExpectedOrigin({ protocol: "https", headers: { host: "rootark.test", "x-forwarded-proto": "http" }, socket: { encrypted: false } }), "https://rootark.test");
  assert.equal(getExpectedOrigin({ protocol: "http", headers: { host: "rootark.test", "x-forwarded-proto": "https" }, socket: { encrypted: false } }), "http://rootark.test");
  assert.equal(getExpectedOrigin({ headers: { host: "rootark.test", "x-forwarded-proto": "https" }, socket: { encrypted: false, remoteAddress: "198.51.100.20" } }), "http://rootark.test");
  assert.equal(getExpectedOrigin({ headers: { host: "rootark.test", "x-forwarded-proto": "https, http" }, socket: { encrypted: false, remoteAddress: "127.0.0.1" } }, (address) => address === "127.0.0.1"), "https://rootark.test");
  assert.equal(getClientIp({ ip: "198.51.100.7", socket: { remoteAddress: "127.0.0.1" }, headers: { "x-forwarded-for": "192.0.2.2" } }), "198.51.100.7");
  assert.equal(getClientIp({ socket: { remoteAddress: "::ffff:127.0.0.1" }, headers: { "cf-connecting-ip": "192.0.2.2" } }), "127.0.0.1");
});

test("WebDAV uses the Express 5 named wildcard syntax", () => {
  const contents = fs.readFileSync("server.js", "utf8");
  assert.match(contents, /app\.all\(`\$\{WEBDAV_PATH\}\/\*splat`, handler\)/);
});

test("revoked and disabled users cannot use old tokens", () => {
  assert.equal(authenticateRequest({ user: { username: "alice", disabled: true, sessionVersion: 2 } }).code, 401);
  assert.equal(authenticateRequest({ user: { username: "alice", sessionVersion: 3 } }).code, 401);
});

test("deleted usernames cannot resurrect old HTTP or WebSocket sessions", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const recreatedPassword = crypto.randomBytes(24).toString("base64url");
  const users = ["admin", "agent"].map((username) => ({
    username,
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }));
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  let socket;
  t.after(async () => {
    socket?.terminate();
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const origin = `http://127.0.0.1:${port}`;
  const agent = await login(port, "agent", password);
  assert.equal((await request(port, "/storage/status", { headers: { cookie: agent.cookie } })).status, 200);
  socket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: agent.cookie }, origin });
  await waitForWebSocketEvent(socket, "connected");
  socket.send(JSON.stringify({ event: "ping" }));
  await waitForWebSocketEvent(socket, "pong");

  const admin = await login(port, "admin", password);
  const headers = { cookie: admin.cookie, origin, "x-csrf-token": admin.csrf };
  assert.equal((await request(port, "/users/agent", { method: "DELETE", headers })).status, 200);
  const close = waitForWebSocketClose(socket);

  const createBody = JSON.stringify({ username: "agent", password: recreatedPassword, role: "user", permissions: { manageUsers: true } });
  assert.equal((await request(port, "/users", {
    method: "POST",
    headers: { ...headers, "content-type": "application/json", "content-length": Buffer.byteLength(createBody) },
    body: createBody,
  })).status, 201);

  assert.equal((await request(port, "/storage/status", { headers: { cookie: agent.cookie } })).status, 401);
  if (socket.readyState === WebSocket.OPEN) {
    const stalePong = waitForWebSocketEvent(socket, "pong", 500).then(() => {
      throw new Error("Resurrected WebSocket received pong");
    }, (error) => {
      if (!/Timed out/.test(error.message)) throw error;
    });
    socket.send(JSON.stringify({ event: "ping" }));
    await stalePong;
  }
  const closed = await close;
  assert.equal(closed.code, 1008);
  assert.equal(closed.reason, "Sessao revogada");

  const recreated = await login(port, "agent", recreatedPassword);
  assert.ok(recreated.sessionVersion > agent.sessionVersion);
  assert.equal((await request(port, "/storage/status", { headers: { cookie: recreated.cookie } })).status, 200);
  const newSocket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: recreated.cookie }, origin });
  t.after(() => newSocket.terminate());
  await waitForWebSocketEvent(newSocket, "connected");
  newSocket.send(JSON.stringify({ event: "ping" }));
  await waitForWebSocketEvent(newSocket, "pong");
});

test("JSON user generations survive restart before same-username recreation", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const recreatedPassword = crypto.randomBytes(24).toString("base64url");
  const users = ["admin", "agent"].map((username) => ({
    username,
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }));
  const cwd = createSandbox(users);
  const jwtSecret = crypto.randomBytes(48).toString("base64url");
  let port = await getUnusedPort();
  let child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: jwtSecret },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const agent = await login(port, "agent", password);
  const admin = await login(port, "admin", password);
  const origin = `http://127.0.0.1:${port}`;
  assert.equal((await request(port, "/users/agent", {
    method: "DELETE",
    headers: { cookie: admin.cookie, origin, "x-csrf-token": admin.csrf },
  })).status, 200);
  await new Promise((resolve) => {
    child.once("exit", resolve);
    child.kill();
  });

  port = await getUnusedPort();
  child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: jwtSecret },
    stdio: "ignore",
    windowsHide: true,
  });
  assert.equal((await waitForServer(port)).status, 200);
  const createBody = JSON.stringify({ username: "agent", password: recreatedPassword, role: "user", permissions: { manageUsers: true } });
  assert.equal((await request(port, "/users", {
    method: "POST",
    headers: {
      cookie: admin.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": admin.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(createBody),
    },
    body: createBody,
  })).status, 201);

  const specialUsernameBody = JSON.stringify({ username: "constructor", password: crypto.randomBytes(24).toString("base64url"), role: "user", permissions: { manageUsers: true } });
  assert.equal((await request(port, "/users", {
    method: "POST",
    headers: {
      cookie: admin.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": admin.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(specialUsernameBody),
    },
    body: specialUsernameBody,
  })).status, 201);
  const prototypeUsernameBody = JSON.stringify({ username: "__proto__", password: crypto.randomBytes(24).toString("base64url"), role: "user", permissions: { manageUsers: true } });
  assert.equal((await request(port, "/users", {
    method: "POST",
    headers: {
      cookie: admin.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": admin.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(prototypeUsernameBody),
    },
    body: prototypeUsernameBody,
  })).status, 201);
  const generations = JSON.parse(fs.readFileSync(path.join(cwd, "data", "user-generations.local.json"), "utf-8"));
  assert.equal(generations.constructor, 0, "special property names must persist as ordinary username keys");
  assert.equal(Object.hasOwn(generations, "__proto__"), true, "prototype-sensitive usernames must persist as ordinary keys");
  assert.equal(generations.__proto__, 0);

  assert.equal((await request(port, "/storage/status", { headers: { cookie: agent.cookie } })).status, 401);
  const recreated = await login(port, "agent", recreatedPassword);
  assert.ok(recreated.sessionVersion > agent.sessionVersion);
});

test("deleting a user removes only that username from JSON file and folder access maps", { timeout: 45_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const cwd = createSandbox([
    { username: "admin", password: bcrypt.hashSync(password, 10), role: "admin", permissions: {}, sessionVersion: 0 },
    { username: "__proto__", password: bcrypt.hashSync(password, 10), role: "user", permissions: {}, sessionVersion: 0 },
  ]);
  const filePermissions = JSON.parse('{"root/protected.txt":{"folderId":"root","users":{"__proto__":{"edit":true},"keep":{"edit":true}}}}');
  const folders = [
    { id: "root", name: "Root", isRoot: true, users: JSON.parse('{"__proto__":{"edit":true},"keep":{"edit":true}}') },
  ];
  fs.writeFileSync(path.join(cwd, "data", "file-permissions.json"), JSON.stringify(filePermissions));
  fs.writeFileSync(path.join(cwd, "data", "folders.json"), JSON.stringify(folders));
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => { child.once("exit", resolve); child.kill(); });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port, process.platform === "win32" ? 20_000 : 10_000)).status, 200);
  const admin = await login(port, "admin", password);
  assert.equal((await request(port, "/users/__proto__", {
    method: "DELETE",
    headers: { cookie: admin.cookie, origin: `http://127.0.0.1:${port}`, "x-csrf-token": admin.csrf },
  })).status, 200);

  const savedFilePermissions = JSON.parse(fs.readFileSync(path.join(cwd, "data", "file-permissions.json"), "utf8"));
  const savedFolders = JSON.parse(fs.readFileSync(path.join(cwd, "data", "folders.json"), "utf8"));
  assert.deepEqual(savedFilePermissions["root/protected.txt"].users, { keep: { edit: true } });
  assert.deepEqual(savedFolders[0].users, { keep: { edit: true } });
});

test("deleting and recreating an account does not restore its retained group authorization", { timeout: 90_000 }, async (t) => {
  let stage = "FIXTURE_SETUP";
  const fixture = { cwd: null, child: null, childClosed: null, cleaned: false };
  let childSpawnState = "not_started";
  let childCloseState = "open";
  let startupStderr = "";
  try {
    const password = crypto.randomBytes(24).toString("base64url");
    const recreatedPassword = crypto.randomBytes(24).toString("base64url");
    const users = [
      { username: "admin", password: bcrypt.hashSync(password, 10), role: "admin", permissions: { manageUsers: true }, sessionVersion: 0 },
      { username: "agent", password: bcrypt.hashSync(password, 10), role: "user", permissions: {}, sessionVersion: 0 },
    ];
    const cwd = privateAuthorityDirectory("rootark-issue-394-account-recreation-");
    createIssue394Sandbox(t, users, fixture, cwd);
    const groupId = "group-retained-resource";
    fs.writeFileSync(path.join(cwd, "data", "groups.json"), JSON.stringify({
      version: 1,
      groups: {
        [groupId]: { id: groupId, name: "shared", members: ["agent"], keyEpoch: 1, keyManifest: null },
      },
    }));
    stage = "PORT_ALLOCATION";
    const port = await getUnusedPort();
    const jwtSecret = crypto.randomBytes(48).toString("base64url");
    stage = "SERVER_START";
    fixture.child = spawn(process.execPath, [SERVER], {
      cwd,
      env: {
        SystemRoot: process.env.SystemRoot,
        SystemDrive: process.env.SystemDrive,
        PATH: path.dirname(process.execPath),
        HOME: cwd,
        USERPROFILE: cwd,
        LOCALAPPDATA: cwd,
        TEMP: cwd,
        TMP: cwd,
        PORT: String(port),
        DB_ENABLED: "false",
        ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
        JWT_SECRET: jwtSecret,
      },
      stdio: ["ignore", "ignore", "pipe"],
      windowsHide: true,
    });
    fixture.childClosed = new Promise((resolve) => fixture.child.once("close", resolve));
    fixture.child.once("spawn", () => { childSpawnState = "spawned"; });
    fixture.child.once("error", () => { childSpawnState = "error"; });
    fixture.child.once("close", () => { childCloseState = "closed"; });
    fixture.child.stderr.on("data", (chunk) => {
      if (stage === "SERVER_READY" && startupStderr.length < 4096)
        startupStderr += chunk.toString("utf8").slice(0, 4096 - startupStderr.length);
    });
    stage = "SERVER_READY";
    // Startup performs one bounded Windows ACL check that also creates the private audit root.
    assert.equal((await waitForServer(port, 70_000)).status, 200);
    stage = "AGENT_LOGIN";
    const agent = await login(port, "agent", password);
    stage = "BASELINE_GROUP_ACCESS";
    const initialManifest = await request(port, `/groups/${groupId}/key-manifest`, { headers: { cookie: agent.cookie } });
    stage = "BASELINE_GROUP_ACCESS_STATUS";
    assert.equal(initialManifest.status, 200);

    stage = "ADMIN_LOGIN";
    const admin = await login(port, "admin", password);
    const adminHeaders = { cookie: admin.cookie, origin: `http://127.0.0.1:${port}`, "x-csrf-token": admin.csrf };
    stage = "ACCOUNT_DELETE";
    const deleteResponse = await request(port, "/users/agent", { method: "DELETE", headers: adminHeaders });
    stage = "ACCOUNT_DELETE_STATUS";
    assert.equal(deleteResponse.status, 200);
    const createBody = JSON.stringify({ username: "agent", password: recreatedPassword, role: "user" });
    stage = "ACCOUNT_RECREATE";
    const createResponse = await request(port, "/users", {
      method: "POST",
      headers: { ...adminHeaders, "content-type": "application/json", "content-length": Buffer.byteLength(createBody) },
      body: createBody,
    });
    stage = "ACCOUNT_RECREATE_STATUS";
    assert.equal(createResponse.status, 201);

    stage = "RECREATED_LOGIN";
    const recreated = await login(port, "agent", recreatedPassword);
    stage = "SESSION_VERSION_ADVANCED";
    assert.ok(recreated.sessionVersion > agent.sessionVersion);
    stage = "RECREATED_GROUP_ACCESS";
    const recreatedManifest = await request(port, `/groups/${groupId}/key-manifest`, { headers: { cookie: recreated.cookie } });
    stage = "RECREATED_GROUP_ACCESS_STATUS";
    assert.equal(recreatedManifest.status, 403);
    stage = "PERSISTED_GROUP_STATE";
    const savedGroups = JSON.parse(fs.readFileSync(path.join(cwd, "data", "groups.json"), "utf8"));
    stage = "GROUP_MEMBERSHIP_CLEARED";
    assert.deepEqual(savedGroups.groups[groupId].members, []);
    stage = "GROUP_KEY_EPOCH_ADVANCED";
    assert.equal(savedGroups.groups[groupId].keyEpoch, 2);
    stage = "GROUP_KEY_MANIFEST_INVALIDATED";
    assert.equal(savedGroups.groups[groupId].keyManifest, null);
  } catch (error) {
    if (process.platform === "win32") {
      const code = error?.code === "ERR_ASSERTION" || error?.name === "AssertionError" ? "ASSERTION"
        : ["ETIMEDOUT", "ECONNREFUSED", "ECONNRESET"].includes(error?.code) ? "NETWORK"
          : ["ENOENT", "EACCES", "EPERM"].includes(error?.code) ? "FILESYSTEM" : "RUNTIME";
      t.diagnostic(`ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=${stage} code=${code}`);
      if (stage === "SERVER_READY") {
        const child = fixture.child;
        const exitCode = Number.isInteger(child?.exitCode) ? child.exitCode : "none";
        const allowedSignals = new Set(["SIGABRT", "SIGBREAK", "SIGFPE", "SIGILL", "SIGINT", "SIGKILL", "SIGQUIT", "SIGSEGV", "SIGTERM"]);
        const signal = allowedSignals.has(child?.signalCode) ? child.signalCode : child?.signalCode ? "other" : "none";
        const alive = child?.pid !== undefined && child.exitCode === null && child.signalCode === null;
        const stderrCode = classifyIssue394StartupStderr(startupStderr);
        const stderrDetails = issue394StartupStderrDetails(startupStderr);
        t.diagnostic(`ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=${childSpawnState} exitCode=${exitCode} signal=${signal} close=${childCloseState} alive=${alive ? "yes" : "no"} stderrCode=${stderrCode} stderrType=${stderrDetails.errorType} stderrFrame=${stderrDetails.frame} stderrCallerFrame=${stderrDetails.callerFrame}`);
      }
    }
    throw error;
  }
});

test("permission removal revokes an existing browser session before a protected HTTP handler", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const users = ["admin", "agent"].map((username) => ({
    username,
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }));
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const agent = await login(port, "agent", password);
  assert.equal((await request(port, "/storage/status", { headers: { cookie: agent.cookie } })).status, 200);

  const admin = await login(port, "admin", password);
  const body = JSON.stringify({ permissions: { manageUsers: false } });
  assert.equal((await request(port, "/users/agent", {
    method: "PUT",
    headers: {
      cookie: admin.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": admin.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    },
    body,
  })).status, 200);

  const denied = await request(port, "/storage/status", { headers: { cookie: agent.cookie } });
  assert.equal(denied.status, 401);
  assert.match(denied.body, /Token invalido ou expirado/);
});

test("demoting an administrator clears role-derived permissions from persisted user data", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const adminPermissions = {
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
  const users = ["operator", "former-admin"].map((username) => ({
    username,
    password: bcrypt.hashSync(password, 10),
    role: "admin",
    permissions: { ...adminPermissions },
    sessionVersion: 0,
  }));
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const operator = await login(port, "operator", password);
  const body = JSON.stringify({ role: "user" });
  const response = await request(port, "/users/former-admin", {
    method: "PUT",
    headers: {
      cookie: operator.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": operator.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    },
    body,
  });

  assert.equal(response.status, 200);
  const expectedPermissions = {
    upload: false,
    approve: false,
    delete: false,
    listFiles: true,
    listPending: false,
    manageUsers: false,
    createFolders: false,
    viewAnalytics: false,
    viewAuditLogs: false,
    manageBackups: false,
    manageTrash: false,
  };
  assert.equal(JSON.parse(response.body).user.role, "user");
  assert.deepEqual(JSON.parse(response.body).user.permissions, expectedPermissions);
  const persistedUsers = JSON.parse(fs.readFileSync(path.join(cwd, "data", "users.local.json"), "utf8"));
  assert.deepEqual(persistedUsers.find((user) => user.username === "former-admin").permissions, expectedPermissions);
});

test("permission removal closes an active WebSocket before its next authenticated message", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const users = ["admin", "agent"].map((username) => ({
    username,
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }));
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  let socket;
  t.after(async () => {
    socket?.terminate();
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const agent = await login(port, "agent", password);
  const origin = `http://127.0.0.1:${port}`;
  socket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: agent.cookie }, origin });
  await waitForWebSocketEvent(socket, "connected");
  socket.send(JSON.stringify({ event: "ping" }));
  await waitForWebSocketEvent(socket, "pong");

  const admin = await login(port, "admin", password);
  const body = JSON.stringify({ permissions: { manageUsers: false } });
  assert.equal((await request(port, "/users/agent", {
    method: "PUT",
    headers: {
      cookie: admin.cookie,
      origin,
      "x-csrf-token": admin.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(body),
    },
    body,
  })).status, 200);

  const close = waitForWebSocketClose(socket);
  const stalePong = waitForWebSocketEvent(socket, "pong", 500).then(() => {
    throw new Error("Stale WebSocket received pong after permission removal");
  }, (error) => {
    if (!/Timed out/.test(error.message)) throw error;
  });
  socket.send(JSON.stringify({ event: "ping" }));
  await stalePong;
  const closed = await close;
  assert.equal(closed.code, 1008);
  assert.equal(closed.reason, "Sessao revogada");
});

test("expired browser session cookie is rejected before a protected HTTP handler", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const users = [{
    username: "agent",
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }];
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const jwtSecret = crypto.randomBytes(48).toString("base64url");
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: jwtSecret },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const session = await login(port, "agent", password);
  assert.equal((await request(port, "/storage/status", { headers: { cookie: session.cookie } })).status, 200);

  const expired = jwt.sign({ username: "agent", sessionVersion: 0 }, jwtSecret, { expiresIn: -1 });
  const denied = await request(port, "/storage/status", { headers: { cookie: `rootark_session=${expired}` } });
  assert.equal(denied.status, 401);
  assert.match(denied.body, /Token invalido ou expirado/);
});

test("an expired active WebSocket closes before processing its next message", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const users = [{
    username: "agent",
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }];
  const cwd = createSandbox(users);
  const port = await getUnusedPort();
  const jwtSecret = crypto.randomBytes(48).toString("base64url");
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: jwtSecret },
    stdio: "ignore",
    windowsHide: true,
  });
  let socket;
  t.after(async () => {
    socket?.terminate();
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const token = jwt.sign({ username: "agent", sessionVersion: 0 }, jwtSecret, { expiresIn: 2 });
  const { exp } = jwt.decode(token);
  assert.equal(typeof exp, "number");
  const origin = `http://127.0.0.1:${port}`;
  socket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: `rootark_session=${token}` }, origin });
  await waitForWebSocketEvent(socket, "connected");
  socket.send(JSON.stringify({ event: "ping" }));
  await waitForWebSocketEvent(socket, "pong");

  await new Promise((resolve) => setTimeout(resolve, Math.max(0, exp * 1000 - Date.now()) + 150));
  const close = waitForWebSocketClose(socket);
  const stalePong = waitForWebSocketEvent(socket, "pong", 500).then(() => {
    throw new Error("Expired WebSocket received pong");
  }, (error) => {
    if (!/Timed out/.test(error.message)) throw error;
  });
  socket.send(JSON.stringify({ event: "ping" }));
  await stalePong;
  const closed = await close;
  assert.equal(closed.code, 1008);
  assert.equal(closed.reason, "Sessao expirada");
});

async function runLogoutRevocationScenario(t, useDatabase) {
  const password = crypto.randomBytes(24).toString("base64url");
  const jwtSecret = crypto.randomBytes(48).toString("base64url");
  const cwd = createSandbox([{
    username: "agent",
    password: bcrypt.hashSync(password, 10),
    role: "user",
    permissions: { listFiles: true },
    sessionVersion: 0,
  }]);
  const port = await getUnusedPort();
  const origin = `http://127.0.0.1:${port}`;
  let child;
  let firstSocket;
  let secondSocket;
  const startServer = () => spawn(process.execPath, [SERVER], {
    cwd,
    env: {
      ...process.env,
      PORT: String(port),
      DB_ENABLED: useDatabase ? "true" : "false",
      DATABASE_URL: path.join(cwd, "data", "rootark.sqlite"),
      ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
      JWT_SECRET: jwtSecret,
    },
    stdio: "ignore",
    windowsHide: true,
  });
  const stopServer = async () => {
    if (!child || child.exitCode !== null) return;
    await new Promise((resolve) => {
      child.once("exit", resolve);
      child.kill();
    });
    child = null;
  };
  t.after(async () => {
    firstSocket?.terminate();
    secondSocket?.terminate();
    await stopServer();
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  child = startServer();
  assert.equal((await waitForServer(port)).status, 200);
  const firstSession = await login(port, "agent", password);
  const secondSession = await login(port, "agent", password);
  const firstToken = firstSession.cookie.match(/(?:^|; )rootark_session=([^;]+)/)[1];
  const secondToken = secondSession.cookie.match(/(?:^|; )rootark_session=([^;]+)/)[1];
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${firstToken}` } })).status, 200);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${secondToken}` } })).status, 200);

  firstSocket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: firstSession.cookie }, origin });
  secondSocket = new WebSocket(`ws://127.0.0.1:${port}/ws`, { headers: { cookie: secondSession.cookie }, origin });
  await Promise.all([
    waitForWebSocketEvent(firstSocket, "connected"),
    waitForWebSocketEvent(secondSocket, "connected"),
  ]);
  firstSocket.send(JSON.stringify({ event: "ping" }));
  secondSocket.send(JSON.stringify({ event: "ping" }));
  await Promise.all([
    waitForWebSocketEvent(firstSocket, "pong"),
    waitForWebSocketEvent(secondSocket, "pong"),
  ]);

  const missingCsrf = await request(port, "/auth/logout", {
    method: "POST",
    headers: { cookie: firstSession.cookie, origin },
  });
  assert.equal(missingCsrf.status, 403);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${firstToken}` } })).status, 200);

  const foreignOrigin = await request(port, "/auth/logout", {
    method: "POST",
    headers: {
      cookie: firstSession.cookie,
      origin: "https://attacker.example",
      "x-csrf-token": firstSession.csrf,
    },
  });
  assert.equal(foreignOrigin.status, 403);
  assert.equal(foreignOrigin.headers["set-cookie"], undefined);
  assert.equal((await request(port, "/auth/me", { headers: { cookie: firstSession.cookie } })).status, 200);

  // The logout audit broadcast may close revoked sockets immediately, so listen first.
  const firstSocketClose = waitForWebSocketClose(firstSocket, 10_000);
  const secondSocketClose = waitForWebSocketClose(secondSocket, 10_000);
  const logout = await request(port, "/auth/logout", {
    method: "POST",
    headers: { cookie: firstSession.cookie, origin, "x-csrf-token": firstSession.csrf },
  });
  assert.equal(logout.status, 204);
  assert.equal((await request(port, "/auth/me", { headers: { cookie: firstSession.cookie } })).status, 401);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${firstToken}` } })).status, 401);
  assert.equal((await request(port, "/auth/me", { headers: { cookie: secondSession.cookie } })).status, 401);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${secondToken}` } })).status, 401);

  firstSocket.send(JSON.stringify({ event: "ping" }));
  secondSocket.send(JSON.stringify({ event: "ping" }));
  assert.deepEqual(await firstSocketClose, { code: 1008, reason: "Sessao revogada" });
  assert.deepEqual(await secondSocketClose, { code: 1008, reason: "Sessao revogada" });

  await stopServer();
  child = startServer();
  assert.equal((await waitForServer(port)).status, 200);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${firstToken}` } })).status, 401);
  assert.equal((await request(port, "/auth/me", { headers: { authorization: `Bearer ${secondToken}` } })).status, 401);
  const freshSession = await login(port, "agent", password);
  assert.equal((await request(port, "/auth/me", { headers: { cookie: freshSession.cookie } })).status, 200);
}

test("logout revokes all cookie and bearer sessions across HTTP, WebSocket, and restart", { timeout: 90_000 }, async (t) => {
  await t.test("JSON persistence", { timeout: 30_000 }, (subtest) => runLogoutRevocationScenario(subtest, false));
  await t.test("SQLite persistence", { timeout: 30_000 }, (subtest) => runLogoutRevocationScenario(subtest, true));
});

test("browser pages contain no persisted auth keys or WebSocket token URLs", () => {
  for (const file of ["login.html", "index.html", "dashboard.html", "admin.html", "audit.html", "backups.html"]) {
    const contents = fs.readFileSync(`public/${file}`, "utf8");
    assert.doesNotMatch(contents, /localStorage\.(getItem|setItem|clear)\([^)]*(token|permissions|username|role)/);
    assert.doesNotMatch(contents, /\/ws\?token/);
  }
});

test("authenticated session script blocks cross-origin embedding while remaining usable same-origin", { timeout: 30_000 }, async (t) => {
  const password = crypto.randomBytes(24).toString("base64url");
  const cwd = createSandbox([{
    username: "admin",
    password: bcrypt.hashSync(password, 10),
    role: "admin",
    permissions: { manageUsers: true },
    sessionVersion: 0,
  }]);
  const port = await getUnusedPort();
  const child = spawn(process.execPath, [SERVER], {
    cwd,
    env: { ...process.env, PORT: String(port), DB_ENABLED: "false", ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true", JWT_SECRET: crypto.randomBytes(48).toString("base64url") },
    stdio: "ignore",
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        child.once("exit", resolve);
        child.kill();
      });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });

  assert.equal((await waitForServer(port)).status, 200);
  const admin = await login(port, "admin", password);
  const deniedForeignOrigin = await request(port, "/auth/session.js", {
    headers: { cookie: admin.cookie, origin: "https://attacker.invalid" },
  });
  assert.equal(deniedForeignOrigin.status, 403);
  assert.doesNotMatch(deniedForeignOrigin.body, /window\.ROOTARK_AUTH=/);
  const response = await request(port, "/auth/session.js", { headers: { cookie: admin.cookie } });
  assert.equal(response.status, 200);
  assert.equal(response.headers["cross-origin-resource-policy"], "same-origin");
  assert.match(response.headers["content-type"], /application\/javascript/i);
  assert.equal(response.headers["cache-control"], "no-store");
  assert.match(response.body, /window\.ROOTARK_AUTH=/);
});

test("dashboard activity escapes dynamic values before rendering", () => {
  const contents = fs.readFileSync("public/client/rootark-management.js", "utf8");
  const renderer = contents.match(/activity\.innerHTML = events\.length \? events\.map\(\(item\) => `([^`]+)`\)\.join\(""\)/);
  assert.ok(renderer, "the recent-activity renderer must remain discoverable");
  assert.match(renderer[1], /<span>\$\{esc\(eventDescription\(item\)\)\}<\/span>/);
  assert.match(renderer[1], /datetime="\$\{esc\(item\.timestamp \|\| ""\)\}"/);
  assert.match(renderer[1], />\$\{esc\(ui\.formatDate\(item\.timestamp\)\)\}<\/time>/);
});

test("session bootstrap escapes identity data before embedding JavaScript", () => {
  const contents = fs.readFileSync("server.js", "utf8");
  assert.match(contents, /JSON\.stringify\([^\n]+\.replace\(\/</);
});
