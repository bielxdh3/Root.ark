const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const test = require("node:test");
const { privateAuthorityDirectory } = require("./support/issue-65-private-authority-directory");

const ROOT = path.resolve(__dirname, "..");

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
      let text = "";
      res.on("data", (chunk) => { text += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: text }));
    });
    req.once("error", reject);
    req.end(body);
  });
}

async function waitForServer(port, timeout = 90_000) {
  const deadline = Date.now() + timeout;
  for (;;) {
    try { return await request(port, "/login.html"); }
    catch (error) {
      if (Date.now() > deadline) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

// Every store that records an account name as the owner of something that
// outlives the account.
const RETAINED = {
  "folder ownership": ["folders.json", (name) => [
    { id: "root", name: "Root", isRoot: true, createdBy: "sistema" },
    { id: "kept", name: "Kept", createdBy: name },
  ]],
  "file ownership": ["file-permissions.json", (name) => ({ "root/private.txt": { public: false, owner: name, users: {} } })],
  "encrypted file key access": ["encrypted-files.json", (name) => ({ "root/secret.bin": { accessControl: { authorizedUsers: [name] } } })],
  "public link": ["public-links.json", (name) => ({ ["a".repeat(48)]: { folderId: "root", fileName: "private.txt", createdBy: name, expiresAt: "2999-01-01T00:00:00.000Z" } })],
  "pending upload": ["pending-uploads.json", (name) => ({ "root/waiting.txt": { folderId: "root", fileName: "waiting.txt", uploadedBy: name } })],
};

async function startServer(t, fileName, build, dbEnabled, fallback = "true") {
  const password = crypto.randomBytes(24).toString("base64url");
  const cwd = privateAuthorityDirectory("rootark-issue-394-retained-owner-");
  let child;
  t.after(async () => {
    if (child && child.exitCode === null) {
      await new Promise((resolve) => { child.once("close", resolve); child.kill(); });
    }
    fs.rmSync(cwd, { recursive: true, force: true });
  });
  const data = path.join(cwd, "data");
  fs.mkdirSync(data, { recursive: true });
  fs.symlinkSync(path.join(ROOT, "public"), path.join(cwd, "public"), "junction");
  const account = (username, role) => ({ username, password: bcrypt.hashSync(password, 10), role, permissions: {}, sessionVersion: 0 });
  fs.writeFileSync(path.join(data, "users.json"), JSON.stringify([
    { ...account("admin", "admin"), permissions: { manageUsers: true } },
  ]));
  fs.writeFileSync(path.join(data, fileName), JSON.stringify(build("agent")));

  const port = await getUnusedPort();
  child = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    cwd,
    env: {
      SystemRoot: process.env.SystemRoot,
      SystemDrive: process.env.SystemDrive,
      PATH: path.dirname(process.execPath),
      HOME: cwd, USERPROFILE: cwd, LOCALAPPDATA: cwd, TEMP: cwd, TMP: cwd,
      PORT: String(port),
      DB_ENABLED: dbEnabled,
      DATABASE_URL: path.join(data, "rootark.sqlite"),
      DB_READ_FALLBACK_JSON: fallback,
      DB_WRITE_LEGACY_JSON: dbEnabled === "true" ? "false" : "true",
      AUDIT_HMAC_KEY: crypto.randomBytes(48).toString("base64url"),
      ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    },
    stdio: "ignore",
    windowsHide: true,
  });
  await waitForServer(port);

  const loginBody = JSON.stringify({ username: "admin", password });
  const login = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(loginBody) },
    body: loginBody,
  });
  assert.equal(login.status, 200);
  const cookie = login.headers["set-cookie"].map((value) => value.split(";")[0]).join("; ");
  const csrf = decodeURIComponent(/rootark_csrf=([^;]+)/.exec(cookie)[1]);
  const headers = { cookie, origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf };
  const createUser = (username) => {
    const body = JSON.stringify({ username, password: crypto.randomBytes(24).toString("base64url"), role: "user" });
    return request(port, "/users", {
      method: "POST",
      headers: { ...headers, "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      body,
    });
  };
  return { data, port, headers, createUser };
}

test("a username that still owns retained resources cannot be recreated", { timeout: 600_000 }, async (t) => {
  const cases = [
    ...Object.entries(RETAINED).map(([label, store]) => [label, store, "false"]),
    ["folder ownership with SQLite accounts", RETAINED["folder ownership"], "true"],
  ];
  for (const [label, [fileName, build], dbEnabled] of cases) {
    await t.test(label, { timeout: 120_000 }, async (subtest) => {
      const { data, port, headers, createUser } = await startServer(subtest, fileName, build, dbEnabled);

      // Resources seeded before the account exists do not block its first creation.
      assert.equal((await createUser("agent")).status, 201);
      assert.equal((await request(port, "/users/agent", { method: "DELETE", headers })).status, 200);
      const recreated = await createUser("agent");
      assert.equal(recreated.status, 409, `${label} must not pass to a new account: ${recreated.body}`);
      assert.match(JSON.parse(recreated.body).error, /recursos/i);
      // A name that was never deleted stays creatable, even with seeded ownership.
      fs.writeFileSync(path.join(data, "file-permissions.json"),
        JSON.stringify({ "root/seeded.txt": { public: false, owner: "newcomer", users: {} } }));
      assert.equal((await createUser("newcomer")).status, 201);
    });
  }
});

// An unreadable store is not an empty one: ownership is unknown, so the name stays refused.
async function assertRecreationUnconfirmed({ createUser }, label) {
  const response = await createUser("agent");
  assert.equal(response.status, 503, `${label} could not be read: ${response.status} ${response.body}`);
}

async function createAndDelete({ port, headers, createUser }) {
  assert.equal((await createUser("agent")).status, 201);
  assert.equal((await request(port, "/users/agent", { method: "DELETE", headers })).status, 200);
}

test("a deleted username is not recreated while a JSON ownership store is unreadable", { timeout: 600_000 }, async (t) => {
  for (const [label, [fileName, build]] of Object.entries(RETAINED)) {
    await t.test(label, { timeout: 120_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "false");
      await createAndDelete(server);
      const file = path.join(server.data, fileName);
      const intact = fs.readFileSync(file);
      fs.writeFileSync(file, "{");
      const response = await server.createUser("agent");
      assert.equal(response.status, 503, `${label} could not be read: ${response.status} ${response.body}`);
      fs.writeFileSync(file, intact);
      assert.equal((await server.createUser("agent")).status, 409);
    });
  }
});

test("a deleted username is not recreated while a SQLite ownership store is unreadable", { timeout: 600_000 }, async (t) => {
  const [fileName, build] = RETAINED["file ownership"];
  for (const fallback of ["false", "true"]) {
    await t.test(`JSON read fallback ${fallback}`, { timeout: 300_000 }, async (subtest) => {
      const server = await startServer(subtest, fileName, build, "true", fallback);
      await createAndDelete(server);
      const Database = require("better-sqlite3");
      for (const table of ["folders", "file_permissions", "encrypted_files", "public_links", "pending_uploads"]) {
        const rename = (from, to) => {
          const db = new Database(path.join(server.data, "rootark.sqlite"));
          try { db.exec(`ALTER TABLE ${from} RENAME TO ${to}`); } finally { db.close(); }
        };
        rename(table, `${table}_away`);
        await assertRecreationUnconfirmed(server, table);
        rename(`${table}_away`, table);
      }
    });
  }
});
