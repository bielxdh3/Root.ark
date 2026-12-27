"use strict";

// Issue #472: every account has a personal space. Nothing of another account is
// reachable without an explicit share, on every access path.
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");
const { waitForFixtureListen, request, stop } = require("./support/realtime-server-readiness");

const SERVER = path.resolve(__dirname, "..", "server.js");

function freePort() {
  return new Promise((resolve, reject) => {
    const listener = http.createServer();
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", () => {
      const port = listener.address().port;
      listener.close(() => resolve(port));
    });
  });
}

test("issue #472: files are private until their owner shares them", { timeout: 120_000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-issue-472-");
  let child;
  t.after(async () => {
    try { if (child) await stop(child); }
    finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
  const password = crypto.randomBytes(24).toString("base64url");
  const account = (username, role = "user") => ({
    username, role, password: bcrypt.hashSync(password, 10), sessionVersion: 0,
    permissions: { listFiles: true, upload: true, delete: true, approve: false },
  });
  const write = (relative, value) => {
    const target = path.join(directory, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, typeof value === "string" ? value : JSON.stringify(value));
  };
  write("data/users.json", [account("alice"), account("bob"), account("root-admin", "admin")]);
  write("data/folders.json", [
    { id: "root", name: "root", isRoot: true, users: {}, allowedUsers: [] },
    { id: "fa", name: "alice-folder", createdBy: "alice", users: {}, allowedUsers: [], isRoot: false },
  ]);
  // `public: true` is what every pre-#472 entry holds by default.
  const legacy = (folderId, fileName) => ({ folderId, fileName, owner: "alice", public: true, users: {} });
  write("data/file-permissions.json", {
    "root/alice.txt": legacy("root", "alice.txt"),
    "fa/inside.txt": legacy("fa", "inside.txt"),
    "fa/other.txt": legacy("fa", "other.txt"),
  });
  write("data/actions-history.json", [{ id: "h1", action: "upload", fileName: "alice.txt", actor: "alice", details: { folderId: "root" }, createdAt: new Date().toISOString() }]);
  write("uploads/alice.txt", "alice root");
  write("uploads/orphan.txt", "no recorded owner");
  write("uploads/fa/inside.txt", "alice inside");
  write("uploads/fa/other.txt", "alice other");

  const port = await freePort();
  child = spawn(process.execPath, [SERVER], {
    cwd: directory,
    env: {
      ...process.env,
      NODE_ENV: "test",
      PORT: String(port),
      DB_ENABLED: "false",
      ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
      WEBDAV_ENABLED: "true",
      UPLOAD_SCAN_ENABLED: "false",
      CHUNK_UPLOAD_STORAGE_TOPOLOGY: "single-host-local-volume",
      CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_BYTES: String(64 * 1024 * 1024),
      CHUNK_UPLOAD_QUOTA_SYSTEM_BYTES: String(128 * 1024 * 1024),
      CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_ENTRIES: "5000",
      CHUNK_UPLOAD_QUOTA_SYSTEM_ENTRIES: "10000",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  await waitForFixtureListen(child, port, t.signal);

  async function signIn(username) {
    const login = await request(port, "/auth/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username, password }), signal: t.signal });
    assert.equal(login.status, 200);
    const cookies = login.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
    const csrf = cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1];
    const basic = `Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`;
    const call = async (method, url, body) => {
      const response = await request(port, url, {
        method,
        headers: { cookie: cookies.join("; "), origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf, ...(body ? { "content-type": "application/json" } : {}) },
        body: body ? JSON.stringify(body) : undefined,
        signal: t.signal,
      });
      return { status: response.status, text: String(response.body) };
    };
    call.dav = async (method, url, body) => {
      const response = await request(port, url, { method, headers: { authorization: basic, depth: "1", ...(body ? { "content-type": "text/plain" } : {}) }, body, signal: t.signal });
      return { status: response.status, text: String(response.body) };
    };
    return call;
  }
  const alice = await signIn("alice");
  const bob = await signIn("bob");
  const admin = await signIn("root-admin");

  const names = async (who, url) => {
    const response = await who("GET", url);
    return response.status === 200 ? JSON.parse(response.text).map((item) => item.name).sort() : response.status;
  };
  const bobSees = async () => ({
    root: await names(bob, "/list"),
    folder: await names(bob, "/list?folderId=fa"),
    search: await names(bob, "/files/search?folderId=all&q=txt"),
  });
  const nothing = { root: [], folder: 403, search: [] };

  await t.test("every path denies another account by default", async () => {
    assert.deepEqual(await bobSees(), nothing);
    assert.deepEqual(await names(bob, "/folders"), ["root"]);
    for (const [method, url, body] of [
      ["GET", "/files/alice.txt"],
      ["GET", "/files/orphan.txt"],
      ["GET", "/preview/text/public/alice.txt"],
      ["GET", "/versions/alice.txt"],
      ["GET", "/download/alice.txt/v/1"],
      ["POST", "/file-open-token", { name: "alice.txt" }],
      ["GET", "/file-access?name=alice.txt"],
      ["PUT", "/file-access", { name: "alice.txt", public: false, users: { bob: { read: true } } }],
      ["POST", "/share", { name: "alice.txt", expiresInMinutes: 60 }],
      ["PUT", "/rename", { oldName: "alice.txt", newName: "taken.txt" }],
      ["PUT", "/move", { name: "alice.txt", fromFolderId: "root", toFolderId: "fa" }],
      ["POST", "/delete/alice.txt"],
      ["GET", "/folders/fa/access"],
    ]) {
      const response = await bob(method, url, body);
      assert.ok([403, 404].includes(response.status), `${method} ${url} answered ${response.status}`);
    }
    assert.doesNotMatch((await bob("GET", "/history")).text, /alice\.txt/);
    assert.equal((await bob.dav("GET", "/dav/alice.txt")).status, 404);
    assert.doesNotMatch((await bob.dav("PROPFIND", "/dav/")).text, /alice|orphan/);
    assert.equal(fs.readFileSync(path.join(directory, "uploads", "alice.txt"), "utf8"), "alice root");
  });

  await t.test("the owner and the administrator keep their access", async () => {
    assert.deepEqual(await names(alice, "/list"), ["alice.txt"]);
    assert.deepEqual(await names(alice, "/list?folderId=fa"), ["inside.txt", "other.txt"]);
    assert.deepEqual(await names(admin, "/list"), ["alice.txt", "orphan.txt"]);
  });

  const shareFile = (name, folderId, users, groupIds = []) =>
    alice("PUT", "/file-access", { name, folderId, public: Object.keys(users).length === 0 && !groupIds.length, users, groupIds });
  const read = { bob: { read: true, edit: false } };

  await t.test("sharing one file, then revoking it", async () => {
    assert.equal((await shareFile("alice.txt", "root", read)).status, 200);
    assert.deepEqual(await bobSees(), { root: ["alice.txt"], folder: 403, search: ["alice.txt"] });
    assert.equal((await bob("GET", "/files/alice.txt")).status, 200);
    assert.equal((await bob.dav("GET", "/dav/alice.txt")).status, 200);
    assert.equal((await bob("PUT", "/rename", { oldName: "alice.txt", newName: "taken.txt" })).status, 403);
    assert.equal((await shareFile("alice.txt", "root", {})).status, 200);
    assert.deepEqual(await bobSees(), nothing);
  });

  await t.test("a single file shared from a private folder exposes only that file", async () => {
    assert.equal((await shareFile("inside.txt", "fa", read)).status, 200);
    assert.deepEqual(await bobSees(), { root: [], folder: ["inside.txt"], search: ["inside.txt"] });
    assert.equal((await shareFile("inside.txt", "fa", {})).status, 200);
    assert.deepEqual(await bobSees(), nothing);
  });

  await t.test("sharing a folder, then revoking it", async () => {
    assert.equal((await alice("PUT", "/folders/fa/access", { users: read })).status, 200);
    assert.deepEqual(await bobSees(), { root: [], folder: ["inside.txt", "other.txt"], search: ["inside.txt", "other.txt"] });
    assert.match((await bob.dav("PROPFIND", "/dav/alice-folder/")).text, /inside\.txt/);
    assert.equal((await alice("PUT", "/folders/fa/access", { users: {} })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
  });

  await t.test("sharing everything with an account or a group, then revoking it", async () => {
    const all = { root: ["alice.txt"], folder: ["inside.txt", "other.txt"], search: ["alice.txt", "inside.txt", "other.txt"] };
    assert.equal((await alice("PUT", "/account-access", { users: read })).status, 200);
    assert.deepEqual(await bobSees(), all);
    assert.deepEqual(JSON.parse((await alice("GET", "/account-access")).text).users, read);
    assert.deepEqual(JSON.parse((await bob("GET", "/account-access")).text).users, {});
    assert.equal((await alice("PUT", "/account-access", { users: {} })).status, 200);
    assert.deepEqual(await bobSees(), nothing);

    const created = await admin("POST", "/groups", { name: "team", members: ["bob"] });
    assert.equal(created.status, 201);
    const body = JSON.parse(created.text);
    const groupId = body.id || body.group.id;
    assert.equal((await alice("PUT", "/account-access", { users: {}, groupIds: [groupId] })).status, 200);
    assert.deepEqual(await bobSees(), all);
    assert.equal((await alice("PUT", "/account-access", { users: {}, groupIds: [] })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
    assert.equal((await shareFile("alice.txt", "root", {}, [groupId])).status, 200);
    assert.deepEqual((await bobSees()).root, ["alice.txt"]);
    assert.equal((await shareFile("alice.txt", "root", {})).status, 200);
  });

  await t.test("a same-name upload cannot replace another account's file", async () => {
    assert.equal((await bob.dav("PUT", "/dav/alice.txt", "bob content")).status, 201);
    assert.equal(fs.existsSync(path.join(directory, "temp", "alice.txt")), false);
    assert.equal(fs.existsSync(path.join(directory, "temp", "alice-1.txt")), true);
  });

  await t.test("approving an editor's new version keeps the owner", async () => {
    assert.equal((await shareFile("alice.txt", "root", { bob: { read: true, edit: true } })).status, 200);
    assert.equal((await bob.dav("PUT", "/dav/alice.txt", "bob edit")).status, 201);
    assert.equal((await admin("POST", "/approve/alice.txt")).status, 200);
    const entries = JSON.parse(fs.readFileSync(path.join(directory, "data", "file-permissions.json"), "utf8"));
    assert.equal(entries["root/alice.txt"].owner, "alice");
  });
});
