"use strict";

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

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");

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

test("F038 WebDAV uploads into a read-only folder are refused and F013 link passwords need 8 chars", { timeout: 60_000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-issue-392-readonly-");
  let child;
  t.after(async () => {
    try { if (child) await stop(child); }
    finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
  fs.mkdirSync(path.join(directory, "data"), { recursive: true });
  fs.mkdirSync(path.join(directory, "uploads"), { recursive: true });
  const password = crypto.randomBytes(24).toString("base64url");
  fs.writeFileSync(path.join(directory, "data", "users.json"), JSON.stringify([{
    username: "reader", password: bcrypt.hashSync(password, 10), role: "user",
    permissions: { listFiles: true, upload: true, download: true }, sessionVersion: 0,
  }]));
  const folder = (id, name, edit) => ({ id, name, createdBy: "someone-else", users: { reader: { read: true, edit } }, allowedUsers: ["reader"], isRoot: false });
  fs.writeFileSync(path.join(directory, "data", "folders.json"), JSON.stringify([{ id: "root", name: "root", isRoot: true, users: {}, allowedUsers: [] }, folder("folder-readonly", "locked", false), folder("folder-writable", "open", true)]));
  fs.writeFileSync(path.join(directory, "data", "file-permissions.json"), JSON.stringify({ "root/mine.txt": { owner: "reader", public: false, users: {} } }));
  fs.writeFileSync(path.join(directory, "uploads", "mine.txt"), "synthetic content");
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
  const authorization = `Basic ${Buffer.from(`reader:${password}`).toString("base64")}`;
  const dav = (method, url, headers = {}, body) => request(port, url, { method, headers: { authorization, ...headers }, body, signal: t.signal });

  const put = await dav("PUT", "/dav/locked/new.txt", { "content-type": "text/plain" }, "blocked");
  assert.equal(put.status, 403);
  assert.equal(fs.existsSync(path.join(directory, "uploads", "folder-readonly", "new.txt")), false);
  const allowed = await dav("PUT", "/dav/open/new.txt", { "content-type": "text/plain" }, "allowed");
  assert.equal(allowed.status, 201);

  const login = await request(port, "/auth/login", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ username: "reader", password }), signal: t.signal });
  assert.equal(login.status, 200);
  const cookies = login.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
  const csrf = cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1];
  const share = await request(port, "/share", { method: "POST", headers: { "content-type": "application/json", cookie: cookies.join("; "), origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf }, body: JSON.stringify({ name: "mine.txt", expiresInMinutes: 60, password: "short67" }), signal: t.signal });
  assert.equal(share.status, 400);
  assert.match(String(share.body), /8 e 128/);
});
