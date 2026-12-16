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

test("issue 392 serializes concurrent WebDAV moves of one source", { timeout: 30_000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-issue-392-webdav-move-");
  let child;
  t.after(async () => {
    try { if (child) await stop(child); }
    finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
  fs.mkdirSync(path.join(directory, "data"), { recursive: true });
  fs.mkdirSync(path.join(directory, "uploads"), { recursive: true });
  const password = crypto.randomBytes(24).toString("base64url");
  fs.writeFileSync(path.join(directory, "data", "users.json"), JSON.stringify([{
    username: "fixture-admin", password: bcrypt.hashSync(password, 10), role: "admin",
    permissions: { listFiles: true, upload: true }, sessionVersion: 0,
  }]));
  const sourcePath = path.join(directory, "uploads", "source.txt");
  fs.writeFileSync(sourcePath, "synthetic MOVE content");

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
      WEBDAV_ALLOW_MOVE: "true",
      UPLOAD_SCAN_ENABLED: "false",
      CHUNK_UPLOAD_STORAGE_TOPOLOGY: "single-host-local-volume",
      CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_BYTES: String(64 * 1024 * 1024),
      CHUNK_UPLOAD_QUOTA_SYSTEM_BYTES: String(128 * 1024 * 1024),
      CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_ENTRIES: "5000",
      CHUNK_UPLOAD_QUOTA_SYSTEM_ENTRIES: "10000",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    },
    stdio: ["ignore", "ignore", "pipe"],
    windowsHide: true,
  });
  await waitForFixtureListen(child, port, t.signal);

  const authorization = `Basic ${Buffer.from(`fixture-admin:${password}`).toString("base64")}`;
  const move = (name) => request(port, "/dav/source.txt", {
    method: "MOVE",
    headers: {
      authorization,
      destination: `http://127.0.0.1:${port}/dav/${name}`,
      overwrite: "F",
    },
    signal: t.signal,
  });
  const results = await Promise.all([move("first.txt"), move("second.txt")]);
  const accepted = results.filter((response) => response.status === 201);
  assert.equal(accepted.length, 1, `statuses: ${results.map((response) => response.status).join(",")}`);
  assert.ok(results.some((response) => [404, 409].includes(response.status)),
    `the queued request must revalidate the source: ${results.map((response) => response.status).join(",")}`);

  const destinations = ["first.txt", "second.txt"]
    .filter((name) => fs.existsSync(path.join(directory, "uploads", name)));
  assert.equal(destinations.length, 1);
  assert.equal(fs.readFileSync(path.join(directory, "uploads", destinations[0]), "utf8"),
    "synthetic MOVE content");
  assert.equal(fs.existsSync(sourcePath), false);
});
