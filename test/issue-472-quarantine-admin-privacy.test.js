"use strict";

// Issue #472 owner decision: quarantine administration shows only that an item
// is held, its reason, size, date and the delete action. The uploader alone sees
// their own item, and administrators cannot recover uploader, folder or filename
// from the quarantine API, admin screen or audit reads.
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

function multipartFile(filename, bytes) {
  const boundary = `----rootark-${crypto.randomBytes(12).toString("hex")}`;
  const body = Buffer.concat([
    Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`),
    Buffer.from(bytes),
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ]);
  return { body, contentType: `multipart/form-data; boundary=${boundary}` };
}

test("issue #472: quarantine administration hides uploader, folder and filename while the uploader keeps their item", { timeout: 120_000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-issue-472-quarantine-");
  let child;
  t.after(async () => {
    try { if (child) await stop(child); }
    finally { fs.rmSync(directory, { recursive: true, force: true }); }
  });
  const password = crypto.randomBytes(24).toString("base64url");
  const account = (username, role = "user", permissions = {}) => ({
    username, role, password: bcrypt.hashSync(password, 10), sessionVersion: 0,
    permissions: { listFiles: true, upload: true, delete: true, createFolders: true, approve: false, ...permissions },
  });
  const write = (relative, value) => {
    const target = path.join(directory, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, typeof value === "string" ? value : JSON.stringify(value));
  };
  write("data/users.json", [
    account("alice"),
    account("bob"),
    account("root-admin", "admin"),
    account("manager", "user", { manageUsers: true, viewAuditLogs: true }),
  ]);
  write("data/quarantine.json", { items: [{
    id: "q1", originalFilename: "secret-scan.txt", uploader: "alice",
    storedQuarantineFilename: "q1.bin", folderId: "root", size: 1,
    reason: "scan", scanResult: { status: "suspicious" }, timestamp: new Date().toISOString(),
  }] });
  write("data/quarantine/q1.bin", "x");
  write("data/folders.json", [{ id: "root", name: "root", isRoot: true, users: {}, allowedUsers: [] }]);

  const port = await freePort();
  child = spawn(process.execPath, [SERVER], {
    cwd: directory,
    env: {
      ...process.env,
      NODE_ENV: "test",
      ROUTE_RATE_LIMIT_MAX: "10000",
      PORT: String(port),
      DB_ENABLED: "false",
      ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
      WEBDAV_ENABLED: "false",
      UPLOAD_SCAN_ENABLED: "false",
      UPLOAD_BLOCK_EXECUTABLES: "true",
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
    const login = await request(port, "/auth/login", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }), signal: t.signal,
    });
    assert.equal(login.status, 200);
    const cookies = login.headers["set-cookie"].map((cookie) => cookie.split(";", 1)[0]);
    const csrf = cookies.find((cookie) => cookie.startsWith("rootark_csrf=")).split("=", 2)[1];
    const call = async (method, url, body) => {
      const encodedBody = body ? JSON.stringify(body) : undefined;
      const response = await request(port, url, {
        method,
        headers: {
          cookie: cookies.join("; "), origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf,
          ...(encodedBody ? { "content-type": "application/json", "content-length": Buffer.byteLength(encodedBody) } : {}),
        },
        body: encodedBody,
        signal: t.signal,
      });
      return { status: response.status, text: String(response.body) };
    };
    call.cookieHeader = cookies.join("; ");
    call.csrf = csrf;
    call.upload = async (filename, bytes) => {
      const payload = multipartFile(filename, bytes);
      const response = await request(port, "/upload?folderId=root", {
        method: "POST",
        headers: {
          cookie: call.cookieHeader, origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf,
          "content-type": payload.contentType, "content-length": payload.body.length,
        },
        body: payload.body,
        signal: t.signal,
      });
      return { status: response.status, text: String(response.body) };
    };
    return call;
  }
  const alice = await signIn("alice");
  const bob = await signIn("bob");
  const admin = await signIn("root-admin");
  const manager = await signIn("manager");
  const listQuarantine = async (who) => {
    const response = await who("GET", "/quarantine");
    assert.equal(response.status, 200, response.text);
    return { raw: response.text, items: JSON.parse(response.text) };
  };

  await t.test("administrators and managers see only status, reason, size and date", async () => {
    for (const who of [admin, manager]) {
      const { raw, items } = await listQuarantine(who);
      assert.equal(items.length, 1);
      assert.deepEqual(Object.keys(items[0]).sort(), ["id", "reason", "size", "timestamp"]);
      assert.doesNotMatch(raw, /secret-scan|q1\.bin|alice|"originalFilename"|"uploader"|"folderId"|"scanResult"/);
    }
    const own = await listQuarantine(alice);
    assert.equal(own.items.length, 1);
    assert.equal(own.items[0].originalFilename, "secret-scan.txt");
    assert.equal(own.items[0].uploader, "alice");
    assert.equal(own.items[0].folderId, "root");
    assert.equal("storedQuarantineFilename" in own.items[0], false);
    assert.doesNotMatch(own.raw, /q1\.bin|storedQuarantineFilename/);
    const other = await listQuarantine(bob);
    assert.deepEqual(other.items, []);
    assert.doesNotMatch(other.raw, /q1|secret-scan|alice/);
  });

  await t.test("an uploader is notified, sees their own held item and other accounts do not", async () => {
    const upload = await alice.upload("suspicious-q472.exe", "inert executable fixture");
    assert.equal(upload.status, 415, upload.text);
    const body = JSON.parse(upload.text);
    assert.equal(body.error, "Upload bloqueado por politica de seguranca.");
    assert.ok(body.quarantine && typeof body.quarantine.id === "string" && body.quarantine.id.length > 0);
    assert.deepEqual(Object.keys(body.quarantine).sort(), ["id", "reason", "size", "timestamp"]);
    assert.equal(body.quarantine.reason, "suspicious_extension");
    assert.doesNotMatch(upload.text, /suspicious-q472/);

    for (const who of [admin, manager]) {
      const { raw, items } = await listQuarantine(who);
      assert.equal(items.length, 2);
      assert.ok(items.some((item) => item.id === body.quarantine.id));
      for (const item of items) {
        assert.deepEqual(Object.keys(item).sort(), ["id", "reason", "size", "timestamp"]);
      }
      assert.doesNotMatch(raw, /suspicious-q472|secret-scan|alice|"originalFilename"|"uploader"|"folderId"|"scanResult"/);
    }
    const own = await listQuarantine(alice);
    const held = own.items.find((item) => item.id === body.quarantine.id);
    assert.ok(held, "the uploader sees their own quarantined upload");
    assert.equal(held.originalFilename, "suspicious-q472.exe");
    assert.equal(held.uploader, "alice");
    assert.equal(held.folderId, "root");
    assert.equal("storedQuarantineFilename" in held, false);
    assert.deepEqual(await listQuarantine(bob).then((value) => value.items), []);
  });

  await t.test("administrator audit reads redact quarantined uploader, folder and filename", async () => {
    const logs = JSON.parse((await admin("GET", "/audit/logs?limit=200")).text).logs;
    const quarantineLogs = logs.filter((log) => ["upload.quarantined", "upload.scan.suspicious", "upload.scan.infected", "upload.scan.failed"]
      .includes(log.eventType) || log.target?.type === "quarantine");
    assert.ok(quarantineLogs.some((log) => log.eventType === "upload.scan.suspicious"));
    assert.ok(quarantineLogs.some((log) => log.eventType === "upload.quarantined"));
    const serialized = JSON.stringify(quarantineLogs);
    assert.doesNotMatch(serialized, /suspicious-q472|secret-scan|"filename"|"folderId"|"extension"|"alice"/);
    for (const log of quarantineLogs) {
      assert.notEqual(log.actor?.username, "alice");
      assert.notEqual(log.target?.id, "suspicious-q472.exe");
      if (log.eventType !== "quarantine.deleted") assert.equal(log.actor.username, "conta privada");
    }
    for (const eventType of ["upload.scan.suspicious", "upload.quarantined"]) {
      const filtered = JSON.parse((await admin("GET", `/audit/logs?eventType=${eventType}&username=alice`)).text);
      assert.deepEqual(filtered.logs, [], "filtering audit by the hidden uploader must not expose their held event");
    }
    const summary = await admin("GET", "/audit/summary");
    assert.equal(summary.status, 200, summary.text);
    assert.doesNotMatch(summary.text, /suspicious-q472|secret-scan/);
    for (const format of ["json", "csv"]) {
      const exported = await admin("POST", `/audit/export?format=${format}`, {});
      assert.equal(exported.status, 200, exported.text);
      assert.doesNotMatch(exported.text, /suspicious-q472|secret-scan/);
    }
  });

  await t.test("only an account manager can delete, and the delete event exposes no uploader metadata", async () => {
    assert.equal((await bob("DELETE", "/quarantine/q1")).status, 403);
    assert.equal((await alice("DELETE", "/quarantine/q1")).status, 403);
    assert.equal(fs.existsSync(path.join(directory, "data", "quarantine", "q1.bin")), true);

    const deleted = await admin("DELETE", "/quarantine/q1");
    assert.equal(deleted.status, 200, deleted.text);
    assert.equal(fs.existsSync(path.join(directory, "data", "quarantine", "q1.bin")), false);
    const remaining = await listQuarantine(admin);
    assert.equal(remaining.items.length, 1);
    assert.equal(remaining.items[0].id !== "q1", true);
    assert.doesNotMatch(remaining.raw, /suspicious-q472|secret-scan|alice|q1\.bin/);

    const deletedLogs = JSON.parse((await admin("GET", "/audit/logs?eventType=quarantine.deleted&limit=200")).text).logs;
    assert.equal(deletedLogs.length, 1);
    assert.equal(deletedLogs[0].actor?.username, "root-admin");
    assert.deepEqual(Object.keys(deletedLogs[0].details || {}), ["reason"]);
    assert.equal(deletedLogs[0].target?.id, "arquivo privado");
    const logs = await admin("GET", "/audit/logs?limit=200");
    assert.doesNotMatch(logs.text, /secret-scan|suspicious-q472/);
    const summary = await admin("GET", "/audit/summary");
    assert.doesNotMatch(summary.text, /secret-scan|suspicious-q472/);
    for (const format of ["json", "csv"]) {
      const exported = await admin("POST", `/audit/export?format=${format}`, {});
      assert.equal(exported.status, 200, exported.text);
      assert.doesNotMatch(exported.text, /secret-scan|suspicious-q472/);
    }

    const held = (await listQuarantine(alice)).items.find((item) => item.originalFilename === "suspicious-q472.exe");
    assert.ok(held, "the uploader keeps their own item until it is deleted");
    assert.equal((await admin("DELETE", `/quarantine/${held.id}`)).status, 200);
    assert.deepEqual((await listQuarantine(alice)).items, []);
  });
});