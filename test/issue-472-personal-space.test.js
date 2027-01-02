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
const express = require("express");
const syncProtocol = require("../sync-client/rootark-sync-protocol");
const { registerSyncRoutes } = require("../src/routes/sync");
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
    permissions: { listFiles: true, upload: true, delete: true, createFolders: true, approve: false },
  });
  const write = (relative, value) => {
    const target = path.join(directory, relative);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, typeof value === "string" ? value : JSON.stringify(value));
  };
  const pendingApprovalId = (folderId, name) => JSON.parse(fs.readFileSync(path.join(directory, "data", "pending-uploads.json"), "utf8"))[`${folderId}/${name}`].approvalId;
  const approvePending = (who, folderId, name) => who("POST", `/pending/${pendingApprovalId(folderId, name)}/approve`, {});
  write("data/users.json", [account("alice"), account("bob"), account("root-admin", "admin"),
    { ...account("manager"), permissions: { listFiles: true, upload: true, delete: true, approve: false, manageUsers: true, manageTrash: true, viewAnalytics: true, viewAuditLogs: true, manageBackups: true } }]);
  write("data/quarantine.json", { items: [{ id: "q1", originalFilename: "secret-scan.txt", uploader: "alice", storedQuarantineFilename: "q1.bin", folderId: "root", size: 1, reason: "scan", timestamp: new Date().toISOString() }] });
  write("data/quarantine/q1.bin", "x");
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
  write("temp/fa/alice-pending.txt", "pending private upload");
  write("data/pending-uploads.json", {
    "fa/alice-pending.txt": { uploadedBy: "alice", uploadedAt: new Date().toISOString(), folderId: "fa" },
  });

  const port = await freePort();
  child = spawn(process.execPath, [SERVER], {
    cwd: directory,
    env: {
      ...process.env,
      NODE_ENV: "test",
      // This fixture covers privacy and authorization decisions, not the shared
      // per-IP request quota; its many route checks reuse one loopback address.
      ROUTE_RATE_LIMIT_MAX: "10000",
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
      const encodedBody = body ? JSON.stringify(body) : undefined;
      const response = await request(port, url, {
        method,
        headers: { cookie: cookies.join("; "), origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrf,
          ...(encodedBody ? { "content-type": "application/json", "content-length": Buffer.byteLength(encodedBody) } : {}) },
        body: encodedBody,
        signal: t.signal,
      });
      return { status: response.status, text: String(response.body) };
    };
    call.cookieHeader = cookies.join("; ");
    call.dav = async (method, url, body) => {
      const response = await request(port, url, { method, headers: { authorization: basic, depth: "1", ...(body ? { "content-type": "text/plain" } : {}) }, body, signal: t.signal });
      return { status: response.status, text: String(response.body) };
    };
    return call;
  }
  let alice = await signIn("alice");
  const bob = await signIn("bob");
  const admin = await signIn("root-admin");
  const manager = await signIn("manager");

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
      ["GET", "/preview/file/public/alice.txt"],
      ["GET", "/preview/text/public/alice.txt"],
      ["GET", "/versions/alice.txt"],
      ["GET", "/download/alice.txt/v/1"],
      ["POST", "/file-open-token", { name: "alice.txt" }],
      ["POST", "/version-open-token", { name: "alice.txt", version: 1 }],
      ["POST", "/versions/alice.txt/initialize", {}],
      ["POST", "/restore/alice.txt/v/1", {}],
      ["DELETE", "/versions/alice.txt/v/1"],
      ["GET", "/encrypted/alice.txt/metadata"],
      ["POST", "/encrypted-download/alice.txt", {}],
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

  await t.test("the owner keeps their access", async () => {
    assert.deepEqual(await names(alice, "/list"), ["alice.txt"]);
    assert.deepEqual(await names(alice, "/list?folderId=fa"), ["inside.txt", "other.txt"]);
  });

  await t.test("native sync object ids stay isolated between accounts", async () => {
    // The application server correctly refuses unsigned sync writes unless its
    // atomic device registry is provisioned. This route fixture isolates the
    // separate per-account storage invariant; protected-device refusal has its
    // own issue #65 regression coverage.
    const syncApp = express();
    syncApp.use(express.json());
    const syncRoutes = registerSyncRoutes({
      app: syncApp,
      storagePath: path.join(directory, "data", "sync-objects-isolation.json"),
      requireDeviceAuthorization: false,
      authenticate: (req, res, next) => {
        const username = req.headers["x-test-account"];
        if (username !== "alice" && username !== "bob") return res.sendStatus(401);
        req.user = { username, role: "user", permissions: { upload: true, delete: true, listFiles: true } };
        next();
      },
      requirePermission: () => (_req, _res, next) => next(),
    });
    await syncRoutes.ready;
    const syncServer = await new Promise((resolve) => {
      const instance = syncApp.listen(0, "127.0.0.1", () => resolve(instance));
    });
    t.after(() => new Promise((resolve) => syncServer.close(resolve)));
    const syncCall = async (username, method, url, body) => {
      const encodedBody = body ? JSON.stringify(body) : undefined;
      const response = await request(syncServer.address().port, url, {
        method,
        headers: { "x-test-account": username, origin: `http://127.0.0.1:${syncServer.address().port}`,
          ...(encodedBody ? { "content-type": "application/json", "content-length": Buffer.byteLength(encodedBody) } : {}) },
        body: encodedBody,
        signal: t.signal,
      });
      return { status: response.status, text: String(response.body) };
    };
    const createSyncObject = (deviceId, suffix) => syncProtocol.createOperation({
      operation: "create",
      objectId: "same-object-id",
      fileId: `${suffix}-file-id`,
      versionId: `${suffix}-version-id`,
      operationId: `${suffix}-operation-id`,
      deviceId,
      keyEpoch: "epoch-1",
      compartmentId: "private",
      revision: { counter: 1, deviceId },
      metadata: { path: `${suffix}.txt`, name: `${suffix}.txt`, size: 12 },
      plaintext: Buffer.from("private data"),
      fileKey: crypto.randomBytes(32),
    });
    const aliceCreated = await syncCall("alice", "POST", "/sync/v1/objects", createSyncObject("alice-device", "alice"));
    assert.equal(aliceCreated.status, 201, aliceCreated.text);
    assert.ok(JSON.parse((await syncCall("alice", "GET", "/sync/v1/objects")).text).objects
      .some((item) => item.objectId === "same-object-id"));
    assert.deepEqual(JSON.parse((await syncCall("bob", "GET", "/sync/v1/objects")).text).objects, []);
    assert.equal((await syncCall("bob", "GET", "/sync/v1/objects/same-object-id")).status, 404);
    assert.equal((await syncCall("bob", "GET", "/sync/v1/objects/same-object-id/history")).status, 404);

    const bobCreated = await syncCall("bob", "POST", "/sync/v1/objects", createSyncObject("bob-device", "bob"));
    assert.equal(bobCreated.status, 201, bobCreated.text);
    const aliceObject = JSON.parse((await syncCall("alice", "GET", "/sync/v1/objects/same-object-id")).text);
    const bobObject = JSON.parse((await syncCall("bob", "GET", "/sync/v1/objects/same-object-id")).text);
    assert.equal(aliceObject.operationId, "alice-operation-id");
    assert.equal(bobObject.operationId, "bob-operation-id");
    assert.deepEqual(JSON.parse((await syncCall("alice", "GET", "/sync/v1/objects")).text).objects
      .map((item) => item.operationId), ["alice-operation-id"]);
    assert.deepEqual(JSON.parse((await syncCall("bob", "GET", "/sync/v1/objects")).text).objects
      .map((item) => item.operationId), ["bob-operation-id"]);
    assert.deepEqual(JSON.parse((await syncCall("alice", "GET", "/sync/v1/objects/same-object-id/history")).text)
      .versions.map((version) => version.operationId), ["alice-operation-id"]);
    assert.deepEqual(JSON.parse((await syncCall("bob", "GET", "/sync/v1/objects/same-object-id/history")).text)
      .versions.map((version) => version.operationId), ["bob-operation-id"]);
  });

  await t.test("an administrator or user manager reaches nothing of another account", async () => {
    for (const who of [admin, manager]) {
      assert.deepEqual(await names(who, "/list"), ["orphan.txt"]);
      assert.deepEqual(await names(who, "/list?folderId=fa"), 403);
      assert.deepEqual(await names(who, "/folders"), ["root"]);
      assert.deepEqual(await names(who, "/files/search?folderId=all&q=txt"), ["orphan.txt"]);
      for (const [method, url, body] of [
        ["GET", "/files/alice.txt"],
        ["GET", "/preview/file/public/alice.txt"],
        ["GET", "/preview/text/public/alice.txt"],
        ["GET", "/versions/alice.txt"],
        ["GET", "/download/alice.txt/v/1"],
        ["POST", "/file-open-token", { name: "alice.txt" }],
        ["POST", "/version-open-token", { name: "alice.txt", version: 1 }],
        ["POST", "/versions/alice.txt/initialize", {}],
        ["POST", "/restore/alice.txt/v/1", {}],
        ["DELETE", "/versions/alice.txt/v/1"],
        ["GET", "/encrypted/alice.txt/metadata"],
        ["POST", "/encrypted-download/alice.txt", {}],
        ["GET", "/file-access?name=alice.txt"],
        ["PUT", "/file-access", { name: "alice.txt", public: false, users: { manager: { read: true } } }],
        ["PUT", "/rename", { oldName: "alice.txt", newName: "taken.txt" }],
        ["POST", "/delete/alice.txt"],
        ["GET", "/folders/fa/access"],
        ["PUT", "/folders/fa/access", { users: { manager: { read: true } } }],
      ]) {
        const response = await who(method, url, body);
        assert.ok([403, 404].includes(response.status), `${method} ${url} answered ${response.status}`);
      }
      assert.doesNotMatch((await who("GET", "/history")).text, /alice\.txt/);
      assert.equal((await who.dav("GET", "/dav/alice.txt")).status, 404);
      assert.doesNotMatch((await who.dav("PROPFIND", "/dav/")).text, /alice\.txt|alice-folder/);
      const quarantine = await who("GET", "/quarantine");
      assert.equal(quarantine.status, 200);
      assert.doesNotMatch(quarantine.text, /secret-scan/);
    }
  });

  await t.test("the administrator shortcuts carry no other account's names", async () => {
    assert.equal((await alice("GET", "/files/inside.txt?folderId=fa")).status, 200);
    assert.equal((await alice("POST", "/delete/other.txt?folderId=fa")).status, 200);
    const item = JSON.parse((await alice("GET", "/trash")).text).items.find((entry) => entry.originalFileName === "other.txt");
    for (const who of [admin, manager]) {
      // alice.txt is left out: an administrator's own refused attempts record the name they typed.
      for (const url of ["/trash", "/analytics/recent", "/analytics/downloads-by-file", "/audit/logs?limit=200", "/audit/summary"]) {
        const response = await who("GET", url);
        assert.equal(response.status, 200, url);
        assert.doesNotMatch(response.text, /inside\.txt|other\.txt/, url);
      }
      assert.doesNotMatch((await who("POST", "/audit/export", {})).text, /inside\.txt|other\.txt/);
      assert.ok([403, 404].includes((await who("POST", `/trash/${item.id}/restore`)).status));
      assert.ok([403, 404].includes((await who("DELETE", `/trash/${item.id}`)).status));
      const emptied = await who("DELETE", "/trash", { confirmation: "DELETE" });
      assert.equal(emptied.status, 200, emptied.text);
      assert.equal(JSON.parse(emptied.text).deletedCount, 0);
      assert.match((await alice("GET", "/trash")).text, /other\.txt/);
    }
    const backup = await admin("POST", "/backups", { notes: "issue-472-route-inventory" });
    assert.ok([200, 201].includes(backup.status), backup.text);
    const backupId = JSON.parse((await admin("GET", "/backups")).text);
    const id = (backupId.backups || backupId.items || backupId)[0].id;
    const manifest = await admin("GET", `/backups/${id}/manifest`);
    assert.equal(manifest.status, 200, manifest.text);
    assert.doesNotMatch(manifest.text, /alice\.txt|inside\.txt/);
    assert.equal((await admin("GET", `/backups/${id}/download`)).status, 403);
    // The owner still restores their own file.
    assert.equal((await alice("POST", `/trash/${item.id}/restore`)).status, 200);
  });

  const shareFile = (name, folderId, users, groupIds = []) =>
    alice("PUT", "/file-access", { name, folderId, public: Object.keys(users).length === 0 && !groupIds.length, users, groupIds });
  const read = { bob: { read: true, edit: false } };

  // Windows and macOS open the same file under other spellings; none of them may look unowned.
  await t.test("another spelling of a name never reaches another account's file", async () => {
    const variants = ["ALICE.TXT", "Alice.txt"];
    if (process.platform === "win32") variants.push("alice.txt.", "alice.txt::$DATA");
    for (const who of [admin, manager, bob]) {
      for (const name of variants) {
        const encoded = encodeURIComponent(name);
        for (const [method, url, body] of [
          ["GET", `/files/${encoded}`],
          ["GET", `/preview/text/public/${encoded}`],
          ["GET", `/versions/${encoded}`],
          ["GET", `/download/${encoded}/v/1`],
          ["POST", "/file-open-token", { name }],
          ["GET", `/file-access?name=${encoded}`],
          ["PUT", "/file-access", { name, public: false, users: { manager: { read: true } } }],
          ["POST", "/share", { name, expiresInMinutes: 60 }],
          ["PUT", "/rename", { oldName: name, newName: "taken.txt" }],
          ["PUT", "/move", { name, fromFolderId: "root", toFolderId: "fa" }],
          ["POST", `/delete/${encoded}`],
        ]) {
          const response = await who(method, url, body);
          assert.ok([400, 403, 404].includes(response.status), `${method} ${url} answered ${response.status}`);
        }
        const dav = await who.dav("GET", `/dav/${encoded}`);
        assert.ok([400, 403, 404].includes(dav.status), `WebDAV GET ${name} answered ${dav.status}`);
      }
    }
    assert.equal(fs.readFileSync(path.join(directory, "uploads", "alice.txt"), "utf8"), "alice root");
  });

  await t.test("backup responses hide another account's file names and pending restore entries", async () => {
    const backup = await admin("POST", "/backups", { notes: "issue-472-backup-metadata" });
    assert.ok([200, 201].includes(backup.status), backup.text);
    const id = JSON.parse(backup.text).backup.id;
    // Persisted backup metadata carries archive paths and pending restore entries.
    const backupFile = path.join(directory, "data", "backup-history.json");
    const history = JSON.parse(fs.readFileSync(backupFile, "utf8"));
    const stored = history.find((entry) => entry.id === id);
    stored.metadata = {
      ...stored.metadata,
      restoreSync: { state: "pending", entries: [{ folderId: "root", name: "alice.txt" }] },
    };
    fs.writeFileSync(backupFile, JSON.stringify(history));
    for (const url of ["/backups", "/backups/latest-status"]) {
      const response = await admin("GET", url);
      assert.equal(response.status, 200, url);
      assert.doesNotMatch(response.text, /alice\.txt|inside\.txt|"metadata"/, url);
      assert.match(response.text, new RegExp(id), url + " keeps the backup id");
    }
  });

  await t.test("the owner still sees their trash after signing out and in again", async () => {
    assert.equal((await alice("POST", "/delete/other.txt?folderId=fa")).status, 200);
    assert.equal((await alice("POST", "/auth/logout", {})).status, 204);
    const again = await signIn("alice");
    const items = JSON.parse((await again("GET", "/trash")).text).items;
    const item = items.find((entry) => entry.originalFileName === "other.txt");
    assert.ok(item, "the deleted file is listed");
    assert.equal((await again("POST", `/trash/${item.id}/restore`)).status, 200);
    alice = again;
  });

  await t.test("a recreated name does not see the trash of the account before it", async () => {
    const create = () => admin("POST", "/users", { username: "carol", password, permissions: { listFiles: true, upload: true, delete: true } });
    assert.equal((await create()).status, 201);
    const first = await signIn("carol");
    assert.equal((await first.dav("PUT", "/dav/carol.txt", "carol content")).status, 201);
    assert.equal((await approvePending(admin, "root", "carol.txt")).status, 200);
    assert.equal((await first("POST", "/delete/carol.txt")).status, 200);
    const item = JSON.parse((await first("GET", "/trash")).text).items.find((entry) => entry.originalFileName === "carol.txt");
    assert.ok(item);
    assert.equal((await admin("DELETE", "/users/carol")).status, 200);
    assert.equal((await create()).status, 201);
    const second = await signIn("carol");
    assert.doesNotMatch((await second("GET", "/trash")).text, /carol\.txt/);
    assert.ok([403, 404].includes((await second("POST", `/trash/${item.id}/restore`)).status));
  });

  await t.test("a recreated name does not see quarantine from the account before it", async () => {
    const create = () => admin("POST", "/users", { username: "eve", password, permissions: { listFiles: true, upload: true, delete: true } });
    assert.equal((await create()).status, 201);
    const first = await signIn("eve");
    const quarantinePath = path.join(directory, "data", "quarantine.json");
    const quarantine = JSON.parse(fs.readFileSync(quarantinePath, "utf8"));
    quarantine.items.push({ id: "q-eve", originalFilename: "eve-private.txt", uploader: "eve", folderId: "root",
      size: 12, reason: "scan", timestamp: new Date().toISOString() });
    fs.writeFileSync(quarantinePath, JSON.stringify(quarantine));
    assert.match((await first("GET", "/quarantine")).text, /eve-private\.txt/);
    await new Promise((resolve) => setTimeout(resolve, 10));
    assert.equal((await admin("DELETE", "/users/eve")).status, 200);
    assert.equal((await create()).status, 201);
    const recreated = await signIn("eve");
    assert.deepEqual(JSON.parse((await recreated("GET", "/quarantine")).text), []);
  });

  await t.test("only who may change sharing is offered it", async () => {
    assert.equal((await alice("PUT", "/account-access", { users: { bob: { read: true, edit: true } } })).status, 200);
    const flag = async (who) => JSON.parse((await who("GET", "/list")).text).find((file) => file.name === "alice.txt").canManageAccess;
    assert.equal(await flag(alice), true);
    assert.equal(await flag(bob), false);
    assert.equal((await alice("PUT", "/account-access", { users: {} })).status, 200);
  });

  await t.test("an administrator can create a folder when the dialog lists the owner as a recipient", async () => {
    const response = await admin("POST", "/folders", {
      name: "admin-default-folder",
      allowedUsers: ["root-admin"],
    });
    assert.equal(response.status, 201, response.text);
    const folder = JSON.parse(response.text);
    assert.equal(folder.createdBy, "root-admin");
    assert.deepEqual(folder.allowedUsers, []);
  });

  await t.test("encrypted-file grants reject administrator and user-manager recipients", async () => {
    const encryptedPath = path.join(directory, "data", "encrypted-files.json");
    let encryptedBefore = null;
    try {
      encryptedBefore = fs.readFileSync(encryptedPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    write("data/encrypted-files.json", {
      "root/alice.txt": {
        encryptionLevel: "client-key",
        originalFilename: "alice.txt",
        accessControl: { owner: "alice", authorizedUsers: ["alice"] },
      },
    });
    try {
      for (const username of ["root-admin", "manager"]) {
        const response = await alice("POST", "/encrypted/alice.txt/grant-access", {
          folderId: "root",
          username,
        });
        assert.equal(response.status, 400, response.text);
        const metadata = JSON.parse(fs.readFileSync(encryptedPath, "utf8"));
        assert.deepEqual(metadata["root/alice.txt"].accessControl.authorizedUsers, ["alice"]);
      }
    } finally {
      if (encryptedBefore !== null) fs.writeFileSync(encryptedPath, encryptedBefore);
      else fs.rmSync(encryptedPath, { force: true });
    }
  });

  await t.test("administrators and user managers are not offered or accepted as share recipients", async () => {
    const fileAccess = JSON.parse((await alice("GET", "/file-access?name=alice.txt")).text);
    const folderAccess = JSON.parse((await alice("GET", "/folders/fa/access")).text);
    const accountAccess = JSON.parse((await alice("GET", "/account-access")).text);
    for (const username of ["root-admin", "manager"]) {
      assert.equal(fileAccess.eligibleUsers.some((user) => user.username === username), false);
      assert.equal(folderAccess.eligibleUsers.some((user) => user.username === username), false);
      assert.equal(accountAccess.eligibleUsers.includes(username), false);
      assert.equal((await alice("PUT", "/file-access", {
        name: "alice.txt", public: false, users: { [username]: { read: true } },
      })).status, 400);
      assert.equal((await alice("PUT", "/folders/fa/access", {
        users: { [username]: { read: true } },
      })).status, 400);
      assert.equal((await alice("POST", "/folders", {
        name: "blocked-" + username, users: { [username]: { read: true } },
      })).status, 400);
      assert.equal((await alice("PUT", "/account-access", {
        users: { [username]: { read: true } },
      })).status, 400);
    }
    for (const who of [admin, manager]) {
      assert.ok([403, 404].includes((await who("GET", "/files/alice.txt")).status));
      assert.doesNotMatch((await who("GET", "/list")).text, /alice\.txt/);
    }
    assert.equal((await alice("PUT", "/file-access", {
      name: "alice.txt", public: false, users: { bob: { read: true } },
    })).status, 200);
    assert.equal((await bob("GET", "/files/alice.txt")).status, 200);
    assert.equal((await alice("PUT", "/file-access", { name: "alice.txt", public: false, users: {} })).status, 200);
  });

  await t.test("pending approvals hide unshared names and previews but remain actionable by opaque id", async (t) => {
    await t.test("the owner can still see their own pending upload", async () => {
      const own = await alice("GET", "/pending?folderId=fa");
      assert.equal(own.status, 200, own.text);
      assert.match(own.text, /alice-pending\.txt/);
      assert.equal((await alice("GET", "/preview/text/pending/alice-pending.txt?folderId=fa")).status, 200);
    });

    await t.test("the approver queue hides the filename and private bytes", async () => {
      const queue = await admin("GET", "/pending");
      assert.equal(queue.status, 200, queue.text);
      assert.doesNotMatch(queue.text, /alice-pending\.txt/);
      assert.ok([403, 404].includes((await admin("GET", "/preview/text/pending/alice-pending.txt?folderId=fa")).status));
      assert.ok([403, 404].includes((await admin("GET", "/preview/file/pending/alice-pending.txt?folderId=fa")).status));
      assert.equal((await admin("POST", "/approve/alice-pending.txt", {})).status, 404);
      assert.equal((await admin("POST", "/reject/alice-pending.txt", {})).status, 404);
    });

    await t.test("the opaque approval id can be used without returning the filename", async () => {
      const queue = await admin("GET", "/pending");
      const items = JSON.parse(queue.text);
      assert.equal(items.length, 1);
      assert.match(items[0].approvalId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i);
      const response = await admin("POST", `/pending/${items[0].approvalId}/approve`, {});
      assert.equal(response.status, 200, response.text);
      assert.doesNotMatch(response.text, /alice-pending\.txt/);
      assert.doesNotMatch((await admin("GET", "/history")).text, /alice-pending\.txt/);
      assert.doesNotMatch((await admin("GET", "/audit/logs?limit=200")).text, /alice-pending\.txt/);
      assert.doesNotMatch((await admin("GET", "/analytics/recent")).text, /alice-pending\.txt/);
      assert.equal((await alice("GET", "/files/alice-pending.txt?folderId=fa")).status, 200);
      assert.ok([403, 404].includes((await admin("GET", "/files/alice-pending.txt?folderId=fa")).status));
    });

    await t.test("opaque rejection does not return or record the filename", async () => {
      write("temp/alice-reject.txt", "pending private upload");
      const pending = JSON.parse(fs.readFileSync(path.join(directory, "data", "pending-uploads.json"), "utf8"));
      pending["root/alice-reject.txt"] = { uploadedBy: "alice", uploadedAt: new Date().toISOString(), folderId: "root" };
      write("data/pending-uploads.json", pending);
      const queue = await admin("GET", "/pending");
      assert.doesNotMatch(queue.text, /alice-reject\.txt/);
      const item = JSON.parse(queue.text)[0];
      const response = await admin("POST", `/pending/${item.approvalId}/reject`, {});
      assert.equal(response.status, 200, response.text);
      assert.doesNotMatch(response.text, /alice-reject\.txt/);
      assert.doesNotMatch((await admin("GET", "/history")).text, /alice-reject\.txt/);
      assert.equal(fs.existsSync(path.join(directory, "temp", "alice-reject.txt")), false);
    });
  });

  await t.test("a manager cannot reset another account's password or 2FA", async () => {
    for (const who of [admin, manager]) {
      assert.equal((await who("PUT", "/users/alice", { password: "a-new-password-that-is-long-enough" })).status, 403);
      assert.equal((await who("POST", "/users/alice/2fa/reset", { password })).status, 403);
    }
  });

  await t.test("re-adding a deleted account name cannot inherit its live files", async () => {
    const create = () => admin("POST", "/users", {
      username: "liveowner", password,
      permissions: { listFiles: true, upload: true, delete: true, createFolders: true },
    });
    assert.equal((await create()).status, 201);
    const liveOwner = await signIn("liveowner");
    assert.equal((await liveOwner.dav("PUT", "/dav/owned.txt", "private owner data")).status, 201);
    assert.equal((await approvePending(admin, "root", "owned.txt")).status, 200);
    assert.equal((await admin("DELETE", "/users/liveowner")).status, 200);
    assert.equal((await create()).status, 409);
    assert.equal(fs.existsSync(path.join(directory, "uploads", "owned.txt")), true);
  });

  await t.test("sharing one file, then revoking it", async () => {
    assert.equal((await shareFile("alice.txt", "root", read)).status, 200);
    assert.deepEqual(await bobSees(), { root: ["alice.txt"], folder: 403, search: ["alice.txt"] });
    assert.equal((await bob("GET", "/files/alice.txt")).status, 200);
    assert.equal((await bob.dav("GET", "/dav/alice.txt")).status, 200);
    assert.equal((await bob("PUT", "/rename", { oldName: "alice.txt", newName: "taken.txt" })).status, 403);
    const openToken = await bob("POST", "/file-open-token", { name: "alice.txt", folderId: "root", download: true });
    assert.equal(openToken.status, 200);
    const downloadUrl = JSON.parse(openToken.text).downloadUrl;
    const redeemedToken = await bob("POST", "/file-open-token", { name: "alice.txt", folderId: "root", download: true });
    assert.equal(redeemedToken.status, 200);
    const redeemedDownloadUrl = JSON.parse(redeemedToken.text).downloadUrl;
    const redeemed = await request(port, redeemedDownloadUrl, { headers: { cookie: bob.cookieHeader } });
    assert.equal(redeemed.status, 200, "an active share can redeem its file-open token");
    const openCookie = redeemed.headers["set-cookie"]?.map((value) => value.split(";", 1)[0])
      .find((value) => value.startsWith("rootark_open_file="));
    assert.ok(openCookie, "the redeemed file-open token receives a browser-bound cookie");
    assert.equal((await shareFile("alice.txt", "root", {})).status, 200);
    assert.deepEqual(await bobSees(), nothing);
    const revokedDownload = await bob("GET", downloadUrl);
    assert.ok([403, 404].includes(revokedDownload.status),
      `a file-open token issued before revocation answered ${revokedDownload.status}`);
    const revokedRange = await request(port, redeemedDownloadUrl, {
      headers: { cookie: `${bob.cookieHeader}; ${openCookie}`, range: "bytes=0-3" },
    });
    assert.ok([403, 404].includes(revokedRange.status),
      `a browser-bound file-open token survived share revocation with status ${revokedRange.status}`);
  });

  await t.test("a single file shared from a private folder exposes only that file", async () => {
    assert.equal((await shareFile("inside.txt", "fa", read)).status, 200);
    assert.deepEqual(await bobSees(), { root: [], folder: ["inside.txt"], search: ["inside.txt"] });
    const pending = await bob("GET", "/pending?folderId=fa");
    assert.equal(pending.status, 200, pending.text);
    assert.doesNotMatch(pending.text, /alice-pending\.txt/);
    assert.ok([403, 404].includes((await bob("GET", "/preview/text/pending/alice-pending.txt?folderId=fa")).status));
    assert.ok([403, 404].includes((await bob("GET", "/preview/file/pending/alice-pending.txt?folderId=fa")).status));
    assert.equal((await shareFile("inside.txt", "fa", {})).status, 200);
    assert.deepEqual(await bobSees(), nothing);
  });

  await t.test("sharing a folder, then revoking it", async () => {
    assert.equal((await alice("PUT", "/folders/fa/access", { users: read })).status, 200);
    assert.deepEqual(await bobSees(), { root: [], folder: ["alice-pending.txt", "inside.txt", "other.txt"], search: ["alice-pending.txt", "inside.txt", "other.txt"] });
    assert.match((await bob.dav("PROPFIND", "/dav/alice-folder/")).text, /inside\.txt/);
    const openToken = await bob("POST", "/file-open-token", { name: "inside.txt", folderId: "fa", download: true });
    assert.equal(openToken.status, 200);
    const downloadUrl = JSON.parse(openToken.text).downloadUrl;
    assert.equal((await alice("PUT", "/folders/fa/access", { users: {} })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
    const revokedDownload = await bob("GET", downloadUrl);
    assert.ok([403, 404].includes(revokedDownload.status),
      `a folder-shared file-open token issued before revocation answered ${revokedDownload.status}`);
  });

  await t.test("sharing everything with an account or a group, then revoking it", async () => {
    const all = { root: ["alice.txt"], folder: ["alice-pending.txt", "inside.txt", "other.txt"], search: ["alice-pending.txt", "alice.txt", "inside.txt", "other.txt"] };
    assert.equal((await alice("PUT", "/account-access", { users: read })).status, 200);
    assert.deepEqual(await bobSees(), all);
    assert.deepEqual(JSON.parse((await alice("GET", "/account-access")).text).users, read);
    assert.deepEqual(JSON.parse((await bob("GET", "/account-access")).text).users, {});
    const openToken = await bob("POST", "/file-open-token", { name: "alice.txt", folderId: "root", download: true });
    assert.equal(openToken.status, 200);
    const downloadUrl = JSON.parse(openToken.text).downloadUrl;
    assert.equal((await alice("PUT", "/account-access", { users: {} })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
    const revokedDownload = await bob("GET", downloadUrl);
    assert.ok([403, 404].includes(revokedDownload.status),
      `an account-shared file-open token issued before revocation answered ${revokedDownload.status}`);

    const created = await admin("POST", "/groups", { name: "team", members: ["bob", "manager", "root-admin"] });
    assert.equal(created.status, 201);
    const body = JSON.parse(created.text);
    const groupId = body.id || body.group.id;
    assert.equal((await alice("PUT", "/account-access", { users: {}, groupIds: [groupId] })).status, 200);
    assert.deepEqual(await bobSees(), all);
    for (const who of [admin, manager]) {
      assert.ok([403, 404].includes((await who("GET", "/files/alice.txt")).status));
    }
    assert.equal((await alice("PUT", "/account-access", { users: {}, groupIds: [] })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
    assert.equal((await shareFile("alice.txt", "root", {}, [groupId])).status, 200);
    assert.deepEqual((await bobSees()).root, ["alice.txt"]);
    assert.equal((await shareFile("alice.txt", "root", {})).status, 200);
  });

  await t.test("an editor cannot grant access that outlives the owner's revocation", async () => {
    assert.equal((await alice("PUT", "/account-access", { users: { bob: { read: true, edit: true } } })).status, 200);
    assert.equal((await bob("PUT", "/file-access", { name: "alice.txt", public: false, users: { bob: { read: true, edit: true } } })).status, 403);
    assert.equal((await bob("GET", "/file-access?name=alice.txt")).status, 403);
    assert.equal((await bob("PUT", "/folders/fa/access", { users: { bob: { read: true, edit: true } } })).status, 403);
    assert.equal((await alice("PUT", "/account-access", { users: {} })).status, 200);
    assert.deepEqual(await bobSees(), nothing);
  });

  await t.test("deleting a group removes its shares from files and accounts", async () => {
    const created = JSON.parse((await admin("POST", "/groups", { name: "gone", members: ["bob"] })).text);
    const groupId = created.id || created.group.id;
    assert.equal((await alice("PUT", "/account-access", { users: {}, groupIds: [groupId] })).status, 200);
    assert.equal((await shareFile("alice.txt", "root", {}, [groupId])).status, 200);
    assert.ok([200, 204].includes((await admin("DELETE", `/groups/${groupId}`)).status));
    for (const file of ["file-permissions.json", "account-shares.json"]) {
      assert.doesNotMatch(fs.readFileSync(path.join(directory, "data", file), "utf8"), new RegExp(groupId), file);
    }
  });

  await t.test("account managers cannot expand a private share through group membership", async () => {
    assert.equal((await admin("POST", "/users", {
      username: "carol-group", password,
      permissions: { listFiles: true, upload: true, delete: true, createFolders: true },
    })).status, 201);
    const carol = await signIn("carol-group");
    const created = await admin("POST", "/groups", { name: "private-group", members: ["bob"] });
    assert.equal(created.status, 201, created.text);
    const groupId = JSON.parse(created.text).group.id;
    assert.equal((await shareFile("alice.txt", "root", {}, [groupId])).status, 200);
    assert.equal((await bob("GET", "/files/alice.txt")).status, 200);
    assert.ok([403, 404].includes((await carol("GET", "/files/alice.txt")).status));
    for (const who of [admin, manager]) {
      assert.equal((await who("PUT", `/groups/${groupId}/members`, { members: ["bob", "carol"] })).status, 403);
    }
    assert.ok([403, 404].includes((await manager("GET", "/files/alice.txt")).status));
    assert.ok([403, 404].includes((await carol("GET", "/files/alice.txt")).status));
    assert.equal((await shareFile("alice.txt", "root", {})).status, 200);
  });

  await t.test("moving an editable file into an editor's folder cannot preserve inherited access after revocation", async () => {
    const created = await admin("POST", "/users", {
      username: "dave", password,
      permissions: { listFiles: true, upload: true, delete: true, createFolders: true },
    });
    assert.equal(created.status, 201, created.text);
    const dave = await signIn("dave");
    const folderResponse = await bob("POST", "/folders", { name: "bob-private" });
    assert.equal(folderResponse.status, 201, folderResponse.text);
    const folderId = JSON.parse(folderResponse.text).id;
    assert.equal((await shareFile("alice.txt", "root", { bob: { read: true, edit: true } })).status, 200);
    assert.equal((await bob("PUT", "/move", { name: "alice.txt", fromFolderId: "root", toFolderId: folderId })).status, 200);
    assert.equal((await bob("GET", `/files/alice.txt?folderId=${encodeURIComponent(folderId)}`)).status, 200);
    assert.equal((await bob("PUT", `/folders/${folderId}/access`, { users: { dave: { read: true } } })).status, 200);
    assert.ok([403, 404].includes((await dave("GET", `/files/alice.txt?folderId=${encodeURIComponent(folderId)}`)).status));
    assert.equal((await alice("PUT", "/file-access", { name: "alice.txt", folderId, public: false, users: {} })).status, 200);
    assert.ok([403, 404].includes((await bob("GET", `/files/alice.txt?folderId=${encodeURIComponent(folderId)}`)).status));
    assert.ok([403, 404].includes((await dave("GET", `/files/alice.txt?folderId=${encodeURIComponent(folderId)}`)).status));
    assert.equal((await alice("GET", `/files/alice.txt?folderId=${encodeURIComponent(folderId)}`)).status, 200);
    assert.equal((await alice("PUT", "/move", { name: "alice.txt", fromFolderId: folderId, toFolderId: "root" })).status, 200);
  });

  await t.test("sharing everything is stored apart from the file permissions", async () => {
    assert.equal((await alice("PUT", "/account-access", { users: read })).status, 200);
    const permissions = JSON.parse(fs.readFileSync(path.join(directory, "data", "file-permissions.json"), "utf8"));
    assert.equal(Object.keys(permissions).some((key) => key.includes("\u0000")), false);
    assert.equal((await alice("PUT", "/account-access", { users: {} })).status, 200);
  });

  await t.test("a same-name upload cannot replace another account's file", async () => {
    assert.equal((await bob.dav("PUT", "/dav/alice.txt", "bob content")).status, 201);
    assert.equal(fs.existsSync(path.join(directory, "temp", "alice.txt")), false);
    assert.equal(fs.existsSync(path.join(directory, "temp", "alice-1.txt")), true);
  });

  await t.test("approving an editor's new version keeps the owner", async () => {
    assert.equal((await shareFile("alice.txt", "root", { bob: { read: true, edit: true } })).status, 200);
    assert.equal((await bob.dav("PUT", "/dav/alice.txt", "bob edit")).status, 201);
    assert.equal((await approvePending(admin, "root", "alice.txt")).status, 200);
    const entries = JSON.parse(fs.readFileSync(path.join(directory, "data", "file-permissions.json"), "utf8"));
    assert.equal(entries["root/alice.txt"].owner, "alice");
  });

  await t.test("an account without folder access cannot move another account's folder to trash", async () => {
    assert.equal((await bob("DELETE", "/folders/fa")).status, 403);
  });
});
