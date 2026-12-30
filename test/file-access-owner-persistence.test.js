const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const PUBLIC = path.join(ROOT, "public");
const FIXTURE_BASE = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();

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

function request(port, requestPath, { method = "GET", headers = {}, body = "" } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let responseBody = "";
      res.on("data", (chunk) => { responseBody += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: responseBody }));
    });
    req.once("error", reject);
    req.end(body);
  });
}

async function waitForServer(port, child) {
  const deadline = Date.now() + 10_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) throw new Error("disposable server exited before becoming ready");
    try { return await request(port, "/login.html"); } catch { await new Promise((resolve) => setTimeout(resolve, 50)); }
  }
  throw new Error("disposable server did not start");
}

function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  child.kill();
  return new Promise((resolve) => child.once("exit", resolve));
}

test("resetting a file ACL preserves its owner and owner-based edit access", { timeout: 30_000 }, async (t) => {
  const directory = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-file-owner-acl-"));
  const dataDir = path.join(directory, "data");
  const uploadsDir = path.join(directory, "uploads");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });
  fs.symlinkSync(PUBLIC, path.join(directory, "public"), "junction");

  const password = crypto.randomBytes(24).toString("base64url");
  fs.writeFileSync(path.join(dataDir, "users.local.json"), JSON.stringify([
    { username: "owner", password: bcrypt.hashSync(password, 10), role: "user", permissions: { listFiles: true }, sessionVersion: 0 },
    { username: "viewer", password: bcrypt.hashSync("viewer-fixture-password", 4), role: "user", permissions: { listFiles: true }, sessionVersion: 0 },
    { username: "deleter", password: bcrypt.hashSync("deleter-fixture-password", 4), role: "user", permissions: { listFiles: true, delete: true }, sessionVersion: 0 },
  ]));
  fs.writeFileSync(path.join(dataDir, "folders.json"), JSON.stringify([
    { id: "root", name: "Arquivos atuais", createdBy: "sistema", allowedUsers: [], isRoot: true },
    { id: "owner-space", name: "Pasta do proprietario", createdBy: "owner", allowedUsers: [], isRoot: false },
  ]));
  fs.writeFileSync(path.join(dataDir, "file-permissions.json"), JSON.stringify({
    "root/owned.txt": { folderId: "root", fileName: "owned.txt", owner: "owner", public: false, users: {} },
    "root/private.txt": { folderId: "root", fileName: "private.txt", owner: "owner", public: false, users: {} },
  }));
  fs.writeFileSync(path.join(uploadsDir, "owned.txt"), "disposable owner fixture\n");
  fs.writeFileSync(path.join(uploadsDir, "private.txt"), "disposable private fixture\n");
  fs.writeFileSync(path.join(uploadsDir, "orphan.txt"), "disposable ACL-free fixture\n");

  const port = await getUnusedPort();
  const env = { ...process.env, PORT: String(port), DB_ENABLED: "false", NODE_ENV: "test", TOTP_POLICY: "optional", JWT_SECRET: crypto.randomBytes(48).toString("base64url"), CLOUD_STORAGE_PROVIDER: "local" };
  delete env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS;
  delete env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
  delete env.TRUSTED_PROXIES;
  const startChild = () => spawn(process.execPath, [SERVER], { cwd: directory, env, stdio: "ignore", windowsHide: true });
  let child = startChild();
  t.after(async () => {
    await stop(child);
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  assert.equal((await waitForServer(port, child)).status, 200);

  const loginBody = JSON.stringify({ username: "owner", password });
  const login = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(loginBody) },
    body: loginBody,
  });
  assert.equal(login.status, 200, login.body);
  const cookies = login.headers["set-cookie"].map((value) => value.split(";", 1)[0]);
  const sessionCookie = cookies.join("; ");
  const csrf = cookies.find((value) => value.startsWith("rootark_csrf=")).split("=", 2)[1];
  const mutate = (requestPath, payload) => {
    const body = JSON.stringify(payload);
    return request(port, requestPath, {
      method: "PUT",
      headers: {
        cookie: sessionCookie,
        origin: `http://127.0.0.1:${port}`,
        "x-csrf-token": csrf,
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
      },
      body,
    });
  };

  const initialAccess = await request(port, "/file-access?name=owned.txt&folderId=root", { headers: { cookie: sessionCookie } });
  assert.equal(initialAccess.status, 200, initialAccess.body);
  assert.equal(JSON.parse(initialAccess.body).owner, "owner");

  const reset = await mutate("/file-access", { name: "owned.txt", folderId: "root", public: true, users: {} });
  assert.equal(reset.status, 200, reset.body);
  assert.equal(JSON.parse(reset.body).owner, "owner", "resetting the ACL must not transfer ownership to the system account");
  assert.equal(JSON.parse(reset.body).inherited, true);

  const listing = await request(port, "/list?folderId=root", { headers: { cookie: sessionCookie } });
  assert.equal(listing.status, 200, listing.body);
  assert.equal(JSON.parse(listing.body).find((file) => file.name === "owned.txt").owner, "owner");

  const renameBody = JSON.stringify({ oldName: "owned.txt", newName: "owned-renamed.txt", folderId: "root" });
  const rename = await request(port, "/rename", {
    method: "PUT",
    headers: {
      cookie: sessionCookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(renameBody),
    },
    body: renameBody,
  });
  assert.equal(rename.status, 200, rename.body);

  const renamedAccess = await request(port, "/file-access?name=owned-renamed.txt&folderId=root", { headers: { cookie: sessionCookie } });
  assert.equal(renamedAccess.status, 200, renamedAccess.body);
  assert.equal(JSON.parse(renamedAccess.body).owner, "owner");
  assert.equal(JSON.parse(renamedAccess.body).inherited, true);

  const moveBody = JSON.stringify({ name: "owned-renamed.txt", fromFolderId: "root", toFolderId: "owner-space" });
  const move = await request(port, "/move", {
    method: "PUT",
    headers: {
      cookie: sessionCookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(moveBody),
    },
    body: moveBody,
  });
  assert.equal(move.status, 200, move.body);
  const movedAccess = await request(port, "/file-access?name=owned-renamed.txt&folderId=owner-space", { headers: { cookie: sessionCookie } });
  assert.equal(movedAccess.status, 200, movedAccess.body);
  assert.equal(JSON.parse(movedAccess.body).owner, "owner");
  assert.equal(JSON.parse(movedAccess.body).inherited, true);

  async function loginAs(username, userPassword) {
    const body = JSON.stringify({ username, password: userPassword });
    const result = await request(port, "/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      body,
    });
    assert.equal(result.status, 200, result.body);
    return result.headers["set-cookie"].map((value) => value.split(";", 1)[0]).join("; ");
  }
  const viewerCookie = await loginAs("viewer", "viewer-fixture-password");
  const privateFile = await request(port, "/files/private.txt?folderId=root", {
    headers: { cookie: viewerCookie, origin: `http://127.0.0.1:${port}`, "sec-fetch-site": "same-origin" },
  });
  const missingFile = await request(port, "/files/missing.txt?folderId=root", {
    headers: { cookie: viewerCookie, origin: `http://127.0.0.1:${port}`, "sec-fetch-site": "same-origin" },
  });
  assert.equal(privateFile.status, 404, privateFile.body);
  assert.deepEqual(JSON.parse(privateFile.body), { error: "Arquivo nao encontrado" });
  assert.equal(missingFile.status, 404, missingFile.body);
  assert.deepEqual(JSON.parse(missingFile.body), JSON.parse(privateFile.body));

  const deleterCookie = await loginAs("deleter", "deleter-fixture-password");
  const orphanAccess = await request(port, "/file-access?name=orphan.txt&folderId=root", { headers: { cookie: deleterCookie } });
  assert.equal(orphanAccess.status, 403, orphanAccess.body);

  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const restartedLogin = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(loginBody) },
    body: loginBody,
  });
  assert.equal(restartedLogin.status, 200, restartedLogin.body);
  const restartedCookie = restartedLogin.headers["set-cookie"].map((value) => value.split(";", 1)[0]).join("; ");
  const afterRestart = await request(port, "/file-access?name=owned-renamed.txt&folderId=owner-space", { headers: { cookie: restartedCookie } });
  assert.equal(afterRestart.status, 200, afterRestart.body);
  assert.equal(JSON.parse(afterRestart.body).owner, "owner");
  assert.equal(JSON.parse(afterRestart.body).inherited, true);
});

test("SQLite file, account, and folder-group access persists across restarts", { timeout: 30_000 }, async (t) => {
  const directory = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-file-owner-sqlite-"));
  const dataDir = path.join(directory, "data");
  const uploadsDir = path.join(directory, "uploads");
  const databasePath = path.join(dataDir, "rootark.sqlite");
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });
  fs.symlinkSync(PUBLIC, path.join(directory, "public"), "junction");

  const password = crypto.randomBytes(24).toString("base64url");
  const outsiderPassword = crypto.randomBytes(24).toString("base64url");
  const adminPassword = crypto.randomBytes(24).toString("base64url");
  const observerPassword = crypto.randomBytes(24).toString("base64url");
  const users = [
    { username: "owner", password: bcrypt.hashSync(password, 10), role: "user", permissions: { listFiles: true }, sessionVersion: 0 },
    { username: "outsider", password: bcrypt.hashSync(outsiderPassword, 10), role: "user", permissions: { listFiles: true }, sessionVersion: 0 },
    { username: "administrator", password: bcrypt.hashSync(adminPassword, 10), role: "admin", permissions: { listFiles: true }, sessionVersion: 0 },
    { username: "observer", password: bcrypt.hashSync(observerPassword, 10), role: "user", permissions: { listFiles: true }, sessionVersion: 0 },
  ];
  const folders = [
    { id: "root", name: "Arquivos atuais", createdBy: "sistema", allowedUsers: [], isRoot: true },
    { id: "owner-space", name: "Pasta do proprietario", createdBy: "owner", allowedUsers: ["outsider"], isRoot: false },
    { id: "group-space", name: "Pasta compartilhada por grupo", createdBy: "owner", allowedUsers: [], isRoot: false },
  ];
  fs.writeFileSync(path.join(dataDir, "file-permissions.json"), JSON.stringify({
    "root/owned.txt": { folderId: "root", fileName: "owned.txt", owner: "owner", public: false, users: {} },
    "root/private.txt": { folderId: "root", fileName: "private.txt", owner: "owner", public: false, users: {} },
  }));
  fs.writeFileSync(path.join(uploadsDir, "owned.txt"), "disposable SQLite owner fixture\n");
  fs.writeFileSync(path.join(uploadsDir, "private.txt"), "disposable account-share fixture\n");

  const migrationsPath = path.join(ROOT, "db", "migrations");
  const usersRepositoryPath = path.join(ROOT, "repositories", "usersRepository");
  const foldersRepositoryPath = path.join(ROOT, "repositories", "foldersRepository");
  const prepareDatabase = [
    `process.chdir(${JSON.stringify(directory)});`,
    'process.env.DB_ENABLED = "true";',
    `process.env.DATABASE_URL = ${JSON.stringify(databasePath)};`,
    `require(${JSON.stringify(migrationsPath)}).runMigrations({ backup: false });`,
    `require(${JSON.stringify(usersRepositoryPath)}).saveUsers(${JSON.stringify(users)});`,
    `require(${JSON.stringify(foldersRepositoryPath)}).saveFolders(${JSON.stringify(folders)});`,
  ].join(" ");
  const prepared = spawnSync(process.execPath, ["-e", prepareDatabase], { encoding: "utf8" });
  assert.equal(prepared.status, 0, prepared.stderr);

  const port = await getUnusedPort();
  const env = {
    ...process.env,
    PORT: String(port),
    DB_ENABLED: "true",
    DATABASE_URL: databasePath,
    DB_READ_FALLBACK_JSON: "true",
    DB_WRITE_LEGACY_JSON: "false",
    NODE_ENV: "test",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    CLOUD_STORAGE_PROVIDER: "local",
  };
  delete env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS;
  delete env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
  delete env.TRUSTED_PROXIES;
  const startChild = () => spawn(process.execPath, [SERVER], { cwd: directory, env, stdio: "ignore", windowsHide: true });
  let child = startChild();
  t.after(async () => {
    await stop(child);
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  assert.equal((await waitForServer(port, child)).status, 200);

  async function login(username, userPassword) {
    const body = JSON.stringify({ username, password: userPassword });
    const response = await request(port, "/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
      body,
    });
    assert.equal(response.status, 200, response.body);
    const cookies = response.headers["set-cookie"].map((value) => value.split(";", 1)[0]);
    return {
      cookie: cookies.join("; "),
      csrf: cookies.find((value) => value.startsWith("rootark_csrf=")).split("=", 2)[1],
    };
  }
  const mutate = (auth, requestPath, method, payload) => {
    const body = JSON.stringify(payload);
    return request(port, requestPath, {
      method,
      headers: {
        cookie: auth.cookie,
        origin: `http://127.0.0.1:${port}`,
        "x-csrf-token": auth.csrf,
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
      },
      body,
    });
  };
  const readPrivateFile = (auth) => request(port, "/files/private.txt", {
    headers: { cookie: auth.cookie, origin: `http://127.0.0.1:${port}` },
  });

  const owner = await login("owner", password);
  const initial = await request(port, "/file-access?name=owned.txt&folderId=root", { headers: { cookie: owner.cookie } });
  assert.equal(initial.status, 200, initial.body);
  assert.equal(JSON.parse(initial.body).owner, "owner");

  const resetBody = JSON.stringify({ name: "owned.txt", folderId: "root", public: true, users: {} });
  const reset = await request(port, "/file-access", {
    method: "PUT",
    headers: {
      cookie: owner.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": owner.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(resetBody),
    },
    body: resetBody,
  });
  assert.equal(reset.status, 200, reset.body);
  assert.equal(JSON.parse(reset.body).owner, "owner");
  assert.equal(JSON.parse(reset.body).inherited, true);

  const moveBody = JSON.stringify({ name: "owned.txt", fromFolderId: "root", toFolderId: "owner-space" });
  const move = await request(port, "/move", {
    method: "PUT",
    headers: {
      cookie: owner.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": owner.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(moveBody),
    },
    body: moveBody,
  });
  assert.equal(move.status, 200, move.body);

  const outsider = await login("outsider", outsiderPassword);
  const inheritedListing = await request(port, "/list?folderId=owner-space", { headers: { cookie: outsider.cookie } });
  assert.equal(inheritedListing.status, 200, inheritedListing.body);
  assert.ok(JSON.parse(inheritedListing.body).some((file) => file.name === "owned.txt"));

  const deniedBody = JSON.stringify({ name: "owned.txt", folderId: "owner-space", public: true, users: {} });
  const denied = await request(port, "/file-access", {
    method: "PUT",
    headers: {
      cookie: outsider.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": outsider.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(deniedBody),
    },
    body: deniedBody,
  });
  assert.equal(denied.status, 403, denied.body);

  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const restartedOwner = await login("owner", password);
  const afterRestart = await request(port, "/file-access?name=owned.txt&folderId=owner-space", { headers: { cookie: restartedOwner.cookie } });
  assert.equal(afterRestart.status, 200, afterRestart.body);
  assert.equal(JSON.parse(afterRestart.body).owner, "owner");
  assert.equal(JSON.parse(afterRestart.body).inherited, true);

  const outsiderBeforeShare = await login("outsider", outsiderPassword);
  assert.equal((await readPrivateFile(outsiderBeforeShare)).status, 404);
  const accountShareBody = JSON.stringify({ users: { outsider: { read: true } } });
  const accountShare = await request(port, "/account-access", {
    method: "PUT",
    headers: {
      cookie: restartedOwner.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": restartedOwner.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(accountShareBody),
    },
    body: accountShareBody,
  });
  assert.equal(accountShare.status, 200, accountShare.body);
  assert.equal(JSON.parse(accountShare.body).users.outsider.read, true);
  assert.equal((await readPrivateFile(outsiderBeforeShare)).status, 200);
  fs.rmSync(path.join(dataDir, "account-shares.json"), { force: true });

  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const persistedOwner = await login("owner", password);
  const persistedOutsider = await login("outsider", outsiderPassword);
  const administrator = await login("administrator", adminPassword);
  const persistedAccess = await request(port, "/account-access", { headers: { cookie: persistedOwner.cookie } });
  assert.equal(persistedAccess.status, 200, persistedAccess.body);
  assert.equal(JSON.parse(persistedAccess.body).users.outsider.read, true);
  assert.equal((await readPrivateFile(persistedOutsider)).status, 200);
  assert.equal((await readPrivateFile(administrator)).status, 404);

  const revokeBody = JSON.stringify({ users: {} });
  const revoke = await request(port, "/account-access", {
    method: "PUT",
    headers: {
      cookie: persistedOwner.cookie,
      origin: `http://127.0.0.1:${port}`,
      "x-csrf-token": persistedOwner.csrf,
      "content-type": "application/json",
      "content-length": Buffer.byteLength(revokeBody),
    },
    body: revokeBody,
  });
  assert.equal(revoke.status, 200, revoke.body);
  assert.equal((await readPrivateFile(persistedOutsider)).status, 404);

  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const revokedOwner = await login("owner", password);
  const revokedOutsider = await login("outsider", outsiderPassword);
  const revokedAccess = await request(port, "/account-access", { headers: { cookie: revokedOwner.cookie } });
  assert.equal(revokedAccess.status, 200, revokedAccess.body);
  assert.deepEqual(JSON.parse(revokedAccess.body).users, {});
  assert.equal((await readPrivateFile(revokedOutsider)).status, 404);

  const groupAdministrator = await login("administrator", adminPassword);
  const observer = await login("observer", observerPassword);
  const createGroup = await mutate(groupAdministrator, "/groups", "POST", {
    name: "private-folder-readers",
    members: ["outsider"],
  });
  assert.equal(createGroup.status, 201, createGroup.body);
  const groupPayload = JSON.parse(createGroup.body);
  const groupId = groupPayload.id || groupPayload.group.id;
  const shareFolder = await mutate(revokedOwner, "/folders/group-space/access", "PUT", {
    users: {},
    groupIds: [groupId],
  });
  assert.equal(shareFolder.status, 200, shareFolder.body);
  assert.deepEqual(JSON.parse(shareFolder.body).groupIds, [groupId]);
  const memberFolders = async (auth) => JSON.parse((await request(port, "/folders", {
    headers: { cookie: auth.cookie },
  })).body).map((folder) => folder.id);
  assert.ok((await memberFolders(revokedOutsider)).includes("group-space"));
  assert.equal((await memberFolders(observer)).includes("group-space"), false);

  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const persistedGroupOwner = await login("owner", password);
  const persistedGroupMember = await login("outsider", outsiderPassword);
  const persistedAdministrator = await login("administrator", adminPassword);
  const persistedObserver = await login("observer", observerPassword);
  const persistedFolderShare = await request(port, "/folders/group-space/access", {
    headers: { cookie: persistedGroupOwner.cookie },
  });
  assert.equal(persistedFolderShare.status, 200, persistedFolderShare.body);
  assert.deepEqual(JSON.parse(persistedFolderShare.body).groupIds, [groupId]);
  assert.ok((await memberFolders(persistedGroupMember)).includes("group-space"));
  assert.equal((await memberFolders(persistedObserver)).includes("group-space"), false);
  const expandedGroup = await mutate(persistedAdministrator, `/groups/${encodeURIComponent(groupId)}/members`, "PUT", {
    members: ["outsider", "observer"],
  });
  assert.equal(expandedGroup.status, 403, expandedGroup.body);

  const revokeFolder = await mutate(persistedGroupOwner, "/folders/group-space/access", "PUT", {
    users: {},
    groupIds: [],
  });
  assert.equal(revokeFolder.status, 200, revokeFolder.body);
  assert.equal((await memberFolders(persistedGroupMember)).includes("group-space"), false);
  await stop(child);
  child = startChild();
  assert.equal((await waitForServer(port, child)).status, 200);
  const revokedGroupMember = await login("outsider", outsiderPassword);
  assert.equal((await memberFolders(revokedGroupMember)).includes("group-space"), false);
});
