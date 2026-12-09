"use strict";

const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const PUBLIC = path.join(ROOT, "public");
const TIMEOUT_MS = 10_000;
const FOLDER_ID = "folder-generation-target";
const NEIGHBOR_ID = "folder-generation-neighbor";
const SESSION_VERSION = 7;

function request(port, requestPath, { method = "GET", headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
    });
    req.setTimeout(TIMEOUT_MS, () => req.destroy(new Error("request timed out")));
    req.once("error", reject);
    req.end(body);
  });
}

function unusedPort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close((error) => error ? reject(error) : resolve(port));
    });
  });
}

async function waitForServer(port) {
  const deadline = Date.now() + TIMEOUT_MS;
  while (Date.now() < deadline) {
    try { return await request(port, "/login.html"); } catch { await new Promise((resolve) => setTimeout(resolve, 100)); }
  }
  throw new Error("server did not start");
}

async function login(port, password, username = "owner") {
  const body = JSON.stringify({ username, password });
  const response = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    body,
  });
  assert.equal(response.status, 200, response.body);
  const cookieValues = (response.headers["set-cookie"] || []).map((cookie) => cookie.split(";", 1)[0]);
  const csrf = cookieValues.find((cookie) => cookie.startsWith("rootark_csrf="))?.split("=", 2)[1];
  assert.ok(csrf);
  return { cookie: cookieValues.join("; "), csrf };
}

function sessionHeaders(port, session) {
  return {
    cookie: session.cookie,
    origin: `http://127.0.0.1:${port}`,
    "x-csrf-token": session.csrf,
  };
}

function write(target, bytes) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, bytes);
}

function readJson(target) {
  return JSON.parse(fs.readFileSync(target, "utf8"));
}

async function createHarness(t) {
  const password = crypto.randomBytes(24).toString("base64url");
  const adminPassword = crypto.randomBytes(24).toString("base64url");
  const dir = createPrivateAuthorityFixture("rootark-trash-folder-generation-");
  let child;
  t.after(async () => {
    if (child && child.exitCode === null && child.signalCode === null) await new Promise((resolve) => {
      const timer = setTimeout(resolve, TIMEOUT_MS);
      child.once("exit", () => { clearTimeout(timer); resolve(); });
      child.kill();
    });
    fs.rmSync(dir, { recursive: true, force: true });
    assert.equal(fs.existsSync(dir), false);
  });
  fs.mkdirSync(path.join(dir, "data"), { recursive: true });
  fs.cpSync(PUBLIC, path.join(dir, "public"), { recursive: true });
  fs.writeFileSync(path.join(dir, "data", "users.json"), JSON.stringify([
    { username: "owner", password: bcrypt.hashSync(password, 10), role: "user", permissions: { delete: true, listFiles: true }, sessionVersion: SESSION_VERSION },
    { username: "admin", password: bcrypt.hashSync(adminPassword, 10), role: "admin", permissions: { manageUsers: true }, sessionVersion: 0 },
  ]));
  const targetFolder = { id: FOLDER_ID, name: "Folder under test", createdBy: "owner", users: {}, allowedUsers: [] };
  const neighborFolder = { id: NEIGHBOR_ID, name: "Neighbor folder", createdBy: "owner", users: {}, allowedUsers: [] };
  fs.writeFileSync(path.join(dir, "data", "folders.json"), JSON.stringify([
    { id: "root", name: "Arquivos atuais", createdBy: "sistema", allowedUsers: [], isRoot: true },
    targetFolder,
    neighborFolder,
  ]));

  write(path.join(dir, "uploads", FOLDER_ID, "target.txt"), Buffer.from("target folder bytes"));
  write(path.join(dir, "uploads", NEIGHBOR_ID, "neighbor.txt"), Buffer.from("neighbor folder bytes"));
  write(path.join(dir, "uploads", "root-neighbor.txt"), Buffer.from("root neighbor bytes"));

  const port = await unusedPort();
  const env = {
    ...process.env,
    PORT: String(port),
    DB_ENABLED: "false",
    ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
    CLOUD_STORAGE_PROVIDER: "local",
    TRASH_ENABLED: "true",
    TRASH_AUTO_CLEANUP_ENABLED: "false",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
  };
  const startServer = async () => {
    child = spawn(process.execPath, [SERVER], { cwd: dir, env, stdio: "ignore", windowsHide: true });
    assert.equal((await waitForServer(port)).status, 200);
  };
  const stopServer = async () => {
    if (!child || child.exitCode !== null || child.signalCode !== null) return;
    await new Promise((resolve) => {
      const timer = setTimeout(resolve, TIMEOUT_MS);
      child.once("exit", () => { clearTimeout(timer); resolve(); });
      child.kill();
    });
  };
  await startServer();
  return { dir, port, password, adminPassword, targetFolder, neighborFolder, startServer, stopServer };
}

test("authorized folder restore keeps its generation, identity, and neighboring fixtures", { timeout: 30_000 }, async (t) => {
  const { dir, port, password, targetFolder, neighborFolder } = await createHarness(t);
  const owner = await login(port, password);
  const targetFile = path.join(dir, "uploads", FOLDER_ID, "target.txt");
  const neighborFile = path.join(dir, "uploads", NEIGHBOR_ID, "neighbor.txt");
  const rootNeighborFile = path.join(dir, "uploads", "root-neighbor.txt");
  const targetBytes = Buffer.from("target folder bytes");
  const neighborBytes = Buffer.from("neighbor folder bytes");
  const rootNeighborBytes = Buffer.from("root neighbor bytes");
  const trashJson = path.join(dir, "data", "trash-items.json");
  const foldersJson = path.join(dir, "data", "folders.json");

  const moved = await request(port, `/folders/${FOLDER_ID}`, { method: "DELETE", headers: sessionHeaders(port, owner) });
  assert.equal(moved.status, 200, moved.body);
  const moveResult = JSON.parse(moved.body);
  const trashItem = readJson(trashJson).find((item) => item.id === moveResult.trashItem.id);
  assert.equal(trashItem.itemType, "folder");
  assert.equal(trashItem.originalFolderId, FOLDER_ID);
  assert.equal(trashItem.deletedBy, "owner");
  assert.equal(trashItem.metadata.deleterSessionVersion, SESSION_VERSION);
  assert.equal(fs.existsSync(targetFile), false);
  assert.deepEqual(fs.readFileSync(neighborFile), neighborBytes);
  assert.deepEqual(fs.readFileSync(rootNeighborFile), rootNeighborBytes);
  assert.deepEqual(readJson(foldersJson).find((folder) => folder.id === NEIGHBOR_ID), neighborFolder);

  const restored = await request(port, `/trash/${trashItem.id}/restore`, { method: "POST", headers: sessionHeaders(port, owner) });
  assert.equal(restored.status, 200, restored.body);
  const restoredItem = readJson(trashJson).find((item) => item.id === trashItem.id);
  const restoredFolders = readJson(foldersJson);
  const restoredFolder = restoredFolders.find((folder) => folder.id === FOLDER_ID);
  assert.equal(restoredItem.status, "restored");
  assert.equal(restoredItem.metadata.deleterSessionVersion, SESSION_VERSION);
  assert.equal(restoredItem.metadata.restoredFolderId, FOLDER_ID);
  assert.equal(restoredFolder.name, targetFolder.name);
  assert.equal(restoredFolder.createdBy, targetFolder.createdBy);
  assert.deepEqual(restoredFolders.find((folder) => folder.id === NEIGHBOR_ID), neighborFolder);
  assert.deepEqual(fs.readFileSync(targetFile), targetBytes);
  assert.deepEqual(fs.readFileSync(neighborFile), neighborBytes);
  assert.deepEqual(fs.readFileSync(rootNeighborFile), rootNeighborBytes);
});

test("folder trash ownership does not transfer to a same-name account after deletion and restart", { timeout: 30_000 }, async (t) => {
  const { dir, port, password, adminPassword, targetFolder, neighborFolder, stopServer, startServer } = await createHarness(t);
  const owner = await login(port, password);
  const admin = await login(port, adminPassword, "admin");
  const targetFile = path.join(dir, "uploads", FOLDER_ID, "target.txt");
  const targetBytes = Buffer.from("target folder bytes");
  const trashJson = path.join(dir, "data", "trash-items.json");
  const moved = await request(port, `/folders/${FOLDER_ID}`, { method: "DELETE", headers: sessionHeaders(port, owner) });
  assert.equal(moved.status, 200, moved.body);
  const oldTrashItem = JSON.parse(moved.body).trashItem;
  const oldTrashRecord = readJson(trashJson).find((item) => item.id === oldTrashItem.id);
  assert.ok(oldTrashRecord);
  assert.equal(oldTrashItem.itemType, "folder");
  assert.equal(oldTrashItem.deletedBy, "owner");
  assert.equal(oldTrashItem.metadata.deleterSessionVersion, SESSION_VERSION);
  assert.equal(fs.existsSync(targetFile), false);
  const originalTrashPath = path.join(dir, "data", "trash", oldTrashRecord.trashPath, "uploads", "target.txt");
  assert.deepEqual(fs.readFileSync(originalTrashPath), targetBytes);

  assert.equal((await request(port, "/users/owner", { method: "DELETE", headers: sessionHeaders(port, admin) })).status, 200);
  assert.equal((await request(port, "/trash", { headers: { cookie: owner.cookie } })).status, 401);
  await stopServer();
  await startServer();
  assert.equal(fs.existsSync(targetFile), false, "restart must leave the prior folder in trash");
  assert.deepEqual(fs.readFileSync(originalTrashPath), targetBytes);
  assert.equal((await request(port, "/users", { headers: { cookie: admin.cookie } })).status, 200);

  const recreatedPassword = crypto.randomBytes(24).toString("base64url");
  const body = JSON.stringify({ username: "owner", password: recreatedPassword, role: "user", permissions: { delete: true, listFiles: true } });
  const recreated = await request(port, "/users", {
    method: "POST",
    headers: { ...sessionHeaders(port, admin), "content-type": "application/json", "content-length": Buffer.byteLength(body) },
    body,
  });
  assert.equal(recreated.status, 201, recreated.body);
  const recreatedOwner = await login(port, "owner", recreatedPassword);
  const users = await request(port, "/users", { headers: { cookie: admin.cookie } });
  assert.equal(JSON.parse(users.body).find((user) => user.username === "owner")?.sessionVersion, SESSION_VERSION + 1);

  const listed = await request(port, "/trash", { headers: { cookie: recreatedOwner.cookie } });
  assert.equal(listed.status, 200, listed.body);
  assert.equal(JSON.parse(listed.body).items.some((item) => item.id === oldTrashItem.id), false);
  const deniedRestore = await request(port, `/trash/${oldTrashItem.id}/restore`, {
    method: "POST",
    headers: sessionHeaders(port, recreatedOwner),
  });
  assert.equal(deniedRestore.status, 403, deniedRestore.body);
  assert.deepEqual(fs.readFileSync(originalTrashPath), targetBytes);
  assert.equal(readJson(trashJson).find((item) => item.id === oldTrashItem.id)?.status, "trashed");
  assert.equal(fs.existsSync(targetFile), false);
  assert.deepEqual(readJson(path.join(dir, "data", "folders.json")).find((folder) => folder.id === NEIGHBOR_ID), neighborFolder);
});
