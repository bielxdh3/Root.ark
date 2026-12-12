"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const previousCwd = process.cwd();
const previousDbEnabled = process.env.DB_ENABLED;
const runtime = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-trash-restore-move-failure-"));
process.chdir(runtime);
process.env.DB_ENABLED = "false";
const trashService = require("../services/trashService");

test.after(() => {
  process.chdir(previousCwd);
  if (previousDbEnabled === undefined) delete process.env.DB_ENABLED;
  else process.env.DB_ENABLED = previousDbEnabled;
  fs.rmSync(runtime, { recursive: true, force: true });
});

function createLoaders(metadata) {
  const state = { ...structuredClone(metadata), publicLinks: {} };
  const load = (name) => () => state[name];
  const save = (name) => (entries) => { state[name] = entries; };
  return {
    state,
    loadFilePermissions: load("filePermissions"),
    saveFilePermissions: save("filePermissions"),
    loadFileExpirations: load("fileExpirations"),
    saveFileExpirations: save("fileExpirations"),
    loadFileVersions: load("fileVersions"),
    saveFileVersions: save("fileVersions"),
    loadEncryptedFiles: load("encryptedFiles"),
    saveEncryptedFiles: save("encryptedFiles"),
    loadPublicLinks: load("publicLinks"),
  };
}

test("file restore restores prior destination metadata when moving out of trash fails", () => {
  const folderId = "restore-move-failure";
  const fileName = "private.txt";
  const key = `${folderId}/${fileName}`;
  const folder = { id: folderId, uploadDir: path.join(runtime, "uploads", folderId) };
  const trashId = "restore-move-failure-item";
  const trashPath = path.posix.join("files", trashId, fileName);
  const trashSource = path.join(runtime, "data", "trash", trashPath);
  const bytes = Buffer.from("disposable file bytes");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.mkdirSync(path.dirname(trashSource), { recursive: true });
  fs.writeFileSync(trashSource, bytes);

  const previousMetadata = {
    filePermissions: { [key]: { allowedUsers: ["previous-user"] } },
    fileExpirations: { [key]: { expiresAt: "2031-01-01T00:00:00.000Z" } },
    fileVersions: { [key]: { versions: [{ storedAs: "previous-v1" }] } },
    encryptedFiles: { [key]: { encrypted: false, keyId: "previous-key" } },
  };
  const loaders = createLoaders(previousMetadata);
  const item = {
    id: trashId,
    itemType: "file",
    originalFolderId: folderId,
    originalFileName: fileName,
    trashPath,
    status: "trashed",
    restoreMetadata: {
      permissions: { allowedUsers: ["restored-user"] },
      expiration: { expiresAt: "2030-01-01T00:00:00.000Z" },
      versions: { versions: [{ storedAs: "restored-v1" }] },
      encryption: { encrypted: true, keyId: "restored-key" },
    },
  };

  const renameSync = fs.renameSync;
  const moveError = new Error("injected restore move failure");
  fs.renameSync = (from, to) => {
    if (path.resolve(from) === path.resolve(trashSource)) throw moveError;
    return renameSync(from, to);
  };
  try {
    assert.throws(() => trashService.restoreFile({ item, folder, restoredBy: "tester", loaders }),
      (error) => error === moveError);
  } finally {
    fs.renameSync = renameSync;
  }

  for (const [name, expected] of Object.entries(previousMetadata)) {
    assert.deepEqual(loaders.state[name], expected);
  }
  assert.equal(fs.existsSync(path.join(folder.uploadDir, fileName)), false);
  assert.deepEqual(fs.readFileSync(trashSource), bytes);
});

test("file restore succeeds when the public-links JSON cannot be read", () => {
  const folderId = "restore-corrupt-public-links";
  const fileName = "private.txt";
  const folder = { id: folderId, uploadDir: path.join(runtime, "uploads", folderId) };
  const trashId = "restore-corrupt-public-links-item";
  const trashPath = path.posix.join("files", trashId, fileName);
  const trashSource = path.join(runtime, "data", "trash", trashPath);
  const bytes = Buffer.from("file restored despite corrupt links JSON");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.mkdirSync(path.dirname(trashSource), { recursive: true });
  fs.writeFileSync(trashSource, bytes);

  const loaders = createLoaders({
    filePermissions: {},
    fileExpirations: {},
    fileVersions: {},
    encryptedFiles: {},
  });
  loaders.loadPublicLinks = () => { throw new SyntaxError("corrupt public-links.json"); };
  const item = {
    id: trashId,
    itemType: "file",
    originalFolderId: folderId,
    originalFileName: fileName,
    trashPath,
    status: "trashed",
    restoreMetadata: { permissions: { allowedUsers: ["restored-user"] } },
  };

  trashService.restoreFile({ item, folder, restoredBy: "tester", loaders });

  assert.deepEqual(fs.readFileSync(path.join(folder.uploadDir, fileName)), bytes);
  assert.equal(fs.existsSync(trashSource), false);
  assert.deepEqual(loaders.state.filePermissions[`${folderId}/${fileName}`], {
    allowedUsers: ["restored-user"],
    fileName,
    folderId,
  });
});
