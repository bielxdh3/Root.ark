"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const previousCwd = process.cwd();
const previousDbEnabled = process.env.DB_ENABLED;
const runtime = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-400-trash-partial-move-"));
process.chdir(runtime);
process.env.DB_ENABLED = "false";
const trashRepository = require("../repositories/trashRepository");
const trashService = require("../services/trashService");

test.after(() => {
  process.chdir(previousCwd);
  if (previousDbEnabled === undefined) delete process.env.DB_ENABLED;
  else process.env.DB_ENABLED = previousDbEnabled;
  fs.rmSync(runtime, { recursive: true, force: true });
});

test("folder trash restores the first directory when moving the second directory fails", () => {
  const folderId = "folder-partial-trash-move";
  const folder = {
    id: folderId,
    name: "Partial trash move",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: ["reader"],
    isRoot: false,
    uploadDir: path.join(runtime, "uploads", folderId),
    tempDir: path.join(runtime, "temp", folderId),
  };
  const uploadBytes = Buffer.from("collision must keep its staged bytes");
  const tempBytes = Buffer.from("active folder temporary bytes");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.mkdirSync(folder.tempDir, { recursive: true });
  fs.writeFileSync(path.join(folder.uploadDir, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(folder.tempDir, "pending.tmp"), tempBytes);

  const state = {
    folders: [folder],
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["reader"] } },
    fileExpirations: { [`${folderId}/private.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" } },
    fileVersions: {},
    encryptedFiles: {},
    publicLinks: { activeLink: { folderId, fileName: "private.txt" } },
  };
  const load = (name) => () => state[name];
  const save = (name) => (entries) => { state[name] = entries; };
  const loaders = {
    loadFolders: load("folders"),
    saveFolders: save("folders"),
    loadFilePermissions: load("filePermissions"),
    saveFilePermissions: save("filePermissions"),
    loadFileExpirations: load("fileExpirations"),
    saveFileExpirations: save("fileExpirations"),
    loadFileVersions: load("fileVersions"),
    saveFileVersions: save("fileVersions"),
    loadEncryptedFiles: load("encryptedFiles"),
    saveEncryptedFiles: save("encryptedFiles"),
    loadPublicLinks: load("publicLinks"),
    savePublicLinks: save("publicLinks"),
  };
  const originalRenameSync = fs.renameSync;
  const moveError = new Error("injected second directory trash move failure");
  fs.renameSync = (from, to) => {
    if (path.resolve(from) === path.resolve(folder.tempDir)) throw moveError;
    return originalRenameSync(from, to);
  };
  try {
    assert.throws(() => trashService.moveFolderToTrash({
      folder,
      deletedBy: "owner",
      loaders,
    }), (error) => error === moveError);
  } finally {
    fs.renameSync = originalRenameSync;
  }

  assert.deepEqual(fs.readFileSync(path.join(folder.uploadDir, "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(folder.tempDir, "pending.tmp")), tempBytes);
  assert.deepEqual(state.folders, [folder]);
  assert.deepEqual(state.filePermissions, {
    [`${folderId}/private.txt`]: { allowedUsers: ["reader"] },
  });
  assert.deepEqual(state.fileExpirations, {
    [`${folderId}/private.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" },
  });
  assert.deepEqual(state.publicLinks, {
    activeLink: { folderId, fileName: "private.txt" },
  });
  assert.deepEqual(trashRepository.listTrashItems({ status: "*" }), []);
  assert.deepEqual(fs.readdirSync(path.join(runtime, "data", "trash", "folders")), []);
});

test("folder trash preserves moved data when rollback meets a recreated original path", () => {
  const folderId = "folder-partial-trash-collision";
  const folder = {
    id: folderId,
    name: "Partial trash collision",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: ["reader"],
    isRoot: false,
    uploadDir: path.join(runtime, "uploads", folderId),
    tempDir: path.join(runtime, "temp", folderId),
  };
  const uploadBytes = Buffer.from("collision must keep its staged bytes");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.mkdirSync(folder.tempDir, { recursive: true });
  fs.writeFileSync(path.join(folder.uploadDir, "private.txt"), uploadBytes);

  const state = {
    folders: [folder],
    filePermissions: {},
    fileExpirations: {},
    fileVersions: {},
    encryptedFiles: {},
    publicLinks: {},
  };
  const load = (name) => () => state[name];
  const save = (name) => (entries) => { state[name] = entries; };
  const loaders = {
    loadFolders: load("folders"),
    saveFolders: save("folders"),
    loadFilePermissions: load("filePermissions"),
    saveFilePermissions: save("filePermissions"),
    loadFileExpirations: load("fileExpirations"),
    saveFileExpirations: save("fileExpirations"),
    loadFileVersions: load("fileVersions"),
    saveFileVersions: save("fileVersions"),
    loadEncryptedFiles: load("encryptedFiles"),
    saveEncryptedFiles: save("encryptedFiles"),
    loadPublicLinks: load("publicLinks"),
    savePublicLinks: save("publicLinks"),
  };
  const originalRenameSync = fs.renameSync;
  const moveError = new Error("injected second directory trash move failure");
  fs.renameSync = (from, to) => {
    if (path.resolve(from) === path.resolve(folder.tempDir)) {
      fs.mkdirSync(folder.uploadDir, { recursive: true });
      fs.writeFileSync(path.join(folder.uploadDir, "foreign.txt"), "concurrent content");
      throw moveError;
    }
    return originalRenameSync(from, to);
  };
  try {
    assert.throws(() => trashService.moveFolderToTrash({
      folder,
      deletedBy: "owner",
      loaders,
    }), (error) => error instanceof AggregateError
      && error.errors.includes(moveError)
      && error.errors.some((item) => /Trash move recovery is ambiguous/.test(item.message)));
  } finally {
    fs.renameSync = originalRenameSync;
  }

  const stagedUploads = path.join(runtime, "data", "trash", "folders");
  const transactionDirectory = fs.readdirSync(stagedUploads).map((entry) => path.join(stagedUploads, entry))
    .find((entry) => {
      const stagedFile = path.join(entry, "uploads", "private.txt");
      return fs.existsSync(stagedFile) && fs.readFileSync(stagedFile).equals(uploadBytes);
    });
  assert.ok(transactionDirectory);
  assert.deepEqual(fs.readFileSync(path.join(transactionDirectory, "uploads", "private.txt")), uploadBytes);
  assert.equal(fs.existsSync(folder.tempDir), true);
  assert.equal(fs.readFileSync(path.join(folder.uploadDir, "foreign.txt"), "utf8"), "concurrent content");
  assert.deepEqual(state.folders, [folder]);
  assert.deepEqual(state.publicLinks, {});
  const pending = trashRepository.listTrashItems({ status: "move_pending" });
  assert.equal(pending.length, 1, "ambiguous recovery keeps its journal for a later operator decision");
});
