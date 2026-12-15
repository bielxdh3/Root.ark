"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const previousCwd = process.cwd();
const previousDbEnabled = process.env.DB_ENABLED;
const runtime = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), "rootark-trash-restart-"));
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

function createLoaders({ folders = [], metadata = {}, publicLinks = {} } = {}) {
  const state = {
    folders: structuredClone(folders),
    filePermissions: structuredClone(metadata.filePermissions || {}),
    fileExpirations: structuredClone(metadata.fileExpirations || {}),
    fileVersions: structuredClone(metadata.fileVersions || {}),
    encryptedFiles: structuredClone(metadata.encryptedFiles || {}),
    publicLinks: structuredClone(publicLinks),
  };
  const load = (name) => () => state[name];
  const save = (name) => (entries) => { state[name] = entries; };
  return {
    state,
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
}

test("startup reconciliation restores a file staged before a trash crash and revokes its links", () => {
  const folderId = "file-restart";
  const fileName = "private.txt";
  const key = `${folderId}/${fileName}`;
  const folder = { id: folderId, name: "Restart file", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("synthetic protected file bytes");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const metadata = {
    filePermissions: { [key]: { allowedUsers: ["reader"], folderId, fileName } },
    fileExpirations: { [key]: { expiresAt: "2030-01-01T00:00:00.000Z", folderId, fileName } },
    fileVersions: { [key]: { versions: [{ storedAs: "prior-version" }], folderId, fileName } },
    encryptedFiles: {},
  };
  const loaders = createLoaders({
    folders: [folder], metadata,
    publicLinks: { active: { folderId, fileName } },
  });
  const savePermissions = loaders.saveFilePermissions;
  loaders.saveFilePermissions = () => { throw new Error("synthetic interruption after staging"); };

  assert.throws(() => trashService.moveFileToTrash({
    folder, fileName, deletedBy: "owner", deleterSessionVersion: 1, loaders,
  }), /synthetic interruption after staging/);

  loaders.saveFilePermissions = savePermissions;
  const pending = trashRepository.listTrashItems({ status: "move_pending" });
  assert.equal(pending.length, 1);
  assert.equal(trashRepository.isFileTrashed(folderId, fileName), true);
  const staged = path.join(runtime, "data", "trash", pending[0].trashPath);
  assert.equal(fs.existsSync(source), false);
  assert.deepEqual(fs.readFileSync(staged), bytes);

  assert.equal(trashService.reconcilePendingTrashMoves(loaders), 1);

  assert.deepEqual(fs.readFileSync(source), bytes);
  assert.equal(fs.existsSync(staged), false);
  assert.deepEqual(loaders.state.filePermissions, metadata.filePermissions);
  assert.deepEqual(loaders.state.fileExpirations, metadata.fileExpirations);
  assert.deepEqual(loaders.state.fileVersions, metadata.fileVersions);
  assert.deepEqual(loaders.state.publicLinks, {});
  assert.equal(trashRepository.listTrashItems({ status: "move_pending" }).length, 0);
});

test("startup reconciliation restores both folder directories after metadata publication stops", () => {
  const folderId = "folder-restart";
  const folder = { id: folderId, name: "Restart folder", createdBy: "owner", isRoot: false };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  const uploadBytes = Buffer.from("synthetic upload bytes");
  const tempBytes = Buffer.from("synthetic temporary bytes");
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempDir, "pending.tmp"), tempBytes);
  const metadata = {
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["reader"] } },
    fileExpirations: {}, fileVersions: {}, encryptedFiles: {},
  };
  const loaders = createLoaders({
    folders: [{ id: "root", isRoot: true }, folder], metadata,
    publicLinks: { active: { folderId, fileName: "private.txt" } },
  });
  loaders.saveFolders = () => { throw new Error("synthetic interruption after folder staging"); };

  assert.throws(() => trashService.moveFolderToTrash({
    folder: { ...folder, uploadDir, tempDir }, deletedBy: "owner", deleterSessionVersion: 1, loaders,
  }), /synthetic interruption after folder staging/);

  const pending = trashRepository.listTrashItems({ status: "move_pending" });
  assert.equal(pending.length, 1);
  const stagedRoot = path.join(runtime, "data", "trash", "folders", pending[0].id);
  assert.equal(fs.existsSync(uploadDir), false);
  assert.equal(fs.existsSync(tempDir), false);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "uploads", "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "temp", "pending.tmp")), tempBytes);

  assert.equal(trashService.reconcilePendingTrashMoves(loaders), 1);

  assert.deepEqual(fs.readFileSync(path.join(uploadDir, "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(tempDir, "pending.tmp")), tempBytes);
  assert.deepEqual(loaders.state.folders, [{ id: "root", isRoot: true }, folder]);
  assert.deepEqual(loaders.state.filePermissions, metadata.filePermissions);
  assert.deepEqual(loaders.state.publicLinks, {});
  assert.equal(trashRepository.listTrashItems({ status: "move_pending" }).length, 0);
});

test("ambiguous file restart state preserves both paths and its pending journal", () => {
  const folderId = "file-restart-conflict";
  const fileName = "private.txt";
  const folder = { id: folderId, name: "Restart conflict", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("original staged bytes");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const loaders = createLoaders({ folders: [folder], publicLinks: { active: { folderId, fileName } } });
  const savePublicLinks = loaders.savePublicLinks;
  loaders.savePublicLinks = () => { throw new Error("synthetic interruption after staging"); };
  assert.throws(() => trashService.moveFileToTrash({
    folder, fileName, deletedBy: "owner", loaders,
  }), /synthetic interruption after staging/);
  loaders.savePublicLinks = savePublicLinks;
  fs.writeFileSync(source, "unrelated replacement bytes");
  const pending = trashRepository.listTrashItems({ status: "move_pending" })[0];
  const staged = path.join(runtime, "data", "trash", pending.trashPath);

  assert.throws(() => trashService.reconcilePendingTrashMoves(loaders), /ambiguous/i);

  assert.deepEqual(fs.readFileSync(source), Buffer.from("unrelated replacement bytes"));
  assert.deepEqual(fs.readFileSync(staged), bytes);
  assert.equal(trashRepository.getTrashItem(pending.id).status, "move_pending");
});

test("malformed JSON trash registry fails closed without replacing its bytes", () => {
  const registryPath = path.join(runtime, "data", "trash-items.json");
  const bytes = Buffer.from("{ malformed legacy trash registry");
  fs.mkdirSync(path.dirname(registryPath), { recursive: true });
  fs.writeFileSync(registryPath, bytes);

  assert.throws(() => trashRepository.listTrashItems({ status: "*" }), /trash registry/i);
  assert.throws(() => trashRepository.saveTrashItem({
    id: "must-not-overwrite-malformed-registry", itemType: "file", originalFolderId: "root",
    originalFileName: "private.txt", trashPath: "files/malformed/private.txt", status: "trashed",
  }), /trash registry/i);
  assert.deepEqual(fs.readFileSync(registryPath), bytes);
});

test("SQLite treats a pending file move as still occupying its original name", () => {
  const previousDatabaseUrl = process.env.DATABASE_URL;
  const databasePath = path.join(runtime, "data", "trash-recovery.sqlite");
  const item = {
    id: "sqlite-pending-file",
    itemType: "file",
    originalFolderId: "sqlite-folder",
    originalFileName: "private.txt",
    trashPath: "files/sqlite-pending/private.txt",
    status: "move_pending",
  };
  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = databasePath;
  try {
    require("../db/migrations").runMigrations({ backup: false });
    trashRepository.saveTrashItem(item);

    assert.equal(trashRepository.isFileTrashed("sqlite-folder", "private.txt"), true);
    assert.equal(trashRepository.deleteTrashItemIfStatus(item.id, "move_pending"), true);
    assert.equal(trashRepository.isFileTrashed("sqlite-folder", "private.txt"), false);
  } finally {
    require("../db").closeDb();
    if (previousDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = previousDatabaseUrl;
    if (previousDbEnabled === undefined) delete process.env.DB_ENABLED;
    else process.env.DB_ENABLED = previousDbEnabled;
  }
});

test("native SQLite restart reconciliation restores both folder trees once", () => {
  const database = require("../db");
  const migrations = require("../db/migrations");
  const previousDatabaseUrl = process.env.DATABASE_URL;
  const databasePath = path.join(runtime, "data", "trash-folder-recovery.sqlite");
  const folderId = "sqlite-folder-restart";
  const folder = { id: folderId, name: "SQLite restart folder", createdBy: "owner", isRoot: false };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  const uploadBytes = Buffer.from("synthetic SQLite upload bytes");
  const tempBytes = Buffer.from("synthetic SQLite temporary bytes");
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempDir, "pending.tmp"), tempBytes);
  const loaders = createLoaders({ folders: [{ id: "root", isRoot: true }, folder] });
  loaders.saveFolders = () => { throw new Error("synthetic SQLite interruption after folder staging"); };

  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = databasePath;
  try {
    migrations.runMigrations({ backup: false });
    assert.equal(database.getOpenDatabasePath(), path.resolve(databasePath));
    assert.equal(trashRepository.usesSqliteTrashStore(), true);

    assert.throws(() => trashService.moveFolderToTrash({
      folder: { ...folder, uploadDir, tempDir },
      deletedBy: "owner",
      deleterSessionVersion: 1,
      loaders,
    }), /synthetic SQLite interruption after folder staging/);

    const pending = trashRepository.listTrashItems({ status: "move_pending" });
    assert.equal(pending.length, 1);
    const itemId = pending[0].id;
    const stagedRoot = path.join(runtime, "data", "trash", "folders", itemId);
    assert.equal(fs.existsSync(uploadDir), false);
    assert.equal(fs.existsSync(tempDir), false);
    assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "uploads", "private.txt")), uploadBytes);
    assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "temp", "pending.tmp")), tempBytes);

    database.closeDb();
    migrations.runMigrations({ backup: false });
    assert.equal(database.getOpenDatabasePath(), path.resolve(databasePath));
    assert.equal(trashService.reconcilePendingTrashMoves(loaders), 1);

    const assertRecoveredOnce = () => {
      assert.deepEqual(fs.readFileSync(path.join(uploadDir, "private.txt")), uploadBytes);
      assert.deepEqual(fs.readFileSync(path.join(tempDir, "pending.tmp")), tempBytes);
      assert.equal(fs.existsSync(path.join(stagedRoot, "uploads")), false);
      assert.equal(fs.existsSync(path.join(stagedRoot, "temp")), false);
      assert.deepEqual(loaders.state.folders, [{ id: "root", isRoot: true }, folder]);
      assert.equal(loaders.state.folders.filter((entry) => entry.id === folderId).length, 1);
      assert.deepEqual(trashRepository.listTrashItems({ status: "*" }), []);
    };
    assertRecoveredOnce();

    database.closeDb();
    migrations.runMigrations({ backup: false });
    assert.equal(trashService.reconcilePendingTrashMoves(loaders), 0);
    assertRecoveredOnce();
  } finally {
    database.closeDb();
    if (previousDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = previousDatabaseUrl;
    if (previousDbEnabled === undefined) delete process.env.DB_ENABLED;
    else process.env.DB_ENABLED = previousDbEnabled;
  }
});
