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
const trashRepository = require("../repositories/trashRepository");
const trashService = require("../services/trashService");

test.after(() => {
  process.chdir(previousCwd);
  if (previousDbEnabled === undefined) delete process.env.DB_ENABLED;
  else process.env.DB_ENABLED = previousDbEnabled;
  fs.rmSync(runtime, { recursive: true, force: true });
});

function createLoaders(metadata, folders = []) {
  const state = { ...structuredClone(metadata), folders, publicLinks: {} };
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

test("folder restore preserves its trash record and safely retries after a partial directory move", () => {
  const folderId = "folder-restore-partial-move";
  const trashId = "folder-restore-partial-move-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const uploadSource = path.join(trashDirectory, "uploads");
  const tempSource = path.join(trashDirectory, "temp");
  const uploadDestination = path.join(runtime, "uploads", folderId);
  const tempDestination = path.join(runtime, "temp", folderId);
  const uploadBytes = Buffer.from("folder upload survives the failed restore");
  const tempBytes = Buffer.from("folder temp survives the failed restore");
  const folder = {
    id: folderId,
    name: "Partial restore",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: [],
    isRoot: false,
  };
  const restoreMetadata = {
    folder,
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["owner"] } },
    fileExpirations: {},
    fileVersions: {},
    encryptedFiles: {},
  };
  const existingFolders = [{ id: "root", name: "Root", isRoot: true }];
  const loaders = createLoaders(restoreMetadata, existingFolders);
  fs.mkdirSync(path.join(runtime, "uploads"), { recursive: true });
  fs.mkdirSync(path.join(runtime, "temp"), { recursive: true });
  fs.mkdirSync(uploadSource, { recursive: true });
  fs.mkdirSync(tempSource, { recursive: true });
  fs.writeFileSync(path.join(uploadSource, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempSource, "pending.tmp"), tempBytes);
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    originalFolderName: folder.name,
    originalFileName: folder.name,
    trashPath,
    deletedBy: "owner",
    status: "trashed",
    restoreMetadata,
  };
  trashRepository.saveTrashItem(item);

  const renameSync = fs.renameSync;
  const moveError = new Error("injected second folder restore move failure");
  fs.renameSync = (from, to) => {
    if (path.resolve(from) === path.resolve(tempSource)) throw moveError;
    return renameSync(from, to);
  };
  try {
    assert.throws(() => trashService.restoreFolder({ item, restoredBy: "owner", loaders }),
      (error) => error === moveError);
  } finally {
    fs.renameSync = renameSync;
  }

  assert.equal(trashRepository.getTrashItem(trashId).status, "trashed");
  assert.deepEqual(loaders.state.folders, existingFolders);
  assert.deepEqual(fs.readFileSync(path.join(uploadDestination, "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(tempSource, "pending.tmp")), tempBytes);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((entry) => entry.id === trashId).length, 1);

  const restored = trashService.restoreFolder({
    item: trashRepository.getTrashItem(trashId), restoredBy: "owner", loaders,
  });

  assert.equal(restored.status, "restored");
  assert.equal(restored.metadata.restoredFolderId, folderId);
  assert.deepEqual(loaders.state.folders, [...existingFolders, folder]);
  assert.deepEqual(fs.readFileSync(path.join(uploadDestination, "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(tempDestination, "pending.tmp")), tempBytes);
  assert.deepEqual(loaders.state.filePermissions[`${folderId}/private.txt`], {
    allowedUsers: ["owner"],
    folderId,
  });
  assert.equal(fs.existsSync(trashDirectory), false);
  assert.equal(trashRepository.getTrashItem(trashId).status, "restored");
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((entry) => entry.id === trashId).length, 1);
});

test("permanent deletion removes an unpublished partial restore and preserves unrelated data", () => {
  const folderId = "folder-restore-delete-partial";
  const trashId = "folder-restore-delete-partial-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const uploadSource = path.join(trashDirectory, "uploads");
  const tempSource = path.join(trashDirectory, "temp");
  const uploadDestination = path.join(runtime, "uploads", `${folderId}-restored-12345`);
  const unrelatedUpload = path.join(runtime, "uploads", folderId, "unrelated.bin");
  const unrelatedTemp = path.join(runtime, "temp", folderId, "unrelated.tmp");
  const uploadBytes = Buffer.from("owned partial restore bytes");
  const tempBytes = Buffer.from("owned temp bytes still in trash");
  const unrelatedBytes = Buffer.from("unrelated published bytes");
  const folder = {
    id: folderId,
    name: "Partial restore delete",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: [],
    isRoot: false,
  };
  const existingFolders = [{ id: "root", name: "Root", isRoot: true }];
  const metadata = {
    filePermissions: { [`${folderId}/unrelated.bin`]: { allowedUsers: ["active-owner"] } },
    fileExpirations: {},
    fileVersions: {},
    encryptedFiles: {},
  };
  const loaders = createLoaders(metadata, existingFolders);
  fs.mkdirSync(path.dirname(unrelatedUpload), { recursive: true });
  fs.mkdirSync(path.dirname(unrelatedTemp), { recursive: true });
  fs.mkdirSync(uploadSource, { recursive: true });
  fs.mkdirSync(tempSource, { recursive: true });
  fs.writeFileSync(unrelatedUpload, unrelatedBytes);
  fs.writeFileSync(unrelatedTemp, unrelatedBytes);
  fs.writeFileSync(path.join(uploadSource, "owned.bin"), uploadBytes);
  fs.writeFileSync(path.join(tempSource, "owned.tmp"), tempBytes);
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    originalFolderName: folder.name,
    originalFileName: folder.name,
    trashPath,
    status: "trashed",
    restoreMetadata: {
      folder,
      filePermissions: { [`${folderId}/owned.bin`]: { allowedUsers: ["owner"] } },
      fileExpirations: {},
      fileVersions: {},
      encryptedFiles: {},
    },
  };
  trashRepository.saveTrashItem(item);

  const originalDateNow = Date.now;
  const originalRenameSync = fs.renameSync;
  const moveError = new Error("injected second folder restore move failure");
  Date.now = () => 12345;
  fs.renameSync = (from, to) => {
    if (path.resolve(from) === path.resolve(tempSource)) throw moveError;
    return originalRenameSync(from, to);
  };
  try {
    assert.throws(() => trashService.restoreFolder({ item, restoredBy: "owner", loaders }),
      (error) => error === moveError);
  } finally {
    fs.renameSync = originalRenameSync;
    Date.now = originalDateNow;
  }

  const pending = trashRepository.getTrashItem(trashId);
  assert.equal(pending.status, "trashed");
  assert.equal(pending.metadata.restoredFolderId, `${folderId}-restored-12345`);
  assert.deepEqual(fs.readFileSync(path.join(uploadDestination, "owned.bin")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(tempSource, "owned.tmp")), tempBytes);

  const originalRmSync = fs.rmSync;
  const cleanupError = new Error("injected partial restore cleanup failure");
  fs.rmSync = (target, options) => {
    if (path.resolve(target) === path.resolve(trashDirectory)) throw cleanupError;
    return originalRmSync(target, options);
  };
  try {
    assert.throws(() => trashService.permanentlyDelete({
      item: pending, deletedBy: "owner", loaders,
    }), (error) => error === cleanupError);
  } finally {
    fs.rmSync = originalRmSync;
  }
  const deletionPending = trashRepository.getTrashItem(trashId);
  assert.equal(deletionPending.status, "trashed");
  assert.equal(deletionPending.metadata.permanentDeletion.state, "pending");
  assert.equal(fs.existsSync(trashDirectory), true,
    "failed cleanup must leave the trash record's bytes available for retry");
  assert.equal(fs.existsSync(uploadDestination), false,
    "the fault must happen after owned uploads have been removed");
  assert.deepEqual(fs.readFileSync(path.join(tempSource, "owned.tmp")), tempBytes);
  assert.throws(() => trashService.restoreFolder({
    item: deletionPending, restoredBy: "owner", loaders,
  }), /permanent deletion is pending/i);

  trashService.permanentlyDelete({ item: deletionPending, deletedBy: "owner", loaders });
  assert.equal(fs.existsSync(uploadDestination), false);
  assert.equal(fs.existsSync(trashDirectory), false);
  assert.deepEqual(loaders.state.folders, existingFolders);
  assert.deepEqual(fs.readFileSync(unrelatedUpload), unrelatedBytes);
  assert.deepEqual(fs.readFileSync(unrelatedTemp), unrelatedBytes);
  assert.deepEqual(loaders.state.filePermissions[`${folderId}/unrelated.bin`], {
    allowedUsers: ["active-owner"],
  });
  assert.equal(trashRepository.getTrashItem(trashId).status, "permanently_deleted");
});

test("permanent deletion fails closed when a pending restore destination has no ownership proof", () => {
  const folderId = "folder-restore-unknown-owner";
  const trashId = "folder-restore-unknown-owner-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const destination = path.join(runtime, "uploads", folderId);
  const destinationFile = path.join(destination, "unrelated.bin");
  const trashFile = path.join(trashDirectory, "uploads", "owned.bin");
  const loaders = createLoaders({
    filePermissions: {}, fileExpirations: {}, fileVersions: {}, encryptedFiles: {},
  });
  fs.mkdirSync(destination, { recursive: true });
  fs.mkdirSync(path.dirname(trashFile), { recursive: true });
  fs.writeFileSync(destinationFile, "unrelated destination");
  fs.writeFileSync(trashFile, "still-trashed bytes");
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    trashPath,
    status: "trashed",
    metadata: { restoredFolderId: folderId },
  };
  trashRepository.saveTrashItem(item);

  assert.throws(() => trashService.permanentlyDelete({
    item, deletedBy: "owner", loaders,
  }), /ownership.*uncertain/i);
  assert.equal(trashRepository.getTrashItem(trashId).status, "trashed");
  assert.deepEqual(fs.readFileSync(destinationFile), Buffer.from("unrelated destination"));
  assert.deepEqual(fs.readFileSync(trashFile), Buffer.from("still-trashed bytes"));
});

test("permanent deletion preserves a folder already published by a pending restore", () => {
  const folderId = "folder-restore-already-published";
  const trashId = "folder-restore-already-published-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const publishedFile = path.join(runtime, "uploads", folderId, "published.bin");
  const publishedBytes = Buffer.from("already published folder bytes");
  const folder = { id: folderId, name: "Published folder", isRoot: false };
  const metadata = {
    filePermissions: { [`${folderId}/published.bin`]: { allowedUsers: ["owner"] } },
    fileExpirations: {}, fileVersions: {}, encryptedFiles: {},
  };
  const loaders = createLoaders(metadata, [{ id: "root" }, folder]);
  fs.mkdirSync(path.dirname(publishedFile), { recursive: true });
  fs.mkdirSync(path.join(trashDirectory, "uploads"), { recursive: true });
  fs.writeFileSync(publishedFile, publishedBytes);
  fs.writeFileSync(path.join(trashDirectory, "uploads", "discarded.bin"), "trash bytes");
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    trashPath,
    status: "trashed",
    metadata: {
      restoredFolderId: folderId,
      restoreDestinationOwner: { folderId },
    },
  };
  trashRepository.saveTrashItem(item);

  trashService.permanentlyDelete({ item, deletedBy: "owner", loaders });

  assert.deepEqual(fs.readFileSync(publishedFile), publishedBytes);
  assert.deepEqual(loaders.state.folders, [{ id: "root" }, folder]);
  assert.deepEqual(loaders.state.filePermissions[`${folderId}/published.bin`], {
    allowedUsers: ["owner"],
  });
  assert.equal(fs.existsSync(trashDirectory), false);
  assert.equal(trashRepository.getTrashItem(trashId).status, "permanently_deleted");
});

test("folder restore retries with the same destination when saving folders fails", () => {
  const folderId = "folder-restore-save-failure";
  const trashId = "folder-restore-save-failure-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const uploadSource = path.join(trashDirectory, "uploads");
  const tempSource = path.join(trashDirectory, "temp");
  const uploadBytes = Buffer.from("folder upload survives the failed folder save");
  const tempBytes = Buffer.from("folder temp survives the failed folder save");
  const folder = {
    id: folderId,
    name: "Save failure",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: [],
    isRoot: false,
  };
  const restoreMetadata = {
    folder,
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["owner"] } },
    fileExpirations: {},
    fileVersions: {},
    encryptedFiles: {},
  };
  const existingFolders = [
    { id: "root", name: "Root", isRoot: true },
    { id: folderId, name: "Existing folder", isRoot: false },
  ];
  const loaders = createLoaders(restoreMetadata, existingFolders);
  let saveFoldersCalls = 0;
  loaders.saveFolders = (entries) => {
    saveFoldersCalls += 1;
    if (saveFoldersCalls === 1) throw new Error("injected folder save failure");
    loaders.state.folders = entries;
  };
  fs.mkdirSync(path.join(runtime, "uploads"), { recursive: true });
  fs.mkdirSync(path.join(runtime, "temp"), { recursive: true });
  fs.mkdirSync(uploadSource, { recursive: true });
  fs.mkdirSync(tempSource, { recursive: true });
  fs.writeFileSync(path.join(uploadSource, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempSource, "pending.tmp"), tempBytes);
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    originalFolderName: folder.name,
    originalFileName: folder.name,
    trashPath,
    deletedBy: "owner",
    status: "trashed",
    restoreMetadata,
  };
  trashRepository.saveTrashItem(item);

  const originalDateNow = Date.now;
  let currentTimestamp = 1000;
  Date.now = () => currentTimestamp++;
  try {
    assert.throws(() => trashService.restoreFolder({ item, restoredBy: "owner", loaders }),
      /injected folder save failure/);
    const afterFailure = trashRepository.getTrashItem(trashId);
    assert.equal(afterFailure.status, "trashed");
    assert.ok(afterFailure.metadata.restoredFolderId);
    const stableFolderId = afterFailure.metadata.restoredFolderId;
    const restored = trashService.restoreFolder({ item: afterFailure, restoredBy: "owner", loaders });

    assert.equal(restored.status, "restored");
    assert.equal(restored.metadata.restoredFolderId, stableFolderId);
    assert.deepEqual(fs.readFileSync(path.join(runtime, "uploads", stableFolderId, "private.txt")), uploadBytes);
    assert.deepEqual(fs.readFileSync(path.join(runtime, "temp", stableFolderId, "pending.tmp")), tempBytes);
    assert.deepEqual(loaders.state.filePermissions[`${stableFolderId}/private.txt`], {
      allowedUsers: ["owner"],
      folderId: stableFolderId,
    });
    assert.equal(fs.readdirSync(path.join(runtime, "uploads")).filter((entry) => entry.startsWith(`${folderId}-restored-`)).length, 1);
  } finally {
    Date.now = originalDateNow;
  }
});

test("folder restore does not reapply old metadata after final trash confirmation fails", () => {
  const folderId = "folder-restore-confirmation-failure";
  const trashId = "folder-restore-confirmation-failure-item";
  const trashPath = path.posix.join("folders", trashId);
  const trashDirectory = path.join(runtime, "data", "trash", trashPath);
  const uploadSource = path.join(trashDirectory, "uploads");
  const tempSource = path.join(trashDirectory, "temp");
  const folder = {
    id: folderId,
    name: "Confirmation failure",
    createdBy: "owner",
    createdAt: "2026-12-01T00:00:00.000Z",
    allowedUsers: [],
    isRoot: false,
  };
  const restoreMetadata = {
    folder,
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["original-owner"] } },
    fileExpirations: { [`${folderId}/private.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" } },
    fileVersions: {},
    encryptedFiles: {},
  };
  const loaders = createLoaders(restoreMetadata, [{ id: "root", name: "Root", isRoot: true }]);
  fs.mkdirSync(uploadSource, { recursive: true });
  fs.mkdirSync(tempSource, { recursive: true });
  fs.writeFileSync(path.join(uploadSource, "private.txt"), "restored file");
  fs.writeFileSync(path.join(tempSource, "pending.tmp"), "restored temp");
  const item = {
    id: trashId,
    itemType: "folder",
    originalFolderId: folderId,
    originalFolderName: folder.name,
    originalFileName: folder.name,
    trashPath,
    deletedBy: "owner",
    status: "trashed",
    restoreMetadata,
  };
  trashRepository.saveTrashItem(item);

  const saveTrashItem = trashRepository.saveTrashItem;
  const confirmationError = new Error("injected final trash confirmation failure");
  let failConfirmationOnce = true;
  trashRepository.saveTrashItem = (entry) => {
    if (entry.id === trashId && entry.status === "restored" && failConfirmationOnce) {
      failConfirmationOnce = false;
      throw confirmationError;
    }
    return saveTrashItem(entry);
  };
  try {
    assert.throws(() => trashService.restoreFolder({ item, restoredBy: "owner", loaders }),
      (error) => error === confirmationError);
    const pendingItem = trashRepository.getTrashItem(trashId);
    assert.equal(pendingItem.status, "trashed");
    assert.equal(loaders.state.folders.some((entry) => entry.id === folderId), true);

    const changedPermissions = { allowedUsers: ["new-owner"], folderId };
    const changedExpiration = { expiresAt: "2035-01-01T00:00:00.000Z", folderId };
    loaders.state.filePermissions[`${folderId}/private.txt`] = changedPermissions;
    loaders.state.fileExpirations[`${folderId}/private.txt`] = changedExpiration;

    const restored = trashService.restoreFolder({
      item: pendingItem, restoredBy: "owner", loaders,
    });

    assert.equal(restored.status, "restored");
    assert.deepEqual(loaders.state.filePermissions[`${folderId}/private.txt`], changedPermissions);
    assert.deepEqual(loaders.state.fileExpirations[`${folderId}/private.txt`], changedExpiration);
    assert.equal(trashRepository.getTrashItem(trashId).status, "restored");
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
  }
});
