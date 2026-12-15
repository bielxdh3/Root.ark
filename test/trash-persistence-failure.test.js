const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { createPrivateAuthorityFixture } =
  require("./support/issue-65-private-authority-fixture");

const previousCwd = process.cwd();
const runtime = createPrivateAuthorityFixture("rootark-trash-save-failure-");
process.chdir(runtime);
process.env.DB_ENABLED = "false";
const trashRepository = require("../repositories/trashRepository");
const trashService = require("../services/trashService");

test.after(() => {
  process.chdir(previousCwd);
  fs.rmSync(runtime, { recursive: true, force: true });
});

function createLoaders({ folders = [], metadata = {}, publicLinks = {} } = {}) {
  const state = {
    folders,
    filePermissions: structuredClone(metadata.filePermissions || {}),
    fileExpirations: structuredClone(metadata.fileExpirations || {}),
    fileVersions: structuredClone(metadata.fileVersions || {}),
    encryptedFiles: structuredClone(metadata.encryptedFiles || {}),
    publicLinks,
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

function errorMessages(error) {
  return [error?.message, ...(Array.isArray(error?.errors) ? error.errors.flatMap(errorMessages) : [])];
}

function withFailedTrashSave(run) {
  const saveTrashItem = trashRepository.saveTrashItem;
  trashRepository.saveTrashItem = (item) => {
    if (item.status === "trashed") throw new Error("injected trash registry failure");
    return saveTrashItem(item);
  };
  try {
    assert.throws(run, (error) => errorMessages(error).some((message) => /injected trash registry failure/.test(message)));
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
  }
}

// Run before cases that intentionally leave unrelated pending journals in this shared fixture.
test("folder trash preserves both staged directory trees and one committed record when final confirmation read fails", (t) => {
  let persistedItem;
  let stagedRoot;
  t.after(() => {
    if (persistedItem) trashRepository.deleteTrashItemIfStatus(persistedItem.id, persistedItem.status);
    if (stagedRoot) fs.rmSync(stagedRoot, { recursive: true, force: true });
  });
  const folderId = "folder-persisted-write-read-failure";
  const folder = { id: folderId, name: "Recoverable folder", createdBy: "tester" };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  const uploadBytes = Buffer.from("preserve folder upload tree");
  const tempBytes = Buffer.from("preserve folder temporary tree");
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempDir, "pending.tmp"), tempBytes);
  const folders = [{ id: "root", name: "Root", isRoot: true }, folder];
  const metadata = {
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["reader"] } },
    fileExpirations: { [`${folderId}/private.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" } },
    fileVersions: { [`${folderId}/private.txt`]: { versions: [{ storedAs: "private-v1" }] } },
    encryptedFiles: { [`${folderId}/private.txt`]: { encrypted: true } },
  };
  const loaders = createLoaders({
    folders,
    metadata,
    publicLinks: { active: { folderId, fileName: "private.txt" } },
  });
  const priorRecordCount = trashRepository.listTrashItems({ status: "*" }).length;
  const saveTrashItem = trashRepository.saveTrashItem;
  const getTrashItem = trashRepository.getTrashItem;
  let finalStatusWriteAttempted = false;
  let confirmationReadUnavailable = true;
  trashRepository.saveTrashItem = (item) => {
    if (item.status !== "trashed") return saveTrashItem(item);
    persistedItem = saveTrashItem(item);
    finalStatusWriteAttempted = true;
    throw new Error("injected post-commit folder trash registry write failure");
  };
  trashRepository.getTrashItem = (id) => {
    if (finalStatusWriteAttempted && confirmationReadUnavailable) {
      confirmationReadUnavailable = false;
      throw new Error("injected transient folder trash registry confirmation read failure");
    }
    return getTrashItem(id);
  };
  try {
    assert.throws(() => trashService.moveFolderToTrash({
      folder: { ...folder, uploadDir, tempDir },
      deletedBy: "tester",
      loaders,
    }), (error) => error instanceof AggregateError
      && error.errors.some((item) => /post-commit folder trash registry write failure/.test(item.message))
      && error.errors.some((item) => /transient folder trash registry confirmation read failure/.test(item.message)));
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
    trashRepository.getTrashItem = getTrashItem;
  }

  assert.equal(trashService.reconcilePendingTrashMoves(loaders), 0);

  stagedRoot = path.join(runtime, "data", "trash", "folders", persistedItem.id);
  assert.equal(fs.existsSync(uploadDir), false);
  assert.equal(fs.existsSync(tempDir), false);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "uploads", "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "temp", "pending.tmp")), tempBytes);
  assert.deepEqual(loaders.state.folders, [{ id: "root", name: "Root", isRoot: true }]);
  for (const name of Object.keys(metadata)) assert.deepEqual(loaders.state[name], {});
  assert.deepEqual(loaders.state.publicLinks, {});

  const records = trashRepository.listTrashItems({ status: "*" });
  const matchingRecords = records.filter((item) => item.id === persistedItem.id);
  assert.equal(records.length, priorRecordCount + 1);
  assert.equal(matchingRecords.length, 1);
  assert.equal(matchingRecords[0].status, "trashed");
  assert.equal(matchingRecords[0].itemType, "folder");
  assert.equal(matchingRecords[0].originalFolderId, folderId);
  assert.equal(matchingRecords[0].trashPath, `folders/${persistedItem.id}`);
});

test("folder trash restores both directory trees and catalog metadata when an unpersisted write and its first confirmation read fail", (t) => {
  let attemptedItem;
  let stagedRoot;
  t.after(() => {
    if (attemptedItem) trashRepository.deleteTrashItemIfStatus(attemptedItem.id, "move_pending");
    if (stagedRoot) fs.rmSync(stagedRoot, { recursive: true, force: true });
  });
  const folderId = "folder-unpersisted-write-read-failure";
  const folder = { id: folderId, name: "Recoverable folder", createdBy: "tester" };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  const uploadBytes = Buffer.from("preserve the folder upload tree");
  const tempBytes = Buffer.from("preserve the folder temporary tree");
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "private.txt"), uploadBytes);
  fs.writeFileSync(path.join(tempDir, "pending.tmp"), tempBytes);
  const folders = [{ id: "root", name: "Root", isRoot: true }, folder];
  const metadata = {
    filePermissions: { [`${folderId}/private.txt`]: { allowedUsers: ["reader"] } },
    fileExpirations: { [`${folderId}/private.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" } },
    fileVersions: { [`${folderId}/private.txt`]: { versions: [{ storedAs: "private-v1" }] } },
    encryptedFiles: { [`${folderId}/private.txt`]: { encrypted: true } },
  };
  const loaders = createLoaders({
    folders,
    metadata,
    publicLinks: { active: { folderId, fileName: "private.txt" } },
  });
  const priorRecordCount = trashRepository.listTrashItems({ status: "*" }).length;
  const saveTrashItem = trashRepository.saveTrashItem;
  const getTrashItem = trashRepository.getTrashItem;
  let finalStatusWriteAttempted = false;
  let confirmationReadUnavailable = true;
  trashRepository.saveTrashItem = (item) => {
    if (item.status !== "trashed") return saveTrashItem(item);
    attemptedItem = item;
    finalStatusWriteAttempted = true;
    throw new Error("injected pre-persist folder trash registry write failure");
  };
  trashRepository.getTrashItem = (id) => {
    if (finalStatusWriteAttempted && confirmationReadUnavailable) {
      confirmationReadUnavailable = false;
      throw new Error("injected transient folder trash registry confirmation read failure");
    }
    return getTrashItem(id);
  };
  try {
    assert.throws(() => trashService.moveFolderToTrash({
      folder: { ...folder, uploadDir, tempDir },
      deletedBy: "tester",
      loaders,
    }), (error) => error instanceof AggregateError
      && error.errors.some((item) => /pre-persist folder trash registry write failure/.test(item.message))
      && error.errors.some((item) => /transient folder trash registry confirmation read failure/.test(item.message)));
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
    trashRepository.getTrashItem = getTrashItem;
  }

  assert.equal(confirmationReadUnavailable, false);
  assert.equal(trashRepository.getTrashItem(attemptedItem.id).status, "move_pending");
  stagedRoot = path.join(runtime, "data", "trash", attemptedItem.trashPath);
  assert.equal(fs.existsSync(uploadDir), false);
  assert.equal(fs.existsSync(tempDir), false);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "uploads", "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(stagedRoot, "temp", "pending.tmp")), tempBytes);

  assert.equal(trashService.reconcilePendingTrashMoves(loaders), 1);

  assert.deepEqual(fs.readFileSync(path.join(uploadDir, "private.txt")), uploadBytes);
  assert.deepEqual(fs.readFileSync(path.join(tempDir, "pending.tmp")), tempBytes);
  assert.deepEqual(loaders.state.folders, folders);
  for (const [name, expected] of Object.entries(metadata)) {
    assert.deepEqual(loaders.state[name], expected);
  }
  assert.deepEqual(loaders.state.publicLinks, {});
  assert.equal(fs.existsSync(stagedRoot), false);
  assert.equal(trashService.reconcilePendingTrashMoves(loaders), 0);

  const records = trashRepository.listTrashItems({ status: "*" });
  assert.equal(records.length, priorRecordCount);
  assert.equal(records.filter((item) => item.id === attemptedItem.id).length, 0);
});

test("file trash restores the source and metadata when its registry record cannot be saved", () => {
  const folderId = "file-rollback";
  const fileName = "private.txt";
  const folder = {
    id: folderId,
    name: "Rollback folder",
    uploadDir: path.join(runtime, "uploads", folderId),
  };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("keep this file available");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const key = `${folderId}/${fileName}`;
  const fileMetadata = (value) => ({ ...value, folderId, fileName });
  const metadata = {
    filePermissions: { [key]: fileMetadata({ canRead: false }) },
    fileExpirations: { [key]: fileMetadata({ expiresAt: "2030-01-01T00:00:00.000Z" }) },
    fileVersions: { [key]: fileMetadata({ versions: [{ storedAs: "private-v1" }] }) },
    encryptedFiles: { [key]: fileMetadata({ encrypted: true }) },
  };
  const loaders = createLoaders({ folders: [folder], metadata });

  withFailedTrashSave(() => trashService.moveFileToTrash({
    folder,
    fileName,
    deletedBy: "tester",
    loaders,
  }));

  assert.deepEqual(fs.readFileSync(source), bytes);
  for (const [name, expected] of Object.entries(metadata)) {
    assert.deepEqual(loaders.state[name], expected);
  }
  assert.deepEqual(trashRepository.listTrashItems({ status: "*" }), []);
});

test("folder trash restores its directories and metadata when its registry record cannot be saved", () => {
  const folderId = "folder-rollback";
  const folder = { id: folderId, name: "Rollback folder", createdBy: "tester" };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.mkdirSync(tempDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "kept.txt"), "upload bytes");
  fs.writeFileSync(path.join(tempDir, "pending.tmp"), "temporary bytes");
  const metadata = {
    filePermissions: { [`${folderId}/kept.txt`]: { canRead: false } },
    fileExpirations: { [`${folderId}/kept.txt`]: { expiresAt: "2030-01-01T00:00:00.000Z" } },
    fileVersions: { [`${folderId}/kept.txt`]: { versions: [{ storedAs: "kept-v1" }] } },
    encryptedFiles: { [`${folderId}/kept.txt`]: { encrypted: true } },
  };
  const folders = [{ id: "root", name: "Root", isRoot: true }, folder];
  const loaders = createLoaders({ folders, metadata });

  withFailedTrashSave(() => trashService.moveFolderToTrash({
    folder: { ...folder, uploadDir, tempDir },
    deletedBy: "tester",
    loaders,
  }));

  assert.deepEqual(fs.readFileSync(path.join(uploadDir, "kept.txt")), Buffer.from("upload bytes"));
  assert.deepEqual(fs.readFileSync(path.join(tempDir, "pending.tmp")), Buffer.from("temporary bytes"));
  assert.deepEqual(loaders.state.folders, folders);
  for (const [name, expected] of Object.entries(metadata)) {
    assert.deepEqual(loaders.state[name], expected);
  }
  assert.deepEqual(trashRepository.listTrashItems({ status: "*" }), []);
});

// Rollback must not republish content before its restrictions are persisted:
// a missing permission entry means "public within the folder".
function failPermissionRestoreDuringRollback(loaders, run) {
  const saveTrashItem = trashRepository.saveTrashItem;
  const savePermissions = loaders.saveFilePermissions;
  let rollingBack = false;
  trashRepository.saveTrashItem = (item) => {
    if (item.status === "trashed") {
      rollingBack = true;
      throw new Error("injected trash registry failure");
    }
    return saveTrashItem(item);
  };
  loaders.saveFilePermissions = (entries) => {
    if (rollingBack) throw new Error("injected permission restore failure");
    return savePermissions(entries);
  };
  try {
    assert.throws(run, (error) => error instanceof AggregateError
      && errorMessages(error).some((message) => /injected permission restore failure/.test(message)));
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
    loaders.saveFilePermissions = savePermissions;
  }
}

test("file trash rollback keeps the file isolated when its permissions cannot be restored", () => {
  const folderId = "file-rollback-permission-failure";
  const fileName = "restricted.txt";
  const folder = { id: folderId, name: "Restricted", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, "restricted bytes");
  const key = `${folderId}/${fileName}`;
  const loaders = createLoaders({
    folders: [folder],
    metadata: { filePermissions: { [key]: { allowedUsers: ["owner"], folderId, fileName } } },
  });

  failPermissionRestoreDuringRollback(loaders, () => trashService.moveFileToTrash({
    folder, fileName, deletedBy: "tester", loaders,
  }));

  assert.equal(fs.existsSync(source), false);
});

test("folder trash rollback keeps directories and the folder record unpublished when permissions cannot be restored", () => {
  const folderId = "folder-rollback-permission-failure";
  const folder = { id: folderId, name: "Restricted folder", createdBy: "tester" };
  const uploadDir = path.join(runtime, "uploads", folderId);
  const tempDir = path.join(runtime, "temp", folderId);
  fs.mkdirSync(uploadDir, { recursive: true });
  fs.writeFileSync(path.join(uploadDir, "restricted.txt"), "restricted bytes");
  const folders = [{ id: "root", name: "Root", isRoot: true }, folder];
  const loaders = createLoaders({
    folders,
    metadata: { filePermissions: { [`${folderId}/restricted.txt`]: { allowedUsers: ["owner"] } } },
  });

  failPermissionRestoreDuringRollback(loaders, () => trashService.moveFolderToTrash({
    folder: { ...folder, uploadDir, tempDir }, deletedBy: "tester", loaders,
  }));

  assert.equal(fs.existsSync(uploadDir), false);
  assert.equal(loaders.state.folders.some((item) => item.id === folderId), false);
});

test("file trash restores normally when the registry write commits and then throws", () => {
  const folderId = "persisted-write-then-throw";
  const fileName = "recoverable.txt";
  const folder = { id: folderId, name: "Recoverable", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("recover after ambiguous write");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const loaders = createLoaders();
  const priorRecordCount = trashRepository.listTrashItems({ status: "*" }).length;
  const saveTrashItem = trashRepository.saveTrashItem;
  let persistedItem;
  trashRepository.saveTrashItem = (item) => {
    if (item.status !== "trashed") return saveTrashItem(item);
    persistedItem = saveTrashItem(item);
    throw new Error("injected post-commit trash registry failure");
  };
  let result;
  try {
    result = trashService.moveFileToTrash({ folder, fileName, deletedBy: "tester", loaders });
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
  }

  assert.equal(result.id, persistedItem.id);
  assert.equal(result.status, "trashed");
  assert.equal(trashRepository.listTrashItems({ status: "*" }).length, priorRecordCount + 1);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((item) => item.id === result.id).length, 1);
  const staged = path.join(runtime, "data", "trash", result.trashPath);
  assert.equal(fs.existsSync(source), false);
  assert.deepEqual(fs.readFileSync(staged), bytes);

  const restored = trashService.restoreFile({
    item: trashRepository.getTrashItem(result.id), folder, restoredBy: "tester", loaders,
  });

  assert.equal(restored.status, "restored");
  assert.deepEqual(fs.readFileSync(source), bytes);
  assert.equal(fs.existsSync(staged), false);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).length, priorRecordCount + 1);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((item) => item.id === result.id).length, 1);
});

test("file trash stays isolated and recovers after a transient confirmation read failure", () => {
  const folderId = "persisted-write-read-failure";
  const fileName = "recoverable.txt";
  const folder = { id: folderId, name: "Recoverable", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("remain isolated until registry reads recover");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const loaders = createLoaders();
  const priorRecordCount = trashRepository.listTrashItems({ status: "*" }).length;
  const saveTrashItem = trashRepository.saveTrashItem;
  const getTrashItem = trashRepository.getTrashItem;
  let persistedItem;
  let confirmationReadUnavailable = true;
  let finalStatusWriteAttempted = false;
  trashRepository.saveTrashItem = (item) => {
    if (item.status !== "trashed") return saveTrashItem(item);
    persistedItem = saveTrashItem(item);
    finalStatusWriteAttempted = true;
    throw new Error("injected post-commit trash registry failure");
  };
  trashRepository.getTrashItem = (id) => {
    if (finalStatusWriteAttempted && confirmationReadUnavailable) {
      confirmationReadUnavailable = false;
      throw new Error("injected transient trash registry read failure");
    }
    return getTrashItem(id);
  };
  try {
    assert.throws(() => trashService.moveFileToTrash({ folder, fileName, deletedBy: "tester", loaders }),
      (error) => error instanceof AggregateError
        && error.errors.some((item) => /post-commit trash registry failure/.test(item.message))
        && error.errors.some((item) => /transient trash registry read failure/.test(item.message)));
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
    trashRepository.getTrashItem = getTrashItem;
  }

  const staged = path.join(runtime, "data", "trash", persistedItem.trashPath);
  assert.equal(fs.existsSync(source), false);
  assert.deepEqual(fs.readFileSync(staged), bytes);

  const recoveredRecord = trashRepository.getTrashItem(persistedItem.id);
  assert.equal(recoveredRecord.status, "trashed");
  assert.equal(trashRepository.listTrashItems({ status: "*" }).length, priorRecordCount + 1);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((item) => item.id === persistedItem.id).length, 1);
  const restored = trashService.restoreFile({
    item: recoveredRecord, folder, restoredBy: "tester", loaders,
  });

  assert.equal(restored.status, "restored");
  assert.deepEqual(fs.readFileSync(source), bytes);
  assert.equal(fs.existsSync(staged), false);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).length, priorRecordCount + 1);
  assert.equal(trashRepository.listTrashItems({ status: "*" }).filter((item) => item.id === persistedItem.id).length, 1);
});

test("file trash stays isolated when both registry save and confirmation read fail", () => {
  const folderId = "persisted-write-and-read-failure";
  const fileName = "unconfirmed.txt";
  const folder = { id: folderId, name: "Unconfirmed", uploadDir: path.join(runtime, "uploads", folderId) };
  const source = path.join(folder.uploadDir, fileName);
  const bytes = Buffer.from("preserve the moved payload while persistence is unknown");
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(source, bytes);
  const saveTrashItem = trashRepository.saveTrashItem;
  const getTrashItem = trashRepository.getTrashItem;
  let attemptedItem;
  let finalStatusWriteAttempted = false;
  trashRepository.saveTrashItem = (item) => {
    if (item.status !== "trashed") return saveTrashItem(item);
    attemptedItem = item;
    finalStatusWriteAttempted = true;
    throw new Error("injected trash registry write failure");
  };
  trashRepository.getTrashItem = (id) => {
    if (!finalStatusWriteAttempted) return getTrashItem(id);
    throw new Error("injected trash registry confirmation read failure");
  };
  try {
    assert.throws(
      () => trashService.moveFileToTrash({ folder, fileName, deletedBy: "tester", loaders: createLoaders() }),
      (error) => error instanceof AggregateError
        && error.errors.some((item) => /trash registry write failure/.test(item.message))
        && error.errors.some((item) => /confirmation read failure/.test(item.message))
    );
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
    trashRepository.getTrashItem = getTrashItem;
  }

  const staged = path.join(runtime, "data", "trash", attemptedItem.trashPath);
  assert.equal(fs.existsSync(source), false);
  assert.deepEqual(fs.readFileSync(staged), bytes);
  assert.equal(trashRepository.getTrashItem(attemptedItem.id).status, "move_pending");
});

test("JSON trash registry publish failure keeps the previous registry intact", () => {
  const registryPath = path.join(runtime, "data", "trash-items.json");
  const originalBytes = Buffer.from("[]\n");
  fs.mkdirSync(path.dirname(registryPath), { recursive: true });
  fs.writeFileSync(registryPath, originalBytes);
  const originalRename = fs.renameSync;
  const renameError = Object.assign(new Error("injected atomic publish failure"), { code: "EIO" });
  fs.renameSync = () => { throw renameError; };
  try {
    assert.throws(() => trashRepository.saveTrashItem({
      id: "atomic-publish-failure", itemType: "file", originalFolderId: "root",
      originalFileName: "private.txt", trashPath: "files/atomic/private.txt", status: "trashed",
    }), (error) => error === renameError);
  } finally {
    fs.renameSync = originalRename;
  }

  assert.deepEqual(fs.readFileSync(registryPath), originalBytes);
  assert.deepEqual(fs.readdirSync(path.dirname(registryPath)).filter((name) => name.startsWith("trash-items.json.") && name.endsWith(".tmp")), []);
});
