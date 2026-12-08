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

function withFailedTrashSave(run) {
  const saveTrashItem = trashRepository.saveTrashItem;
  trashRepository.saveTrashItem = () => { throw new Error("injected trash registry failure"); };
  try {
    assert.throws(run, /injected trash registry failure/);
  } finally {
    trashRepository.saveTrashItem = saveTrashItem;
  }
}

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
  const loaders = createLoaders({ metadata });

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
