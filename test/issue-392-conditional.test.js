"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { Readable } = require("node:stream");

const originalCwd = process.cwd();
const runtime = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-conditional-"));
process.chdir(runtime);
process.env.DB_ENABLED = "false";
const trashService = require("../services/trashService");
const { createCloudTempMutationQueue } = require("../services/cloudTempMutationQueue");
const { createCloudStorage } = require("../services/cloudStorage");
const { getLoginSecurityState } = require("../src/services/loginProtection");
const { runSyncCycles, tightenTrustedDevicePolicy } = require("../sync-client/rootark-sync-v2");
const spki = () => require("node:crypto").generateKeyPairSync("ed25519").publicKey.export({ type: "spki", format: "der" }).toString("base64url");
const keyA = spki();
const keyB = spki();

test.after(() => {
  process.chdir(originalCwd);
  fs.rmSync(runtime, { recursive: true, force: true });
});

test("blank login protection variables keep the protective defaults", () => {
  const names = ["LOGIN_RATE_LIMIT_MAX", "LOGIN_BLOCK_THRESHOLD", "LOGIN_BLOCK_DURATION", "LOGIN_DELAY_BASE"];
  const previous = names.map((name) => process.env[name]);
  for (const name of names) process.env[name] = name === "LOGIN_DELAY_BASE" ? "  " : "";
  try {
    const { config } = getLoginSecurityState({ ip: "192.0.2.1" }, "blank-env", (req) => ({ ip: req.ip }));
    assert.equal(config.maxAttempts, 5);
    assert.equal(config.blockThreshold, 5);
    assert.equal(config.blockDurationMs, 900_000);
    assert.equal(config.delayBaseMs, 1000);
  } finally {
    names.forEach((name, index) => {
      if (previous[index] === undefined) delete process.env[name];
      else process.env[name] = previous[index];
    });
  }
});

function driveStorage(body, size) {
  const cloudKey = "rootark/uploads/root/file.bin";
  const metadata = {
    id: "drive-file-1", parents: ["parent"],
    appProperties: { rootArkKey: cloudKey, rootArkFolderId: "root", rootArkArea: "uploads" },
  };
  return createCloudStorage({
    provider: "gdrive", prefix: "rootark", gdrive: { folderId: "parent" },
    createGoogleDriveClient: async () => ({ files: {
      list: async () => ({ data: { files: [metadata] } }),
      get: async (request) => request.alt === "media"
        ? { data: Readable.from([Buffer.from(body)]) }
        : { data: { ...metadata, ...(request.fields.split(",").includes("size") ? { size } : {}) } },
    } }),
  });
}

test("Drive downloads are limited to the byte length the provider declared", async () => {
  for (const [name, body] of [["longer", "123456789"], ["shorter", "12"]]) {
    const target = path.join(runtime, "drive", name, "file.bin");
    await assert.rejects(driveStorage(body, "4").download("root", "file.bin", target), { code: "provider_error" });
    assert.equal(fs.existsSync(target), false);
  }
  const target = path.join(runtime, "drive", "exact", "file.bin");
  assert.equal(await driveStorage("1234", "4").download("root", "file.bin", target), true);
  assert.equal(fs.readFileSync(target, "utf8"), "1234");
});

function s3Storage(pages, counter = { calls: 0 }) {
  return createCloudStorage({
    provider: "s3", prefix: "rootark", s3: { bucket: "bucket" },
    createS3Client: async () => ({ send: async (command) => {
      if (command.constructor.name !== "ListObjectsV2Command") return {};
      counter.calls += 1;
      if (counter.calls > 5) throw new Error("listing did not terminate");
      return pages();
    } }),
  });
}

test("S3 listing and prefix removal reject truncated or repeating pagination", async () => {
  const broken = [
    () => ({ IsTruncated: true, Contents: [] }),
    () => ({ IsTruncated: true, NextContinuationToken: "same", Contents: [] }),
  ];
  for (const pages of broken) {
    for (const run of [(s) => s.list("folder"), (s) => s.removePrefix("rootark/uploads/folder")]) {
      const counter = { calls: 0 };
      await assert.rejects(run(s3Storage(pages, counter)), { code: "provider_error" });
      assert.ok(counter.calls <= 2);
    }
  }
});

test("Drive listing rejects a repeating page token", async () => {
  let calls = 0;
  const storage = createCloudStorage({
    provider: "gdrive", prefix: "rootark", gdrive: { folderId: "parent" },
    createGoogleDriveClient: async () => ({ files: { list: async () => {
      calls += 1;
      if (calls > 5) throw new Error("listing did not terminate");
      return { data: { files: [], nextPageToken: "same" } };
    } } }),
  });
  await assert.rejects(storage.list("folder"), { code: "provider_error" });
  assert.equal(calls, 2);
});

test("permanent deletion spares version names that belong to another live file", () => {
  const id = "12121212-1212-4212-8212-121212121212";
  const relative = path.join("files", id, "doc.txt");
  for (const file of [path.join("data", "trash", relative), "uploads/doc.txt.v1", "uploads/other.txt", "uploads/shared.txt.v1"]) {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
    fs.writeFileSync(file, "x");
  }
  const item = {
    id, itemType: "file", originalFolderId: "root", originalFileName: "doc.txt", trashPath: relative, metadata: {}, status: "trashed",
    restoreMetadata: { versions: { versions: [{ storedAs: "doc.txt.v1" }, { storedAs: "other.txt" }, { storedAs: "shared.txt.v1" }] } },
  };
  const loaders = {
    loadFilePermissions: () => ({ "root/other.txt": { owner: "someone" } }),
    loadFileVersions: () => ({ "root/shared.txt": { versions: [{ storedAs: "shared.txt.v1" }] } }),
  };
  assert.deepEqual(trashService.ownedVersionNames(item, loaders), ["doc.txt.v1"]);
  trashService.permanentlyDelete({ item, deletedBy: "tester", loaders });
  assert.equal(fs.existsSync("uploads/doc.txt.v1"), false);
  assert.equal(fs.existsSync("uploads/other.txt"), true);
  assert.equal(fs.existsSync("uploads/shared.txt.v1"), true);
});

test("cloud trash deletion uses the same version ownership check", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  assert.equal(source.match(/trashService\.ownedCloudNames\(item, getTrashLoaders\(\)\)/g)?.length, 2);
});

test("a running sync client adopts later revocations and never restores trust", () => {
  const config = { revokedDeviceIds: ["old"], trustedDevicePublicKeys: { a: keyA, b: keyB } };
  tightenTrustedDevicePolicy(config, { revokedDeviceIds: ["a"], trustedDevicePublicKeys: { a: keyA, c: keyB } });
  assert.deepEqual([...config.revokedDeviceIds], ["old", "a"]);
  assert.deepEqual({ ...config.trustedDevicePublicKeys }, { a: keyA });
  assert.notEqual(config.deviceRevoked, true);

  tightenTrustedDevicePolicy(config, { revokedDeviceIds: [], trustedDevicePublicKeys: { a: keyA }, deviceRevoked: true });
  assert.equal(config.deviceRevoked, true);
  tightenTrustedDevicePolicy(config, { revokedDeviceIds: [], trustedDevicePublicKeys: { a: keyA } });
  assert.equal(config.deviceRevoked, true);
});

async function cycles(reads, once = false) {
  const config = { revokedDeviceIds: [], trustedDevicePublicKeys: { a: keyA } };
  const seen = [];
  const stop = new Error("stop");
  let waits = 0;
  await assert.rejects(runSyncCycles({
    config, once,
    engine: { syncOnce: async () => { seen.push(config.deviceRevoked === true); return { pushed: 0, pulled: 0, conflicts: [], offline: false }; } },
    readPolicy: () => { const next = reads.shift(); if (next instanceof Error) throw next; return next; },
    wait: async () => { waits += 1; if (!reads.length) throw stop; },
  }));
  return { seen, waits };
}

test("a config rewritten mid-read skips that cycle and is read again", async () => {
  const policy = { revokedDeviceIds: [], trustedDevicePublicKeys: { a: keyA } };
  const result = await cycles([policy, new Error("unsafe config"), { ...policy, deviceRevoked: true }]);
  assert.deepEqual(result, { seen: [false, true], waits: 3 });
  const oneShot = await cycles([new Error("unsafe config")], true);
  assert.deepEqual(oneShot, { seen: [], waits: 0 });
});

test("trashing and purging a file removes its own stored versions", () => {
  const folder = { id: "e2e", name: "End to end", uploadDir: path.resolve("uploads", "e2e") };
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  const at = (name) => path.join(folder.uploadDir, name);
  for (const name of ["plan.txt", "plan.txt.v1", "plan.txt.v2"]) fs.writeFileSync(at(name), name);
  const history = { versions: ["plan.txt.v1", "plan.txt.v2", "plan.txt"].map((storedAs, index) => ({ version: index + 1, storedAs })) };
  const loaders = memoryLoaders({ fileVersions: { "e2e/plan.txt": history }, filePermissions: { "e2e/plan.txt": { owner: "tester" } } });
  const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
  trashService.permanentlyDelete({ item, deletedBy: "tester", loaders });
  assert.equal(fs.existsSync(at("plan.txt.v1")), false);
  assert.equal(fs.existsSync(at("plan.txt.v2")), false);
  assert.equal(loaders.state.fileVersions["e2e/plan.txt"], undefined);
});

test("purge keeps versions that a replacement or another trashed item still needs", () => {
  const directory = path.resolve("uploads", "kept");
  fs.mkdirSync(directory, { recursive: true });
  fs.writeFileSync(path.join(directory, "memo.txt.v1"), "v1");
  const versions = history("memo.txt.v1", "memo.txt");
  // Items already in the trash in the earlier format: versions stayed in uploads.
  const legacy = (id) => {
    const relative = path.posix.join("files", id, "memo.txt");
    fs.mkdirSync(path.dirname(path.resolve("data", "trash", relative)), { recursive: true });
    fs.writeFileSync(path.resolve("data", "trash", relative), "current");
    return require("../repositories/trashRepository").saveTrashItem({
      id, itemType: "file", originalFolderId: "kept", originalFileName: "memo.txt", trashPath: relative, restoreMetadata: { versions }, status: "trashed",
    });
  };
  const first = legacy("a1a1a1a1-a1a1-41a1-81a1-a1a1a1a1a1a1");
  const second = legacy("b2b2b2b2-b2b2-42b2-82b2-b2b2b2b2b2b2");
  const loaders = memoryLoaders({});
  trashService.permanentlyDelete({ item: first, deletedBy: "tester", loaders });
  assert.equal(fs.existsSync(path.join(directory, "memo.txt.v1")), true, "the second trashed item still cites it");

  fs.writeFileSync(path.join(directory, "memo.txt"), "replacement");
  loaders.state.fileVersions["kept/memo.txt"] = versions;
  trashService.permanentlyDelete({ item: second, deletedBy: "tester", loaders });
  assert.equal(fs.existsSync(path.join(directory, "memo.txt.v1")), true, "the live replacement still cites it");
  assert.ok(loaders.state.fileVersions["kept/memo.txt"]);
});

function memoryLoaders(initial) {
  const state = { folders: [], filePermissions: {}, fileExpirations: {}, fileVersions: {}, encryptedFiles: {}, publicLinks: {}, ...structuredClone(initial) };
  const loaders = { state };
  for (const name of Object.keys(state)) {
    const suffix = name[0].toUpperCase() + name.slice(1);
    loaders[`load${suffix}`] = () => structuredClone(state[name]);
    loaders[`save${suffix}`] = (entries) => { state[name] = structuredClone(entries); };
  }
  return loaders;
}

function trashedFile(id, storedNames) {
  const relative = path.join("files", id, "report.txt");
  const absolute = path.resolve("data", "trash", relative);
  fs.mkdirSync(path.dirname(absolute), { recursive: true });
  fs.writeFileSync(absolute, "x");
  return {
    absolute,
    item: {
      id, itemType: "file", originalFolderId: "root", originalFileName: "report.txt", trashPath: relative, metadata: {}, status: "trashed",
      restoreMetadata: { versions: { versions: storedNames.map((storedAs) => ({ storedAs })) } },
    },
  };
}

// Mirrors the server loaders: only a strict read reports an unreadable catalog.
const unreadable = ({ strict = false } = {}) => {
  if (strict) throw new Error("catalog unreadable");
  return {};
};

test("purge keeps every byte when an ownership catalog cannot be read", () => {
  fs.mkdirSync("uploads", { recursive: true });
  fs.writeFileSync("uploads/report.txt.v1", "x");
  for (const [index, loaders] of [
    { loadFilePermissions: unreadable, loadFileVersions: () => ({}) },
    { loadFilePermissions: () => ({}), loadFileVersions: unreadable },
    { loadFilePermissions: () => ({}), loadFileVersions: () => ({ "root/a.txt": { versions: "corrupt" } }) },
  ].entries()) {
    const { item, absolute } = trashedFile(`3434343${index}-3434-4434-8434-343434343434`, ["report.txt.v1"]);
    assert.throws(() => trashService.permanentlyDelete({ item, deletedBy: "tester", loaders }));
    assert.equal(item.status, "trashed");
    assert.equal(fs.existsSync(absolute), true);
    assert.equal(fs.existsSync("uploads/report.txt.v1"), true);
  }
});

test("stored version names that are not plain file names are never rewritten into one", () => {
  const { item } = trashedFile("56565656-5656-4656-8656-565656565656",
    ["sub/a.v1", "..\\b.v1", "/c.v1", "..", ".", "", 7, "Kept.v1", "ok.v1"]);
  const loaders = {
    loadFilePermissions: () => ({}),
    loadFileVersions: () => ({ "root/x": { versions: [{ storedAs: "kept.V1" }] } }),
  };
  // "kept.V1" claims "Kept.v1" only where the storage treats both as one file.
  fs.writeFileSync("uploads/Kept.v1", "x");
  const oneFile = fs.existsSync("uploads/kept.V1");
  assert.deepEqual(trashService.ownedVersionNames(item, loaders), oneFile ? ["ok.v1"] : ["Kept.v1", "ok.v1"]);
});

test("strict version history reads reject corrupt data", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  const body = source.match(/^function loadFileVersions\([\s\S]*?^}/m)[0];
  const load = new Function("shouldUseDatabase", "isStoreMissing", "assertStoreShape", "fs", "FILE_VERSIONS_FILE", "console", "sanitizeLogValue",
    `${body}; return loadFileVersions;`)(() => false, () => false, (value) => value, { readFileSync: () => "{broken", existsSync: () => true }, "versions.json", { error() {} }, require("../src/services/deploymentResilience").sanitizeLogValue);
  assert.deepEqual(load(), {});
  assert.throws(() => load({ strict: true }), SyntaxError);

  const utils = require("../repositories/repositoryUtils");
  const original = utils.loadKeyedObjectFromTable;
  utils.loadKeyedObjectFromTable = ({ mapRow }) => mapRow({ versions_json: "{broken" });
  try {
    delete require.cache[require.resolve("../repositories/fileVersionsRepository")];
    const repository = require("../repositories/fileVersionsRepository");
    assert.deepEqual(repository.loadFileVersions(), {});
    assert.throws(() => repository.loadFileVersions({ strict: true }), SyntaxError);
  } finally {
    utils.loadKeyedObjectFromTable = original;
    delete require.cache[require.resolve("../repositories/fileVersionsRepository")];
  }
});

// One case per source in claimedNames(): each must protect both the version and
// the current cloud object of the purged file.
const emptyLoaders = () => memoryLoaders({});
function otherItem(id, patch) {
  return { id, itemType: "file", originalFolderId: "claims", originalFileName: "other.txt", status: "trashed",
    deletedAt: new Date().toISOString(), restoreMetadata: {}, ...patch };
}
const history = (...names) => ({ versions: names.map((storedAs) => ({ storedAs })) });
const claimSources = {
  "live permissions": { loaders: { filePermissions: { "claims/doc": {}, "claims/doc.v1": {} } } },
  "live version history": { loaders: { fileVersions: { "claims/x": history("doc", "doc.v1") } } },
  "trashed folder histories": { other: { itemType: "folder", restoreMetadata: { fileVersions: { "claims/x": history("doc", "doc.v1") } } } },
  "trashed folder history keys": { other: { itemType: "folder", restoreMetadata: { fileVersions: { "claims/doc": {}, "claims/doc.v1": {} } } } },
  "trashed folder permissions": { other: { itemType: "folder", restoreMetadata: { filePermissions: { "claims/doc": {}, "claims/doc.v1": {} } } } },
  "trashed file versions": { other: { originalFileName: "doc", restoreMetadata: { versions: history("doc.v1") } } },
};
const purged = {
  id: "90909090-9090-4090-8090-909090909090", itemType: "file", originalFolderId: "claims", originalFileName: "doc",
  status: "remote_delete_pending", restoreMetadata: { versions: history("doc.v1", "doc") },
};

// The registry belongs to this file's private runtime: overwrite, then empty it.
function withTrashRegistry(entries, run) {
  const registry = path.resolve("data", "trash-items.json");
  fs.mkdirSync(path.dirname(registry), { recursive: true });
  fs.writeFileSync(registry, typeof entries === "string" ? entries : JSON.stringify(entries));
  const clear = () => fs.writeFileSync(registry, "[]");
  let result;
  try { result = run(); }
  catch (error) { clear(); throw error; }
  if (result instanceof Promise) return result.finally(clear);
  clear();
  return result;
}

test("unclaimed names include the current object and its versions", () => {
  withTrashRegistry([], () => {
    assert.deepEqual(trashService.ownedCloudNames(purged, emptyLoaders()), ["doc", "doc.v1"]);
  });
});

for (const [name, source] of Object.entries(claimSources)) {
  test(`${name} keep the current object and its versions`, () => {
    const others = source.other ? [otherItem("91919191-9191-4191-8191-919191919191", source.other)] : [];
    withTrashRegistry(others, () => {
      const loaders = memoryLoaders(source.loaders || {});
      assert.deepEqual(trashService.ownedCloudNames(purged, loaders), []);
      assert.deepEqual(trashService.ownedVersionNames(purged, loaders), []);
    });
  });
}

test("a live replacement on disk keeps the current object and its history", () => {
  fs.mkdirSync("uploads/claims", { recursive: true });
  fs.writeFileSync("uploads/claims/doc", "new");
  try {
    withTrashRegistry([], () => {
      const loaders = memoryLoaders({ fileVersions: { "claims/doc": history("doc.v1", "doc") } });
      assert.deepEqual(trashService.ownedCloudNames(purged, loaders), []);
    });
  } finally { fs.rmSync("uploads/claims/doc"); }
});

test("a differently cased file does not adopt the purged file's history", () => {
  fs.mkdirSync("uploads/claims", { recursive: true });
  fs.writeFileSync("uploads/claims/DOC", "other");
  try {
    withTrashRegistry([], () => {
      const loaders = memoryLoaders({ fileVersions: { "claims/doc": history("doc.v1", "doc") }, filePermissions: { "claims/DOC": {} } });
      assert.deepEqual(trashService.ownedVersionNames(purged, loaders), ["doc.v1"]);
    });
  } finally { fs.rmSync("uploads/claims/DOC"); }
});

test("an unreadable trash snapshot aborts instead of claiming nothing", () => {
  for (const registry of [
    "{broken",
    [otherItem("92929292-9292-4292-8292-929292929292", { restoreMetadata: "{broken" })],
    [otherItem("93939393-9393-4393-8393-939393939393", { restoreMetadata: { versions: { versions: "broken" } } })],
    [otherItem("94949494-9494-4494-8494-949494949494", { itemType: "folder", restoreMetadata: { fileVersions: "broken" } })],
  ]) {
    withTrashRegistry(registry, () => assert.throws(() => trashService.ownedCloudNames(purged, emptyLoaders())));
  }
});

test("strict trash listing rejects a corrupt SQLite snapshot", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "repositories", "trashRepository.js"), "utf8");
  const body = source.match(/^function rowToItem\([\s\S]*?^}/m)[0];
  const rowToItem = new Function("normalizeTrashItem", "safeJsonParse", `${body}; return rowToItem;`)((value) => value, () => ({}));
  const row = { status: "trashed", restore_metadata_json: "{broken" };
  assert.deepEqual(rowToItem(row).restoreMetadata, {});
  assert.throws(() => rowToItem(row, { strict: true }), SyntaxError);
});

test("a purge that fails after deleting bytes stays unrestorable and can be repeated", () => {
  const folder = { id: "retry", name: "Retry", uploadDir: path.resolve("uploads", "retry") };
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  for (const name of ["log.txt", "log.txt.v1"]) fs.writeFileSync(path.join(folder.uploadDir, name), name);
  const loaders = memoryLoaders({ fileVersions: { "retry/log.txt": history("log.txt.v1", "log.txt") } });
  const item = trashService.moveFileToTrash({ folder, fileName: "log.txt", deletedBy: "tester", loaders });
  loaders.state.fileVersions["retry/log.txt"] = history("log.txt.v1", "log.txt");
  const save = loaders.saveFileVersions;
  loaders.saveFileVersions = () => { throw new Error("catalog write failed"); };
  assert.throws(() => trashService.permanentlyDelete({ item, deletedBy: "tester", loaders }), /catalog write failed/);
  assert.equal(item.status, "trashed");
  assert.equal(item.metadata.permanentDeletion.state, "pending");
  assert.throws(() => trashService.restoreFile({ item, folder, restoredBy: "tester", loaders }), /deletion is pending/i);

  loaders.saveFileVersions = save;
  const done = trashService.permanentlyDelete({ item, deletedBy: "tester", loaders });
  assert.equal(done.status, "permanently_deleted");
  assert.equal(done.metadata.permanentDeletion, undefined);
  assert.equal(loaders.state.fileVersions["retry/log.txt"], undefined);
});

test("remote names are compared by provider key, not by local disk equivalence", () => {
  fs.mkdirSync("uploads/claims", { recursive: true });
  fs.writeFileSync("uploads/claims/Case.v1", "x");
  // One local object under both spellings, on any filesystem.
  try { fs.linkSync("uploads/claims/Case.v1", "uploads/claims/case.V1"); }
  catch (error) { if (error.code !== "EEXIST") throw error; }
  const item = { ...purged, restoreMetadata: { versions: history("Case.v1") } };
  withTrashRegistry([], () => {
    const loaders = memoryLoaders({ fileVersions: { "claims/x": history("case.V1") } });
    assert.deepEqual(trashService.ownedVersionNames(item, loaders), []);
    assert.deepEqual(trashService.ownedCloudNames(item, loaders), ["doc", "Case.v1"]);
  });
});

// Each read behind claimedNames() must abort the purge when it fails.
const failingReads = {
  "live permissions": () => { const l = emptyLoaders(); l.loadFilePermissions = () => { throw new Error("read failed"); }; return l; },
  "live version histories": () => { const l = emptyLoaders(); l.loadFileVersions = () => { throw new Error("read failed"); }; return l; },
};
for (const [name, loaders] of Object.entries(failingReads)) {
  test(`a failed read of ${name} aborts the purge`, () => {
    withTrashRegistry([], () => assert.throws(() => trashService.ownedCloudNames(purged, loaders()), /read failed/));
  });
}

test("a failed read of the upload directory aborts the purge", () => {
  fs.mkdirSync("uploads", { recursive: true });
  const item = { ...purged, originalFolderId: "not-a-directory" };
  fs.writeFileSync("uploads/not-a-directory", "x");
  withTrashRegistry([], () => assert.throws(() => trashService.ownedCloudNames(item, emptyLoaders())));
});

// SQLite holds the registry and the JSON mirror is absent.
for (const [name, failsOn] of [["table probe", /sqlite_master/], ["trash rows", /FROM trash_items/]]) {
  test(`a failed SQLite ${name} aborts the purge instead of falling back to JSON`, () => {
    const db = require("../db");
    const original = { getDb: db.getDb, isDbEnabled: db.isDbEnabled };
    const modules = ["../repositories/trashRepository", "../services/trashService"].map((id) => require.resolve(id));
    const cached = modules.map((id) => require.cache[id]);
    db.isDbEnabled = () => true;
    db.getDb = () => ({ prepare: (sql) => {
      if (failsOn.test(sql)) throw new Error("database is locked");
      return { get: () => ({ name: "trash_items" }), all: () => [] };
    } });
    modules.forEach((id) => delete require.cache[id]);
    try {
      const service = require("../services/trashService");
      fs.rmSync(path.resolve("data", "trash-items.json"), { force: true });
      assert.throws(() => service.ownedCloudNames(purged, emptyLoaders()), /database is locked/);
    } finally {
      Object.assign(db, original);
      modules.forEach((id, index) => { require.cache[id] = cached[index]; });
    }
  });
}

const trashedFolder = {
  id: "95959595-9595-4595-8595-959595959595", itemType: "folder", originalFolderId: "claims", originalFileName: "Claims",
  status: "remote_delete_pending", restoreMetadata: {},
};
const trashedSibling = otherItem("96969696-9696-4696-8696-969696969696", { originalFileName: "doc", restoreMetadata: { versions: history("doc.v1") } });

async function purgeFolderInCloud(loaders, objects = ["doc", "doc.v1", "gone.txt"]) {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  const body = source.match(/^async function deleteCloudTrashItem\([\s\S]*?^}/m)[0];
  const calls = [];
  const context = {
    assertZk10LegacyBackupNotStrict() {}, isCloudStorageEnabled: () => true, trashService, getTrashLoaders: () => loaders, ROOT_FOLDER_ID: "root",
    getCloudKey: (folderId, _name, area) => `${area}/${folderId}`,
    deleteCloudPrefix: async (prefix) => calls.push(`prefix ${prefix}`),
    listCloudFiles: async () => objects.map((name) => ({ name })),
    deleteFileFromCloud: async (folderId, name) => calls.push(`file ${folderId}/${name}`),
  };
  const run = new Function(...Object.keys(context), `${body}; return deleteCloudTrashItem;`)(...Object.values(context));
  await run(trashedFolder);
  return calls;
}

test("a folder purge keeps the cloud objects that trashed files still need", async () => {
  await withTrashRegistry([trashedSibling], async () => {
    assert.deepEqual(await purgeFolderInCloud(emptyLoaders()), ["file claims/gone.txt", "prefix temp/claims"]);
  });
  await withTrashRegistry([], async () => {
    assert.deepEqual(await purgeFolderInCloud(emptyLoaders()), ["prefix uploads/claims", "prefix temp/claims"]);
  });
});

test("a folder purge deletes nothing when a claim source cannot be read", async () => {
  await withTrashRegistry("{broken", async () => {
    await assert.rejects(purgeFolderInCloud(emptyLoaders()), /malformed/);
  });
});

function folderWithHistory(folderId) {
  const folder = { id: folderId, name: folderId, uploadDir: path.resolve("uploads", folderId), tempDir: path.resolve("temp", folderId) };
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  fs.writeFileSync(path.join(folder.uploadDir, "plan.txt"), "three");
  fs.writeFileSync(path.join(folder.uploadDir, "plan.txt.v1"), "one");
  fs.writeFileSync(path.join(folder.uploadDir, "plan.txt.v2"), "two");
  const versions = { versions: ["plan.txt.v1", "plan.txt.v2", "plan.txt"].map((storedAs, index) => ({ version: index + 1, storedAs })) };
  const loaders = memoryLoaders({ folders: [folder], fileVersions: { [`${folderId}/plan.txt`]: versions }, filePermissions: { [`${folderId}/plan.txt`]: { owner: "tester" } } });
  return { folder, loaders };
}

function rootFolder() {
  const folder = { id: "root", name: "root", uploadDir: path.resolve("uploads") };
  fs.mkdirSync(folder.uploadDir, { recursive: true });
  for (const name of ["plan.txt", "plan.txt.v1", "plan.txt.v2"]) fs.writeFileSync(path.join(folder.uploadDir, name), "occupied");
  return folder;
}

function assertRestored(loaders, restored) {
  const name = restored.metadata.restoredName;
  assert.notEqual(name, "plan.txt");
  const versions = loaders.state.fileVersions[`root/${name}`].versions;
  assert.deepEqual(versions.map((v) => fs.readFileSync(path.resolve("uploads", v.storedAs), "utf8")), ["one", "two", "three"]);
  for (const occupied of ["plan.txt", "plan.txt.v1", "plan.txt.v2"]) {
    assert.equal(fs.readFileSync(path.resolve("uploads", occupied), "utf8"), "occupied");
  }
}

// An item trashed in the earlier format: the versions stay in the folder.
function trashLegacy(folder, loaders) {
  const id = require("node:crypto").randomUUID();
  const relative = path.posix.join("files", id, "plan.txt");
  fs.mkdirSync(path.dirname(path.resolve("data", "trash", relative)), { recursive: true });
  fs.renameSync(path.join(folder.uploadDir, "plan.txt"), path.resolve("data", "trash", relative));
  const versions = loaders.state.fileVersions[`${folder.id}/plan.txt`];
  delete loaders.state.fileVersions[`${folder.id}/plan.txt`];
  delete loaders.state.filePermissions[`${folder.id}/plan.txt`];
  return require("../repositories/trashRepository").saveTrashItem({
    id, itemType: "file", originalFolderId: folder.id, originalFileName: "plan.txt", trashPath: relative, restoreMetadata: { versions }, status: "trashed",
  });
}

for (const [format, trashFile] of [
  ["current", (folder, loaders) => trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders })],
  ["earlier", trashLegacy],
]) {
  test(`${format} format: delete file, delete folder, purge folder, restore file`, () => {
    withTrashRegistry([], () => {
      const { folder, loaders } = folderWithHistory(`purge-${format}`);
      const item = trashFile(folder, loaders);
      const folderItem = trashService.moveFolderToTrash({ folder, deletedBy: "tester", loaders });
      trashService.permanentlyDelete({ item: folderItem, deletedBy: "tester", loaders });
      const restored = trashService.restoreFile({ item, folder: rootFolder(), restoredBy: "tester", loaders });
      assertRestored(loaders, restored);
    });
  });

  test(`${format} format: restore while the folder is still in the trash`, () => {
    withTrashRegistry([], () => {
      const { folder, loaders } = folderWithHistory(`held-${format}`);
      const item = trashFile(folder, loaders);
      trashService.moveFolderToTrash({ folder, deletedBy: "tester", loaders });
      assertRestored(loaders, trashService.restoreFile({ item, folder: rootFolder(), restoredBy: "tester", loaders }));
    });
  });
}

test("cloud: versions that exist only at the provider follow the file to its new folder", async () => {
  await withTrashRegistry([], async () => {
    const { folder, loaders } = folderWithHistory("cloudy");
    const cloud = new Map(["plan.txt", "plan.txt.v1", "plan.txt.v2"].map((name) => [`cloudy/${name}`, fs.readFileSync(path.join(folder.uploadDir, name), "utf8")]));
    fs.rmSync(path.join(folder.uploadDir, "plan.txt.v1"));
    fs.rmSync(path.join(folder.uploadDir, "plan.txt.v2"));
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    const folderItem = trashService.moveFolderToTrash({ folder, deletedBy: "tester", loaders });
    trashService.permanentlyDelete({ item: folderItem, deletedBy: "tester", loaders });
    const kept = trashService.claimedFolderNames(folderItem, loaders);
    for (const key of [...cloud.keys()]) if (!kept.has(key.split("/")[1])) cloud.delete(key);
    assert.equal(cloud.size, 3);

    await trashService.hydrateTrashedVersions(item, loaders, {
      list: async (folderId) => [...cloud.keys()].filter((key) => key.startsWith(`${folderId}/`)).map((key) => ({ name: key.split("/")[1] })),
      download: async (folderId, name, target) => { fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, cloud.get(`${folderId}/${name}`)); },
    });
    const root = rootFolder();
    const restored = trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders });
    assertRestored(loaders, restored);
  });
});

function cloudOnlyItem(folderId) {
  const { folder, loaders } = folderWithHistory(folderId);
  const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
  fs.rmSync(path.resolve("data", "trash", "file-versions", item.id, "plan.txt.v2"));
  return { item, loaders };
}

test("a version that cannot be obtained refuses the restore and records nothing", async () => {
  await withTrashRegistry([], async () => {
    const { item, loaders } = cloudOnlyItem("vanished");
    // Listed by the provider, gone by the time it is read.
    await trashService.hydrateTrashedVersions(item, loaders, { list: async () => [{ name: "plan.txt.v2" }], download: async () => false });
    const root = rootFolder();
    const before = fs.readdirSync("uploads").sort();
    assert.throws(() => trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders }), { code: "TRASH_VERSION_UNAVAILABLE" });
    assert.equal(item.status, "trashed");
    assert.deepEqual(loaders.state.fileVersions, {});
    assert.deepEqual(fs.readdirSync("uploads").sort(), before);
    assert.equal(fs.existsSync(path.resolve("data", "trash", item.trashPath)), true);
  });
});

test("a restore whose provider copies cannot be queued is rolled back and can be repeated", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("unqueued");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    const root = rootFolder();
    assert.throws(() => trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders,
      publish: () => { throw new Error("queue unavailable"); } }), /queue unavailable/);
    assert.equal(item.status, "trashed");
    assertRestored(loaders, trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders }));
  });
});

test("queued provider copies resume after a failed upload", async () => {
  await withTrashRegistry([], async () => {
    const { folder, loaders } = folderWithHistory("resumed");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    const root = rootFolder();
    const cloud = new Map();
    let uploads = 0;
    const queue = () => createCloudTempMutationQueue({
      area: "uploads", directory: path.resolve("data", "restore-queue"), lifecycleLock: { run: async (_f, _n, work) => work() },
      localPathFor: (_folderId, name) => path.join(root.uploadDir, name), remove: async () => {},
      upload: async (source, folderId, name) => {
        uploads += 1;
        if (uploads === 2) throw new Error("provider down");
        cloud.set(`${folderId}/${name}`, fs.readFileSync(source, "utf8"));
      },
    });
    const first = queue();
    let names;
    trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders,
      publish: (folderId, stored) => { names = stored; stored.forEach((name) => first.setDesired(folderId, name, "present")); return { rollback() {} }; } });
    assert.equal(names.length, 3);
    await assert.rejects(first.processAll());
    assert.equal(cloud.size, 2);
    await queue().processAll();
    assert.deepEqual(names.map((name) => cloud.get(`root/${name}`)).sort(), ["one", "three", "two"]);
  });
});

test("a purge intent is only recorded for items still in the trash", () => {
  withTrashRegistry([], () => {
    for (const [id, itemType] of [["c3c3c3c3-c3c3-43c3-83c3-c3c3c3c3c3c3", "file"], ["d4d4d4d4-d4d4-44d4-84d4-d4d4d4d4d4d4", "folder"]]) {
      const trashPath = path.posix.join(`${itemType}s`, id, ...(itemType === "file" ? ["x.txt"] : []));
      const item = require("../repositories/trashRepository").saveTrashItem({
        id, itemType, originalFolderId: itemType === "file" ? "root" : "gone", originalFileName: "x.txt", trashPath, status: "remote_delete_pending",
      });
      const done = trashService.permanentlyDelete({ item, deletedBy: "tester", loaders: memoryLoaders({}) });
      assert.equal(done.status, "permanently_deleted");
    }
  });
});

test("restoring in place gives the trashed file its versions back", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("in-place");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    assert.equal(fs.existsSync(path.join(folder.uploadDir, "plan.txt.v1")), false);
    trashService.restoreFile({ item, folder, restoredBy: "tester", loaders });
    assert.deepEqual(["plan.txt.v1", "plan.txt.v2", "plan.txt"].map((name) => fs.readFileSync(path.join(folder.uploadDir, name), "utf8")), ["one", "two", "three"]);
    assert.equal(fs.existsSync(path.resolve("data", "trash", "file-versions", item.id)), false);
  });
});

test("a conflicting restore in the same folder keeps the key a missing version already had", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("same-folder");
    fs.rmSync(path.join(folder.uploadDir, "plan.txt.v1"));
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    fs.writeFileSync(path.join(folder.uploadDir, "plan.txt"), "replacement");
    const restored = trashService.restoreFile({ item, folder, restoredBy: "tester", loaders });
    const versions = loaders.state.fileVersions[`same-folder/${restored.metadata.restoredName}`].versions;
    assert.equal(versions[0].storedAs, "plan.txt.v1");
  });
});

const providerFor = (cloud) => ({
  list: async (folderId) => [...cloud.keys()].filter((key) => key.startsWith(`${folderId}/`)).map((key) => ({ name: key.slice(folderId.length + 1) })),
  download: async (folderId, name, target) => {
    if (cloud.get(`${folderId}/${name}`) === null) return false;
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, cloud.get(`${folderId}/${name}`));
    return true;
  },
});

test("cloud: a version held only at the provider travels with the item before its name can be reused", async () => {
  await withTrashRegistry([], async () => {
    const { folder, loaders } = folderWithHistory("reused");
    const cloud = new Map([["reused/plan.txt.v1", "one"], ["reused/plan.txt.v2", "two"]]);
    fs.rmSync(path.join(folder.uploadDir, "plan.txt.v1"));
    await trashService.hydrateVersionsBeforeTrash({ folder, fileName: "plan.txt", loaders, ...providerFor(cloud) });
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    // A new plan.txt reuses the same provider key.
    cloud.set("reused/plan.txt.v1", "intruder");
    const root = rootFolder();
    assertRestored(loaders, trashService.restoreFile({ item, folder: root, restoredBy: "tester", loaders }));
  });
});

test("cloud: a delete is refused when a provider version cannot be downloaded", async () => {
  const { folder, loaders } = folderWithHistory("refused");
  fs.rmSync(path.join(folder.uploadDir, "plan.txt.v1"));
  await assert.rejects(trashService.hydrateVersionsBeforeTrash({
    folder, fileName: "plan.txt", loaders, ...providerFor(new Map([["refused/plan.txt.v1", null]])),
  }), { code: "TRASH_VERSION_UNAVAILABLE" });
  // Held nowhere at all: there is nothing left to protect.
  await trashService.hydrateVersionsBeforeTrash({ folder, fileName: "plan.txt", loaders, ...providerFor(new Map()) });
});

test("cloud: the delete route fetches versions before moving the file", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  const hydrate = source.indexOf("trashService.hydrateVersionsBeforeTrash(");
  assert.ok(hydrate > 0 && hydrate < source.indexOf("trashService.moveFileToTrash("));
});

test("cloud: a restore in place republishes the current file and its versions", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("republished");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    let published;
    trashService.restoreFile({ item, folder, restoredBy: "tester", loaders,
      remoteNames: new Set(["plan.txt", "plan.txt.v1", "plan.txt.v2"]),
      publish: (_folderId, names) => { published = names.sort(); return { rollback() {} }; } });
    assert.deepEqual(published, ["plan.txt", "plan.txt.v1", "plan.txt.v2"]);
  });
});

test("cloud: a restore never takes the key of a live file that exists only at the provider", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("occupied-remotely");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    // plan.txt.v1 now belongs to a live file, and "plan (restored).txt" was never cached here.
    loaders.state.filePermissions["occupied-remotely/plan.txt.v1"] = { owner: "other" };
    loaders.state.filePermissions["occupied-remotely/plan.txt"] = { owner: "other" };
    const published = [];
    const restored = trashService.restoreFile({ item, folder, restoredBy: "tester", loaders,
      remoteNames: new Set(["plan.txt", "plan.txt.v1", "plan (restored).txt"]),
      publish: (_folderId, names) => { published.push(...names); return { rollback() {} }; } });
    assert.equal(restored.metadata.restoredName, "plan (restored 2).txt");
    for (const name of ["plan.txt", "plan.txt.v1", "plan (restored).txt"]) assert.ok(!published.includes(name), name);
    assert.equal(published.length, 3);
  });
});

test("cloud: an item trashed by an earlier release keeps its name despite its leftover history", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("leftover");
    const item = trashLegacy(folder, loaders);
    loaders.state.fileVersions["leftover/plan.txt"] = item.restoreMetadata.versions;
    const restored = trashService.restoreFile({ item, folder, restoredBy: "tester", loaders,
      remoteNames: new Set(["plan.txt", "plan.txt.v1", "plan.txt.v2"]) });
    assert.equal(restored.metadata.restoredName, "plan.txt");
  });
});

test("a renamed version stays reserved when its file is trashed again", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("renamed-again");
    const first = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    fs.writeFileSync(path.join(folder.uploadDir, "plan.txt.v1"), "live");
    loaders.state.filePermissions["renamed-again/plan.txt.v1"] = { owner: "other" };
    trashService.restoreFile({ item: first, folder, restoredBy: "tester", loaders });
    const renamed = "plan.txt.v1 (restored 1)";
    assert.equal(loaders.state.fileVersions["renamed-again/plan.txt"].versions[0].storedAs, renamed);
    trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    assert.equal(trashService.isVersionName(renamed), true);
    assert.equal(trashService.holdsStoredVersion("renamed-again", renamed), true);
    assert.equal(trashService.isVersionName("notes (restored 1).txt"), false);
    assert.match(fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8"), /!trashService\.isVersionName\(name\)/);
  });
});

test("a failed cleanup after the restore is saved does not fail the restore", (t) => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("busy-cleanup");
    const item = trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    const carried = path.resolve("data", "trash", "file-versions", item.id);
    const remove = fs.rmSync;
    const mocked = t.mock.method(fs, "rmSync", (target, options) => {
      if (target === carried) throw Object.assign(new Error("busy"), { code: "EBUSY" });
      return remove(target, options);
    });
    t.mock.method(console, "error", () => {});
    try {
      assert.equal(trashService.restoreFile({ item, folder, restoredBy: "tester", loaders }).status, "restored");
      assert.equal(fs.existsSync(carried), true);
    } finally { mocked.mock.restore(); }
  });
});

test("version names held by a trashed file are recognised", () => {
  withTrashRegistry([], () => {
    const { folder, loaders } = folderWithHistory("held-names");
    trashService.moveFileToTrash({ folder, fileName: "plan.txt", deletedBy: "tester", loaders });
    assert.equal(trashService.holdsStoredVersion("held-names", "plan.txt.v1"), true);
    for (const [folderId, name] of [["held-names", "plan.txt"], ["held-names", "plan.txt.v9"], ["root", "plan.txt.v1"]]) {
      assert.equal(trashService.holdsStoredVersion(folderId, name), false, `${folderId}/${name}`);
    }
  });
});

// Items in the earlier format have no private copy: the shared key is only
// theirs while nothing else has used it since.
const reusedKeys = {
  "a live file": (loaders, folderId) => { loaders.state.filePermissions[`${folderId}/plan.txt.v1`] = { owner: "other" }; },
  "another live history": (loaders, folderId) => { loaders.state.fileVersions[`${folderId}/notes.txt`] = history("plan.txt.v1"); },
  "a later file that was purged since": (_loaders, folderId) => {
    require("../repositories/trashRepository").saveTrashItem({
      id: require("node:crypto").randomUUID(), itemType: "file", originalFolderId: folderId, originalFileName: "plan.txt",
      trashPath: "files/gone/plan.txt", status: "permanently_deleted", deletedAt: new Date(Date.now() + 1000).toISOString(),
      restoreMetadata: { versions: history("plan.txt.v1", "plan.txt") },
    });
  },
};
for (const [name, reuse] of Object.entries(reusedKeys)) {
  for (const inPlace of [true, false]) {
    test(`earlier format: a version key reused by ${name} is refused${inPlace ? " in place" : ""}`, async () => {
      const folderId = `reuse-${Object.keys(reusedKeys).indexOf(name)}-${inPlace}`;
      await withTrashRegistry([], async () => {
        const { folder, loaders } = folderWithHistory(folderId);
        const item = trashLegacy(folder, loaders);
        fs.writeFileSync(path.join(folder.uploadDir, "plan.txt.v1"), "foreign");
        reuse(loaders, folderId);
        const destination = inPlace ? folder : rootFolder();
        const before = fs.readdirSync(destination.uploadDir).sort();
        assert.throws(() => trashService.restoreFile({ item, folder: destination, restoredBy: "tester", loaders }), { code: "TRASH_VERSION_UNAVAILABLE" });
        assert.equal(item.status, "trashed");
        assert.deepEqual(fs.readdirSync(destination.uploadDir).sort(), before);
        // Neither the disk nor the provider copy may become the item's own.
        const downloads = [];
        await trashService.hydrateTrashedVersions(item, loaders, {
          list: async () => [{ name: "plan.txt.v1" }], download: async (_folderId, stored) => downloads.push(stored),
        });
        trashService.permanentlyDelete({ item: trashService.moveFolderToTrash({ folder, deletedBy: "tester", loaders }), deletedBy: "tester", loaders });
        assert.deepEqual(downloads, []);
        assert.equal(fs.existsSync(path.resolve("data", "trash", "file-versions", item.id, "plan.txt.v1")), false);
      });
    });
  }
}
