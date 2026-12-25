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
const { createCloudStorage } = require("../services/cloudStorage");
const { getLoginSecurityState } = require("../src/services/loginProtection");
const { tightenTrustedDevicePolicy } = require("../sync-client/rootark-sync-v2");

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
  assert.equal(source.match(/trashService\.ownedVersionNames\(item, getTrashLoaders\(\)\)/g)?.length, 2);
});

test("a running sync client adopts later revocations and never restores trust", () => {
  const config = { revokedDeviceIds: ["old"], trustedDevicePublicKeys: { a: "key-a", b: "key-b" } };
  tightenTrustedDevicePolicy(config, {
    revokedDeviceIds: ["a"], trustedDevicePublicKeys: { a: "key-a", c: "key-c" },
  });
  assert.deepEqual([...config.revokedDeviceIds], ["old", "a"]);
  assert.deepEqual({ ...config.trustedDevicePublicKeys }, { a: "key-a" });

  const source = fs.readFileSync(path.join(__dirname, "..", "sync-client", "rootark-sync-v2.js"), "utf8");
  assert.match(source, /tightenTrustedDevicePolicy\(config,\s*normalizeTrustedDevicePolicy\(readPrivateV2Config\(configPath\)\)\);\s*const summary = await engine\.syncOnce\(\)/);
});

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
  assert.deepEqual(trashService.ownedVersionNames(item, loaders), ["ok.v1"]);
});

test("strict version history reads reject corrupt data", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  const body = source.match(/^function loadFileVersions\([\s\S]*?^}/m)[0];
  const load = new Function("shouldUseDatabase", "isStoreMissing", "assertStoreShape", "fs", "FILE_VERSIONS_FILE", "console",
    `${body}; return loadFileVersions;`)(() => false, () => false, (value) => value, { readFileSync: () => "{broken", existsSync: () => true }, "versions.json", { error() {} });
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
