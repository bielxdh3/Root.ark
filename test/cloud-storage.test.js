const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { Readable } = require("stream");
const { createCloudStorage, stableAwsPrincipal } = require("../services/cloudStorage");

function drain(stream) {
  return new Promise((resolve) => {
    stream.once("close", resolve);
    stream.once("error", resolve);
    stream.resume();
  });
}

test("local provider is a no-op and does not create clients", async () => {
  let created = 0;
  const storage = createCloudStorage({ provider: "local", createS3Client: async () => { created += 1; } });
  assert.equal(storage.enabled(), false);
  assert.deepEqual(await storage.list("root"), []);
  assert.equal(created, 0);
});

test("key construction rejects traversal and keeps unicode filenames deterministic", async () => {
  const storage = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "test" }, createS3Client: async () => ({}) });
  assert.equal(storage.key("folder", "olá.txt"), "rootark/uploads/folder/olá.txt");
  assert.equal(storage.key("folder", "", "temp"), "rootark/temp/folder");
  assert.throws(() => storage.key("../folder", "safe.txt"), { code: "invalid_path" });
  assert.throws(() => storage.key("folder", "../safe.txt"), { code: "invalid_path" });
  await assert.rejects(storage.removePrefix("rootark-evil/uploads/root"), { code: "invalid_prefix" });
});

test("S3 uses the expected bucket/key and paginates listings", async () => {
  const calls = [];
  const storage = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async (command) => {
    calls.push(command.input);
    if (command.constructor.name === "ListObjectsV2Command") return calls.filter((call) => call.Prefix).length === 1
      ? { Contents: [{ Key: "rootark/uploads/folder/a.txt", Size: 5, LastModified: new Date("2026-10-01T00:00:00.000Z") }, { Key: "rootark/uploads/folder/nested/hidden.txt", Size: 6 }], NextContinuationToken: "next" }
      : { Contents: [{ Key: "rootark/uploads/folder/b.txt", Size: 7 }] };
    return {};
  } }) });
  assert.deepEqual(await storage.list("folder"), [
    { name: "a.txt", key: "rootark/uploads/folder/a.txt", size: 5, modifiedAt: "2026-10-01T00:00:00.000Z", uploadedAt: "2026-10-01T00:00:00.000Z" },
    { name: "b.txt", key: "rootark/uploads/folder/b.txt", size: 7 },
  ]);
  assert.deepEqual(calls[0], { Bucket: "bucket", Prefix: "rootark/uploads/folder/", ContinuationToken: undefined });
});

test("cloud inventory rejects foreign, malformed, duplicate, and mismatched identities", async () => {
  let contents = [{ Key: "other/uploads/folder/file.txt" }];
  const s3 = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => ({ IsTruncated: false, Contents: contents }) }) });
  await assert.rejects(s3.inventory(), { code: "foreign_prefix" });
  contents = [{ Key: "rootark/uploads/folder/file/extra.txt" }];
  await assert.rejects(s3.inventory(), { code: "invalid_inventory_key" });
  contents = [{ Key: "rootark/uploads/folder/file.txt" }, { Key: "rootark/uploads/folder/file.txt" }];
  await assert.rejects(s3.inventory(), { code: "duplicate_inventory_identity" });

  let driveFiles = [{ id: "drive-1", parents: ["other-parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } }];
  const driveCalls = [];
  const drive = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => ({ files: { list: async (request) => { driveCalls.push(request); return { data: { files: driveFiles } }; } } }) });
  assert.deepEqual(await drive.inventory(), [], "objects from an old Drive parent are outside the active namespace");
  assert.match(driveCalls[0].q, /'parent' in parents/, "the Drive list query is scoped to the configured parent");
  driveFiles = [{ id: "drive-1", appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } }];
  await assert.rejects(drive.inventory(), { code: "invalid_inventory_identity" });
  driveFiles = [{ id: "drive-1", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "wrong", rootArkArea: "uploads" } }];
  await assert.rejects(drive.inventory(), { code: "invalid_inventory_metadata" });
  driveFiles = [{ parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } }];
  await assert.rejects(drive.inventory(), { code: "invalid_inventory_identity" });
});

test("unbounded S3 inventory requires a real boolean IsTruncated on every page", async () => {
  for (const invalid of [undefined, null, "true", 1]) {
    const storage = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket" },
      createS3Client: async () => ({ send: async () => ({
        IsTruncated: invalid, Contents: [{ Key: "rootark/uploads/root/present.txt" }],
      }) }) });
    await assert.rejects(storage.inventory(), { code: "provider_error" });
  }
  const complete = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket" },
    createS3Client: async () => ({ send: async () => ({
      IsTruncated: false, Contents: [{ Key: "rootark/uploads/root/present.txt" }],
    }) }) });
  assert.equal((await complete.inventory()).length, 1);
  let pages = 0;
  const paginated = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket" },
    createS3Client: async () => ({ send: async () => ++pages === 1
      ? { IsTruncated: true, NextContinuationToken: "next", Contents: [{ Key: "rootark/uploads/root/first.txt" }] }
      : { IsTruncated: false, Contents: [{ Key: "rootark/uploads/root/second.txt" }] } }) });
  assert.equal((await paginated.inventory()).length, 2);
  assert.equal(pages, 2);
});

test("Drive inventory filters old parents and prefixes while paginating the configured namespace", async () => {
  const calls = [];
  let page = 0;
  const storage = createCloudStorage({
    provider: "gdrive",
    prefix: "rootark",
    gdrive: { folderId: "current-parent" },
    createGoogleDriveClient: async () => ({ files: { list: async (request) => {
      calls.push(request);
      if (page++ === 0) return { data: { files: [
        { id: "stale-parent", parents: ["old-parent"], appProperties: { rootArkKey: "rootark/uploads/root/stale.txt", rootArkFolderId: "root", rootArkArea: "uploads" } },
        { id: "stale-prefix", parents: ["current-parent"], appProperties: { rootArkKey: "old-prefix/uploads/root/stale.txt", rootArkFolderId: "root", rootArkArea: "uploads" } },
        { id: "current-one", parents: ["current-parent"], appProperties: { rootArkKey: "rootark/uploads/root/one.txt", rootArkFolderId: "root", rootArkArea: "uploads" } },
      ], nextPageToken: "next" } };
      return { data: { files: [
        { id: "current-two", parents: ["current-parent"], appProperties: { rootArkKey: "rootark/temp/root/two.txt", rootArkFolderId: "root", rootArkArea: "temp" } },
      ] } };
    } } }),
  });
  const inventory = await storage.inventory();
  assert.deepEqual(inventory.map((entry) => entry.key), ["rootark/uploads/root/one.txt", "rootark/temp/root/two.txt"]);
  assert.equal(calls.length, 2, "inventory continues through every Drive page");
  assert.ok(calls.every((request) => request.q.includes("'current-parent' in parents")));
  assert.equal(calls[0].pageToken, undefined);
  assert.equal(calls[1].pageToken, "next");
});

test("download cleans up a partial cache file after a provider stream failure", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const target = path.join(root, "cache.txt");
  const stream = new Readable({ read() { this.push("partial"); this.destroy(new Error("stream failure")); } });
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => ({ Body: stream }) }) });
  await assert.rejects(storage.download("root", "cache.txt", target), { code: "provider_error" });
  assert.equal(fs.existsSync(target), false);
  fs.rmSync(root, { recursive: true, force: true });
});

test("bounded ZK cloud GET refuses a junction/symlink cache parent without publishing outside the selected workspace", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-zk-cloud-parent-"));
  const external = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-zk-cloud-external-"));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(external, { recursive: true, force: true });
  });
  const link = path.join(root, "cache");
  try {
    fs.symlinkSync(external, link, process.platform === "win32" ? "junction" : "dir");
  } catch (error) {
    if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) {
      return t.skip("directory symlink/junction unavailable");
    }
    throw error;
  }
  let providerGets = 0;
  const bytes = Buffer.from("ciphertext");
  const cloud = createCloudStorage({
    provider: "s3", s3: { bucket: "disposable" },
    createS3Client: async () => ({ async send() {
      providerGets++;
      return { $metadata: { httpStatusCode: 200 },
        ContentLength: bytes.length, Body: Readable.from([bytes]) };
    } }),
  });
  const destination = path.join(link, "outside.ct");
  await assert.rejects(cloud.download("opaque", "version.ct", destination, "uploads",
    () => true, { maxBytes: bytes.length }), { code: "provider_error" });
  assert.equal(fs.existsSync(path.join(external, "outside.ct")), false,
    "untrusted cache parent redirected a successful signed ciphertext GET outside workspace");
  assert.equal(providerGets, 0, "unsafe cache path must fail before cloud access");
});

test("bounded GET rejects parent replacement before NO_REPLACE and never cleans a foreign staging directory", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-zk-cloud-race-"));
  const external = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-zk-cloud-race-foreign-"));
  t.after(() => {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(external, { recursive: true, force: true });
  });
  const parent = path.join(root, "cache");
  const relocated = path.join(root, "old-cache");
  fs.mkdirSync(parent);
  const payload = Buffer.from("ciphertext");
  const cloud = createCloudStorage({
    provider: "s3", s3: { bucket: "disposable" },
    createS3Client: async () => ({ async send() {
      return { $metadata: { httpStatusCode: 200 }, ContentLength: payload.length,
        Body: Readable.from([payload]) };
    } }),
  });
  let sentinel;
  let swapped = false;
  const target = path.join(parent, "archive.ct");
  await assert.rejects(cloud.download("opaque", "version.ct", target, "uploads", () => {
    const staged = fs.readdirSync(parent).find((name) => name.startsWith(".rootark-cloud-cache-"));
    assert.ok(staged);
    fs.renameSync(parent, relocated);
    const foreignStaging = path.join(external, staged);
    fs.mkdirSync(foreignStaging);
    sentinel = path.join(foreignStaging, "DO-NOT-REMOVE.txt");
    fs.writeFileSync(sentinel, "foreign survivor");
    try {
      fs.symlinkSync(external, parent, process.platform === "win32" ? "junction" : "dir");
    } catch (error) {
      if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) {
        fs.renameSync(relocated, parent);
        return false;
      }
      throw error;
    }
    swapped = true;
    return true;
  }, { maxBytes: payload.length }), { code: "provider_error" });
  if (swapped) {
    assert.equal(fs.readFileSync(sentinel, "utf8"), "foreign survivor",
      "cleanup followed an attacker-swapped parent junction and removed an unrelated file");
    assert.equal(fs.existsSync(path.join(external, "archive.ct")), false);
  }
});

test("Google Drive escapes lookup values and uses a deterministic duplicate", async () => {
  const queries = [];
  const pageTokens = [];
  const key = "rootark/uploads/folder'one/safe.txt";
  const owned = (id) => ({ id, parents: ["parent"], appProperties: { rootArkKey: key, rootArkFolderId: "folder'one", rootArkArea: "uploads" } });
  const drive = { files: {
    list: async ({ q, pageToken }) => {
      queries.push(q);
      pageTokens.push(pageToken);
      return pageToken
        ? { data: { files: [owned("a")] } }
        : { data: { nextPageToken: "page-2", files: [owned("z")] } };
    },
    get: async ({ fileId }) => ({ data: owned(fileId) }),
    delete: async ({ fileId }) => { assert.equal(fileId, "a"); },
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.equal(await storage.remove("folder'one", "safe.txt"), true);
  assert.match(queries[0], /folder\\'one/);
  assert.deepEqual(pageTokens, [undefined, "page-2"]);
});

test("Google Drive keeps backslash and apostrophe inside exact list and inventory query literals", async () => {
  // Decode Drive's single-quoted q literals: both backslash and apostrophe are
  // escaped with a backslash. An unescaped backslash can consume the escape on
  // an apostrophe and turn following user text into a query clause.
  const literals = (query) => {
    const result = [];
    let current = null;
    for (let i = 0; i < query.length; i += 1) {
      const char = query[i];
      if (current === null) {
        if (char === "'") current = "";
      } else if (char === "\\") {
        assert.ok(i + 1 < query.length, "Drive query cannot end inside an escape");
        current += query[++i];
      } else if (char === "'") {
        result.push(current);
        current = null;
      } else {
        current += char;
      }
    }
    assert.equal(current, null, "Drive query must not have an unterminated string");
    return result;
  };
  const folderId = "folder\\' or name='foreign";
  const area = "uploads\\' or trashed=true or name='foreign";
  const parent = "parent\\' or name='foreign";
  const filename = "safe.txt";
  const calls = [];
  const storage = createCloudStorage({
    provider: "gdrive", gdrive: { folderId: parent },
    createGoogleDriveClient: async () => ({ files: {
      list: async ({ q }) => {
        calls.push(q);
        return { data: { files: calls.length === 1 ? [{
          id: "owned", parents: [parent], appProperties: {
            rootArkKey: storage.key(folderId, filename, area),
            rootArkFolderId: folderId, rootArkArea: area,
          },
        }] : [] } };
      },
    } }),
  });
  assert.deepEqual((await storage.list(folderId, area)).map((file) => file.id), ["owned"]);
  assert.deepEqual(await storage.inventory(), []);
  assert.equal(calls.length, 2);
  assert.deepEqual(literals(calls[0]), ["rootArkFolderId", folderId, "rootArkArea", area]);
  assert.deepEqual(literals(calls[1]), [parent, "rootArkKey"]);
});

test("provider selection and configuration failures have stable categories", async (t) => {
  const unsupported = createCloudStorage({ provider: "ftp" });
  await assert.rejects(unsupported.list("root"), { code: "unsupported_provider" });
  const s3 = createCloudStorage({ provider: "s3", createS3Client: async () => ({}) });
  await assert.rejects(s3.list("root"), { code: "configuration" });
  const drive = createCloudStorage({ provider: "gdrive", createGoogleDriveClient: async () => ({ files: { list: async () => ({ data: { files: [] } }) } }) });
  // The caller's repository tree may be mounted through an untrusted /mnt
  // ancestor on Linux. Exercise provider configuration after selecting an
  // independently private source, not by bypassing the source-path fence.
  const privateRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-config-"));
  t.after(() => fs.rmSync(privateRoot, { recursive: true, force: true }));
  if (process.platform !== "win32") fs.chmodSync(privateRoot, 0o700);
  const privateSource = path.join(privateRoot, "source.txt");
  fs.writeFileSync(privateSource, "provider-config-only", { flag: "wx", mode: 0o600 });
  await assert.rejects(drive.upload(privateSource, "root", "file.txt"), { code: "configuration" });
});

test("key containment normalizes separators and rejects empty or absolute segments", () => {
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({}) });
  assert.equal(storage.key("folder\\child", "file.txt"), "rootark/uploads/folder/child/file.txt");
  assert.equal(storage.key("", "file.txt"), "rootark/uploads/root/file.txt");
  assert.throws(() => storage.key("/absolute", "file.txt"), { code: "invalid_path" });
  assert.throws(() => storage.key("folder", "" , ""), { code: "invalid_path" });
  assert.throws(() => storage.key("folder", "/absolute.txt"), { code: "invalid_path" });
});

test("S3 upload and delete send stable provider-neutral keys", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  fs.writeFileSync(source, "bytes");
  const calls = [];
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async (command) => { calls.push(command); if (command.input.Body) await drain(command.input.Body); return {}; } }) });
  assert.deepEqual(await storage.upload(source, "folder", "file.txt"), { provider: "s3", key: "rootark/uploads/folder/file.txt" });
  assert.equal(await storage.remove("folder", "file.txt"), true);
  assert.equal(calls[0].input.Bucket, "bucket");
  assert.equal(calls[1].input.Key, "rootark/uploads/folder/file.txt");
  fs.rmSync(root, { recursive: true, force: true });
});

test("S3 prefix deletion paginates, ignores empty pages, and rejects partial batches", async () => {
  let page = 0;
  const calls = [];
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async (command) => {
    calls.push(command.constructor.name);
    if (command.constructor.name === "ListObjectsV2Command") return page++ === 0 ? { Contents: [], NextContinuationToken: "next" } : { Contents: [{ Key: "rootark/uploads/folder/a" }] };
    return {};
  } }) });
  assert.equal(await storage.removePrefix("rootark/uploads/folder"), true);
  assert.deepEqual(calls, ["ListObjectsV2Command", "ListObjectsV2Command", "DeleteObjectsCommand"]);
  const partial = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async (command) => command.constructor.name === "ListObjectsV2Command" ? { Contents: [{ Key: "rootark/uploads/folder/a" }] } : { Errors: [{ Key: "rootark/uploads/folder/a" }] } }) });
  await assert.rejects(partial.removePrefix("rootark/uploads/folder"), { code: "partial_delete" });
});

test("S3 download preserves existing cache and downloads new bytes", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const cached = path.join(root, "cached.txt");
  fs.writeFileSync(cached, "existing");
  let calls = 0;
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => { calls += 1; return { Body: Readable.from("fresh") }; } }) });
  assert.equal(await storage.download("root", "cached.txt", cached), false);
  assert.equal(fs.readFileSync(cached, "utf8"), "existing");
  const target = path.join(root, "new.txt");
  assert.equal(await storage.download("root", "new.txt", target), true);
  assert.equal(fs.readFileSync(target, "utf8"), "fresh");
  assert.equal(calls, 1);
  fs.rmSync(root, { recursive: true, force: true });
});

test("Google Drive creates, updates, lists pages, and deletes missing or existing keys", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  fs.writeFileSync(source, "bytes");
  let mode = "absent";
  const calls = [];
  const existing = { id: "existing", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/root/file.txt", rootArkFolderId: "root", rootArkArea: "uploads" } };
  const drive = { files: {
    list: async (request) => { calls.push(request); return { data: { files: mode === "update" ? [existing] : [] } }; },
    get: async ({ fileId }) => ({ data: { ...existing, id: fileId } }),
    create: async (request) => { calls.push(request); await drain(request.media.body); return { data: { id: "created" } }; },
    update: async (request) => { calls.push(request); await drain(request.media.body); },
    delete: async (request) => { calls.push(request); },
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.equal((await storage.upload(source, "root", "file.txt")).id, "created");
  mode = "update";
  assert.equal((await storage.upload(source, "root", "file.txt")).id, "existing");
  mode = "absent";
  assert.equal(await storage.remove("root", "missing.txt"), false);
  mode = "update";
  assert.equal(await storage.remove("root", "file.txt"), true);
  assert.ok(calls.some((call) => call.requestBody?.parents?.[0] === "parent"));
  assert.ok(calls.some((call) => call.fileId === "existing"));
  fs.rmSync(root, { recursive: true, force: true });
});

test("Google Drive resolves an existing file ID or reserves a generated ID for restore retries", async () => {
  let existing = true;
  const drive = { files: {
    list: async () => ({ data: { files: existing ? [{ id: "existing", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } }] : [] } }),
    get: async () => ({ data: { id: "existing", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } } }),
    generateIds: async () => ({ data: { ids: ["reserved"] } }),
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.equal(await storage.resolveUploadId("folder", "file.txt"), "existing");
  existing = false;
  assert.equal(await storage.resolveUploadId("folder", "file.txt"), "reserved");
});

test("Google Drive updates only the pinned ID after verifying its key and parent", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  fs.writeFileSync(source, "bytes");
  const updates = [];
  const drive = { files: {
    get: async () => ({ data: { id: "pinned", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/folder/file.txt", rootArkFolderId: "folder", rootArkArea: "uploads" } } }),
    update: async (request) => { updates.push(request); await drain(request.media.body); return { data: { id: request.fileId } }; },
    create: async () => assert.fail("must not create a second Drive file"),
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.deepEqual(await storage.upload(source, "folder", "file.txt", "uploads", { providerFileId: "pinned" }), { provider: "gdrive", key: "rootark/uploads/folder/file.txt", id: "pinned" });
  assert.equal(updates.length, 1);
  assert.equal(updates[0].fileId, "pinned");
  assert.equal("parents" in updates[0].requestBody, false);
  fs.rmSync(root, { recursive: true, force: true });
});

test("Google Drive creates a missing pinned ID and safely recovers a 409 create race", async (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  fs.writeFileSync(source, "bytes");
  const key = "rootark/uploads/folder/file.txt";
  const owned = { id: "pinned", parents: ["parent"], appProperties: { rootArkKey: key, rootArkFolderId: "folder", rootArkArea: "uploads" } };
  await t.test("404 creates the exact pinned ID", async () => {
    const calls = [];
    const drive = { files: {
      get: async (request) => { calls.push(["get", request.fileId]); throw Object.assign(new Error("missing"), { code: 404 }); },
      create: async (request) => { calls.push(["create", request.requestBody.id]); await drain(request.media.body); return { data: { id: request.requestBody.id } }; },
    } };
    const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
    const result = await storage.upload(source, "folder", "file.txt", "uploads", { providerFileId: "pinned" });
    assert.equal(result.id, "pinned");
    assert.deepEqual(calls, [["get", "pinned"], ["create", "pinned"]]);
  });
  await t.test("409 re-reads, verifies ownership, and updates the same ID", async () => {
    let gets = 0;
    const updates = [];
    const drive = { files: {
      get: async (request) => { assert.equal(request.fileId, "pinned"); gets += 1; if (gets === 1) throw Object.assign(new Error("missing"), { code: 404 }); return { data: owned }; },
      create: async (request) => { await drain(request.media.body); throw Object.assign(new Error("already exists"), { code: 409 }); },
      update: async (request) => { updates.push(request.fileId); await drain(request.media.body); return { data: { id: request.fileId } }; },
    } };
    const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
    const result = await storage.upload(source, "folder", "file.txt", "uploads", { providerFileId: "pinned" });
    assert.equal(result.id, "pinned");
    assert.equal(gets, 2);
    assert.deepEqual(updates, ["pinned"]);
  });
  fs.rmSync(root, { recursive: true, force: true });
});

test("Google Drive refuses to update a pinned ID owned by another key or parent", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  fs.writeFileSync(source, "bytes");
  let updates = 0;
  let gets = 0;
  const drive = { files: {
    get: async () => { gets += 1; return { data: { id: "pinned", parents: ["other-parent"], appProperties: { rootArkKey: "rootark/uploads/other/file.txt", rootArkFolderId: "other", rootArkArea: "uploads" } } }; },
    update: async () => { updates += 1; },
    create: async () => assert.fail("must not create when pinned ID is owned by another object"),
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  await assert.rejects(storage.upload(source, "folder", "file.txt", "uploads", { providerFileId: "pinned" }), { code: "provider_error" });
  assert.equal(gets, 1);
  assert.equal(updates, 0);
  fs.rmSync(root, { recursive: true, force: true });
});

test("Google Drive lists and deletes every paginated prefix entry", async () => {
  let page = 0;
  const deleted = [];
  const ownedById = {
    a: { id: "a", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/root/a", rootArkFolderId: "root", rootArkArea: "uploads" } },
    b: { id: "b", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/root/b", rootArkFolderId: "root", rootArkArea: "uploads" } },
  };
  const drive = { files: { list: async ({ fields }) => {
    if (fields.includes("appProperties")) {
      const files = page++ === 0
        ? [
          { id: "a", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/root/a", rootArkFolderId: "root", rootArkArea: "uploads" }, size: "4", createdTime: "2026-10-01T00:00:00.000Z" },
          { id: "foreign-parent", parents: ["elsewhere"], appProperties: { rootArkKey: "rootark/uploads/root/foreign-parent", rootArkFolderId: "root", rootArkArea: "uploads" } },
          { id: "wrong-key", parents: ["parent"], appProperties: { rootArkKey: "outside/uploads/root/wrong-key", rootArkFolderId: "root", rootArkArea: "uploads" } },
        ]
        : [{ id: "b", parents: ["parent"], appProperties: { rootArkKey: "rootark/uploads/root/b", rootArkFolderId: "root", rootArkArea: "uploads" } }];
      return { data: { files, nextPageToken: page === 1 ? "next" : undefined } };
    }
    return { data: { files: [{ id: "a" }, { id: "b" }], nextPageToken: page++ ? undefined : "next" } };
  }, get: async ({ fileId }) => ({ data: ownedById[fileId] }), delete: async ({ fileId }) => deleted.push(fileId) } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.deepEqual(await storage.list("root"), [
    { name: "a", id: "a", key: "rootark/uploads/root/a", size: 4, uploadedAt: "2026-10-01T00:00:00.000Z" },
    { name: "b", id: "b", key: "rootark/uploads/root/b" },
  ]);
  page = 0;
  assert.equal(await storage.removePrefix("rootark/uploads/root"), true);
  assert.deepEqual(deleted, ["a", "b"]);
});

test("Google Drive will not read, replace, or delete an object outside its configured parent", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const source = path.join(root, "source.txt");
  const target = path.join(root, "foreign.txt");
  fs.writeFileSync(source, "replacement bytes");
  const foreign = {
    id: "foreign-parent-object",
    parents: ["elsewhere"],
    appProperties: {
      rootArkKey: "rootark/uploads/root/foreign.txt",
      rootArkFolderId: "root",
      rootArkArea: "uploads",
    },
  };
  const calls = [];
  const drive = { files: {
    list: async () => ({ data: { files: [foreign] } }),
    get: async ({ alt }) => {
      calls.push(alt === "media" ? "download" : "metadata");
      return alt === "media" ? { data: Readable.from("foreign bytes") } : { data: foreign };
    },
    update: async () => calls.push("update"),
    delete: async () => calls.push("delete"),
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "configured-parent" }, createGoogleDriveClient: async () => drive });
  try {
    await assert.rejects(storage.download("root", "foreign.txt", target), { code: "provider_error" });
    await assert.rejects(storage.upload(source, "root", "foreign.txt"), { code: "provider_error" });
    await assert.rejects(storage.remove("root", "foreign.txt"), { code: "provider_error" });
    assert.deepEqual(calls, []);
    assert.equal(fs.existsSync(target), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test("Google Drive prefix deletion preserves objects with a foreign key or parent", async () => {
  const deleted = [];
  const drive = { files: {
    list: async () => ({ data: { files: [
      {
        id: "foreign-key",
        parents: ["configured-parent"],
        appProperties: {
          rootArkKey: "elsewhere/uploads/root/foreign-key",
          rootArkFolderId: "root",
          rootArkArea: "uploads",
        },
      },
      {
        id: "foreign-parent",
        parents: ["elsewhere"],
        appProperties: {
          rootArkKey: "rootark/uploads/root/foreign-parent",
          rootArkFolderId: "root",
          rootArkArea: "uploads",
        },
      },
    ] } }),
    delete: async ({ fileId }) => deleted.push(fileId),
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "configured-parent" }, createGoogleDriveClient: async () => drive });
  assert.equal(await storage.removePrefix("rootark/uploads/root"), true);
  assert.deepEqual(deleted, []);
});

test("configuration errors avoid client creation and provider errors do not disclose credentials", async () => {
  let created = 0;
  const missingBucket = createCloudStorage({ provider: "s3", createS3Client: async () => { created += 1; return {}; } });
  await assert.rejects(missingBucket.remove("root", "file.txt"), { code: "configuration" });
  assert.equal(created, 0);
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => { throw new Error("credential=private-value"); } }) });
  await assert.rejects(storage.remove("root", "file.txt"), (error) => error.code === "provider_error" && !error.message.includes("private-value"));
});

test("object operations reject empty filenames while prefix keys remain available", async () => {
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => ({}) }) });
  assert.equal(storage.key("root", ""), "rootark/uploads/root");
  await assert.rejects(storage.remove("root", ""), { code: "invalid_path" });
});

test("Google Drive download succeeds, misses cleanly, and removes partial files", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-cloud-"));
  const target = path.join(root, "file.txt");
  let mode = "success";
  let currentFile = null;
  const drive = { files: {
    list: async ({ q }) => {
      if (mode === "missing") return { data: { files: [] } };
      const cloudKey = q.match(/value='((?:\\'|[^'])*)'/)?.[1].replace(/\\'/g, "'");
      currentFile = { id: "file", parents: ["parent"], appProperties: { rootArkKey: cloudKey, rootArkFolderId: "root", rootArkArea: "uploads" } };
      return { data: { files: [currentFile] } };
    },
    get: async ({ alt }) => alt
      ? { data: mode === "failure" ? new Readable({ read() { this.push("partial"); this.destroy(new Error("failure")); } }) : Readable.from("content") }
      : { data: currentFile },
  } };
  const storage = createCloudStorage({ provider: "gdrive", gdrive: { folderId: "parent" }, createGoogleDriveClient: async () => drive });
  assert.equal(await storage.download("root", "file.txt", target), true);
  assert.equal(fs.readFileSync(target, "utf8"), "content");
  fs.rmSync(target);
  mode = "missing";
  assert.equal(await storage.download("root", "missing.txt", target), false);
  mode = "failure";
  await assert.rejects(storage.download("root", "broken.txt", target), { code: "provider_error" });
  assert.equal(fs.existsSync(target), false);
  fs.rmSync(root, { recursive: true, force: true });
});

test("status exposes provider-neutral configuration without credentials", () => {
  const storage = createCloudStorage({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket", region: "eu" } });
  assert.deepEqual(storage.status(), { provider: "s3", enabled: true, prefix: "rootark", s3: { bucketConfigured: true, region: "eu", endpointConfigured: false }, gdrive: { folderConfigured: false, credentialsConfigured: false } });
});

test("inventory context changes with provider namespace configuration", async () => {
  const create = (options) => createCloudStorage({ ...options, resolvePrincipalIdentity: async () => "fixture-principal" });
  const base = create({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket-a", region: "eu" } });
  const bucketChanged = create({ provider: "s3", prefix: "rootark", s3: { bucket: "bucket-b", region: "eu" } });
  const prefixChanged = create({ provider: "s3", prefix: "other", s3: { bucket: "bucket-a", region: "eu" } });
  const rootChanged = create({ provider: "s3", prefix: "rootark", rootFolderId: "different-root", s3: { bucket: "bucket-a", region: "eu" } });
  const providerChanged = create({ provider: "gdrive", prefix: "rootark", gdrive: { folderId: "folder-a", credentials: "fixture-private-credential" } });
  const gdriveRootChanged = create({ provider: "gdrive", prefix: "rootark", rootFolderId: "different-root", gdrive: { folderId: "folder-a", credentials: "fixture-private-credential" } });
  for (const provider of [base, bucketChanged, prefixChanged, rootChanged, providerChanged, gdriveRootChanged]) await provider.resolveInventoryContext();
  const contexts = [base, bucketChanged, prefixChanged, rootChanged, providerChanged, gdriveRootChanged].map((provider) => provider.inventoryContext());
  assert.match(contexts[0], /^[a-f0-9]{64}$/);
  assert.equal(new Set(contexts).size, 6);
});

test("provider inventory context binds to stable authenticated principal and fails closed if unresolved", async () => {
  const s3Context = async (arn, account = "111111111111") => {
    const storage = createCloudStorage({
      provider: "s3",
      s3: { bucket: "bucket", region: "eu" },
      createS3Client: async () => ({ config: { credentials: async () => ({ accessKeyId: "fixture" }) } }),
      createStsClient: async () => ({ send: async (command) => {
        assert.equal(command.constructor.name, "GetCallerIdentityCommand");
        return { Account: account, Arn: arn };
      }, destroy() {} }),
    });
    return storage.resolveInventoryContext();
  };
  const driveContext = async (principal, credentials) => {
    const storage = createCloudStorage({
      provider: "gdrive",
      gdrive: { folderId: "folder", credentials },
      createGoogleDriveClient: async () => ({ about: { get: async () => ({ data: { user: { permissionId: principal } } }) } }),
    });
    return storage.resolveInventoryContext();
  };
  assert.equal(stableAwsPrincipal("arn:aws:sts::111111111111:assumed-role/reader/session-a"), stableAwsPrincipal("arn:aws:sts::111111111111:assumed-role/reader/session-b"));
  assert.equal(await s3Context("arn:aws:sts::111111111111:assumed-role/reader/session-a"), await s3Context("arn:aws:sts::111111111111:assumed-role/reader/session-b"),
    "rotating sessions for the same assumed role retain the stable AWS principal context");
  assert.notEqual(await s3Context("arn:aws:iam::111111111111:role/reader"), await s3Context("arn:aws:iam::222222222222:role/reader", "222222222222"));
  assert.notEqual(await driveContext("gdrive-principal-a", "rotated-key-a"), await driveContext("gdrive-principal-b", "rotated-key-b"));
  assert.equal(await driveContext("gdrive-principal-a", "credential-format-one"), await driveContext("gdrive-principal-a", "credential-format-two"),
    "credential formatting and key rotation do not invalidate a stable principal context");
  const unavailable = createCloudStorage({
    provider: "s3",
    createS3Client: async () => ({ config: { credentials: async () => ({ accessKeyId: "fixture" }) } }),
    createStsClient: async () => ({ send: async () => { throw new Error("no identity"); }, destroy() {} }),
  });
  await assert.rejects(unavailable.resolveInventoryContext(), /provider identity could not be resolved/i);
  const unavailableDrive = createCloudStorage({
    provider: "gdrive",
    createGoogleDriveClient: async () => ({ about: { get: async () => ({ data: { user: { emailAddress: "renamable@example.test" } } }) } }),
  });
  await assert.rejects(unavailableDrive.resolveInventoryContext(), /provider identity could not be resolved/i);
});

test("inventory context revalidates a changing principal on the same provider instance", async () => {
  let principal = "gdrive-principal-a";
  const storage = createCloudStorage({
    provider: "gdrive",
    gdrive: { folderId: "folder" },
    resolvePrincipalIdentity: async () => principal,
  });
  const first = await storage.resolveInventoryContext();
  principal = "gdrive-principal-b";
  const second = await storage.resolveInventoryContext();
  assert.notEqual(first, second, "same-instance identity refresh updates the context");
  assert.equal(storage.inventoryContext(), second);

  principal = "";
  await assert.rejects(storage.resolveInventoryContext(), /provider identity could not be resolved/i);
  assert.throws(() => storage.inventoryContext(), /identity has not been resolved/i,
    "a failed refresh must not leave the prior principal trusted");

  let arn = "arn:aws:sts::111111111111:assumed-role/reader/session-a";
  const s3 = createCloudStorage({
    provider: "s3",
    s3: { bucket: "fixture-bucket", region: "eu" },
    createS3Client: async () => ({ config: { credentials: async () => ({ accessKeyId: "fixture" }) } }),
    createStsClient: async () => ({
      send: async () => ({ Account: "111111111111", Arn: arn }),
      destroy() {},
    }),
  });
  const roleSessionA = await s3.resolveInventoryContext();
  arn = "arn:aws:sts::111111111111:assumed-role/reader/session-b";
  const roleSessionB = await s3.resolveInventoryContext();
  assert.equal(roleSessionA, roleSessionB, "same-role assumed-session rotation preserves the context on one adapter");
  arn = "arn:aws:sts::111111111111:assumed-role/writer/session-c";
  assert.notEqual(await s3.resolveInventoryContext(), roleSessionB, "a role change updates the context on one adapter");
});

test("custom S3 endpoints require an explicit stable principal identifier", async () => {
  const create = (principalId) => createCloudStorage({
    provider: "s3",
    s3: { endpoint: "http://127.0.0.1:9000", bucket: "bucket", principalId },
    createS3Client: async () => ({ config: { credentials: async () => ({ accessKeyId: "rotatable-secret-id" }) } }),
  });
  const firstKey = create("tenant-account-1");
  const rotatedKey = create("tenant-account-1");
  const differentPrincipal = create("tenant-account-2");
  await Promise.all([firstKey, rotatedKey, differentPrincipal].map((provider) => provider.resolveInventoryContext()));
  assert.equal(firstKey.inventoryContext(), rotatedKey.inventoryContext(), "credential rotation does not change an explicitly stable principal");
  assert.notEqual(firstKey.inventoryContext(), differentPrincipal.inventoryContext());
  await assert.rejects(create("").resolveInventoryContext(), /provider identity could not be resolved/i);
});

test("root-folder keys use the uploads area", () => {
  const storage = createCloudStorage({ provider: "s3" });
  assert.equal(storage.key(), "rootark/uploads/root");
});

test("temporary keys preserve the requested area", () => {
  const storage = createCloudStorage({ provider: "s3" });
  assert.equal(storage.key("folder", "item.bin", "temp"), "rootark/temp/folder/item.bin");
});

test("Windows separators normalize inside folder identifiers", () => {
  const storage = createCloudStorage({ provider: "s3" });
  assert.equal(storage.key("folder\\nested", "item.bin"), "rootark/uploads/folder/nested/item.bin");
});

test("empty cloud prefixes fail before a client is created", async () => {
  let created = 0;
  const storage = createCloudStorage({ provider: "s3", createS3Client: async () => { created += 1; return { send: async () => ({}) }; } });
  await assert.rejects(storage.removePrefix(""), { code: "invalid_prefix" });
  assert.equal(created, 0);
});

test("filename separators are rejected for object operations", async () => {
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => ({ send: async () => ({}) }) });
  await assert.rejects(storage.remove("folder", "nested\\item.bin"), { code: "invalid_path" });
});

test("upload of a missing local file under a trusted private parent is a no-op", async (t) => {
  let created = 0;
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => { created += 1; return { send: async () => ({}) }; } });
  const privateParent = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-missing-private-"));
  t.after(() => fs.rmSync(privateParent, { recursive: true, force: true }));
  if (process.platform !== "win32") fs.chmodSync(privateParent, 0o700);
  assert.equal(await storage.upload(path.join(privateParent, "absent.bin"), "root", "item.bin"), null);
  assert.equal(created, 0);
});

test("missing upload path cannot bypass untrusted POSIX source-parent validation", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX sticky public TEMP trust boundary");
  let created = 0;
  const storage = createCloudStorage({ provider: "s3", s3: { bucket: "bucket" }, createS3Client: async () => { created += 1; return { send: async () => ({}) }; } });
  await assert.rejects(
    storage.upload(path.join(os.tmpdir(), "rootark-missing-file"), "root", "item.bin"),
    { code: "invalid_path" });
  assert.equal(created, 0);
});

test("S3 configuration errors are stable before client creation", async () => {
  const storage = createCloudStorage({ provider: "s3", createS3Client: async () => ({}) });
  await assert.rejects(storage.remove("root", "item.bin"), { code: "configuration" });
});

test("Google Drive configuration errors are stable before client creation", async () => {
  const storage = createCloudStorage({ provider: "gdrive", createGoogleDriveClient: async () => ({}) });
  await assert.rejects(storage.list("root"), { code: "provider_error" });
});
