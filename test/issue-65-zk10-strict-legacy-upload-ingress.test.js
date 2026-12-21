"use strict";

// Real HTTP RED/GREEN: a JWT and any caller-owned signature fields cannot
// authorize legacy plaintext ingress while the external ZK10 proof is absent.
const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const SENTINEL = "ZK10_LEGACY_INGRESS_DISPOSABLE_BYTES";
const ACTIVE_REQUEST_LEASES = "data/.rootark-active-requests";

function request(port, route, method = "GET", headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: route, method,
      headers, signal: AbortSignal.timeout(15000) }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.once("error", reject);
      res.once("end", () => resolve({ status: res.statusCode, headers: res.headers,
        body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.once("error", reject);
    req.end(body);
  });
}

function multipart(parts) {
  const boundary = `----zk10-${crypto.randomBytes(12).toString("hex")}`;
  const chunks = [];
  for (const part of parts) {
    const header = part.fileName === undefined
      ? `--${boundary}\r\nContent-Disposition: form-data; name="${part.field}"\r\n\r\n`
      : `--${boundary}\r\nContent-Disposition: form-data; name="${part.field}"; filename="${part.fileName}"\r\nContent-Type: application/octet-stream\r\n\r\n`;
    chunks.push(Buffer.from(header), Buffer.from(part.value), Buffer.from("\r\n"));
  }
  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return { body: Buffer.concat(chunks), contentType: `multipart/form-data; boundary=${boundary}` };
}

async function freePort() {
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", resolve);
  });
  const port = probe.address().port;
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

async function fixture(t, strict) {
  const base = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();
  const dir = fs.mkdtempSync(path.join(base, "zk10-ingress-http-"));
  const data = path.join(dir, "data");
  fs.mkdirSync(data);
  fs.symlinkSync(path.join(ROOT, "public"), path.join(dir, "public"), "junction");
  const password = crypto.randomBytes(20).toString("base64url");
  fs.writeFileSync(path.join(data, "users.local.json"), JSON.stringify([
    { username: "alice", password: bcrypt.hashSync(password, 4), role: "user",
      permissions: { upload: true, listFiles: true }, sessionVersion: 0 },
  ]));
  fs.writeFileSync(path.join(data, "folders.json"), JSON.stringify([
    { id: "root", name: "Root", createdBy: "sistema", isRoot: true },
  ]));
  const port = await freePort();
  const env = { ...process.env, PORT: String(port), NODE_ENV: "test", DB_ENABLED: "false",
    DB_WRITE_LEGACY_JSON: "true", CLOUD_STORAGE_PROVIDER: "local",
    WEBDAV_ENABLED: "false", UPLOAD_SCAN_ENABLED: "false", BACKUP_ENABLED: "false",
    BACKUP_AUTO_ENABLED: "false", ROOTARK_ZK10_SYNC_CUTOVER_STRICT: strict ? "true" : "off",
    CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_BYTES: String(64 * 1024 * 1024),
    CHUNK_UPLOAD_QUOTA_SYSTEM_BYTES: String(128 * 1024 * 1024),
    CHUNK_UPLOAD_QUOTA_PER_ACCOUNT_ENTRIES: "5000",
    CHUNK_UPLOAD_QUOTA_SYSTEM_ENTRIES: "10000",
    CHUNK_UPLOAD_STORAGE_TOPOLOGY: "single-host-local-volume",
    UPLOAD_CHUNK_IP_RATE_LIMIT_MAX: "6",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url") };
  delete env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS;
  delete env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
  delete env.TRUSTED_PROXIES;
  const child = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    cwd: dir, env, stdio: ["ignore", "pipe", "pipe"], windowsHide: true,
  });
  let diagnostic = "";
  for (const stream of [child.stdout, child.stderr])
    stream.on("data", (chunk) => { diagnostic = (diagnostic + chunk.toString()).slice(-2000); });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const stopped = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await stopped;
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  let ready = false;
  for (let n = 0; n < 220 && child.exitCode === null; n++) {
    try { ready = (await request(port, "/login.html")).status === 200; } catch {}
    if (ready) break;
    await new Promise((resolve) => setTimeout(resolve, 75));
  }
  assert.ok(ready, "isolated server startup failed: " + diagnostic);
  const loginBody = JSON.stringify({ username: "alice", password });
  const login = await request(port, "/auth/login", "POST", {
    "content-type": "application/json", "content-length": Buffer.byteLength(loginBody),
  }, loginBody);
  assert.equal(login.status, 200, login.body);
  const cookies = login.headers["set-cookie"].map((c) => c.split(";", 1)[0]);
  const csrfCookie = cookies.find((c) => c.startsWith("rootark_csrf="));
  assert.ok(csrfCookie);
  const headers = { cookie: cookies.join("; "),
    origin: `http://127.0.0.1:${port}`, "x-csrf-token": csrfCookie.split("=", 2)[1] };
  return { dir, port, headers };
}

function storedSnapshot(dir, onMissingFileEntry) {
  const result = {};
  const directory = (folder) => {
    const stat = fs.lstatSync(folder, { bigint: true });
    assert.ok(stat.isDirectory() && !stat.isSymbolicLink(),
      `Unsafe snapshot directory: ${path.relative(dir, folder) || "."}`);
    return stat;
  };
  // Only the original disposable root is trusted. All subsequently visited
  // directories must retain their non-reparse identity at each scan/read stage.
  // This detects stable junctions and many swaps, but Node's Windows openSync
  // cannot pin an entire parent chain against an adversarial concurrent rename.
  const fixtureRoot = { folder: dir, stat: directory(dir) };
  const assertAncestry = (ancestors) => {
    for (const { folder, stat } of ancestors) {
      const now = directory(folder);
      assert.ok(now.dev === stat.dev && now.ino === stat.ino,
        `Snapshot directory identity changed: ${path.relative(dir, folder) || "."}`);
    }
  };
  for (const area of ["uploads", "temp", "data"]) {
    const root = path.join(dir, area);
    assertAncestry([fixtureRoot]);
    let rootStat;
    try { rootStat = directory(root); }
    catch (error) { if (error.code === "ENOENT") continue; throw error; }
    const walk = (folder, ancestors) => {
      assertAncestry(ancestors);
      const entries = fs.readdirSync(folder, { withFileTypes: true })
        .sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
      for (const entry of entries) {
        assertAncestry(ancestors);
        const name = entry.name;
        const absolute = path.join(folder, name);
        const relative = path.relative(dir, absolute).replaceAll("\\", "/");
        if (entry.isDirectory() && !entry.isSymbolicLink()) {
          const before = fs.lstatSync(absolute, { bigint: true });
          assert.ok(before.isDirectory() && !before.isSymbolicLink(),
            `Snapshot directory changed: ${relative}`);
          result[relative] = "DIR";
          // Server maintenance timers take short-lived random restore leases
          // here. HTTP leases are drained separately; their transient entries
          // are coordination state, not upload, pending, version or cloud records.
          if (relative === ACTIVE_REQUEST_LEASES) continue;
          walk(absolute, [...ancestors, { folder: absolute, stat: before }]);
          assertAncestry(ancestors);
          continue;
        }
        // The snapshot is a security regression assertion, not permission to
        // follow a server-created link outside the isolated test directory.
        // Hash the verified file descriptor, never re-open the checked path.
        assert.ok(entry.isFile() && !entry.isSymbolicLink(),
          `Unexpected nonregular snapshot entry: ${relative}`);
        assertAncestry(ancestors);
        // Open first, then inspect both the path and the same descriptor
        // before reading any bytes. A stat(path) followed by open(path) can
        // otherwise race even in a single-use disposable regression fixture.
        let fd;
        try {
          fd = fs.openSync(absolute,
            fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
        } catch (error) {
          if (error?.code === "ENOENT") {
            error.snapshotFileEntryMissing = true;
            onMissingFileEntry?.(relative);
          }
          throw error;
        }
        try {
          const opened = fs.fstatSync(fd, { bigint: true });
          const before = fs.lstatSync(absolute, { bigint: true });
          assert.ok(before.isFile() && !before.isSymbolicLink() && before.nlink === 1n,
            `Unexpected nonregular snapshot entry: ${relative}`);
          assert.ok(opened.isFile() && opened.nlink === 1n
            && opened.dev === before.dev && opened.ino === before.ino,
          `Snapshot file identity changed: ${relative}`);
          assertAncestry(ancestors);
          result[relative] = crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
          const after = fs.lstatSync(absolute, { bigint: true });
          assert.ok(after.isFile() && !after.isSymbolicLink()
            && after.dev === before.dev && after.ino === before.ino,
          `Snapshot pathname identity changed: ${relative}`);
          assertAncestry(ancestors);
        } finally { fs.closeSync(fd); }
      }
      assertAncestry(ancestors);
    };
    walk(root, [fixtureRoot, { folder: root, stat: rootStat }]);
  }
  assertAncestry([fixtureRoot]);
  return result;
}

test("strict ingress snapshots ignore transient maintenance leases but keep data records", (t) => {
  const base = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();
  const scratch = fs.mkdtempSync(path.join(base, "zk10-snapshot-lease-"));
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const leases = path.join(scratch, ...ACTIVE_REQUEST_LEASES.split("/"));
  fs.mkdirSync(leases, { recursive: true });
  fs.writeFileSync(path.join(scratch, "data", "folders.json"), "[]");
  fs.writeFileSync(path.join(leases, "1-disposable-lease.json"), "{}");
  const withLease = storedSnapshot(scratch);
  fs.rmSync(path.join(leases, "1-disposable-lease.json"));
  fs.writeFileSync(path.join(leases, "2-disposable-lease.json"), "{}");
  assert.deepEqual(storedSnapshot(scratch), withLease);
  assert.equal(withLease[ACTIVE_REQUEST_LEASES], "DIR");
  assert.match(withLease["data/folders.json"], /^[a-f0-9]{64}$/);
  assert.equal(Object.keys(withLease).some((key) => key.startsWith(`${ACTIVE_REQUEST_LEASES}/`)), false);
});

test("strict ingress snapshot retries a transient file-open gap without dropping persisted data", async () => {
  const base = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();
  const scratch = fs.mkdtempSync(path.join(base, "zk10-snapshot-open-race-"));
  const data = path.join(scratch, "data");
  fs.mkdirSync(data);
  const file = path.join(data, "persisted.bin");
  const contents = "retained disposable snapshot bytes";
  fs.writeFileSync(file, contents);
  const originalOpenSync = fs.openSync;
  let injected = false;
  fs.openSync = function (target, ...args) {
    if (!injected && typeof target === "string" && path.resolve(target) === file) {
      injected = true;
      const replacement = `${file}.replacement`;
      fs.renameSync(file, replacement);
      try { return originalOpenSync.call(this, target, ...args); }
      finally { fs.renameSync(replacement, file); }
    }
    return originalOpenSync.call(this, target, ...args);
  };
  try {
    const snapshot = await storedSnapshotAfterLeaseDrain(scratch);
    assert.equal(injected, true);
    assert.equal(snapshot["data/persisted.bin"], crypto.createHash("sha256").update(contents).digest("hex"));
  } finally {
    fs.openSync = originalOpenSync;
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("strict ingress snapshots reject root, nested and leaf links before external open or read", (t) => {
  const base = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();
  const scratch = fs.mkdtempSync(path.join(base, "zk10-snapshot-junction-"));
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  const inside = path.join(scratch, "inside");
  const outside = path.join(scratch, "outside");
  const externalUploads = path.join(outside, "uploads");
  fs.mkdirSync(inside);
  fs.mkdirSync(outside);
  fs.mkdirSync(externalUploads);
  const canaries = [path.join(outside, "root-canary.txt"),
    path.join(externalUploads, "alias-canary.txt")];
  for (const file of canaries) fs.writeFileSync(file, "DISPOSABLE_EXTERNAL_CANARY_ONLY");
  const externalIds = new Set(canaries.map((file) => {
    const stat = fs.statSync(file, { bigint: true });
    return `${stat.dev}:${stat.ino}`;
  }));
  const linkType = process.platform === "win32" ? "junction" : "dir";
  const assertNoExternalRead = (root) => {
    const read = fs.readFileSync;
    const open = fs.openSync;
    let externalReads = 0, externalOpens = 0;
    fs.readFileSync = function (file, ...args) {
      if (typeof file === "number") {
        const stat = fs.fstatSync(file, { bigint: true });
        if (externalIds.has(`${stat.dev}:${stat.ino}`)) externalReads++;
      }
      return read.call(this, file, ...args);
    };
    fs.openSync = function (file, ...args) {
      const fd = open.call(this, file, ...args);
      try {
        const stat = fs.fstatSync(fd, { bigint: true });
        if (externalIds.has(`${stat.dev}:${stat.ino}`)) externalOpens++;
      } catch (error) { fs.closeSync(fd); throw error; }
      return fd;
    };
    try { assert.throws(() => storedSnapshot(root), /snapshot|nonregular|directory|symbolic/i); }
    finally { fs.readFileSync = read; fs.openSync = open; }
    assert.equal(externalOpens, 0, "snapshot must reject links before opening external canaries");
    assert.equal(externalReads, 0, "snapshot must reject junctions before reading external canaries");
  };

  fs.symlinkSync(outside, path.join(inside, "uploads"), linkType);
  assertNoExternalRead(inside);
  fs.rmSync(path.join(inside, "uploads"));

  const uploads = path.join(inside, "uploads");
  fs.mkdirSync(uploads);
  fs.symlinkSync(canaries[0], path.join(uploads, "file-alias.txt"), "file");
  assertNoExternalRead(inside);
  fs.rmSync(path.join(uploads, "file-alias.txt"));

  const data = path.join(inside, "data");
  fs.mkdirSync(data);
  fs.symlinkSync(outside, path.join(data, "nested"), linkType);
  assertNoExternalRead(inside);

  const rootAlias = path.join(scratch, "alias");
  fs.symlinkSync(outside, rootAlias, linkType);
  assertNoExternalRead(rootAlias);
});

const forged = [
  { field: "ownerSignedOriginalSha256", value: "1".repeat(64) },
  { field: "ownerPublicKey", value: "caller-controls-this-key" },
  { field: "ownerHeadRevision", value: "99" },
  { field: "ownerSignature", value: "caller-controls-this-signature" },
];
function uploadParts(name, late = false) {
  const file = { field: "file", fileName: name, value: SENTINEL };
  return late ? [file, ...forged] : [...forged, file];
}
function chunkParts(name, late = false) {
  const fields = [
    { field: "uploadId", value: "zk10-disposable-session" },
    { field: "originalName", value: name },
    { field: "chunkIndex", value: "0" },
    { field: "totalChunks", value: "2" },
  ];
  const chunk = { field: "chunk", fileName: name, value: SENTINEL };
  return late ? [chunk, ...fields, ...forged] : [...fields, ...forged, chunk];
}
async function submit(f, method, route, parts, authenticated = true) {
  const body = multipart(parts);
  return request(f.port, route, method, {
    ...(authenticated ? f.headers : {}),
    "content-type": body.contentType, "content-length": body.body.length,
  }, body.body);
}

// Client `end` can precede the server response `finish` cleanup of its
// per-request lease. Require bounded quiescence before asserting that the
// ENTIRE private storage tree matches its pre-request snapshot; never hide
// an unexpected upload, pending record, or a lease that fails to drain.
async function storedSnapshotAfterLeaseDrain(dir, onMissingFileEntry) {
  const leases = path.join(dir, "data", ".rootark-active-requests");
  const deadline = Date.now() + 3000;
  const waitForLeaseDrain = async () => {
    while (fs.existsSync(leases)) {
      const stat = fs.lstatSync(leases);
      assert.ok(stat.isDirectory() && !stat.isSymbolicLink(),
        "active-request lease path must remain a real directory");
      if (fs.readdirSync(leases).length === 0) break;
      assert.ok(Date.now() < deadline, "active-request lease failed to drain after HTTP response");
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  };
  for (let attempt = 0; attempt < 3; attempt += 1) {
    await waitForLeaseDrain();
    try { return storedSnapshot(dir, onMissingFileEntry); }
    catch (error) {
      if (!error?.snapshotFileEntryMissing || attempt === 2) throw error;
      // A server cleanup can invalidate a directory listing; retry a full scan
      // after a short settling window instead of accepting a partial snapshot.
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
  throw new Error("Snapshot retry limit exhausted");
}

test("strict ZK10 rejects authenticated legacy POST, PUT and chunk multipart before any disk or cloud intent", {
  timeout: 90000,
}, async (t) => {
  const f = await fixture(t, true);
  const reportMissingFileEntry = (relative) => {
    if (process.platform === "win32") {
      const fixtureId = crypto.createHash("sha256").update(relative).digest("hex").slice(0, 16);
      t.diagnostic(`ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_FILE_OPEN code=ENOENT fixtureId=${fixtureId}`);
    }
  };
  const anonymous = await submit(f, "POST", "/upload?folderId=root", uploadParts("anonymous.txt"), false);
  assert.equal(anonymous.status, 401, "strict cannot bypass JWT authentication");
  const before = await storedSnapshotAfterLeaseDrain(f.dir, reportMissingFileEntry);
  const paths = [
    ["POST", "/upload?folderId=root", uploadParts("simple.txt")],
    ["PUT", "/upload?folderId=root", [...uploadParts("strict-put.txt", true),
      { field: "rootarkSyncStrictFilename", value: "true" }]],
    ["POST", "/upload?folderId=root", uploadParts("simple-late.txt", true)],
    ["POST", "/upload-chunk?folderId=root", chunkParts("chunk.txt")],
    ["POST", "/upload-chunk?folderId=root", chunkParts("chunk-late.txt", true)],
    // Express route matching is case-insensitive and accepts a trailing slash.
    // These aliases must not evade the earlier, pre-Multer strict fence.
    ["POST", "/UPLOAD?folderId=root", uploadParts("upper-simple.txt")],
    ["PUT", "/upload/?folderId=root", [...uploadParts("slash-put.txt"),
      { field: "rootarkSyncStrictFilename", value: "true" }]],
    ["POST", "/UPLOAD-CHUNK/?folderId=root", chunkParts("upper-chunk.txt")],
  ];
  for (const [method, route, parts] of paths) {
    const response = await submit(f, method, route, parts);
    assert.equal(response.status, 503, `${method} ${route}: ${response.status} ${response.body.slice(0, 150)}`);
    assert.equal(response.headers["cache-control"], "no-store");
    assert.equal(JSON.parse(response.body).code, "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE");
    const after = await storedSnapshotAfterLeaseDrain(f.dir, reportMissingFileEntry);
    const allPaths = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    for (const kind of ["added", "removed", "modified"]) {
      const pathsForKind = allPaths.filter((relative) => kind === "added"
        ? !Object.hasOwn(before, relative)
        : kind === "removed" ? !Object.hasOwn(after, relative)
          : Object.hasOwn(before, relative) && Object.hasOwn(after, relative) && before[relative] !== after[relative]);
      if (!pathsForKind.length) continue;
      const safePaths = pathsForKind.filter((relative) => {
        const segments = relative.split("/");
        return /^(?:uploads|temp|data)$/.test(segments[0]) && segments.length <= 9
          && segments.slice(1).every((segment) => /^[A-Za-z0-9._-]{1,160}$/.test(segment)
            && segment !== "." && segment !== "..");
      }).slice(0, 8);
      const more = pathsForKind.length - safePaths.length;
      t.diagnostic(`ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_DIFF kind=${kind}`
        + ` paths=${safePaths.join(",") || "unclassified"} more=${more}`);
    }
    assert.deepEqual(after, before,
      `${method} ${route} must not open incoming bytes or write pending, version or cloud records`);
  }
  let throttled = false;
  for (let attempt = 0; attempt < 6; attempt++) {
    const response = await submit(f, "POST", "/upload-chunk?folderId=root",
      chunkParts(`throttle-${attempt}.txt`));
    if (response.status === 429) { throttled = true; break; }
    assert.equal(response.status, 503, response.body);
  }
  assert.equal(throttled, true, "the existing peer limiter must still bound strict ingress before JWT work");
  assert.deepEqual(await storedSnapshotAfterLeaseDrain(f.dir, reportMissingFileEntry), before, "strict rate limiting cannot create chunk SQLite or upload files");
});

test("strict OFF preserves real authenticated POST, PUT and chunk uploads", {
  timeout: 90000,
}, async (t) => {
  const f = await fixture(t, false);
  for (const [method, name, parts] of [
    ["POST", "off-post.txt", [{ field: "file", fileName: "off-post.txt", value: SENTINEL }]],
    ["PUT", "off-put.txt", [{ field: "file", fileName: "off-put.txt", value: SENTINEL },
      { field: "rootarkSyncStrictFilename", value: "true" }]],
  ]) {
    const response = await submit(f, method, "/upload?folderId=root", parts);
    assert.equal(response.status, 200, `${method} ${name}: ${response.status} ${response.body}`);
    assert.equal(JSON.parse(response.body).fileName, name);
    const staged = [path.join(f.dir, "temp", name), path.join(f.dir, "temp", "root", name)]
      .find((candidate) => fs.existsSync(candidate));
    assert.ok(staged, "ordinary pending upload remains materialized");
    assert.equal(fs.readFileSync(staged, "utf8"), SENTINEL);
  }
  const chunk = await submit(f, "POST", "/upload-chunk?folderId=root", chunkParts("off-chunk.txt"));
  assert.equal(chunk.status, 200, `chunk OFF: ${chunk.status} ${chunk.body}`);
  assert.equal(JSON.parse(chunk.body).complete, false);
});
