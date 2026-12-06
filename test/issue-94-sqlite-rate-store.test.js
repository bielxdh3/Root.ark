const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const SqliteSlidingWindowStore = require("../src/middlewares/sqliteSlidingWindowStore");

test("invalid or explicitly empty chunk limiter store configuration fails closed before server startup", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "issue-94-store-config-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  for (const storeMode of ["sqltie", ""]) {
    const child = spawnSync(process.execPath, [path.resolve(__dirname, "../server.js")], {
      cwd: directory,
      encoding: "utf8",
      windowsHide: true,
      timeout: 10_000,
      env: {
        ...process.env,
        NODE_ENV: "test",
        JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
        UPLOAD_CHUNK_RATE_LIMIT_STORE: storeMode,
      },
    });
    assert.notEqual(child.status, null, "invalid configuration must terminate startup promptly");
    assert.notEqual(child.status, 0);
    assert.match(child.stderr, /Invalid UPLOAD_CHUNK_RATE_LIMIT_STORE/);
  }
});

test("invalid chunk limiter mode rejects before loading Express or storage dependencies", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "issue-94-early-env-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const preload = path.join(directory, "block-express-before-config.js");
  fs.writeFileSync(preload, [
    'const Module = require("node:module");',
    'const original = Module._load;',
    'Module._load = function(request, ...rest) {',
    '  if (request === "express") throw new Error("MODULE_LOADED_BEFORE_VALIDATION");',
    '  return original.call(this, request, ...rest);',
    '};',
  ].join("\n"), { mode: 0o600, flag: "wx" });
  const child = spawnSync(process.execPath, ["--require", preload, path.resolve(__dirname, "../server.js")], {
    cwd: directory,
    encoding: "utf8",
    windowsHide: true,
    timeout: 10_000,
    env: {
      ...process.env,
      NODE_ENV: "test",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      UPLOAD_CHUNK_RATE_LIMIT_STORE: "misconfigured",
    },
  });
  assert.equal(child.status, 1, "invalid mode must terminate without loading dependencies");
  assert.match(child.stderr, /Invalid UPLOAD_CHUNK_RATE_LIMIT_STORE/);
  assert.doesNotMatch(child.stderr, /MODULE_LOADED_BEFORE_VALIDATION/);
});

test("explicitly empty server instance count fails closed before loading Express", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "issue-94-instance-count-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const preload = path.join(directory, "block-express-before-instance-count.js");
  fs.writeFileSync(preload, [
    'const Module = require("node:module");',
    'const original = Module._load;',
    'Module._load = function(request, ...rest) {',
    '  if (request === "express") throw new Error("EXPRESS_LOADED_BEFORE_INSTANCE_COUNT_VALIDATION");',
    '  return original.call(this, request, ...rest);',
    '};',
  ].join("\n"), { mode: 0o600, flag: "wx" });
  const child = spawnSync(process.execPath, ["--require", preload, path.resolve(__dirname, "../server.js")], {
    cwd: directory,
    encoding: "utf8",
    windowsHide: true,
    timeout: 10_000,
    env: {
      ...process.env,
      NODE_ENV: "test",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      UPLOAD_CHUNK_RATE_LIMIT_STORE: "memory",
      ROOTARK_RESTORE_INSTANCE_COUNT: "",
    },
  });
  assert.equal(child.status, 1, "empty count must terminate startup without loading dependencies");
  assert.match(child.stderr, /Multiple server instances are unsupported/);
  assert.doesNotMatch(child.stderr, /EXPRESS_LOADED_BEFORE_INSTANCE_COUNT_VALIDATION/);
});

function withClock(t, start) {
  const originalNow = Date.now;
  const clock = { now: start };
  Date.now = () => clock.now;
  t.after(() => {
    Date.now = originalNow;
  });
  return clock;
}

// Hooks run in registration order, so each test shuts its stores down before removing the directory.
function createTempDatabase(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "issue-94-rate-"));
  return { directory, databasePath: path.join(directory, ".rate-limit.sqlite") };
}

function removeAfterStores(t, directory, stores) {
  t.after(() => {
    for (const store of stores) store.shutdown();
    fs.rmSync(directory, { recursive: true, force: true });
  });
}

test("sqlite chunk rate store applies the same sliding window as the in-memory store", (t) => {
  const clock = withClock(t, 1000);
  const { directory, databasePath } = createTempDatabase(t);
  const store = new SqliteSlidingWindowStore(databasePath, 2000, 2);
  removeAfterStores(t, directory, [store]);

  assert.deepEqual(store.increment("uploader"), { totalHits: 1, resetTime: new Date(3000) });
  clock.now = 2300;
  assert.deepEqual(store.increment("uploader"), { totalHits: 2, resetTime: new Date(3000) });

  clock.now = 3100;
  assert.deepEqual(store.increment("uploader"), { totalHits: 2, resetTime: new Date(4300) });
  assert.deepEqual(store.increment("uploader"), { totalHits: 3, resetTime: new Date(4300) });
  assert.deepEqual(store.get("uploader"), { totalHits: 2, resetTime: new Date(4300) });
  assert.deepEqual(store.get("someone-else"), undefined);
});

test("sqlite chunk rate store does not count rejected attempts and decrements the newest hit", (t) => {
  withClock(t, 5000);
  const { directory, databasePath } = createTempDatabase(t);
  const store = new SqliteSlidingWindowStore(databasePath, 60000, 1);
  removeAfterStores(t, directory, [store]);

  assert.equal(store.increment("account").totalHits, 1);
  assert.equal(store.increment("account").totalHits, 2);
  assert.equal(store.get("account").totalHits, 1);
  store.decrement("account");
  assert.equal(store.get("account"), undefined);
  assert.equal(store.increment("account").totalHits, 1);
  store.resetKey("account");
  assert.equal(store.get("account"), undefined);
});

test("two sqlite store instances on the same database file share counts like two processes", (t) => {
  withClock(t, 10000);
  const { directory, databasePath } = createTempDatabase(t);
  const first = new SqliteSlidingWindowStore(databasePath, 60000, 3);
  const second = new SqliteSlidingWindowStore(databasePath, 60000, 3);
  removeAfterStores(t, directory, [first, second]);

  assert.equal(first.increment("alice").totalHits, 1);
  assert.equal(second.increment("alice").totalHits, 2);
  assert.equal(first.increment("alice").totalHits, 3);
  assert.equal(second.increment("alice").totalHits, 4, "over-limit attempt is reported above the limit");
  assert.equal(first.get("alice").totalHits, 3, "rejected attempt is not stored");

  assert.equal(second.increment("bob").totalHits, 1, "keys stay isolated per account");
  first.resetKey("alice");
  assert.equal(second.get("alice"), undefined);
  assert.equal(second.get("bob").totalHits, 1);
});

test("sqlite chunk rate store expires hits after the window and sweeps them from the table", (t) => {
  const clock = withClock(t, 0);
  const { directory, databasePath } = createTempDatabase(t);
  const writer = new SqliteSlidingWindowStore(databasePath, 1000, 2);
  const reader = new SqliteSlidingWindowStore(databasePath, 1000, 2);
  removeAfterStores(t, directory, [writer, reader]);

  writer.increment("expiring");
  clock.now = 500;
  writer.increment("expiring");
  assert.equal(reader.increment("expiring").totalHits, 3, "second instance sees both hits and rejects at the limit");

  clock.now = 1200;
  assert.deepEqual(reader.get("expiring"), { totalHits: 1, resetTime: new Date(1500) });
  clock.now = 1600;
  assert.equal(reader.get("expiring"), undefined);
  assert.equal(writer.increment("expiring").totalHits, 1);

  clock.now = 5000;
  writer.sweep(clock.now);
  const rows = writer.open().prepare("SELECT COUNT(*) AS count FROM upload_chunk_rate_hits").get();
  assert.equal(rows.count, 0);
});

test("sqlite chunk rate store refuses a WAL sidecar that is hard-linked elsewhere", (t) => {
  withClock(t, 0);
  const { directory, databasePath } = createTempDatabase(t);
  const outside = path.join(directory, "outside.bin");
  fs.writeFileSync(outside, "x");
  fs.mkdirSync(directory, { recursive: true });
  fs.linkSync(outside, `${databasePath}-wal`);
  const store = new SqliteSlidingWindowStore(databasePath, 1000, 2);
  removeAfterStores(t, directory, [store]);
  assert.throws(() => store.increment("account"), /Unsafe rate-limit SQLite file/);
});
