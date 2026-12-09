"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createInterface } = require("node:readline");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

function spawnQuotaWorker(databasePath, tempPath, token) {
  const script = `
    const fs = require("node:fs");
    const { getDb, closeDb } = require("./db");
    const repository = require("./repositories/publicLinksRepository");
    const token = process.env.ROOTARK_TEST_CAPABILITY_TOKEN;
    getDb();
    fs.writeSync(1, "READY\\n");
    process.stdin.once("data", () => {
      fs.writeSync(1, "ATTEMPTING\\n");
      const result = repository.consumePublicLinkQuota(token, {
        kind: "download",
        requiredOperation: "download",
        afterQuotaRead: () => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200),
      });
      fs.writeSync(1, "RESULT:" + result.status + "\\n");
      closeDb();
    });
  `;
  const env = {
    DB_ENABLED: "true",
    DATABASE_URL: databasePath,
    HOME: tempPath,
    NODE_ENV: "test",
    ROOTARK_TEST_CAPABILITY_TOKEN: token,
    TEMP: tempPath,
    TMP: tempPath,
    TMPDIR: tempPath,
    USERPROFILE: tempPath,
  };
  for (const key of ["PATH", "SystemRoot"]) {
    if (process.env[key]) env[key] = process.env[key];
  }

  const child = spawn(process.execPath, ["-e", script], {
    cwd: ROOT,
    env,
    stdio: ["pipe", "pipe", "ignore"],
  });
  const output = createInterface({ input: child.stdout });
  const closedPromise = once(child, "close")
    .then(([code, signal]) => ({ code, signal }), () => ({ code: null, signal: null }));

  return {
    child,
    closedPromise,
    nextLine() {
      return Promise.race([
        once(output, "line").then(([line]) => line),
        closedPromise.then(() => { throw new Error("quota worker closed before completing its response"); }),
      ]);
    },
  };
}

test("issue 68: one SQLite download quota is reserved once across two local processes", { timeout: 15_000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue68-cross-process-quota-"));
  const tempPath = path.join(dir, "tmp");
  fs.mkdirSync(tempPath);
  const databasePath = path.join(dir, "rootark.sqlite");
  const previous = Object.fromEntries(["DB_ENABLED", "DATABASE_URL", "NODE_ENV"].map((key) => [key, process.env[key]]));
  const workers = [];
  let closeDb = () => {};

  t.after(async () => {
    for (const worker of workers) {
      if (worker.child.exitCode === null && worker.child.signalCode === null) worker.child.kill();
    }
    await Promise.all(workers.map((worker) => worker.closedPromise));
    closeDb();
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });

  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = databasePath;
  process.env.NODE_ENV = "test";
  const database = require("../db");
  closeDb = database.closeDb;
  require("../db/migrations").runMigrations({ backup: false });
  const db = database.getDb();
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"a".repeat(47)}`;
  const link = {
    fileName: "quota.txt",
    folderId: "root",
    shareKind: "capability-v1",
    resourceBinding: { version: 2, folderId: "root", fileName: "quota.txt", identity: "e".repeat(64) },
    createdBy: "quota-owner",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    permissions: ["download"],
    maxViews: 0,
    maxDownloads: 1,
    views: 0,
    downloads: 0,
  };
  assert.equal(repository.createCapability(token, link).status, "ok");

  workers.push(spawnQuotaWorker(databasePath, tempPath, token), spawnQuotaWorker(databasePath, tempPath, token));
  assert.notEqual(workers[0].child.pid, workers[1].child.pid);
  const readyLines = workers.map((worker) => worker.nextLine());
  assert.deepEqual(await Promise.all(readyLines), ["READY", "READY"]);
  const attemptingLines = workers.map((worker) => worker.nextLine());
  const resultLines = workers.map((worker) => worker.nextLine());
  for (const worker of workers) worker.child.stdin.end("go\n");
  assert.deepEqual(await Promise.all(attemptingLines), ["ATTEMPTING", "ATTEMPTING"]);

  const results = await Promise.all(resultLines);
  assert.deepEqual(results.map((line) => line.slice("RESULT:".length)).sort(), ["limit", "ok"]);
  assert.deepEqual(await Promise.all(workers.map((worker) => worker.closedPromise)), [
    { code: 0, signal: null },
    { code: 0, signal: null },
  ]);

  const rows = db.prepare("SELECT metadata_json FROM public_links").all();
  assert.equal(rows.length, 1);
  assert.equal(JSON.parse(rows[0].metadata_json).downloads, 1,
    "the shared configured download allowance must persist exactly one reservation");
});
