"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

test("issue 392 audit reads keep the chain head and events in one SQLite snapshot during a concurrent append",
  { timeout: 20_000 }, async () => {
    const tempRoot = process.env.ROOTARK_TEST_TMP_DIR
      || (process.platform === "win32" ? process.env.LOCALAPPDATA || os.homedir() : os.tmpdir());
    const directory = path.join(tempRoot, `rootark-issue392-audit-read-${crypto.randomUUID()}`);
    fs.mkdirSync(directory, { recursive: true });

    const databasePath = path.join(directory, "main.sqlite");
    const readerReadyPath = path.join(directory, "reader-state-ready");
    const releaseReaderPath = path.join(directory, "release-reader");
    const writerStartedPath = path.join(directory, "writer-started");
    const writerDonePath = path.join(directory, "writer-done");
    const seed = {
      id: "snapshot-seed",
      eventType: "auth.login.success",
      severity: "info",
      actor: { username: "fixture-user" },
      action: "login",
      result: "success",
      timestamp: "2026-12-18T00:00:00.000Z",
      details: { fixture: true },
    };
    const concurrent = {
      id: "snapshot-concurrent",
      eventType: "auth.login.success",
      severity: "info",
      actor: { username: "fixture-user" },
      action: "login",
      result: "success",
      timestamp: "2026-12-18T00:00:01.000Z",
      details: { fixture: true },
    };
    const auditKey = crypto.randomBytes(32).toString("base64");
    const env = {
      ...process.env,
      DB_ENABLED: "true",
      DB_WRITE_LEGACY_JSON: "false",
      AUDIT_HMAC_KEY: auditKey,
      DATABASE_URL: databasePath,
      ROOTARK_TEST_TMP_DIR: tempRoot,
    };
    const envKeys = ["DB_ENABLED", "DB_WRITE_LEGACY_JSON", "AUDIT_HMAC_KEY", "DATABASE_URL"];
    const previousEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
    let database;
    try {
      for (const key of envKeys) process.env[key] = env[key];
      database = require("../db");
      require("../db/migrations").runMigrations({ backup: false });
      require("../repositories/auditRepository").appendAuditLogs([seed]);
    } finally {
      database?.closeDb();
      for (const [key, value] of Object.entries(previousEnv)) {
        if (value === undefined) delete process.env[key];
        else process.env[key] = value;
      }
    }
    const readerScript = `
      const fs = require("node:fs");
      const Database = require("better-sqlite3");
      const database = require(${JSON.stringify(path.join(ROOT, "db"))});
      const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
      const db = database.getDb();
      const originalPrepare = Database.prototype.prepare;
      let paused = false;
      let stateReadCount = 0;
      Database.prototype.prepare = function (sql, ...args) {
        const statement = originalPrepare.call(this, sql, ...args);
        const normalized = String(sql).replace(/\\s+/g, " ").trim();
        if (!paused && this === db
          && normalized === "SELECT seq, head_hash, head_id, state_hmac FROM audit_chain_state WHERE id=1"
          && ++stateReadCount === 2) {
          const originalGet = statement.get.bind(statement);
          return new Proxy(statement, {
            get(target, property) {
              if (property === "get") return (...values) => {
                const row = originalGet(...values);
                paused = true;
                fs.writeFileSync(${JSON.stringify(readerReadyPath)}, "ready");
                const deadline = Date.now() + 15000;
                while (!fs.existsSync(${JSON.stringify(releaseReaderPath)})) {
                  if (Date.now() >= deadline) throw new Error("Timed out waiting to release consistent audit read");
                  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
                }
                return row;
              };
              const value = Reflect.get(target, property, target);
              return typeof value === "function" ? value.bind(target) : value;
            },
          });
        }
        return statement;
      };
      let result;
      try {
        const logs = audit.loadAuditLogs().logs;
        result = { paused, ids: logs.map(({ id }) => id) };
      } catch (error) {
        result = { paused, errorCode: error?.code || error?.name };
      } finally {
        Database.prototype.prepare = originalPrepare;
        database.closeDb();
      }
      process.stdout.write(JSON.stringify(result));
    `;
    const writerScript = `
      const fs = require("node:fs");
      const database = require(${JSON.stringify(path.join(ROOT, "db"))});
      const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
      fs.writeFileSync(${JSON.stringify(writerStartedPath)}, "started");
      try {
        audit.appendAuditLogs([${JSON.stringify(concurrent)}]);
        fs.writeFileSync(${JSON.stringify(writerDonePath)}, "committed");
      } finally { database.closeDb(); }
    `;

    let reader;
    let writer;
    let readerOutput = "";
    let readerError = "";
    let writerError = "";
    const waitForFile = async (filename, child, timeoutMs, description) => {
      const deadline = Date.now() + timeoutMs;
      while (!fs.existsSync(filename)) {
        if (child.exitCode !== null) throw new Error(`${description}: ${readerError || readerOutput || writerError}`);
        if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${description}`);
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    };
    const waitForExit = (child, timeoutMs, description) => new Promise((resolve, reject) => {
      if (child.exitCode !== null) return resolve({ code: child.exitCode, signal: child.signalCode });
      const timer = setTimeout(() => reject(new Error(`Timed out waiting for ${description}`)), timeoutMs);
      child.once("error", (error) => { clearTimeout(timer); reject(error); });
      child.once("exit", (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    });

    try {
      reader = spawn(process.execPath, ["-e", readerScript], {
        cwd: ROOT,
        env,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      reader.stdout.setEncoding("utf8").on("data", (chunk) => { readerOutput += chunk; });
      reader.stderr.setEncoding("utf8").on("data", (chunk) => { readerError += chunk; });
      await waitForFile(readerReadyPath, reader, 10_000, "the audit reader to reach its state query");

      writer = spawn(process.execPath, ["-e", writerScript], {
        cwd: ROOT,
        env,
        windowsHide: true,
        stdio: ["ignore", "ignore", "pipe"],
      });
      writer.stderr.setEncoding("utf8").on("data", (chunk) => { writerError += chunk; });
      await waitForFile(writerStartedPath, writer, 10_000, "the independent SQLite writer to start");

      const writerDeadline = Date.now() + 2_000;
      while (writer.exitCode === null && !fs.existsSync(writerDonePath) && Date.now() < writerDeadline) {
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.ok(fs.existsSync(writerDonePath), "the independent append must commit while the read snapshot is open");
      fs.writeFileSync(releaseReaderPath, "continue");

      const readerExit = await waitForExit(reader, 10_000, "the audit reader");
      assert.equal(readerExit.code, 0, readerError || readerOutput || readerExit.signal);
      const writerExit = await waitForExit(writer, 10_000, "the independent SQLite writer");
      assert.equal(writerExit.code, 0, writerError || writerExit.signal);
      assert.ok(fs.existsSync(writerDonePath), "the concurrent append must commit");
      const readerResult = JSON.parse(readerOutput.trim().split(/\r?\n/).pop());
      assert.deepEqual(readerResult, { paused: true, ids: [seed.id] },
        "the read must return one valid pre-append snapshot instead of comparing two committed chain versions");
    } finally {
      if (reader && reader.exitCode === null) {
        fs.writeFileSync(releaseReaderPath, "continue");
        reader.kill();
        await waitForExit(reader, 5_000, "the audit reader cleanup").catch(() => {});
      }
      if (writer && writer.exitCode === null) {
        fs.writeFileSync(releaseReaderPath, "continue");
        await waitForExit(writer, 5_000, "the SQLite writer cleanup").catch(() => {});
        if (writer.exitCode === null) writer.kill();
      }
      fs.rmSync(directory, { recursive: true, force: true, maxRetries: 4 });
    }
  });
