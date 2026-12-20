"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");
const vm = require("node:vm");

const ROOT = path.resolve(__dirname, "..");
// The Windows sidecar setup combines ACL creation and full verification in one 60s child call.
const AUDIT_CHILD_STARTUP_TIMEOUT_MS = process.platform === "win32" ? 65_000 : 10_000;
const AUDIT_READ_TEST_TIMEOUT_MS = process.platform === "win32" ? 170_000 : 20_000;
const CHILD_ERROR_TYPES = new Set(["AggregateError", "AssertionError", "Error", "EvalError",
  "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError"]);
const CHILD_ERROR_CODES = new Set(["ERR_ASSERTION", "ERR_TEST_FAILURE", "SQLITE_BUSY", "SQLITE_BUSY_SNAPSHOT", "SQLITE_LOCKED", "SQLITE_IOERR_LOCK",
  "ENOENT", "EACCES", "EPERM", "ETIMEDOUT", "ECONNRESET", "ERR_DLOPEN_FAILED", "MODULE_NOT_FOUND",
  "ERR_MODULE_NOT_FOUND", "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE", "AUDIT_INTEGRITY_FAILED", "AUDIT_HMAC_KEY_INVALID"]);
function isSafeChildErrorCode(code) {
  return typeof code === "string" && (CHILD_ERROR_CODES.has(code)
    || /^(?:SQLITE_[A-Z0-9_]{1,40}|ERR_[A-Z0-9_]{2,40}|E[A-Z0-9_]{2,20})$/.test(code));
}
function safeErrorFrame(value) {
  for (const line of String(value || "").split(/\r?\n/)) {
    const match = /([A-Za-z0-9_.-]{1,80}\.js):([1-9][0-9]{0,6}):[0-9]{1,6}\)?$/.exec(line);
    if (match) return `${match[1]}:${match[2]}`;
    const evalFrame = /\[eval\]:([1-9][0-9]{0,6}):[0-9]{1,6}\)?$/.exec(line);
    if (evalFrame) return `eval:${evalFrame[1]}`;
  }
  return "none";
}
const CHILD_ERROR_HINTS = [
  ["SQLITE_BUSY", /SQLITE_BUSY|database is (?:locked|busy)/i],
  ["WINDOWS_ACL_TIMEOUT", /Windows chunk staging ACL validation timed out/],
  ["WINDOWS_ACL_REJECTED", /Windows chunk staging ACL validation failed/],
  ["WINDOWS_ACL_UNTRUSTED_PATH", /Untrusted principal can replace chunk staging path/],
  ["AUDIT_JOURNAL_MISSING", /(?:Previously enrolled )?strict audit journal missing/i],
  ["AUDIT_JOURNAL_DURABILITY", /Pending audit journal must be durable|not WAL/i],
  ["AUDIT_JOURNAL_FILE_INVALID", /Unsafe pending audit database \/ WAL \/ SHM inode/],
  ["AUDIT_RESTORE_GUARD", /assertNoStrictAuditRestore/],
  ["AUDIT_LEGACY_READ", /migratedJsonArchiveEvent|hasMigratedJsonArchive/],
  ["AUDIT_FILE_VERIFY", /assertSafePendingFiles/],
  ["WINDOWS_ACL_CHECK", /ensureAndVerifyWindowsChunkUploadRoot|verifyWindowsChunkUploadTree/],
  ["AUDIT_SCHEMA_VERIFY", /assertAuditTableSchema/],
  ["AUDIT_JOURNAL_OPEN", /withPendingAuditDb/],
  ["AUDIT_DEFER", /deferAuditLog/],
  ["MAIN_DATABASE_OPEN", /getDb/],
  ["OTHER", null],
];
const CHILD_ERROR_FILE_STATES = new Set(["NONE", "SAFE", "UNKNOWN", "RECORD_UNAVAILABLE", "DB_NOT_FILE", "DB_SYMLINK", "DB_LINK_COUNT",
  "WAL_NOT_FILE", "WAL_SYMLINK", "WAL_LINK_COUNT", "SHM_NOT_FILE", "SHM_SYMLINK", "SHM_LINK_COUNT"]);

function createAuditReadDirectory(tempRoot) {
  const fixedUuid = process.env.ROOTARK_TEST_FIXED_AUDIT_TEMP_UUID;
  if (!fixedUuid) return fs.mkdtempSync(path.join(tempRoot, "rootark-issue392-audit-read-"));

  const originalRandomUUID = crypto.randomUUID;
  try {
    crypto.randomUUID = () => fixedUuid;
    return fs.mkdtempSync(path.join(tempRoot, "rootark-issue392-audit-read-"));
  } finally {
    crypto.randomUUID = originalRandomUUID;
  }
}

function safeChildError(stderr) {
  if (!stderr) return { errorType: "NONE", errorCode: "NONE", errorHint: "NONE", fileState: "NONE", fileLinks: null };
  const type = /(?:^|\r?\n)(AggregateError|AssertionError|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError|Error):/.exec(stderr)?.[1];
  const codes = stderr.match(/\b[A-Z][A-Z0-9_]{1,48}\b/g) || [];
  return {
    errorType: type && CHILD_ERROR_TYPES.has(type) ? type : "OTHER",
    errorCode: codes.find(isSafeChildErrorCode) || "OTHER",
    errorHint: CHILD_ERROR_HINTS.find(([, pattern]) => pattern?.test(stderr))?.[0] || "OTHER",
    fileState: "NONE",
    fileLinks: null,
    phase: "UNKNOWN",
    frame: safeErrorFrame(stderr),
  };
}

function safeWriterFailureRecord(stdout) {
  const marker = /(?:^|\r?\n)ROOTARK_ISSUE392_WRITER_FAILURE_V1 errorType=([A-Za-z]+) errorCode=([A-Z0-9_]+) errorHint=([A-Z0-9_]+) fileState=(SAFE|UNKNOWN|DB_NOT_FILE|DB_SYMLINK|DB_LINK_COUNT|WAL_NOT_FILE|WAL_SYMLINK|WAL_LINK_COUNT|SHM_NOT_FILE|SHM_SYMLINK|SHM_LINK_COUNT) fileLinks=(none|0|[1-9][0-9]{0,5}) phase=(STARTUP|LOAD_DATABASE|ENSURE_PENDING_JOURNAL|WRITE_STARTED_MARKER|WAIT_FOR_GO|DEFER_AUDIT|WRITE_DEFER_RETURNED|WRITE_BLOCKED_MARKER|WAIT_FOR_READER|RETRY_DEFER|APPEND_AUDIT|WRITE_DONE_MARKER|CLOSE_DATABASE) frame=(none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6}|eval:[1-9][0-9]{0,6})(?=\r?\n|$)/.exec(stdout);
  if (!marker) return null;
  const [, rawType, rawCode, rawHint, fileState, rawLinks, phase, frame] = marker;
  const fileLinks = rawLinks === "none" ? null : Number(rawLinks);
  if (fileLinks !== null && (!Number.isSafeInteger(fileLinks) || fileLinks > 999999)) return null;
  return {
    errorType: CHILD_ERROR_TYPES.has(rawType) ? rawType : "OTHER",
    errorCode: isSafeChildErrorCode(rawCode) ? rawCode : "OTHER",
    errorHint: CHILD_ERROR_HINTS.some(([hint]) => hint === rawHint) ? rawHint : "OTHER",
    fileState,
    fileLinks,
    phase,
    frame,
  };
}

function reportAuditReadChildExit(stage, childName, child, stderr, stdout = "", reportedError = null) {
  const error = reportedError || safeChildError(stderr);
  let stateReads = "none";
  let paused = "none";
  let reportedErrorCode = error.errorCode;
  if (childName === "reader") {
    try {
      const result = JSON.parse(stdout.trim().split(/\r?\n/).pop());
      if (Number.isSafeInteger(result.stateReadCount) && result.stateReadCount >= 0
        && result.stateReadCount <= 999999) stateReads = String(result.stateReadCount);
      if (typeof result.paused === "boolean") paused = result.paused ? "1" : "0";
      if (typeof result.errorCode === "string") {
        reportedErrorCode = isSafeChildErrorCode(result.errorCode) ? result.errorCode : "OTHER";
      }
    } catch { /* No structured reader result was emitted. */ }
  }
  const exit = Number.isInteger(child.exitCode) && child.exitCode >= 0 && child.exitCode <= 0xffffffff
    ? String(child.exitCode) : "none";
  const signal = child.signalCode ? "present" : "none";
  const fileState = ["NONE", "SAFE", "UNKNOWN", "DB_NOT_FILE", "DB_SYMLINK", "DB_LINK_COUNT",
    "RECORD_UNAVAILABLE", "WAL_NOT_FILE", "WAL_SYMLINK", "WAL_LINK_COUNT", "SHM_NOT_FILE", "SHM_SYMLINK", "SHM_LINK_COUNT"]
    .includes(error.fileState) ? error.fileState : "UNKNOWN";
  const fileLinks = Number.isSafeInteger(error.fileLinks) && error.fileLinks >= 0 && error.fileLinks <= 999999
    ? String(error.fileLinks) : "none";
  const frame = typeof error.frame === "string"
    && /^(?:none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6}|eval:[1-9][0-9]{0,6})$/.test(error.frame)
    ? error.frame : "none";
  const phase = typeof error.phase === "string"
    && /^(?:STARTUP|LOAD_DATABASE|ENSURE_PENDING_JOURNAL|WRITE_STARTED_MARKER|WAIT_FOR_GO|DEFER_AUDIT|WRITE_DEFER_RETURNED|WRITE_BLOCKED_MARKER|WAIT_FOR_READER|RETRY_DEFER|APPEND_AUDIT|WRITE_DONE_MARKER|CLOSE_DATABASE)$/.test(error.phase)
    ? error.phase : "UNKNOWN";
  process.stdout.write(`ROOTARK_ISSUE392_AUDIT_READ_V1 stage=${stage} child=${childName} exit=${exit} signal=${signal} errorType=${error.errorType} errorCode=${reportedErrorCode} errorHint=${error.errorHint} fileState=${fileState} fileLinks=${fileLinks} stateReads=${stateReads} paused=${paused} phase=${phase} frame=${frame}\n`);
}

test("issue 392 audit writer child source parses before spawning", () => {
  const source = fs.readFileSync(__filename, "utf8");
  const marker = "const writerScript = `";
  const integrationTestStart = source.indexOf("test(\"issue 392 audit reads");
  const bodyStart = source.indexOf(marker, integrationTestStart);
  assert.notEqual(bodyStart, -1);
  const bodyEnd = source.indexOf("\n    `;", bodyStart + marker.length);
  assert.ok(bodyEnd > bodyStart);
  const template = source.slice(bodyStart + marker.length, bodyEnd)
    .replace(/\$\{AUDIT_CHILD_STARTUP_TIMEOUT_MS\}/g, String(AUDIT_CHILD_STARTUP_TIMEOUT_MS))
    .replace(/\$\{JSON\.stringify\([^}]*\)\}/g, JSON.stringify("fixture"));
  const nextTest = source.indexOf("\ntest(", bodyEnd);
  const parentSetup = source.slice(integrationTestStart, nextTest === -1 ? source.length : nextTest);
  assert.match(template, /process\.stdin\.once\("data"/,
    "the audit writer must receive its start signal over its parent pipe");
  assert.doesNotMatch(template, /writerGoPath/,
    "the audit writer must not poll a filesystem start marker");
  assert.match(template, /Timed out waiting to start the audit writer"\); \}, [1-9][0-9]*\);/,
    "the audit writer must keep its startup window aligned with the parent readiness timeout");
  assert.match(parentSetup, /writer\.stdin\.end\("start"\)/,
    "the parent must send the audit writer start signal through stdin");
  assert.doesNotMatch(parentSetup, /writerGoPath/,
    "the parent must not coordinate the writer through a filesystem start marker");
  assert.match(parentSetup, /waitForFile\(readerReadyPath, reader, AUDIT_CHILD_STARTUP_TIMEOUT_MS/,
    "the reader readiness budget must match the writer start wait budget");
  assert.doesNotMatch(template, /\$\{/);
  const script = new vm.Script("`" + template + "`", { filename: "issue392-writer-template.js" }).runInNewContext();
  assert.doesNotThrow(() => new vm.Script(script, { filename: "issue392-writer-child.js" }));
});

test("issue 392 audit reads reserve the chain and sidecar while a concurrent event is deferred",
  { timeout: AUDIT_READ_TEST_TIMEOUT_MS }, async () => {
    // The canonical Windows runner points TEMP/TMP at an ACL-verified disposable root.
    const tempRoot = process.env.ROOTARK_TEST_TMP_DIR || os.tmpdir();
    const directory = createAuditReadDirectory(tempRoot);

    const databasePath = path.join(directory, "main.sqlite");
    const readerReadyPath = path.join(directory, "reader-state-ready");
    const releaseReaderPath = path.join(directory, "release-reader");
    const readerFinishedPath = path.join(directory, "reader-finished");
    const writerStartedPath = path.join(directory, "writer-started");
    const writerBlockedPath = path.join(directory, "writer-blocked");
    const writerDeferReturnedPath = path.join(directory, "writer-defer-returned");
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
          && ++stateReadCount === 1) {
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
        result = { paused, ...(!paused ? { stateReadCount } : {}), ids: logs.map(({ id }) => id) };
      } catch (error) {
        result = { paused, stateReadCount, errorCode: error?.code || error?.name };
      } finally {
        Database.prototype.prepare = originalPrepare;
        database.closeDb();
      }
      process.stdout.write(JSON.stringify(result));
    `;
    const writerScript = `
      const fs = require("node:fs");
      const path = require("node:path");
      let database;
      let phase = "STARTUP";
      process.on("uncaughtException", (error) => {
        const types = new Set(["AggregateError", "AssertionError", "Error", "EvalError", "RangeError",
          "ReferenceError", "SyntaxError", "TypeError", "URIError"]);
        const codes = new Set(["ERR_ASSERTION", "ERR_TEST_FAILURE", "SQLITE_BUSY", "SQLITE_BUSY_SNAPSHOT",
          "SQLITE_LOCKED", "SQLITE_IOERR_LOCK", "ENOENT", "EACCES", "EPERM", "ETIMEDOUT", "ECONNRESET",
          "ERR_DLOPEN_FAILED", "MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND", "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
          "AUDIT_INTEGRITY_FAILED", "AUDIT_HMAC_KEY_INVALID"]);
        const message = String(error?.message || "");
        const stack = String(error?.stack || "");
        const errorType = types.has(error?.name) ? error.name : "OTHER";
        const errorCode = codes.has(error?.code)
          || /^(?:SQLITE_[A-Z0-9_]{1,40}|ERR_[A-Z0-9_]{2,40}|E[A-Z0-9_]{2,20})$/.test(error?.code || "")
          ? error.code : "OTHER";
        let errorFrame = "none";
        for (const line of stack.split(String.fromCharCode(10))) {
          const frameLine = line.endsWith(")") ? line.slice(0, -1) : line;
          const frame = /([A-Za-z0-9_.-]{1,80}[.]js):([1-9][0-9]{0,6}):[0-9]{1,6}$/.exec(frameLine);
          if (frame) { errorFrame = frame[1] + ":" + frame[2]; break; }
          const evalMarker = "[eval]:";
          const evalOffset = frameLine.lastIndexOf(evalMarker);
          const evalFrame = evalOffset < 0 ? null
            : /^([1-9][0-9]{0,6}):[0-9]{1,6}$/.exec(frameLine.slice(evalOffset + evalMarker.length));
          if (evalFrame) { errorFrame = "eval:" + evalFrame[1]; break; }
        }
        const errorHint = /SQLITE_BUSY|database is (?:locked|busy)/i.test(message)
          ? "SQLITE_BUSY"
          : /Windows chunk staging ACL validation timed out/.test(message)
            ? "WINDOWS_ACL_TIMEOUT"
            : /Windows chunk staging ACL validation failed/.test(message)
              ? "WINDOWS_ACL_REJECTED"
              : /Untrusted principal can replace chunk staging path/.test(message)
                ? "WINDOWS_ACL_UNTRUSTED_PATH"
                : /(?:Previously enrolled )?strict audit journal missing/i.test(message)
                  ? "AUDIT_JOURNAL_MISSING"
                  : /Pending audit journal must be durable|not WAL/i.test(message)
                    ? "AUDIT_JOURNAL_DURABILITY"
                    : message.toLowerCase().includes("unsafe pending audit database / wal / shm inode")
                      ? "AUDIT_JOURNAL_FILE_INVALID"
                      : /assertNoStrictAuditRestore/.test(stack)
                        ? "AUDIT_RESTORE_GUARD"
                        : /migratedJsonArchiveEvent|hasMigratedJsonArchive/.test(stack)
                          ? "AUDIT_LEGACY_READ"
                          : /assertSafePendingFiles/.test(stack)
                            ? "AUDIT_FILE_VERIFY"
                            : /ensureAndVerifyWindowsChunkUploadRoot|verifyWindowsChunkUploadTree/.test(stack)
                              ? "WINDOWS_ACL_CHECK"
                              : /assertAuditTableSchema/.test(stack)
                                ? "AUDIT_SCHEMA_VERIFY"
                                : /withPendingAuditDb/.test(stack)
                                  ? "AUDIT_JOURNAL_OPEN"
                                  : /deferAuditLog/.test(stack)
                                    ? "AUDIT_DEFER"
                                    : /getDb/.test(stack)
                                      ? "MAIN_DATABASE_OPEN"
                                      : "OTHER";
        let fileState = "SAFE";
        let fileLinks = null;
        try {
          const base = path.join(String(database.getDatabasePath()) + ".audit-private", "pending.sqlite");
          for (const [role, filename] of [["DB", base], ["WAL", base + "-wal"], ["SHM", base + "-shm"]]) {
            const info = fs.lstatSync(filename, { throwIfNoEntry: false });
            if (!info) continue;
            if (info.isSymbolicLink()) { fileState = role + "_SYMLINK"; break; }
            if (!info.isFile()) { fileState = role + "_NOT_FILE"; break; }
            if (info.nlink !== 1) { fileState = role + "_LINK_COUNT"; fileLinks = info.nlink; break; }
          }
        } catch { fileState = "UNKNOWN"; }
        try {
          const fileStateText = ["SAFE", "UNKNOWN", "DB_NOT_FILE", "DB_SYMLINK", "DB_LINK_COUNT", "WAL_NOT_FILE",
            "WAL_SYMLINK", "WAL_LINK_COUNT", "SHM_NOT_FILE", "SHM_SYMLINK", "SHM_LINK_COUNT"].includes(fileState)
            ? fileState : "UNKNOWN";
          const fileLinksText = Number.isSafeInteger(fileLinks) && fileLinks >= 0 && fileLinks <= 999999
            ? String(fileLinks) : "none";
          const diagnostic = "ROOTARK_ISSUE392_WRITER_FAILURE_V1 errorType=" + errorType + " errorCode=" + errorCode
            + " errorHint=" + errorHint + " fileState=" + fileStateText + " fileLinks=" + fileLinksText
            + " phase=" + phase + " frame=" + errorFrame + "\\n";
          fs.writeSync(1, diagnostic);
        } catch { /* The parent still reports process exit without private text. */ }
        process.exitCode = 1;
      });
      phase = "LOAD_DATABASE";
      const Database = require("better-sqlite3");
      database = require(${JSON.stringify(path.join(ROOT, "db"))});
      const audit = require(${JSON.stringify(path.join(ROOT, "repositories", "auditRepository.js"))});
      phase = "ENSURE_PENDING_JOURNAL";
      audit.ensurePendingAuditDatabase();
      phase = "WRITE_STARTED_MARKER";
      fs.writeFileSync(${JSON.stringify(writerStartedPath)}, "started");
      phase = "WAIT_FOR_GO";
      const startTimer = setTimeout(() => { throw new Error("Timed out waiting to start the audit writer"); }, ${AUDIT_CHILD_STARTUP_TIMEOUT_MS});
      process.stdin.once("data", () => {
        clearTimeout(startTimer);
        try {
          try {
            phase = "DEFER_AUDIT";
            audit.deferAuditLog(${JSON.stringify(concurrent)});
            phase = "WRITE_DEFER_RETURNED";
            fs.writeFileSync(${JSON.stringify(writerDeferReturnedPath)}, "returned");
          } catch (error) {
            if (error?.code !== "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") throw error;
            phase = "WRITE_BLOCKED_MARKER";
            fs.writeFileSync(${JSON.stringify(writerBlockedPath)}, error.code);
            phase = "WAIT_FOR_READER";
            const deadline = Date.now() + 10000;
            while (!fs.existsSync(${JSON.stringify(readerFinishedPath)})) {
              if (Date.now() >= deadline) throw new Error("Timed out waiting for the verified audit reader to finish");
              Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
            }
            phase = "RETRY_DEFER";
            audit.deferAuditLog(${JSON.stringify(concurrent)});
          }
          phase = "APPEND_AUDIT";
          audit.appendAuditLogs([${JSON.stringify(concurrent)}]);
          phase = "WRITE_DONE_MARKER";
          fs.writeFileSync(${JSON.stringify(writerDonePath)}, JSON.stringify(audit.loadAuditLogs().logs.map(({ id }) => id)));
        } finally { phase = "CLOSE_DATABASE"; database.closeDb(); }
      });
    `;

    let reader;
    let writer;
    let readerOutput = "";
    let readerError = "";
    let writerError = "";
    let writerOutput = "";
    const waitForFile = async (filename, child, timeoutMs, stage, childName, description) => {
      const deadline = Date.now() + timeoutMs;
      while (!fs.existsSync(filename)) {
        if (child.exitCode !== null || child.signalCode !== null) {
          const childFailure = childName === "writer"
            ? safeWriterFailureRecord(writerOutput) || { ...safeChildError(writerError), fileState: "RECORD_UNAVAILABLE" }
            : null;
          reportAuditReadChildExit(stage, childName, child,
            childName === "reader" ? readerError : writerError,
            childName === "reader" ? readerOutput : "", childFailure);
          throw new Error(`${description}: child exited before readiness`);
        }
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
      try {
        new vm.Script(writerScript);
      } catch {
        assert.fail("the independent audit writer source must parse before spawn");
      }
      writer = spawn(process.execPath, ["-e", writerScript], {
        cwd: ROOT,
        env,
        windowsHide: true,
        stdio: ["pipe", "pipe", "pipe"],
      });
      writer.stdout.setEncoding("utf8").on("data", (chunk) => { writerOutput += chunk; });
      writer.stderr.setEncoding("utf8").on("data", (chunk) => { writerError += chunk; });
      await waitForFile(writerStartedPath, writer, AUDIT_CHILD_STARTUP_TIMEOUT_MS,
        "writer_startup", "writer", "the independent SQLite writer to prepare its journal");

      reader = spawn(process.execPath, ["-e", readerScript], {
        cwd: ROOT,
        env,
        windowsHide: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
      reader.stdout.setEncoding("utf8").on("data", (chunk) => { readerOutput += chunk; });
      reader.stderr.setEncoding("utf8").on("data", (chunk) => { readerError += chunk; });
      await waitForFile(readerReadyPath, reader, AUDIT_CHILD_STARTUP_TIMEOUT_MS,
        "reader_ready", "reader", "the audit reader to reach its state query");

      writer.stdin.end("start");
      const writerOutcomeDeadline = Date.now() + 10_000;
      while (writer.exitCode === null && !fs.existsSync(writerBlockedPath)
        && !fs.existsSync(writerDeferReturnedPath) && !fs.existsSync(writerDonePath)
        && Date.now() < writerOutcomeDeadline) {
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      if (!fs.existsSync(writerBlockedPath) && !fs.existsSync(writerDeferReturnedPath)
        && !fs.existsSync(writerDonePath)) {
        const writerFailure = safeWriterFailureRecord(writerOutput)
          || { ...safeChildError(writerError), fileState: "RECORD_UNAVAILABLE" };
        reportAuditReadChildExit("writer_outcome", "writer", writer, writerError, "", writerFailure);
      }
      assert.ok(fs.existsSync(writerBlockedPath) || fs.existsSync(writerDeferReturnedPath)
        || fs.existsSync(writerDonePath), `the independent writer must report its defer attempt\n${writerError}`);
      assert.ok(fs.existsSync(writerBlockedPath),
        "a sidecar defer must not change the audit history while its verified read is in progress");
      assert.equal(fs.existsSync(writerDeferReturnedPath), false,
        "the sidecar defer must not return while the verified read holds its reservation");
      assert.equal(fs.existsSync(writerDonePath), false, "the deferred event must wait until the read releases its reservation");
      fs.writeFileSync(releaseReaderPath, "continue");

      const readerExit = await waitForExit(reader, 10_000, "the audit reader");
      assert.equal(readerExit.code, 0, readerError || readerOutput || readerExit.signal);
      fs.writeFileSync(readerFinishedPath, "finished");
      const writerExit = await waitForExit(writer, 10_000, "the independent SQLite writer");
      assert.equal(writerExit.code, 0, writerError || writerExit.signal);
      const readerResult = JSON.parse(readerOutput.trim().split(/\r?\n/).pop());
      assert.deepEqual(readerResult, { paused: true, ids: [seed.id] },
        "the read must return one valid pre-defer snapshot");
      const writerResult = JSON.parse(fs.readFileSync(writerDonePath, "utf8"));
      assert.deepEqual(writerResult, [seed.id, concurrent.id], "the deferred event must become visible after the verified read releases its reservation");
    } finally {
      if (reader && reader.exitCode === null) {
        fs.writeFileSync(releaseReaderPath, "continue");
        reader.kill();
        await waitForExit(reader, 5_000, "the audit reader cleanup").catch(() => {});
      }
      if (writer && writer.exitCode === null) {
        if (!writer.stdin.writableEnded) writer.stdin.end("cleanup");
        fs.writeFileSync(readerFinishedPath, "cleanup");
        fs.writeFileSync(releaseReaderPath, "continue");
        await waitForExit(writer, 5_000, "the SQLite writer cleanup").catch(() => {});
        if (writer.exitCode === null) writer.kill();
      }
      fs.rmSync(directory, { recursive: true, force: true, maxRetries: 4 });
    }
  });

test("issue 392 deferral treats SQLite advisory lock failures as unavailable", { timeout: AUDIT_READ_TEST_TIMEOUT_MS }, () => {
  const Database = require("better-sqlite3");
  const tempRoot = process.env.ROOTARK_TEST_TMP_DIR || os.tmpdir();
  const directory = fs.mkdtempSync(path.join(tempRoot, "rootark-issue392-audit-lock-"));
  const envKeys = ["DB_ENABLED", "DB_WRITE_LEGACY_JSON", "AUDIT_HMAC_KEY", "DATABASE_URL", "ROOTARK_TEST_TMP_DIR"];
  const previousEnv = Object.fromEntries(envKeys.map((key) => [key, process.env[key]]));
  const originalPrepare = Database.prototype.prepare;
  let database;
  try {
    process.env.DB_ENABLED = "true";
    process.env.DB_WRITE_LEGACY_JSON = "false";
    process.env.AUDIT_HMAC_KEY = crypto.randomBytes(32).toString("base64");
    process.env.DATABASE_URL = path.join(directory, "main.sqlite");
    process.env.ROOTARK_TEST_TMP_DIR = tempRoot;
    database = require("../db");
    require("../db/migrations").runMigrations({ backup: false });
    const audit = require("../repositories/auditRepository");
    audit.ensurePendingAuditDatabase();

    Database.prototype.prepare = function (sql, ...args) {
      const statement = originalPrepare.call(this, sql, ...args);
      if (!String(sql).startsWith("INSERT INTO pending_audit ")) return statement;
      return new Proxy(statement, {
        get(target, property) {
          if (property === "run") return () => {
            throw Object.assign(new Error("synthetic advisory lock failure"), { code: "SQLITE_IOERR_LOCK" });
          };
          const value = Reflect.get(target, property, target);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
    };

    let caught;
    assert.throws(() => audit.deferAuditLog({
      id: "lock-contention-fixture",
      timestamp: "2026-12-20T00:00:00.000Z",
      eventType: "audit.lock.fixture",
      action: "fixture",
      result: "success",
      details: { fixture: true },
    }), (error) => {
      caught = error;
      return error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE";
    });
    assert.equal(caught?.cause?.code, "SQLITE_IOERR_LOCK");
  } finally {
    Database.prototype.prepare = originalPrepare;
    database?.closeDb();
    for (const [key, value] of Object.entries(previousEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true, maxRetries: 4 });
  }
});
