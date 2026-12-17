"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

test("main SQLite connection disables and confirms trusted schema before inspecting the database", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-trusted-schema-order-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const Database = require("better-sqlite3");
    const calls = [];
    const originalPragma = Database.prototype.pragma;
    const originalPrepare = Database.prototype.prepare;
    Database.prototype.pragma = function (query, ...args) {
      calls.push("pragma:" + String(query).replaceAll(" ", "").toLowerCase());
      return originalPragma.call(this, query, ...args);
    };
    Database.prototype.prepare = function (query, ...args) {
      calls.push("prepare:" + String(query).replaceAll(" ", "").toLowerCase());
      return originalPrepare.call(this, query, ...args);
    };
    const db = require(${JSON.stringify(path.join(ROOT, "db"))});
    try {
      db.getDb();
      const disableIndex = calls.indexOf("pragma:trusted_schema=off");
      const confirmIndex = calls.indexOf("pragma:trusted_schema");
      const firstSchemaReadIndex = calls.findIndex((call) => call.startsWith("prepare:"));
      const integrityCheckIndex = calls.indexOf("pragma:integrity_check");
      if (disableIndex !== 0 || confirmIndex !== 1
        || (firstSchemaReadIndex >= 0 && firstSchemaReadIndex < confirmIndex)
        || integrityCheckIndex < confirmIndex) {
        console.error(calls.join("|"));
        process.exitCode = 1;
      }
    } finally {
      db.closeDb();
      Database.prototype.pragma = originalPragma;
      Database.prototype.prepare = originalPrepare;
    }
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "true", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("main SQLite connection disables trusted schema", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-trusted-schema-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const db = require(${JSON.stringify(path.join(ROOT, "db"))});
    const connection = db.getDb();
    try {
      if (connection.pragma("trusted_schema", { simple: true }) !== 0) process.exitCode = 1;
    } finally { db.closeDb(); }
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "true", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("disabled SQLite storage does not create a database file", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-disabled-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const fs = require("node:fs");
    const db = require(${JSON.stringify(path.join(ROOT, "db"))});
    let code;
    try { db.getDb(); } catch (error) { code = error.code; }
    if (code !== "DATABASE_DISABLED" || fs.existsSync(process.env.DATABASE_URL)) process.exitCode = 1;
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "false", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("disabled SQLite storage blocks implicit schema migration", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-disabled-implicit-migrate-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const fs = require("node:fs");
    const { runMigrations } = require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))});
    let code;
    try { runMigrations({ backup: false }); } catch (error) { code = error.code; }
    if (code !== "DATABASE_DISABLED" || fs.existsSync(process.env.DATABASE_URL)) process.exitCode = 1;
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "false", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("explicit schema migration can initialize SQLite while app storage is disabled", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-disabled-migrate-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const db = require(${JSON.stringify(path.join(ROOT, "db"))});
    const { runMigrations } = require(${JSON.stringify(path.join(ROOT, "db", "migrations.js"))});
    runMigrations({ backup: false, allowWhenDisabled: true });
    let denied = false;
    try { db.getDb(); } catch (error) { denied = error.code === "DATABASE_DISABLED"; }
    db.closeDb();
    const Database = require("better-sqlite3");
    const verificationDb = new Database(process.env.DATABASE_URL, { readonly: true });
    const hasSchema = verificationDb.prepare("SELECT 1 FROM schema_migrations LIMIT 1").get()
      && verificationDb.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").get();
    verificationDb.close();
    if (!denied || !hasSchema) process.exitCode = 1;
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "false", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});

test("main SQLite connection fails closed when foreign-key integrity is broken", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-integrity-"));
  const databasePath = path.join(directory, "main.sqlite");
  const script = `
    const Database = require("better-sqlite3");
    const fixture = new Database(process.env.DATABASE_URL);
    fixture.pragma("foreign_keys = OFF");
    fixture.exec("CREATE TABLE parents (id TEXT PRIMARY KEY); CREATE TABLE children (parent_id TEXT REFERENCES parents(id)); INSERT INTO children(parent_id) VALUES ('orphan');");
    fixture.close();
    const db = require(${JSON.stringify(path.join(ROOT, "db"))});
    try {
      db.getDb();
      process.exitCode = 1;
    } catch (error) {
      if (error.code !== "DATABASE_INTEGRITY_FAILURE") process.exitCode = 1;
    } finally { db.closeDb(); }
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: { ...process.env, DB_ENABLED: "true", DATABASE_URL: databasePath },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
