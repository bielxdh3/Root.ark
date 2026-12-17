"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

test("explicit JSON migration forwards disabled-storage opt-in to schema migrations", () => {
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-json-migrate-disabled-"));
  fs.mkdirSync(path.join(fixtureRoot, "data"), { recursive: true });
  const script = `
    const Module = require("node:module");
    const path = require("node:path");
    const importerPath = ${JSON.stringify(path.join(ROOT, "db", "migrate-json-to-sqlite.js"))};
    const rootDir = process.env.JSON_MIGRATION_FIXTURE_ROOT;
    const connection = {
      prepare(sql) {
        if (sql.includes("SELECT type FROM sqlite_master WHERE name = ?")) return { get: () => null };
        if (sql.includes("SELECT name FROM sqlite_master WHERE type = 'table'")) return { all: () => [] };
        throw new Error("Unexpected query before schema migration: " + sql);
      },
    };
    const db = {
      ROOT_DIR: rootDir,
      getDb({ allowWhenDisabled = false } = {}) {
        if (!allowWhenDisabled && process.env.DB_ENABLED !== "true") {
          throw Object.assign(new Error("SQLite storage is disabled"), { code: "DATABASE_DISABLED" });
        }
        return connection;
      },
      getDatabasePath() { return path.join(rootDir, "data", "root.sqlite"); },
      isStrictSyncModeObserved() { return false; },
    };
    let migrationOptions;
    const originalLoad = Module._load;
    Module._load = function(request, parent, isMain) {
      if (parent && parent.filename === importerPath) {
        if (request === "./index") return db;
        if (request === "./migrations") {
          return {
            runMigrations(options) {
              migrationOptions = options;
              db.getDb({ allowWhenDisabled: options?.allowWhenDisabled === true });
              throw Object.assign(new Error("stop after schema authorization"), { code: "TEST_STOP" });
            },
          };
        }
        if (request === "better-sqlite3") return class DatabaseStub {};
        if (request === "../repositories/jsonAuditArchiveStore") {
          return { forEachArchivedAuditForMigration() {} };
        }
        if (request === "../repositories/jsonAuditLock") {
          return { withJsonAuditLock(callback) { return callback(); } };
        }
        if (request === "./jsonMigrationUsers") {
          return { selectUsersForMigration(_localUsers, users) { return users; } };
        }
        if (request.startsWith("../repositories/")) return {};
      }
      return originalLoad.call(this, request, parent, isMain);
    };
    try {
      require(importerPath).migrate();
      process.stdout.write("RESULT:" + JSON.stringify({ errorCode: "NO_ERROR", migrationOptions }));
    } catch (error) {
      process.stdout.write("RESULT:" + JSON.stringify({ errorCode: error.code || null, migrationOptions }));
    }
  `;

  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: {
        ...process.env,
        DB_ENABLED: "false",
        DATABASE_URL: path.join(fixtureRoot, "data", "root.sqlite"),
        JSON_MIGRATION_FIXTURE_ROOT: fixtureRoot,
      },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const output = result.stdout.split("\n").find((line) => line.startsWith("RESULT:"));
    assert.ok(output, result.stdout);
    assert.deepEqual(JSON.parse(output.slice("RESULT:".length)), {
      errorCode: "TEST_STOP",
      migrationOptions: { allowWhenDisabled: true },
    });
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true });
  }
});
