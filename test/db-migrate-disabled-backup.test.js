"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

test("issue 392 disabled SQLite migration preserves existing backup retention", () => {
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-migrate-disabled-"));
  const databasePath = path.join(fixtureRoot, "root.sqlite");
  const backupsDir = path.join(fixtureRoot, "backups");
  const existingBackup = "rootark-2020-01-01T00-00-00-000Z.sqlite";
  fs.mkdirSync(backupsDir, { recursive: true });
  fs.writeFileSync(databasePath, "synthetic database fixture");
  fs.writeFileSync(path.join(backupsDir, existingBackup), "prior backup fixture");
  fs.utimesSync(path.join(backupsDir, existingBackup), new Date("2020-01-01T00:00:00Z"), new Date("2020-01-01T00:00:00Z"));

  const script = `
    const Module = require("node:module");
    const migrationsPath = ${JSON.stringify(path.join(ROOT, "db", "migrations.js"))};
    const backupsDir = process.env.DB_MIGRATION_TEST_BACKUPS_DIR;
    const originalLoad = Module._load;
    Module._load = function(request, parent, isMain) {
      if (request === "better-sqlite3") return class DatabaseStub {};
      if (parent && parent.filename === migrationsPath && request === "./backup") {
        const backup = originalLoad.call(this, request, parent, isMain);
        return {
          ...backup,
          backupDatabase(options) {
            return backup.backupDatabase({ ...options, backupsDir });
          },
        };
      }
      return originalLoad.call(this, request, parent, isMain);
    };
    let errorCode = null;
    try {
      require(migrationsPath).runMigrations();
    } catch (error) {
      errorCode = error.code || null;
    }
    process.stdout.write("RESULT:" + JSON.stringify({ errorCode }));
  `;

  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: ROOT,
      env: {
        ...process.env,
        DB_ENABLED: "false",
        DB_BACKUP_RETENTION: "1",
        DATABASE_URL: databasePath,
        DB_MIGRATION_TEST_BACKUPS_DIR: backupsDir,
      },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    const output = result.stdout.split("\n").find((line) => line.startsWith("RESULT:"));
    assert.ok(output, result.stdout);
    assert.deepEqual(JSON.parse(output.slice("RESULT:".length)), { errorCode: "DATABASE_DISABLED" });
    assert.deepEqual(fs.readdirSync(backupsDir), [existingBackup]);
    assert.equal(fs.readFileSync(path.join(backupsDir, existingBackup), "utf8"), "prior backup fixture");
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true });
  }
});
