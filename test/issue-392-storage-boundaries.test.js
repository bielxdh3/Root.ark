const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const Database = require("better-sqlite3");
const { backupDatabase } = require("../db/backup");

const ROOT = path.resolve(__dirname, "..");

function runIsolatedDatabaseScript(script) {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-storage-"));
  try {
    for (const directory of ["db", "repositories"]) {
      fs.cpSync(path.join(ROOT, directory), path.join(fixture, directory), { recursive: true });
    }
    fs.mkdirSync(path.join(fixture, "data"), { recursive: true });
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: fixture,
      env: {
        ...process.env,
        DB_ENABLED: "true",
        DATABASE_URL: path.join(fixture, "data", "rootark.sqlite"),
        NODE_PATH: process.env.NODE_PATH || path.join(ROOT, "node_modules"),
      },
      encoding: "utf8",
      timeout: 20_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
  } finally {
    fs.rmSync(fixture, { recursive: true, force: true });
  }
}

test("issue 392 F023 keeps legacy public-link lookup after migration without raw-key storage", {
  timeout: 30_000,
}, () => {
  runIsolatedDatabaseScript(`
    const assert = require("node:assert/strict");
    const crypto = require("node:crypto");
    const database = require("./db");
    const migrations = require("./db/migrations");
    migrations.runMigrations({ backup: false });
    const db = database.getDb();
    const timestamp = "2026-01-01T00:00:00.000Z";
    db.prepare("INSERT INTO folders (id, name, created_by, created_at, updated_at, allowed_users_json, is_root) VALUES (?, ?, ?, ?, ?, ?, ?)")
      .run("root", "Files", "system", timestamp, timestamp, "[]", 1);
    const rawKey = crypto.randomBytes(24).toString("hex");
    db.prepare("INSERT INTO public_links (token, folder_id, file_name, created_at, expires_at) VALUES (?, ?, ?, ?, ?)")
      .run(rawKey, "root", "fixture.txt", timestamp, "2027-01-01T00:00:00.000Z");

    migrations.runMigrations({ backup: false });

    const stored = db.prepare("SELECT token FROM public_links WHERE file_name=?").get("fixture.txt");
    assert.ok(stored && stored.token !== rawKey,
      "the migrated database must not retain the original public-link token");
    assert.ok(/^L[a-f0-9]{64}$/.test(stored.token),
      "the migrated key must be a fixed-size verifier");
    const link = require("./repositories/publicLinksRepository").getPublicLinkByToken(rawKey);
    assert.equal(link?.fileName, "fixture.txt",
      "the original URL token must continue to resolve through its verifier");
    database.closeDb();
  `);
});

test("issue 392 F167 preserves WAL-backed rows in a standalone migration snapshot", () => {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue392-backup-"));
  const databasePath = path.join(fixture, "source.sqlite");
  const backupsDir = path.join(fixture, "backups");
  const source = new Database(databasePath);
  try {
    source.pragma("journal_mode = WAL");
    source.pragma("wal_autocheckpoint = 0");
    source.exec("CREATE TABLE snapshot_probe (value TEXT NOT NULL);");
    source.prepare("INSERT INTO snapshot_probe(value) VALUES (?)").run("pending-wal-row");
    assert.ok(fs.existsSync(`${databasePath}-wal`), "the fixture must retain a live WAL");

    const result = backupDatabase({ databasePath, backupsDir });
    assert.equal(result.skipped, false);
    const snapshot = new Database(result.backupPath, { readonly: true, fileMustExist: true });
    try {
      assert.equal(snapshot.pragma("integrity_check", { simple: true }), "ok");
      const table = snapshot.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name=?")
        .get("snapshot_probe");
      assert.ok(table, "the standalone snapshot must retain the source schema");
      assert.equal(snapshot.prepare("SELECT value FROM snapshot_probe").get()?.value,
        "pending-wal-row",
        "the standalone snapshot must contain the committed WAL row");
    } finally {
      snapshot.close();
    }
  } finally {
    source.close();
    fs.rmSync(fixture, { recursive: true, force: true });
  }
});
