"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const Database = require("better-sqlite3");
const { backupDatabase } = require("../db/backup");

test("issue 392 F167 creates a standalone SQLite snapshot that includes committed WAL data", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-f167-sqlite-backup-"));
  const databasePath = path.join(directory, "live.sqlite");
  const backupsDir = path.join(directory, "backups");
  const live = new Database(databasePath);
  t.after(() => {
    live.close();
    fs.rmSync(directory, { recursive: true, force: true });
  });

  live.exec("CREATE TABLE proof (value TEXT NOT NULL);");
  live.pragma("journal_mode = WAL");
  live.pragma("wal_autocheckpoint = 0");
  live.prepare("INSERT INTO proof(value) VALUES (?)").run("committed-in-wal");
  assert.equal(live.prepare("SELECT value FROM proof").get().value, "committed-in-wal");
  assert.equal(fs.existsSync(`${databasePath}-wal`), true, "the committed row remains in the live WAL");

  const result = backupDatabase({ databasePath, backupsDir });
  assert.equal(result.skipped, false);

  const snapshot = new Database(result.backupPath, { readonly: true, fileMustExist: true });
  try {
    assert.equal(snapshot.pragma("integrity_check", { simple: true }), "ok");
    assert.equal(snapshot.prepare("SELECT value FROM proof").get().value, "committed-in-wal");
    assert.equal(snapshot.pragma("journal_mode", { simple: true }), "delete", "the backup is standalone without a WAL sidecar");
  } finally {
    snapshot.close();
  }
});

test("SQLite backup files keep private Unix modes under umask 022", {
  skip: process.platform === "win32",
}, (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-f167-sqlite-backup-mode-"));
  const databasePath = path.join(directory, "private.sqlite");
  const backupsDir = path.join(directory, "backups");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));

  const previousUmask = process.umask(0o022);
  try {
    fs.mkdirSync(backupsDir);
    const source = new Database(databasePath);
    try {
      source.exec("CREATE TABLE proof (value TEXT NOT NULL);");
    } finally {
      source.close();
    }
    fs.chmodSync(databasePath, 0o600);
    assert.equal(fs.statSync(databasePath).mode & 0o777, 0o600);
    assert.equal(fs.statSync(backupsDir).mode & 0o777, 0o755);

    const result = backupDatabase({ databasePath, backupsDir });
    assert.equal(result.skipped, false);
    assert.equal(fs.statSync(result.backupPath).mode & 0o777, 0o600,
      "SQLite snapshot must stay private under a permissive process umask");
    assert.equal(fs.statSync(backupsDir).mode & 0o777, 0o700,
      "SQLite backup directory must stay private under a permissive process umask");
  } finally {
    process.umask(previousUmask);
  }
});
