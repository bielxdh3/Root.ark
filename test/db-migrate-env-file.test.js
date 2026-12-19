"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

test("db:migrate loads DB_ENABLED from the local .env before its storage guard", () => {
  const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-db-migrate-env-"));
  const databasePath = path.join(fixtureRoot, "root.sqlite");
  fs.writeFileSync(path.join(fixtureRoot, ".env"), "DB_ENABLED=true\n");

  const env = {
    PATH: process.env.PATH,
    TEMP: process.env.TEMP,
    TMP: process.env.TMP,
    DATABASE_URL: databasePath,
  };
  if (process.env.NODE_PATH) env.NODE_PATH = process.env.NODE_PATH;
  if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
  if (process.env.WINDIR) env.WINDIR = process.env.WINDIR;

  try {
    const result = spawnSync(process.execPath, [path.join(ROOT, "db", "migrations.js")], {
      cwd: fixtureRoot,
      env,
      encoding: "utf8",
      timeout: 30_000,
    });
    assert.equal(result.status, 0, result.stderr || result.stdout);
    assert.ok(fs.statSync(databasePath).size > 0, "migration CLI should create the configured SQLite database");
    assert.match(result.stdout, /Migration aplicada:/);
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true });
  }
});
