const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const ROOT = path.join(__dirname, "..");

function copyMigrationRuntime(fixtureRoot) {
  for (const directory of ["db", "repositories"]) {
    fs.cpSync(path.join(ROOT, directory), path.join(fixtureRoot, directory), { recursive: true });
  }
  fs.mkdirSync(path.join(fixtureRoot, "services"), { recursive: true });
  fs.copyFileSync(path.join(ROOT, "services", "chunkUploadWindowsAcl.js"),
    path.join(fixtureRoot, "services", "chunkUploadWindowsAcl.js"));
  fs.mkdirSync(path.join(fixtureRoot, "src"), { recursive: true });
  for (const file of ["runtime-paths.js", "fs-atomic-rename.js"]) {
    fs.copyFileSync(path.join(ROOT, "src", file), path.join(fixtureRoot, "src", file));
  }
  fs.mkdirSync(path.join(fixtureRoot, "src", "services"), { recursive: true });
  for (const file of ["syncResumeAccountProof.js", "syncSqliteAccountWriteFence.js", "zk1PrivateSqlitePath.js",
    "auditHmacChain.js"]) {
    fs.copyFileSync(path.join(ROOT, "src", "services", file), path.join(fixtureRoot, "src", "services", file));
  }
}

test("SQLite JSON read fallback is disabled unless explicitly enabled", () => {
  const env = { ...process.env };
  delete env.DB_READ_FALLBACK_JSON;
  const defaultResult = spawnSync(process.execPath, ["-e", 'process.stdout.write(String(require("./db").isJsonReadFallbackEnabled()))'], {
    cwd: ROOT,
    env,
    encoding: "utf8",
  });
  assert.equal(defaultResult.status, 0, defaultResult.stderr || defaultResult.stdout);
  assert.equal(defaultResult.stdout, "false");

  const enabledResult = spawnSync(process.execPath, ["-e", 'process.stdout.write(String(require("./db").isJsonReadFallbackEnabled()))'], {
    cwd: ROOT,
    env: { ...env, DB_READ_FALLBACK_JSON: "true" },
    encoding: "utf8",
  });
  assert.equal(enabledResult.status, 0, enabledResult.stderr || enabledResult.stdout);
  assert.equal(enabledResult.stdout, "true");
});

test("JSON migration preserves trash and backup history in SQLite across restart", { timeout: 20_000 }, () => {
  const fixtureRoot = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-json-sqlite-migration-${require('node:crypto').randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-json-sqlite-migration-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(fixtureRoot);
  try {
    copyMigrationRuntime(fixtureRoot);
    fs.mkdirSync(path.join(fixtureRoot, "data"), { recursive: true });

    const trashItem = {
      id: "11111111-1111-4111-8111-111111111111",
      itemType: "file",
      originalFolderId: "root",
      originalFileName: "retained.txt",
      trashPath: "files/retained.txt",
      deletedAt: "2026-09-01T00:00:00.000Z",
      metadata: { marker: "legacy-trash" },
      restoreMetadata: { marker: "restore-state" },
      status: "trashed",
    };
    const backup = {
      id: "22222222-2222-4222-8222-222222222222",
      filename: "rootark-backup-2026-09-01.zip",
      type: "manual",
      status: "success",
      createdAt: "2026-09-01T01:00:00.000Z",
      finishedAt: "2026-09-01T01:00:02.000Z",
      sizeBytes: 1234,
      checksum: "a".repeat(64),
      metadata: { marker: "legacy-backup" },
    };
    fs.writeFileSync(path.join(fixtureRoot, "data", "trash-items.json"), JSON.stringify([trashItem]));
    fs.writeFileSync(path.join(fixtureRoot, "data", "backup-history.json"), JSON.stringify([backup]));

    const env = {
      ...process.env,
      DB_ENABLED: "true",
      DATABASE_URL: path.join(fixtureRoot, "data", "rootark.sqlite"),
      NODE_PATH: [path.join(ROOT, "node_modules"), process.env.NODE_PATH].filter(Boolean).join(path.delimiter),
    };
    const migrate = spawnSync(process.execPath, ["-e", [
      'const trashRepository = require("./repositories/trashRepository");',
      'const backupRepository = require("./repositories/backupRepository");',
      'const migrate = require("./db/migrate-json-to-sqlite").migrate;',
      'migrate();',
      'const importedTrash = trashRepository.getTrashItem("11111111-1111-4111-8111-111111111111");',
      'const importedBackup = backupRepository.getBackup("22222222-2222-4222-8222-222222222222");',
      'if (importedTrash?.status !== "trashed" || importedTrash?.deletedAt !== "2026-09-01T00:00:00.000Z" || importedTrash?.metadata?.marker !== "legacy-trash" || importedTrash?.restoreMetadata?.marker !== "restore-state" || importedBackup?.status !== "success" || importedBackup?.sizeBytes !== 1234 || importedBackup?.checksum !== "a".repeat(64) || importedBackup?.metadata?.marker !== "legacy-backup") throw new Error("Legacy records were not imported before re-run");',
      `trashRepository.saveTrashItem(${JSON.stringify({ ...trashItem, status: "restored", metadata: { marker: "sqlite-current" } })});`,
      `backupRepository.saveBackup(${JSON.stringify({ ...backup, status: "failed", metadata: { marker: "sqlite-current" } })});`,
      'migrate();',
      'require("./db").closeDb();',
    ].join(" ")], {
      cwd: fixtureRoot,
      env,
      encoding: "utf8",
    });
    assert.equal(migrate.status, 0, migrate.stderr || migrate.stdout);

    const read = spawnSync(process.execPath, ["-e", [
      'const trash = require("./repositories/trashRepository").getTrashItem("11111111-1111-4111-8111-111111111111");',
      'const backup = require("./repositories/backupRepository").getBackup("22222222-2222-4222-8222-222222222222");',
      'console.log(JSON.stringify({ trash, backup }));',
    ].join(" ")], { cwd: fixtureRoot, env, encoding: "utf8" });
    assert.equal(read.status, 0, read.stderr || read.stdout);
    const records = JSON.parse(read.stdout.trim().split(/\r?\n/).at(-1));
    assert.equal(records.trash.metadata.marker, "sqlite-current");
    assert.equal(records.trash.restoreMetadata.marker, "restore-state");
    assert.equal(records.trash.status, "restored");
    assert.equal(records.backup.filename, backup.filename);
    assert.equal(records.backup.checksum, backup.checksum);
    assert.equal(records.backup.metadata.marker, "sqlite-current");
    assert.equal(records.backup.status, "failed");
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true });
  }
});

test("issue 392 explicit JSON import commits repository writes while SQLite is disabled", { timeout: 20_000 }, () => {
  const fixtureRoot = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-json-migration-disabled-${require("node:crypto").randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-json-migration-disabled-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(fixtureRoot);
  try {
    copyMigrationRuntime(fixtureRoot);
    fs.mkdirSync(path.join(fixtureRoot, "data"), { recursive: true });
    const env = {
      ...process.env,
      DB_ENABLED: "false",
      DB_WRITE_LEGACY_JSON: "false",
      DATABASE_URL: path.join(fixtureRoot, "data", "rootark.sqlite"),
      NODE_PATH: [path.join(ROOT, "node_modules"), process.env.NODE_PATH].filter(Boolean).join(path.delimiter),
    };
    const script = [
      'const database = require("./db");',
      'const migrate = require("./db/migrate-json-to-sqlite").migrate;',
      'try {',
      '  migrate();',
      '  const db = database.getDb({ allowWhenDisabled: true });',
      '  if (!db.prepare("SELECT id FROM folders WHERE id=?").get("root")) throw new Error("Imported root folder missing");',
      '  migrate();',
      '  try { database.getDb(); throw new Error("ordinary SQLite access bypassed DB_ENABLED=false"); }',
      '  catch (error) { if (error.code !== "DATABASE_DISABLED") throw error; }',
      '} finally { database.closeDb(); }',
    ].join(" ");
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: fixtureRoot,
      env,
      encoding: "utf8",
      timeout: 15_000,
      windowsHide: true,
    });
    const output = `${result.stderr || ""}\n${result.stdout || ""}`
      .split(fixtureRoot).join("<fixture>")
      .split(fixtureRoot.replaceAll("\\", "/")).join("<fixture>");
    assert.equal(result.status, 0, result.error?.message || output);
  } finally {
    fs.rmSync(fixtureRoot, { recursive: true, force: true, maxRetries: 4 });
  }
});
