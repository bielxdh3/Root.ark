const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const ROOT = path.resolve(__dirname, "..");

function withMigrationFixture(run) {
  const fixture = process.platform === "win32"
    ? path.join(process.env.LOCALAPPDATA || os.homedir(), `rootark-json-migration-rerun-${require('node:crypto').randomUUID()}`)
    : fs.mkdtempSync(path.join(os.tmpdir(), "rootark-json-migration-rerun-"));
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(fixture);
  try {
    for (const directory of ["db", "repositories"]) {
      fs.cpSync(path.join(ROOT, directory), path.join(fixture, directory), { recursive: true });
    }
    for (const file of [
      "services/chunkUploadWindowsAcl.js",
      "src/runtime-paths.js",
      "src/fs-atomic-rename.js",
      "src/services/syncResumeAccountProof.js",
      "src/services/syncSqliteAccountWriteFence.js",
      "src/services/zk1PrivateSqlitePath.js",
      "src/services/auditHmacChain.js",
    ]) {
      const destination = path.join(fixture, file);
      fs.mkdirSync(path.dirname(destination), { recursive: true });
      fs.copyFileSync(path.join(ROOT, file), destination);
    }
    fs.mkdirSync(path.join(fixture, "data"));
    const env = {
      ...process.env,
      DB_ENABLED: "true",
      DATABASE_URL: path.join(fixture, "data", "rootark.sqlite"),
      NODE_PATH: process.env.NODE_PATH || path.join(ROOT, "node_modules"),
    };
    const execute = (script) => spawnSync(process.execPath, ["-e", script], {
      cwd: fixture, env, encoding: "utf8", timeout: 20_000,
    });
    run({ fixture, execute });
  } finally {
    fs.rmSync(fixture, { recursive: true, force: true });
  }
}

test("JSON migration rerun leaves SQLite account CAS and updated account intact", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "users.json"), JSON.stringify([
      { username: "alice", password: "old-hash", role: "user", permissions: { read: true } },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const accounts = require('./repositories/usersRepository');
      migrate();
      const first = accounts.loadUsers()[0];
      assert.equal(first.storageRevision, 0);
      accounts.saveUsers([{ ...first, password: 'new-hash', permissions: { write: true } }]);
      const current = accounts.loadUsers()[0];
      assert.equal(current.storageRevision, 1);
      const beforeBackups = require('node:fs').readdirSync('./data/backups', { recursive: true }).sort();
      migrate();
      assert.deepEqual(require('node:fs').readdirSync('./data/backups', { recursive: true }).sort(), beforeBackups);
      const after = accounts.loadUsers()[0];
      assert.equal(after.storageRevision, 1);
      assert.equal(after.password, 'new-hash');
      assert.deepEqual(after.permissions, { write: true });
      assert.throws(() => accounts.saveUsers([first]), /storage revision conflict/i);
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("JSON migration rerun preserves later action history and folder changes", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "actions-history.json"), JSON.stringify([
      { id: "initial-action", action: "upload", actor: "alice", timestamp: "2026-01-01T00:00:00.000Z" },
    ]));
    fs.writeFileSync(path.join(fixture, "data", "folders.json"), JSON.stringify([
      { id: "root", name: "Arquivos atuais", isRoot: true, createdAt: "2026-01-01T00:00:00.000Z" },
      { id: "project", name: "Legacy folder", createdAt: "2026-01-01T00:00:00.000Z" },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const actions = require('./repositories/actionHistoryRepository');
      const folders = require('./repositories/foldersRepository');
      migrate();
      actions.saveActionHistory([...actions.loadActionHistory(),
        { id: 'new-action', action: 'rename', actor: 'alice', timestamp: '2026-01-02T00:00:00.000Z' }]);
      const nextFolders = folders.loadFolders().map((folder) => folder.id === 'project'
        ? { ...folder, name: 'Updated in SQLite' } : folder);
      folders.saveFolders(nextFolders);
      migrate();
      assert.deepEqual(new Set(actions.loadActionHistory().map((entry) => entry.id)),
        new Set(['initial-action', 'new-action']));
      assert.equal(folders.loadFolders().find((folder) => folder.id === 'project').name, 'Updated in SQLite');
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("issue #472 migration backfills account shares without rewriting existing file ownership", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "users.json"), JSON.stringify([
      { username: "alice", password: "legacy-hash", role: "user", permissions: { listFiles: true } },
      { username: "bob", password: "legacy-hash", role: "user", permissions: { listFiles: true } },
    ]));
    fs.writeFileSync(path.join(fixture, "data", "folders.json"), JSON.stringify([
      { id: "root", name: "Personal files", isRoot: true, createdBy: "sistema" },
    ]));
    fs.writeFileSync(path.join(fixture, "data", "file-permissions.json"), JSON.stringify({
      "root/legacy.txt": { folderId: "root", fileName: "legacy.txt", owner: "alice", public: true, users: {} },
      "root/orphan.txt": { folderId: "root", fileName: "orphan.txt", public: true, users: {} },
    }));
    fs.mkdirSync(path.join(fixture, "uploads"), { recursive: true });
    fs.writeFileSync(path.join(fixture, "uploads", "legacy.txt"), "existing owner bytes\n");
    fs.writeFileSync(path.join(fixture, "uploads", "orphan.txt"), "existing ownerless bytes\n");

    const result = execute(`
      const assert = require('node:assert/strict');
      const fs = require('node:fs');
      const { getDb } = require('./db');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const permissions = require('./repositories/filePermissionsRepository');
      migrate();
      const db = getDb();
      assert.ok(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='account_shares'").get(),
        'SQLite migration must create account-share storage');
      assert.equal(permissions.loadFilePermissions()['root/legacy.txt'].owner, 'alice');
      assert.equal(Object.hasOwn(permissions.loadFilePermissions()['root/orphan.txt'], 'owner'), false);

      // Simulate a database imported by the previous release, before account-wide
      // shares had their own SQLite table and import marker.
      db.exec('DELETE FROM account_shares');
      db.exec('DROP TABLE legacy_json_sqlite_account_shares_import');
      permissions.saveFilePermissions({
        'root/legacy.txt': { folderId: 'root', fileName: 'legacy.txt', owner: 'sqlite-current', public: false, users: {} },
        'root/orphan.txt': { folderId: 'root', fileName: 'orphan.txt', public: true, users: {} },
      });
      fs.writeFileSync('./data/account-shares.json', JSON.stringify({
        alice: { users: { bob: { read: true } }, groupIds: [], updatedAt: '2026-12-29T12:00:00.000Z' },
      }));
      migrate();

      const imported = db.prepare('SELECT share_json FROM account_shares WHERE owner_username=?').get('alice');
      assert.deepEqual(JSON.parse(imported.share_json), {
        users: { bob: { read: true } }, groupIds: [], updatedAt: '2026-12-29T12:00:00.000Z',
      });
      assert.equal(permissions.loadFilePermissions()['root/legacy.txt'].owner, 'sqlite-current',
        'the one-time account-share backfill must not replay or reassign existing files');
      assert.equal(Object.hasOwn(permissions.loadFilePermissions()['root/orphan.txt'], 'owner'), false,
        'ownerless records must remain ownerless for the existing administrator policy');

      const shares = require('./repositories/accountSharesRepository');
      shares.saveAccountShares({
        alice: { users: { bob: { read: true, edit: true } }, groupIds: [], updatedAt: 'sqlite-current' },
      });
      migrate();
      const afterRerun = db.prepare('SELECT share_json FROM account_shares WHERE owner_username=?').get('alice');
      assert.deepEqual(JSON.parse(afterRerun.share_json), {
        users: { bob: { read: true, edit: true } }, groupIds: [], updatedAt: 'sqlite-current',
      }, 'a repeated import must not replace current SQLite shares with their older JSON source');
      assert.equal(fs.readFileSync('./uploads/legacy.txt', 'utf8'), 'existing owner bytes\\n');
      assert.equal(fs.readFileSync('./uploads/orphan.txt', 'utf8'), 'existing ownerless bytes\\n');
      assert.equal(fs.existsSync('./data/account-shares.json'), true, 'the migration must preserve its JSON source');
      require('./db').closeDb();
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("issue #472 SQLite startup imports account shares once and ignores stale JSON after revocation", { timeout: 60_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    const auditHmacKey = require("node:crypto").randomBytes(32).toString("hex");
    const legacyShares = {
      "owner-a": { users: { "viewer-b": { read: true } }, groupIds: [], updatedAt: "2026-12-29T12:00:00.000Z" },
    };
    fs.writeFileSync(path.join(fixture, "data", "account-shares.json"), JSON.stringify(legacyShares));

    const oldDatabase = execute(`
      const { getDb } = require('./db');
      const { MIGRATIONS } = require('./db/migrations');
      const db = getDb();
      for (const migration of MIGRATIONS.filter((entry) => entry.version <= 13)) {
        db.transaction(() => {
          migration.up(db);
          db.prepare('INSERT INTO schema_migrations (version,name,applied_at) VALUES (?,?,?)')
            .run(migration.version, migration.name, new Date().toISOString());
        }).immediate();
      }
      require('./db').closeDb();
    `);
    assert.equal(oldDatabase.status, 0, oldDatabase.stderr || oldDatabase.stdout);

    const startServerAndAssertShares = (expectedRows) => execute(`
      const assert = require('node:assert/strict');
      const crypto = require('node:crypto');
      process.env.NODE_ENV = 'test';
      process.env.DB_ENABLED = 'true';
      process.env.DB_READ_FALLBACK_JSON = 'false';
      process.env.DB_WRITE_LEGACY_JSON = 'false';
      process.env.DB_AUTO_BACKUP_ON_START = 'false';
      process.env.PORT = '0';
      process.env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS = 'true';
      process.env.JWT_SECRET = crypto.randomBytes(48).toString('base64url');
      process.env.AUDIT_HMAC_KEY = ${JSON.stringify(auditHmacKey)};
      delete process.env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
      const serverReady = new Promise((resolve, reject) => {
        const originalLog = console.log;
        const timeout = setTimeout(() => {
          console.log = originalLog;
          const error = new Error('Issue #472 server listen timed out');
          error.code = 'ISSUE472_SERVER_LISTEN_TIMEOUT';
          reject(error);
        }, 15_000);
        console.log = (...args) => {
          originalLog(...args);
          if (typeof args[0] === 'string' && args[0].startsWith('Servidor rodando em http://')) {
            console.log = originalLog;
            clearTimeout(timeout);
            resolve();
          }
        };
      });
      require(${JSON.stringify(path.join(ROOT, "server.js"))});
      serverReady.then(() => {
        const dbModule = require(${JSON.stringify(path.join(ROOT, "db"))});
        const db = dbModule.getDb();
        let verified = false;
        try {
          const rows = db.prepare('SELECT owner_username, share_json FROM account_shares ORDER BY owner_username')
            .all().map((row) => ({ owner: row.owner_username, share: JSON.parse(row.share_json) }));
          assert.deepEqual(rows, ${JSON.stringify(expectedRows)});
          assert.equal(db.prepare('SELECT version FROM legacy_json_sqlite_account_shares_import WHERE id=1').get()?.version, 1);
          verified = true;
        } catch (_) {
          console.error('ISSUE472_STARTUP_SHARE_STATE_ASSERTION_FAILED');
        } finally { dbModule.closeDb(); }
        process.exit(verified ? 0 : 1);
      }, (error) => {
        console.error(error.code === 'ISSUE472_SERVER_LISTEN_TIMEOUT'
          ? error.code : 'ISSUE472_SERVER_START_FAILED');
        process.exit(1);
      });
    `);

    const imported = startServerAndAssertShares([
      { owner: "owner-a", share: legacyShares["owner-a"] },
    ]);
    assert.equal(imported.status, 0, "initial startup import child did not exit successfully");

    const revoke = execute(`
      const { getDb } = require('./db');
      getDb().prepare('DELETE FROM account_shares WHERE owner_username=?').run('owner-a');
      require('./db').closeDb();
    `);
    assert.equal(revoke.status, 0, revoke.stderr || revoke.stdout);

    const restarted = startServerAndAssertShares([]);
    assert.equal(restarted.status, 0, "restart with stale account-share JSON did not exit successfully");
  });
});

test("issue #472 failed unseeded startup leaves JSON share migration recoverable", { timeout: 60_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    const auditHmacKey = require("node:crypto").randomBytes(32).toString("hex");
    const legacyUsers = [
      { username: "owner-a", password: "fixture-hash", role: "user", permissions: { listFiles: true } },
    ];
    const legacyShares = {
      "owner-a": { users: { "viewer-b": { read: true } }, groupIds: [], updatedAt: "2026-12-29T12:00:00.000Z" },
    };
    fs.writeFileSync(path.join(fixture, "data", "users.local.json"), JSON.stringify(legacyUsers));
    fs.writeFileSync(path.join(fixture, "data", "account-shares.json"), JSON.stringify(legacyShares));

    const failedStart = execute(`
      process.env.NODE_ENV = 'test';
      process.env.DB_ENABLED = 'true';
      process.env.DB_READ_FALLBACK_JSON = 'false';
      process.env.DB_WRITE_LEGACY_JSON = 'false';
      process.env.DB_AUTO_BACKUP_ON_START = 'false';
      process.env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS = 'false';
      delete process.env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
      process.env.JWT_SECRET = require('node:crypto').randomBytes(48).toString('base64url');
      process.env.AUDIT_HMAC_KEY = ${JSON.stringify(auditHmacKey)};
      try {
        require(${JSON.stringify(path.join(ROOT, "server.js"))});
        console.error('ISSUE472_UNSEEDED_STARTUP_DID_NOT_FAIL');
        process.exit(1);
      } catch (error) {
        const expected = error?.message === 'No users are configured. Provide an explicit user seed or enable local development bootstrap.';
        try { require('./db').closeDb(); } catch { /* startup may fail before the database opens */ }
        if (!expected) console.error('ISSUE472_UNEXPECTED_STARTUP_FAILURE');
        process.exit(expected ? 0 : 1);
      }
    `);
    assert.equal(failedStart.status, 0, "unseeded startup did not stop at the expected user bootstrap check");

    const migrated = execute(`
      const assert = require('node:assert/strict');
      process.env.AUDIT_HMAC_KEY = ${JSON.stringify(auditHmacKey)};
      const { migrate } = require('./db/migrate-json-to-sqlite');
      try {
        migrate();
        const db = require('./db').getDb();
        const users = require('./repositories/usersRepository').loadUsers();
        const row = db.prepare('SELECT share_json FROM account_shares WHERE owner_username=?').get('owner-a');
        assert.deepEqual(users.map(({ username }) => username), ['owner-a']);
        assert.deepEqual(JSON.parse(row.share_json), ${JSON.stringify(legacyShares["owner-a"])});
        assert.equal(db.prepare('SELECT version FROM legacy_json_sqlite_account_shares_import WHERE id=1').get()?.version, 1);
      } catch (error) {
        const message = String(error?.message || error?.name || 'migration failed')
          .replaceAll(String.fromCharCode(92), '/')
          .split('/').slice(-3).join('/').slice(0, 240);
        console.error('ISSUE472_JSON_MIGRATION_FAILED:' + message);
        process.exitCode = 1;
      } finally {
        try { require('./db').closeDb(); } catch { /* migration may fail before the database opens */ }
      }
    `);
    const migrationFailure = String(migrated.stderr || "").split(/\r?\n/)
      .find((line) => line.startsWith("ISSUE472_JSON_MIGRATION_FAILED:"));
    assert.equal(migrated.status, 0, migrationFailure || "JSON migration did not recover after the rejected startup");
  });
});

test("issue #472 SQLite upgrade does not backfill legacy folder group grants", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "folders.json"), JSON.stringify([
      { id: "root", name: "Arquivos atuais", isRoot: true, createdBy: "sistema" },
      {
        id: "team-space",
        name: "Pastas antigas",
        createdBy: "alice",
        allowedUsers: [],
        groupIds: ["stale-revoked-group"],
      },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const { getDb } = require('./db');
      const { MIGRATIONS, runMigrations } = require('./db/migrations');
      const db = getDb();
      for (const migration of MIGRATIONS.filter((entry) => entry.version <= 13)) {
        db.transaction(() => {
          migration.up(db);
          db.prepare('INSERT INTO schema_migrations (version,name,applied_at) VALUES (?,?,?)')
            .run(migration.version, migration.name, new Date().toISOString());
        }).immediate();
      }
      db.prepare('INSERT INTO folders '
        + '(id, name, created_by, created_at, updated_at, allowed_users_json, is_root, expires_at, deleted_at) '
        + 'VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)')
        .run('team-space', 'Pastas antigas', 'alice', '2026-12-01T00:00:00.000Z',
          '2026-12-01T00:00:00.000Z', '[]', 0);

      const legacy = JSON.parse(require('node:fs').readFileSync('./data/folders.json', 'utf8'));
      assert.deepEqual(legacy.find((folder) => folder.id === 'team-space').groupIds, ['stale-revoked-group']);
      runMigrations({ backup: false });
      assert.equal(db.prepare('SELECT version FROM schema_migrations WHERE version=14').get()?.version, 14);
      const current = require('./repositories/foldersRepository').loadFolders()
        .find((folder) => folder.id === 'team-space');
      assert.deepEqual(current.groupIds, [], 'schema upgrade must deny when SQLite has no current grant');
      assert.equal(current.name, 'Pastas antigas', 'the upgrade preserves current folder data');
      require('./db').closeDb();
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("JSON migration refuses changed source without modifying imported SQLite data", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    const source = path.join(fixture, "data", "users.json");
    fs.writeFileSync(source, JSON.stringify([{ username: "alice", password: "original" }]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const fs = require('node:fs');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const users = require('./repositories/usersRepository');
      migrate();
      fs.writeFileSync('./data/users.json', JSON.stringify([{ username: 'alice', password: 'changed' }]));
      assert.throws(() => migrate(), /JSON source changed after import/i);
      assert.equal(users.loadUsers()[0].password, 'original');
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("JSON migration refuses pre-existing SQLite rows without an import marker", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "users.json"), JSON.stringify([
      { username: "alice", password: "legacy" },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      require('./db/migrations').runMigrations({ backup: false });
      const users = require('./repositories/usersRepository');
      users.saveUsers([{ username: 'alice', password: 'sqlite-current' }]);
      assert.throws(() => require('./db/migrate-json-to-sqlite').migrate(),
        /pre-existing SQLite data without an import marker/i);
      assert.equal(users.loadUsers()[0].password, 'sqlite-current');
      assert.equal(require('node:fs').existsSync('./data/backups'), false);
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("JSON migration refuses an already imported unmarked legacy database", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "users.json"), JSON.stringify([
      { username: "alice", password: "original" },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const { getDb } = require('./db');
      migrate();
      const beforeBackups = require('node:fs').readdirSync('./data/backups', { recursive: true }).sort();
      getDb().exec('DROP TABLE legacy_json_sqlite_import');
      assert.throws(() => migrate(), /pre-existing SQLite data without an import marker/i);
      assert.equal(require('./repositories/usersRepository').loadUsers()[0].password, 'original');
      assert.deepEqual(require('node:fs').readdirSync('./data/backups', { recursive: true }).sort(), beforeBackups);
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});

test("JSON migration refuses a corrupted import marker without modifying account state", { timeout: 30_000 }, () => {
  withMigrationFixture(({ fixture, execute }) => {
    fs.writeFileSync(path.join(fixture, "data", "users.json"), JSON.stringify([
      { username: "alice", password: "original" },
    ]));
    const result = execute(`
      const assert = require('node:assert/strict');
      const { migrate } = require('./db/migrate-json-to-sqlite');
      const { getDb } = require('./db');
      migrate();
      getDb().exec('DELETE FROM legacy_json_sqlite_import');
      assert.throws(() => migrate(), /Invalid JSON migration import marker/i);
      assert.equal(require('./repositories/usersRepository').loadUsers()[0].password, 'original');
    `);
    assert.equal(result.status, 0, result.stderr || result.stdout);
  });
});
