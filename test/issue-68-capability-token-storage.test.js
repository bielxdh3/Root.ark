"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const CAPABILITY_TOKEN = /^C[a-f0-9]{47}$/;
const STORAGE_DOMAIN = "rootark:share-capability:v1\0";

function storageKey(token) {
  return `C${crypto.createHash("sha256").update(STORAGE_DOMAIN).update(token).digest("hex")}`;
}

function openFixture(t, { throughVersion = Infinity } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-capability-token-storage-"));
  const previous = { DB_ENABLED: process.env.DB_ENABLED, DATABASE_URL: process.env.DATABASE_URL };
  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = path.join(dir, "rootark.sqlite");
  const { closeDb, getDb } = require("../db");
  const { MIGRATIONS, runMigrations } = require("../db/migrations");
  const db = getDb();
  if (Number.isFinite(throughVersion)) {
    for (const migration of MIGRATIONS.filter((item) => item.version <= throughVersion)) {
      db.transaction(() => {
        migration.up(db);
        db.prepare("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)")
          .run(migration.version, migration.name, new Date().toISOString());
      })();
    }
  } else {
    runMigrations({ backup: false });
  }
  t.after(() => {
    closeDb();
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return { db, dir, migrations: MIGRATIONS, runMigrations };
}

function seedLink(db, token, metadata = {}) {
  db.prepare(`INSERT INTO folders
    (id, name, created_at, updated_at, allowed_users_json, is_root)
    VALUES ('root', 'Root', ?, ?, '[]', 1)
    ON CONFLICT(id) DO NOTHING`).run(new Date().toISOString(), new Date().toISOString());
  db.prepare(`INSERT INTO public_links
    (token, folder_id, file_name, created_by, created_at, expires_at,
      max_views, views, password_hash, metadata_json, permissions_json, revoked_at)
    VALUES (?, 'root', 'safe.txt', 'owner', ?, ?, 0, 0, NULL, ?, '["download"]', NULL)`)
    .run(token, new Date().toISOString(), new Date(Date.now() + 60 * 60_000).toISOString(),
      JSON.stringify({ fileName: "safe.txt", folderId: "root", createdBy: "owner", ...metadata }));
}

function capabilityLink(overrides = {}) {
  return {
    fileName: "safe.txt",
    folderId: "root",
    shareKind: "capability-v1",
    resourceBinding: { version: 2, folderId: "root", fileName: "safe.txt", identity: "e".repeat(64) },
    createdBy: "owner",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    permissions: ["download"],
    maxViews: 0,
    maxDownloads: 2,
    views: 0,
    downloads: 0,
    capabilitySessions: {},
    activeViewers: {},
    ...overrides,
  };
}

test("issue 68: SQLite stores capability verifiers and continues to resolve the original URL token", (t) => {
  const { db } = openFixture(t);
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"a".repeat(47)}`;
  const created = repository.createCapability(token, capabilityLink());
  assert.equal(created.status, "ok");

  const persisted = db.prepare("SELECT token, metadata_json FROM public_links").get();
  assert.equal(persisted.token, storageKey(token), "the row key is the domain-separated verifier");
  assert.equal(db.prepare("SELECT 1 FROM public_links WHERE token = ?").get(token), undefined,
    "the raw bearer must not be present as a SQLite token key");
  assert.equal(JSON.stringify(persisted).includes(token), false,
    "capability metadata must not duplicate the bearer");
  assert.equal(repository.getPublicLinkByToken(token)?.shareKind, "capability-v1",
    "the existing share URL remains the lookup input");
  assert.equal(repository.loadPublicLinks()[storageKey(token)]?.shareKind, "capability-v1");
});

test("issue 68: migration is transactional, idempotent, preserves old links, and leaves lowercase shares unchanged", (t) => {
  const { db, migrations, runMigrations } = openFixture(t, { throughVersion: 9 });
  const repository = require("../repositories/publicLinksRepository");
  const migration = migrations.find((item) => item.version === 10);
  assert.ok(migration, "a versioned capability-token storage migration is required");
  const first = `C${"b".repeat(47)}`;
  const second = `C${"d".repeat(47)}`;
  const legacy = "f".repeat(48);
  seedLink(db, first, { shareKind: "capability-v1", resourceBinding: capabilityLink().resourceBinding });
  seedLink(db, second, { shareKind: "capability-v1", resourceBinding: capabilityLink().resourceBinding });
  seedLink(db, legacy, { legacy: true });

  db.exec(`CREATE TRIGGER fail_second_capability_key BEFORE UPDATE OF token ON public_links
    WHEN OLD.token = '${second}' BEGIN SELECT RAISE(ABORT, 'fixture migration interruption'); END;`);
  assert.throws(() => runMigrations({ backup: false }), /fixture migration interruption/,
    "a failure after the first update must abort the entire migration");
  assert.ok(db.prepare("SELECT 1 FROM public_links WHERE token = ?").get(first));
  assert.ok(db.prepare("SELECT 1 FROM public_links WHERE token = ?").get(second));
  assert.equal(db.prepare("SELECT 1 FROM public_links WHERE token = ?").get(storageKey(first)), undefined);
  assert.equal(db.prepare("SELECT 1 FROM schema_migrations WHERE version = 10").get(), undefined,
    "failed migration must not advance the schema version");

  db.exec("DROP TRIGGER fail_second_capability_key");
  seedLink(db, storageKey(first), { migrationCollision: true });
  assert.throws(() => runMigrations({ backup: false }), /Capability token storage migration conflict/,
    "an existing destination key must fail closed instead of replacing another row");
  assert.ok(db.prepare("SELECT 1 FROM public_links WHERE token = ?").get(first));
  assert.equal(db.prepare("SELECT 1 FROM schema_migrations WHERE version = 10").get(), undefined);
  db.prepare("DELETE FROM public_links WHERE token = ?").run(storageKey(first));

  const result = runMigrations({ backup: false });
  assert.deepEqual(result.applied, [10]);
  const persistedTokens = new Set(db.prepare("SELECT token FROM public_links").all().map((row) => row.token));
  assert.ok(persistedTokens.has(storageKey(first)) && persistedTokens.has(storageKey(second)));
  assert.ok(persistedTokens.has(legacy), "lowercase legacy link identifiers remain byte-for-byte unchanged");
  assert.equal(persistedTokens.has(first), false);
  assert.equal(repository.getPublicLinkByToken(first)?.shareKind, "capability-v1",
    "a pre-migration URL continues to resolve after the migration");
  assert.equal(repository.getPublicLinkByToken(legacy)?.legacy, true,
    "lowercase legacy links keep their old lookup semantics");
  assert.deepEqual([...repository.getRecordedPublicLinkTokens([first, legacy])].sort(), [first, legacy].sort());
  assert.deepEqual(runMigrations({ backup: false }).applied, [], "a second startup does not reapply the migration");
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM public_links").get().count, 3);
});

test("issue 68: unrelated capability writes and a restart preserve legacy URL resolution", (t) => {
  const { closeDb, getDb } = require("../db");
  const { db, runMigrations } = openFixture(t, { throughVersion: 9 });
  const repository = require("../repositories/publicLinksRepository");
  const legacyToken = "f".repeat(48);
  const capabilityToken = `C${"1".repeat(47)}`;
  const capabilityStorageToken = storageKey(capabilityToken);
  seedLink(db, legacyToken, { legacy: true });

  assert.deepEqual(runMigrations({ backup: false }).applied, [10]);
  assert.equal(repository.getPublicLinkByToken(legacyToken)?.legacy, true,
    "the migrated legacy URL still resolves before an unrelated repository write");

  const capability = capabilityLink({
    fileName: "new-capability.txt",
    resourceBinding: { version: 2, folderId: "root", fileName: "new-capability.txt", identity: "a".repeat(64) },
  });
  assert.equal(repository.createCapability(capabilityToken, capability).status, "ok");
  assert.equal(db.prepare("SELECT token FROM public_links WHERE token = ?").get(legacyToken)?.token,
    legacyToken, "the unrelated verifier-keyed insert must leave the legacy row key intact");
  assert.equal(repository.getPublicLinkByToken(legacyToken)?.legacy, true);
  assert.deepEqual(repository.getPublicLinkByToken(legacyToken)?.permissions, ["download"],
    "the legacy row keeps its existing operation policy");
  assert.equal(repository.getPublicLinkByToken(capabilityToken)?.shareKind, "capability-v1");

  closeDb();
  const childScript = `
    const assert = require("node:assert/strict");
    const { closeDb } = require("./db");
    const repository = require("./repositories/publicLinksRepository");
    const legacyToken = process.env.ROOTARK_TEST_LEGACY_TOKEN;
    const capabilityToken = process.env.ROOTARK_TEST_CAPABILITY_TOKEN;
    const capabilityStorageToken = process.env.ROOTARK_TEST_CAPABILITY_STORAGE_TOKEN;
    assert.equal(repository.getPublicLinkByToken(legacyToken)?.legacy, true);
    assert.deepEqual(repository.getPublicLinkByToken(legacyToken)?.permissions, ["download"]);
    assert.equal(repository.getPublicLinkByToken(capabilityToken)?.shareKind, "capability-v1");
    const links = repository.loadPublicLinks();
    assert.equal(links[legacyToken]?.legacy, true);
    assert.equal(links[capabilityStorageToken]?.shareKind, "capability-v1");
    closeDb();
  `;
  execFileSync(process.execPath, ["-e", childScript], {
    cwd: path.resolve(__dirname, ".."),
    env: {
      DB_ENABLED: "true",
      DATABASE_URL: process.env.DATABASE_URL,
      NODE_ENV: "test",
      ROOTARK_TEST_LEGACY_TOKEN: legacyToken,
      ROOTARK_TEST_CAPABILITY_TOKEN: capabilityToken,
      ROOTARK_TEST_CAPABILITY_STORAGE_TOKEN: capabilityStorageToken,
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
    },
    timeout: 15_000,
  });

  const reopenedDb = getDb();
  assert.equal(repository.getPublicLinkByToken(legacyToken)?.legacy, true,
    "the old URL continues to resolve in the parent after a fresh process reopened SQLite");
  assert.equal(repository.getPublicLinkByToken(capabilityToken)?.shareKind, "capability-v1");
  assert.notEqual(db, reopenedDb, "the parent verifies against a newly opened SQLite connection");
});

test("issue 68: migration preserves an issued v9 capability's quota, expiry, and revocation", (t) => {
  const { db, runMigrations } = openFixture(t, { throughVersion: 9 });
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"e".repeat(47)}`;
  const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString();
  seedLink(db, token, capabilityLink({ expiresAt, maxDownloads: 1, downloads: 0 }));
  db.prepare("UPDATE public_links SET expires_at = ? WHERE token = ?").run(expiresAt, token);
  const before = db.prepare("SELECT expires_at, revoked_at, metadata_json FROM public_links WHERE token = ?")
    .get(token);
  assert.equal(before.expires_at, expiresAt);
  assert.equal(before.revoked_at, null);

  assert.deepEqual(runMigrations({ backup: false }).applied, [10]);
  const storageToken = storageKey(token);
  const after = db.prepare("SELECT expires_at, revoked_at, metadata_json FROM public_links WHERE token = ?")
    .get(storageToken);
  assert.equal(after.expires_at, before.expires_at,
    "migration must preserve the already-issued capability expiry");
  assert.equal(after.revoked_at, before.revoked_at,
    "migration must not revoke an active capability");
  assert.equal(JSON.parse(after.metadata_json).maxDownloads, 1,
    "migration must preserve the existing download quota");

  assert.equal(repository.consumePublicLinkQuota(token, {
    kind: "download", requiredOperation: "download",
  }).status, "ok");
  assert.equal(repository.consumePublicLinkQuota(token, {
    kind: "download", requiredOperation: "download",
  }).status, "limit",
  "the pre-migration quota remains enforced against the original URL token");

  db.prepare("UPDATE public_links SET expires_at = ? WHERE token = ?")
    .run(new Date(Date.now() - 1000).toISOString(), storageToken);
  assert.equal(repository.consumePublicLinkQuota(token, { kind: "view" }).status, "expired",
    "the migrated capability still fails closed at its persisted expiry");
  assert.equal(repository.revokeCapability(token, "owner").status, "ok",
    "the original URL token still revokes its migrated capability");
  assert.equal(repository.getPublicLinkByToken(token), null);
  assert.equal(repository.consumePublicLinkQuota(token, { kind: "view" }).status, "missing");
});

test("issue 68: SQLite capability quota and revocation persist across a process restart", (t) => {
  const { closeDb, getDb } = require("../db");
  const { db } = openFixture(t);
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"f".repeat(47)}`;
  assert.equal(repository.createCapability(token, capabilityLink({ maxDownloads: 1 })).status, "ok");

  closeDb();
  const childScript = `
    const assert = require("node:assert/strict");
    const { closeDb } = require("./db");
    const repository = require("./repositories/publicLinksRepository");
    const token = process.env.ROOTARK_TEST_CAPABILITY_TOKEN;
    assert.equal(repository.getPublicLinkByToken(token)?.shareKind, "capability-v1");
    assert.equal(repository.consumePublicLinkQuota(token, {
      kind: "download", requiredOperation: "download",
    }).status, "ok");
    assert.equal(repository.revokeCapability(token, "owner").status, "ok");
    closeDb();
  `;
  execFileSync(process.execPath, ["-e", childScript], {
    cwd: path.resolve(__dirname, ".."),
    env: {
      DB_ENABLED: "true",
      DATABASE_URL: process.env.DATABASE_URL,
      NODE_ENV: "test",
      ROOTARK_TEST_CAPABILITY_TOKEN: token,
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
    },
    timeout: 15_000,
  });

  const reopenedDb = getDb();
  const persisted = reopenedDb.prepare(
    "SELECT revoked_at, metadata_json FROM public_links WHERE token = ?",
  ).get(storageKey(token));
  assert.ok(persisted?.revoked_at, "revocation must survive a fresh process opening the SQLite file");
  assert.equal(JSON.parse(persisted.metadata_json).downloads, 1,
    "the download consumed by the fresh process must remain persisted");
  assert.equal(repository.getPublicLinkByToken(token), null,
    "the original capability URL must no longer resolve after restart");
  assert.notEqual(db, reopenedDb, "the parent process must also verify against a newly opened connection");
});

test("issue 68: an active SQLite capability keeps its exhausted quota after process restart", (t) => {
  const { closeDb, getDb } = require("../db");
  const { db } = openFixture(t);
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"9".repeat(47)}`;
  assert.equal(repository.createCapability(token, capabilityLink({ maxDownloads: 1 })).status, "ok");
  closeDb();

  const childScript = `
    const assert = require("node:assert/strict");
    const { closeDb } = require("./db");
    const repository = require("./repositories/publicLinksRepository");
    const token = process.env.ROOTARK_TEST_CAPABILITY_TOKEN;
    assert.equal(repository.getPublicLinkByToken(token)?.shareKind, "capability-v1");
    assert.equal(repository.consumePublicLinkQuota(token, {
      kind: "download", requiredOperation: "download",
    }).status, process.env.ROOTARK_TEST_EXPECTED_QUOTA_STATUS);
    closeDb();
  `;
  const runChild = (expectedStatus) => execFileSync(process.execPath, ["-e", childScript], {
    cwd: path.resolve(__dirname, ".."),
    env: {
      DB_ENABLED: "true",
      DATABASE_URL: process.env.DATABASE_URL,
      NODE_ENV: "test",
      ROOTARK_TEST_CAPABILITY_TOKEN: token,
      ROOTARK_TEST_EXPECTED_QUOTA_STATUS: expectedStatus,
      PATH: process.env.PATH,
      SystemRoot: process.env.SystemRoot,
      TEMP: process.env.TEMP,
      TMP: process.env.TMP,
    },
    timeout: 15_000,
  });

  runChild("ok");
  runChild("limit");

  const persisted = getDb().prepare(
    "SELECT revoked_at, metadata_json FROM public_links WHERE token = ?",
  ).get(storageKey(token));
  assert.ok(persisted, "the exhausted capability must remain stored");
  assert.equal(persisted.revoked_at, null, "the quota check must not revoke the active capability");
  assert.equal(JSON.parse(persisted.metadata_json).downloads, 1);
  assert.equal(repository.getPublicLinkByToken(token)?.shareKind, "capability-v1");
  assert.notEqual(db, getDb(), "the parent must verify the result on a newly opened connection");
});

test("issue 68: quota reservations, session admission, expiry, and revocation still use serialized SQLite rows", async (t) => {
  const { db } = openFixture(t);
  const repository = require("../repositories/publicLinksRepository");
  const token = `C${"c".repeat(47)}`;
  const link = capabilityLink();
  assert.equal(repository.createCapability(token, link).status, "ok");

  const downloads = await Promise.all(Array.from({ length: 8 }, () => repository.consumePublicLinkQuota(token, {
    kind: "download", requiredOperation: "download",
  })));
  assert.equal(downloads.filter((result) => result.status === "ok").length, 2,
    "concurrent reservations consume no more than the configured download quota");
  assert.equal(downloads.filter((result) => result.status === "limit").length, 6);

  const sessions = await Promise.all(Array.from({ length: 4 }, (_, index) => repository.addCapabilitySession(token, {
    alias: (index + 1).toString(16).padStart(32, "0"),
    hash: (index + 1).toString(16).padStart(64, "0"),
    expiresAt: new Date(Date.now() + 2 * 60_000).toISOString(),
    expectedResourceBinding: link.resourceBinding,
    expectedFileName: link.fileName,
    expectedFolderId: link.folderId,
  })));
  assert.ok(sessions.every((result) => result.status === "ok"),
    "concurrent session writes must merge instead of replacing one another");
  assert.equal(Object.keys(repository.getPublicLinkByToken(token).capabilitySessions).length, 4);

  const storageToken = storageKey(token);
  db.prepare("UPDATE public_links SET expires_at = ? WHERE token = ?")
    .run(new Date(Date.now() - 1000).toISOString(), storageToken);
  assert.equal(repository.consumePublicLinkQuota(token, { kind: "view" }).status, "expired");
  assert.equal(repository.revokeCapability(token, "owner").status, "ok",
    "the original bearer still addresses the exact capability for revocation");
  assert.equal(repository.getPublicLinkByToken(token), null);
  assert.equal(repository.consumePublicLinkQuota(token, { kind: "view" }).status, "missing");
  assert.ok(db.prepare("SELECT revoked_at FROM public_links WHERE token = ?").get(storageToken).revoked_at);
});
