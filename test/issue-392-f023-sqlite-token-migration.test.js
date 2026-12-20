"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { migratePublicLinkEntries, publicLinkStorageKey } = require("../db/capabilityTokenStorage");

test("issue 392 F023 maps legacy share tokens to one-way storage verifiers", () => {
  const token = crypto.randomBytes(24).toString("hex");
  const link = { fileName: "f023-map-fixture.txt" };
  const storageKey = publicLinkStorageKey(token);

  assert.ok(/^L[a-f0-9]{64}$/.test(storageKey || ""), "raw legacy share tokens never become storage keys");
  const migrated = migratePublicLinkEntries({ [token]: link });
  assert.equal(migrated.migrated, true);
  assert.equal(Object.hasOwn(migrated.entries, storageKey), true);
  assert.equal(Object.hasOwn(migrated.entries, token), false);
  assert.deepEqual(migrated.entries[storageKey], {
    ...link,
    managementId: crypto.createHash("sha256").update(token, "utf8").digest("hex"),
  }, "the migration preserves the #434 non-bearer management identifier before dropping the raw key");
  assert.equal(migratePublicLinkEntries(migrated.entries).migrated, false, "JSON migration is idempotent");
});

test("issue 392 F023 migrates existing SQLite share tokens to hashes without invalidating URLs", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-f023-token-migration-"));
  const previous = { DB_ENABLED: process.env.DB_ENABLED, DATABASE_URL: process.env.DATABASE_URL };
  process.env.DB_ENABLED = "true";
  process.env.DATABASE_URL = path.join(directory, "rootark.sqlite");

  const { closeDb, getDb } = require("../db");
  const { runMigrations } = require("../db/migrations");
  const repository = require("../repositories/publicLinksRepository");

  t.after(() => {
    closeDb();
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });

  runMigrations({ backup: false });
  const db = getDb();
  const token = crypto.randomBytes(24).toString("hex");
  const link = {
    folderId: "root",
    fileName: "f023-legacy-fixture.txt",
    createdBy: "fixture",
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    views: 2,
    maxViews: 5,
    downloads: 1,
    maxDownloads: 3,
    activeViewers: {},
  };
  repository.savePublicLinks({ [token]: link });

  // Recreate a pre-migration row even when this test runs against the new writer.
  db.prepare("UPDATE public_links SET token = ? WHERE token = ?")
    .run(token, publicLinkStorageKey(token));
  db.prepare("DELETE FROM schema_migrations WHERE version = 11").run();

  runMigrations({ backup: false });

  const rows = db.prepare("SELECT token, file_name, views, metadata_json FROM public_links WHERE file_name = ?").all(link.fileName);
  assert.equal(rows.length, 1);
  assert.ok(/^L[a-f0-9]{64}$/.test(rows[0].token || ""), "the SQLite row stores a one-way verifier");
  assert.equal(rows[0].views, 2);
  assert.equal(JSON.parse(rows[0].metadata_json).downloads, 1);
  assert.equal(repository.getPublicLinkByToken(token)?.fileName, link.fileName, "the existing URL still resolves after the in-place migration");
  assert.equal(repository.getRecordedPublicLinkTokens([token]).has(token), true, "fallback reconciliation recognizes the migrated row");

  const newToken = crypto.randomBytes(24).toString("hex");
  repository.savePublicLinks({ ...repository.loadPublicLinks(), [newToken]: { ...link, fileName: "f023-new-fixture.txt" } });
  const newKey = publicLinkStorageKey(newToken);
  const newRow = db.prepare("SELECT token FROM public_links WHERE token = ?").get(newKey);
  assert.ok(/^L[a-f0-9]{64}$/.test(newRow?.token || ""), "new legacy links use the same one-way verifier format");
  assert.equal(repository.getPublicLinkByToken(newToken)?.fileName, "f023-new-fixture.txt");
});
