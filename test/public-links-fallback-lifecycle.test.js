const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const serverSource = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
const { closeDb, getDb } = require("../db");
const { runMigrations } = require("../db/migrations");
const publicLinksRepository = require("../repositories/publicLinksRepository");
const { publicLinkStorageKey } = require("../db/capabilityTokenStorage");

function extractFunction(startMarker, endMarker) {
  const start = serverSource.indexOf(startMarker);
  const end = serverSource.indexOf(endMarker, start);
  assert.notEqual(start, -1, `server function exists: ${startMarker}`);
  assert.notEqual(end, -1, `server function boundary exists: ${endMarker}`);
  return serverSource.slice(start, end).trim();
}

const lifecycleFunctions = [
  extractFunction("function publicShareTokenDigest(", "function publicShareManagementId("),
  extractFunction("function publicShareManagementId(", "function publicShareAuditId("),
  extractFunction("function publicLinkJsonKey(", "function publicLinkEntryKey("),
  extractFunction("function loadPublicLinks() {", "function loadPublicLinkByToken("),
  extractFunction("function savePublicLinks(", "function incrementPublicLinkViews("),
  extractFunction("function cleanupExpiredPublicLinks(", "function removePublicLinksForFile("),
  extractFunction("function removePublicLinksForFile(", "function renamePublicLinksForFile("),
  extractFunction("function renamePublicLinksForFile(", "function movePublicLinksForFile("),
  extractFunction("function movePublicLinksForFile(", "function removePublicLinksForFolder("),
  extractFunction("function removePublicLinksForFolder(", "const SHARE_OPERATIONS ="),
].join("\n\n");

function createFallbackHarness(t, { expired = false } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-public-link-fallback-lifecycle-"));
  const previous = {
    DATABASE_URL: process.env.DATABASE_URL,
    DB_ENABLED: process.env.DB_ENABLED,
    NODE_ENV: process.env.NODE_ENV,
  };
  const token = "a".repeat(48);
  const digest = crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const link = {
    fileName: "before.txt",
    folderId: "fallback-folder",
    createdBy: "owner",
    createdAt: new Date(Date.now() - 60_000).toISOString(),
    expiresAt: new Date(Date.now() + (expired ? -1_000 : 60_000)).toISOString(),
    maxViews: 0,
    views: 0,
    maxDownloads: 0,
    downloads: 0,
  };
  const jsonPath = path.join(directory, "public-links.json");
  const originalJson = JSON.stringify({ [digest]: link }, null, 2);

  closeDb();
  process.env.DATABASE_URL = path.join(directory, "rootark.sqlite");
  process.env.DB_ENABLED = "true";
  process.env.NODE_ENV = "test";
  runMigrations({ backup: false });
  fs.writeFileSync(jsonPath, originalJson);

  const context = {
    console,
    crypto,
    fs,
    PUBLIC_LINKS_FILE: jsonPath,
    ROOT_FOLDER_ID: "root",
    publicLinkStorageKey,
    publicLinksRepository,
    shouldUseDatabase: () => true,
    shouldReadJsonFallback: () => true,
    shouldWriteLegacyJson: () => false,
    withSharePasswordSessionTokenTransition: (_token, value) => value,
    broadcastDataChanged: () => {},
    cleanupShareViewers: (value) => ({ changed: false, viewers: value.activeViewers || {} }),
  };
  vm.createContext(context);
  vm.runInContext(lifecycleFunctions, context);

  assert.deepEqual(publicLinksRepository.loadPublicLinks(), {}, "the fixture starts with no SQLite copy");
  assert.deepEqual(Object.keys(context.loadPublicLinks()), [digest], "the only initial link is its digest-keyed JSON fallback entry");

  t.after(() => {
    closeDb();
    for (const [name, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fs.rmSync(directory, { recursive: true, force: true });
  });

  return { context, digest, jsonPath, originalJson, token };
}

test("SQLite persists lifecycle changes for legacy links present only in digest-keyed fallback JSON", async (t) => {
  await t.test("rename updates the fallback-only link and keeps bearer lookup", (t) => {
    const { context, jsonPath, originalJson, token } = createFallbackHarness(t);

    context.renamePublicLinksForFile("before.txt", "renamed.txt", "fallback-folder");

    const renamedLink = publicLinksRepository.getPublicLinkByToken(token);
    assert.equal(renamedLink?.fileName, "renamed.txt");
    const reservation = publicLinksRepository.consumePublicLinkQuota(token, {
      kind: "view",
      expectedFileName: "renamed.txt",
      expectedFolderId: "fallback-folder",
      expectedPasswordHash: null,
      fallbackLinks: { [token]: renamedLink },
    });
    assert.equal(reservation.status, "ok", "a bearer lookup can reserve quota from the digest-keyed SQLite row");
    assert.equal(getDb().prepare("SELECT COUNT(*) AS count FROM public_links WHERE revoked_at IS NULL").get().count, 1,
      "fallback quota reservation does not create a duplicate raw-token row");
    assert.equal(fs.readFileSync(jsonPath, "utf8"), originalJson, "SQLite mirroring does not require rewriting the fallback JSON");
  });

  await t.test("move updates the fallback-only link path and folder", (t) => {
    const { context, jsonPath, originalJson, token } = createFallbackHarness(t);

    context.movePublicLinksForFile("before.txt", "moved.txt", "fallback-folder", "destination-folder");

    assert.deepEqual(
      (({ fileName, folderId }) => ({ fileName, folderId }))(publicLinksRepository.getPublicLinkByToken(token)),
      { fileName: "moved.txt", folderId: "destination-folder" }
    );
    assert.equal(fs.readFileSync(jsonPath, "utf8"), originalJson, "SQLite mirroring does not require rewriting the fallback JSON");
  });

  await t.test("folder removal tombstones the fallback-only link in SQLite", (t) => {
    const { context, digest, jsonPath, originalJson, token } = createFallbackHarness(t);

    context.removePublicLinksForFolder("fallback-folder");

    assert.equal(publicLinksRepository.getPublicLinkByToken(token), null);
    assert.ok(publicLinksRepository.getRevokedPublicLinkJsonKeys().has(digest));
    assert.deepEqual(Object.keys(context.loadPublicLinks()), [], "the persisted digest tombstone suppresses the fallback entry");
    assert.equal(fs.readFileSync(jsonPath, "utf8"), originalJson, "SQLite tombstones do not require rewriting the fallback JSON");
  });

  await t.test("expiration tombstones the fallback-only link in SQLite", (t) => {
    const { context, digest, jsonPath, originalJson, token } = createFallbackHarness(t, { expired: true });

    context.cleanupExpiredPublicLinks();

    assert.equal(publicLinksRepository.getPublicLinkByToken(token), null);
    assert.ok(publicLinksRepository.getRevokedPublicLinkJsonKeys().has(digest));
    assert.deepEqual(Object.keys(context.loadPublicLinks()), [], "the persisted digest tombstone suppresses the expired fallback entry");
    assert.equal(fs.readFileSync(jsonPath, "utf8"), originalJson, "SQLite tombstones do not require rewriting the fallback JSON");
  });
});
