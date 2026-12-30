"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const express = require("express");
const fs = require("node:fs/promises");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const protocol = require("../sync-client/rootark-sync-protocol");
const { SyncObjectStore, registerSyncRoutes } = require("../src/routes/sync");
const { applySyncResumeAccountProof, authorizationDigest } = require("../src/services/syncResumeAccountProof");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");
const { encryptSecret, generateRecoveryCodes, generateSecret } = require("../src/services/totp");
const bcrypt = require("bcryptjs");

const PASSWORD = crypto.randomBytes(32).toString("base64url");
const ALICE_HASH = bcrypt.hashSync(PASSWORD, 4);
const TEST_TOTP_KEY = crypto.randomBytes(32);

function request(port, requestPath, method, value) {
  const body = value === undefined ? undefined : Buffer.from(JSON.stringify(value));
  const headers = {};
  if (body) {
    headers["content-type"] = "application/json";
    headers["content-length"] = body.length;
  }
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : null });
      });
    });
    req.once("error", reject);
    req.setTimeout(15_000, () => req.destroy(new Error(`Sync test request timed out: ${method} ${requestPath}`)));
    if (body) req.write(body);
    req.end();
  });
}

function createFor(index, fileKey) {
  return protocol.createOperation({
    operation: "create", objectId: `object-${index}`, fileId: `file-${index}`, versionId: `version-${index}-1`,
    operationId: `create-${index}`, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 1, deviceId: "device-a" }, metadata: { path: `f${index}.txt`, name: `f${index}.txt`, size: 4 },
    plaintext: Buffer.from("data"), fileKey,
  });
}

function deleteFor(index, created, fileKey) {
  return protocol.createOperation({
    operation: "delete", objectId: `object-${index}`, fileId: `file-${index}`, versionId: `version-${index}-2`,
    operationId: `delete-${index}`, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 2, deviceId: "device-a" }, baseRevision: created.revision,
    metadata: { path: `f${index}.txt` }, fileKey,
  });
}

async function startSqliteServer(t, { storagePath, usersRepository, commitResults }) {
  const app = express();
  app.use("/sync/v1", express.json({ limit: "9mb" }));
  const authenticate = (req, _res, next) => {
    req.user = { username: "alice", role: "user", permissions: { delete: true } };
    next();
  };
  const requirePermission = (_permission) => (_req, _res, next) => next();
  const route = registerSyncRoutes({
    app,
    authenticate,
    requirePermission,
    storagePath,
    burstGuard: createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 10, env: {} }),
    auditLog() {},
    bcrypt,
    loadUsers: usersRepository.loadUsers,
    saveUsers: usersRepository.saveUsers,
    commitSyncResumeProof(claim) {
      const result = usersRepository.commitSyncResumeProof(claim);
      commitResults.push(result);
      return result;
    },
    getTotpKey: () => TEST_TOTP_KEY,
  });
  await route.ready;
  const server = await new Promise((resolve) => {
    const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
  });
  let closePromise;
  const close = () => {
    if (!closePromise) closePromise = new Promise((resolve, reject) => {
      if (!server.listening) return resolve();
      server.close((error) => error ? reject(error) : resolve());
    });
    return closePromise;
  };
  t.after(close);
  return { port: server.address().port, route, close };
}

async function pauseDevice(port, key, firstIndex) {
  for (const index of [firstIndex, firstIndex + 1]) {
    const created = createFor(index, key);
    assert.equal((await request(port, "/sync/v1/objects", "POST", created)).status, 201);
    const deleted = await request(port, `/sync/v1/objects/object-${index}`, "DELETE", deleteFor(index, created, key));
    assert.equal(deleted.status, index === firstIndex ? 200 : 423);
  }
}

test("issue 67 SQLite recovery spend survives schema migration and restart with staged JSON resume", { timeout: 45_000 }, async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-sqlite-resume-"));
  const databasePath = path.join(directory, "rootark.sqlite");
  const storagePath = path.join(directory, "objects.json");
  const priorDatabaseUrl = process.env.DATABASE_URL;
  const priorDbEnabled = process.env.DB_ENABLED;
  process.env.DATABASE_URL = databasePath;
  process.env.DB_ENABLED = "true";

  const { closeDb, getDb } = require("../db");
  const { MIGRATIONS, runMigrations } = require("../db/migrations");
  const usersRepository = require("../repositories/usersRepository");

  t.after(() => {
    closeDb();
    if (priorDatabaseUrl === undefined) delete process.env.DATABASE_URL;
    else process.env.DATABASE_URL = priorDatabaseUrl;
    if (priorDbEnabled === undefined) delete process.env.DB_ENABLED;
    else process.env.DB_ENABLED = priorDbEnabled;
    return fs.rm(directory, { recursive: true, force: true });
  });

  const accountSecret = generateSecret();
  const recovery = generateRecoveryCodes(2);
  const user = {
    username: "alice",
    password: ALICE_HASH,
    role: "user",
    permissions: {},
    sessionVersion: 0,
    disabled: false,
    totpEnabled: true,
    totpSecret: encryptSecret(accountSecret, TEST_TOTP_KEY, "Root.ark/TOTP/alice"),
    totpRecoveryHashes: recovery.hashes,
    totpLastUsedStep: null,
  };

  // Start from the prior durable schema so this exercises the migration that
  // creates the SQLite recovery-factor idempotency table.
  const db = getDb();
  for (const migration of MIGRATIONS.filter((entry) => entry.version <= 7)) {
    db.transaction(() => {
      migration.up(db);
      db.prepare("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)")
        .run(migration.version, migration.name, new Date().toISOString());
    }).immediate();
  }
  db.prepare(`INSERT INTO users (
    username, password_hash, role, permissions_json, created_at, updated_at, deleted_at,
    session_version, disabled, totp_enabled, totp_secret_json, totp_pending_secret_json,
    totp_recovery_hashes_json, totp_last_used_step, totp_enrolled_at
  ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, NULL, ?, NULL, ?)`)
    .run(user.username, user.password, user.role, JSON.stringify(user.permissions), new Date().toISOString(),
      new Date().toISOString(), user.sessionVersion, 0, 1, JSON.stringify(user.totpSecret),
      JSON.stringify(user.totpRecoveryHashes), "2026-12-10T00:00:00.000Z");

  assert.equal(db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='sync_resume_factor_spend_grant'").get(), undefined);
  assert.deepEqual(runMigrations({ backup: false }).applied, [8, 9, 10, 11, 12, 13, 14]);
  assert.deepEqual(usersRepository.loadUsers()[0].totpRecoveryHashes, recovery.hashes);

  const initialAccount = usersRepository.loadUsers()[0];
  const commitResults = [];
  const key = crypto.randomBytes(32);
  const firstServer = await startSqliteServer(t, { storagePath, usersRepository, commitResults });
  await pauseDevice(firstServer.port, key, 1);

  const originalFinish = firstServer.route.store.finishStagedResume.bind(firstServer.route.store);
  firstServer.route.store.finishStagedResume = async () => { throw new Error("disposable simulated final-write failure"); };
  const firstResume = await request(firstServer.port, "/sync/v1/devices/device-a/resume", "POST", {
    password: PASSWORD,
    code: recovery.codes[0],
  });
  assert.equal(firstResume.status, 503);
  assert.ok(firstServer.route.store.pendingResume("alice"), "the staged intent remains available for restart retry");
  assert.deepEqual(commitResults, ["committed"]);

  const sqliteAccountAfterSpend = usersRepository.loadUsers()[0];
  assert.deepEqual(sqliteAccountAfterSpend.totpRecoveryHashes, recovery.hashes.slice(1));
  const jsonAccount = JSON.parse(JSON.stringify(initialAccount));
  const committedClaim = firstServer.route.store.pendingResume("alice");
  assert.ok(committedClaim);
  const proofClaim = {
    username: "alice",
    passwordHash: initialAccount.password,
    sessionVersion: initialAccount.sessionVersion,
    secretDigest: crypto.createHash("sha256").update(JSON.stringify(initialAccount.totpSecret)).digest("hex"),
    authorizationDigest: authorizationDigest(initialAccount),
    proof: { type: "recovery", hash: recovery.hashes[0] },
    expectedReplayDigest: committedClaim.expectedReplayDigest,
  };
  assert.equal(applySyncResumeAccountProof(jsonAccount, proofClaim), "committed");
  assert.deepEqual(jsonAccount.totpRecoveryHashes, sqliteAccountAfterSpend.totpRecoveryHashes,
    "JSON and SQLite apply the same one-time factor update");

  firstServer.route.store.finishStagedResume = originalFinish;
  await firstServer.close();
  closeDb();

  assert.deepEqual(runMigrations({ backup: false }).applied, [], "restart leaves the completed SQLite schema intact");
  const restartedServer = await startSqliteServer(t, { storagePath, usersRepository, commitResults });
  const resumed = await request(restartedServer.port, "/sync/v1/devices/device-a/resume", "POST", {
    password: PASSWORD,
    code: recovery.codes[0],
  });
  assert.equal(resumed.status, 200, JSON.stringify(resumed.body));
  assert.deepEqual(commitResults, ["committed", "already"], "the migrated SQLite spend grant makes the staged retry idempotent");
  assert.equal(restartedServer.route.store.pendingResume("alice"), null);
  assert.deepEqual(usersRepository.loadUsers()[0].totpRecoveryHashes, recovery.hashes.slice(1));

  const third = createFor(3, key);
  assert.equal((await request(restartedServer.port, "/sync/v1/objects", "POST", third)).status, 201);
  assert.equal((await request(restartedServer.port, "/sync/v1/objects/object-3", "DELETE", deleteFor(3, third, key))).status, 200,
    "the resumed device can make its next in-window destructive operation");
});
