"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const jwt = require("jsonwebtoken");

const ROOT = path.resolve(__dirname, "..");
const server = fs.readFileSync(path.join(ROOT, "server.js"), "utf8");

test("F185 audit details drop credential keys and scrub bearer values", () => {
  const { sanitizeAuditValue } = require("../src/services/auditSanitizer");
  const clean = sanitizeAuditValue({
    apiKey: "a", privateKey: "b", cookie: "c", otp: "d", recoveryCodes: ["e"],
    note: "sent Bearer abc.def and eyJhbGciOi.eyJzdWIiOi.c2ln",
    sessionVersion: 3,
  });
  assert.deepEqual(Object.keys(clean), ["note", "sessionVersion"]);
  assert.equal(clean.note, "sent Bearer [REDACTED] and [REDACTED]");
});

test("F186 every literal audit event has an explicit severity", () => {
  const files = [path.join(ROOT, "server.js")];
  const walk = (directory) => fs.readdirSync(directory, { withFileTypes: true }).forEach((entry) => {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) walk(file);
    else if (file.endsWith(".js")) files.push(file);
  });
  ["src", "services", "repositories"].forEach((name) => walk(path.join(ROOT, name)));
  const map = server.slice(server.indexOf("const AUDIT_EVENTS = {"), server.indexOf("function getDefaultAuditLogs"));
  const known = new Set([...map.matchAll(/"([a-z0-9_.]+)": \{ severity/g)].map((match) => match[1]));
  const missing = new Set();
  for (const file of files) {
    for (const call of fs.readFileSync(file, "utf8").matchAll(/\b(?:auditLog|audit)\(\s*([^,\n]*?"[^,\n]*),/g)) {
      for (const name of call[1].matchAll(/"([a-z0-9_]+(?:\.[a-z0-9_]+)+)"/g)) {
        if (!known.has(name[1])) missing.add(name[1]);
      }
    }
  }
  assert.deepEqual([...missing], []);
});

test("F221 tokens issued before a restore are refused", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-392-cutoff-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = path.join(directory, "data", "session-cutoff.json");
  const { readSessionCutoff, revokeIssuedSessions } = require("../src/services/sessionCutoff");
  assert.equal(readSessionCutoff(file), 0);
  revokeIssuedSessions(file, 2_000_000_500);
  assert.equal(readSessionCutoff(file), 2_000_000);
  fs.writeFileSync(file, "{}");
  assert.throws(() => readSessionCutoff(file), /invalid session cutoff/);
});

test("F221 authentication honors the restore cutoff", (t) => {
  const cutoff = require("../src/services/sessionCutoff");
  const authPath = require.resolve("../src/middlewares/auth");
  const original = cutoff.readSessionCutoff;
  const now = Math.floor(Date.now() / 1000);
  t.after(() => { cutoff.readSessionCutoff = original; delete require.cache[authPath]; });
  cutoff.readSessionCutoff = () => now - 10;
  delete require.cache[authPath];
  const { createRealtimeAuthenticator } = require(authPath);
  const secret = "synthetic-fixture-secret";
  const authenticate = createRealtimeAuthenticator({
    jwt, jwtSecret: secret,
    loadUser: () => ({ username: "fixture", sessionVersion: 0 }),
    normalizeUserPermissions: () => ({}),
  });
  const token = (iat) => jwt.sign({ username: "fixture", sessionVersion: 0, iat }, secret);
  assert.equal(authenticate(token(now - 60)), null);
  assert.ok(authenticate(token(now)));
});

test("F220 restore refuses archives that cannot fit", () => {
  const { assertRestoreCapacity } = require("../services/restoreService");
  assert.doesNotThrow(() => assertRestoreCapacity([4, 6], 10));
  assert.throws(() => assertRestoreCapacity([4, 7], 10), { code: "RESTORE_CAPACITY_EXCEEDED" });
  assert.throws(() => assertRestoreCapacity([1, 1, 1], 10, 2), { code: "BACKUP_ARCHIVE_INVALID" });
});

test("F133 every checkout step drops the persisted token", () => {
  const directory = path.join(ROOT, ".github", "workflows");
  for (const name of fs.readdirSync(directory)) {
    const text = fs.readFileSync(path.join(directory, name), "utf8");
    const checkouts = text.match(/uses: actions\/checkout@/g)?.length || 0;
    const dropped = text.match(/persist-credentials: false/g)?.length || 0;
    assert.equal(dropped, checkouts, name);
  }
});

test("F110 the S3 client has connection and idle timeouts", async () => {
  const { defaultS3Client } = require("../services/cloudStorage");
  const client = await defaultS3Client({ region: "us-east-1" })();
  const handler = await client.config.requestHandler.configProvider;
  assert.equal(handler.connectionTimeout, 10_000);
  assert.equal(handler.socketTimeout, 120_000);
});

test("F185 scrubbing hostile text stays linear and still redacts glued JWTs", () => {
  const { sanitizeAuditValue } = require("../src/services/auditSanitizer");
  const started = Date.now();
  sanitizeAuditValue("eyJ-".repeat(50_000));
  assert.ok(Date.now() - started < 1_000, "quadratic scrub");
  assert.equal(sanitizeAuditValue("id=x-eyJhbGciOi.eyJzdWIiOi.c2ln ok"), "id=x-[REDACTED] ok");
});

test("F221 a failed cutoff publication leaves no temporary file", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-392-cutoff-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const file = path.join(directory, "session-cutoff.json");
  fs.mkdirSync(path.join(file, "occupied"), { recursive: true });
  const { revokeIssuedSessions } = require("../src/services/sessionCutoff");
  assert.throws(() => revokeIssuedSessions(file));
  assert.deepEqual(fs.readdirSync(directory), ["session-cutoff.json"]);
});

test("F220 the restore route names a full disk instead of a bad archive", () => {
  const route = fs.readFileSync(path.join(ROOT, "src", "routes", "backups.js"), "utf8");
  assert.match(route, /RESTORE_CAPACITY_EXCEEDED: 507/);
});

test("F013 the share dialog states and enforces the password length", () => {
  const read = (...parts) => fs.readFileSync(path.join(ROOT, "public", ...parts), "utf8");
  const workspace = read("client", "rootark-workspace.js");
  assert.match(workspace, /Senha opcional \(mínimo de 8 caracteres\)/);
  assert.match(workspace, /name="password" type="password" minlength="8" maxlength="128"/);
  // The shell is cache-first and ignores the query string: a new cache name ships the change.
  assert.match(read("service-worker.js"), /rootark-public-shell-v30/);
});
