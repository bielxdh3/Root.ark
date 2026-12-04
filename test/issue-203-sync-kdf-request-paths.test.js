"use strict";

// Issue #203 P2: synchronous password hashing/KDF must stay off request paths.
// Route modules must use the async bcrypt/scrypt/pbkdf2 variants. The only
// synchronous calls allowed elsewhere are the startup-only bootstrap checks in
// server.js and the legacy compatibility helpers in src/services/totp.js, which
// no route imports.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const SYNC_KDF = /\b(?:bcrypt\w*\.(?:compareSync|hashSync)|crypto\.(?:pbkdf2Sync|scryptSync))\s*\(/;

function read(relativePath) {
  return fs.readFileSync(path.join(ROOT, relativePath), "utf8");
}

function syncKdfLines(relativePath) {
  return read(relativePath)
    .split(/\r?\n/)
    .map((line, index) => ({ line: line.trim(), number: index + 1 }))
    .filter(({ line }) => !line.startsWith("//") && SYNC_KDF.test(line));
}

test("route modules contain no synchronous password hashing or KDF calls", () => {
  const routesDir = path.join(ROOT, "src", "routes");
  const offenders = fs.readdirSync(routesDir)
    .filter((name) => name.endsWith(".js"))
    .flatMap((name) => syncKdfLines(path.join("src", "routes", name)).map((hit) => `src/routes/${name}:${hit.number}`));
  assert.deepEqual(offenders, []);
});

test("server.js keeps synchronous bcrypt only in startup bootstrap helpers", () => {
  const source = read("server.js");
  const hits = syncKdfLines("server.js");
  assert.ok(hits.length > 0, "inventory is stale: update this test if bootstrap no longer uses sync bcrypt");
  for (const hit of hits) {
    assert.match(hit.line, /bcrypt\.(?:compareSync|hashSync)\(/, `unexpected sync KDF at server.js:${hit.number}`);
    const before = source.split(/\r?\n/).slice(0, hit.number).reverse();
    const enclosing = before.find((line) => /^(?:async\s+)?function\s+\w+/.test(line));
    assert.match(
      enclosing || "",
      /^function\s+(?:hasPublishedSampleCredentials|getDefaultUsers)\b/,
      `server.js:${hit.number} sync KDF is outside the startup bootstrap helpers`,
    );
  }
});

test("routes import only the async TOTP recovery-code helpers", () => {
  const routesDir = path.join(ROOT, "src", "routes");
  for (const name of fs.readdirSync(routesDir).filter((file) => file.endsWith(".js"))) {
    const source = read(path.join("src", "routes", name));
    assert.doesNotMatch(
      source,
      /\b(?:hashRecoveryCode|verifyRecoveryCode|generateRecoveryCodes)\b(?!Async)/,
      `src/routes/${name} uses a synchronous scrypt recovery-code helper`,
    );
  }
});
