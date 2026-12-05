"use strict";

// Issue #203 P2: synchronous password hashing/KDF must stay off request paths.
// Route modules must use the async bcrypt/scrypt/pbkdf2 variants. Login,
// step-up, sync and share-password checks are async. Known synchronous calls:
// - server.js getDefaultUsers: bcrypt.hashSync at bootstrap only.
// - server.js hasPublishedSampleCredentials: bcrypt.compareSync against the two
//   published sample passwords. It runs at startup and inside saveUsers, which
//   only re-checks users whose hash changed (password change, user create), so
//   it costs at most two compares per changed account, never on login/WebDAV.
// - src/services/totp.js sync recovery-code helpers, which no route imports.
// This test pins that inventory so the sync surface cannot grow unnoticed.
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

test("server.js keeps synchronous bcrypt only in the inventoried helpers", () => {
  const lines = read("server.js").split(/\r?\n/);
  const hits = syncKdfLines("server.js");
  assert.ok(hits.length > 0, "inventory is stale: update this test if server.js no longer uses sync bcrypt");
  for (const hit of hits) {
    assert.match(hit.line, /bcrypt\.(?:compareSync|hashSync)\(/, `unexpected sync KDF at server.js:${hit.number}`);
    const enclosing = lines.slice(0, hit.number).reverse().find((line) => /^(?:async\s+)?function\s+\w+/.test(line));
    assert.match(
      enclosing || "",
      /^function\s+(?:hasPublishedSampleCredentials|getDefaultUsers)\b/,
      `server.js:${hit.number} sync KDF is outside the inventoried helpers`,
    );
  }
});

test("sync-bcrypt helpers are called only from saveUsers and initData (startup)", () => {
  const lines = read("server.js").split(/\r?\n/);
  const callers = [];
  lines.forEach((line, index) => {
    if (/^\s*(?:async\s+)?function\s+(?:hasPublishedSampleCredentials|getDefaultUsers)\b/.test(line)) return;
    if (!/\b(?:hasPublishedSampleCredentials|getDefaultUsers)\s*\(/.test(line)) return;
    const enclosing = lines.slice(0, index + 1).reverse().find((candidate) => /^(?:async\s+)?function\s+\w+/.test(candidate));
    callers.push(enclosing ? enclosing.match(/function\s+(\w+)/)[1] : "<top-level>");
  });
  assert.ok(callers.length > 0, "inventory is stale: no callers found");
  for (const caller of callers) {
    assert.ok(
      ["saveUsers", "initData"].includes(caller),
      `new sync-bcrypt caller ${caller} in server.js: confirm it is not a hot request path`,
    );
  }
  for (const name of fs.readdirSync(path.join(ROOT, "src", "routes")).filter((file) => file.endsWith(".js"))) {
    assert.doesNotMatch(read(path.join("src", "routes", name)), /\b(?:hasPublishedSampleCredentials|getDefaultUsers)\b/);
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
