"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { createTestTempDirectory } = require("./support/test-temp-directory");

function sameDirectory(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  try {
    const a = fs.realpathSync.native(left);
    const b = fs.realpathSync.native(right);
    return process.platform === "win32"
      ? a.toLowerCase() === b.toLowerCase()
      : a === b;
  } catch {
    return false;
  }
}

test("test fixtures use the managed temp root and are removed after failure", { timeout: 20_000 }, () => {
  if (process.platform === "win32") {
    const root = process.env.ROOTARK_TEST_TMP;
    assert.ok(sameDirectory(process.env.USERPROFILE, root), "USERPROFILE must point to the managed test root");
    assert.ok(sameDirectory(process.env.HOME, root), "HOME must point to the managed test root");
    assert.ok(sameDirectory(process.env.LOCALAPPDATA, path.join(root, "AppData", "Local")),
      "LOCALAPPDATA must stay inside the managed test root");
    assert.ok(sameDirectory(process.env.APPDATA, path.join(root, "AppData", "Roaming")),
      "APPDATA must stay inside the managed test root");
    assert.ok(sameDirectory(process.env.TEMP, path.join(root, "AppData", "Local", "Temp")),
      "TEMP must stay inside the managed test root");
    assert.ok(sameDirectory(process.env.TMP, path.join(root, "AppData", "Local", "Temp")),
      "TMP must stay inside the managed test root");
  }

  const base = createTestTempDirectory("p".repeat(65));
  if (process.platform === "win32") {
    assert.match(path.basename(base), /^t-[a-f0-9]{20}$/,
      "descriptive fixture labels must not lengthen Windows ACL command paths");
  }
  const helperPath = path.resolve(__dirname, "support/test-temp-directory.js");
  const childSource = [
    "const path = require('node:path');",
    "const parent = path.dirname(process.env.ROOTARK_TEST_TMP);",
    "process.env.USERPROFILE = parent;",
    "process.env.LOCALAPPDATA = parent;",
    "process.env.APPDATA = parent;",
    "process.env.HOME = parent;",
    "const { createTestTempRoot, createTestTempDirectory, cleanupTestTempRoot } = require("
      + JSON.stringify(helperPath) + ");",
    "let root;",
    "try {",
    "  root = createTestTempRoot();",
    "  process.env.USERPROFILE = root;",
    "  process.env.LOCALAPPDATA = root;",
    "  process.env.APPDATA = root;",
    "  process.env.HOME = root;",
    "  createTestTempDirectory('f-');",
    "  const same = process.platform === 'win32'",
    "    ? path.dirname(root).toLowerCase() === process.env.ROOTARK_TEST_TMP.toLowerCase()",
    "    : path.dirname(root) === process.env.ROOTARK_TEST_TMP;",
    "  if (!same) process.exitCode = 2;",
    "  else { process.stdout.write('ROOTARK_TEST_TEMP_CREATED\\n'); process.exitCode = 1; }",
    "} finally { if (root) cleanupTestTempRoot(); }",
  ].join("\n");
  const child = spawnSync(process.execPath, ["-e", childSource], {
    cwd: path.resolve(__dirname, ".."),
    env: {
      ...process.env,
      ROOTARK_TEST_TMP: base,
      ROOTARK_TEST_TMP_DIR: base,
      ROOTARK_TEST_TMP_ACTIVE: "0",
      TEMP: path.dirname(base),
      TMP: path.dirname(base),
      TMPDIR: path.dirname(base),
      USERPROFILE: path.dirname(base),
      LOCALAPPDATA: path.dirname(base),
      APPDATA: path.dirname(base),
      HOME: path.dirname(base),
    },
    encoding: "utf8",
    timeout: 15_000,
    windowsHide: true,
  });

  assert.equal(child.error, undefined, "the disposable child must launch");
  assert.equal(child.status, 1, "the child must report its intentional failure");
  assert.equal(child.stdout, "ROOTARK_TEST_TEMP_CREATED\n", "the child must create its fixture before failing");
  assert.deepEqual(fs.readdirSync(base), [], "the failed child must leave no fixture directory behind");
});
