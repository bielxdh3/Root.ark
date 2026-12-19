"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { summarizeFailedChildTests, summarizeUnrecognizedChild } = require("../scripts/release-gate-child-diagnostics");

const ROOT = path.resolve(__dirname, "..");
// spawnSync must allow the nested Windows audit test to finish its ACL checks and cleanup.
const AUDIT_FIXTURE_TEST_TIMEOUT_MS = process.platform === "win32" ? 180_000 : 30_000;

test("issue 392 audit fixture does not reuse an existing temp directory", { timeout: AUDIT_FIXTURE_TEST_TIMEOUT_MS }, () => {
  const tempRoot = process.env.ROOTARK_TEST_TMP_DIR
    || (process.platform === "win32" ? process.env.LOCALAPPDATA || os.homedir() : os.tmpdir());
  const workspace = fs.mkdtempSync(path.join(tempRoot, "rootark-issue392-audit-temp-"));
  const existingDirectory = path.join(workspace, "rootark-issue392-audit-read-fixed");
  const sentinel = path.join(existingDirectory, "preserve-me");
  const preload = path.join(workspace, "fixed-uuid.cjs");
  const fixtureTest = path.join(ROOT, "test", "issue-392-audit-consistent-read.test.js");
  fs.mkdirSync(existingDirectory);
  fs.writeFileSync(sentinel, "keep");
  fs.writeFileSync(preload, 'require("node:crypto").randomUUID = () => "fixed";');

  try {
    const result = spawnSync(process.execPath, ["--require", preload, "--test", fixtureTest], {
      cwd: ROOT,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEMP: workspace,
        TMP: workspace,
        ROOTARK_TEST_TMP_DIR: workspace,
      },
      encoding: "utf8",
      windowsHide: true,
    });
    const diagnostics = result.status === 0 ? "" : [
      summarizeFailedChildTests(result),
      summarizeUnrecognizedChild(result),
    ].filter(Boolean).join("\n");
    assert.equal(result.status, 0, diagnostics || "the real audit-read regression must complete successfully");
    assert.ok(fs.existsSync(sentinel), "the fixture must preserve a pre-existing temp directory");
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true, maxRetries: 4 });
  }
});
