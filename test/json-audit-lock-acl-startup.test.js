"use strict";

const assert = require("node:assert/strict");
const childProcess = require("node:child_process");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

test("private JSON audit ACL setup runs create and verify in one bounded Windows process", {
  skip: process.platform !== "win32",
}, () => {
  const modulePath = require.resolve("../services/chunkUploadWindowsAcl");
  const cachedModule = require.cache[modulePath];
  const originalExecFileSync = childProcess.execFileSync;
  const calls = [];
  delete require.cache[modulePath];
  childProcess.execFileSync = (executable, args, options) => {
    calls.push({ executable, args, options });
    if (options.timeout < 35_000) {
      const error = new Error("simulated slow Windows ACL check");
      error.code = "ETIMEDOUT";
      throw error;
    }
    return "";
  };

  try {
    const { ensureAndVerifyWindowsChunkUploadRoot } = require(modulePath);
    const directory = path.join(os.tmpdir(), "rootark-json-audit-acl-test");
    ensureAndVerifyWindowsChunkUploadRoot(directory);

    assert.equal(calls.length, 1);
    const commandIndex = calls[0].args.indexOf("-EncodedCommand");
    const script = Buffer.from(calls[0].args[commandIndex + 1], "base64").toString("utf16le");
    const createIndex = script.indexOf(`Ensure('${directory}', 'create')`);
    const verifyIndex = script.indexOf(`Ensure('${directory}', 'verify')`);
    assert.ok(createIndex >= 0);
    assert.ok(verifyIndex > createIndex);
  } finally {
    childProcess.execFileSync = originalExecFileSync;
    delete require.cache[modulePath];
    if (cachedModule) require.cache[modulePath] = cachedModule;
  }
});
