"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const test = require("node:test");
const { durableWrite } = require("../sync-client/rootark-sync-journal");

test("issue 392 creates new sync journal directories with private permissions", async (t) => {
  const root = fs.mkdtempSync(path.join(__dirname, ".issue-392-journal-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const directory = path.join(root, "state");
  const filePath = path.join(directory, "journal.json");
  const originalMkdir = fsp.mkdir;
  let requestedMode;
  fsp.mkdir = async (target, options) => {
    if (path.resolve(target) === directory) requestedMode = options?.mode;
    return originalMkdir.call(fsp, target, options);
  };
  try {
    await durableWrite(filePath, { operationId: "issue-392-fixture" });
  } finally {
    fsp.mkdir = originalMkdir;
  }

  assert.equal(requestedMode, 0o700);
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(directory).mode & 0o077, 0,
      "the newly created state directory must not grant group or other access");
  }
});
