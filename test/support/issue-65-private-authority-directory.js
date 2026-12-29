"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { ensureWindowsChunkUploadRoot } =
  require("../../services/chunkUploadWindowsAcl");
const { createTestTempDirectory } = require("./test-temp-directory");

function privateAuthorityDirectory(prefix) {
  return createTestTempDirectory(prefix);
}

function privateAuthorityChild(parent, name) {
  const dir = path.join(parent, name);
  if (process.platform === "win32") ensureWindowsChunkUploadRoot(dir);
  else fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

module.exports = { privateAuthorityDirectory, privateAuthorityChild };
