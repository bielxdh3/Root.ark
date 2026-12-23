"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { resolveRuntimePath } = require("../runtime-paths");
const { renameSyncWithWindowsEpermRetry } = require("../fs-atomic-rename");

// A restore brings back older sessionVersion values, so tokens issued before it
// must be refused. The marker lives outside the restored file set.
const CUTOFF_FILE = resolveRuntimePath("data", "session-cutoff.json");

function readSessionCutoff(file = CUTOFF_FILE) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return 0;
    throw error;
  }
  const { issuedAtOrBefore } = JSON.parse(raw);
  if (!Number.isSafeInteger(issuedAtOrBefore)) throw new Error("invalid session cutoff");
  return issuedAtOrBefore;
}

function revokeIssuedSessions(file = CUTOFF_FILE, now = Date.now()) {
  const temporary = `${file}.${process.pid}.tmp`;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  try {
    const descriptor = fs.openSync(temporary, "w", 0o600);
    try {
      fs.writeFileSync(descriptor, JSON.stringify({ issuedAtOrBefore: Math.floor(now / 1000) }));
      fs.fsyncSync(descriptor);
    } finally {
      fs.closeSync(descriptor);
    }
    renameSyncWithWindowsEpermRetry(temporary, file);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
  if (process.platform === "win32") return;
  const directory = fs.openSync(path.dirname(file), "r");
  try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
}

module.exports = { readSessionCutoff, revokeIssuedSessions };
