"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { resolveRuntimePath } = require("../runtime-paths");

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
  fs.writeFileSync(temporary, JSON.stringify({ issuedAtOrBefore: Math.floor(now / 1000) }), { mode: 0o600 });
  fs.renameSync(temporary, file);
}

module.exports = { readSessionCutoff, revokeIssuedSessions };
