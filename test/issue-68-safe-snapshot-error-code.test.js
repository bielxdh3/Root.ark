"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { safeSnapshotErrorCode } = require("../services/fileReadHandle");

test("snapshot error logging exposes only allowlisted codes", () => {
  assert.equal(safeSnapshotErrorCode?.({ code: "EACCES" }), "EACCES");
  assert.equal(
    safeSnapshotErrorCode?.({ code: "UNTRUSTED_SNAPSHOT_CODE" }),
    "UNKNOWN_SNAPSHOT_ERROR",
  );
});
