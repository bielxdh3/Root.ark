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

test("snapshot error codes are read once and accessor failures fail closed", () => {
  let reads = 0;
  const changingCode = {
    get code() {
      reads += 1;
      return reads === 1 ? "EACCES" : "UNTRUSTED_SNAPSHOT_CODE";
    },
  };

  assert.equal(safeSnapshotErrorCode(changingCode), "EACCES");
  assert.equal(reads, 1);

  const unreadableCode = {
    get code() {
      throw new Error("code unavailable");
    },
  };
  assert.equal(safeSnapshotErrorCode(unreadableCode), "UNKNOWN_SNAPSHOT_ERROR");

  for (const code of ["ENOENT", "ENOTDIR", "ELOOP", "FILE_NOT_REGULAR", "FILE_HANDLE_CHANGED"]) {
    assert.equal(safeSnapshotErrorCode({ code }), code);
  }
});
