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

test("snapshot error logging reads hostile error codes once and fails closed", () => {
  let reads = 0;
  const changingCode = Object.defineProperty({}, "code", {
    get() {
      reads += 1;
      return reads === 1 ? "EACCES" : "EIO";
    },
  });

  assert.equal(safeSnapshotErrorCode(changingCode), "EACCES");
  assert.equal(reads, 1);

  const throwingCode = Object.defineProperty({}, "code", {
    get() { throw new Error("hostile accessor"); },
  });
  assert.equal(safeSnapshotErrorCode(throwingCode), "UNKNOWN_SNAPSHOT_ERROR");
});
