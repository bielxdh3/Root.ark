"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { test } = require("node:test");

const validator = path.resolve(__dirname, "../scripts/check-windows-ci-results.js");

function runCanonicalShardCheck(shardsResult) {
  return spawnSync(process.execPath, [validator, "--canonical-shards"], {
    encoding: "utf8",
    env: { ...process.env, SHARDS_RESULT: shardsResult },
  });
}

test("canonical shard check accepts a successful matrix", () => {
  const result = runCanonicalShardCheck("success");

  assert.equal(result.status, 0, result.stderr || result.stdout);
  assert.match(result.stdout, /PASS: both Windows canonical shards succeeded/);
});

test("canonical shard check rejects any non-success matrix result", () => {
  for (const shardsResult of ["failure", "cancelled", "skipped", ""]) {
    const result = runCanonicalShardCheck(shardsResult);

    assert.equal(result.status, 1, `expected ${JSON.stringify(shardsResult)} to fail`);
    assert.match(result.stderr, /FAIL: Windows jobs not both successful/);
  }
});
