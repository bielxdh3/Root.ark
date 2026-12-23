"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { canonicalTestArgs, canonicalWindowsTestEnvironment } = require("../scripts/run-windows-canonical-tests");

const ROOT = path.resolve(__dirname, "..");

test("Windows canonical shards keep a bounded budget beyond the observed active 55-minute cutoff", () => {
  const runner = fs.readFileSync(path.join(ROOT, "scripts", "run-windows-canonical-tests.js"), "utf8");
  const workflow = fs.readFileSync(path.join(ROOT, ".github", "workflows",
    "security-regression.yml"), "utf8");
  const total = /const TOTAL_LIMIT_MS = (\d+) \* 60_000;/.exec(runner);
  const idle = /const IDLE_LIMIT_MS = (\d+) \* 60_000;/.exec(runner);
  const job = /^  windows-canonical-shards:\r?\n(?:.*\r?\n)*?    timeout-minutes: (\d+)\r?$/m.exec(workflow);
  assert.ok(total && idle && job, "both finite runner timeouts and the sharded hosted job limit remain explicit");
  const totalMinutes = Number(total[1]);
  const jobMinutes = Number(job[1]);
  // The official second attempt was still emitting TAP results when the old
  // 55-minute wall clock limit terminated it without an observed assertion.
  assert.ok(totalMinutes > 55 && totalMinutes <= 85,
    "do not terminate an actively progressing full suite at the already-failed 55-minute cutoff");
  assert.ok(jobMinutes >= totalMinutes + 10 && jobMinutes <= 100,
    "the hosted job must leave finite setup and shutdown margin after the test deadline");
  assert.equal(Number(idle[1]), 15,
    "preserve the independent no-progress timeout; a hung suite must still fail closed");
  assert.deepEqual(canonicalTestArgs([]), ["test", "--", "--test-reporter=tap", "--test-concurrency=2"],
    "still execute every canonical test with bounded file concurrency and no filters");
  const preloadPath = path.resolve(ROOT, "scripts", "windows-test-stdout-workaround.js").replaceAll("\\", "/");
  const environment = canonicalWindowsTestEnvironment({}, "win32", ROOT);
  assert.equal(environment.NODE_OPTIONS, `--require="${preloadPath}"`,
    "keep the worker preload absolute in Node options after removing it from npm arguments");
});

test("Ubuntu full validation keeps a bounded budget beyond the suite's observed 15-minute run", () => {
  const workflow = fs.readFileSync(path.join(ROOT, ".github", "workflows",
    "security-regression.yml"), "utf8");
  const job = /^  ubuntu-validation:\r?\n(?:.*\r?\n)*?    timeout-minutes: (\d+)\r?$/m.exec(workflow);
  assert.ok(job, "the Ubuntu job limit remains explicit");
  // A run with every step green was cancelled at 15m while the job was closing.
  const minutes = Number(job[1]);
  assert.ok(minutes >= 25 && minutes <= 45, "leave finite margin over the observed suite duration");
});
