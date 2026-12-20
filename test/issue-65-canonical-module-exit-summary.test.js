"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createCanonicalTapLineAcceptor, createTapProgressRecorder } = require("../scripts/run-windows-canonical-tests");

test("canonical summary retains aggregate process exits beyond the detail budget", () => {
  const output = [];
  const tracker = createTapProgressRecorder((line) => output.push(line));
  for (let i = 1; i <= 66; i++) {
    for (const line of [
      "not ok " + i + " - ordinary assertion",
      "  ---", "  failureType: 'testCodeFailure'",
      "  code: 'ERR_ASSERTION'", "  ..."
    ]) tracker.accept(line);
  }
  for (const [i, exit] of [[67, 1], [68, 1], [69, 2]]) {
    for (const line of [
      "not ok " + i + " - ordinary module",
      "  ---", "  failureType: 'testCodeFailure'",
      "  exitCode: " + exit, "  error: 'test failed'",
      "  code: 'ERR_TEST_FAILURE'", "  ..."
    ]) tracker.accept(line);
  }
  tracker.finish();
  assert.equal(tracker.state.failures, 69);
  assert.equal(output.filter((line) => line.startsWith("FAIL detail")).length, 64);
  assert.match(tracker.safeSummary(), /moduleExitGroups=2 moduleExitTotal=3 moduleExitTop=1:2,2:1/);
});

test("canonical summary does not count an assertion or missing exit status as a module exit", () => {
  const tracker = createTapProgressRecorder(() => {});
  for (const line of [
    "not ok 1 - ordinary assertion", "  ---",
    "  failureType: 'testCodeFailure'", "  code: 'ERR_ASSERTION'", "  ...",
    "not ok 2 - ordinary failure", "  ---",
    "  failureType: 'testCodeFailure'", "  code: 'ERR_TEST_FAILURE'", "  ...",
  ]) tracker.accept(line);
  tracker.finish();
  assert.equal(tracker.state.failures, 2);
  assert.match(tracker.safeSummary(), /moduleExitGroups=0 moduleExitTotal=0 moduleExitTop=none/);
});

test("canonical summary exposes only safe child output for the failed backup restore test process", () => {
  const output = [];
  const tracker = createTapProgressRecorder((line) => output.push(line));
  const childDiagnostic = "# ROOTARK_BACKUP_RESTORE_CHILD_OUTPUT_V1 " + JSON.stringify({
    version: 1,
    stage: "restore.quarantine.journal.persisted",
    status: 1,
    signal: null,
    spawnErrorCode: null,
    stderr: "AssertionError [ERR_ASSERTION]: synthetic child failure",
    stdout: "synthetic child stdout",
  });
  const acceptStderr = createCanonicalTapLineAcceptor(tracker, true);
  acceptStderr(childDiagnostic);
  acceptStderr("not ok 999 - stderr cannot establish a canonical test failure");
  for (const line of [
    String.raw`not ok 33 - D:\a\Root.ark\Root.ark\test\backup-restore-transaction-boundary.test.js`,
    "  ---",
    String.raw`  location: 'D:\a\Root.ark\Root.ark\test\backup-restore-transaction-boundary.test.js:1:1'`,
    "  failureType: 'testCodeFailure'",
    "  error: 'test failed'",
    "  exitCode: 1",
    "  code: 'ERR_TEST_FAILURE'",
    "  ...",
  ]) tracker.accept(line);
  tracker.finish();

  assert.equal(tracker.state.results, 1, "stderr must not contribute TAP results");
  assert.match(output.join("\n"), /BACKUP_RESTORE_CHILD_OUTPUT_V1 stage=restore\.quarantine\.journal\.persisted status=1/);
  assert.match(output.join("\n"), /BACKUP_RESTORE_CHILD_STDERR_BEGIN[\s\S]*synthetic child failure[\s\S]*BACKUP_RESTORE_CHILD_STDERR_END/);
  assert.match(output.join("\n"), /BACKUP_RESTORE_CHILD_STDOUT_BEGIN[\s\S]*synthetic child stdout[\s\S]*BACKUP_RESTORE_CHILD_STDOUT_END/);
  assert.doesNotMatch(output.join("\n"), /Root\.ark|D:\\a\\|not ok 33/);

  const unrelatedOutput = [];
  const unrelatedTracker = createTapProgressRecorder((line) => unrelatedOutput.push(line));
  createCanonicalTapLineAcceptor(unrelatedTracker, true)(childDiagnostic);
  for (const line of [
    String.raw`not ok 34 - D:\a\Root.ark\Root.ark\test\unrelated.test.js`,
    "  ---",
    String.raw`  location: 'D:\a\Root.ark\Root.ark\test\unrelated.test.js:1:1'`,
    "  failureType: 'testCodeFailure'",
    "  error: 'test failed'",
    "  exitCode: 1",
    "  code: 'ERR_TEST_FAILURE'",
    "  ...",
  ]) unrelatedTracker.accept(line);
  unrelatedTracker.finish();
  assert.doesNotMatch(unrelatedOutput.join("\n"), /BACKUP_RESTORE_CHILD_(?:OUTPUT|STDERR|STDOUT)_/);
});
