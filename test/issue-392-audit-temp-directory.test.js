"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { summarizeFailedChildTests, summarizeUnrecognizedChild } = require("../scripts/release-gate-child-diagnostics");
const { createTapProgressRecorder } = require("../scripts/run-windows-canonical-tests");

const ROOT = path.resolve(__dirname, "..");
// spawnSync must allow the nested Windows audit test to finish its ACL checks and cleanup.
const AUDIT_FIXTURE_TEST_TIMEOUT_MS = process.platform === "win32" ? 180_000 : 30_000;

test("Windows canonical output keeps hash-only audit child failure details", () => {
  const emitted = [];
  const tracker = createTapProgressRecorder((line) => emitted.push(line));
  const tap = [
    "not ok 1 - issue 392 audit fixture does not reuse an existing temp directory",
    "  ---",
    "  location: 'E:\\checkout\\test\\issue-392-audit-temp-directory.test.js:15:1'",
    "  failureType: 'testCodeFailure'",
    "  error: |-",
    "    CHILD_FAIL_HASH_V1 observed=1 hints=1 incomplete=0",
    "    FAIL test result index=1 nameSha256=7de42ea56988b1d501c076c7",
    "    FAIL detail index=1 nameSha256=7de42ea56988b1d501c076c7 testPathSha256=1c53cc36da681d103bdb3884 failureType=testCodeFailure code=ERR_ASSERTION category=assertion locationLine=212 assertionLine=217 operator=strictEqual",
    "    AUDIT_READ_CHILD_V1 stage=reader_ready child=reader exit=0 signal=none errorType=NONE errorCode=NONE errorHint=NONE fileState=NONE fileLinks=none stateReads=1 paused=0 phase=UNKNOWN frame=none",
    "    AUDIT_READ_CHILD_V1 stage=writer_startup child=writer exit=1 signal=none errorType=Error errorCode=OTHER errorHint=AUDIT_JOURNAL_FILE_INVALID fileState=SHM_LINK_COUNT fileLinks=2 stateReads=none paused=none phase=UNKNOWN frame=none",
    "    RAW_AUDIT_EVIDENCE_MARKER",
    "  code: 'ERR_ASSERTION'",
    "  operator: 'strictEqual'",
    "  ...",
    "1..1",
  ];
  for (const line of tap) tracker.accept(line);
  tracker.finish();

  const output = emitted.join("\n");
  assert.match(output, /^FAIL audit child detail index=1 nameSha256=7de42ea56988b1d501c076c7 testPathSha256=1c53cc36da681d103bdb3884 failureType=testCodeFailure code=ERR_ASSERTION category=assertion locationLine=212 assertionLine=217 operator=strictEqual$/m);
  assert.match(output, /^FAIL audit read child stage=reader_ready child=reader exit=0 signal=none errorType=NONE errorCode=NONE errorHint=NONE fileState=NONE fileLinks=none stateReads=1 paused=0 phase=UNKNOWN frame=none$/m);
  assert.match(output, /^FAIL audit read child stage=writer_startup child=writer exit=1 signal=none errorType=Error errorCode=OTHER errorHint=AUDIT_JOURNAL_FILE_INVALID fileState=SHM_LINK_COUNT fileLinks=2 stateReads=none paused=none phase=UNKNOWN frame=none$/m);
  assert.doesNotMatch(output, /issue-392-audit-consistent-read\.test\.js|RAW_AUDIT_EVIDENCE_MARKER/);
});

test("Windows canonical output keeps allowlisted audit child process diagnostics", () => {
  const emitted = [];
  const tracker = createTapProgressRecorder((line) => emitted.push(line));
  const tap = [
    "not ok 1 - issue 392 audit fixture does not reuse an existing temp directory",
    "  ---",
    "  location: 'E:\\checkout\\test\\issue-392-audit-temp-directory.test.js:15:1'",
    "  failureType: 'testCodeFailure'",
    "  error: |-",
    "    CHILD_TAIL_HASH_V1 observed=12 subtests=34 lastResultSha256=0123456789abcdef01234567 lastSubtestSha256=89abcdef0123456789abcdef hintOnly=1",
    "    CHILD_DIAG_V1 exit=1 signal=none spawn=none footer=missing progress=none reporter=tap hint=node_exception failCount=unknown failTop=none failNested=none window=complete",
    "    RAW_AUDIT_EVIDENCE_MARKER",
    "  code: 'ERR_ASSERTION'",
    "  operator: 'strictEqual'",
    "  ...",
    "1..1",
  ];
  for (const line of tap) tracker.accept(line);
  tracker.finish();

  const output = emitted.join("\n");
  assert.match(output, /^FAIL audit child tail observed=12 subtests=34 lastResultSha256=0123456789abcdef01234567 lastSubtestSha256=89abcdef0123456789abcdef hintOnly=1$/m);
  assert.match(output, /^FAIL audit child process exit=1 signal=none spawn=none footer=missing progress=none reporter=tap hint=node_exception failCount=unknown failTop=none failNested=none window=complete$/m);
  assert.doesNotMatch(output, /issue-392-audit-consistent-read\.test\.js|RAW_AUDIT_EVIDENCE_MARKER/);
});

test("Windows canonical output keeps bounded restore fixture child state", () => {
  const emitted = [];
  const tracker = createTapProgressRecorder((line) => emitted.push(line));
  const tap = [
    "not ok 1 - abrupt exit after provider-orphan policy rename restores the prior pair before provider work and listener resume",
    "  ---",
    "  location: 'E:\\checkout\\test\\backup-restore-transaction-boundary.test.js:5911:1'",
    "  failureType: 'testCodeFailure'",
    "  error: |-",
    "    ROOTARK_BACKUP_FIXTURE_CHILD_V1 status=none signal=SIGTERM spawn=ETIMEDOUT timeout=1",
    "    UNTRUSTED_DIAGNOSTIC_TEXT",
    "  code: 'ERR_ASSERTION'",
    "  operator: 'strictEqual'",
    "  ...",
    "1..1",
  ];
  for (const line of tap) tracker.accept(line);
  tracker.finish();

  const output = emitted.join("\n");
  assert.match(output, /^FAIL backup fixture child status=none signal=SIGTERM spawn=ETIMEDOUT timeout=1$/m);
  assert.doesNotMatch(output, /UNTRUSTED_DIAGNOSTIC_TEXT|backup-restore-transaction-boundary\.test\.js/);
});

test("failed audit-read child output is reduced to allowlisted readiness fields", () => {
  const stdout = [
    "TAP version 13",
    "not ok 1 - issue 392 audit reads reserve the chain and sidecar while a concurrent event is deferred",
    "  ---",
    "  failureType: 'testCodeFailure'",
    "  error: |-",
    "    # ROOTARK_ISSUE392_AUDIT_READ_V1 stage=reader_ready child=reader exit=0 signal=none errorType=NONE errorCode=NONE errorHint=NONE fileState=NONE fileLinks=none stateReads=1 paused=0 phase=UNKNOWN frame=none",
    "    UNTRUSTED_DIAGNOSTIC_TEXT",
    "  code: 'ERR_TEST_FAILURE'",
    "  ...",
    "1..1",
    "# tests 1",
    "# pass 0",
    "# fail 1",
    "# cancelled 0",
    "# skipped 0",
    "# todo 0",
  ].join("\n");
  const summary = summarizeFailedChildTests({ status: 1, stdout });
  assert.match(summary, /^AUDIT_READ_CHILD_V1 stage=reader_ready child=reader exit=0 signal=none errorType=NONE errorCode=NONE errorHint=NONE fileState=NONE fileLinks=none stateReads=1 paused=0 phase=UNKNOWN frame=none$/m);
  assert.doesNotMatch(summary, /UNTRUSTED_DIAGNOSTIC_TEXT|issue-392-audit-consistent-read\.test\.js|ROOTARK_ISSUE392_AUDIT_READ_V1/);
});

test("failed audit-read writer outcome exposes only bounded process state", () => {
  const stdout = [
    "TAP version 13",
    "not ok 1 - issue 392 audit reads reserve the chain and sidecar while a concurrent event is deferred",
    "  ---",
    "  failureType: 'testCodeFailure'",
    "  error: |-",
    "    # ROOTARK_ISSUE392_AUDIT_READ_V1 stage=writer_outcome child=writer exit=1 signal=none errorType=Error errorCode=EIO errorHint=OTHER fileState=SAFE fileLinks=none stateReads=none paused=none phase=DEFER_AUDIT frame=eval:476",
    "    UNTRUSTED_DIAGNOSTIC_TEXT",
    "  code: 'ERR_ASSERTION'",
    "  ...",
    "1..1",
    "# tests 1",
    "# pass 0",
    "# fail 1",
    "# cancelled 0",
    "# skipped 0",
    "# todo 0",
  ].join("\n");
  const summary = summarizeFailedChildTests({ status: 1, stdout });
  assert.match(summary, /^AUDIT_READ_CHILD_V1 stage=writer_outcome child=writer exit=1 signal=none errorType=Error errorCode=EIO errorHint=OTHER fileState=SAFE fileLinks=none stateReads=none paused=none phase=DEFER_AUDIT frame=eval:476$/m);
  assert.doesNotMatch(summary, /UNTRUSTED_DIAGNOSTIC_TEXT|issue-392-audit-consistent-read\.test\.js|ROOTARK_ISSUE392_AUDIT_READ_V1/);
});

test("issue 392 audit fixture does not reuse an existing temp directory", { timeout: AUDIT_FIXTURE_TEST_TIMEOUT_MS }, () => {
  // The canonical Windows runner points TEMP/TMP at an ACL-verified disposable root.
  const tempRoot = process.env.ROOTARK_TEST_TMP_DIR || os.tmpdir();
  const workspace = fs.mkdtempSync(path.join(tempRoot, "rootark-issue392-audit-temp-"));
  const fixedUuid = "00000000-0000-4000-8000-000000000000";
  const existingDirectory = path.join(workspace, `rootark-issue392-audit-read-${fixedUuid}`);
  const sentinel = path.join(existingDirectory, "preserve-me");
  const fixtureTest = path.join(ROOT, "test", "issue-392-audit-consistent-read.test.js");
  fs.mkdirSync(existingDirectory);
  fs.writeFileSync(sentinel, "keep");

  try {
    const result = spawnSync(process.execPath, ["--test", fixtureTest], {
      cwd: ROOT,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEMP: workspace,
        TMP: workspace,
        ROOTARK_TEST_TMP_DIR: workspace,
        ROOTARK_TEST_FIXED_AUDIT_TEMP_UUID: fixedUuid,
      },
      encoding: "utf8",
      windowsHide: true,
    });
    const diagnostics = result.status === 0 ? "" : [
      summarizeFailedChildTests(result),
      summarizeUnrecognizedChild(result),
    ].filter(Boolean).join("\n");
    assert.equal(result.status, 0, diagnostics || "the real audit-read regression must complete successfully");
    assert.ok(fs.existsSync(sentinel), "the fixture must preserve a pre-existing temp directory");
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true, maxRetries: 4 });
  }
});
