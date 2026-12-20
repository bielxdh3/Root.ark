"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { createTapProgressRecorder } = require("../scripts/run-windows-canonical-tests");

const title = "strict ZK10 rejects authenticated legacy POST, PUT and chunk multipart before any disk or cloud intent";
const file = "test/issue-65-zk10-strict-legacy-upload-ingress.test.js";
const hash = (value) => createHash("sha256").update(value).digest("hex").slice(0, 24);

function record(diagnostic, source = file, testTitle = title) {
  const output = [];
  const tracker = createTapProgressRecorder((line) => output.push(line));
  for (const line of [
    `not ok 310 - ${testTitle}`,
    "  ---",
    `  location: 'D:\\\\a\\\\Root.ark\\\\Root.ark\\\\${source}:310:1'`,
    "  failureType: 'testCodeFailure'",
    "  code: 'ERR_ASSERTION'",
    "  ...",
    diagnostic,
  ]) tracker.accept(line);
  tracker.finish();
  return output.join("\n");
}

test("canonical reporter keeps only an allowlisted fixture-entry identifier for the exact ZK10 test", () => {
  const diagnostic = "# ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_FILE_OPEN code=ENOENT fixtureId=a1b2c3d4e5f60718";
  const safe = record(diagnostic);
  assert.match(safe, /fixtureStage=SNAPSHOT_FILE_OPEN fixtureError=ENOENT fixtureId=a1b2c3d4e5f60718/);
  assert.doesNotMatch(safe, /strict ZK10|issue-65-zk10|D:\\\\a|ROOTARK_FIXTURE_V1|secret|actual=/);

  for (const rejected of [
    record(diagnostic.replace("SNAPSHOT_FILE_OPEN", "SECRET_PATH")),
    record(diagnostic + " path=C:\\\\private\\\\fixture"),
    record(diagnostic, "test/other.test.js"),
    record(diagnostic, file, `${title} altered`),
  ]) {
    assert.doesNotMatch(rejected, /fixtureStage=|fixtureError=|fixtureId=/);
    assert.doesNotMatch(rejected, /C:\\\\private|SECRET_PATH/);
  }
});

test("canonical reporter keeps bounded relative snapshot paths for the exact ZK10 test", () => {
  const diagnostic = "# ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_DIFF kind=added paths=data/chunk-quota.sqlite,uploads/root/simple.txt more=2";
  const safe = record(diagnostic);
  assert.match(safe, /fixtureDiffKind=added fixtureDiffPaths=data\/chunk-quota\.sqlite,uploads\/root\/simple\.txt fixtureDiffMore=2/);
  assert.doesNotMatch(safe, /strict ZK10|issue-65-zk10|D:\\\\a|ROOTARK_FIXTURE_V1|secret|actual=/);

  for (const rejected of [
    record(diagnostic.replace("kind=added", "kind=secret")),
    record(diagnostic.replace("data/chunk-quota.sqlite,uploads/root/simple.txt", "../private")),
    record(diagnostic + " C:\\\\private"),
    record(diagnostic, "test/other.test.js"),
    record(diagnostic, file, `${title} altered`),
  ]) {
    assert.doesNotMatch(rejected, /fixtureDiffKind=|fixtureDiffPaths=|fixtureDiffMore=/);
    assert.doesNotMatch(rejected, /C:\\\\private|\.\.\/private|kind=secret/);
  }
});
