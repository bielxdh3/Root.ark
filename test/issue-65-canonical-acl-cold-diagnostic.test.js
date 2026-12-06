"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { createTapProgressRecorder } = require("../scripts/run-windows-canonical-tests");
const { reportEdgeFailure } = require("../scripts/edge-test-failure-diagnostic");
const { parseAclFailureDiagnostic, createAclFailureDiagnostic } =
  require("../scripts/acl-test-failure-diagnostic");

const name = "Windows native ACL worker initialization leaves the Node event loop responsive";
const file = "test/issue-65-sync-webdav-windows-junction-acl.test.js";
const hash = (value) => createHash("sha256").update(value).digest("hex").slice(0, 24);
const pending = Object.freeze({ nameHash: hash(name), pathHash: hash(file) });
const line = (stage) =>
  `# ROOTARK_ACL_V1 case=WEB_DAV_COLD stage=${stage} code=ASSERTION trust=UNKNOWN`;
const edgeName = "real Edge: selected 128-revision UI batches consume replacement consent and cancel later-window search atomically";
const edgeFile = "test/issue-63-real-edge-replacement-consent.test.js";
const edgeLine = "# ROOTARK_EDGE_V1 case=ISSUE63_REPLACEMENT stage=CANCEL_FLOW code=ASSERTION";
const replacementLine = "# ROOTARK_EDGE_V1 case=REPLACEMENT_CONSENT stage=VISIBLE_CANCEL code=PAUSE_MISSING";

function recordEdgeFailure(diagnostics, title = edgeName, source = edgeFile) {
  const printed = [];
  const tracker = createTapProgressRecorder((message) => printed.push(message));
  for (const sample of [
    `not ok 706 - ${title}`,
    "  ---",
    `  location: 'D:\\a\\Root.ark\\Root.ark\\${source}:548:1'`,
    "  failureType: 'testCodeFailure'",
    "  code: 'ERR_ASSERTION'",
    "  ...",
    ...(Array.isArray(diagnostics) ? diagnostics : [diagnostics]),
  ]) tracker.accept(sample);
  tracker.finish();
  return printed.join("\n");
}

test("canonical ACL diagnosis binds both hashed identities and only two failure classes", () => {
  for (const stage of ["INSUFFICIENT_TICKS", "EVENT_LOOP_STALL"]) {
    assert.deepEqual(parseAclFailureDiagnostic(line(stage), pending), {
      stage, code: "ASSERTION", trust: "UNKNOWN",
    });
    for (const bad of [
      { ...pending, nameHash: "0".repeat(24) },
      { ...pending, pathHash: "0".repeat(24) },
      { ...pending, nameHash: name },
      { ...pending, pathHash: file },
      { name, path: file, nameHash: "0".repeat(24), pathHash: "0".repeat(24) },
    ]) assert.equal(parseAclFailureDiagnostic(line(stage), bad), null);
  }
  for (const invalid of ["OTHER", "UNKNOWN", "INSUFFICIENT_TICKS C:/private", "EVENT_LOOP_STALL token=secret"]) {
    assert.equal(parseAclFailureDiagnostic(line(invalid), pending), null);
  }
  for (const malformed of [
    line("INSUFFICIENT_TICKS").replace("ASSERTION", "RUNTIME"),
    line("EVENT_LOOP_STALL").replace("trust=UNKNOWN", "trust=ACCEPTED"),
    line("EVENT_LOOP_STALL") + " SECRET_PATH",
  ]) assert.equal(parseAclFailureDiagnostic(malformed, pending), null);
});

test("hash matching retains the existing fixed ACL cases without trusting caller titles", () => {
  const oldTitle = "Windows generic access ACEs cannot evade private snapshot ancestor checks";
  const oldFile = "test/issue-65-legacy-deterministic-evidence-manifest.test.js";
  const old = "# ROOTARK_ACL_V1 case=LEGACY_GENERIC_ACE stage=ACE_READBACK code=ASSERTION trust=UNKNOWN";
  assert.deepEqual(parseAclFailureDiagnostic(old, {
    nameHash: hash(oldTitle), pathHash: hash(oldFile),
  }), { stage: "ACE_READBACK", code: "ASSERTION", trust: "UNKNOWN" });
  assert.equal(parseAclFailureDiagnostic(old, {
    nameHash: hash(oldTitle + " "), pathHash: hash(oldFile),
  }), null);
});

test("local fixture crash failure stages are pinned to the actual test and do not disclose child stderr", async () => {
  const title = "repeated crashes before and after initial journal link ignore unrelated pre-link orphan";
  const filePath = "test/issue-65-local-fixture-migration-journal.test.js";
  const stages = ["FIXTURE_READY", "PRELINK_CHILD_EXIT", "PRELINK_JOURNAL",
    "POSTLINK_CHILD_EXIT", "POSTLINK_JOURNAL", "RECOVERY", "FINAL_BYTES"];
  const verified = { nameHash: hash(title), pathHash: hash(filePath) };
  const printed = [];
  const tracker = createTapProgressRecorder((message) => printed.push(message));
  for (const stage of stages) {
    const diagnostic = `# ROOTARK_ACL_V1 case=LOCAL_FIXTURE_CRASH stage=${stage} code=ASSERTION trust=UNKNOWN`;
    assert.deepEqual(parseAclFailureDiagnostic(diagnostic, verified), {
      stage, code: "ASSERTION", trust: "UNKNOWN",
    });
    assert.equal(parseAclFailureDiagnostic(diagnostic, { ...verified, pathHash: "0".repeat(24) }), null);
  }
  const diagnostic = "# ROOTARK_ACL_V1 case=LOCAL_FIXTURE_CRASH stage=PRELINK_CHILD_EXIT code=ASSERTION trust=UNKNOWN";
  for (const line of [
    `not ok 1257 - ${title}`,
    "  ---",
    String.raw`  location: 'D:\a\Root.ark\Root.ark\test\issue-65-local-fixture-migration-journal.test.js:400:1'`,
    "  failureType: 'testCodeFailure'", "  code: 'ERR_ASSERTION'",
    "  ...", diagnostic,
  ]) tracker.accept(line);
  tracker.finish();
  assert.match(printed.join("\n"), /aclStage=PRELINK_CHILD_EXIT aclError=ASSERTION aclTrust=UNKNOWN/);
  assert.doesNotMatch(printed.join("\n"), /repeated crashes|D:\\|ROOTARK_SYNTHETIC_PLAN|password=/);
  assert.equal(parseAclFailureDiagnostic(diagnostic.replace("PRELINK_CHILD_EXIT", "SECRET_PATH"), verified), null);
  const produced = [];
  const diagnosticProducer = createAclFailureDiagnostic({ diagnostic: (value) => produced.push(value) },
    "LOCAL_FIXTURE_CRASH");
  diagnosticProducer.stage("PRELINK_CHILD_EXIT");
  await assert.rejects(diagnosticProducer.run(() => {
    throw Object.assign(new Error("synthetic child status mismatch"), { code: "ERR_ASSERTION" });
  }), /synthetic child status mismatch/);
  if (process.platform === "win32") assert.deepEqual(produced, [diagnostic.slice(2)]);
  else assert.deepEqual(produced, []);
});

test("canonical TAP recorder reveals bounded cold-ACL categories but no raw title/path/secret", () => {
  for (const stage of ["INSUFFICIENT_TICKS", "EVENT_LOOP_STALL"]) {
    const printed = [];
    const tracker = createTapProgressRecorder((message) => printed.push(message));
    const lines = [
      `not ok 1079 - ${name}`,
      // Match real Node 22 TAP: structural failure metadata belongs inside
      // the opened YAML block. Stage breadcrumbs may follow it separately.
      "  ---",
      String.raw`  location: 'D:\a\Root.ark\Root.ark\test\issue-65-sync-webdav-windows-junction-acl.test.js:169:1'`,
      "  failureType: 'testCodeFailure'",
      "  code: 'ERR_ASSERTION'",
      "  ...",
      line(stage),
    ];
    for (const sample of lines) tracker.accept(sample);
    tracker.finish();
    assert.match(printed.join("\n"), new RegExp(`aclStage=${stage} aclError=ASSERTION aclTrust=UNKNOWN`));
    assert.doesNotMatch(printed.join("\n"), /Windows native ACL|Root\.ark|D:\\|password|token=secret|not ok/);
    assert.equal(tracker.state.failures, 1);
  }
});

test("canonical TAP reporter forwards only an enum diagnosis for the exact replacement-consent fixture", () => {
  const safe = recordEdgeFailure(edgeLine);
  assert.match(safe, /edgeStage=CANCEL_FLOW edgeError=ASSERTION/);
  assert.doesNotMatch(safe, /selected 128-revision|issue-63-real-edge|D:\\a\\Root|actual=|secret=/);

  const rejected = recordEdgeFailure(`${edgeLine} path=D:\\private\\value actual=DO_NOT_LOG`);
  assert.doesNotMatch(rejected, /edgeStage=|D:\\private|actual=|DO_NOT_LOG/);

  const wrongFixture = recordEdgeFailure(edgeLine, `${edgeName} `);
  assert.doesNotMatch(wrongFixture, /edgeStage=/);

  const wrongPath = recordEdgeFailure(edgeLine, edgeName,
    "test/issue-63-other-edge-fixture.test.js");
  assert.doesNotMatch(wrongPath, /edgeStage=/);

  assert.throws(() => reportEdgeFailure({ diagnostic() {} }, "ISSUE63_REPLACEMENT",
    "C:\\private", Object.assign(new Error("DO_NOT_LOG"), { code: "ERR_ASSERTION" })),
  /INVALID_EDGE_DIAGNOSTIC_STAGE/);
});

test("canonical TAP summary retains the specific replacement-consent diagnosis over its later generic fallback", () => {
  const summary = recordEdgeFailure([replacementLine, edgeLine]);
  assert.match(summary, /edgeStage=VISIBLE_CANCEL edgeError=PAUSE_MISSING/);
  assert.doesNotMatch(summary, /edgeStage=CANCEL_FLOW edgeError=ASSERTION/);
});

test("canonical Windows breadcrumb hashes last subtest/result without leaking untrusted labels", () => {
  const output = [];
  const tracker = createTapProgressRecorder((line) => output.push(line));
  const secretTitle = "test C:\\private\\hidden password=DO_NOT_LOG";
  const secretSubtest = "path=C:\\private\\another secret=DO_NOT_LOG";
  tracker.accept(`# Subtest: ${secretSubtest}`);
  tracker.accept(`ok 1 - ${secretTitle}`);
  assert.equal(tracker.state.results, 1);
  assert.equal(tracker.state.subtests, 1);
  const summary = tracker.safeSummary();
  assert.match(summary, new RegExp(`lastSubtestSha256=${hash(secretSubtest)}`));
  assert.match(summary, new RegExp(`lastResultSha256=${hash(secretTitle)}`));
  assert.doesNotMatch(summary + output.join("\n"), /DO_NOT_LOG|C:\\private|password=|secret=/);
});

test("cold diagnostic producer has only pinned stage choices and retains a genuine failure", async () => {
  const printed = [];
  const diag = createAclFailureDiagnostic({ diagnostic: (message) => printed.push(message) }, "WEB_DAV_COLD");
  for (const stage of ["INSUFFICIENT_TICKS", "EVENT_LOOP_STALL"]) {
    diag.stage(stage);
    await assert.rejects(diag.run(() => { throw Object.assign(new Error("fixture-only"), { code: "ERR_ASSERTION" }); }),
      /fixture-only/);
  }
  assert.throws(() => diag.stage("SENSITIVE_CONTENT"), /INVALID_ACL_DIAGNOSTIC_STAGE/);
  // On non-Windows production diagnostics are deliberately disabled.
  if (process.platform === "win32") assert.deepEqual(printed, [line("INSUFFICIENT_TICKS").slice(2), line("EVENT_LOOP_STALL").slice(2)]);
  else assert.deepEqual(printed, []);
});
