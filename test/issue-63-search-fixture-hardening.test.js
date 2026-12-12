"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { createRedactedOutputTail, describeChildExit } = require("./support/disposable-server-output");

test("ordinary search HTTP fixture diagnostics redact fixture secrets and stay bounded", () => {
  const secret = "fixture-secret-value";
  const privatePath = "C:\\private\\sandbox";
  const tail = createRedactedOutputTail({ secrets: [secret, privatePath], maxChars: 120 });
  tail.push("x".repeat(500));
  tail.push(`\nstartup failed for ${privatePath}\\data with key ${secret}\n`);
  tail.push(`inspected '${JSON.stringify(privatePath).slice(1, -1)}\\\\data'\n`);

  const report = describeChildExit({ exitCode: 1, signalCode: null }, tail);
  assert.match(report, /^exitCode=1 signal=null/);
  assert.match(report, /startup failed for \[redacted\]\\data with key \[redacted\]/);
  assert.ok(!report.includes(secret));
  assert.ok(!report.includes(privatePath));
  assert.ok(!report.includes("C:\\\\private"));
  assert.match(report, /inspected '\[redacted\]/);
  assert.ok(tail.text().length <= 120);
  assert.equal(describeChildExit({ exitCode: null, signalCode: "SIGTERM" },
    createRedactedOutputTail()), "exitCode=null signal=SIGTERM");

  const fixture = fs.readFileSync(path.join(__dirname, "issue-63-ordinary-search-http.test.js"), "utf8");
  assert.match(fixture, /stdio: \["ignore", "pipe", "pipe"\]/);
  assert.match(fixture, /did not listen: \$\{describeChildExit\(child, outputTail\)\}/);
});

test("Issue 63 revision-index Edge fixture bounds every CDP await before cleanup", () => {
  const source = fs.readFileSync(path.join(__dirname,
    "issue-63-real-edge-revision-index.test.js"), "utf8");
  assert.match(source, /signal: AbortSignal\.timeout\(10000\)/);
  assert.match(source, /await bounded\(new Promise\(\(resolve, reject\) => \{\s*socket\.addEventListener\("open"/);
  assert.match(source, /return bounded\(reply\)\.finally\(\(\) => pending\.delete\(id\)\);/);
  assert.match(source, /socket\.addEventListener\("close", \(\) => \{/);
});
