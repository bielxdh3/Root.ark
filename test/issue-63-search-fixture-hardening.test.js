"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const { createRedactedOutputTail, describeChildExit } = require("./support/disposable-server-output");
const { createCdpBudget } = require("./support/edge-cdp-budget");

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
  assert.match(source, /createCdpBudget\(\{\s*totalMs: 60000, signal: t\.signal,/);
  assert.match(source, /timeout: 85_000/);
  assert.match(source, /AbortSignal\.any\(\[AbortSignal\.timeout\(remaining\(10000\)\), t\.signal\]\)/);
  assert.match(source, /await bounded\(new Promise\(\(resolve, reject\) => \{\s*socket\.addEventListener\("open"/);
  assert.match(source, /return bounded\(reply, 10000\)\.finally\(\(\) => pending\.delete\(id\)\);/);
  assert.match(source, /socket\.addEventListener\("close", \(\) => \{/);
  assert.match(source, /await waitFor\(\(\) => readEdgeDevToolsPort\(profile\), 26000\);/);
  assert.match(source, /const result = await waitFor\(async \(\) => \{/);
  assert.match(source, /^\s*}, 32000\);$/m);
  assert.doesNotMatch(source, /const waitFor = async/);
});

test("Edge CDP budget stops stages that each fit their own limit but exceed the shared deadline", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 0 });
  const budget = createCdpBudget({ totalMs: 20000, timeoutError: "BUDGET_TIMEOUT" });
  const stage = () => new Promise((resolve) => setTimeout(() => resolve("ok"), 8000));

  const first = budget.bounded(stage(), 10000);
  t.mock.timers.tick(8000);
  assert.equal(await first, "ok");
  const second = budget.bounded(stage(), 10000);
  t.mock.timers.tick(8000);
  assert.equal(await second, "ok");

  // 16 s spent: the third 8-second stage only gets the remaining 4 s.
  const third = assert.rejects(budget.bounded(stage(), 10000), /^Error: BUDGET_TIMEOUT$/);
  t.mock.timers.tick(4000);
  await third;
  assert.equal(budget.remaining(10000), 0);
  await assert.rejects(budget.waitFor(() => "late", 10000), /^Error: BUDGET_TIMEOUT$/);
});

test("Edge CDP polling requires a per-wait timeout", async () => {
  const budget = createCdpBudget({ totalMs: 0, timeoutError: "BUDGET_TIMEOUT" });
  await assert.rejects(budget.waitFor(() => null), {
    name: "TypeError",
    message: "EDGE_CDP_WAIT_TIMEOUT_REQUIRED",
  });
});

test("Edge CDP budget caps the last poll at the wait's own end and stops on test abort", async (t) => {
  t.mock.timers.enable({ apis: ["setTimeout", "Date"], now: 0 });
  const controller = new AbortController();
  const budget = createCdpBudget({ totalMs: 60000, signal: controller.signal, timeoutError: "BUDGET_TIMEOUT" });

  // Each poll would take 8 s; the wait allows 10 s in total, so the second
  // poll is cut at 10 s instead of finishing at 16 s.
  let polls = 0;
  const slowPoll = () => { polls++; return new Promise((resolve) => setTimeout(() => resolve(null), 8000)); };
  let settledAt = null;
  const waiting = assert.rejects(budget.waitFor(slowPoll, 10000), /^Error: BUDGET_TIMEOUT$/)
    .then(() => { settledAt = Date.now(); });
  for (let elapsed = 0; elapsed < 20000 && settledAt === null; elapsed += 10) {
    t.mock.timers.tick(10);
    await new Promise(setImmediate);
  }
  await waiting;
  assert.equal(polls, 2);
  assert.equal(settledAt, 10000);

  const pending = budget.bounded(new Promise(() => {}), 10000);
  controller.abort();
  await assert.rejects(pending, /^Error: BUDGET_TIMEOUT:aborted$/);
});
