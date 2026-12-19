"use strict";

const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { canonicalTestArgs, createTapProgressRecorder, parseIssue394AccountRecreateDiagnostic,
  parseIssue394AccountRecreateChildDiagnostic, classifyIssue394StartupStderr,
  issue394StartupStderrDetails, canonicalWindowsTestEnvironment } = require("../scripts/run-windows-canonical-tests");
const { requireAllCanonicalShards } = require("../scripts/check-windows-ci-results");
const ROOT = path.resolve(__dirname, "..");

test("canonical runner defaults to full npm test and accepts only the two fixed shards", () => {
  const full = ["test", "--", "--test-reporter=tap", "--test-concurrency=2"];
  assert.deepEqual(canonicalTestArgs([]), full);
  for (const shard of ["1/2", "2/2"]) {
    assert.deepEqual(canonicalTestArgs([`--shard=${shard}`]), [...full, `--test-shard=${shard}`]);
  }
  for (const args of [["--shard=1/3"], ["--shard=0/2"], ["--shard=1/2", "--shard=2/2"],
    ["--test-name-pattern=anything"], ["--shard=1/2", "other.test.js"]]) {
    assert.throws(() => canonicalTestArgs(args));
  }
});

test("Windows console preload remains resolvable in nested workers after a test changes cwd", (t) => {
  if (process.platform !== "win32") {
    t.skip("exercises the Windows test-worker startup environment");
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-preload-worker-cwd-"));
  try {
    const baseEnvironment = { ...process.env, NODE_TEST_CONTEXT: "child-v8" };
    delete baseEnvironment.NODE_OPTIONS;
    const env = canonicalWindowsTestEnvironment(baseEnvironment, process.platform, dir);
    const preloadPath = path.resolve(ROOT, "scripts", "windows-test-stdout-workaround.js").replaceAll("\\", "/");
    assert.ok(env.NODE_OPTIONS?.includes(preloadPath), "canonical Windows environment must carry an absolute preload for worker startup");
    const fixture = path.join(dir, "worker-parent.js");
    fs.writeFileSync(fixture, [
      `process.chdir(${JSON.stringify(dir)});`,
      "const { Worker } = require('node:worker_threads');",
      "const worker = new Worker(\"require('node:worker_threads').parentPort.postMessage('ready')\", { eval: true });",
      "worker.once('message', () => worker.terminate().then(() => process.exit(0)));",
      "worker.once('error', (error) => { const missing = String(error.message).includes('windows-test-stdout-workaround.js') ? 'preload' : 'other'; process.stderr.write(`NESTED_WORKER_ERROR=${error.code || error.name}; MISSING=${missing}`); process.exit(1); });",
    ].join("\n"));
    const result = spawnSync(process.execPath, [fixture], {
      cwd: ROOT, env, encoding: "utf8", timeout: 10_000,
    });
    assert.equal(result.error, undefined, "nested worker must start before the bounded timeout");
    const workerError = /NESTED_WORKER_ERROR=([A-Z_]+)/.exec(result.stderr || "")?.[1] || "none";
    const missing = /MISSING=(preload|other)/.exec(result.stderr || "")?.[1] || "unknown";
    const stderrFailure = String(result.stderr || "").includes("Cannot find module") ? "missing-module"
      : String(result.stderr || "").length ? "other" : "none";
    assert.equal(result.status, 0, `nested worker exit=${String(result.status)}; workerError=${workerError}; missing=${missing}; stderr=${stderrFailure}`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows canonical tests keep non-ASCII child console output out of TAP frames", (t) => {
  if (process.platform !== "win32") {
    t.skip("exercises the Windows Node test-worker IPC path");
    return;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-test-runner-unicode-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const fixture = [
    "const test = require('node:test');",
    "for (let i = 0; i < 200; i++) {",
    "  test(`unicode-output-${i}`, () => {",
    "    setImmediate(() => console.log(`⚠️ fixture warning ${i}`));",
    "  });",
    "}",
  ].join("\n");
  const fixturePath = path.join(dir, "unicode-stdout.test.js");
  fs.writeFileSync(fixturePath, fixture);
  const env = canonicalWindowsTestEnvironment({ ...process.env }, process.platform, dir);
  delete env.ROOTARK_TEST_WORKER_STDOUT_REDIRECT;
  delete env.NODE_TEST_CONTEXT;
  const args = ["--test", ...canonicalTestArgs([]).slice(2), fixturePath];
  const result = spawnSync(process.execPath, args, { cwd: ROOT, env, encoding: "utf8", timeout: 30_000 });

  assert.equal(result.error, undefined, "Unicode stdout fixture must finish within its timeout");
  assert.equal(result.status, 0,
    `runner status=${String(result.status)}; summary=${/^# tests 200$/m.test(result.stdout)}; stderrBytes=${Buffer.byteLength(result.stderr || "", "utf8")}`);
  assert.match(result.stdout, /^# tests 200$/m);
  assert.match(result.stdout, /^# pass 200$/m);
  assert.match(result.stdout, /^# fail 0$/m);
});

test("account recreation failure stages are accepted only for the exact test and fixed labels", () => {
  const title = "deleting and recreating an account does not restore its retained group authorization";
  const file = "test/auth-security.test.js";
  const hash = (value) => createHash("sha256").update(value).digest("hex").slice(0, 24);
  const pending = { nameHash: hash(title), pathHash: hash(file) };

  assert.deepEqual(parseIssue394AccountRecreateDiagnostic(
    "# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=ACCOUNT_DELETE_STATUS code=ASSERTION", pending),
  { stage: "ACCOUNT_DELETE_STATUS", code: "ASSERTION" });
  for (const [line, identity] of [
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=ACCOUNT_DELETE_STATUS code=ASSERTION path=C:\\private", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=SECRET_PATH code=ASSERTION", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=ACCOUNT_DELETE_STATUS code=SECRET", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=ACCOUNT_DELETE_STATUS code=ASSERTION", { ...pending, pathHash: hash("test/other.test.js") }],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=ACCOUNT_DELETE_STATUS code=ASSERTION", { ...pending, nameHash: hash(`${title} altered`) }],
  ]) assert.equal(parseIssue394AccountRecreateDiagnostic(line, identity), null);
});

test("account recreation child status accepts only fixed lifecycle values for the exact readiness failure", () => {
  const title = "deleting and recreating an account does not restore its retained group authorization";
  const file = "test/auth-security.test.js";
  const hash = (value) => createHash("sha256").update(value).digest("hex").slice(0, 24);
  const pending = { nameHash: hash(title), pathHash: hash(file), accountRecreation: { stage: "SERVER_READY", code: "NETWORK" } };

  assert.equal(typeof parseIssue394AccountRecreateChildDiagnostic, "function");
  assert.equal(classifyIssue394StartupStderr("Error: listen EADDRINUSE: address in use at C:\\private"), "EADDRINUSE");
  assert.equal(classifyIssue394StartupStderr("Error: Untrusted principal can replace chunk staging path"), "CHUNK_ACL_UNTRUSTED_PRINCIPAL");
  assert.equal(classifyIssue394StartupStderr("Error: Windows chunk staging ACL validation timed out"), "CHUNK_ACL_EXEC_TIMEOUT");
  assert.equal(classifyIssue394StartupStderr("Error: Windows chunk staging ACL validation failed"), "CHUNK_ACL_VALIDATION_FAILED");
  assert.equal(classifyIssue394StartupStderr("Error: startup failed for C:\\private token=not-for-logs"), "OTHER");
  const rawRestoreStartupStderr = "[restore] startup acknowledgement or provider inventory initialization failed; startup blocked: Error: private path C:\\Users\\fixture\\restore.json token=not-for-logs";
  assert.equal(classifyIssue394StartupStderr(rawRestoreStartupStderr), "RESTORE_ACK_GATE");
  assert.equal(classifyIssue394StartupStderr(""), "NONE");
  assert.deepEqual(issue394StartupStderrDetails(
    "TypeError: private path C:\\Users\\fixture\\restore.json token=not-for-logs\n"
      + "    at startup (C:\\Users\\fixture\\server.js:14128:9)"),
  { errorType: "TypeError", frame: "server.js:14128", callerFrame: "none" });
  assert.deepEqual(issue394StartupStderrDetails(
    "Error: private path C:\\Users\\fixture\\restore.json token=not-for-logs"),
  { errorType: "Error", frame: "none", callerFrame: "none" });
  assert.deepEqual(issue394StartupStderrDetails(
    "Error: Untrusted principal can replace chunk staging path\n"
      + "    at runAclScript (C:\\Users\\fixture\\repo\\services\\chunkUploadWindowsAcl.js:241:11)\n"
      + "    at ensureWindowsChunkUploadRoot (C:\\Users\\fixture\\repo\\services\\chunkUploadWindowsAcl.js:247:3)\n"
      + "    at initializeTrash (C:\\Users\\fixture\\repo\\services\\trashService.js:153:9)"),
  { errorType: "Error", frame: "chunkUploadWindowsAcl.js:241", callerFrame: "trashService.js:153" });
  assert.deepEqual(parseIssue394AccountRecreateChildDiagnostic(
    "# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=EADDRINUSE stderrType=TypeError stderrFrame=server.js:14128 stderrCallerFrame=none", pending),
  { spawn: "spawned", exitCode: null, signal: "none", close: "open", alive: true, stderrCode: "EADDRINUSE",
    stderrType: "TypeError", stderrFrame: "server.js:14128", stderrCallerFrame: "none" });
  assert.deepEqual(parseIssue394AccountRecreateChildDiagnostic(
    "# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=3221225477 signal=SIGABRT close=closed alive=no stderrCode=ERR_MODULE_NOT_FOUND stderrType=Error stderrFrame=none stderrCallerFrame=none", pending),
  { spawn: "spawned", exitCode: 3221225477, signal: "SIGABRT", close: "closed", alive: false,
    stderrCode: "ERR_MODULE_NOT_FOUND", stderrType: "Error", stderrFrame: "none", stderrCallerFrame: "none" });

  for (const [line, identity] of [
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=EADDRINUSE path=C:\\private", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=anything exitCode=none signal=none close=open alive=yes stderrCode=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=4294967296 signal=none close=closed alive=no stderrCode=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=SIGOTHER close=open alive=yes stderrCode=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=none", { ...pending, accountRecreation: { stage: "AGENT_LOGIN", code: "NETWORK" } }],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=none", { ...pending, pathHash: hash("test/other.test.js") }],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=C:\\private stderrType=Error stderrFrame=none stderrCallerFrame=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=none stderrType=Other stderrFrame=none stderrCallerFrame=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=none stderrType=Error stderrFrame=C:\\private stderrCallerFrame=none", pending],
    ["# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=none stderrType=Error stderrFrame=none stderrCallerFrame=C:\\private", pending],
  ]) assert.equal(parseIssue394AccountRecreateChildDiagnostic(line, identity), null);

  const output = [];
  const tracker = createTapProgressRecorder((line) => output.push(line));
  tracker.accept(`not ok 1 - ${title}`);
  tracker.accept("  ---");
  tracker.accept("  location: '/repo/test/auth-security.test.js:362:1'");
  tracker.accept("  failureType: 'testCodeFailure'");
  tracker.accept("  code: 'ERR_TEST_FAILURE'");
  tracker.accept("  error: 'connect ECONNREFUSED'");
  tracker.accept("  ...");
  tracker.accept("# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=SERVER_READY code=NETWORK");
  tracker.accept("# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=none signal=none close=open alive=yes stderrCode=EADDRINUSE stderrType=TypeError stderrFrame=server.js:14128 stderrCallerFrame=none");
  tracker.finish();
  const detail = output.find((line) => line.startsWith("FAIL detail index=1"));
  assert.match(detail, /groupRecreationChildSpawn=spawned groupRecreationChildExitCode=none/);
  assert.match(detail, /groupRecreationChildSignal=none groupRecreationChildClose=open groupRecreationChildAlive=yes/);
  assert.match(detail, /groupRecreationStderrCode=EADDRINUSE/);
  assert.match(detail, /groupRecreationStderrType=TypeError groupRecreationStderrFrame=server\.js:14128/);
  assert.match(detail, /groupRecreationStderrCallerFrame=none/);
  assert.equal(detail.includes("/repo/"), false);

  const safeOutput = [];
  const safeTracker = createTapProgressRecorder((line) => safeOutput.push(line));
  safeTracker.accept(`not ok 1 - ${title}`);
  safeTracker.accept("  ---");
  safeTracker.accept("  location: '/repo/test/auth-security.test.js:362:1'");
  safeTracker.accept("  failureType: 'testCodeFailure'");
  safeTracker.accept("  code: 'ERR_TEST_FAILURE'");
  safeTracker.accept("  error: 'connect ECONNREFUSED'");
  safeTracker.accept("  ...");
  safeTracker.accept("# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=SERVER_READY code=NETWORK");
  const safeStderr = issue394StartupStderrDetails(rawRestoreStartupStderr);
  safeTracker.accept(`# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1 spawn=spawned exitCode=1 signal=none close=closed alive=no stderrCode=${classifyIssue394StartupStderr(rawRestoreStartupStderr)} stderrType=${safeStderr.errorType} stderrFrame=${safeStderr.frame} stderrCallerFrame=${safeStderr.callerFrame}`);
  safeTracker.finish();
  const safeDetail = safeOutput.find((line) => line.startsWith("FAIL detail index=1"));
  assert.match(safeDetail, /groupRecreationStderrCode=RESTORE_ACK_GATE/);
  assert.match(safeDetail, /groupRecreationStderrType=Error groupRecreationStderrFrame=none/);
  assert.match(safeDetail, /groupRecreationStderrCallerFrame=none/);
  assert.equal(safeDetail.includes("C:\\Users\\fixture\\restore.json"), false);
  assert.equal(safeDetail.includes("not-for-logs"), false);
  assert.equal(safeDetail.includes(rawRestoreStartupStderr), false);
});

test("Node's fixed shards partition the same discovered test files without omissions or duplicates", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-canonical-shards-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (let i = 0; i < 7; i++) {
    fs.writeFileSync(path.join(dir, `sample-${i}.test.js`),
      `require('node:test')('canonical-shard-fixture-${i}', () => {});\n`);
  }
  const run = (args) => {
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    const runnerArgs = canonicalTestArgs(args).slice(2);
    const result = spawnSync(process.execPath, ["--test", ...runnerArgs],
      { cwd: dir, env, encoding: "utf8", timeout: 30_000 });
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0, result.stderr);
    return [...result.stdout.replace(/\r\n/g, "\n").matchAll(/^ok \d+ - canonical-shard-fixture-(\d+)$/gm)]
      .map((entry) => Number(entry[1]));
  };
  const full = run([]);
  const first = run(["--shard=1/2"]);
  const second = run(["--shard=2/2"]);
  assert.equal(full.length, 7);
  assert.ok(first.length > 0 && second.length > 0);
  assert.equal(new Set([...first, ...second]).size, first.length + second.length);
  assert.deepEqual([...first, ...second].sort(), full.sort());
});

test("stable canonical check rejects missing, failed, cancelled or skipped shard matrices", () => {
  assert.equal(requireAllCanonicalShards("success"), true);
  for (const result of [undefined, "", "failure", "cancelled", "skipped", "neutral"]) {
    assert.throws(() => requireAllCanonicalShards(result));
  }
});
