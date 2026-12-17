"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT = path.resolve(__dirname, "..");
function npmTestArgs(file, variable) {
  const source = fs.readFileSync(path.join(ROOT, "scripts", file), "utf8");
  const pattern = new RegExp(`const ${variable} = getNpmInvocation\\((\\[[^\\]]+\\])\\);`);
  const match = pattern.exec(source);
  assert.ok(match, `${file} must invoke the shared npm test entrypoint`);
  return Array.from(vm.runInNewContext(match[1], {
    require: { resolve: (request) => {
      assert.equal(request, "./windows-test-stdout-workaround.js");
      return path.resolve(ROOT, "scripts", "windows-test-stdout-workaround.js");
    } },
  }));
}

test("Windows mandatory release gate runs the same full canonical test suite with bounded file concurrency", () => {
  const expected = ["test", "--", "--test-reporter=tap", "--test-concurrency=2",
    `--require=${path.join(ROOT, "scripts", "windows-test-stdout-workaround.js")}`];
  assert.deepEqual(require("../scripts/run-windows-canonical-tests").canonicalTestArgs([]), expected,
    "existing canonical Windows runner must retain its complete two-worker suite");
  assert.deepEqual(npmTestArgs("validate-release-gate.js", "npmTest"), expected,
    "release gate must not use unbounded parallel files and destabilize restore fixtures");
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(manifest.scripts.test, "node --test",
    "both invocations must retain the unfiltered, mandatory full test suite");
  const workflow = fs.readFileSync(path.join(ROOT, ".github", "workflows",
    "security-regression.yml"), "utf8");
  const release = /^  windows-release-gate:\s*\n(?:.*\n)*?    timeout-minutes: (\d+)$/m.exec(workflow);
  assert.ok(release, "the mandatory Windows release job must keep a finite timeout");
  assert.ok(Number(release[1]) >= 120 && Number(release[1]) <= 120,
    "the canonical suite ran past the previous 90-minute job limit after mandatory release checks");
});

test("Windows release canonical child uses and cleans up the ACL-selected temp root", () => {
  const source = fs.readFileSync(path.join(ROOT, "scripts", "validate-release-gate.js"), "utf8");
  const commandSource = source.match(/function command\(name, executable, args, \{ blockedOnMissing = false, shell = false \} = \{\}\) \{[\s\S]*?\n\}/)?.[0];
  assert.ok(commandSource, "exercise the actual production child-spawning function");
  const canonicalEnv = Object.freeze({ TEMP: "E:\\trusted-physical-temp", TMP: "E:\\trusted-physical-temp" });
  const releaseEnv = Object.freeze({ TEMP: "E:\\ambient-temp", TMP: "E:\\ambient-temp" });
  const protectedTempRoot = "E:\\protected-temp-root";
  const calls = [];
  let resolverCalls = 0;
  let cleanupCalls = 0;
  let environmentArguments;
  const command = vm.runInNewContext(`(()=>{${commandSource}\nreturn command;})()`, {
    process: { platform: "win32", env: releaseEnv }, root: "E:\\repo", Buffer,
    require(id) {
      assert.equal(id, "./run-windows-canonical-tests");
      return {
        resolveWindowsTempRoot(environment, platform) {
          resolverCalls++;
          assert.equal(environment, releaseEnv);
          assert.equal(platform, "win32");
          return { tempDir: protectedTempRoot, cleanup() { cleanupCalls++; } };
        },
        canonicalWindowsTestEnvironment(...args) {
          environmentArguments = args;
          return canonicalEnv;
        },
      };
    },
    spawnSync(_binary, _args, options) {
      if (calls.length === 0) {
        assert.equal(cleanupCalls, 0, "the selected root stays available until the npm child exits");
      }
      calls.push(options);
      return { status: 0, stdout: "", stderr: "" };
    },
    record() {}, console: { log() {} },
  });
  assert.equal(command("final-head canonical npm test", "npm", ["test"]), true);
  assert.equal(resolverCalls, 1, "the mandatory Windows suite must probe and select its temp root");
  assert.deepEqual(environmentArguments, [releaseEnv, "win32", protectedTempRoot],
    "the release gate must build its child environment from the selected protected root");
  assert.equal(calls[0].env, canonicalEnv,
    "the release-gate npm child must receive the canonical environment built from the selected root");
  assert.equal(cleanupCalls, 1, "the release gate must remove its disposable protected temp root after the child exits");
  assert.equal(command("Phase 14 backup/restore evidence", "node", ["--test"]), true);
  assert.equal(calls[1].env, undefined,
    "only the canonical npm-test child should receive the canonicalized TEMP environment");
  assert.equal(resolverCalls, 1, "other release-gate commands must not allocate a canonical temp root");
});

test("Windows release gate logs the fixed phase name before waiting for each child", () => {
  const source = fs.readFileSync(path.join(ROOT, "scripts", "validate-release-gate.js"), "utf8");
  const commandSource = source.match(/function command\(name, executable, args, \{ blockedOnMissing = false, shell = false \} = \{\}\) \{[\s\S]*?\n\}/)?.[0];
  assert.ok(commandSource, "exercise the actual production child-spawning function");
  const logs = [];
  const command = vm.runInNewContext(`(()=>{${commandSource}\nreturn command;})()`, {
    process: { platform: "linux" }, root: "E:\\repo", Buffer,
    spawnSync() {
      assert.deepEqual(logs, ["RUN: Phase 14 backup/restore evidence"],
        "the in-progress phase must be visible before its synchronous child starts");
      return { status: 0, stdout: "", stderr: "" };
    },
    record() {}, console: { log(message) { logs.push(message); } },
  });
  assert.equal(command("Phase 14 backup/restore evidence", "node", ["--test"]), true);
  assert.deepEqual(logs, ["RUN: Phase 14 backup/restore evidence"]);
});
