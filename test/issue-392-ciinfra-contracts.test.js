"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const YAML = require("yaml");
const addonBuild = require("../scripts/build-root-session-addon");

const ROOT = path.resolve(__dirname, "..");
const WORKFLOWS = path.join(ROOT, ".github", "workflows");
let randomTestPassword;
try {
  ({ randomTestPassword } = require("./support/test-password"));
} catch {
  // Keep the RED result an assertion about the missing generator, not a module-load error.
}

function walkFiles(directory, predicate, result = []) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const filename = path.join(directory, entry.name);
    if (entry.isDirectory()) walkFiles(filename, predicate, result);
    else if (entry.isFile() && predicate(filename)) result.push(filename);
  }
  return result;
}

function unpinnedActions(source) {
  const findings = [];
  for (const [index, line] of source.split(/\r?\n/).entries()) {
    const match = /^\s*-?\s*uses:\s*([^\s#]+)/.exec(line);
    if (!match || match[1].startsWith("./") || match[1].startsWith("docker://")) continue;
    const reference = match[1].slice(match[1].lastIndexOf("@") + 1);
    if (!/^[a-f0-9]{40}$/i.test(reference)) findings.push(index + 1);
  }
  return findings;
}

function dependabotEntries(source, ecosystem) {
  return source.split(/(?=^  - package-ecosystem:)/m)
    .filter((block) => new RegExp("^  - package-ecosystem:\\s*[\"']?" + ecosystem + "[\"']?\\s*$", "m").test(block));
}

function directoriesFromEntry(block) {
  const directories = [];
  for (const line of block.split(/\r?\n/)) {
    const single = /^\s+directory:\s*[\"']([^\"']+)[\"']\s*$/.exec(line);
    const multiple = /^\s+-\s+[\"'](\/[^\"']*)[\"']\s*$/.exec(line);
    if (single) directories.push(single[1]);
    if (multiple) directories.push(multiple[1]);
  }
  return directories;
}

function directoryPatternMatches(pattern, directory) {
  if (pattern === directory) return true;
  if (pattern.endsWith("/*")) {
    const prefix = pattern.slice(0, -1);
    return directory.startsWith(prefix) && !directory.slice(prefix.length).includes("/");
  }
  if (pattern.endsWith("/**")) {
    const prefix = pattern.slice(0, -2);
    return directory.startsWith(prefix + "/");
  }
  return false;
}

function hasDependabotCoverage(source, ecosystem, directory) {
  return dependabotEntries(source, ecosystem)
    .some((entry) => directoriesFromEntry(entry).some((pattern) => directoryPatternMatches(pattern, directory)));
}

function staticCredentialPairs(source) {
  const lineAt = (offset) => source.slice(0, offset).split(/\r?\n/).length;
  const hashed = new Map();
  const plaintext = new Map();
  const collect = (pattern, destination) => {
    pattern.lastIndex = 0;
    for (let match = pattern.exec(source); match; match = pattern.exec(source)) {
      const value = match.slice(1).find((part) => part !== undefined) || "";
      if (value.length < 8) continue;
      const lines = destination.get(value) || [];
      lines.push(lineAt(match.index));
      destination.set(value, lines);
    }
  };
  collect(/\b(?:bcrypt|scrypt|argon2)\.(?:hashSync|hash)\(\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|\x60([^\x60\r\n]*)\x60)/gi, hashed);
  collect(/\bpassword\s*:\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|\x60([^\x60\r\n]*)\x60)/gi, plaintext);
  const findings = [];
  for (const [value, hashLines] of hashed) {
    if (plaintext.has(value)) findings.push({ hashLines, plaintextLines: plaintext.get(value) });
  }
  const helperPasswordDefault = /\bpassword\s*=\s*(?:"([^"\r\n]*)"|'([^'\r\n]*)'|\x60([^\x60\r\n]*)\x60)/i;
  const passwordHashCall = /\b(?:bcrypt|scrypt|argon2)\.(?:hashSync|hash)\(\s*password\b/i;
  for (const [index, line] of source.split(/\r?\n/).entries()) {
    const defaultMatch = helperPasswordDefault.exec(line);
    if (!defaultMatch || !passwordHashCall.test(line)) continue;
    const value = defaultMatch.slice(1).find((part) => part !== undefined) || "";
    if (value.length >= 8) findings.push({ hashLines: [index + 1], plaintextLines: [index + 1] });
  }
  return findings;
}

test("issue 392 F121: test password generator creates independent random values", () => {
  assert.equal(typeof randomTestPassword, "function", "tests need a shared random password generator");
  const first = randomTestPassword();
  const second = randomTestPassword();
  assert.match(first, /^[a-zA-Z0-9_-]{32}$/);
  assert.match(second, /^[a-zA-Z0-9_-]{32}$/);
  assert.notEqual(first, second);
});

test("issue 392 F121: credential scanner detects a helper default hashed by its parameter", () => {
  const source = [
    'const writeUsers = (',
    'password = "' + ["pass", "word"].join("") + '"',
    ') => bcrypt.hashSync(password, 10);',
  ].join("");
  assert.deepEqual(staticCredentialPairs(source), [{ hashLines: [1], plaintextLines: [1] }]);
});

test("issue 392 F121: tests do not embed reusable password literals", () => {
  const findings = [];
  for (const filename of walkFiles(path.join(ROOT, "test"), (candidate) => /\.(?:c?js)$/i.test(candidate))) {
    const relative = path.relative(ROOT, filename).replace(/\\/g, "/");
    // This file deliberately carries the published sample account values that
    // startup must reject; those regression fixtures cannot be randomized.
    if (relative === "test/startup-acceptance.test.js") continue;
    for (const pair of staticCredentialPairs(fs.readFileSync(filename, "utf8"))) {
      findings.push(relative + ": hash lines " + pair.hashLines.join(",") + " and plaintext lines " + pair.plaintextLines.join(","));
    }
  }
  assert.deepEqual(findings, [], "successful test credentials must be generated per run; locations: " + findings.join(", "));
});

test("issue 392 F132: GitHub Actions references are pinned to full commit SHAs", () => {
  const findings = [];
  for (const filename of walkFiles(WORKFLOWS, (candidate) => /\.ya?ml$/i.test(candidate))) {
    for (const line of unpinnedActions(fs.readFileSync(filename, "utf8"))) {
      findings.push(path.relative(ROOT, filename).replace(/\\/g, "/") + ":" + line);
    }
  }
  assert.deepEqual(findings, [], "workflow actions must use immutable 40-character commit references: " + findings.join(", "));
});

test("issue 392 F133: security workflow is valid YAML and checkout steps discard credentials", () => {
  const source = fs.readFileSync(path.join(WORKFLOWS, "security-regression.yml"), "utf8");
  const document = YAML.parseDocument(source);
  assert.equal(document.errors.length, 0, "security regression workflow must parse as YAML");
  const workflow = document.toJS();
  const checkouts = Object.values(workflow.jobs || {})
    .flatMap((job) => Array.isArray(job.steps) ? job.steps : [])
    .filter((step) => typeof step.uses === "string" && step.uses.startsWith("actions/checkout@"));
  const credentialed = checkouts.filter((step) => step.with?.["persist-credentials"] !== false);
  const installs = source.split(/\r?\n/).filter((line) => /^\s*(?:-\s*)?run:\s*.*\bnpm ci\b/.test(line));
  const scriptsEnabled = installs.filter((command) => !/--ignore-scripts\b/.test(command));
  assert.ok(checkouts.length > 0, "security regression workflow must retain checkout steps");
  assert.deepEqual(credentialed, [], "checkouts must not persist a repository token");
  assert.ok(installs.length > 0, "security regression workflow must retain dependency installs");
  assert.deepEqual(scriptsEnabled, [], "all npm ci jobs must suppress package lifecycle scripts");
});

test("issue 392 F134: Dependabot covers every nested npm and Gradle manifest directory", () => {
  const config = fs.readFileSync(path.join(ROOT, ".github", "dependabot.yml"), "utf8");
  const packageDirectories = new Set();
  const gradleDirectories = new Set();
  for (const filename of walkFiles(ROOT, (candidate) => path.basename(candidate) === "package.json")) {
    const relative = path.relative(ROOT, path.dirname(filename)).replace(/\\/g, "/");
    packageDirectories.add(relative ? "/" + relative : "/");
  }
  for (const filename of walkFiles(path.join(ROOT, "android"), (candidate) => /^build\.gradle(?:\.kts)?$/i.test(path.basename(candidate)))) {
    const relative = path.relative(ROOT, path.dirname(filename)).replace(/\\/g, "/");
    gradleDirectories.add("/" + relative);
  }
  for (const directory of packageDirectories) {
    assert.ok(hasDependabotCoverage(config, "npm", directory), "Dependabot must cover npm manifest directory " + directory);
  }
  for (const directory of gradleDirectories) {
    assert.ok(hasDependabotCoverage(config, "gradle", directory), "Dependabot must cover Gradle manifest directory " + directory);
  }
});

test("issue 392 F136: disposable PostgreSQL workflow pulls an image by digest", () => {
  const workflow = fs.readFileSync(path.join(WORKFLOWS, "zk1-disposable-postgres.yml"), "utf8");
  const pinnedImage = /^\s*run:\s*docker pull (postgres:18\.6-alpine3\.24@sha256:[a-f0-9]{64})\s*$/m.exec(workflow)?.[1];
  assert.ok(pinnedImage, "workflow must pull the approved image by digest");
  const runner = fs.readFileSync(path.join(ROOT, "lab", "issue-65-pg18-ci", "disposable-postgres.js"), "utf8");
  assert.ok(runner.includes(`const image = "${pinnedImage}";`), "lab must inspect and run the exact image pulled by CI");
});

test("issue 392 F152: Windows native jobs run the checkout through the addon ACL guard", () => {
  const source = fs.readFileSync(path.join(WORKFLOWS, "security-regression.yml"), "utf8");
  const document = YAML.parseDocument(source);
  assert.equal(document.errors.length, 0, "security regression workflow must parse as YAML");
  const jobs = document.toJS().jobs;
  for (const jobName of ["windows-release-gate", "windows-canonical-shards"]) {
    const steps = jobs[jobName].steps;
    const checkoutIndex = steps.findIndex((step) => typeof step.uses === "string" && step.uses.startsWith("actions/checkout@"));
    const aclPreparationIndex = steps.findIndex((step) => /Protect Windows workspace ACL/i.test(step.name || ""));
    const toolchainSelectionIndex = steps.findIndex((step) => /Select trusted Visual Studio toolchain/i.test(step.name || ""));
    const build = steps.find((step) => /npm run build:native/.test(step.run || ""));
    assert.ok(aclPreparationIndex > checkoutIndex && aclPreparationIndex < steps.indexOf(build),
      `${jobName} must protect the checked-out workspace before the native build`);
    assert.ok(toolchainSelectionIndex > aclPreparationIndex && toolchainSelectionIndex < steps.indexOf(build),
      `${jobName} must select the Visual Studio toolchain before the guarded native build`);
    assert.match(steps[toolchainSelectionIndex].run || "", /GYP_MSVS_OVERRIDE_PATH/);
    assert.match(steps[toolchainSelectionIndex].run || "", /VCINSTALLDIR/);
    const aclPreparation = steps[aclPreparationIndex];
    assert.match(aclPreparation.run || "", /scripts[\/\\]+prepare-windows-workspace-acl\.ps1/i);
    assert.ok(build, `${jobName} must keep building the native addon`);
    assert.equal(build["working-directory"], undefined, `${jobName} must build from the action's checked-out workspace`);
    assert.equal(steps.some((step) => /private runner workspace/i.test(step.name || "")), false,
      `${jobName} must not relocate the checkout to another ACL candidate`);
    assert.equal(steps.some((step) => /ROOTARK_CI_WORKSPACE/.test(step.run || "")), false,
      `${jobName} must not override the runner workspace validated by the addon guard`);
  }
});

test("issue 392 F152: consistent Visual Studio overrides resolve the vcvars script", () => {
  const root = path.join(ROOT, "controlled-vs-install");
  const vcDir = path.join(root, "VC");
  const vcvars = path.join(vcDir, "Auxiliary", "Build", "vcvars64.bat");
  let checkedPath;
  const selected = addonBuild.configuredWindowsToolchain({
    GYP_MSVS_OVERRIDE_PATH: root,
    VCINSTALLDIR: vcDir,
  }, (candidate) => {
    checkedPath = candidate;
    return candidate === vcvars;
  });
  assert.deepEqual(selected, { root: path.resolve(root), vcDir: path.resolve(vcDir), vcvars: path.resolve(vcvars) });
  assert.equal(checkedPath, path.resolve(vcvars));
});

test("issue 392 F152: pinned node-gyp install launches npm's JavaScript CLI through Node", () => {
  const nodeExecutable = path.join(ROOT, "controlled-node", "node.exe");
  const npxCli = path.join(ROOT, "controlled-node", "node_modules", "npm", "bin", "npx-cli.js");
  const install = addonBuild.nodeGypInstallCommand(nodeExecutable);
  assert.equal(install.command, nodeExecutable, "Node must launch the JS CLI instead of spawning a Windows command shim");
  assert.deepEqual(install.args.slice(0, 2), [npxCli, "--yes"]);
  assert.match(install.args[2], /^node-gyp@\d+\.\d+\.\d+$/);
  assert.equal(install.args[3], "install");
  assert.equal(install.args.length, 4);
});

test("issue 392 F152: inconsistent Visual Studio override paths fail closed", () => {
  assert.throws(() => addonBuild.configuredWindowsToolchain({
    GYP_MSVS_OVERRIDE_PATH: path.join(ROOT, "controlled-vs-install"),
    VCINSTALLDIR: path.join(ROOT, "other-vs-install", "VC"),
  }, () => true), /inconsistent Visual Studio toolchain paths/);
});

test("issue 392 F152: a configured Visual Studio install without vcvars fails closed", () => {
  assert.throws(() => addonBuild.configuredWindowsToolchain({
    GYP_MSVS_OVERRIDE_PATH: path.join(ROOT, "controlled-vs-install"),
  }, () => false), /configured Visual Studio toolchain lacks vcvars64\.bat/);
});

test("issue 392 F152: ACL inspector succeeds after one timeout retry", () => {
  let calls = 0;
  const timedOut = Object.assign(new Error("timed out"), { code: "ETIMEDOUT" });
  const success = { status: 0, stdout: "ROOTARK_GUARD:[]" };
  const retry = addonBuild.retryTimedOutInspection(() => {
    calls += 1;
    return calls === 1 ? { error: timedOut, status: null } : success;
  });
  assert.equal(calls, 2);
  assert.equal(retry.attempts, 2);
  assert.equal(retry.result, success);
});

test("issue 392 F152: ACL inspector retries one timeout and reports a bounded timeout clearly", () => {
  let calls = 0;
  const timedOut = Object.assign(new Error("timed out"), { code: "ETIMEDOUT" });
  const retry = addonBuild.retryTimedOutInspection(() => {
    calls += 1;
    return { error: timedOut, status: null };
  });
  assert.equal(calls, 2);
  assert.equal(retry.attempts, 2);
  assert.match(addonBuild.inspectorFailureMessage(retry.result, retry.attempts),
    /reason=inspector-timeout, attempts=2, code=ETIMEDOUT/);
});

test("issue 392 F152: ACL inspector does not retry a non-timeout failure", () => {
  let calls = 0;
  const denied = { status: 10, stdout: "ROOTARK_GUARD:{}" };
  const retry = addonBuild.retryTimedOutInspection(() => {
    calls += 1;
    return denied;
  });
  assert.equal(calls, 1);
  assert.equal(retry.attempts, 1);
  assert.equal(retry.result, denied);
});

test("issue 392 F152: Windows workspace ACL preparation establishes a trusted guard boundary", {
  skip: process.platform !== "win32",
}, (t) => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-f152-workspace-"));
  const tempBase = fs.realpathSync(os.tmpdir());
  const resolvedRoot = fs.realpathSync(tempRoot);
  assert.ok(resolvedRoot.toLowerCase().startsWith(`${tempBase.toLowerCase()}${path.sep}`), "fixture must remain under the temporary directory");
  assert.ok(path.basename(resolvedRoot).startsWith("rootark-f152-workspace-"), "fixture must use the task-owned prefix");
  t.after(() => {
    if (!fs.existsSync(resolvedRoot)) return;
    assert.ok(resolvedRoot.toLowerCase().startsWith(`${tempBase.toLowerCase()}${path.sep}`), "cleanup target must remain under the temporary directory");
    assert.ok(path.basename(resolvedRoot).startsWith("rootark-f152-workspace-"), "cleanup target must keep the task-owned prefix");
    try { fs.rmSync(resolvedRoot, { recursive: true, force: true }); }
    catch (error) { assert.fail(`disposable ACL fixture cleanup failed (code=${error.code || "unknown"})`); }
  });

  const runnerWorkspace = path.join(tempRoot, "repo");
  const runnerTemp = path.join(tempRoot, "_temp");
  const workspace = path.join(runnerWorkspace, "repo");
  fs.mkdirSync(workspace, { recursive: true });
  fs.mkdirSync(runnerTemp, { recursive: true });
  const script = path.join(ROOT, "scripts", "prepare-windows-workspace-acl.ps1");
  const quotePowerShell = (value) => `'${String(value).replaceAll("'", "''")}'`;
  const command = [
    "Import-Module Microsoft.PowerShell.Security -RequiredVersion 3.0.0.0 -ErrorAction Stop;",
    `& ${quotePowerShell(script)} -WorkspacePath ${quotePowerShell(workspace)} -RunnerWorkspacePath ${quotePowerShell(runnerWorkspace)} -RunnerTempPath ${quotePowerShell(runnerTemp)}`,
  ].join(" ");
  const encodedCommand = Buffer.from(command, "utf16le").toString("base64");
  const result = spawnSync("powershell.exe", [
    "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
    "-EncodedCommand", encodedCommand,
  ], { encoding: "utf8", windowsHide: true, timeout: 20_000, maxBuffer: 32 * 1024 });
  assert.equal(result.error?.code, undefined, "PowerShell ACL preparation must launch");
  assert.equal(result.status, 0, "PowerShell ACL preparation must succeed");
  assert.deepEqual(result.stdout.trim().split(/\r?\n/), [
    "WORKSPACE_ENTRY_PARENT_ACL:protected=true;owner=trusted;principals=runner,system,administrators;untrusted-writable=none",
    "WORKSPACE_ACL_PREPARED:3",
  ]);

  const guardProbe = path.join(workspace, "guard-boundary-probe.txt");
  fs.writeFileSync(guardProbe, "disposable ACL boundary probe\n", "utf8");
  const { assertTrustedBuildDirectories } = require("../scripts/build-root-session-addon");
  assert.doesNotThrow(() => assertTrustedBuildDirectories([guardProbe], ["disposable-workspace-file"]));
});
