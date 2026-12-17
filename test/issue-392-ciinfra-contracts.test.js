"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const YAML = require("yaml");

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

test("issue 392 F152: Windows native jobs use a private verified workspace", () => {
  const source = fs.readFileSync(path.join(WORKFLOWS, "security-regression.yml"), "utf8");
  const document = YAML.parseDocument(source);
  assert.equal(document.errors.length, 0, "security regression workflow must parse as YAML");
  const jobs = document.toJS().jobs;
  const workspace = "${{ env.ROOTARK_CI_WORKSPACE }}";
  for (const jobName of ["windows-release-gate", "windows-canonical-shards"]) {
    const steps = jobs[jobName].steps;
    const stageIndex = steps.findIndex((step) => step.name === "Prepare private runner workspace");
    const installIndex = steps.findIndex((step) => /\bnpm ci\b/.test(step.run || ""));
    const buildIndex = steps.findIndex((step) => /npm run build:native/.test(step.run || ""));
    const cleanupIndex = steps.findIndex((step) => step.name === "Clean private runner workspace");
    assert.ok(stageIndex >= 0, `${jobName} must stage the checkout under the runner user's private profile`);
    const stageScript = steps[stageIndex].run;
    assert.match(stageScript, /assertTrustedBuildDirectories/, `${jobName} must verify the staging root with the production ACL guard`);
    assert.match(stageScript, /ProgramData/, `${jobName} must consider the protected ProgramData root when the profile path is unsafe`);
    assert.match(stageScript, /ProgramFiles/, `${jobName} must consider a system-protected runner root`);
    assert.match(stageScript, /RUNNER_TOOL_CACHE/, `${jobName} must consider the runner's protected tool cache`);
    assert.match(stageScript, /RUNNER_WORKSPACE/, `${jobName} must consider the runner-owned workspace parent`);
    assert.match(stageScript, /SystemDrive/);
    assert.match(stageScript, /GetPathRoot/);
    assert.ok(stageScript.indexOf("assertTrustedBuildDirectories") < stageScript.indexOf("robocopy.exe"),
      `${jobName} must verify a candidate root before copying the checkout`);
    assert.match(stageScript, /SetAccessRuleProtection/, `${jobName} must give the staged workspace a private protected ACL`);
    assert.match(stageScript, /S-1-5-18/, `${jobName} must retain SYSTEM access to the protected workspace`);
    assert.match(stageScript, /S-1-5-32-544/, `${jobName} must retain Administrators access to the protected workspace`);
    assert.match(stageScript, /ROOTARK_CI_WORKSPACE_PARENT/, `${jobName} must record which verified root owns the staged checkout`);
    assert.ok(installIndex > stageIndex, `${jobName} must install dependencies in the staged checkout`);
    assert.ok(buildIndex > installIndex, `${jobName} must build the addon after staging and install`);
    assert.equal(steps[installIndex]["working-directory"], workspace);
    assert.equal(steps[buildIndex]["working-directory"], workspace);
    assert.match(steps[buildIndex].run, /\$env:LOCALAPPDATA/);
    assert.match(steps[buildIndex].run, /\$env:TEMP/);
    assert.match(steps[buildIndex].run, /\$env:USERPROFILE/);
    assert.match(steps[buildIndex].run, /npm_config_cache/);
    assert.ok(cleanupIndex > buildIndex, `${jobName} must clean the staged checkout after its validation`);
    assert.equal(steps[cleanupIndex].if, "always()");
    const cleanupScript = steps[cleanupIndex].run;
    assert.match(cleanupScript, /ROOTARK_CI_WORKSPACE_PARENT/);
    assert.match(cleanupScript, /GetFullPath/);
    assert.match(cleanupScript, /GetDirectoryName/);
    assert.match(cleanupScript, /ProgramData/);
    assert.match(cleanupScript, /ProgramFiles/);
    assert.match(cleanupScript, /RUNNER_TOOL_CACHE/);
    assert.match(cleanupScript, /RUNNER_WORKSPACE/);
    assert.match(cleanupScript, /SystemDrive/);
    assert.match(cleanupScript, /GetPathRoot/);
    assert.match(cleanupScript, /\[0-9a-f\]\{32\}/, `${jobName} must constrain cleanup to this run's unique workspace directory`);
    assert.ok(cleanupScript.indexOf("Remove-Item") > cleanupScript.indexOf("refusing unexpected private workspace cleanup path"),
      `${jobName} must validate the workspace path before recursive cleanup`);
  }
});
