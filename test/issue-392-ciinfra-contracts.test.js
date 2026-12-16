"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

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

function stepBlock(lines, start) {
  let stepStart = start;
  const actionIndent = /^\s*/.exec(lines[start])[0].length;
  while (stepStart > 0) {
    const candidate = lines[stepStart - 1];
    if (candidate.trim() && /^\s*/.exec(candidate)[0].length < actionIndent) {
      if (/^\s*-\s+/.test(candidate)) stepStart -= 1;
      break;
    }
    stepStart -= 1;
  }
  const indent = /^\s*/.exec(lines[stepStart])[0].length;
  let end = stepStart + 1;
  while (end < lines.length) {
    if (lines[end].trim() && /^\s*/.exec(lines[end])[0].length <= indent) break;
    end += 1;
  }
  return lines.slice(stepStart, end);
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

test("issue 392 F133: security regression checkouts discard credentials and installs skip lifecycle scripts", () => {
  const lines = fs.readFileSync(path.join(WORKFLOWS, "security-regression.yml"), "utf8").split(/\r?\n/);
  const checkouts = [];
  const installs = [];
  for (let index = 0; index < lines.length; index += 1) {
    if (/^\s*-?\s*uses:\s*actions\/checkout@/.test(lines[index])) {
      checkouts.push({ line: index + 1, block: stepBlock(lines, index) });
    }
    if (/^\s*(?:-\s*)?run:\s*.*\bnpm ci\b/.test(lines[index])) {
      installs.push({ line: index + 1, command: lines[index] });
    }
  }
  const credentialed = checkouts.filter(({ block }) => !block.some((line) => /^\s+persist-credentials:\s*false\s*(?:#.*)?$/i.test(line)));
  const scriptsEnabled = installs.filter(({ command }) => !/--ignore-scripts\b/.test(command));
  assert.ok(checkouts.length > 0, "security regression workflow must retain checkout steps");
  assert.deepEqual(credentialed.map(({ line }) => line), [], "checkouts must not persist a repository token");
  assert.ok(installs.length > 0, "security regression workflow must retain dependency installs");
  assert.deepEqual(scriptsEnabled.map(({ line }) => line), [], "all npm ci jobs must suppress package lifecycle scripts");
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
