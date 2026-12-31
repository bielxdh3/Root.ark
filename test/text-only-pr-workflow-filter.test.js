"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const root = path.resolve(__dirname, "..");
const pathFilteredWorkflows = ["codeql.yml"];
const securityRegression = fs.readFileSync(path.join(root, ".github", "workflows", "security-regression.yml"), "utf8");

function eventBlock(workflow, event) {
  const source = fs.readFileSync(path.join(root, ".github", "workflows", workflow), "utf8").replace(/\r\n/g, "\n");
  const match = source.match(new RegExp(`\\n  ${event}:\\n([\\s\\S]*?)(?=\\n  [a-z_]+:|\\n\\S|$)`));
  assert.ok(match, `${workflow} must declare ${event}`);
  return match[1];
}

function pathFilters(workflow) {
  const list = eventBlock(workflow, "pull_request").match(/(?:^|\n)    paths:\n((?:      - [^\n]+\n?)+)/);
  assert.ok(list, `${workflow} must filter pull requests by path`);
  return list[1].trim().split("\n").map((line) => line.replace(/^\s*- /, "").replace(/^'|'$/g, ""));
}

// GitHub applies the patterns in order and the last one that matches decides.
// Only the pattern shapes used by these workflows are supported on purpose.
function triggers(filters, changedFiles) {
  return changedFiles.some((file) => filters.reduce((included, filter) => {
    const negated = filter.startsWith("!");
    const pattern = negated ? filter.slice(1) : filter;
    assert.ok(pattern === "**" || pattern === "**/*.md" || !pattern.includes("*"), `unsupported pattern ${filter}`);
    const matches = pattern === "**" || (pattern === "**/*.md" ? file.endsWith(".md") : file === pattern);
    return matches ? !negated : included;
  }, false));
}

// Markdown files that a test reads from the repository: editing one can break the suite.
function documentPathsInSource(source) {
  const joined = /path\.join\(\s*(?:root|__dirname,\s*"\.\.")\s*,\s*("[^"]+"(?:\s*,\s*"[^"]+")*)\s*\)/g;
  return Array.from(source.matchAll(joined),
    (match) => Array.from(match[1].matchAll(/"([^"]+)"/g), (part) => part[1]).join("/"));
}

function documentsReadByTests() {
  return fs.readdirSync(__dirname)
    .filter((name) => name.endsWith(".js"))
    .flatMap((name) => documentPathsInSource(fs.readFileSync(path.join(__dirname, name), "utf8")))
    .filter((file) => file.endsWith(".md"));
}

test("document scanner detects real path.join calls and rejects missing argument separators", () => {
  const validCall = ["path", ".join(", "root, ", '"docs"', ", ", '"BACKUP.md"', ")"].join("");
  const malformedCall = ["path", ".join(", "root, ", '"docs"', " ", '"BACKUP.md"', ")"].join("");
  assert.deepEqual(documentPathsInSource(validCall), ["docs/BACKUP.md"]);
  assert.deepEqual(documentPathsInSource(malformedCall), []);
});

test("document scanner finishes within a bound on malformed quoted arguments", () => {
  const malformed = `path.join(root, ${Array.from({ length: 4096 }, (_, index) => `"part-${index}"`).join(" ")}`;
  const scannerScript = `
const scan = ${documentPathsInSource.toString()};
let input = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => { input += chunk; });
process.stdin.on("end", () => { scan(input); });
`;
  const result = spawnSync(process.execPath, ["-e", scannerScript], {
    input: malformed,
    encoding: "utf8",
    timeout: 2000,
    windowsHide: true,
  });

  assert.equal(result.error, undefined, `document scan did not finish within 2000 ms: ${result.error?.message}`);
  assert.equal(result.status, 0, result.stderr);
});

test("Security Regression cannot be skipped by pull request path filtering", () => {
  const pullRequest = eventBlock("security-regression.yml", "pull_request");
  assert.match(pullRequest, /branches:\n\s+- Root\/main/);
  assert.doesNotMatch(pullRequest, /\bpaths(?:-ignore)?:/);
});

test("Security Regression pins every external action to a full commit SHA", () => {
  const actionRefs = Array.from(securityRegression.matchAll(/^[ \t]*uses:[ \t]*([^\s]+)[ \t]*$/gm),
    (match) => match[1]);
  assert.ok(actionRefs.length > 0, "Security Regression must use its expected setup actions");
  for (const actionRef of actionRefs) {
    assert.match(actionRef, /^actions\/(?:checkout|setup-node|upload-artifact)@[a-f0-9]{40}$/, actionRef);
  }
});

test("Issue 66 full dependency review pins every action to a full commit SHA", () => {
  const source = fs.readFileSync(path.join(root, ".github", "workflows", "dependency-review.yml"), "utf8");
  const match = source.match(/^  issue66-full-pr-dependency-review:\n([\s\S]*?)(?=^  # #290)/m);
  assert.ok(match, "the Issue 66 full dependency-review job must remain available");
  const actionRefs = Array.from(match[1].matchAll(/^[ \t]*uses:[ \t]*([^\s]+)[ \t]*(?:#.*)?$/gm),
    (action) => action[1]);
  assert.deepEqual(actionRefs.map((ref) => ref.split("@")[0]).sort(), [
    "actions/checkout",
    "actions/dependency-review-action",
  ]);
  for (const actionRef of actionRefs) assert.match(actionRef, /^actions\/[\w-]+@[a-f0-9]{40}$/, actionRef);
});

for (const workflow of pathFilteredWorkflows) {
  test(`${workflow} skips pull requests that only change prose`, () => {
    const filters = pathFilters(workflow);
    assert.equal(triggers(filters, ["README.md", "docs/plan-tree.md"]), false);
    assert.equal(triggers(filters, ["README.md", "server.js"]), true);
    assert.equal(triggers(filters, [".github/workflows/codeql.yml"]), true);
    assert.equal(triggers(filters, ["android/app/build.gradle.kts"]), true);
  });

  test(`${workflow} still runs when a pull request changes a document read by tests`, () => {
    const documents = documentsReadByTests();
    assert.ok(documents.includes("BACKUP.md"), "the scan must find the known documentation contract");
    const filters = pathFilters(workflow);
    for (const document of documents) assert.equal(triggers(filters, [document]), true, document);
  });

  test(`${workflow} validates every push without a path filter`, () => {
    assert.doesNotMatch(eventBlock(workflow, "push"), /\bpaths(?:-ignore)?:/);
  });
}
