"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const workflow = fs.readFileSync(path.join(__dirname,
  "../.github/workflows/security-regression.yml"), "utf8");
const pinnedNodeVersion = fs.readFileSync(path.join(__dirname, "../.nvmrc"), "utf8").trim();

function windowsJobs(yaml) {
  const jobs = new Map();
  const lines = yaml.split(/\r?\n/);
  let name = null;
  for (const line of lines) {
    const header = /^  ([a-z][a-z0-9-]+):\s*$/.exec(line);
    if (header) { name = header[1]; jobs.set(name, []); }
    else if (name && (line.startsWith("    ") || line.trim() === "")) jobs.get(name).push(line);
    else if (/^\S/.test(line)) name = null;
  }
  return jobs;
}

function assertDualGate(yaml) {
  const jobs = windowsJobs(yaml);
  const release = jobs.get("windows-release-gate")?.join("\n");
  const shards = jobs.get("windows-canonical-shards")?.join("\n");
  const canonical = jobs.get("windows-canonical-suite")?.join("\n");
  const aggregate = jobs.get("windows-validation")?.join("\n");
  assert.ok(release && shards && canonical && aggregate, "release, both canonical shards and both aggregators required");
  assert.match(pinnedNodeVersion, /^22\.\d+\.\d+$/,
    "the exact Node 22 patch used by hosted validation must stay pinned");
  assert.match(release, /runs-on:\s*windows-2022/);
  assert.match(shards, /runs-on:\s*windows-2022/);
  for (const job of [release, shards]) {
    assert.match(job, /node-version-file:\s*\.nvmrc/);
    assert.match(job, /run:\s*npm ci/);
  }
  assert.match(release, /timeout-minutes:\s*120/,
    "the full mandatory release gate needs time for its observed canonical-suite runtime");
  assert.match(shards, /timeout-minutes:\s*90/,
    "canonical shards retain the extended job budget with child timeout headroom");
  assert.match(release, /node scripts\/validate-edge-e2e\.js --probe/);
  assert.match(release, /node scripts\/validate-edge-e2e\.js --run/);
  assert.match(release, /run:\s*npm run validate:release-gate/);
  assert.match(shards, /fail-fast:\s*false/);
  assert.match(shards, /shard:\s*\['1\/2', '2\/2'\]/);
  assert.match(shards, /run:\s*node scripts\/run-windows-canonical-tests\.js --shard=\$\{\{ matrix\.shard \}\}/);
  assert.doesNotMatch(shards, /--test-skip-pattern|--test-name-pattern|continue-on-error:/);
  assert.doesNotMatch(shards, /(?:^|\n)\s*if:/);
  assert.match(canonical, /name:\s*Windows Node 22 - complete canonical tests/);
  assert.match(canonical, /needs:\s*\[windows-canonical-shards\]/);
  assert.match(canonical, /if:\s*\$\{\{ always\(\) \}\}/);
  assert.match(canonical, /SHARDS_RESULT:\s*\$\{\{ needs\.windows-canonical-shards\.result \}\}/);
  assert.match(canonical, /run:\s*node scripts\/check-windows-ci-results\.js --canonical-shards/);
  assert.doesNotMatch(canonical, /continue-on-error:/);
  const canonicalRunner = fs.readFileSync(path.join(__dirname,
    "../scripts/run-windows-canonical-tests.js"), "utf8");
  assert.match(canonicalRunner, /const TOTAL_LIMIT_MS = 80 \* 60_000;/,
    "the child deadline leaves setup and final reporting headroom inside the job budget");
  assert.match(aggregate, /needs:\s*\[windows-release-gate, windows-canonical-suite\]/);
  assert.match(aggregate, /if:\s*\$\{\{ always\(\) \}\}/);
  assert.match(aggregate, /uses:\s*actions\/checkout@[0-9a-f]{40}/);
  assert.match(aggregate, /uses:\s*actions\/setup-node@[0-9a-f]{40}/);
  assert.match(aggregate, /RELEASE_RESULT:\s*\$\{\{ needs\.windows-release-gate\.result \}\}/);
  assert.match(aggregate, /SUITE_RESULT:\s*\$\{\{ needs\.windows-canonical-suite\.result \}\}/);
  assert.match(aggregate, /run:\s*node scripts\/check-windows-ci-results\.js/);
}

test("hosted CI requires both independent Windows gates and exact aggregator dependencies", () => {
  assertDualGate(workflow);
});

test("configuration gate fails closed when canonical job or aggregator is dropped", () => {
  assert.throws(() => assertDualGate(workflow.replace(/  windows-canonical-suite:/,
    "  intentionally-removed-suite:")));
  assert.throws(() => assertDualGate(workflow.replace(/  windows-validation:/,
    "  intentionally-removed-aggregate:")));
});

test("configuration gate fails closed on single-needs and omitted Edge probe", () => {
  assert.throws(() => assertDualGate(workflow.replace(
    "needs: [windows-release-gate, windows-canonical-suite]", "needs: [windows-release-gate]")));
  assert.throws(() => assertDualGate(workflow.replaceAll(
    "node-version-file: .nvmrc", "node-version: 24")));
  assert.throws(() => assertDualGate(workflow.replace(
    "node scripts/validate-edge-e2e.js --probe", "echo no-edge-probe")));
});

test("configuration gate rejects a missing shard or fail-fast matrix", () => {
  assert.throws(() => assertDualGate(workflow.replace("shard: ['1/2', '2/2']", "shard: ['1/2']")));
  assert.throws(() => assertDualGate(workflow.replace("fail-fast: false", "fail-fast: true")));
  assert.throws(() => assertDualGate(workflow.replace("SHARDS_RESULT: ${{ needs.windows-canonical-shards.result }}", "SHARDS_RESULT: success")));
});

module.exports = { assertDualGate };
