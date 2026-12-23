"use strict";

// Issue #400: the Android client and the native addon must be statically analyzed.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const YAML = require("yaml");

test("issue 400: CodeQL analyzes the C++ and Kotlin sources when they change", () => {
  const workflow = YAML.parse(fs.readFileSync(
    path.join(__dirname, "..", ".github", "workflows", "codeql-native.yml"), "utf8"));
  const steps = Object.values(workflow.jobs).flatMap((job) => job.steps);
  const languages = steps.filter((step) => step.uses?.startsWith("github/codeql-action/init@"))
    .map((step) => step.with.languages);
  assert.deepEqual(languages.sort(), ["c-cpp", "java-kotlin"]);
  for (const source of ["android/**", "native/**", "sync-client/*.cpp", "sync-client/*.hpp"]) {
    assert.ok(workflow.on.pull_request.paths.includes(source), source);
  }
  for (const step of steps.filter((candidate) => candidate.uses)) {
    assert.match(step.uses, /@[a-f0-9]{40}$/, step.uses);
  }
});
