const assert = require("assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");
const test = require("node:test");

const validator = path.resolve(__dirname, "..", "scripts", "validate-syntax.js");

test("syntax validator accepts valid files and rejects invalid or missing files", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-syntax-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const valid = path.join(directory, "valid.js");
  const invalid = path.join(directory, "invalid.js");
  const missing = path.join(directory, "missing.js");
  fs.writeFileSync(valid, "module.exports = 1;\n");
  fs.writeFileSync(invalid, "module.exports = ;\n");

  const run = (file) => spawnSync(process.execPath, [validator, file], { encoding: "utf8" });
  assert.equal(run(valid).status, 0);
  assert.notEqual(run(invalid).status, 0);
  assert.notEqual(run(missing).status, 0);
});

test("release syntax validator discovers and checks CommonJS .cjs files", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-syntax-cjs-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const scripts = path.join(directory, "scripts");
  fs.mkdirSync(scripts);
  const fixtureValidator = path.join(scripts, "validate-syntax.js");
  const invalidCommonJs = path.join(directory, "invalid.cjs");
  fs.copyFileSync(validator, fixtureValidator);
  fs.writeFileSync(invalidCommonJs, "module.exports = ;\n");
  const initialized = spawnSync("git", ["init", "--quiet"], { cwd: directory, encoding: "utf8" });
  assert.equal(initialized.status, 0, "the disposable syntax fixture requires a local Git repository");

  const result = spawnSync(process.execPath, [fixtureValidator], { cwd: directory, encoding: "utf8" });
  assert.notEqual(result.status, 0, "the default release syntax gate must reject invalid .cjs files");
});
