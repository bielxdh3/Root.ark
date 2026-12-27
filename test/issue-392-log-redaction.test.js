"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { sanitizeLogValue } = require("../src/services/deploymentResilience");
const { SyncJournal } = require("../sync-client/rootark-sync-journal");

const ROOT = path.resolve(__dirname, "..");

test("F188 quoted paths with spaces or apostrophes are redacted whole", () => {
  for (const [input, expected] of [
    ["ENOENT: no such file or directory, open 'C:\\Users\\Jane Doe\\data\\users.json'",
      "ENOENT: no such file or directory, open '[REDACTED]'"],
    ["EXDEV: rename '/srv/my files/a b' -> '/srv/O'Brien files/c'",
      "EXDEV: rename '[REDACTED]'"],
    ["EPERM: unlink \"\\\\host\\share name\\x\"", "EPERM: unlink \"[REDACTED]\""],
  ]) assert.equal(sanitizeLogValue(input), expected);
});

test("F188 no part of a path survives, whatever characters its name contains", () => {
  for (const [input, expected] of [
    ["ENOENT: no such file or directory, open '/srv/data/Bob' s secret.txt'",
      "ENOENT: no such file or directory, open '[REDACTED]'"],
    ["ENOENT: open '/srv/data/x'), private tail'", "ENOENT: open '[REDACTED]'"],
    ["ENOENT: open '/srv/data/first\nsecond secret'", "ENOENT: open '[REDACTED]'"],
    ["failed to read /srv/data/my secret, final; v2.txt", "failed to read [REDACTED]"],
    ["failed to read \\\\host\\share name\\x", "failed to read [REDACTED]"],
    ["Error: boom /srv/a b\n    at load (/app/my dir/server.js:1:2)\n    at next",
      "Error: boom [REDACTED]\n    at load ([REDACTED]\n    at next"],
  ]) assert.equal(sanitizeLogValue(input), expected);
});

test("F188 server logs never print an unsanitized error message or stack", () => {
  const files = [path.join(ROOT, "server.js")];
  const walk = (directory) => fs.readdirSync(directory, { withFileTypes: true }).forEach((entry) => {
    const file = path.join(directory, entry.name);
    if (entry.isDirectory()) walk(file);
    else if (file.endsWith(".js")) files.push(file);
  });
  ["src", "services", "repositories"].forEach((name) => walk(path.join(ROOT, name)));
  const raw = files.flatMap((file) => fs.readFileSync(file, "utf8").split("\n")
    .flatMap((line, index) => /console\.\w+\(/.test(line)
      && /\.(message|stack)\b/.test(line.replace(/sanitizeLogValue\([^()]*\)/g, ""))
      ? [`${path.relative(ROOT, file)}:${index + 1}`] : []));
  assert.deepEqual(raw, []);
});

test("F091 the first sync journal directory is created owner-only", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-392-journal-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const state = path.join(directory, "state");
  const mkdir = t.mock.method(fs.promises, "mkdir");
  await new SyncJournal(path.join(state, "journal.json")).open();
  const calls = mkdir.mock.calls.filter((call) => call.arguments[0] === state);
  assert.ok(calls.length > 0);
  for (const call of calls) assert.equal(call.arguments[1]?.mode, 0o700);
});
