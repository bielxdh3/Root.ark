"use strict";

// Issue #472: the sharing screens must send and describe the access that really applies.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const read = (name) => fs.readFileSync(path.resolve(__dirname, "..", "public", "client", name), "utf8");

test("issue #472: the administration screen shows and sends a file's groups", () => {
  const source = read("rootark-management.js");
  assert.match(source, /data-access-group=/, "groups with access are listed");
  assert.match(source, /api\.put\("\/file-access", \{[^}]*\bgroupIds\b/, "saving sends the selection, so unchecked groups lose access");
});

test("issue #472: the sharing dialog and folder cards describe the private default", () => {
  const source = read("rootark-workspace.js");
  assert.doesNotMatch(source, /A pasta continua controlando quem pode ver o arquivo/);
  assert.match(source, /A raiz não é compartilhada/);
  assert.match(source, /folder\.shared \? 'Pasta compartilhada' : 'Pasta privada'/);
});
