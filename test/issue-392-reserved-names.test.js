"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync(path.resolve(__dirname, "..", "server.js"), "utf8").replace(/\r\n/g, "\n");

// Runs one top-level server.js function against stubbed globals.
function load(name, globals) {
  const match = source.match(new RegExp(`^function ${name}\\([\\s\\S]*?\\n\\}`, "m"));
  assert.ok(match, `${name} not found`);
  return vm.runInNewContext(`(${match[0]})`, globals);
}

// Valid file and account names that are also inherited Object members.
const NAMES = ["constructor", "toString", "hasOwnProperty", "__proto__"];

test("F128 a file named after an Object member has no encryption metadata", () => {
  const lookup = load("getEncryptedFileMetadata", {
    path,
    ROOT_FOLDER_ID: "root",
    getEncryptedFileKey: (folderId, name) => `${folderId || "root"}/${name}`,
  });
  for (const name of NAMES) assert.equal(lookup("root", name, {}), null, name);
  const legacy = { fileName: "old.txt" };
  assert.equal(lookup("root", "old.txt", { "old.txt": legacy }), legacy);
  const stored = { fileName: "constructor" };
  assert.equal(lookup("root", "constructor", { constructor: stored }), stored);
});

test("F128 analytics totals count files and accounts named after Object members", () => {
  const loadAnalytics = () => ({
    downloads: NAMES.map((filename) => ({ filename })),
    uploads: NAMES.map((uploadedBy) => ({ uploadedBy, filename: "a.txt", size: 2 })),
  });
  const downloads = load("getMostDownloadedFiles", { loadAnalytics })(50);
  assert.deepEqual(Array.from(downloads, (row) => `${row.filename}:${row.downloads}`), NAMES.map((name) => `${name}:1`));
  const uploads = load("getUploadsByUser", { loadAnalytics })(50);
  assert.deepEqual(Array.from(uploads, (row) => `${row.username}:${row.count}:${row.totalSize}`), NAMES.map((name) => `${name}:1:2`));
});

test("F128 account creation refuses names that collide with Object members", async () => {
  const match = source.match(/^app\.post\("\/users", [^\n]*?(async \(req, res\) => \{[\s\S]*?\n\})\);$/m);
  assert.ok(match, "POST /users not found");
  // Every other check passes and the name is already taken, so an accepted name stops at 409.
  const create = async (username) => {
    const reply = {};
    const res = { status(code) { reply.code = code; return res; }, json() { return res; } };
    await vm.runInNewContext(`(${match[1]})`, {
      isValidPermissionsInput: () => true,
      isValidRoleInput: () => true,
      isAdminEscalationBlocked: () => false,
      isPublishedSamplePassword: () => false,
      hasMinimumAccountPasswordLength: () => true,
      loadUsers: () => [{ username }],
    })({ body: { username, password: "x" } }, res);
    return reply.code;
  };
  for (const name of [...NAMES, "prototype", " constructor "]) assert.equal(await create(name), 400, name);
  assert.equal(await create("constructora"), 409);
});
