"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const serverSource = fs.readFileSync(path.join(ROOT, "server.js"), "utf8");
const workspaceSource = fs.readFileSync(path.join(ROOT, "public", "client", "rootark-workspace.js"), "utf8");

function extractFunction(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, `missing function boundary: ${endMarker}`);
  return source.slice(start, end).trim();
}

function currentCreatorAccess(overrides = {}) {
  const creator = overrides.creator || {
    username: "owner",
    role: "user",
    disabled: false,
    permissions: { listFiles: true },
  };
  let aclChecks = 0;
  const check = vm.runInNewContext(`(${extractFunction(
    serverSource,
    "function hasCurrentShareCreatorAccess(link) {",
    "\nfunction hasReadableFolderAccess",
  )})`, {
    loadCurrentAuthenticatedUser: () => creator,
    getFolderById: () => ({ id: "folder" }),
    normalizeUserPermissions: (user) => user.permissions,
    hasPublicShareAccess: () => { aclChecks += 1; return true; },
    ROOT_FOLDER_ID: "root",
  });
  return { check, get aclChecks() { return aclChecks; } };
}

test("public-share delivery rejects a disabled creator before checking the file ACL", () => {
  const access = currentCreatorAccess({ creator: {
    username: "owner", role: "user", disabled: true, permissions: { listFiles: true },
  } });

  assert.equal(access.check({ createdBy: "owner", folderId: "folder", fileName: "report.txt" }), false);
  assert.equal(access.aclChecks, 0, "disabled creators are rejected before the file ACL is consulted");
});

test("public-share delivery rejects a creator who no longer has listFiles", () => {
  const access = currentCreatorAccess({ creator: {
    username: "owner", role: "user", disabled: false, permissions: { listFiles: false },
  } });

  assert.equal(access.check({ createdBy: "owner", folderId: "folder", fileName: "report.txt" }), false);
  assert.equal(access.aclChecks, 0, "the issuer permission is checked before the file ACL");
});

test("share rate-limit categories follow Express's matched route and alias format", () => {
  const classify = vm.runInNewContext(`(${extractFunction(
    serverSource,
    "function shareRateLimitOperation(req) {",
    "\nconst shareRateLimitStore",
  )})`);

  assert.equal(classify({
    path: "/ShArE/opaque-token/view/",
    route: { path: "/share/:token/view" },
    method: "POST",
  }), "legacy-view");
  assert.equal(classify({
    path: "/SHARE/MANAGE/",
    route: { path: "/share/manage" },
    method: "GET",
  }), "owner-list");
  assert.equal(classify({
    path: "/share/opaque-handle/file/",
    route: { path: "/share/:token/file" },
    params: { token: "0123456789abcdef0123456789abcdef" },
    method: "POST",
  }), "capability-file");
});

test("public-share management requires a radio choice before dialog confirmation", async () => {
  const dialogs = [];
  const managePublicShares = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function managePublicShares() {",
    "\n  async function previewFile(",
  )})`, {
    api: { get: async () => ({ shares: [{ id: "opaque-id", fileName: "report.txt" }] }) },
    dialogConfirm: async (options) => { dialogs.push(options); return null; },
    esc: (value) => String(value == null ? "" : value),
    date: () => "",
    ui: { toast() {} },
    reportError: (error) => { throw error; },
  });

  await managePublicShares();

  assert.equal(dialogs.length, 1);
  assert.match(dialogs[0].content, /Escolha um link para revogar/);
  assert.match(dialogs[0].content, /<input id="managed-share-0" type="radio" name="shareId" value="opaque-id" required>/,
    "native form validation keeps the dialog open until a link is selected");
});
