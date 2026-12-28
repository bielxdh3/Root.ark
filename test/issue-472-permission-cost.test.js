"use strict";

// Issue #472: the new access checks must not reload or rescan every permission
// for each folder, file or history entry.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(path.resolve(__dirname, "..", "server.js"), "utf8").replace(/\r\n/g, "\n");
const extract = (name) => SOURCE.match(new RegExp(`^function ${name}\\(.*?\\n\\}\\n`, "ms"))[0];

test("issue #472: access checks load and scan the permissions once", () => {
  let loads = 0;
  let reads = 0;
  const context = vm.createContext({
    ROOT_FOLDER_ID: "root",
    groupsStore: null,
    loadFilePermissions: () => { loads += 1; return {}; },
    getFilePermissionEntry: (folderId, fileName, entries) => { reads += 1; return entries[`${folderId}/${fileName}`]; },
    normalizeFilePermissionEntry: (entry) => ({ owner: entry?.owner || "sistema", users: entry?.users || {}, public: false }),
    normalizeFolderAccessEntry: () => ({ users: {} }),
    getAccountShare: () => null,
    sharedFolderSnapshots: new WeakMap(),
  });
  vm.runInContext(["getGrant", "mergeGrants", "getFolderGrant", "getFileGrant", "holdsSharedFile", "canManageAccess"].map(extract).join("\n"), context);
  const req = { user: { username: "bob" } };

  context.getFolderGrant(req, { id: "root", isRoot: true });
  assert.equal(loads, 0, "the root grants nothing and needs no permissions");

  const entries = {};
  for (let index = 0; index < 100; index += 1) entries[`f/${index}`] = { owner: "alice", users: {} };
  entries["f/shared"] = { owner: "alice", users: { bob: { read: true } } };
  for (let index = 0; index < 100; index += 1) assert.equal(context.holdsSharedFile(req, { id: "f" }, entries), true);
  assert.ok(reads <= 101, `one scan expected, saw ${reads} reads`);
});

test("one shared file does not grant access to pending uploads from its private folder", () => {
  let folderGrantChecks = 0;
  const folder = { id: "private-folder", createdBy: "alice", isRoot: false };
  const context = vm.createContext({
    ROOT_FOLDER_ID: "root",
    canManageAccess: () => false,
    managesUnowned: () => false,
    getPendingUploadOwner: () => "alice",
    getFolderById: () => folder,
    loadFilePermissions: () => ({}),
    getFolderGrant: () => { folderGrantChecks += 1; return { read: false, edit: false }; },
    // One shared file opens folder navigation, not the folder's other contents.
    hasFolderAccess: () => true,
  });
  vm.runInContext(extract("canAccessPendingFile"), context);

  assert.equal(context.canAccessPendingFile({ user: { username: "bob" } }, folder.id, "private-pending.txt"), false);
  assert.equal(folderGrantChecks, 1, "pending access is decided by an explicit folder grant");
});

test("an account may list itself as folder owner without receiving a self-share", () => {
  const context = vm.createContext({});
  vm.runInContext(["canManageAccess", "isShareRecipientEligible", "getShareRecipientError"].map(extract).join("\n"), context);
  const users = [
    { username: "root-admin", role: "admin", permissions: {} },
    { username: "manager", role: "user", permissions: { manageUsers: true } },
    { username: "alice", role: "user", permissions: {} },
  ];

  assert.equal(context.getShareRecipientError(["root-admin"], users, "root-admin"), null);
  assert.match(context.getShareRecipientError(["manager"], users, "alice"), /nao podem receber compartilhamentos/);
});
