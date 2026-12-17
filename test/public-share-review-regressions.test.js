"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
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

function currentActiveShareViewer() {
  const functions = [
    extractFunction(serverSource, "function shareCookieId(req, token) {", "\nfunction shareRouteId"),
    extractFunction(serverSource, "function isShareViewerId(viewerId) {", "\nfunction cleanupShareViewers"),
    extractFunction(serverSource, "function cleanupShareViewers(link, now = Date.now()) {", "\nfunction getCookieValue"),
    extractFunction(serverSource, "function getCookieValue(req, name) {", "\nfunction setShareViewerCookie"),
    extractFunction(serverSource, "function getActiveShareViewer(req, token, link) {", "\nfunction createShareViewer"),
  ];
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return getActiveShareViewer; })()`, { crypto });
}

function currentSharePasswordSessionReader(secret) {
  const functions = [
    extractFunction(serverSource, "function hasSharePassword(link) {", "\nfunction shareCookieId"),
    extractFunction(serverSource, "function shareCookieId(req, token) {", "\nfunction shareRouteId"),
    extractFunction(serverSource, "function getSharePasswordCookieName(token, req = null) {", "\nfunction getSharePasswordSessionMac"),
    extractFunction(serverSource, "function getSharePasswordSessionMac(token, passwordHash, expiresAtMs) {", "\nfunction setSharePasswordCookie"),
    extractFunction(serverSource, "function getCookieValue(req, name) {", "\nfunction setShareViewerCookie"),
    extractFunction(serverSource, "function hasValidSharePasswordSession(req, token, link) {", "\nfunction getShareFailurePage"),
  ];
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return hasValidSharePasswordSession; })()`, {
    Buffer,
    JWT_SECRET: secret,
    crypto,
  });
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

test("public-share viewer lookup accepts a legacy raw-token cookie during the cookie-name migration", () => {
  const token = "b".repeat(48);
  const viewerId = "c".repeat(32);
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const link = { activeViewers: { [viewerId]: { expiresAt } } };
  const viewer = currentActiveShareViewer()({
    headers: { cookie: `rootark_share_${token}=${viewerId}` },
  }, token, link);

  assert.equal(viewer?.id, viewerId,
    "an active viewer's legacy cookie must still match after new cookies switch to digest names");
});

test("public-share password session accepts its legacy raw-token cookie name", () => {
  const secret = "disposable-password-session-test-secret";
  const token = "d".repeat(48);
  const passwordHash = "disposable-password-hash";
  const expiresAtMs = Date.now() + 30_000;
  const linkExpiresAt = new Date(expiresAtMs + 30_000).toISOString();
  const mac = crypto.createHmac("sha256", secret)
    .update("rootark:share-password-session:v1\0", "utf8")
    .update(token, "utf8")
    .update("\0", "utf8")
    .update(passwordHash, "utf8")
    .update("\0", "utf8")
    .update(String(expiresAtMs), "utf8")
    .digest("base64url");
  const cookieValue = `v1.${expiresAtMs}.${mac}`;
  const valid = currentSharePasswordSessionReader(secret)({
    headers: { cookie: `rootark_share_pwd_${token}=${cookieValue}` },
  }, token, { passwordHash, expiresAt: linkExpiresAt });

  assert.equal(valid, true, "migration must preserve a valid password session created under the legacy cookie name");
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
