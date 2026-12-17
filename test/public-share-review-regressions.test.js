"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const { publicLinkStorageKey } = require("../db/capabilityTokenStorage");
const { publicShareJsonKey } = require("./support/publicShareJson");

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
    extractFunction(serverSource, "function shareRouteId(req, token) {", "\nfunction getSharePasswordCookieName"),
    extractFunction(serverSource, "function getSharePasswordCookieName(token, req = null) {", "\nfunction getSharePasswordSessionMac"),
    extractFunction(serverSource, "function getSharePasswordSessionMac(token, passwordHash, expiresAtMs) {", "\nfunction setSharePasswordCookie"),
    extractFunction(serverSource, "function getCookieValue(req, name) {", "\nfunction setShareViewerCookie"),
    extractFunction(serverSource, "function hasValidSharePasswordSession(req, token, link) {", "\nfunction getShareFailurePage"),
  ];
  const decryptStart = serverSource.indexOf("function decryptSharePasswordSessionToken(");
  if (decryptStart !== -1) {
    const decryptEnd = serverSource.indexOf("\nfunction ", decryptStart + 1);
    functions.splice(6, 0, serverSource.slice(decryptStart, decryptEnd).trim());
  }
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return hasValidSharePasswordSession; })()`, {
    Buffer,
    JWT_SECRET: secret,
    crypto,
  });
}

function currentSharePasswordSessionIssuer(secret) {
  const functions = [
    extractFunction(serverSource, "function shareCookieId(req, token) {", "\nfunction shareRouteId"),
    extractFunction(serverSource, "function shareRouteId(req, token) {", "\nfunction getSharePasswordCookieName"),
    extractFunction(serverSource, "function getSharePasswordCookieName(token, req = null) {", "\nfunction getSharePasswordSessionMac"),
    extractFunction(serverSource, "function getSharePasswordSessionMac(token, passwordHash, expiresAtMs) {", "\nfunction setSharePasswordCookie"),
    extractFunction(serverSource, "function setSharePasswordCookie(req, res, token, link) {", "\nfunction hasValidSharePasswordSession"),
  ];
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return setSharePasswordCookie; })()`, {
    JWT_SECRET: secret,
    SHARE_PASSWORD_SESSION_MS: 60 * 60_000,
    crypto,
  });
}

function currentPublicLinkSerializer(secret) {
  const functions = [
    extractFunction(serverSource, "function serializePublicLinks(entries) {", "\nfunction loadPublicLinks"),
  ];
  const encryptStart = serverSource.indexOf("function encryptSharePasswordSessionToken(");
  if (encryptStart !== -1) {
    const encryptEnd = serverSource.indexOf("\nfunction ", encryptStart + 1);
    functions.unshift(serverSource.slice(encryptStart, encryptEnd).trim());
  }
  const decryptStart = serverSource.indexOf("function decryptSharePasswordSessionToken(");
  if (decryptStart !== -1) {
    const decryptEnd = serverSource.indexOf("\nfunction ", decryptStart + 1);
    functions.unshift(serverSource.slice(decryptStart, decryptEnd).trim());
  }
  const transitionStart = serverSource.indexOf("function withSharePasswordSessionTokenTransition(");
  if (transitionStart !== -1) {
    const transitionEnd = serverSource.indexOf("\nfunction ", transitionStart + 1);
    functions.unshift(serverSource.slice(transitionStart, transitionEnd).trim());
  }
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return serializePublicLinks; })()`, {
    Buffer,
    JWT_SECRET: secret,
    SHARE_PASSWORD_SESSION_MS: 60 * 60_000,
    crypto,
    publicLinkJsonKey: publicShareJsonKey,
  });
}

function currentPublicShareAuditId() {
  const start = serverSource.indexOf("function publicShareAuditId(");
  if (start === -1) return (token) => crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const end = serverSource.indexOf("\nfunction ", start + 1);
  return vm.runInNewContext(`(${serverSource.slice(start, end).trim()})`, { crypto, publicLinkStorageKey });
}

function currentShareAuditLogger(events) {
  const functions = [
    extractFunction(serverSource, "function redactShareTokenFromAuditValue(value, token) {", "\nfunction getShareAuditActor"),
    extractFunction(serverSource, "function getShareAuditActor(req) {", "\nfunction logShareAudit"),
    extractFunction(serverSource, "function logShareAudit(req, eventType, token, link, action, result, details = {}) {", "\nfunction getShareFileInfo"),
  ];
  return vm.runInNewContext(`(() => { ${functions.join("\n")} return logShareAudit; })()`, {
    auditLog: (...args) => events.push(args),
    crypto,
    getAuditActor: () => ({ username: "public" }),
    publicShareAuditId: currentPublicShareAuditId(),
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

test("capability password session survives the JSON storage-key migration", () => {
  const secret = "disposable-capability-password-transition-secret";
  const token = `C${"e".repeat(47)}`;
  const alias = "f".repeat(32);
  const passwordHash = "disposable-capability-password-hash";
  const expiresAtMs = Date.now() + 30_000;
  const linkExpiresAt = new Date(expiresAtMs + 30_000).toISOString();
  const legacyMac = crypto.createHmac("sha256", secret)
    .update("rootark:share-password-session:v1\0", "utf8")
    .update(token, "utf8")
    .update("\0", "utf8")
    .update(passwordHash, "utf8")
    .update("\0", "utf8")
    .update(String(expiresAtMs), "utf8")
    .digest("base64url");
  const legacyCookie = `v1.${expiresAtMs}.${legacyMac}`;
  const migrated = currentPublicLinkSerializer(secret)({
    [token]: { shareKind: "capability-v1", passwordHash, expiresAt: linkExpiresAt },
  });
  const [storedToken] = Object.keys(migrated);
  const validate = currentSharePasswordSessionReader(secret);
  const legacyValid = validate({
    capabilityAlias: alias,
    headers: { cookie: `rootark_share_pwd_${alias}=${legacyCookie}` },
  }, storedToken, migrated[storedToken]);
  const issuedCookies = [];
  currentSharePasswordSessionIssuer(secret)({ capabilityAlias: alias, secure: true }, {
    cookie: (...args) => issuedCookies.push(args),
  }, token, { passwordHash, expiresAt: linkExpiresAt });
  const [cookieName, cookieValue] = issuedCookies[0] || [];
  const newSessionValid = validate({
    capabilityAlias: alias,
    headers: { cookie: `${cookieName}=${cookieValue}` },
  }, storedToken, migrated[storedToken]);
  const transition = migrated[storedToken].passwordSessionTokenTransition;
  const tamperedWindowValid = validate({
    capabilityAlias: alias,
    headers: { cookie: `rootark_share_pwd_${alias}=${legacyCookie}` },
  }, storedToken, {
    ...migrated[storedToken],
    passwordSessionTokenTransition: { ...transition, transitionUntil: transition.transitionUntil + 1 },
  });

  assert.notEqual(storedToken, token, "the persisted capability key is non-bearer storage material");
  assert.equal(legacyValid, true, "a still-valid session issued before rekeying remains accepted after JSON migration");
  assert.equal(cookieName, `rootark_share_pwd_${alias}`);
  assert.equal(newSessionValid, true, "new capability password sessions use the stable alias across JSON migration");
  assert.equal(tamperedWindowValid, false, "the legacy session window is authenticated with the encrypted token");
  assert.equal(JSON.stringify(migrated[storedToken]).includes(token), false,
    "the migration preserves legacy verification without persisting the bearer in plaintext");
});

test("capability share audit identity is stable across storage-key migration", () => {
  const token = `C${"a".repeat(47)}`;
  const storedToken = publicLinkStorageKey(token);
  const events = [];
  const log = currentShareAuditLogger(events);

  log({}, "share.opened", token, {}, "opened", "success");
  log({}, "share.opened", storedToken, {}, "opened", "success");

  assert.equal(events.length, 2);
  assert.equal(events[0][2].id, events[1][2].id,
    "creation-time and post-migration access events must use one non-authorizing identity");
  assert.notEqual(events[0][2].id, token, "audit identity must not contain the bearer");
  assert.match(serverSource, /auditLog\(isCapability \? "share\.capability_created"[\s\S]{0,200}id: publicShareAuditId\(shareToken\)/);
  assert.equal((serverSource.match(/id: publicShareAuditId\(token\)/g) || []).length, 2,
    "both capability revocation paths use the same canonical audit identity");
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

test("owner can distinguish duplicate share rows in selection and confirmation", async () => {
  const firstId = "a".repeat(64);
  const secondId = "b".repeat(64);
  const dialogs = [];
  const deletes = [];
  let readCount = 0;
  const duplicateShares = [firstId, secondId].map((id) => ({
    id,
    fileName: "report.txt",
    expiresAt: "2026-12-18T00:00:00.000Z",
    views: 0,
    maxViews: 0,
    downloads: 0,
    maxDownloads: 0,
    passwordProtected: false,
  }));
  const managePublicShares = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function managePublicShares() {",
    "\n  async function previewFile(",
  )})`, {
    api: {
      get: async () => ({ shares: readCount++ === 0 ? duplicateShares : [] }),
      delete: async (path) => deletes.push(path),
    },
    date: () => "18/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      if (dialogs.length === 1) return { get: (name) => name === "shareId" ? secondId : "" };
      if (dialogs.length === 2) return true;
      return null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    ui: { toast() {} },
  });

  await managePublicShares();

  const firstCode = firstId.slice(0, 16);
  const secondCode = secondId.slice(0, 16);
  assert.ok(dialogs[0].content.includes(`<code>${firstCode}</code>`));
  assert.ok(dialogs[0].content.includes(`<code>${secondCode}</code>`));
  assert.ok(dialogs[1].content.includes(`<code>${secondCode}</code>`),
    "the confirmation must repeat the code of the selected link");
  assert.deepEqual(deletes, [`/share/manage/${secondId}`]);
});

test("share creation shows the same non-bearer code as owner management", async () => {
  const token = "c".repeat(48);
  const managementId = crypto.createHash("sha256").update(token).digest("hex");
  const dialogs = [];
  const values = { expiresInMinutes: "60", maxViews: "0", maxDownloads: "0", password: "" };
  const shareFile = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function shareFile(name, folderId) {",
    "\n  async function managePublicShares()",
  )})`, {
    actionButton: () => "",
    api: { post: async () => ({ url: `https://example.test/share/${token}`, managementId }) },
    date: () => "18/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      return dialogs.length === 1 ? { get: (name) => values[name] } : null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
  });

  await shareFile("report.txt", "root");

  const code = managementId.slice(0, 16);
  assert.ok(dialogs[1].content.includes(`<code>${code}</code>`),
    "the creation dialog must show the code used to identify this link later");
  assert.match(serverSource, /managementId:\s*publicShareManagementId\(shareToken\)/,
    "the API must return the non-authorizing management identifier with the created URL");
});
