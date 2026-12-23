"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const { migratePublicLinkEntries, publicLinkStorageKey } = require("../db/capabilityTokenStorage");
const { publicShareJsonKey } = require("./support/publicShareJson");
const {
  getLegacySharePasswordSessionMac,
  getSharePasswordSessionMac: makeSharePasswordSessionMac,
} = require("../src/services/sharePasswordSessionMac");

const ROOT = path.resolve(__dirname, "..");
const serverSource = fs.readFileSync(path.join(ROOT, "server.js"), "utf8");
const workspaceSource = fs.readFileSync(path.join(ROOT, "public", "client", "rootark-workspace.js"), "utf8");
const deploymentResilienceSource = fs.readFileSync(path.join(ROOT, "src", "services", "deploymentResilience.js"), "utf8");

function extractFunction(source, startMarker, endMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = source.indexOf(endMarker, start);
  assert.notEqual(end, -1, `missing function boundary: ${endMarker}`);
  return source.slice(start, end).trim();
}

const isShareCookieSecure = vm.runInNewContext(`(() => {
  ${extractFunction(deploymentResilienceSource, "function isSessionCookieSecure(env = process.env) {", "\nfunction isShareCookieSecure")}
  ${extractFunction(deploymentResilienceSource, "function isShareCookieSecure(req, env = process.env) {", "\nfunction getDeploymentReadiness")}
  return isShareCookieSecure;
})()`, { process });

function extractNextFunction(source, startMarker) {
  const start = source.indexOf(startMarker);
  assert.notEqual(start, -1, `missing function marker: ${startMarker}`);
  const end = source.indexOf("\nfunction ", start + 1);
  assert.notEqual(end, -1, `missing function boundary after: ${startMarker}`);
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
    getLegacySharePasswordSessionMac,
    makeSharePasswordSessionMac,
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
    makeSharePasswordSessionMac,
    isShareCookieSecure,
  });
}

function currentPublicShareStatusHandler({ token, link, alias }) {
  const routeStart = serverSource.indexOf('app.post("/share/:token/status", shareRateLimit, requireSameOriginPublicShareMutation, (req, res) => {');
  assert.notEqual(routeStart, -1, "missing public-share status route");
  const routeEnd = serverSource.indexOf('\n\napp.post("/share/:token/view"', routeStart);
  assert.notEqual(routeEnd, -1, "missing public-share status route boundary");
  const loaderStart = serverSource.indexOf("function loadPublicLinkByToken(token) {");
  assert.notEqual(loaderStart, -1, "missing public-link token loader");
  const loaderEnd = serverSource.indexOf("\nfunction ", loaderStart + 1);
  assert.notEqual(loaderEnd, -1, "missing public-link token loader boundary");
  const functions = [
    serverSource.slice(loaderStart, loaderEnd).trim(),
    extractFunction(serverSource, "function validateShareToken(rawToken, req = null) {", "\nfunction requireSameOriginPublicShareMutation"),
    serverSource.slice(routeStart, routeEnd).trim(),
  ];
  let handler = null;
  vm.runInNewContext(functions.join("\n"), {
    app: { post: (...args) => { handler = args[args.length - 1]; } },
    activeCapabilitySession: (_req, requestedAlias) => requestedAlias === alias ? { token, alias } : null,
    shouldUseDatabase: () => false,
    publicLinkEntry: (entries, key) => Object.hasOwn(entries, key) ? entries[key] : null,
    loadPublicLinks: () => ({ [token]: link }),
    fs,
    publicLinksRepository: {},
    shouldReadJsonFallback: () => false,
    PUBLIC_LINKS_FILE: "unused-public-links.json",
    shareRateLimit: () => {},
    requireSameOriginPublicShareMutation: () => {},
    shareCapabilityPageAvailable: () => true,
    hasCurrentShareCreatorAccess: () => true,
    getShareAccessCookieRequired: () => false,
    getShareLimitState: () => ({ remainingViews: 2, remainingDownloads: 3 }),
    logShareAudit: () => {},
  });
  assert.equal(typeof handler, "function", "status route should register a handler");
  return handler;
}

function currentPublicSharePageScript(capabilityLanding = false) {
  const render = vm.runInNewContext(`(() => {
    ${extractNextFunction(serverSource, "function publicShareTokenDigest(token) {")}
    ${extractFunction(
      serverSource,
      "function renderPublicSharePage(token, scriptNonce, capabilityLanding = false) {",
      "\nfunction buildPublicShareUrl",
    )}
    return renderPublicSharePage;
  })()`, { crypto });
  const html = render("a".repeat(48), "test-nonce", capabilityLanding);
  const script = html.match(/<script nonce="test-nonce">([\s\S]*?)<\/script>/);
  assert.ok(script, "rendered share page should include its client script");
  return script[1];
}

function currentPublicShareRevokeHandler({ publicLinksRepository, publicLinksFile, fileSystem = fs, auditEvents, broadcasts }) {
  const routeStart = serverSource.indexOf('app.delete("/share/manage/:id", shareRateLimit, authenticate, requirePermission("listFiles"), (req, res) => {');
  assert.notEqual(routeStart, -1, "missing public-share management revoke route");
  const routeEnd = serverSource.indexOf('\n\napp.get("/share/:token",', routeStart);
  assert.notEqual(routeEnd, -1, "missing public-share management revoke route boundary");
  const functions = [
    extractNextFunction(serverSource, "function isStoreMissing("),
    extractNextFunction(serverSource, "function publicShareTokenDigest(token) {"),
    extractNextFunction(serverSource, "function publicShareManagementId(tokenOrDigest, link = null) {"),
    extractNextFunction(serverSource, "function publicLinkJsonKey(tokenOrDigest) {"),
    extractNextFunction(serverSource, "function publicLinkEntryKey(entries, token) {"),
    extractNextFunction(serverSource, "function loadPublicLinksFile(filePath) {"),
    extractFunction(serverSource, "function loadPublicLinks(", "\nfunction loadPublicLinkByToken"),
    serverSource.slice(routeStart, routeEnd).trim(),
  ];
  const context = {
    crypto,
    fs: fileSystem,
    publicLinkStorageKey,
    migratePublicLinkEntries,
    publicLinksRepository,
    PUBLIC_LINKS_FILE: publicLinksFile,
    shouldUseDatabase: () => true,
    shouldReadJsonFallback: () => true,
    writePublicLinksJson() {
      const error = new Error("No space left on device");
      error.code = "ENOSPC";
      throw error;
    },
    broadcastDataChanged: (topic) => broadcasts.push(topic),
    auditLog: (...args) => auditEvents.push(args),
    getAuditActor: () => ({ username: "owner" }),
    shareRateLimit() {},
    authenticate() {},
    requirePermission: () => () => {},
    app: { delete: (...args) => { context.handler = args.at(-1); } },
  };
  vm.runInNewContext(functions.join("\n"), context);
  assert.equal(typeof context.handler, "function", "revoke route should register a handler");
  return { handler: context.handler, loadPublicLinks: context.loadPublicLinks };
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

test("legacy JSON serialization writes one domain-separated key for bearer and marker aliases", () => {
  const token = "a".repeat(48);
  const storageKey = publicShareJsonKey(token);
  const managementId = crypto.createHash("sha256").update(token, "utf8").digest("hex");
  const link = { fileName: "share.txt", createdBy: "owner" };
  const serialized = currentPublicLinkSerializer("disposable-serializer-secret")({
    [storageKey]: link,
    [`$${token}`]: link,
  });

  assert.deepEqual(Object.keys(serialized), [storageKey]);
  assert.equal(Object.hasOwn(serialized, token), false);
  assert.equal(Object.hasOwn(serialized, managementId), false,
    "the public management ID must not be written as a second active storage alias");
});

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

test("capability password session accepts a v1 alias MAC issued before the HKDF upgrade", () => {
  const secret = "disposable-pre-upgrade-alias-session-secret";
  const storageKey = publicLinkStorageKey(`C${"b".repeat(47)}`);
  const alias = "c".repeat(32);
  const passwordHash = "disposable-password-hash";
  const expiresAtMs = Date.now() + 30_000;
  const mac = getLegacySharePasswordSessionMac(secret, alias, passwordHash, expiresAtMs).toString("base64url");
  const valid = currentSharePasswordSessionReader(secret)({
    capabilityAlias: alias,
    headers: { cookie: `rootark_share_pwd_${alias}=v1.${expiresAtMs}.${mac}` },
  }, storageKey, {
    shareKind: "capability-v1",
    passwordHash,
    expiresAt: new Date(expiresAtMs + 30_000).toISOString(),
  });

  assert.equal(valid, true, "an unexpired alias-bound v1 session from the pre-merge head remains usable");
});

test("capability password session accepts the v2 storage-token MAC from the master-key release", () => {
  const secret = "disposable-v2-password-session-secret";
  const token = publicLinkStorageKey(`C${"d".repeat(47)}`);
  const alias = "e".repeat(32);
  const passwordHash = "disposable-password-hash";
  const expiresAtMs = Date.now() + 30_000;
  const mac = makeSharePasswordSessionMac(secret, token, passwordHash, expiresAtMs).toString("base64url");
  const valid = currentSharePasswordSessionReader(secret)({
    capabilityAlias: alias,
    headers: { cookie: `rootark_share_pwd_${alias}=v2.${expiresAtMs}.${mac}` },
  }, token, {
    shareKind: "capability-v1",
    passwordHash,
    expiresAt: new Date(expiresAtMs + 30_000).toISOString(),
  });

  assert.equal(valid, true, "a valid pre-alias v2 session bound to the resolved token remains usable");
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
  assert.match(cookieValue, /^v2\./, "new password sessions use the HKDF-derived v2 format");
  assert.equal(newSessionValid, true, "new capability password sessions use the stable alias across JSON migration");
  assert.equal(tamperedWindowValid, false, "the legacy session window is authenticated with the encrypted token");
  assert.equal(JSON.stringify(migrated[storedToken]).includes(token), false,
    "the migration preserves legacy verification without persisting the bearer in plaintext");
});

test("capability status refresh reads a JSON storage key only through a validated alias", () => {
  const token = publicLinkStorageKey(`C${"a".repeat(47)}`);
  const alias = "b".repeat(32);
  const link = {
    shareKind: "capability-v1",
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
  };
  const handler = currentPublicShareStatusHandler({ token, link, alias });
  const response = () => ({
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  });

  const aliasResponse = response();
  handler({ params: { token: alias }, headers: {} }, aliasResponse);
  assert.equal(aliasResponse.statusCode, 200,
    "a validated capability alias should refresh its limits from the JSON storage key");
  assert.deepEqual(JSON.parse(JSON.stringify(aliasResponse.body)), { remainingViews: 2, remainingDownloads: 3 });

  const rawKeyResponse = response();
  handler({ params: { token }, headers: {} }, rawKeyResponse);
  assert.equal(rawKeyResponse.statusCode, 404,
    "the internal storage key must remain unavailable as a public share token");
});

async function createPublicShareDownloadPage(statusLimits, options = {}) {
  const capabilityLanding = options.capabilityLanding === true;
  const capabilitySecret = "C" + "a".repeat(47);
  const capabilityAlias = "b".repeat(32);
  const statusResponses = [...(options.statusResponses || [])];
  const token = capabilityLanding ? capabilityAlias : "a".repeat(48);
  const accessPayload = {
    fileName: "report.txt",
    expiresAt: new Date(Date.now() + 60_000).toISOString(),
    permissions: ["view", "preview", "download"],
    canPreview: true,
    remainingViews: 2,
    remainingDownloads: 2,
  };
  const timers = [];
  const requests = [];
  const elements = new Map();
  const makeElement = () => {
    const classes = new Set();
    return {
      listeners: {},
      classList: {
        add: (name) => classes.add(name),
        remove: (name) => classes.delete(name),
        contains: (name) => classes.has(name),
        toggle(name, force) {
          if (force) classes.add(name);
          else classes.delete(name);
        },
      },
      dataset: {},
      addEventListener(name, callback) { this.listeners[name] = callback; },
      focus() { this.focused = true; },
      replaceChildren() {},
    };
  };
  const getElementById = (id) => {
    if (!elements.has(id)) elements.set(id, makeElement());
    return elements.get(id);
  };
  const downloadRecoveryButton = getElementById("downloadRecoveryButton");
  downloadRecoveryButton.classList.add("hidden");
  const location = {
    href: capabilityLanding
      ? `https://example.test/share/c#${capabilitySecret}`
      : `https://example.test/share/${token}`,
    hash: capabilityLanding ? `#${capabilitySecret}` : "",
    origin: "https://example.test",
    assign(url) { this.assigned = url; },
  };
  const document = { cookie: "", getElementById };
  const script = currentPublicSharePageScript(capabilityLanding);
  const receiptId = capabilityLanding
    ? capabilityAlias
    : script.match(/let receiptId = "([^"]+)"/)?.[1];
  assert.ok(receiptId, "the rendered page should use a receipt identifier");

  vm.runInNewContext(script, {
    document,
    window: {
      location,
      history: {
        replaceState(_state, _title, url) {
          location.href = `${location.origin}${url}`;
          location.hash = "";
        },
      },
    },
    fetch: async (url, requestOptions) => {
      requests.push({ url, options: requestOptions });
      if (url === "/share/c/exchange") {
        return { ok: true, status: 200, json: async () => ({ handle: capabilityAlias }) };
      }
      if (url.endsWith("/status")) {
        const nextResponse = statusResponses.shift() || {
          ok: true,
          status: 200,
          body: statusLimits,
        };
        return {
          ok: nextResponse.ok,
          status: nextResponse.status,
          json: async () => nextResponse.body || {},
        };
      }
      return { ok: true, status: 200, json: async () => accessPayload };
    },
    setTimeout: (callback) => { timers.push(callback); },
  });

  await new Promise((resolve) => setImmediate(resolve));
  return {
    document,
    downloadButton: getElementById("downloadButton"),
    downloadRecoveryButton,
    location,
    meta: getElementById("meta"),
    receiptId,
    requests,
    status: getElementById("status"),
    submit: getElementById("shareDownloadForm").listeners.submit,
    timers,
    token,
    capabilitySecret,
  };
}

async function waitForDownloadStatusRefresh(page) {
  let polls = 0;
  while (!page.requests.some(({ url }) => url.endsWith("/status")) && page.timers.length > 0 && polls < 100) {
    page.timers.shift()();
    polls += 1;
  }
  await new Promise((resolve) => setImmediate(resolve));
  assert.ok(page.requests.some(({ url }) => url === `/share/${page.token}/status`),
    "the client should use the status endpoint after the receipt cookie is not observed");
}

test("public-share download stays pending when status reports the previous quota", async () => {
  const page = await createPublicShareDownloadPage({ remainingViews: 2, remainingDownloads: 2 });
  page.submit({ preventDefault() {} });
  await waitForDownloadStatusRefresh(page);

  assert.match(page.meta.innerHTML, /2 downloads restantes/,
    "the UI should retain the quota reported while the first download is pending");
  assert.equal(page.downloadButton.disabled, true,
    "a stale status response must not allow a second download while the first has no receipt");
  assert.match(page.status.textContent, /nao foi confirmado/i,
    "the UI should state that the pending download is still unconfirmed");

  let retryPrevented = false;
  page.submit({ preventDefault() { retryPrevented = true; } });
  assert.equal(retryPrevented, true,
    "a second submit must remain blocked until the first download receipt is observed");
});

test("public-share download refreshes quota but stays pending until its receipt arrives", async () => {
  const page = await createPublicShareDownloadPage({ remainingViews: 2, remainingDownloads: 1 });
  page.submit({ preventDefault() {} });
  await waitForDownloadStatusRefresh(page);

  assert.match(page.meta.innerHTML, /1 downloads restantes/,
    "the UI should show the latest quota from the status endpoint");
  assert.equal(page.downloadButton.disabled, true,
    "a quota update alone must not confirm that the first download has started");
  assert.match(page.status.textContent, /nao foi confirmado/i,
    "the UI should keep the download's unconfirmed state visible");

  page.document.cookie = `rootark_share_dl_${page.receiptId}=confirmed`;
  const pollForReceipt = page.timers.shift();
  assert.equal(typeof pollForReceipt, "function",
    "the client should continue checking for the receipt after refreshing the quota");
  pollForReceipt();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(page.downloadButton.disabled, false,
    "the client may allow a new download after observing and refreshing the receipt");
});

test("public-share download stops polling and offers recovery when no receipt arrives", async () => {
  const page = await createPublicShareDownloadPage({ remainingViews: 2, remainingDownloads: 2 });
  page.submit({ preventDefault() {} });
  await waitForDownloadStatusRefresh(page);

  for (let poll = 0; poll < 20; poll += 1) {
    const nextPoll = page.timers.shift();
    assert.equal(typeof nextPoll, "function", `receipt poll ${poll + 1} should be scheduled within the follow-up window`);
    nextPoll();
  }

  assert.equal(page.timers.length, 0, "the receipt polling window should stop scheduling timers after it expires");
  assert.equal(page.downloadButton.disabled, true,
    "ending the wait must not permit another download without a receipt");
  assert.match(page.status.textContent, /download nao foi confirmado.*abra o link original/i,
    "the terminal status should explain how to revalidate the link");
  assert.equal(page.downloadRecoveryButton.classList.contains("hidden"), false,
    "a visible recovery action should appear after the wait expires");
  assert.equal(page.downloadRecoveryButton.focused, true,
    "keyboard focus should move to the recovery action");

  let retryPrevented = false;
  page.submit({ preventDefault() { retryPrevented = true; } });
  assert.equal(retryPrevented, true, "a second download remains blocked until the link is revalidated");

  page.downloadRecoveryButton.listeners.click();
  assert.equal(page.location.assigned, page.location.href,
    "the recovery action should reopen the original link");
});

test("capability download recovery exchanges and revalidates the original link in the current page", async () => {
  const page = await createPublicShareDownloadPage(
    { remainingViews: 2, remainingDownloads: 2 },
    { capabilityLanding: true },
  );
  page.submit({ preventDefault() {} });
  await waitForDownloadStatusRefresh(page);

  for (let poll = 0; poll < 20; poll += 1) page.timers.shift()();
  assert.equal(page.downloadRecoveryButton.classList.contains("hidden"), false,
    "the capability recovery action should appear when receipt polling expires");
  assert.equal(page.requests.filter(({ url }) => url === "/share/c/exchange").length, 1,
    "the original capability is exchanged only once before recovery");
  assert.equal(page.location.href, "https://example.test/share/c",
    "the capability fragment should already be stripped from the current document URL");

  await page.downloadRecoveryButton.listeners.click();

  assert.equal(page.requests.filter(({ url }) => url === "/share/c/exchange").length, 2,
    "recovery must exchange the retained capability instead of relying on same-document navigation");
  const recoveryExchange = page.requests.filter(({ url }) => url === "/share/c/exchange").at(-1);
  assert.equal(JSON.parse(recoveryExchange.options.body).token, page.capabilitySecret,
    "recovery must send the original capability in the exchange request body");
  assert.equal(page.requests.filter(({ url }) => url === `/share/${page.token}/password`).length, 2,
    "recovery must revalidate access after exchanging the capability");
  assert.equal(page.location.assigned, undefined,
    "capability recovery should not rely on same-document fragment navigation");
  assert.equal(page.downloadButton.disabled, false,
    "a successful in-page revalidation should restore the download action");
});

test("public-share download remains disabled when status refresh fails after a new receipt", async () => {
  const page = await createPublicShareDownloadPage(
    { remainingViews: 2, remainingDownloads: 2 },
    { statusResponses: [
      { ok: true, status: 200, body: { remainingViews: 2, remainingDownloads: 2 } },
      { ok: false, status: 503, body: { error: "unavailable" } },
    ] },
  );
  page.submit({ preventDefault() {} });
  await waitForDownloadStatusRefresh(page);
  page.document.cookie = `rootark_share_dl_${page.receiptId}=confirmed`;
  page.timers.shift()();
  await new Promise((resolve) => setImmediate(resolve));

  assert.equal(page.downloadButton.disabled, true,
    "the prior positive quota must not re-enable downloads after the latest status refresh fails");
  assert.match(page.status.textContent, /nao foi possivel atualizar os limites/i,
    "the page should explain that the authorization and limits need a successful refresh");
});

test("share management confirms a durable fallback revoke when JSON cleanup fails", () => {
  const publicLinksFile = "public-links.json";
  const revokedIds = new Set();
  const expiresAt = new Date(Date.now() + 60_000).toISOString();
  const link = (fileName) => ({
    fileName,
    folderId: "root",
    createdBy: "owner",
    createdAt: new Date().toISOString(),
    expiresAt,
    maxViews: 0,
    views: 0,
    maxDownloads: 0,
    downloads: 0,
  });
  const revokedToken = crypto.randomBytes(24).toString("hex");
  const retainedToken = crypto.randomBytes(24).toString("hex");
  const managementId = (token) => crypto.createHash("sha256").update(token).digest("hex");
  const entries = {
    [managementId(revokedToken)]: link("revoked.txt"),
    [managementId(retainedToken)]: link("retained.txt"),
  };
  const fileSystem = {
    existsSync: (filePath) => filePath === publicLinksFile,
    readFileSync: (filePath) => {
      assert.equal(filePath, publicLinksFile);
      return JSON.stringify(entries);
    },
  };
  const publicLinksRepository = {
    loadPublicLinks: () => ({}),
    getRecordedPublicLinkTokens: () => new Set(),
    getRevokedPublicLinkJsonKeys: () => new Set(revokedIds),
    revokePublicLink(id, username) {
      assert.equal(username, "owner");
      revokedIds.add(id);
      return { status: "ok" };
    },
  };

  const auditEvents = [];
  const broadcasts = [];
  const { handler, loadPublicLinks } = currentPublicShareRevokeHandler({
    publicLinksRepository,
    publicLinksFile,
    fileSystem,
    auditEvents,
    broadcasts,
  });
  const response = {
    statusCode: 200,
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    end() { this.ended = true; return this; },
  };

  let routeError;
  try {
    handler({ params: { id: managementId(revokedToken) }, user: { username: "owner" } }, response);
  } catch (error) {
    routeError = error;
  }

  assert.equal(revokedIds.has(managementId(revokedToken)), true,
    "the SQLite repository has already committed the tombstone before fallback cleanup");
  assert.equal(routeError, undefined,
    "a failed fallback cleanup must not turn a committed revocation into an API error");
  assert.equal(response.statusCode, 204,
    "a committed SQLite revocation must not be reported as failed when fallback cleanup cannot persist");
  assert.equal(response.ended, true);
  assert.equal(publicLinksRepository.getRevokedPublicLinkJsonKeys().has(managementId(revokedToken)), true,
    "the SQLite tombstone remains durable after revocation confirmation");
  assert.equal(auditEvents.length, 1, "the committed revocation is audited");
  assert.equal(auditEvents[0][0], "share.revoked");
  assert.deepEqual(broadcasts, ["shares"]);
  assert.equal(loadPublicLinks()[managementId(revokedToken)], undefined,
    "a stale JSON fallback entry stays unavailable through its SQLite tombstone");
  assert.equal(loadPublicLinks()[managementId(retainedToken)]?.fileName, "retained.txt",
    "another link in the same fallback document remains available");
  assert.deepEqual(JSON.parse(fileSystem.readFileSync(publicLinksFile, "utf8")), entries,
    "the failed cleanup leaves the original fallback document intact");
});

test("capability password session accepts an unexpired SQLite storage-key MAC", () => {
  const secret = "disposable-sqlite-password-session-test-secret";
  const token = publicLinkStorageKey(`C${"c".repeat(47)}`);
  const alias = "d".repeat(32);
  const passwordHash = "disposable-sqlite-password-hash";
  const expiresAtMs = Date.now() + 30_000;
  const linkExpiresAt = new Date(expiresAtMs + 30_000).toISOString();
  const macFor = (expiry) => crypto.createHmac("sha256", secret)
    .update("rootark:share-password-session:v1\0", "utf8")
    .update(token, "utf8")
    .update("\0", "utf8")
    .update(passwordHash, "utf8")
    .update("\0", "utf8")
    .update(String(expiry), "utf8")
    .digest("base64url");
  const validate = currentSharePasswordSessionReader(secret);
  const link = { shareKind: "capability-v1", passwordHash, expiresAt: linkExpiresAt };
  const request = (expires) => ({
    capabilityAlias: alias,
    headers: { cookie: `rootark_share_pwd_${alias}=v1.${expires}.${macFor(expires)}` },
  });

  assert.equal(validate(request(expiresAtMs), token, link), true,
    "an unexpired SQLite password session issued before alias-based MACs must remain valid");
  assert.equal(validate(request(Date.now() - 1_000), token, link), false,
    "legacy SQLite password sessions must still expire at their cookie deadline");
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
    shareManagementActive: false,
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
  // .field-row is a grid that stretches the radio into a full-width ellipse.
  assert.match(dialogs[0].content, /<label class="checkbox-row" for="managed-share-0">/);
  assert.match(dialogs[0].content, /<\/strong><br><small>/);
  assert.match(dialogs[0].content, /<\/small><\/span><\/label>/, "the text wrapper must be closed inside the label");
  // A flex item keeps its longest word as min width: unbroken file names overflowed the dialog.
  assert.match(fs.readFileSync(path.join(__dirname, "..", "public", "styles", "app.css"), "utf8"),
    /\.checkbox-row span \{ min-width: 0; overflow-wrap: anywhere; \}/);
  assert.match(dialogs[0].content, /<input id="managed-share-0" type="radio" name="shareId" value="opaque-id" required>/,
    "native form validation keeps the dialog open until a link is selected");
});

test("public-share management blocks reentry until its first flow exits", async () => {
  const firstId = "a".repeat(64);
  const secondId = "b".repeat(64);
  const dialogs = [];
  const deletes = [];
  let readCount = 0;
  let resolveFirstConfirmation;
  let markConfirmationShown;
  const confirmationShown = new Promise((resolve) => { markConfirmationShown = resolve; });
  const shares = [firstId, secondId].map((id) => ({ id, fileName: "report.txt" }));
  const managePublicShares = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function managePublicShares() {",
    "\n  async function previewFile(",
  )})`, {
    shareManagementActive: false,
    api: {
      get: async () => {
        readCount += 1;
        return { shares: readCount <= 2 ? [shares[readCount - 1]] : [] };
      },
      delete: async (path) => deletes.push(path),
    },
    date: () => "18/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      if (dialogs.length === 1) return { get: () => firstId };
      if (dialogs.length === 2) {
        markConfirmationShown();
        return new Promise((resolve) => { resolveFirstConfirmation = resolve; });
      }
      if (dialogs.length === 3) {
        // A second flow submitting its list would resolve the first dialog too.
        resolveFirstConfirmation?.({ get: () => secondId });
        return { get: () => secondId };
      }
      return false;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    ui: { toast() {} },
  });

  const firstFlow = managePublicShares();
  await Promise.race([
    confirmationShown,
    firstFlow.then(() => { throw new Error("the first flow exited before showing its confirmation"); }),
  ]);
  const reenteredFlow = managePublicShares();
  await reenteredFlow;
  const readsWhileFirstFlowWasOpen = readCount;
  const dialogsWhileFirstFlowWasOpen = dialogs.length;
  resolveFirstConfirmation(false);
  await firstFlow;

  assert.equal(readsWhileFirstFlowWasOpen, 1, "reentry must be blocked before a second GET");
  assert.equal(dialogsWhileFirstFlowWasOpen, 2, "the pending confirmation must stay the only open flow");
  assert.deepEqual(deletes, [], "a list selection must not confirm the pending revocation");

  await managePublicShares();
  assert.equal(readCount, 2, "the guard is released after the first flow exits");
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
    shareManagementActive: false,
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
  const token = `C${"c".repeat(47)}`;
  const managementId = "d".repeat(64);
  const dialogs = [];
  const values = { expiresInMinutes: "60", maxViews: "1", maxDownloads: "1", password: "" };
  const shareFile = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function shareFile(name, folderId) {",
    "\n  async function managePublicShares()",
  )})`, {
    actionButton: () => "",
    api: { post: async (path) => path === "/share/capabilities"
      ? { capability: true, token, url: `https://example.test/share/c#${token}`, managementId }
      : { type: "image/png" } },
    date: () => "18/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      return dialogs.length === 1
        ? { get: (name) => values[name], getAll: (name) => name === "permissions" ? ["download"] : [] }
        : null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    URL: { createObjectURL: () => "blob:share-qr", revokeObjectURL() {} },
  });

  await shareFile("report.txt", "root");

  const code = managementId.slice(0, 16);
  assert.ok(dialogs[1].content.includes(`<code>${code}</code>`),
    "the creation dialog must show the code used to identify this link later");
  assert.match(serverSource, /managementId:\s*publicShareManagementId\(shareToken\)/,
    "the API must return the non-authorizing management identifier with the created URL");
});

test("public share creation issues a scoped capability and sends its QR bearer only in a POST body", async () => {
  const token = `C${"a".repeat(47)}`;
  const managementId = "b".repeat(64);
  const qrBlob = { type: "image/png" };
  const posts = [];
  const dialogs = [];
  const revokedObjectUrls = [];
  const values = { expiresInMinutes: "60", maxViews: "1", maxDownloads: "1", password: "" };
  const shareFile = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function shareFile(name, folderId) {",
    "\n  async function managePublicShares()",
  )})`, {
    actionButton: () => "",
    api: {
      post: async (path, body, options) => {
        posts.push({ path, body, options });
        if (path === "/share/capabilities") {
          return { capability: true, token, managementId,
            url: `https://example.test/share/c#${token}`,
            expiresAt: "2026-12-22T00:00:00.000Z" };
        }
        if (path === "/share/c/qr") return qrBlob;
        throw new Error(`Unexpected share request ${path}`);
      },
    },
    date: () => "22/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      return dialogs.length === 1
        ? { get: (name) => values[name], getAll: (name) => name === "permissions" ? ["download"] : [] }
        : null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    URL: {
      createObjectURL: (blob) => {
        assert.equal(blob, qrBlob);
        return "blob:share-qr";
      },
      revokeObjectURL: (url) => revokedObjectUrls.push(url),
    },
  });

  await shareFile("report.txt", "root");

  assert.match(dialogs[0].content, /name="permissions" value="download"/,
    "the owner chooses the allowed public operation");
  assert.equal(posts[0].path, "/share/capabilities");
  assert.deepEqual(JSON.parse(JSON.stringify(posts[0].body)), {
    name: "report.txt", folderId: "root", expiresInMinutes: 60,
    maxViews: 1, maxDownloads: 1, password: "", permissions: ["download"],
  });
  assert.equal(posts[0].options, undefined);
  assert.equal(posts[1].path, "/share/c/qr");
  assert.deepEqual(JSON.parse(JSON.stringify(posts[1].body)), { token });
  assert.equal(posts[1].options.responseType, "blob");
  assert.equal(dialogs[1].content.includes(`value="https://example.test/share/c#${token}"`), true,
    "the bearer URL is shown only as the user-facing fragment link");
  assert.match(dialogs[1].content, /src="blob:share-qr"/);
  assert.ok(dialogs[1].content.includes(managementId.slice(0, 16)));
  assert.deepEqual(revokedObjectUrls, ["blob:share-qr"]);
});

test("public share creation does not silently downgrade a remote capability to a legacy URL", async () => {
  const requests = [];
  const dialogs = [];
  const values = { expiresInMinutes: "60", maxViews: "1", maxDownloads: "1", password: "" };
  const shareFile = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function shareFile(name, folderId) {",
    "\n  async function managePublicShares()",
  )})`, {
    actionButton: () => "",
    api: { post: async (path) => {
      requests.push(path);
      const error = new Error("cloud-backed files do not have a local capability");
      error.status = path === "/share/capabilities" ? 409 : 500;
      throw error;
    } },
    date: () => "22/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      return dialogs.length === 1
        ? { get: (name) => values[name], getAll: (name) => name === "permissions" ? ["download"] : [] }
        : null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    ui: { toast() {} },
  });

  await shareFile("report.txt", "root");

  assert.deepEqual(requests, ["/share/capabilities"],
    "legacy creation is not attempted until the owner confirms the fallback");
  assert.equal(dialogs[1].eyebrow, "PROTEÇÃO REDUZIDA");
  assert.match(dialogs[1].content, /pode ser registrado por proxies/);
});

test("oversized local public-share capabilities preserve legacy sharing after an explicit warning", async () => {
  const posts = [];
  const gets = [];
  const dialogs = [];
  const values = { expiresInMinutes: "60", maxViews: "1", maxDownloads: "1", password: "" };
  const qrBlob = { type: "image/png" };
  const shareFile = vm.runInNewContext("(" + extractFunction(
    workspaceSource,
    "async function shareFile(name, folderId) {",
    "\n  async function managePublicShares()",
  ) + ")", {
    actionButton: () => "",
    api: {
      post: async (path, body) => {
        posts.push({ path, body });
        if (path === "/share/capabilities") {
          const error = new Error("snapshot limit exceeded");
          error.status = 413;
          throw error;
        }
        if (path === "/share") return { url: "https://example.test/share/legacy-token" };
        throw new Error("unexpected share request");
      },
      get: async (path) => {
        gets.push(path);
        return qrBlob;
      },
    },
    date: () => "22/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      if (dialogs.length === 1) {
        return { get: (name) => values[name], getAll: (name) => name === "permissions" ? ["download"] : [] };
      }
      if (dialogs.length === 2) {
        assert.deepEqual(posts.map((request) => request.path), ["/share/capabilities"],
          "the legacy request must wait for explicit owner confirmation");
        return true;
      }
      return null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    URL: { createObjectURL: () => "blob:legacy-share-qr", revokeObjectURL() {} },
  });

  await shareFile("large-report.bin", "root");

  assert.deepEqual(posts.map((request) => request.path), ["/share/capabilities", "/share"]);
  assert.deepEqual(JSON.parse(JSON.stringify(posts[0].body)), JSON.parse(JSON.stringify(posts[1].body)),
    "the compatible path must preserve the owner's selected permissions and limits");
  assert.equal(gets[0], "/share/legacy-token/qr");
  assert.equal(dialogs[1].title, "Link compatível para arquivo grande");
  assert.equal(dialogs[1].eyebrow, "PROTEÇÃO REDUZIDA");
  assert.match(dialogs[1].content, /limite de snapshot/i);
  assert.match(dialogs[1].content, /pode ser registrado por proxies/);
  assert.match(dialogs[1].content, /permissões, o prazo e os limites escolhidos/);
});

test("public share management can revoke a capability using only its non-authorizing identifier", async () => {
  const token = `C${"c".repeat(47)}`;
  const id = "d".repeat(64);
  const deletes = [];
  const dialogs = [];
  let reads = 0;
  const capability = {
    id,
    capability: true,
    fileName: "report.txt",
    expiresAt: "2026-12-22T00:00:00.000Z",
    permissions: ["download"],
    views: 0,
    maxViews: 1,
    downloads: 0,
    maxDownloads: 1,
    passwordProtected: false,
  };
  const managePublicShares = vm.runInNewContext(`(${extractFunction(
    workspaceSource,
    "async function managePublicShares() {",
    "\n  async function previewFile(",
  )})`, {
    shareManagementActive: false,
    api: {
      get: async () => ({ shares: reads++ === 0 ? [capability] : [] }),
      delete: async (path) => deletes.push(path),
    },
    date: () => "22/12/2026",
    dialogConfirm: async (options) => {
      dialogs.push(options);
      if (dialogs.length === 1) return { get: () => id };
      if (dialogs.length === 2) return true;
      return null;
    },
    esc: (value) => String(value == null ? "" : value),
    reportError: (error) => { throw error; },
    ui: { toast() {} },
  });

  await managePublicShares();

  assert.match(dialogs[0].content, /Capacidade/,
    "owners can identify the scoped capability without seeing its bearer secret");
  assert.match(dialogs[0].content, /Baixar/);
  assert.equal(dialogs[0].content.includes(token), false);
  assert.equal(dialogs[1].content.includes(token), false);
  assert.deepEqual(deletes, [`/share/manage/${id}`]);
});
