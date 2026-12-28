const { randomTestPassword } = require("./support/test-password");
const RANDOM_TEST_PASSWORD_1 = randomTestPassword(8);

const assert = require("node:assert/strict");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");
const test = require("node:test");
const registerAuthRoutes = require("../src/routes/auth");
const { getExpectedOrigin } = require("../src/middlewares/auth");
const { decryptSecret, encryptSecret, generateRecoveryCodes, generateSecret, hotp, verifyRecoveryCodeAsync, verifyTotp } = require("../src/services/totp");

function response() {
  return {
    code: 200,
    body: undefined,
    cookies: {},
    clearedCookies: [],
    headers: {},
    status(code) { this.code = code; return this; },
    json(body) { this.body = body; return this; },
    end() { return this; },
    cookie(name, value) { this.cookies[name] = value; return this; },
    clearCookie(name) { this.clearedCookies.push(name); delete this.cookies[name]; return this; },
    setHeader(name, value) { this.headers[name.toLowerCase()] = String(value); return this; },
  };
}

function assertNoStore(res) {
  assert.equal(res.headers["cache-control"], "no-store");
  assert.equal(res.headers.pragma, "no-cache");
}

let harnessCounter = 0;

function createHarness(users, options = {}) {
  const routes = new Map();
  const app = {
    post(path, ...handlers) { routes.set(`POST ${path}`, handlers); },
    get(path, ...handlers) { routes.set(`GET ${path}`, handlers); },
  };
  const events = [];
  const key = Buffer.alloc(32, 3);
  const ip = options.ip || `127.0.0.${++harnessCounter}`;
  const context = {
    authenticate(req, res, next) {
      const user = users.find((entry) => entry.username === req.user?.username) || users[0];
      req.user = { username: user.username, role: user.role, permissions: user.permissions || {}, sessionVersion: user.sessionVersion || 0, totpEnabled: Boolean(user.totpEnabled) };
      next();
    },
    auditLog: options.auditLog || ((...args) => { events.push(args); }),
    bcrypt,
    checkAnomalies() {},
    getAuditActor: (req, fallbackUsername = "system") => ({
      username: req?.user?.username || fallbackUsername || "system",
      role: req?.user?.role || null,
      ip: req?.ip || "unknown",
    }),
    getExpectedOrigin,
    getTotpKey: options.getTotpKey || (() => key),
    jwt,
    jwtSecret: "s".repeat(48),
    loadUsers: options.loadUsers || (() => users),
    saveUsers: (nextUsers) => { users.splice(0, users.length, ...JSON.parse(JSON.stringify(nextUsers))); },
    logAnalyticsEvent() {},
    normalizeUserPermissions: (user) => user.permissions || {},
    qrcode: { toDataURL: async (uri) => `qr:${uri}` },
    requirePermission: (_permission) => (_req, _res, next) => next(),
    sessionCookieOptions: { httpOnly: true, sameSite: "lax" },
  };
  registerAuthRoutes(app, context);
  async function call(method, path, body = {}, username = "alice", headers = {}, responseOverride, targetUsername = username) {
    const req = { app: { get: () => false }, body, user: path.startsWith("/auth/login") ? undefined : { username }, headers, method, path, ip, params: path.includes(":username") ? { username: targetUsername } : {} };
    const res = responseOverride || response();
    for (const handler of routes.get(`${method} ${path}`) || []) {
      let continued = false;
      await handler(req, res, () => { continued = true; });
      if (!continued && handler.length >= 3) break;
    }
    return res;
  }
  return { call, events, ip, key, users };
}

function user(username, role = "user") {
  return { username, password: bcrypt.hashSync(RANDOM_TEST_PASSWORD_1, 4), role, permissions: role === "admin" ? { manageUsers: true } : {}, sessionVersion: 0 };
}

test("logout returns success and reports audit failure after session revocation", async () => {
  const account = user("logout-audit-failure");
  const auditFailure = Object.assign(new Error("simulated audit persistence failure"), { code: "AUDIT_STORE_UNAVAILABLE" });
  const harness = createHarness([account], { auditLog() { throw auditFailure; } });
  const operationalErrors = [];
  const originalConsoleError = console.error;
  console.error = (...args) => operationalErrors.push(args);
  try {
    const res = await harness.call("POST", "/auth/logout", {}, account.username);

    assert.equal(res.code, 204);
    assert.equal(harness.users[0].sessionVersion, 1, "the session revocation was saved before the audit failed");
    assert.deepEqual(res.clearedCookies, ["rootark_session", "rootark_csrf"]);
    assert.deepEqual(operationalErrors, [["[auth.logout] audit persistence failed:", "AUDIT_STORE_UNAVAILABLE"]]);
  } finally {
    console.error = originalConsoleError;
  }
});

test("cross-origin TOTP challenge cannot create a browser session", async () => {
  const account = user("origin-totp");
  const secret = generateSecret();
  const harness = createHarness([account]);
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(secret, harness.key, `Root.ark/TOTP/${account.username}`);

  const challenged = await harness.call("POST", "/auth/login", {
    username: account.username,
    password: RANDOM_TEST_PASSWORD_1,
  }, account.username);
  assert.equal(challenged.body.challengeRequired, true);

  const proof = hotp(secret, Math.floor(Date.now() / 1000 / 30));
  const denied = await harness.call("POST", "/auth/login/2fa", {
    challengeId: challenged.body.challengeId,
    code: proof,
  }, account.username, { origin: "https://attacker.invalid", "sec-fetch-site": "cross-site" });
  assert.equal(denied.code, 403);
  assert.equal(denied.cookies.rootark_session, undefined);
  assert.equal(denied.cookies.rootark_csrf, undefined);

  const sameOriginRetry = await harness.call("POST", "/auth/login/2fa", {
    challengeId: challenged.body.challengeId,
    code: proof,
  }, account.username);
  assert.equal(sameOriginRetry.code, 200);
  assert.ok(sameOriginRetry.cookies.rootark_session);
});

test("issue 203 2FA confirmation hashes recovery codes without synchronous scrypt", async () => {
  const harness = createHarness([user("async-confirm")]);
  await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "async-confirm");
  const account = harness.users.find((entry) => entry.username === "async-confirm");
  const pendingSecret = decryptSecret(account.totpPendingSecret, harness.key, "Root.ark/TOTP/async-confirm");
  const code = hotp(pendingSecret, Math.floor(Date.now() / 1000 / 30));
  const originalScryptSync = crypto.scryptSync;
  crypto.scryptSync = () => { throw new Error("synchronous recovery-code scrypt is forbidden on the request path"); };
  let confirmations;
  try {
    confirmations = await Promise.all([
      harness.call("POST", "/auth/2fa/confirm", { code }, "async-confirm"),
      harness.call("POST", "/auth/2fa/confirm", { code }, "async-confirm"),
    ]);
  } finally {
    crypto.scryptSync = originalScryptSync;
  }
  assert.equal(confirmations.filter((result) => result.code === 200).length, 1);
  assert.equal(confirmations.filter((result) => result.code === 429).length, 1);
  const confirmed = confirmations.find((result) => result.code === 200);
  assert.equal(confirmed.code, 200);
  assert.equal(confirmed.body.recoveryCodes.length, 10);
  const enrolled = harness.users.find((entry) => entry.username === "async-confirm");
  assert.equal(await verifyRecoveryCodeAsync(confirmed.body.recoveryCodes[0], enrolled.totpRecoveryHashes[0]), true);
});

test("logout fails closed when the auth store is unavailable after authentication", async () => {
  const alice = user("alice");
  const harness = createHarness([alice], {
    loadUsers: ({ failOnDatabaseError = false } = {}) => {
      if (failOnDatabaseError) throw Object.assign(new Error("Authorization store unavailable"), { code: "AUTHORIZATION_STORE_UNAVAILABLE" });
      return [];
    },
  });

  const result = await harness.call("POST", "/auth/logout", {}, "alice");

  assert.equal(result.code, 503);
  assert.deepEqual(result.body, { error: "Sessao nao pode ser revogada agora." });
  assertNoStore(result);
  assert.deepEqual(result.clearedCookies, []);
  assert.equal(alice.sessionVersion, 0);
});

test("logout persists session revocation before clearing cookies", async () => {
  const alice = user("alice");
  const harness = createHarness([alice]);

  const result = await harness.call("POST", "/auth/logout", {}, "alice");

  assert.equal(result.code, 204);
  assert.equal(alice.sessionVersion, 1);
  assert.deepEqual(result.clearedCookies, ["rootark_session", "rootark_csrf"]);
});

test("logout does not trust an empty JSON fallback after an authoritative SQLite read failure", async () => {
  const alice = user("alice");
  const harness = createHarness([alice], {
    loadUsers: ({ allowJsonFallback = true } = {}) => {
      if (!allowJsonFallback) throw Object.assign(new Error("Authorization store unavailable"), { code: "AUTHORIZATION_STORE_UNAVAILABLE" });
      return [];
    },
  });

  const result = await harness.call("POST", "/auth/logout", {}, "alice");

  assert.equal(result.code, 503);
  assert.deepEqual(result.body, { error: "Sessao nao pode ser revogada agora." });
  assert.deepEqual(result.clearedCookies, []);
  assert.equal(alice.sessionVersion, 0);
});

test("TOTP enrollment, challenge, recovery, disable, and self-reset preserve revocation", async () => {
  const originalPolicy = process.env.TOTP_POLICY;
  process.env.TOTP_POLICY = "optional";
  const alice = user("alice");
  const admin = user("admin", "admin");
  const harness = createHarness([alice, admin]);
  try {
    const enrolled = await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "alice");
    assert.equal(enrolled.code, 200);
    assertNoStore(enrolled);
    assert.match(enrolled.body.otpauthUri, /^otpauth:\/\/totp\//);
    assert.match(enrolled.body.qrCode, /^qr:otpauth:\/\/totp\//);
    assert.equal(Boolean(harness.users.find((entry) => entry.username === "alice").totpEnabled), false);
    assert.ok(harness.users.find((entry) => entry.username === "alice").totpPendingSecret);
    assert.equal(JSON.stringify(harness.events).includes(enrolled.body.secret), false);

    const pendingSecret = decryptSecret(harness.users.find((entry) => entry.username === "alice").totpPendingSecret, harness.key, "Root.ark/TOTP/alice");
    const confirmationCode = verifyTotp(pendingSecret, "000000", { now: Date.now(), window: 0 }) === null
      ? require("../src/services/totp").hotp(pendingSecret, Math.floor(Date.now() / 1000 / 30))
      : "000000";
    const confirmed = await harness.call("POST", "/auth/2fa/confirm", { code: confirmationCode }, "alice");
    assert.equal(confirmed.code, 200);
    assertNoStore(confirmed);
    assert.equal(confirmed.body.recoveryCodes.length, 10);
    let currentAlice = harness.users.find((entry) => entry.username === "alice");
    assert.equal(currentAlice.totpEnabled, true);
    assert.equal(currentAlice.totpPendingSecret, null);
    assert.equal(currentAlice.sessionVersion, 1);
    assert.equal(JSON.stringify(harness.events).includes(confirmed.body.recoveryCodes[0]), false);
    assert.equal(JSON.stringify(harness.users).includes(confirmed.body.recoveryCodes[0]), false);
    assert.equal(JSON.stringify(harness.users).includes(pendingSecret), false);

    const challenged = await harness.call("POST", "/auth/login", { username: "alice", password: RANDOM_TEST_PASSWORD_1 }, "alice");
    assertNoStore(challenged);
    assert.equal(challenged.body.challengeRequired, true);
    const bad = await harness.call("POST", "/auth/login/2fa", { challengeId: challenged.body.challengeId, code: "000000" }, "alice");
    assert.equal(bad.code, 401);
    assertNoStore(bad);
    const recovered = await harness.call("POST", "/auth/login/2fa", { challengeId: challenged.body.challengeId, code: confirmed.body.recoveryCodes[0] }, "alice");
    assert.equal(recovered.code, 200);
    assertNoStore(recovered);
    assert.ok(recovered.body.token);
    const replayChallenge = await harness.call("POST", "/auth/login", { username: "alice", password: RANDOM_TEST_PASSWORD_1 }, "alice");
    const replay = await harness.call("POST", "/auth/login/2fa", { challengeId: replayChallenge.body.challengeId, code: confirmed.body.recoveryCodes[0] }, "alice");
    assert.equal(replay.code, 401);

    const disable = await harness.call("POST", "/auth/2fa/disable", { password: RANDOM_TEST_PASSWORD_1, code: confirmed.body.recoveryCodes[1] }, "alice");
    assert.equal(disable.code, 200);
    assertNoStore(disable);
    currentAlice = harness.users.find((entry) => entry.username === "alice");
    assert.equal(currentAlice.totpEnabled, false);
    assert.equal(currentAlice.sessionVersion, 2);
    assert.equal(currentAlice.totpRecoveryHashes.length, 0);

    await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "alice");
    const crossAccountReset = await harness.call("POST", "/users/:username/2fa/reset", { password: RANDOM_TEST_PASSWORD_1 }, "admin", {}, undefined, "alice");
    assert.equal(crossAccountReset.code, 403);
    currentAlice = harness.users.find((entry) => entry.username === "alice");
    assert.ok(currentAlice.totpPendingSecret);
    assert.equal(currentAlice.sessionVersion, 2);

    await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "alice");
    const admin = harness.users.find((entry) => entry.username === "admin");
    const adminRecovery = generateRecoveryCodes(1);
    admin.totpEnabled = true;
    admin.totpSecret = encryptSecret(generateSecret(), harness.key, "Root.ark/TOTP/admin");
    admin.totpRecoveryHashes = adminRecovery.hashes;
    admin.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
    const badReset = await harness.call("POST", "/users/:username/2fa/reset", { password: "wrong", code: adminRecovery.codes[0] }, "admin");
    assert.equal(badReset.code, 401);
    const reset = await harness.call("POST", "/users/:username/2fa/reset", { password: RANDOM_TEST_PASSWORD_1, code: adminRecovery.codes[0] }, "admin");
    assert.equal(reset.code, 200);
    currentAlice = harness.users.find((entry) => entry.username === "alice");
    assert.ok(currentAlice.totpPendingSecret);
    assert.equal(currentAlice.sessionVersion, 2);
    const currentAdmin = harness.users.find((entry) => entry.username === "admin");
    assert.equal(currentAdmin.totpEnabled, false);
    assert.equal(currentAdmin.sessionVersion, 1);
    assert.equal(JSON.stringify(harness.events).includes(pendingSecret), false);
  } finally {
    if (originalPolicy === undefined) delete process.env.TOTP_POLICY;
    else process.env.TOTP_POLICY = originalPolicy;
  }
});

test("global required policy returns a bounded enrollment session without activating all users", async () => {
  const originalPolicy = process.env.TOTP_POLICY;
  process.env.TOTP_POLICY = "global-required";
  const bob = user("bob");
  const harness = createHarness([bob]);
  try {
    const result = await harness.call("POST", "/auth/login", { username: "bob", password: RANDOM_TEST_PASSWORD_1 }, "bob");
    assert.equal(result.code, 403);
    assertNoStore(result);
    assert.equal(result.body.enrollmentRequired, true);
    assert.ok(result.body.token);
    assert.equal(harness.users.find((entry) => entry.username === "bob").totpEnabled, undefined);
  } finally {
    if (originalPolicy === undefined) delete process.env.TOTP_POLICY;
    else process.env.TOTP_POLICY = originalPolicy;
  }
});

test("invalid runtime TOTP policy blocks login with a sanitized configuration error", async () => {
  const originalPolicy = process.env.TOTP_POLICY;
  const originalRoles = process.env.TOTP_REQUIRED_ROLES;
  try {
    const harness = createHarness([user("invalid-policy")]);
    process.env.TOTP_POLICY = "not-a-policy";
    let result = await harness.call("POST", "/auth/login", { username: "invalid-policy", password: RANDOM_TEST_PASSWORD_1 }, "invalid-policy");
    assert.equal(result.code, 503);
    assert.deepEqual(result.body, { error: "Configuracao TOTP invalida." });
    assert.equal(JSON.stringify(result.body).includes("not-a-policy"), false);

    process.env.TOTP_POLICY = "role-required";
    process.env.TOTP_REQUIRED_ROLES = " \t ";
    result = await harness.call("POST", "/auth/login", { username: "invalid-policy", password: RANDOM_TEST_PASSWORD_1 }, "invalid-policy");
    assert.equal(result.code, 503);
    assert.deepEqual(result.body, { error: "Configuracao TOTP invalida." });
  } finally {
    if (originalPolicy === undefined) delete process.env.TOTP_POLICY;
    else process.env.TOTP_POLICY = originalPolicy;
    if (originalRoles === undefined) delete process.env.TOTP_REQUIRED_ROLES;
    else process.env.TOTP_REQUIRED_ROLES = originalRoles;
  }
});

test("bad confirmation and missing application key fail closed without activating or exposing material", async () => {
  const missingHarness = createHarness([user("carol")], { getTotpKey: () => { throw new Error("missing"); } });
  const missing = await missingHarness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "carol");
  assert.equal(missing.code, 503);
  assertNoStore(missing);
  assert.equal(missingHarness.users[0].totpPendingSecret, undefined);

  const working = createHarness([user("dave")]);
  const started = await working.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "dave");
  const bad = await working.call("POST", "/auth/2fa/confirm", { code: "000000" }, "dave");
  assert.equal(bad.code, 400);
  assertNoStore(bad);
  assert.equal(Boolean(working.users[0].totpEnabled), false);
  assert.equal(JSON.stringify(working.events).includes(started.body.secret), false);
  assert.equal(JSON.stringify(working.events).includes(started.body.otpauthUri), false);
});

test("expired pending enrollment and expired login challenges fail generically", async () => {
  const originalTtl = process.env.TOTP_CHALLENGE_TTL_MS;
  const originalNow = Date.now;
  process.env.TOTP_CHALLENGE_TTL_MS = "60000";
  const harness = createHarness([user("expiry")]);
  try {
    await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "expiry");
    harness.users[0].totpPendingSecret.createdAt = Date.now() - (10 * 60 * 1000 + 1);
    const pending = await harness.call("POST", "/auth/2fa/confirm", { code: "000000" }, "expiry");
    assert.equal(pending.code, 400);
    harness.users[0].totpEnabled = true;
    harness.users[0].totpSecret = encryptSecret(generateSecret(), harness.key, "Root.ark/TOTP/expiry");
    harness.users[0].totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;

    const now = originalNow;
    const challenge = await harness.call("POST", "/auth/login", { username: "expiry", password: RANDOM_TEST_PASSWORD_1 }, "expiry");
    Date.now = () => now() + 61 * 1000;
    const expired = await harness.call("POST", "/auth/login/2fa", { challengeId: challenge.body.challengeId, code: "000000" }, "expiry");
    assert.equal(expired.code, 401);
    assert.equal(harness.events.some(([eventType, , , , , details]) => eventType === "auth.login.challenge.failed" && details.reason === "invalid_challenge"), true);
    assert.doesNotMatch(JSON.stringify(harness.events), new RegExp(challenge.body.challengeId));
  } finally {
    Date.now = originalNow;
    if (originalTtl === undefined) delete process.env.TOTP_CHALLENGE_TTL_MS;
    else process.env.TOTP_CHALLENGE_TTL_MS = originalTtl;
  }
});

test("confirmation, disable, and admin-reset verification paths share bounded throttles", async () => {
  const originalMax = process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
  process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = "5";
  try {
    const confirmHarness = createHarness([user("confirm-throttle")]);
    await confirmHarness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, "confirm-throttle");
    for (let index = 0; index < 5; index += 1) assert.equal((await confirmHarness.call("POST", "/auth/2fa/confirm", { code: "000000" }, "confirm-throttle")).code, 400);
    assert.equal((await confirmHarness.call("POST", "/auth/2fa/confirm", { code: "000000" }, "confirm-throttle")).code, 429);

    const disableHarness = createHarness([user("disable-throttle")]);
    const disableUser = disableHarness.users[0];
    disableUser.totpEnabled = true;
    disableUser.totpSecret = encryptSecret(generateSecret(), disableHarness.key, "Root.ark/TOTP/disable-throttle");
    disableUser.totpRecoveryHashes = [];
    disableUser.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
    for (let index = 0; index < 5; index += 1) assert.equal((await disableHarness.call("POST", "/auth/2fa/disable", { password: RANDOM_TEST_PASSWORD_1, code: "000000" }, "disable-throttle")).code, 401);
    assert.equal((await disableHarness.call("POST", "/auth/2fa/disable", { password: RANDOM_TEST_PASSWORD_1, code: "000000" }, "disable-throttle")).code, 429);

    const resetHarness = createHarness([user("alice"), user("admin-throttle", "admin")]);
    const resetAdmin = resetHarness.users.find((entry) => entry.username === "admin-throttle");
    resetAdmin.totpEnabled = true;
    resetAdmin.totpSecret = encryptSecret(generateSecret(), resetHarness.key, "Root.ark/TOTP/admin-throttle");
    resetAdmin.totpRecoveryHashes = [];
    resetAdmin.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
    for (let index = 0; index < 5; index += 1) assert.equal((await resetHarness.call("POST", "/users/:username/2fa/reset", { password: RANDOM_TEST_PASSWORD_1, code: "000000" }, "admin-throttle")).code, 401);
    assert.equal((await resetHarness.call("POST", "/users/:username/2fa/reset", { password: RANDOM_TEST_PASSWORD_1, code: "000000" }, "admin-throttle")).code, 429);
  } finally {
    if (originalMax === undefined) delete process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
    else process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = originalMax;
  }
});

test("fresh challenges share bounded IP and account throttles", async () => {
  const account = user("throttled");
  const harness = createHarness([account]);
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(generateSecret(), harness.key, "Root.ark/TOTP/throttled");
  account.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
  let last;
  for (let index = 0; index < 10; index += 1) {
    const challenge = await harness.call("POST", "/auth/login", { username: "throttled", password: RANDOM_TEST_PASSWORD_1 }, "throttled");
    last = await harness.call("POST", "/auth/login/2fa", { challengeId: challenge.body.challengeId, code: "000000" }, "throttled");
    assert.equal(last.code, 401);
  }
  const fresh = await harness.call("POST", "/auth/login", { username: "throttled", password: RANDOM_TEST_PASSWORD_1 }, "throttled");
  last = await harness.call("POST", "/auth/login/2fa", { challengeId: fresh.body.challengeId, code: "000000" }, "throttled");
  assert.equal(last.code, 429);
  assert.match(last.body.error, /dois fatores/);
});

test("unrecognized challenge requests do not block a fresh proof", async () => {
  const originalMax = process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
  process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = "5";
  try {
    const account = user("fresh-proof-after-invalid-requests");
    const harness = createHarness([account]);
    const secret = generateSecret();
    account.totpEnabled = true;
    account.totpSecret = encryptSecret(secret, harness.key, `Root.ark/TOTP/${account.username}`);
    account.totpRecoveryHashes = [];
    account.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;

    const primary = await harness.call("POST", "/auth/login", {
      username: account.username, password: RANDOM_TEST_PASSWORD_1,
    }, account.username);
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const invalid = await harness.call("POST", "/auth/login/2fa", {
        challengeId: `unrecognized-${attempt}`, code: "000000",
      }, account.username);
      assert.equal(invalid.code, 401);
    }

    const valid = await harness.call("POST", "/auth/login/2fa", {
      challengeId: primary.body.challengeId,
      code: hotp(secret, Math.floor(Date.now() / 1000 / 30)),
    }, account.username);
    assert.equal(valid.code, 200, valid.body.error);
  } finally {
    if (originalMax === undefined) delete process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
    else process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = originalMax;
  }
});

test("failed login audit identifies an anonymous actor and keeps attempted username separate", async () => {
  const password = "synthetic-password-that-must-not-be-audited";
  const username = "synthetic-missing-user";
  const harness = createHarness([]);
  const result = await harness.call("POST", "/auth/login", { username, password }, username);

  assert.equal(result.code, 401);
  const [eventType, actor, target, , , details] = harness.events.find(([name]) => name === "auth.login.failed");
  assert.equal(eventType, "auth.login.failed");
  assert.deepEqual(actor, { username: "anonymous", role: null, ip: harness.ip });
  assert.deepEqual(target, { type: "auth", id: username });
  assert.equal(details.attemptedUsername, username);
  assert.equal(details.ip, harness.ip);
  assert.doesNotMatch(JSON.stringify(harness.events), /synthetic-password-that-must-not-be-audited/);
});

test("invalid login 2FA audit identifies an anonymous actor and omits credential material", async () => {
  const account = user("synthetic-totp-user");
  const harness = createHarness([account]);
  const secret = generateSecret();
  const secretCode = "synthetic-totp-code-that-must-not-be-audited";
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(secret, harness.key, `Root.ark/TOTP/${account.username}`);
  account.totpRecoveryHashes = [];
  account.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;

  const primary = await harness.call("POST", "/auth/login", { username: account.username, password: RANDOM_TEST_PASSWORD_1 }, account.username);
  const result = await harness.call("POST", "/auth/login/2fa", { challengeId: primary.body.challengeId, code: secretCode }, account.username);

  assert.equal(result.code, 401);
  const [eventType, actor, target, , , details] = harness.events.find(([name]) => name === "auth.login.challenge.failed");
  assert.equal(eventType, "auth.login.challenge.failed");
  assert.deepEqual(actor, { username: "anonymous", role: null, ip: harness.ip });
  assert.deepEqual(target, { type: "user", id: account.username });
  assert.equal(details.reason, "invalid_proof");
  assert.doesNotMatch(JSON.stringify(harness.events), new RegExp(secret));
  assert.doesNotMatch(JSON.stringify(harness.events), new RegExp(secretCode));
});

test("invalid challenge submissions are audited once without consuming proof quotas or logging IDs", async () => {
  const originalMax = process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
  process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = "5";
  try {
    const harness = createHarness([]);
    const challengeId = "synthetic-bearer-challenge-id";
    const results = [];
    for (let attempt = 0; attempt < 7; attempt += 1) {
      results.push(await harness.call("POST", "/auth/login/2fa", { challengeId, code: "synthetic-secret-code" }));
    }

    assert.deepEqual(results.map((result) => result.code), [401, 401, 401, 401, 401, 401, 401]);
    assert.ok(results.every((result) => result.body.error === "Autenticacao de dois fatores invalida."));
    const failures = harness.events.filter(([eventType]) => eventType === "auth.login.challenge.failed");
    assert.deepEqual(failures.map(([, , , , , details]) => details.reason), ["invalid_challenge"]);
    for (const [, actor, target, , , details] of failures) {
      assert.equal(actor.username, "anonymous");
      assert.equal(actor.ip, harness.ip);
      assert.deepEqual(target, { type: "auth", id: "login/2fa" });
      assert.equal(details.ip, harness.ip);
    }
    assert.doesNotMatch(JSON.stringify(harness.events), /synthetic-bearer-challenge-id|synthetic-secret-code/);
  } finally {
    if (originalMax === undefined) delete process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
    else process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = originalMax;
  }
});

test("a challenge for a stale account is audited without exposing its bearer ID", async () => {
  const account = user("synthetic-stale-account");
  const harness = createHarness([account]);
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(generateSecret(), harness.key, `Root.ark/TOTP/${account.username}`);
  account.totpRecoveryHashes = [];
  account.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
  const primary = await harness.call("POST", "/auth/login", { username: account.username, password: RANDOM_TEST_PASSWORD_1 }, account.username);
  account.disabled = true;

  const result = await harness.call("POST", "/auth/login/2fa", { challengeId: primary.body.challengeId, code: "synthetic-secret-code" }, account.username);

  assert.equal(result.code, 401);
  assert.equal(result.body.error, "Autenticacao de dois fatores invalida.");
  const failure = harness.events.find(([eventType, , , , , details]) => eventType === "auth.login.challenge.failed" && details.reason === "account_unavailable");
  assert.ok(failure);
  assert.deepEqual(failure[1], { username: "anonymous", role: null, ip: harness.ip });
  assert.deepEqual(failure[2], { type: "user", id: account.username });
  assert.doesNotMatch(JSON.stringify(harness.events), new RegExp(primary.body.challengeId));
  assert.doesNotMatch(JSON.stringify(harness.events), /synthetic-secret-code/);
});

test("an exhausted challenge is audited on reuse without logging its bearer ID", async () => {
  const account = user("synthetic-exhausted-account");
  const harness = createHarness([account]);
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(generateSecret(), harness.key, `Root.ark/TOTP/${account.username}`);
  account.totpRecoveryHashes = [];
  account.totpLastUsedStep = Math.floor(Date.now() / 1000 / 30) - 1;
  const primary = await harness.call("POST", "/auth/login", { username: account.username, password: RANDOM_TEST_PASSWORD_1 }, account.username);
  const invalidProofs = [];
  for (let attempt = 0; attempt < 5; attempt += 1) {
    invalidProofs.push(await harness.call("POST", "/auth/login/2fa", { challengeId: primary.body.challengeId, code: "synthetic-secret-code" }, account.username));
  }
  const reused = await harness.call("POST", "/auth/login/2fa", { challengeId: primary.body.challengeId, code: "synthetic-secret-code" }, account.username);

  assert.ok(invalidProofs.every((result) => result.code === 401));
  assert.equal(reused.code, 401);
  assert.equal(reused.body.error, "Autenticacao de dois fatores invalida.");
  const invalidChallenge = harness.events.find(([eventType, , , , , details]) => eventType === "auth.login.challenge.failed" && details.reason === "invalid_challenge");
  assert.ok(invalidChallenge);
  assert.equal(invalidChallenge[1].username, "anonymous");
  assert.equal(invalidChallenge[1].ip, harness.ip);
  assert.doesNotMatch(JSON.stringify(harness.events), new RegExp(primary.body.challengeId));
  assert.doesNotMatch(JSON.stringify(harness.events), /synthetic-secret-code/);
});

test("a signed-in session must re-enter the password before enrolling 2FA", async () => {
  const account = user("enroll-reauth");
  const harness = createHarness([account]);

  for (const body of [{}, { password: `${RANDOM_TEST_PASSWORD_1}x` }]) {
    const denied = await harness.call("POST", "/auth/2fa/enroll", body, account.username);
    assert.equal(denied.code, 401);
    assert.equal(denied.body.secret, undefined);
    assert.equal(harness.users[0].totpPendingSecret, undefined);
  }

  const started = await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, account.username);
  assert.equal(started.code, 200);
  assert.ok(started.body.secret);
});

test("repeated wrong passwords on enrollment are throttled like login attempts", async () => {
  const account = user("enroll-guessing");
  const harness = createHarness([account]);
  const codes = [];
  for (let index = 0; index < 3; index += 1) {
    codes.push((await harness.call("POST", "/auth/2fa/enroll", { password: `${RANDOM_TEST_PASSWORD_1}x` }, account.username)).code);
  }
  assert.deepEqual(codes, [401, 401, 429]);
  assert.equal(harness.users[0].totpPendingSecret, undefined);
});

function assertNoSecretsAudited(events, ...secrets) {
  const serialized = JSON.stringify(events);
  for (const secret of secrets) assert.equal(serialized.includes(secret), false);
}

const auditedAs = (events, type) => events
  .filter(([eventType, , , , result]) => eventType === type && result === "failure")
  .map((event) => event[5].reason);

test("rejected passwords and blocks on 2FA enrollment are audited", async () => {
  const account = user("enroll-audit");
  const harness = createHarness([account]);
  const wrongPassword = `${RANDOM_TEST_PASSWORD_1}x`;
  for (let index = 0; index < 3; index += 1) {
    await harness.call("POST", "/auth/2fa/enroll", { password: wrongPassword }, account.username);
  }

  const reasons = auditedAs(harness.events, "auth.2fa.enrollment.failed");
  assert.equal(reasons.length, 3);
  assert.deepEqual(reasons.slice(0, 2), ["invalid_credentials", "invalid_credentials"]);
  assert.match(reasons[2], /^(blocked|rate_limit|progressive_delay)$/);
  assertNoSecretsAudited(harness.events, wrongPassword, RANDOM_TEST_PASSWORD_1);
});

test("rejected re-authentication and throttling on 2FA disable are audited", async () => {
  const account = user("disable-audit");
  const harness = createHarness([account]);
  account.totpEnabled = true;
  account.totpSecret = encryptSecret(generateSecret(), harness.key, `Root.ark/TOTP/${account.username}`);
  const wrongPassword = `${RANDOM_TEST_PASSWORD_1}x`;
  const wrongCode = "not-a-code";

  await harness.call("POST", "/auth/2fa/disable", { password: wrongPassword, code: wrongCode }, account.username);
  await harness.call("POST", "/auth/2fa/disable", { password: RANDOM_TEST_PASSWORD_1, code: wrongCode }, account.username);
  assert.deepEqual(auditedAs(harness.events, "auth.2fa.disable.failed"), ["reauthentication_failed", "invalid_proof"]);

  let last;
  for (let index = 0; index < 12; index += 1) {
    last = await harness.call("POST", "/auth/2fa/disable", { password: wrongPassword }, account.username);
  }
  assert.equal(last.code, 429);
  assert.equal(auditedAs(harness.events, "auth.2fa.disable.failed").filter((reason) => reason === "rate_limited").length, 1);
  assertNoSecretsAudited(harness.events, wrongPassword, wrongCode, RANDOM_TEST_PASSWORD_1);
});

test("throttled admin 2FA reset is audited once", async () => {
  const admin = user("reset-audit-admin", "admin");
  const target = user("alice");
  const harness = createHarness([admin, target]);
  const wrongPassword = `${RANDOM_TEST_PASSWORD_1}x`;
  let last;
  for (let index = 0; index < 13; index += 1) {
    last = await harness.call("POST", "/users/:username/2fa/reset", { password: wrongPassword }, admin.username);
  }

  assert.equal(last.code, 429);
  assert.equal(auditedAs(harness.events, "auth.2fa.admin_reset").filter((reason) => reason === "rate_limited").length, 1);
  assertNoSecretsAudited(harness.events, wrongPassword);
});

test("each throttled 2FA operation gets its own audit record in a shared window", async () => {
  for (const order of [["disable", "reset"], ["reset", "disable"]]) {
    const admin = user(`shared-window-${order[0]}`, "admin");
    const harness = createHarness([admin, user("alice")]);
    const attempt = (operation) => harness.call("POST", operation === "disable" ? "/auth/2fa/disable" : "/users/:username/2fa/reset",
      { password: `${RANDOM_TEST_PASSWORD_1}x` }, admin.username);
    for (let index = 0; index < 11; index += 1) await attempt(order[0]);
    assert.equal((await attempt(order[1])).code, 429);
    await attempt(order[1]);

    for (const type of ["auth.2fa.disable.failed", "auth.2fa.admin_reset"]) {
      assert.equal(auditedAs(harness.events, type).filter((reason) => reason === "rate_limited").length, 1, `${order.join(" then ")}: ${type}`);
    }
  }
});

// Every way a re-authentication or 2FA route turns a request down has to leave a record.
test("every rejected 2FA and re-authentication request is audited", async () => {
  const password = RANDOM_TEST_PASSWORD_1;
  const wrongPassword = `${password}x`;
  const secret = generateSecret();
  const code = () => hotp(secret, Math.floor(Date.now() / 1000 / 30));
  const seed = (name, extra = () => ({}), role = "user") => (key) => {
    const account = user(name, role);
    return [Object.assign(account, extra(key, account))];
  };
  const pending = (key, account) => ({ totpPendingSecret: { ...encryptSecret(secret, key, `Root.ark/TOTP/${account.username}`), createdAt: Date.now() } });
  const enrolled = (key, account) => ({ totpEnabled: true, totpSecret: encryptSecret(secret, key, `Root.ark/TOTP/${account.username}`) });
  const changedAfterFirstLoad = (users) => {
    let loads = 0;
    return () => (loads++ === 0 ? users : users.map((entry) => ({ ...entry, sessionVersion: entry.sessionVersion + 1 })));
  };
  const reset = "/users/:username/2fa/reset";
  const cases = [
    ["enroll without password", seed("m-enroll"), "/auth/2fa/enroll", {}, 401, "auth.2fa.enrollment.failed", "missing_password"],
    ["enroll when already enabled", seed("m-enabled", enrolled), "/auth/2fa/enroll", { password }, 409, "auth.2fa.enrollment.failed", "already_enabled"],
    ["enroll on a changed account", seed("m-stale"), "/auth/2fa/enroll", { password }, 401, "auth.2fa.enrollment.failed", "reauthentication_failed", { stale: true }],
    ["confirm without pending enrollment", seed("m-nopending"), "/auth/2fa/confirm", { code: "000000" }, 400, "auth.2fa.enrollment.failed", "no_pending_enrollment"],
    ["confirm with a wrong code", seed("m-wrongcode", pending), "/auth/2fa/confirm", { code: "not-a-code" }, 400, "auth.2fa.enrollment.failed", "invalid_code"],
    ["confirm on a changed account", seed("m-confstale", pending), "/auth/2fa/confirm", { code: code() }, 400, "auth.2fa.enrollment.failed", "account_changed", { stale: true }],
    ["confirm without the key", seed("m-nokey", pending), "/auth/2fa/confirm", { code: "000000" }, 503, "auth.2fa.enrollment.failed", "unavailable", { noKey: true }],
    ["disable without the key", seed("m-disnokey", enrolled), "/auth/2fa/disable", { password, code: "000000" }, 503, "auth.2fa.disable.failed", "unavailable", { noKey: true }],
    ["reset of an unknown user", seed("m-admin404", undefined, "admin"), reset, { password }, 404, "auth.2fa.admin_reset", "target_not_found", { targetUsername: "missing" }],
    ["reset of an admin by a non-admin", (key) => [user("m-manager"), user("alice", "admin")], reset, { password }, 403, "auth.2fa.admin_reset", "forbidden", { targetUsername: "alice" }],
    ["reset with a wrong password", (key) => [user("m-admin", "admin"), user("alice")], reset, { password: wrongPassword }, 401, "auth.2fa.admin_reset", "reauthentication_failed"],
  ];

  for (const [name, users, path, body, status, type, reason, options = {}] of cases) {
    const key = Buffer.alloc(32, 3);
    const accounts = users(key);
    const harness = createHarness(accounts, {
      ...(options.stale ? { loadUsers: changedAfterFirstLoad(accounts) } : {}),
      ...(options.noKey ? { getTotpKey: () => { throw new Error("no key"); } } : {}),
    });
    const res = await harness.call("POST", path, body, accounts[0].username, {}, undefined, options.targetUsername || accounts[0].username);
    assert.equal(res.code, status, name);
    assert.deepEqual(auditedAs(harness.events, type), [reason], name);
    assertNoSecretsAudited(harness.events, password, secret);
  }
});

test("throttled and concurrent 2FA confirmations are audited", async () => {
  const account = user("confirm-audit");
  const harness = createHarness([account]);
  await harness.call("POST", "/auth/2fa/enroll", { password: RANDOM_TEST_PASSWORD_1 }, account.username);
  const secret = decryptSecret(harness.users[0].totpPendingSecret, harness.key, `Root.ark/TOTP/${account.username}`);
  const code = hotp(secret, Math.floor(Date.now() / 1000 / 30));
  await Promise.all([1, 2].map(() => harness.call("POST", "/auth/2fa/confirm", { code }, account.username)));
  assert.deepEqual(auditedAs(harness.events, "auth.2fa.enrollment.failed"), ["confirmation_in_progress"]);

  for (let index = 0; index < 12; index += 1) await harness.call("POST", "/auth/2fa/confirm", { code: "not-a-code" }, account.username);
  assert.equal(auditedAs(harness.events, "auth.2fa.enrollment.failed").filter((reason) => reason === "rate_limited").length, 1);
  assertNoSecretsAudited(harness.events, secret, "not-a-code");
});

test("one user's lockout does not hide another user's on the same IP", async () => {
  const first = user("same-ip-first", "admin");
  const second = user("same-ip-second", "admin");
  const harness = createHarness([first, second, user("alice")]);
  for (const path of ["/auth/2fa/disable", "/auth/2fa/confirm", "/users/:username/2fa/reset"]) {
    for (const actor of [first, second]) {
      let last;
      for (let index = 0; index < 11; index += 1) last = await harness.call("POST", path, { password: `${RANDOM_TEST_PASSWORD_1}x` }, actor.username);
      assert.equal(last.code, 429);
    }
  }
  for (const type of ["auth.2fa.disable.failed", "auth.2fa.enrollment.failed", "auth.2fa.admin_reset"]) {
    const lockedOut = harness.events.filter((event) => event[0] === type && event[5].reason === "rate_limited").map((event) => event[1].username);
    assert.deepEqual(lockedOut, [first.username, second.username], type);
  }
});

test("policy outages and crashes on 2FA routes are audited", async () => {
  const originalPolicy = process.env.TOTP_POLICY;
  const admin = user("outage-admin", "admin");
  try {
    process.env.TOTP_POLICY = "not-a-policy";
    const harness = createHarness([admin, user("alice")]);
    assert.equal((await harness.call("POST", "/users/:username/2fa/reset", { password: RANDOM_TEST_PASSWORD_1 }, admin.username)).code, 503);
    assert.deepEqual(auditedAs(harness.events, "auth.2fa.admin_reset"), ["policy_unavailable"]);
    assert.equal((await harness.call("POST", "/auth/login", { username: admin.username, password: RANDOM_TEST_PASSWORD_1 }, admin.username)).code, 503);
    assert.deepEqual(auditedAs(harness.events, "auth.login.failed"), ["policy_unavailable"]);
  } finally {
    if (originalPolicy === undefined) delete process.env.TOTP_POLICY;
    else process.env.TOTP_POLICY = originalPolicy;
  }

  for (const [path, type] of [
    ["/auth/2fa/enroll", "auth.2fa.enrollment.failed"],
    ["/auth/2fa/confirm", "auth.2fa.enrollment.failed"],
    ["/auth/2fa/disable", "auth.2fa.disable.failed"],
    ["/users/:username/2fa/reset", "auth.2fa.admin_reset"],
  ]) {
    const harness = createHarness([admin], { loadUsers: () => { throw new Error("store down"); } });
    await assert.rejects(harness.call("POST", path, { password: RANDOM_TEST_PASSWORD_1 }, admin.username), /store down/);
    assert.deepEqual(auditedAs(harness.events, type), ["unavailable"], path);
    assertNoSecretsAudited(harness.events, RANDOM_TEST_PASSWORD_1, "store down");
  }
});

test("a failing audit store never changes a refusal or hides the original error", async () => {
  const admin = user("audit-down-admin", "admin");
  const logged = [];
  const originalConsoleError = console.error;
  console.error = (...args) => logged.push(args);
  const auditLog = () => { throw Object.assign(new Error(`disk full ${RANDOM_TEST_PASSWORD_1}`), { code: "AUDIT_STORE_UNAVAILABLE" }); };
  try {
    const harness = createHarness([admin, user("alice")], { auditLog });
    const wrong = { password: `${RANDOM_TEST_PASSWORD_1}x`, code: "000000" };
    for (const [path, body, status] of [
      ["/auth/login", { username: admin.username, password: wrong.password }, 401],
      ["/auth/login/2fa", { challengeId: "unknown", code: "000000" }, 401],
      ["/auth/2fa/enroll", wrong, 401],
      ["/auth/2fa/confirm", wrong, 400],
      ["/auth/2fa/disable", wrong, 401],
      ["/users/:username/2fa/reset", wrong, 401],
    ]) assert.equal((await harness.call("POST", path, body, admin.username)).code, status, path);

    const broken = createHarness([admin], { auditLog, loadUsers: () => { throw new Error("store down"); } });
    for (const path of ["/auth/2fa/enroll", "/auth/2fa/confirm", "/auth/2fa/disable", "/users/:username/2fa/reset"]) {
      await assert.rejects(broken.call("POST", path, wrong, admin.username), /store down/, path);
    }
  } finally {
    console.error = originalConsoleError;
  }
  assert.ok(logged.length >= 10);
  assert.equal(JSON.stringify(logged).includes(RANDOM_TEST_PASSWORD_1), false);
});

test("a lockout whose record failed is recorded by the next rejection", async () => {
  const originalMax = process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
  const originalConsoleError = console.error;
  process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = "5";
  console.error = () => {};
  try {
    for (const [path, type] of [
      ["/auth/login/2fa", "auth.login.challenge.failed"],
      ["/auth/2fa/confirm", "auth.2fa.enrollment.failed"],
      ["/auth/2fa/disable", "auth.2fa.disable.failed"],
      ["/users/:username/2fa/reset", "auth.2fa.admin_reset"],
      ["invalid challenge", "auth.login.challenge.failed"],
    ]) {
      const account = user(`flaky-${path.replace(/\W+/g, "-")}`, "admin");
      let down = false;
      const events = [];
      const harness = createHarness([account, user("alice")], { auditLog: (...args) => {
        if (down) throw new Error("audit store down");
        events.push(args);
      } });
      account.totpEnabled = path === "/auth/login/2fa";
      if (account.totpEnabled) account.totpSecret = encryptSecret(generateSecret(), harness.key, `Root.ark/TOTP/${account.username}`);
      const newChallenge = async () => (await harness.call("POST", "/auth/login", { username: account.username, password: RANDOM_TEST_PASSWORD_1 }, account.username)).body.challengeId;
      let challenge = account.totpEnabled ? await newChallenge() : "unknown";
      const attempt = () => harness.call("POST", path === "invalid challenge" ? "/auth/login/2fa" : path,
        { challengeId: challenge, code: "000000", password: `${RANDOM_TEST_PASSWORD_1}x` }, account.username);
      const reason = path === "invalid challenge" ? "invalid_challenge" : "rate_limited";
      if (path !== "invalid challenge") for (let index = 0; index < 5; index += 1) await attempt();
      // A challenge is spent after five proofs, so the throttle is only visible on a fresh one.
      if (account.totpEnabled) challenge = await newChallenge();
      down = true;
      await attempt();
      down = false;
      await attempt();
      await attempt();
      const recorded = events.filter((event) => event[0] === type && event[5].reason === reason);
      assert.equal(recorded.length, 1, path);
    }
  } finally {
    console.error = originalConsoleError;
    if (originalMax === undefined) delete process.env.TOTP_CHALLENGE_MAX_ATTEMPTS;
    else process.env.TOTP_CHALLENGE_MAX_ATTEMPTS = originalMax;
  }
});
