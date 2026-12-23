const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const registerAuthRoutes = require("../src/routes/auth");
const { registerSyncRoutes } = require("../src/routes/sync");

const deny = (_req, res) => res.status(401).end();

async function assertSecondRequestLimited(t, app, pathname, options) {
  const server = await new Promise((resolve) => {
    const value = app.listen(0, "127.0.0.1", () => resolve(value));
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}${pathname}`;
  assert.notEqual((await fetch(url, options)).status, 429);
  const limited = await fetch(url, options);
  assert.equal(limited.status, 429);
  assert.ok(Number(limited.headers.get("retry-after")) > 0);
  return { url };
}

function withEnv(t, name, value) {
  const previous = process.env[name];
  process.env[name] = value;
  t.after(() => {
    if (previous === undefined) delete process.env[name];
    else process.env[name] = previous;
  });
}

test("auth routes carry their own rate limit with Retry-After", async (t) => {
  withEnv(t, "AUTH_RATE_LIMIT_MAX", "1");
  const app = express();
  registerAuthRoutes(app, { authenticate: deny, requirePermission: () => deny });
  await assertSecondRequestLimited(t, app, "/auth/logout", { method: "POST" });
});

test("an exhausted login budget does not block logout on the same IP", async (t) => {
  withEnv(t, "AUTH_RATE_LIMIT_MAX", "1");
  const app = express();
  app.use(express.json());
  registerAuthRoutes(app, { authenticate: deny, requirePermission: () => deny,
    getExpectedOrigin: () => "http://127.0.0.1",
    getAuditActor: () => ({}), getRequestIp: (req) => req.ip, auditLog: () => {} });
  // 2FA login with no challenge is rejected early and still spends the login budget.
  const { url } = await assertSecondRequestLimited(t, app, "/auth/login/2fa", { method: "POST" });
  assert.equal((await fetch(new URL("/auth/logout", url), { method: "POST" })).status, 401);
});

test("requests rejected on an IP do not spend the budget of another session on that IP", async (t) => {
  withEnv(t, "AUTH_RATE_LIMIT_MAX", "1");
  const app = express();
  registerAuthRoutes(app, { authenticate: deny, requirePermission: () => deny });
  for (const [method, pathname] of [["GET", "/auth/me"], ["POST", "/auth/logout"]]) {
    const { url } = await assertSecondRequestLimited(t, app, pathname, { method, headers: { authorization: "Bearer junk" } });
    for (const headers of [{ cookie: "rootark_session=valid" }, { authorization: "Bearer other" }]) {
      assert.equal((await fetch(url, { method, headers })).status, 401, `${pathname} ${Object.keys(headers)}`);
      assert.equal((await fetch(url, { method, headers })).status, 429, "each session keeps a limit of its own");
    }
  }
});

test("sync routes carry their own rate limit with Retry-After", async (t) => {
  withEnv(t, "API_RATE_LIMIT_MAX", "1");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-sync-limit-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const app = express();
  const { ready } = registerSyncRoutes({ app, authenticate: deny, requirePermission: () => deny,
    storagePath: path.join(directory, "objects.json") });
  await ready;
  await assertSecondRequestLimited(t, app, "/sync/v1/objects");
});

test("behind the global limiter, sync has no second window that outlives the global one", async (t) => {
  withEnv(t, "API_RATE_LIMIT_MAX", "2");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-sync-window-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const app = express();
  const globalLimit = rateLimit({ windowMs: 60_000, limit: 2 });
  app.use(globalLimit);
  const { ready } = registerSyncRoutes({ app, authenticate: deny, requirePermission: () => deny,
    storagePath: path.join(directory, "objects.json") });
  await ready;
  const server = await new Promise((resolve) => {
    const value = app.listen(0, "127.0.0.1", () => resolve(value));
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const status = async () => (await fetch(`http://127.0.0.1:${server.address().port}/sync/v1/objects`)).status;
  assert.deepEqual([await status(), await status()], [401, 401]);
  // The global window rolls over while a window opened by the first sync call would still be running.
  globalLimit.resetKey("127.0.0.1");
  assert.deepEqual([await status(), await status(), await status()], [401, 401, 429]);
});

test("an invalid AUTH_RATE_LIMIT_MAX fails startup instead of being guessed", (t) => {
  for (const value of ["0", "-1", "1.5", "abc", ""]) {
    withEnv(t, "AUTH_RATE_LIMIT_MAX", value);
    assert.throws(() => registerAuthRoutes(express(), { authenticate: deny, requirePermission: () => deny }),
      /AUTH_RATE_LIMIT_MAX/, `value ${JSON.stringify(value)}`);
  }
});

test("server.js mounts the global API limiter itself, before the restore gate", () => {
  const source = fs.readFileSync(path.join(__dirname, "..", "server.js"), "utf8");
  assert.match(source, /app\.use\(apiRequestRateLimit\);\r?\napp\.use\(restoreRequestGate\.middleware\);/);
});
