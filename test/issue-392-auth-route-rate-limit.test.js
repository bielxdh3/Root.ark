"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const express = require("express");
const registerAuthRoutes = require("../src/routes/auth");

test("every auth route is throttled before it authenticates", async (t) => {
  let authenticated = 0;
  const app = express();
  const priorAuthLimit = process.env.AUTH_RATE_LIMIT_MAX;
  process.env.AUTH_RATE_LIMIT_MAX = "1000";
  try {
    registerAuthRoutes(app, {
      authenticate: (_req, res) => { authenticated += 1; res.status(401).end(); },
      requirePermission: () => (_req, _res, next) => next(),
      getExpectedOrigin: () => "http://rootark.invalid",
      getAuditActor: () => ({}),
      auditLog() {},
    });
  } finally {
    if (priorAuthLimit === undefined) delete process.env.AUTH_RATE_LIMIT_MAX;
    else process.env.AUTH_RATE_LIMIT_MAX = priorAuthLimit;
  }
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const call = async (method, path) => {
    // A foreign Origin keeps the two login routes cheap: they answer 403 before doing any work.
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, headers: { origin: "http://other.invalid" } });
    await res.arrayBuffer();
    return res.status;
  };

  for (let index = 0; index < 600; index += 1) assert.equal(await call("POST", "/users/someone/2fa/reset"), 401);

  const routes = app.router.stack.filter((layer) => layer.route).map(({ route }) => route);
  assert.ok(routes.length >= 10);
  for (const route of routes) {
    const method = Object.keys(route.methods)[0].toUpperCase();
    const routePath = route.path.replace(":username", "someone");
    const expectedStatus = routePath === "/auth/logout" ? 401 : 429;
    assert.equal(await call(method, routePath), expectedStatus, `${method} ${route.path}`);
  }

  // Logout has a separate route budget, but still must stop before authentication.
  for (let index = 0; index < 599; index += 1) assert.equal(await call("POST", "/auth/logout"), 401);
  assert.equal(await call("POST", "/auth/logout"), 429);
  assert.equal(authenticated, 1200);
});
