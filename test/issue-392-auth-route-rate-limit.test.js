"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const express = require("express");
const registerAuthRoutes = require("../src/routes/auth");

test("every auth route is throttled before it authenticates", async (t) => {
  let authenticated = 0;
  const app = express();
  registerAuthRoutes(app, {
    authenticate: (_req, res) => { authenticated += 1; res.status(401).end(); },
    requirePermission: () => (_req, _res, next) => next(),
    getExpectedOrigin: () => "http://rootark.invalid",
    getAuditActor: () => ({}),
    auditLog() {},
  });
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
    assert.equal(await call(method, route.path.replace(":username", "someone")), 429, `${method} ${route.path}`);
  }
  assert.equal(authenticated, 600);
});
