const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const express = require("express");
const registerAuthRoutes = require("../src/routes/auth");

function getCurrentUser(server) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      host: "127.0.0.1",
      port: server.address().port,
      path: "/auth/me",
    }, (res) => {
      let body = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve({
        status: res.statusCode,
        headers: res.headers,
        body: JSON.parse(body),
      }));
    });
    req.once("error", reject);
    req.end();
  });
}

test("authenticated /auth/me responses use Cache-Control no-store", async (t) => {
  const app = express();
  const user = { username: "alice", role: "user", permissions: { read: true } };
  registerAuthRoutes(app, {
    authenticate(req, _res, next) {
      req.user = user;
      next();
    },
    normalizeUserPermissions: (authenticatedUser) => authenticatedUser.permissions,
    requirePermission: () => (_req, _res, next) => next(),
  });

  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  t.after(() => new Promise((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));

  const response = await getCurrentUser(server);
  assert.equal(response.status, 200);
  assert.equal(response.headers["cache-control"], "no-store");
  assert.equal(response.body.username, user.username);
  assert.equal(response.body.role, user.role);
  assert.deepEqual(response.body.permissions, user.permissions);
});
