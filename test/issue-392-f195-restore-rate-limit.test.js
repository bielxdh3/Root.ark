const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const express = require("express");
const { rateLimit } = require("express-rate-limit");
const { createRestoreRequestGate } = require("../services/restoreRequestGate");
const { shouldSkipApiRequestRateLimit } = require("../services/apiRequestGuards");

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

function request(port, pathName) {
  return new Promise((resolve, reject) => {
    const request = http.get({ hostname: "127.0.0.1", port, path: pathName }, (response) => {
      response.resume();
      response.on("end", () => resolve(response.statusCode));
    });
    request.once("error", reject);
  });
}

function close(server) {
  return new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

test("issue 392 F195 applies API rate limits before creating restore request leases", async (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-f195-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const publicDirectory = path.join(directory, "public");
  const leaseDirectory = path.join(directory, "leases");
  fs.mkdirSync(publicDirectory);
  fs.writeFileSync(path.join(publicDirectory, "asset.txt"), "static asset");

  const gate = createRestoreRequestGate({ directory: leaseDirectory, isBlocked: () => false });
  let gateCalls = 0;
  const observedGate = {
    middleware(req, res, next) {
      gateCalls += 1;
      return gate.middleware(req, res, next);
    },
  };
  const app = express();
  app.use(express.static(publicDirectory));
  app.use(rateLimit({ windowMs: 60_000, limit: 1, standardHeaders: false, legacyHeaders: false }));
  app.use(observedGate.middleware);
  app.get("/api/test", (_req, res) => res.json({ ok: true }));
  const server = http.createServer(app);
  const port = await listen(server);
  t.after(() => close(server));

  assert.equal(await request(port, "/asset.txt"), 200, "public static assets stay outside the API budget and restore gate");
  assert.equal(gateCalls, 0);
  assert.equal(await request(port, "/api/test"), 200);
  assert.equal(gateCalls, 1);
  assert.equal(await request(port, "/api/test"), 429);
  assert.equal(gateCalls, 1, "a rate-limited request must be rejected before lease I/O");
  assert.deepEqual(fs.existsSync(leaseDirectory) ? fs.readdirSync(leaseDirectory) : [], []);
});

test("issue 392 F195 rate-limits the development protected-file lab route", async (t) => {
  assert.equal(shouldSkipApiRequestRateLimit({ method: "POST", path: "/upload-chunk" }), true);
  assert.equal(shouldSkipApiRequestRateLimit({ method: "POST", path: "/auth/logout" }), true);
  const app = express();
  app.use(rateLimit({
    windowMs: 60_000,
    limit: 1,
    standardHeaders: false,
    legacyHeaders: false,
    skip: shouldSkipApiRequestRateLimit,
  }));
  app.get("/zk1-protected-file-lab.html", (_req, res) => res.send("dev/test fixture"));
  const server = http.createServer(app);
  const port = await listen(server);
  t.after(() => close(server));

  assert.equal(await request(port, "/zk1-protected-file-lab.html"), 200);
  assert.equal(await request(port, "/zk1-protected-file-lab.html"), 429);
});
