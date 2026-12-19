const assert = require("node:assert/strict");
const http = require("node:http");
const test = require("node:test");
const express = require("express");
const {
  createHttpErrorHandler,
  createHttpNotFoundHandler,
  respondWithSafeError,
} = require("../src/services/httpErrorResponse");

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve(server.address().port);
    });
  });
}

function close(server) {
  return new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
}

function get(port, pathName) {
  return new Promise((resolve, reject) => {
    http.get({ hostname: "127.0.0.1", port, path: pathName }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    }).once("error", reject);
  });
}

test("issue 392 F045 returns generic JSON for unhandled and missing API routes", async (t) => {
  const logged = [];
  const logger = (message) => logged.push(message);
  const app = express();
  app.get("/failure", (_req, _res, next) => next(Object.assign(new Error("C:\\private\\data\\secret.sqlite"), { code: "EIO" })));
  app.use(createHttpNotFoundHandler());
  app.use(createHttpErrorHandler({ logger }));
  const server = http.createServer(app);
  const port = await listen(server);
  t.after(() => close(server));

  const missing = await get(port, "/missing");
  assert.equal(missing.status, 404);
  assert.deepEqual(JSON.parse(missing.body), { error: "Recurso nao encontrado." });

  const failed = await get(port, "/failure");
  assert.equal(failed.status, 500);
  assert.deepEqual(JSON.parse(failed.body), { error: "Erro interno." });
  assert.equal(failed.body.includes("secret.sqlite"), false);
  assert.deepEqual(logged, ["[request] failed (EIO)"]);
});

test("issue 392 F045 safe route errors preserve status without exposing raw messages", () => {
  const response = {
    statusCode: null,
    body: null,
    status(status) { this.statusCode = status; return this; },
    json(body) { this.body = body; return this; },
  };
  const logged = [];
  respondWithSafeError(response, Object.assign(new Error("C:\\private\\data\\secret.sqlite"), { code: "EIO" }), {
    status: 400,
    message: "Upload nao concluido",
    operation: "upload",
    logger: (entry) => logged.push(entry),
  });
  assert.equal(response.statusCode, 400);
  assert.deepEqual(response.body, { error: "Upload nao concluido" });
  assert.deepEqual(logged, ["[upload] failed (EIO)"]);
});
