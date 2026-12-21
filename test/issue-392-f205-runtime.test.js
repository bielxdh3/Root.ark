const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const test = require("node:test");
const { brotliCompressSync } = require("node:zlib");
const express = require("express");
const { createHttpErrorHandler } = require("../src/services/httpErrorResponse");
const { createJsonBodyParser } = require("../src/services/jsonBodyParser");

const ROOT = path.resolve(__dirname, "..");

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

function send(port, headers, body) {
  return new Promise((resolve, reject) => {
    const request = http.request({ hostname: "127.0.0.1", port, path: "/json", method: "POST", headers }, (response) => {
      const chunks = [];
      response.on("data", (chunk) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    request.once("error", reject);
    request.end(body);
  });
}

test("issue 392 F205 pins package and CI Node runtimes to patched releases", () => {
  const packageJson = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(fs.readFileSync(path.join(ROOT, ".nvmrc"), "utf8").trim(), "22.23.4");
  assert.equal(packageJson.engines?.node, "^22.23.4 || ^24.22.1 || ^26.12.1");

  const workflows = path.join(ROOT, ".github", "workflows");
  const setupNodeWorkflows = fs.readdirSync(workflows)
    .filter((name) => name.endsWith(".yml") && name !== "issue242-webrtc-focused.yml")
    .map((name) => ({ name, source: fs.readFileSync(path.join(workflows, name), "utf8") }))
    .filter(({ source }) => /uses:\s*actions\/setup-node@/i.test(source));
  assert.ok(setupNodeWorkflows.length > 0, "the repository has Node CI workflows");
  for (const { name, source } of setupNodeWorkflows) {
    assert.match(source, /node-version-file:\s*\.nvmrc/, `${name} must use the repository runtime pin`);
    assert.doesNotMatch(source, /node-version:\s*['"]?22(?:['"]|\s|$)/, `${name} must not float on Node 22`);
  }
});

test("issue 392 F205 rejects compressed JSON while accepting plain JSON", async (t) => {
  const app = express();
  app.post("/json", createJsonBodyParser({ limit: "1kb" }), (req, res) => res.json(req.body));
  app.use(createHttpErrorHandler({ logger: () => {} }));
  const server = http.createServer(app);
  const port = await listen(server);
  t.after(() => close(server));

  const compressedBody = brotliCompressSync(Buffer.from(JSON.stringify({ value: "test" })));
  const compressed = await send(port, {
    "content-type": "application/json",
    "content-encoding": "br",
    "content-length": compressedBody.length,
  }, compressedBody);
  assert.equal(compressed.status, 415);
  assert.deepEqual(JSON.parse(compressed.body), { error: "Solicitacao invalida." });

  const plainBody = Buffer.from(JSON.stringify({ value: "test" }));
  const plain = await send(port, {
    "content-type": "application/json",
    "content-length": plainBody.length,
  }, plainBody);
  assert.equal(plain.status, 200);
  assert.deepEqual(JSON.parse(plain.body), { value: "test" });
});
