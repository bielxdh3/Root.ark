const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");
const SqliteSlidingWindowStore = require("../src/middlewares/sqliteSlidingWindowStore");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const FIXTURE_BASE = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();

function javascriptStringLiteral(value) {
  return JSON.stringify(value).replace(/[<>/\u2028\u2029]/g, (character) =>
    `\\u${character.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function assertOnlyHeaderSharePrefix(source) {
  const shareMountDeclarations = [...source.matchAll(/app\.use\(\s*["']\/share["']\s*,/g)];
  assert.equal(shareMountDeclarations.length, 1,
    "a second share prefix mount must fail even when formatted differently");
  const shareMounts = [...source.matchAll(/app\.use\("\/share",\s*([\s\S]*?\n\}\);)/g)];
  assert.equal(shareMounts.length, 1,
    "exactly one header-only share prefix middleware is permitted");
  const actual = shareMounts[0][1].replace(/\/\/[^\n]*/g, "").replace(/\s+/g, "");
  assert.equal(actual, '(req,res,next)=>{'
    + 'res.setHeader("Cache-Control","no-store");'
    + 'res.setHeader("Pragma","no-cache");'
    + 'res.setHeader("Referrer-Policy","no-referrer");'
    + 'res.setHeader("X-Robots-Tag","noindex,nofollow,noarchive");'
    + 'next();});',
  "share prefix mount must never apply a rate limiter or other request middleware");
}

test("rate limits are passed directly to each protected route handler", () => {
  const source = fs.readFileSync(SERVER, "utf8");
  const routeMiddleware = [
    ["/versions", [
      'app.get("/versions/:filename", versionsRateLimit,',
      'app.post("/versions/:filename/initialize", versionsRateLimit,',
      'app.delete("/versions/:filename/v/:version", versionsRateLimit,',
    ]],
    ["/share", [
      'app.post("/share", shareRateLimit,',
      'app.get("/share/manage", shareRateLimit, authenticate, requirePermission("listFiles"),',
      'app.delete("/share/manage/:id", shareRateLimit, authenticate, requirePermission("listFiles"),',
      'app.get("/share/:token", shareRateLimit,',
      'app.post("/share/:token/password", shareRateLimit,',
      'app.post("/share/:token/view", shareRateLimit,',
      'app.get("/share/:token/download", shareRateLimit,',
      'app.post("/share/:token/download", shareRateLimit,',
      'app.get("/share/:token/preview", shareRateLimit,',
      'app.get("/share/:token/qr", shareRateLimit,',
      'app.get("/share/:token/file", shareRateLimit,',
    ]],
    ["/pending/repair", ['app.post("/pending/repair", pendingRepairRateLimit,']],
    ["/approve", [
      'app.get("/approve/:name", approveRateLimit,',
      'app.post("/approve/:name", approveRateLimit,',
    ]],
    ["/reject", [
      'app.get("/reject/:name", rejectRateLimit,',
      'app.post("/reject/:name", rejectRateLimit,',
    ]],
    ["/delete", [
      'app.get("/delete/:name", deleteRateLimit,',
      'app.post("/delete/:name", deleteRateLimit,',
    ]],
    ["/file-access", [
      'app.get("/file-access", fileAccessRateLimit,',
      'app.put("/file-access", fileAccessRateLimit,',
    ]],
    ["/encrypted-download", ['app.post("/encrypted-download/:filename", encryptedDownloadRateLimit,']],
    ["/file-temporary", ['app.put("/file-temporary", fileTemporaryRateLimit,']],
    ["/list", ['app.get("/list", fileListRateLimit, authenticate, requirePermission("listFiles"),']],
    ["/files/search", ['app.get("/files/search", fileSearchRateLimit, authenticate, requirePermission("listFiles"),']],
    ["/open-file", ['app.get("/open-file/:token/:name", openFileRedemptionRateLimit,']],
  ];
  for (const [mountPath, handlers] of routeMiddleware) {
    if (mountPath === "/share") {
      // A /share prefix middleware is allowed ONLY for constant response
      // security headers. A prefix rate limiter would collapse the separate
      // route counters; every sensitive endpoint must retain its own handler.
      assertOnlyHeaderSharePrefix(source);
      for (const forbidden of [
        'app.use("/share", shareRateLimit);',
        "app.use('/share', shareRateLimit);",
        "app.use( '/share', shareRateLimit);",
      ]) {
        assert.throws(() => assertOnlyHeaderSharePrefix(`${source}\n${forbidden}`),
          /a second share prefix mount/,
          `a hidden prefix limiter must not pass the source-level oracle: ${forbidden}`);
      }
    } else {
      assert.equal(source.includes(`app.use("${mountPath}",`), false,
        `${mountPath} must not use a prefix mount`);
    }
    for (const handler of handlers) assert.ok(source.includes(handler), `missing direct middleware on ${handler}`);
  }

  const backupRoutes = fs.readFileSync(path.join(ROOT, "src", "routes", "backups.js"), "utf8");
  assert.ok(source.includes("const backupRestoreRateLimit = createRouteRateLimit();"),
    "whole restore must have its own route request budget");
  assert.ok(source.includes("restoreRequestBudget: backupRestoreRateLimit,"),
    "the server must pass the configured restore budget to the backup routes");
  assert.ok(backupRoutes.includes('app.post("/backups/:id/restore", ...access, restoreRequestBudget,'),
    "the restore-specific budget must stay behind the existing route authorization gates");
});

test("independent SQLite rate-limit stores share a bucket through one local database", (t) => {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-shared-rate-limit-store-"));
  const databasePath = path.join(sandbox, "rate-limit.sqlite");
  const first = new SqliteSlidingWindowStore(databasePath, 60_000, 1);
  const second = new SqliteSlidingWindowStore(databasePath, 60_000, 1);
  t.after(() => {
    first.shutdown();
    second.shutdown();
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  assert.equal(first.increment("share-open:127.0.0.1").totalHits, 1);
  assert.equal(second.increment("share-open:127.0.0.1").totalHits, 2,
    "a second server store sees the first store's request count");
  assert.equal(second.increment("share-view:127.0.0.1").totalHits, 1,
    "a different share operation uses an independent counter");
});

function request(port, requestPath, method = "GET", headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let body = "";
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, body, headers: res.headers }));
    });
    req.setTimeout(10_000, () => req.destroy(new Error("request timed out")));
    req.once("error", reject);
    req.end(body);
  });
}

function serverBootstrap() {
  return `
const http = require("node:http");
const originalListen = http.Server.prototype.listen;
let readinessSent = false;
http.Server.prototype.listen = function (...args) {
  const callbackIndex = args.findIndex((arg) => typeof arg === "function");
  if (callbackIndex >= 0) {
    const callback = args[callbackIndex];
    args[callbackIndex] = function (...callbackArgs) {
      if (!readinessSent && process.send) {
        const address = this.address();
        if (address && typeof address === "object") {
          readinessSent = true;
          process.send({ type: "rootark-test-server-ready", port: address.port,
            limits: { headersTimeout: this.headersTimeout, maxConnections: this.maxConnections } });
        }
      }
      return callback.apply(this, callbackArgs);
    };
  }
  return originalListen.apply(this, args);
};
require(${javascriptStringLiteral(SERVER)});
`;
}

async function waitForServer(child, { details = false } = {}) {
  let startupError = "";
  const safeHttpErrorCodes = [];
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    startupError += chunk;
    for (const line of chunk.split(/\r?\n/)) {
      const match = /^\[http\] request failed \(([A-Z0-9_]{1,64})\)$/.exec(line.trim());
      if (match) {
        safeHttpErrorCodes.push(match[1]);
        if (safeHttpErrorCodes.length > 8) safeHttpErrorCodes.shift();
      }
    }
  });
  const ready = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error("server readiness timed out")), 10_000);
    const cleanup = () => {
      clearTimeout(timer);
      child.off("message", onMessage);
      child.off("error", onError);
      child.off("exit", onExit);
    };
    const finish = (error, readyPort) => {
      cleanup();
      error ? reject(error) : resolve(readyPort);
    };
    const onMessage = (message) => {
      if (message?.type !== "rootark-test-server-ready" || !Number.isInteger(message.port) || message.port < 1) {
        return finish(new Error("server sent invalid readiness message"));
      }
      finish(null, details ? { ...message, safeHttpErrorCodes } : message.port);
    };
    const onError = (error) => finish(error);
    const onExit = (code, signal) => finish(new Error(`server exited before readiness (code=${code}, signal=${signal}): ${startupError.slice(-2_000)}`));
    child.on("message", onMessage);
    child.once("error", onError);
    child.once("exit", onExit);
    if (child.exitCode !== null || child.signalCode !== null) onExit(child.exitCode, child.signalCode);
  });
  const port = typeof ready === "number" ? ready : ready.port;
  const response = await request(port, "/login.html");
  if (response.status !== 200 || !response.body.includes('aria-labelledby="login-title"')) {
    throw new Error(`server readiness probe failed (status=${response.status})`);
  }
  return ready;
}

async function startApiBoundaryServer(t, overrides = {}) {
  const sandbox = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-api-boundary-"));
  fs.mkdirSync(path.join(sandbox, "data"), { recursive: true });
  fs.mkdirSync(path.join(sandbox, "uploads"), { recursive: true });
  fs.cpSync(path.join(ROOT, "public"), path.join(sandbox, "public"), { recursive: true });
  const preloadPath = overrides.preloadSource ? path.join(sandbox, "test-preload.js") : null;
  if (preloadPath) fs.writeFileSync(preloadPath, overrides.preloadSource);
  const child = spawn(process.execPath, [
    ...(preloadPath ? ["--require", preloadPath] : []), "-e", serverBootstrap(),
  ], {
    cwd: sandbox,
    env: {
      ...process.env,
      PORT: "0",
      DB_ENABLED: "false",
      CLOUD_STORAGE_PROVIDER: "local",
      NODE_ENV: "test",
      ROOTARK_DEV_BOOTSTRAP_DEFAULTS: "true",
      TOTP_POLICY: "optional",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      ROUTE_RATE_LIMIT_MAX: "1000",
      ROUTE_RATE_LIMIT_WINDOW_MS: "60000",
      API_RATE_LIMIT_MAX: "1000",
      TRUSTED_PROXIES: "",
      ...overrides.env,
    },
    stdio: ["ignore", "ignore", "pipe", "ipc"],
    windowsHide: true,
  });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 10_000);
        child.once("exit", () => { clearTimeout(timer); resolve(); });
        child.kill();
      });
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
  });
  const ready = await waitForServer(child, { details: true });
  return { sandbox, child, port: ready.port, serverDetails: ready };
}

test("dynamic request limit is shared across API routes while static assets remain available", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t, { env: { API_RATE_LIMIT_MAX: "2" } });
  assert.equal((await request(port, "/login.html")).status, 200, "static login assets are outside the API quota");
  const first = await request(port, "/file-access");
  const second = await request(port, "/not-a-route");
  const third = await request(port, "/list");
  assert.deepEqual([first.status, second.status, third.status], [401, 404, 429]);
  assert.equal(third.headers["ratelimit-limit"], "2");
});

test("public-share requests reach the handler through the rate-limit key generator", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t, { env: { ROUTE_RATE_LIMIT_MAX: "2" } });
  const responses = await Promise.all([1, 2, 3].map((index) => request(port, "/share/not-a-real-token", "GET", {
    "x-forwarded-for": `203.0.113.${index}`,
  })));

  assert.deepEqual(responses.map((response) => response.status).sort((a, b) => a - b), [404, 404, 429]);
  const limitedResponse = responses.find((response) => response.status === 429);
  assert.equal(limitedResponse.headers["ratelimit-limit"], "2");
});

test("route rate limits enforce separate budgets despite direct-origin X-Forwarded-For spoofing", { timeout: 30_000 }, async (t) => {
  const sandbox = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-route-rate-limit-"));
  fs.mkdirSync(path.join(sandbox, "data"), { recursive: true });
  fs.mkdirSync(path.join(sandbox, "uploads"), { recursive: true });
  fs.writeFileSync(path.join(sandbox, "uploads", "open-file-limit.txt"), "valid open-file token fixture");
  fs.cpSync(path.join(ROOT, "public"), path.join(sandbox, "public"), { recursive: true });

  const child = spawn(process.execPath, ["-e", serverBootstrap()], {
    cwd: sandbox,
    env: {
      ...process.env,
      PORT: "0",
      DB_ENABLED: "false",
      CLOUD_STORAGE_PROVIDER: "local",
      NODE_ENV: "test",
      ROOTARK_DEV_BOOTSTRAP_DEFAULTS: "true",
      TOTP_POLICY: "optional",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      ROUTE_RATE_LIMIT_MAX: "2",
      ROUTE_RATE_LIMIT_WINDOW_MS: "60000",
      TRUSTED_PROXIES: "",
    },
    stdio: ["ignore", "ignore", "pipe", "ipc"],
    windowsHide: true,
  });

  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 10_000);
        child.once("exit", () => { clearTimeout(timer); resolve(); });
        child.kill();
      });
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  const ready = await waitForServer(child, { details: true });
  const port = ready.port;

  const loginBody = JSON.stringify({ username: "admin", password: "admin123" });
  const login = await request(port, "/auth/login", "POST", {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(loginBody)),
  }, loginBody);
  assert.equal(login.status, 200, login.body);
  const sessionCookie = login.headers["set-cookie"].find((value) => value.startsWith("rootark_session=")).split(";", 1)[0];
  const csrf = login.headers["set-cookie"].find((value) => value.startsWith("rootark_csrf=")).split(";", 1)[0].split("=", 2)[1];
  const tokenBody = JSON.stringify({ name: "open-file-limit.txt" });
  const issued = await request(port, "/file-open-token", "POST", {
    cookie: `${sessionCookie}; rootark_csrf=${csrf}`,
    origin: `http://127.0.0.1:${port}`,
    "x-csrf-token": csrf,
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(tokenBody)),
  }, tokenBody);
  assert.equal(issued.status, 200, issued.body);
  const openUrl = JSON.parse(issued.body).url;
  const firstRedemption = await request(port, openUrl, "GET", { "x-forwarded-for": "198.51.100.1", cookie: sessionCookie });
  assert.equal(firstRedemption.status, 200, firstRedemption.body);
  const browserSessionCookie = firstRedemption.headers["set-cookie"]
    .find((value) => value.startsWith("rootark_open_file=")).split(";", 1)[0];
  const redemptions = [firstRedemption];
  for (const index of [2, 3]) {
    redemptions.push(await request(port, openUrl, "GET", {
      "x-forwarded-for": `198.51.100.${index}`,
      cookie: `${sessionCookie}; ${browserSessionCookie}`,
    }));
  }
  assert.deepEqual(redemptions.map((response) => response.status).sort((a, b) => a - b), [200, 200, 429]);
  assert.equal(redemptions.find((response) => response.status === 200).body, "valid open-file token fixture");
  const limitedRedemption = redemptions.find((response) => response.status === 429);
  assert.equal(limitedRedemption.headers["ratelimit-limit"], "2");
  assert.match(limitedRedemption.body, /Muitas solicitações/);

  const repairResponses = await Promise.all([1, 2, 3].map((index) => request(port, "/pending/repair", "POST", {
    "x-forwarded-for": `198.51.100.${index}`,
  })));
  assert.deepEqual(repairResponses.map((response) => response.status).sort((a, b) => a - b), [401, 401, 429]);
  const limitedRepair = repairResponses.find((response) => response.status === 429);
  assert.equal(limitedRepair.headers["ratelimit-limit"], "2");
  assert.equal(limitedRepair.headers["ratelimit-remaining"], "0");
  assert.match(limitedRepair.body, /Muitas solicitações/);

  const shareResponses = await Promise.all([1, 2, 3].map((index) => request(port, "/share/not-a-real-token", "GET", {
    "x-forwarded-for": `203.0.113.${index}`,
  })));
  assert.deepEqual(shareResponses.map((response) => response.status).sort((a, b) => a - b), [404, 404, 429],
    `safe child HTTP error codes: ${ready.safeHttpErrorCodes.join(",") || "none"}`);
  const limitedShare = shareResponses.find((response) => response.status === 429);
  assert.equal(limitedShare.headers["ratelimit-limit"], "2");
  assert.match(limitedShare.body, /Muitas solicitações/);

  const encryptedDownloadResponses = await Promise.all([1, 2, 3].map(() => request(
    port, "/encrypted-download/rate-limit.txt", "POST", { "content-type": "application/json" }, "{}",
  )));
  assert.deepEqual(encryptedDownloadResponses.map((response) => response.status).sort((a, b) => a - b), [401, 401, 429]);
  const limitedEncryptedDownload = encryptedDownloadResponses.find((response) => response.status === 429);
  assert.equal(limitedEncryptedDownload.headers["ratelimit-limit"], "2");
});

test("open-file redemption rate limits by the client IP behind configured proxy hops", { timeout: 30_000 }, async (t) => {
  const sandbox = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-open-file-proxy-limit-"));
  fs.mkdirSync(path.join(sandbox, "data"), { recursive: true });
  fs.mkdirSync(path.join(sandbox, "uploads"), { recursive: true });
  fs.writeFileSync(path.join(sandbox, "uploads", "proxy-open-file.txt"), "trusted proxy token fixture");
  fs.cpSync(path.join(ROOT, "public"), path.join(sandbox, "public"), { recursive: true });

  const child = spawn(process.execPath, ["-e", serverBootstrap()], {
    cwd: sandbox,
    env: {
      ...process.env,
      PORT: "0",
      DB_ENABLED: "false",
      CLOUD_STORAGE_PROVIDER: "local",
      NODE_ENV: "test",
      ROOTARK_DEV_BOOTSTRAP_DEFAULTS: "true",
      TOTP_POLICY: "optional",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      ROUTE_RATE_LIMIT_MAX: "2",
      ROUTE_RATE_LIMIT_WINDOW_MS: "60000",
      TRUSTED_PROXIES: "127.0.0.1/32,10.0.0.0/8",
    },
    stdio: ["ignore", "ignore", "pipe", "ipc"],
    windowsHide: true,
  });

  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 10_000);
        child.once("exit", () => { clearTimeout(timer); resolve(); });
        child.kill();
      });
    }
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  const port = await waitForServer(child);
  const loginBody = JSON.stringify({ username: "admin", password: "admin123" });
  const login = await request(port, "/auth/login", "POST", {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(loginBody)),
  }, loginBody);
  assert.equal(login.status, 200, login.body);
  const sessionCookie = login.headers["set-cookie"].find((value) => value.startsWith("rootark_session=")).split(";", 1)[0];
  const csrf = login.headers["set-cookie"].find((value) => value.startsWith("rootark_csrf=")).split(";", 1)[0].split("=", 2)[1];
  const tokenBody = JSON.stringify({ name: "proxy-open-file.txt" });
  const issued = await request(port, "/file-open-token", "POST", {
    cookie: `${sessionCookie}; rootark_csrf=${csrf}`,
    origin: `http://127.0.0.1:${port}`,
    "x-csrf-token": csrf,
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(tokenBody)),
  }, tokenBody);
  assert.equal(issued.status, 200, issued.body);
  const openUrl = JSON.parse(issued.body).url;
  const proxyChain = { "x-forwarded-for": "198.51.100.20, 10.0.0.7" };
  const firstRedemption = await request(port, openUrl, "GET", { ...proxyChain, cookie: sessionCookie });
  assert.equal(firstRedemption.status, 200, firstRedemption.body);
  const browserSessionCookie = firstRedemption.headers["set-cookie"]
    .find((value) => value.startsWith("rootark_open_file=")).split(";", 1)[0];
  const redemptions = [
    firstRedemption,
    await request(port, openUrl, "GET", { ...proxyChain, cookie: `${sessionCookie}; ${browserSessionCookie}` }),
    await request(port, openUrl, "GET", { ...proxyChain, cookie: `${sessionCookie}; ${browserSessionCookie}` }),
  ];
  assert.deepEqual(redemptions.map((response) => response.status).sort((a, b) => a - b), [200, 200, 429]);
  const limitedRedemption = redemptions.find((response) => response.status === 429);
  assert.equal(limitedRedemption.headers["ratelimit-limit"], "2");
  const otherClient = await request(port, openUrl, "GET", {
    "x-forwarded-for": "198.51.100.21, 10.0.0.7",
    cookie: `${sessionCookie}; ${browserSessionCookie}`,
  });
  assert.equal(otherClient.status, 200, otherClient.body);
});

test("cloud-backed list, search, and WebDAV PROPFIND stop before another provider listing at their limits", { timeout: 30_000 }, async (t) => {
  const sandbox = fs.mkdtempSync(path.join(FIXTURE_BASE, "rootark-cloud-list-rate-limit-"));
  const provider = http.createServer();
  let providerListings = 0;
  provider.on("request", (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (req.method === "GET" && url.searchParams.get("list-type") === "2") {
      providerListings += 1;
      res.writeHead(200, { "content-type": "application/xml" }).end(
        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Name>rootark-test</Name><Prefix>rootark/uploads/root/</Prefix><KeyCount>0</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"
      );
      return;
    }
    res.writeHead(404, { "content-type": "application/xml" }).end("<Error><Code>NoSuchKey</Code></Error>");
  });
  await new Promise((resolve) => provider.listen(0, "127.0.0.1", resolve));
  const providerPort = provider.address().port;
  fs.mkdirSync(path.join(sandbox, "data"), { recursive: true });
  fs.mkdirSync(path.join(sandbox, "uploads"), { recursive: true });
  fs.writeFileSync(path.join(sandbox, "data", "folders.json"), JSON.stringify([
    { id: "root", name: "Arquivos atuais", createdBy: "sistema", allowedUsers: [], isRoot: true },
    { id: "secondary", name: "Pasta secundaria", createdBy: "admin", allowedUsers: [], isRoot: false },
  ]));
  fs.cpSync(path.join(ROOT, "public"), path.join(sandbox, "public"), { recursive: true });

  const child = spawn(process.execPath, ["-e", serverBootstrap()], {
    cwd: sandbox,
    env: {
      ...process.env,
      PORT: "0",
      DB_ENABLED: "false",
      CLOUD_STORAGE_PROVIDER: "s3",
      CLOUD_STORAGE_PREFIX: "rootark",
      AWS_S3_BUCKET: "rootark-test",
      AWS_REGION: "us-east-1",
      AWS_ENDPOINT_URL: `http://127.0.0.1:${providerPort}`,
      AWS_S3_PRINCIPAL_ID: "fixture-account",
      AWS_FORCE_PATH_STYLE: "true",
      AWS_ACCESS_KEY_ID: "fixture-access-key",
      AWS_SECRET_ACCESS_KEY: "fixture-secret-key",
      TRUSTED_PROXIES: "",
      NODE_ENV: "test",
      ROOTARK_DEV_BOOTSTRAP_DEFAULTS: "true",
      JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
      WEBDAV_ENABLED: "true",
      ROUTE_RATE_LIMIT_MAX: "2",
      ROUTE_RATE_LIMIT_WINDOW_MS: "60000",
    },
    stdio: ["ignore", "ignore", "pipe", "ipc"],
    windowsHide: true,
  });

  t.after(async () => {
    if (child.exitCode === null) {
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 10_000);
        child.once("exit", () => { clearTimeout(timer); resolve(); });
        child.kill();
      });
    }
    await new Promise((resolve) => provider.close(resolve));
    fs.rmSync(sandbox, { recursive: true, force: true });
  });

  const port = await waitForServer(child);
  const body = JSON.stringify({ username: "admin", password: "admin123" });
  const login = await request(port, "/auth/login", "POST", {
    "content-type": "application/json",
    "content-length": String(Buffer.byteLength(body)),
  }, body);
  assert.equal(login.status, 200, login.body);
  const cookie = login.headers["set-cookie"].map((value) => value.split(";", 1)[0]).join("; ");
  const basic = `Basic ${Buffer.from("admin:admin123").toString("base64")}`;

  for (const [name, send, successStatus] of [
    ["/list", (index) => request(port, "/list", "GET", { cookie, "x-forwarded-for": `198.51.100.${index}` }), 200],
    ["/files/search", (index) => request(port, "/files/search?folderId=all", "GET", { cookie, "x-forwarded-for": `198.51.100.${index}` }), 200],
    ["WebDAV PROPFIND", () => request(port, "/dav", "PROPFIND", { authorization: basic, depth: "1" }), 207],
  ]) {
    await t.test(`${name} rejects unauthorized work and limits provider enumeration`, async () => {
      const listingsBeforeAllowedRequests = providerListings;
      if (name !== "WebDAV PROPFIND") {
        const unauthenticated = await request(port, name === "/files/search" ? "/files/search?folderId=all" : "/list", "GET", {
          "x-forwarded-for": "198.51.100.99",
        });
        assert.equal(unauthenticated.status, 401, `${name} must still authenticate before doing provider work`);
        assert.equal(providerListings, listingsBeforeAllowedRequests, `${name} unauthenticated request must not enumerate the provider`);
      }
      const first = await send(1);
      assert.equal(first.status, successStatus, `${name} first request: ${first.body}`);
      const second = name === "WebDAV PROPFIND" ? await send(2) : null;
      if (second) assert.equal(second.status, successStatus, `${name} second request: ${second.body}`);
      assert.equal(providerListings - listingsBeforeAllowedRequests, name === "/files/search" ? 2 : name === "WebDAV PROPFIND" ? 2 : 1,
        `${name} accepted request must reach the disposable provider`);
      const listingsBeforeRejectedRequest = providerListings;
      const rejected = await send(name === "WebDAV PROPFIND" ? 3 : 2);
      assert.equal(rejected.status, 429, `${name} must be rate limited before provider listing`);
      assert.equal(providerListings, listingsBeforeRejectedRequest, `${name} must not enumerate the provider after 429`);
      assert.equal(rejected.headers["ratelimit-limit"], "2");
    });
  }
});

test("issue 392: readiness requests use the dynamic request budget", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t, { env: { API_RATE_LIMIT_MAX: "1" } });
  const first = await request(port, "/health");
  const second = await request(port, "/health");
  assert.equal(first.status, 200, first.body);
  assert.equal(second.status, 429, second.body);
  assert.equal(second.headers["ratelimit-limit"], "1");
});

test("issue 392: rate-limited requests stop before restore coordination", { timeout: 30_000 }, async (t) => {
  const blockPath = path.join(process.cwd(), "restore.fixture.blocked");
  const preloadSource = [
    `const fs = require("node:fs");`,
    `const path = require("node:path");`,
    `const restoreService = require(${javascriptStringLiteral(path.join(ROOT, "services", "restoreService.js"))});`,
    `restoreService.isWholeRestoreBlocked = () => fs.existsSync(path.join(process.cwd(), ${javascriptStringLiteral(path.basename(blockPath))}));`,
  ].join("\n");
  const { sandbox, port } = await startApiBoundaryServer(t, {
    env: { API_RATE_LIMIT_MAX: "1" },
    preloadSource,
  });
  const first = await request(port, "/not-a-route");
  assert.equal(first.status, 404);
  fs.writeFileSync(path.join(sandbox, "restore.fixture.blocked"), "fixture");
  const second = await request(port, "/not-a-route");
  assert.equal(second.status, 429, second.body);
});

test("issue 392: unknown routes and parser failures use bounded JSON errors", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t);
  const missing = await request(port, "/not-a-route");
  assert.equal(missing.status, 404);
  assert.match(missing.headers["content-type"], /application\/json/i);
  assert.deepEqual(JSON.parse(missing.body), { error: "Not found" });

  const malformed = await request(port, "/auth/login", "POST", {
    "content-type": "application/json",
    "content-length": "1",
  }, "{");
  assert.equal(malformed.status, 400);
  assert.match(malformed.headers["content-type"], /application\/json/i);
  assert.deepEqual(JSON.parse(malformed.body), { error: "Invalid request" });
  assert.doesNotMatch(malformed.body, /SyntaxError|Unexpected|server\.js|stack/i);
});

test("issue 392: chunk request budgets distinguish clients behind a trusted proxy", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t, {
    env: {
      TRUSTED_PROXIES: "127.0.0.1/32",
      UPLOAD_CHUNK_IP_RATE_LIMIT_MAX: "1",
    },
  });
  const first = await request(port, "/upload-chunk?folderId=root", "POST", {
    "x-forwarded-for": "198.51.100.41",
  });
  const second = await request(port, "/upload-chunk?folderId=root", "POST", {
    "x-forwarded-for": "198.51.100.42",
  });
  assert.deepEqual([first.status, second.status], [401, 401]);
});

test("issue 392: server connection and header limits are finite", { timeout: 30_000 }, async (t) => {
  const { serverDetails } = await startApiBoundaryServer(t);
  assert.deepEqual(serverDetails.limits, { headersTimeout: 15_000, maxConnections: 1000 });
});

test("issue 392: API request limits reject values above the supported ceiling", { timeout: 30_000 }, async (t) => {
  await assert.rejects(
    () => startApiBoundaryServer(t, { env: { API_RATE_LIMIT_MAX: "10001" } }),
    /API_RATE_LIMIT_MAX/,
  );
});

test("user administration and quarantine routes are throttled before they authenticate", { timeout: 30_000 }, async (t) => {
  const { port } = await startApiBoundaryServer(t, { env: { ROUTE_RATE_LIMIT_MAX: "2" } });
  const statuses = async (calls) => {
    const result = [];
    for (const [method, route] of calls) result.push((await request(port, route, method)).status);
    return result;
  };

  assert.deepEqual(await statuses([["GET", "/users"], ["GET", "/users"], ["GET", "/users"]]), [401, 401, 429]);
  assert.deepEqual(await statuses([["POST", "/users"], ["PUT", "/users/someone"], ["DELETE", "/users/someone"]]), [401, 401, 429]);
  assert.deepEqual(await statuses([["GET", "/quarantine"], ["GET", "/quarantine"], ["GET", "/quarantine"]]), [401, 401, 429]);
  assert.deepEqual(await statuses([["DELETE", "/quarantine/x"], ["DELETE", "/quarantine/x"], ["DELETE", "/quarantine/x"]]), [401, 401, 429]);
});
