const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const test = require("node:test");
const { createRedactedOutputTail, describeChildExit } = require("./support/disposable-server-output");

const ROOT = path.resolve(__dirname, "..");
const SERVER = path.join(ROOT, "server.js");
const MIGRATIONS = path.join(ROOT, "db", "migrations");
const SEARCH_INDEX = path.join(ROOT, "repositories", "fileSearchIndexRepository");

function request(port, requestPath, { method = "GET", headers = {}, body = "", timeoutMs = 10_000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, method, headers }, (res) => {
      let responseBody = "";
      res.setEncoding("utf8");
      res.on("data", (chunk) => { responseBody += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, body: responseBody, headers: res.headers }));
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`request timed out: ${method} ${requestPath}`)));
    req.once("error", reject);
    req.end(body);
  });
}

async function waitForServer(child, outputTail) {
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) {
      throw new Error(`disposable search server exited before listening: ${describeChildExit(child, outputTail)}`);
    }
    const match = outputTail.text().match(/Servidor rodando em http:\/\/(?:\[[^\]]+\]|[^:\s]+):(\d+)/);
    if (match) return Number(match[1]);
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error(`disposable search server did not listen: ${describeChildExit(child, outputTail)}`);
}

function stop(child) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve();
  child.kill();
  return new Promise((resolve) => child.once("exit", resolve));
}

test("ordinary search HTTP returns a match, an empty miss, and rejects anonymous requests",
  { timeout: process.platform === "win32" ? 90_000 : 45_000 }, async (t) => {
  const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-63-search-http-"));
  const dataDir = path.join(sandbox, "data");
  const uploadsDir = path.join(sandbox, "uploads");
  const fileName = "ordinary-search-report.txt";
  const protectedName = "protected-confidential-report.txt";
  const databasePath = path.join(dataDir, "rootark.sqlite");
  const adminPassword = crypto.randomBytes(24).toString("base64url");
  const userPassword = crypto.randomBytes(24).toString("base64url");
  let child;
  fs.mkdirSync(dataDir, { recursive: true });
  fs.mkdirSync(uploadsDir, { recursive: true });
  fs.cpSync(path.join(ROOT, "public"), path.join(sandbox, "public"), { recursive: true });
  fs.writeFileSync(path.join(uploadsDir, fileName), "disposable ordinary search fixture\n");
  fs.writeFileSync(path.join(uploadsDir, protectedName), "disposable protected search fixture\n");

  const inheritedEnv = Object.fromEntries(
    ["PATH", "PATHEXT", "SystemRoot", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "NODE_PATH"]
      .flatMap((key) => process.env[key] === undefined ? [] : [[key, process.env[key]]])
  );
  const baseEnv = {
    ...inheritedEnv,
    NODE_ENV: "development",
    DB_ENABLED: "true",
    DATABASE_URL: databasePath,
    DB_READ_FALLBACK_JSON: "false",
    DB_WRITE_LEGACY_JSON: "false",
    DB_AUTO_BACKUP_ON_START: "false",
    CLOUD_STORAGE_PROVIDER: "local",
    ROOTARK_DEV_BOOTSTRAP_DEFAULTS: "true",
    ROOTARK_DEV_BOOTSTRAP_ADMIN_PASSWORD: adminPassword,
    ROOTARK_DEV_BOOTSTRAP_USER_PASSWORD: userPassword,
    TOTP_POLICY: "optional",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    AUDIT_HMAC_KEY: crypto.randomBytes(48).toString("base64url"),
    TRUSTED_PROXIES: "",
  };

  t.after(async () => {
    if (child) await stop(child);
    fs.rmSync(sandbox, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  const seed = [
    `process.chdir(${JSON.stringify(sandbox)});`,
    "process.env.DB_ENABLED = 'true';",
    `process.env.DATABASE_URL = ${JSON.stringify(databasePath)};`,
    `require(${JSON.stringify(MIGRATIONS)}).runMigrations({ backup: false });`,
    `require(${JSON.stringify(path.join(ROOT, "repositories", "encryptedFilesRepository"))}).saveEncryptedFiles({${JSON.stringify(`root/${protectedName}`)}: {encryptionLevel: 'client-key'}});`,
    `require(${JSON.stringify(SEARCH_INDEX)}).upsert('root', ${JSON.stringify(fileName)});`,
    `require(${JSON.stringify(SEARCH_INDEX)}).upsert('root', ${JSON.stringify(protectedName)});`,
  ].join("\n");
  const secrets = [adminPassword, userPassword, baseEnv.JWT_SECRET, baseEnv.AUDIT_HMAC_KEY, sandbox, ROOT];
  const seeded = spawnSync(process.execPath, ["-e", seed], { encoding: "utf8", env: baseEnv, windowsHide: true });
  const seedOutput = createRedactedOutputTail({ secrets });
  seedOutput.push(`${seeded.stdout || ""}${seeded.stderr || ""}`);
  assert.equal(seeded.status, 0, `disposable SQLite FTS fixture must initialize\n${seedOutput.text()}`);

  child = spawn(process.execPath, [SERVER], {
    cwd: sandbox,
    env: { ...baseEnv, PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  const serverOutput = createRedactedOutputTail({ secrets });
  child.stdout.on("data", (chunk) => serverOutput.push(chunk));
  child.stderr.on("data", (chunk) => serverOutput.push(chunk));
  const port = await waitForServer(child, serverOutput);

  const anonymous = await request(port, "/files/search?folderId=root&q=ordinary");
  assert.equal(anonymous.status, 401, anonymous.body);

  const loginBody = JSON.stringify({ username: "admin", password: adminPassword });
  const login = await request(port, "/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json", "content-length": String(Buffer.byteLength(loginBody)) },
    body: loginBody,
    // Hosted Windows CI hit the 30s login request cap; keep the HTTP flow bounded.
    timeoutMs: process.platform === "win32" ? 60_000 : 10_000,
  });
  assert.equal(login.status, 200, login.body);
  const cookie = login.headers["set-cookie"].map((value) => value.split(";", 1)[0]).join("; ");

  const matching = await request(port, "/files/search?folderId=root&q=ordinary", { headers: { cookie } });
  assert.equal(matching.status, 200, `${matching.body}\n${serverOutput.text()}`);
  assert.deepEqual(JSON.parse(matching.body).map((file) => file.name), [fileName]);

  const unmatched = await request(port, "/files/search?folderId=root&q=absentphrase", { headers: { cookie } });
  assert.equal(unmatched.status, 200, unmatched.body);
  assert.deepEqual(JSON.parse(unmatched.body), []);

  const protectedMatch = await request(port, "/files/search?folderId=root&q=confidential", { headers: { cookie } });
  assert.equal(protectedMatch.status, 200, protectedMatch.body);
  assert.deepEqual(JSON.parse(protectedMatch.body), [],
    "ordinary FTS must not return metadata-marked protected filenames");

  const shortQueryFallback = await request(port, "/files/search?folderId=root&q=or", { headers: { cookie } });
  assert.equal(shortQueryFallback.status, 200, shortQueryFallback.body);
  assert.deepEqual(JSON.parse(shortQueryFallback.body).map((file) => file.name), [fileName],
    "short-query full scans must exclude protected filenames while preserving readable names");

  // Regression: a filter or sort that never matches against a name must not hide
  // encrypted files; only name predicates (q, extension) exclude them.
  const names = async (query) => {
    const response = await request(port, `/files/search?folderId=root&${query}`, { headers: { cookie } });
    assert.equal(response.status, 200, response.body);
    return JSON.parse(response.body).map((file) => file.name);
  };
  for (const query of ["sortBy=date", "minSize=1", "scope=current&sortOrder=desc"]) {
    assert.deepEqual((await names(query)).sort(), [fileName, protectedName].sort(), query);
  }
  assert.deepEqual(await names("isEncrypted=true"), [protectedName]);
  assert.deepEqual(await names("isEncrypted=false"), [fileName]);
  assert.deepEqual(await names("extension=txt"), [fileName]);
  assert.deepEqual(await names("q=confidential&isEncrypted=true"), []);
});
