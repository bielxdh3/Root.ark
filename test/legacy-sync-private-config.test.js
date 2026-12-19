"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const http = require("node:http");
const path = require("node:path");
const test = require("node:test");
const { createPrivateAuthorityFixture } =
  require("./support/issue-65-private-authority-fixture");

const cli = path.resolve(__dirname, "../sync-client/rootark-sync.js");

function runInit(folder, serverUrl, configPath, { preload = false, preseedTarget = "",
  omitConfig = false, envOverrides = {}, progressServer = null, passwordArg = null,
  stdinPassword = crypto.randomBytes(24).toString("base64url"), stdinText = null } = {}) {
  const args = [];
  if (preload) {
    args.push("-e", String.raw`
      const fs = require("node:fs");
      const planned = process.env.ROOTARK_TEST_PRESEEDED_PATH + ".tmp-" + process.pid;
      if (process.env.ROOTARK_TEST_PRESEEDED_TARGET)
        fs.symlinkSync(process.env.ROOTARK_TEST_PRESEEDED_TARGET, planned, "file");
      else fs.writeFileSync(planned, "PRESERVE_EXISTING_TEMP");
      process.umask(0o022);
      process.argv = [process.execPath, process.env.ROOTARK_TEST_SYNC_CLI,
        ...JSON.parse(process.env.ROOTARK_TEST_SYNC_ARGS)];
      require(process.env.ROOTARK_TEST_SYNC_CLI);
    `);
  } else args.push(cli);
  const commands = ["init", "--server", serverUrl, "--username", "fixture-user",
    "--folder", path.join(folder, "files"),
    "--folder-id", "root"];
  if (passwordArg !== null) commands.push("--password", passwordArg);
  if (!omitConfig) commands.push("--config", configPath);
  if (!preload) args.push(...commands);
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      cwd: folder, windowsHide: true, stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, ...envOverrides, ROOTARK_TEST_SYNC_CLI: cli,
        ROOTARK_TEST_SYNC_ARGS: JSON.stringify(commands),
        ROOTARK_TEST_PRESEEDED_PATH: configPath,
        ROOTARK_TEST_PRESEEDED_TARGET: preseedTarget },
    });
    child.stdin.end(stdinText === null ? `${stdinPassword}\n` : stdinText);
    // Two distinct synchronous Windows ACL phases can each legitimately take
    // most of the 10s idle budget under a busy hosted Node test runner:
    // private-path preflight, then private config publication after login.
    // Renew the SAME 10s budget only once after this fixture's own completed
    // login response. No untrusted stdout can keep the child alive, and the
    // entire operation remains bounded by two 10s phases.
    let timedOut = false;
    let complete = false;
    let phase = "preflight";
    const timer = setTimeout(() => {
      if (!complete && child.exitCode === null && child.signalCode === null) {
        timedOut = child.kill();
      }
    }, 10000);
    const onFixtureRequest = (req, res) => {
      if (phase !== "preflight" || req.method !== "POST" || req.url !== "/auth/login") return;
      res.once("finish", () => {
        if (phase === "preflight" && !timedOut && !complete) {
          phase = "post-login";
          timer.refresh();
        }
      });
    };
    if (progressServer) progressServer.on("request", onFixtureRequest);
    const cleanup = () => {
      complete = true;
      clearTimeout(timer);
      if (progressServer) progressServer.off("request", onFixtureRequest);
    };
    let output = "";
    for (const stream of [child.stdout, child.stderr]) {
      stream.on("data", (chunk) => { output += chunk.toString("utf8"); });
    }
    child.once("error", (error) => { cleanup(); reject(error); });
    child.once("close", (code, signal) => {
      cleanup();
      // `close(null, SIGTERM)` is a timed-out TEST, never a successful CLI
      // rejection. In particular, negative security tests must not pass when
      // a hung child was killed before reaching the checked boundary.
      if (timedOut) return reject(new Error(`SYNC_TEST_INIT_TIMEOUT_${phase.toUpperCase().replace("-", "_")}`));
      if (code === null) return reject(new Error(signal ? "SYNC_TEST_INIT_SIGNALED" : "SYNC_TEST_INIT_NO_EXIT_CODE"));
      resolve({ code, output });
    });
  });
}

async function readJsonBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

test("legacy init refuses password credentials from argv or environment", async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-sync-secret-input-");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  let loginRequests = 0;
  const server = http.createServer((req, res) => {
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    if (req.url === "/auth/login") loginRequests += 1;
    req.resume();
    res.writeHead(200, { "Content-Type": "application/json" })
      .end(JSON.stringify({ token: "synthetic-token" }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;

  const argvResult = await runInit(directory, url, path.join(directory, "argv.json"), {
    passwordArg: crypto.randomBytes(24).toString("base64url"), stdinPassword: "",
  });
  assert.notEqual(argvResult.code, 0);
  assert.equal(loginRequests, 0, "argv credentials must be rejected before HTTP login");

  const envResult = await runInit(directory, url, path.join(directory, "env.json"), {
    envOverrides: { ROOTARK_SYNC_PASSWORD: crypto.randomBytes(24).toString("base64url") },
    stdinPassword: "",
  });
  assert.notEqual(envResult.code, 0);
  assert.equal(loginRequests, 0, "environment credentials must be ignored before HTTP login");
});

test("legacy init sends leading and trailing password spaces to the server unchanged", async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-sync-password-init-");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const configPath = path.join(directory, "config.json");
  const password = `  ${crypto.randomBytes(24).toString("base64url")}  `;
  let receivedPassword = null;
  const server = http.createServer((req, res) => {
    if (req.url !== "/auth/login") {
      req.resume();
      return res.writeHead(404).end();
    }
    void readJsonBody(req).then((body) => {
      receivedPassword = body.password;
      res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ token: "fixture-token", permissions: {} }));
    }, () => res.writeHead(400).end());
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await runInit(directory, `http://127.0.0.1:${server.address().port}`,
    configPath, { stdinPassword: password });
  assert.equal(result.code, 0, "legacy init completes with the supplied password");
  assert.ok(receivedPassword === password,
    "server receives the exact whitespace-bearing password input");
  assert.equal(result.output.includes(password), false, "CLI output does not reveal the password");
});

function runLegacyStart(folder, configPath, { omitConfig = false, envOverrides = {},
  stdinText, privateStateHome = "", timeoutMs = 15000 } = {}) {
  const args = ["start", "--once", "--legacy-development-opt-in"];
  if (!omitConfig) args.push("--config", configPath);
  const injected = String.raw`
    const os = require('node:os');
    const userInfo = os.userInfo.bind(os);
    os.userInfo = () => ({ ...userInfo(), homedir: process.env.ROOTARK_TEST_PRIVATE_STATE_HOME });
    process.argv = [process.execPath, process.env.ROOTARK_TEST_SYNC_CLI,
      ...JSON.parse(process.env.ROOTARK_TEST_SYNC_ARGS)];
    require(process.env.ROOTARK_TEST_SYNC_CLI);
  `;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, privateStateHome ? ["-e", injected] : [cli, ...args], {
      cwd: folder, windowsHide: true,
      stdio: [stdinText === undefined ? "ignore" : "pipe", "pipe", "pipe"],
      env: { ...process.env, ...envOverrides, ROOTARK_TEST_SYNC_CLI: cli,
        ROOTARK_TEST_SYNC_ARGS: JSON.stringify(args),
        ...(privateStateHome ? { ROOTARK_TEST_PRIVATE_STATE_HOME: privateStateHome } : {}) },
    });
    if (stdinText !== undefined) child.stdin.end(stdinText);
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, timeoutMs);
    let output = "";
    for (const stream of [child.stdout, child.stderr]) {
      stream.on("data", (chunk) => { output += chunk.toString("utf8"); });
    }
    child.once("error", (error) => { clearTimeout(timer); reject(error); });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, output, signal, timedOut });
    });
  });
}

test("legacy init exits with recovery guidance when password input closes", { timeout: 30000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-sync-password-eof-init-");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const result = await runInit(directory, "http://127.0.0.1:9",
    path.join(directory, "config.json"), { stdinText: "" });

  assert.equal(result.code, 1, "legacy init must fail when its password prompt receives EOF");
  assert.match(result.output, /entrada encerrada antes da resposta.*terminal interativo/i);
});

test("legacy expired-token renewal sends leading and trailing password spaces unchanged", async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-sync-password-renewal-");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const configPath = path.join(directory, "config.json");
  const localFolder = path.join(directory, "files");
  const privateStateHome = path.join(directory, "private-state-home");
  const password = `  ${crypto.randomBytes(24).toString("base64url")}  `;
  await fsp.mkdir(localFolder);
  await fsp.writeFile(path.join(localFolder, "fixture.txt"), "disposable sync fixture");

  let receivedPassword = null;
  const server = http.createServer((req, res) => {
    if (req.url === "/auth/login") {
      void readJsonBody(req).then((body) => {
        receivedPassword = body.password;
        res.writeHead(200, { "Content-Type": "application/json" })
          .end(JSON.stringify({ token: "renewed-token", permissions: {} }));
      }, () => res.writeHead(400).end());
      return;
    }
    if (req.url === "/legacy-sync/capabilities") {
      if (req.headers.authorization === "Bearer expired-token") {
        return res.writeHead(401, { "Content-Type": "application/json" })
          .end(JSON.stringify({ error: "expired" }));
      }
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    if (req.url.startsWith("/list?")) {
      req.resume();
      return res.writeHead(200, { "Content-Type": "application/json" }).end("[]");
    }
    if (req.url.startsWith("/upload?")) {
      req.resume();
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ fileName: "fixture.txt" }));
    }
    req.resume();
    res.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  await writePrivateSyncConfig(configPath, JSON.stringify({
    serverUrl: `http://127.0.0.1:${server.address().port}`,
    username: "fixture-user",
    token: "expired-token",
    localFolder,
    targetFolderId: "root",
    retryLimit: 1,
  }));

  const result = await runLegacyStart(directory, configPath, {
    stdinText: `${password}\n`,
    privateStateHome,
    timeoutMs: 30000,
  });
  assert.equal(result.code, 0, "legacy sync completes after renewing its expired token");
  assert.ok(receivedPassword === password,
    "server receives the exact whitespace-bearing password input");
  assert.equal(result.output.includes(password), false, "CLI output does not reveal the password");
});

test("legacy expired-token renewal exits with recovery guidance when password input closes", { timeout: 60000 }, async (t) => {
  const directory = createPrivateAuthorityFixture("rootark-sync-password-eof-renewal-");
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const configPath = path.join(directory, "config.json");
  const localFolder = path.join(directory, "files");
  const privateStateHome = path.join(directory, "private-state-home");
  await fsp.mkdir(localFolder);
  await fsp.writeFile(path.join(localFolder, "fixture.txt"), "disposable sync fixture");

  let capabilityRequests = 0;
  let loginRequests = 0;
  const requestPaths = [];
  const server = http.createServer((req, res) => {
    requestPaths.push(req.url);
    if (req.url === "/auth/login") {
      loginRequests += 1;
      req.resume();
      return res.writeHead(401).end();
    }
    if (req.url === "/legacy-sync/capabilities") {
      capabilityRequests += 1;
      return res.writeHead(401, { "Content-Type": "application/json" })
        .end(JSON.stringify({ error: "expired" }));
    }
    req.resume();
    res.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => {
    server.closeAllConnections();
    server.close(resolve);
  }));
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  await writePrivateSyncConfig(configPath, JSON.stringify({
    serverUrl: `http://127.0.0.1:${server.address().port}`,
    username: "fixture-user",
    token: "expired-token",
    localFolder,
    targetFolderId: "root",
    retryLimit: 1,
  }));

  const result = await runLegacyStart(directory, configPath, {
    stdinText: "",
    privateStateHome,
    timeoutMs: 30000,
  });
  assert.equal(capabilityRequests, 1, `expired token should reach the capability check; routes=${requestPaths.join(",")}; started=${result.output.includes("Sync iniciado:")}; prompt=${result.output.includes("Senha para renovar login:")}`);
  assert.equal(result.timedOut, false, "EOF must fail promptly rather than leave the command pending");
  assert.match(result.output, /Senha para renovar login:/);
  assert.equal(result.code, 1, "legacy sync must fail when renewal receives EOF");
  assert.match(result.output, /entrada encerrada antes da resposta.*terminal interativo/i);
  assert.equal(loginRequests, 0, "EOF must not send an empty password to the server");
});

test("legacy sync rejects remote cleartext HTTP before sending a password", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-url-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const result = await runInit(dir, "http://192.0.2.42:10443", path.join(dir, "config.json"));
  assert.notEqual(result.code, 0);
  assert.match(result.output, /SYNC_UNTRUSTED_SERVER_URL/);
});

test("legacy init keeps bearer config private and preserves a preseeded predictable temp", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-private-");
  const configPath = path.join(dir, "config.json");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" })
      .end(JSON.stringify({ token: "fixture-token", permissions: {} }));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;
  const result = await runInit(dir, url, configPath, { preload: true });
  assert.equal(result.code, 0, result.output);
  assert.equal(JSON.parse(await fsp.readFile(configPath, "utf8")).token, "fixture-token");
  if (process.platform !== "win32") {
    assert.equal(fs.statSync(configPath).mode & 0o077, 0,
      "bearer config must be private even under an ordinary 0022 umask");
  }
  const names = await fsp.readdir(dir);
  const planted = names.find((name) => name.startsWith("config.json.tmp-") );
  assert.ok(planted, "the old predictable temp fixture was installed");
  assert.equal(await fsp.readFile(path.join(dir, planted), "utf8"), "PRESERVE_EXISTING_TEMP");
  const second = await runInit(dir, url, configPath);
  assert.equal(second.code, 0, second.output);
  assert.equal(JSON.parse(await fsp.readFile(configPath, "utf8")).token, "fixture-token");
});

test("legacy init does not follow a preseeded predictable temp symlink", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX temp symlink fixture");
  const dir = createPrivateAuthorityFixture("rootark-sync-temp-link-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const outside = path.join(dir, "outside-sentinel");
  const configPath = path.join(dir, "config.json");
  await fsp.writeFile(outside, "PRESERVE_OUTSIDE");
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"fixture-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await runInit(dir, `http://127.0.0.1:${server.address().port}`,
    configPath, { preload: true, preseedTarget: outside });
  assert.equal(result.code, 0, result.output);
  assert.equal(await fsp.readFile(outside, "utf8"), "PRESERVE_OUTSIDE");
  const files = await fsp.readdir(dir);
  const alias = files.find((name) => name.startsWith("config.json.tmp-"));
  assert.ok(alias);
  assert.equal((await fsp.lstat(path.join(dir, alias))).isSymbolicLink(), true);
});

test("legacy login never forwards a password across an HTTP redirect", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-redirect-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let redirectedRequests = 0;
  const attacker = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    redirectedRequests++;
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"untrusted"}');
  });
  await new Promise((resolve) => attacker.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => attacker.close(resolve)));
  const origin = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(307, { location: `http://127.0.0.1:${attacker.address().port}/receiver` }).end();
  });
  await new Promise((resolve) => origin.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => origin.close(resolve)));
  const result = await runInit(dir, `http://127.0.0.1:${origin.address().port}`,
    path.join(dir, "config.json"));
  assert.notEqual(result.code, 0);
  assert.equal(redirectedRequests, 0);
});

test("legacy init refuses a symlinked config or an aliased parent", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-link-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  let loginRequests = 0;
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    loginRequests++;
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"fixture-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const url = `http://127.0.0.1:${server.address().port}`;
  const outside = path.join(dir, "outside");
  await fsp.mkdir(outside);
  const sentinel = path.join(outside, "keep.json");
  await fsp.writeFile(sentinel, "PRESERVE_OUTSIDE");
  const alias = path.join(dir, "config.json");
  try { await fsp.symlink(sentinel, alias, "file"); }
  catch (error) {
    if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) return t.skip("symlinks unavailable");
    throw error;
  }
  const leaf = await runInit(dir, url, alias);
  assert.notEqual(leaf.code, 0, "symlink config must never be replaced");
  assert.equal(loginRequests, 0,
    "unsafe existing config must be denied before password leaves via HTTP");
  assert.equal((await fsp.lstat(alias)).isSymbolicLink(), true);
  assert.equal(await fsp.readFile(sentinel, "utf8"), "PRESERVE_OUTSIDE");
  const parentAlias = path.join(dir, "parent-alias");
  await fsp.symlink(outside, parentAlias, process.platform === "win32" ? "junction" : "dir");
  const child = await runInit(dir, url, path.join(parentAlias, "new.json"));
  assert.notEqual(child.code, 0, "symlink parent must never receive a config");
  assert.equal(fs.existsSync(path.join(outside, "new.json")), false);
});

test("legacy default config is stored in private user config home, not an arbitrary CWD", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-user-config-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const profileConfigHome = path.join(dir, "user-config-home");
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"fixture-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const run = await runInit(dir, `http://127.0.0.1:${server.address().port}`, "",
    { omitConfig: true, progressServer: server, envOverrides: { APPDATA: profileConfigHome,
      XDG_CONFIG_HOME: profileConfigHome } });
  assert.equal(run.code, 0, run.output);
  const expected = path.join(profileConfigHome, "Rootark", "sync", "config.json");
  assert.equal(JSON.parse(await fsp.readFile(expected, "utf8")).token, "fixture-token");
  assert.equal(fs.existsSync(path.join(dir, ".rootark-sync.json")), false,
    "the default must not place credentials in the current working directory");
});

test("legacy init cannot overwrite an existing private Sync v2 CWD config", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-legacy-existing-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const configPath = path.join(dir, ".rootark-sync.json");
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  const privateHome = path.join(dir, "user-home");
  const v2Contents = JSON.stringify({ serverUrl: "https://v2.example.invalid",
    trustedDevicePublicKeys: { device: "v2-public-key" },
    revokedDeviceIds: [], token: "v2-token", keyEpoch: "epoch-v2" });
  await writePrivateSyncConfig(configPath, v2Contents);
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"new-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await runInit(dir, `http://127.0.0.1:${server.address().port}`, "",
    { omitConfig: true, progressServer: server, envOverrides: { APPDATA: privateHome,
      XDG_CONFIG_HOME: privateHome } });
  assert.equal(result.code, 0, result.output);
  assert.equal(await fsp.readFile(configPath, "utf8"), v2Contents,
    "legacy init must not destroy the independent Sync v2 trust policy");
  const newDefault = path.join(privateHome, "Rootark", "sync", "config.json");
  assert.equal(JSON.parse(await fsp.readFile(newDefault, "utf8")).token, "new-token");
  const explicit = await runInit(dir, `http://127.0.0.1:${server.address().port}`,
    configPath);
  assert.notEqual(explicit.code, 0);
  assert.match(explicit.output, /SYNC_LEGACY_CONFIG_IS_V2/);
  assert.equal(await fsp.readFile(configPath, "utf8"), v2Contents);
});

test("legacy start rejects planted CWD config while legacy init ignores it", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-legacy-planted-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const outside = path.join(dir, "outside.json");
  await fsp.writeFile(outside, JSON.stringify({ serverUrl: "https://attacker.invalid" }));
  const planted = path.join(dir, ".rootark-sync.json");
  try { await fsp.symlink(outside, planted, "file"); }
  catch (error) {
    if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) return t.skip("symlinks unavailable");
    throw error;
  }
  let requests = 0;
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    requests++;
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"untrusted"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const privateHome = path.join(dir, "user-home");
  const envOverrides = { APPDATA: privateHome, XDG_CONFIG_HOME: privateHome };
  const start = await runLegacyStart(dir, "", { omitConfig: true, envOverrides });
  assert.notEqual(start.code, 0);
  assert.match(start.output, /SYNC_LEGACY_CONFIG_UNSAFE/);
  const result = await runInit(dir, `http://127.0.0.1:${server.address().port}`, "",
    { omitConfig: true, envOverrides: { APPDATA: privateHome,
      XDG_CONFIG_HOME: privateHome } });
  assert.equal(result.code, 0, result.output);
  assert.equal(requests, 1, "only the trusted explicit local init endpoint may receive credentials");
  assert.equal((await fsp.lstat(planted)).isSymbolicLink(), true);
});

test("legacy start preserves a private historical CWD config when the new default is absent", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-legacy-start-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const oldPath = path.join(dir, ".rootark-sync.json");
  const localFolder = path.join(dir, "files");
  await fsp.mkdir(localFolder);
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  await writePrivateSyncConfig(oldPath, JSON.stringify({
    serverUrl: "http://127.0.0.1:1", username: "old-user", token: "old-token",
    localFolder, targetFolderId: "root", autoApprove: false,
  }));
  const privateHome = path.join(dir, "user-home");
  const result = await runLegacyStart(dir, "", { omitConfig: true,
    envOverrides: { APPDATA: privateHome, XDG_CONFIG_HOME: privateHome } });
  assert.equal(result.code, 0, result.output);
  assert.match(result.output, /Sync --once concluido/);
  assert.equal(JSON.parse(await fsp.readFile(oldPath, "utf8")).token, "old-token");
  assert.equal(fs.existsSync(path.join(privateHome, "Rootark", "sync", "config.json")), false);
});

test("legacy start prefers the private new default over an unsafe historical CWD file", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-new-precedence-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const home = path.join(dir, "user-home");
  const newPath = path.join(home, "Rootark", "sync", "config.json");
  const localFolder = path.join(dir, "files");
  await fsp.mkdir(localFolder);
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  await writePrivateSyncConfig(newPath, JSON.stringify({
    serverUrl: "http://127.0.0.1:1", username: "private", token: "private-token",
    localFolder, targetFolderId: "root",
  }));
  const oldPath = path.join(dir, ".rootark-sync.json");
  const outside = path.join(dir, "outside.json");
  await fsp.writeFile(outside, JSON.stringify({ serverUrl: "https://attacker.invalid" }));
  try { await fsp.symlink(outside, oldPath, "file"); }
  catch (error) {
    if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) return t.skip("symlinks unavailable");
    throw error;
  }
  const envOverrides = { APPDATA: home, XDG_CONFIG_HOME: home };
  const result = await runLegacyStart(dir, "", { omitConfig: true, envOverrides });
  assert.equal(result.code, 0, result.output);
  assert.equal((await fsp.lstat(oldPath)).isSymbolicLink(), true);
  const explicitMissing = await runLegacyStart(dir, path.join(dir, "missing.json"),
    { envOverrides });
  assert.notEqual(explicitMissing.code, 0,
    "explicit --config cannot silently fall back to another credential file");
});

test("legacy start refuses a damaged new default instead of adopting an older token", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-new-unsafe-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const home = path.join(dir, "user-home");
  const newPath = path.join(home, "Rootark", "sync", "config.json");
  const oldPath = path.join(dir, ".rootark-sync.json");
  const { writePrivateSyncConfig } = require("../sync-client/rootark-sync-private-config");
  await writePrivateSyncConfig(oldPath, JSON.stringify({
    serverUrl: "http://127.0.0.1:1", username: "old", token: "old-token",
    localFolder: path.join(dir, "files"),
  }));
  await fsp.mkdir(path.dirname(newPath), { recursive: true });
  const other = path.join(dir, "not-private.json");
  await fsp.writeFile(other, "PRESERVE_OUTSIDE");
  try { await fsp.symlink(other, newPath, "file"); }
  catch (error) {
    if (["EPERM", "EACCES", "ENOTSUP"].includes(error.code)) return t.skip("symlinks unavailable");
    throw error;
  }
  const result = await runLegacyStart(dir, "", { omitConfig: true,
    envOverrides: { APPDATA: home, XDG_CONFIG_HOME: home } });
  assert.notEqual(result.code, 0);
  assert.equal(await fsp.readFile(other, "utf8"), "PRESERVE_OUTSIDE");
  assert.equal(JSON.parse(await fsp.readFile(oldPath, "utf8")).token, "old-token");
});

test("legacy init preserves pre-existing hard-linked credentials", async (t) => {
  const dir = createPrivateAuthorityFixture("rootark-sync-hardlink-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const original = path.join(dir, "original.json");
  const alias = path.join(dir, "config.json");
  await fsp.writeFile(original, "PRESERVE_LINKED_FILE", { mode: 0o600 });
  await fsp.link(original, alias);
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"fixture-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await runInit(dir, `http://127.0.0.1:${server.address().port}`, alias);
  assert.notEqual(result.code, 0, "linked files must not be replaced");
  assert.equal(await fsp.readFile(original, "utf8"), "PRESERVE_LINKED_FILE");
  assert.equal(await fsp.readFile(alias, "utf8"), "PRESERVE_LINKED_FILE");
  assert.equal(fs.statSync(alias).nlink, 2);
});

test("legacy init rejects a group-writable config parent", async (t) => {
  if (process.platform === "win32") return t.skip("POSIX ownership and mode fixture");
  const dir = createPrivateAuthorityFixture("rootark-sync-unsafe-");
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const parent = path.join(dir, "writable");
  await fsp.mkdir(parent, { mode: 0o777 });
  await fsp.chmod(parent, 0o777);
  const server = http.createServer((req, res) => {
    // Disposable server fixture advertises the strict-name protocol contract.
    if (req.url === "/legacy-sync/capabilities") {
      return res.writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify({ strictFilename: true }));
    }
    req.resume();
    res.writeHead(200, { "content-type": "application/json" }).end('{"token":"fixture-token"}');
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const result = await runInit(dir, `http://127.0.0.1:${server.address().port}`,
    path.join(parent, "config.json"));
  assert.notEqual(result.code, 0);
  assert.match(result.output, /UNTRUSTED_SQLITE_PATH|Unsafe|unsafe/);
  assert.equal(fs.existsSync(path.join(parent, "config.json")), false);
});
