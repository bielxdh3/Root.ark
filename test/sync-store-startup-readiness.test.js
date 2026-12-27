"use strict";

// Regression: the server answered requests while the sync store's first durable
// write was still in flight, leaving sync-objects.json.tmp-* and .writer-lock
// visible to whoever looked at the data directory right after startup.
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");

// Preloaded into the child only: stretches the store's temporary-file open so
// the startup window is deterministic instead of depending on a slow runner.
const SLOW_SYNC_WRITE = `
const fsp = require("node:fs/promises");
const open = fsp.open;
fsp.open = async function (file, ...args) {
  const handle = await open.call(this, file, ...args);
  if (String(file).includes("sync-objects.json.tmp-")) await new Promise((r) => setTimeout(r, 1500));
  return handle;
};
`;

async function freePort() {
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", resolve);
  });
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

const status = (port) => new Promise((resolve, reject) => {
  http.get({ host: "127.0.0.1", port, path: "/login.html", signal: AbortSignal.timeout(5000) }, (res) => {
    res.resume();
    resolve(res.statusCode);
  }).once("error", reject);
});

test("the server accepts requests only after the sync store's first write is complete", { timeout: 60000 }, async (t) => {
  const base = process.platform === "win32" ? process.env.USERPROFILE : os.tmpdir();
  const dir = fs.mkdtempSync(path.join(base, "sync-startup-"));
  const data = path.join(dir, "data");
  fs.mkdirSync(data);
  fs.symlinkSync(path.join(ROOT, "public"), path.join(dir, "public"), "junction");
  fs.writeFileSync(path.join(data, "users.local.json"), "[]");
  const preload = path.join(dir, "slow-sync-write.js");
  fs.writeFileSync(preload, SLOW_SYNC_WRITE);
  const port = await freePort();
  const env = { ...process.env, PORT: String(port), NODE_ENV: "test", DB_ENABLED: "false",
    CLOUD_STORAGE_PROVIDER: "local", WEBDAV_ENABLED: "false", UPLOAD_SCAN_ENABLED: "false",
    BACKUP_ENABLED: "false", BACKUP_AUTO_ENABLED: "false",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url") };
  delete env.SYNC_OBJECTS_FILE;
  delete env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS;
  delete env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED;
  const child = spawn(process.execPath, ["--require", preload, path.join(ROOT, "server.js")], {
    cwd: dir, env, stdio: ["ignore", "ignore", "pipe"], windowsHide: true,
  });
  let diagnostic = "";
  child.stderr.on("data", (chunk) => { diagnostic = (diagnostic + chunk).slice(-2000); });
  t.after(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const stopped = new Promise((resolve) => child.once("exit", resolve));
      child.kill();
      await stopped;
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });
  let ready = false;
  for (let n = 0; n < 400 && child.exitCode === null && !ready; n++) {
    try { ready = (await status(port)) === 200; } catch {}
    if (!ready) await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.ok(ready, "isolated server startup failed: " + diagnostic);
  assert.deepEqual(fs.readdirSync(data).filter((name) => name.startsWith("sync-objects.json")),
    ["sync-objects.json"]);
});
