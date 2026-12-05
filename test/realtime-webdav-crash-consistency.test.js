const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const bcrypt = require("bcryptjs");
const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync } = require("node:child_process");
const test = require("node:test");
const { privateAuthorityDirectory } = require("./support/issue-65-private-authority-directory");
const { readBoundedRegularFile } = require("../services/fileReadHandle");

const ROOT = path.resolve(__dirname, "..");
const SERVER = process.env.SERVER_UNDER_TEST || path.join(ROOT, "server.js");
const CLOUD = process.env.CLOUD_UNDER_TEST || require.resolve(path.join(ROOT, "services", "cloudStorage.js"));

function freePort() {
  return new Promise((resolve, reject) => {
    const listener = net.createServer();
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", () => { const port = listener.address().port; listener.close(() => resolve(port)); });
  });
}

function findAbsentPid() {
  for (let candidate = 2_147_000_000, attempts = 0; candidate > 1_000_000 && attempts < 4096; candidate -= 1, attempts += 1) {
    try {
      process.kill(candidate, 0);
    } catch (error) {
      if (error.code === "ESRCH") return candidate;
      if (error.code === "EPERM" || error.code === "EACCES") continue;
      throw error;
    }
  }
  throw new Error("Could not find a provably absent process id for the disposable lock fixture");
}

function request(port, requestPath, options = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path: requestPath, ...options }, (res) => {
      let body = "";
      res.on("data", (chunk) => { body += chunk; });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.once("error", reject);
    req.end(options.body);
  });
}

async function waitFor(predicate, timeout = 10_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 40));
  }
  throw new Error("timed out waiting for state");
}

function publishFixtureJournalReplacement(fs, journalPath, replacement) {
  // Windows cannot rename over the open destination with Node's rename API.
  // In this disposable, synchronous lstat hook, park the old file without
  // closing its descriptor, then publish the complete replacement before the
  // reader observes the path. POSIX retains the actual atomic replacement.
  if (process.platform === "win32") {
    fs.renameSync(journalPath, journalPath + ".fixture-displaced");
  }
  fs.renameSync(replacement, journalPath);
}

function childSource(localCrash = false) {
  return `
    const fs=require("fs");
    const path=require("path");
    const crypto=require("crypto");
    if(process.env.CLAIM_TIMER_DELAY_MS){const expectedDelay=Number(process.env.CLAIM_TIMER_DELAY_MS);const originalSetInterval=global.setInterval;global.setInterval=function(callback,delay,...args){if(delay!==expectedDelay)return originalSetInterval(callback,delay,...args);return originalSetInterval(function(...callbackArgs){const result=callback.apply(this,callbackArgs);if(fs.existsSync(process.env.CLAIM_SWAP_COMPLETED))fs.writeFileSync(process.env.CLAIM_TIMER_SIGNAL,"tick");return result;},delay,...args);};}
    if(process.env.WEBDAV_TIMER_DELAY_MS&&process.env.WEBDAV_TIMER_SIGNAL){const expectedDelay=Number(process.env.WEBDAV_TIMER_DELAY_MS);const originalSetInterval=global.setInterval;global.setInterval=function(callback,delay,...args){if(delay!==expectedDelay)return originalSetInterval(callback,delay,...args);return originalSetInterval(function(...callbackArgs){const result=callback.apply(this,callbackArgs);Promise.resolve(result).then(()=>fs.writeFileSync(process.env.WEBDAV_TIMER_SIGNAL,"tick"));return result;},delay,...args);};}
    const cloudPath=${JSON.stringify(CLOUD)};
    const logPath=process.env.FAKE_PROVIDER_LOG;
    const statePath=process.env.FAKE_PROVIDER_STATE;
    const readState=()=>{try{return JSON.parse(fs.readFileSync(statePath,"utf8"))}catch{return {destination:false,source:true}}};
    const writeState=(value)=>fs.writeFileSync(statePath,JSON.stringify(value));
    const call=(operation,folderId,fileName)=>{const id=crypto.randomUUID();const target=path.join(logPath,id+".json");const temporary=path.join(logPath,"."+id+".tmp");fs.writeFileSync(temporary,JSON.stringify({operation,folderId,fileName,identity:operation+":"+folderId+":"+fileName}),{flag:"wx"});fs.renameSync(temporary,target);};
    const waitFor=(file)=>{const signal=new Int32Array(new SharedArrayBuffer(4)); while(!fs.existsSync(file)) Atomics.wait(signal,0,0,20);};
    let installPause=null; if(process.env.CLAIM_PAUSE_LOCK_PATH){let installed=false; installPause=()=>{if(installed)return; installed=true; let paused=false; const pause=()=>{if(paused)return; paused=true; fs.writeFileSync(process.env.CLAIM_PAUSE_OBSERVED,"observed"); waitFor(process.env.CLAIM_PAUSE_RESUME);}; const originalMkdir=fs.mkdirSync; const originalOpen=fs.openSync; fs.mkdirSync=(target,options)=>{if(path.resolve(String(target))===path.resolve(process.env.CLAIM_PAUSE_LOCK_PATH+".takeover")) pause(); return originalMkdir(target,options);}; fs.openSync=(target,flags,...args)=>{if(String(target).startsWith(process.env.CLAIM_PAUSE_LOCK_PATH+".takeover-")) pause(); return originalOpen(target,flags,...args);};};}
    if(process.env.CLAIM_CRASH_AFTER_LOCK==="true"){const originalOpen=fs.openSync;const originalClose=fs.closeSync;const lockFds=new Set();fs.openSync=(target,...args)=>{const fd=originalOpen(target,...args);if(/^rootark-webdav-move-[a-f0-9-]{36}\.lock$/i.test(path.basename(String(target))))lockFds.add(fd);return fd;};fs.closeSync=(fd)=>{const shouldCrash=lockFds.delete(fd);const result=originalClose(fd);if(shouldCrash)process.kill(process.pid,"SIGKILL");return result;};}
    const fake={
      enabled:()=>["s3","gdrive"].includes(String(process.env.CLOUD_STORAGE_PROVIDER||"local").toLowerCase()),
      status:()=>({provider:"fake",enabled:true}),
      key:(folderId,fileName,area)=>[area,folderId,fileName].join("/"),
      inventory:async()=>[],
      upload:async(localPath,folderId,fileName)=>{call("upload",folderId,fileName); const state=readState(); state.destination=true; writeState(state); if(process.env.FAKE_PROVIDER_MODE==="crash-after-upload") process.kill(process.pid,"SIGKILL"); if(process.env.FAKE_PROVIDER_MODE==="wait-upload") await new Promise((resolve)=>{const poll=()=>fs.existsSync(process.env.FAKE_PROVIDER_RELEASE)?resolve():setTimeout(poll,10); poll();}); return {provider:"fake",key:"uploads:"+folderId+":"+fileName};},
      remove:async(folderId,fileName)=>{call("remove",folderId,fileName); const state=readState(); state.source=false; writeState(state); if(process.env.FAKE_PROVIDER_MODE==="crash-after-delete") process.kill(process.pid,"SIGKILL"); return true;},
      removePrefix:async()=>true,
      list:async()=>[],
      download:async()=>false,
    };
    require.cache[cloudPath]={id:cloudPath,filename:cloudPath,loaded:true,exports:{createCloudStorage:()=>fake}};
    ${localCrash ? `const originalRename=fs.renameSync; fs.renameSync=(from,to)=>{const result=originalRename(from,to); if(process.env.LOCAL_CRASH_TO&&String(from).includes(".rootark-move-")&&String(from).endsWith(".source")&&path.resolve(to)===path.resolve(process.env.LOCAL_CRASH_TO)) process.kill(process.pid,"SIGKILL"); return result;};` : ""}
    if(process.env.CLAIM_SWAP_LOCK_PATH){const lockPath=path.resolve(process.env.CLAIM_SWAP_LOCK_PATH);const evidencePath=path.resolve(process.env.CLAIM_SWAP_EVIDENCE_PATH);const originalRename=fs.renameSync;const originalOpenSync=fs.openSync;const originalReadSync=fs.readSync;let evidenceFd=null;let swapped=false;let completionQueued=false;fs.renameSync=(from,to)=>{if(!swapped&&path.resolve(String(from))===lockPath&&path.resolve(String(to))===evidencePath){swapped=true;fs.writeFileSync(lockPath,process.env.CLAIM_SWAP_CONTENTS);const result=originalRename(from,to);fs.writeFileSync(process.env.CLAIM_SWAP_OBSERVED,"swapped");return result;}return originalRename(from,to);};fs.openSync=(file,...args)=>{const fd=originalOpenSync(file,...args);if(path.resolve(String(file))===evidencePath)evidenceFd=fd;return fd;};fs.readSync=(fd,...args)=>{const result=originalReadSync(fd,...args);if(swapped&&!completionQueued&&fd===evidenceFd&&result>0){completionQueued=true;setImmediate(()=>fs.writeFileSync(process.env.CLAIM_SWAP_COMPLETED,"verified"));}return result;};}
    if(process.env.REFRESH_JOURNAL_ON_READ){
      const journalPath=path.resolve(process.env.REFRESH_JOURNAL_ON_READ);
      const originalLstat=fs.lstatSync;
      let refreshed=false;
      fs.lstatSync=(target,...args)=>{
        if(!refreshed&&path.resolve(String(target))===journalPath){
          refreshed=true;
          // Model another legitimate writer atomically committing the same
          // durable journal while this worker is opening its snapshot.
          const replacement=journalPath+".fixture-refresh";
          fs.writeFileSync(replacement,fs.readFileSync(journalPath),{flag:"wx"});
          (${publishFixtureJournalReplacement.toString()})(fs,journalPath,replacement);
          fs.writeFileSync(process.env.REFRESH_JOURNAL_MARKER,"refreshed");
        }
        return originalLstat(target,...args);
      };
    }
    if(process.env.CHILD_EXIT_BEFORE_SERVER_REQUIRE==="true") process.exit(77);
    require(${JSON.stringify(SERVER)});
    if(process.env.CLAIM_PAUSE_POST_START) setImmediate(installPause); else if(installPause) installPause();
  `;
}

function serverEnv(dir, port, extra = {}) {
  return {
    ...process.env,
    NODE_ENV: "test",
    PORT: String(port),
    DB_ENABLED: "false",
    ROOTARK_BOOTSTRAP_USERS_FROM_SEED: "true",
    WEBDAV_ENABLED: "true",
    WEBDAV_ALLOW_MOVE: "true",
    UPLOAD_SCAN_ENABLED: "false",
    JWT_SECRET: crypto.randomBytes(48).toString("base64url"),
    CLOUD_STORAGE_PROVIDER: "s3",
    WEBDAV_MOVE_RECONCILIATION_LEASE_MS: "1000",
    WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS: "1000",
    FAKE_PROVIDER_LOG: path.join(dir, "provider-calls"),
    FAKE_PROVIDER_STATE: path.join(dir, "provider-state.json"),
    ...extra,
  };
}

function startServer(dir, extra = {}, localCrash = false, { onSpawn = null, occupiedPort = null } = {}) {
  return (occupiedPort === null ? freePort() : Promise.resolve(occupiedPort)).then(async (port) => {
    const child = spawn(process.execPath, ["-e", childSource(localCrash)], { cwd: dir, env: serverEnv(dir, port, extra), stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    if (onSpawn) onSpawn(child);
    let stderr = "";
    child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
    // The free-port probe necessarily closes its socket before child spawn.
    // Under parallel CI another listener may bind that port and answer the
    // static /login.html request. Only the spawned child can confirm that it
    // successfully bound the expected port; a foreign HTTP 200 is not ready.
    let stdout = "";
    const childListening = new Promise((resolve) => {
      child.stdout.on("data", (chunk) => {
        stdout = (stdout + chunk.toString()).slice(-8192);
        if (stdout.split(/\r?\n/).some((line) =>
          line.trim().startsWith("Servidor rodando em http://")
          && line.trim().endsWith(`:${port}`))) resolve();
      });
    });
    const ready = (async () => { for (let i = 0; i < 150; i += 1) { try { await request(port, "/login.html"); return; } catch { await new Promise((resolve) => setTimeout(resolve, 40)); } } throw new Error("server did not start"); })();
    const exited = new Promise((_, reject) => child.once("exit", (code, signal) => reject(new Error(`server exited before readiness: ${code || signal}; stderr=${stderr}`))));
    return Promise.race([Promise.all([ready, childListening]), exited]).then(() => ({ child, port, stderr: () => stderr }));
  });
}

function stop(child, timeoutMs = 10_000) {
  return new Promise((resolve, reject) => {
    const streamsClosed = child.stdio.every((stream) => stream === null || stream.closed);
    if ((child.exitCode !== null || child.signalCode !== null) && streamsClosed) return resolve(child.exitCode);
    let timer;
    const done = (code) => { clearTimeout(timer); resolve(code); };
    child.once("close", done);
    timer = setTimeout(() => {
      child.removeListener("close", done);
      reject(new Error("child process " + child.pid + " did not close within " + timeoutMs + "ms after termination"));
    }, timeoutMs);
    if (child.exitCode !== null || child.signalCode !== null) return;
    if (process.platform === "win32") spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    else child.kill("SIGKILL");
  });
}

test("stop rejects when a process does not close after termination", { timeout: 3_000 }, async () => {
  const child = new EventEmitter();
  Object.assign(child, { exitCode: null, signalCode: null, stdio: [null, null, null], pid: "not-a-pid" });
  child.kill = () => true;
  await assert.rejects(stop(child, 5), /did not close within 5ms/);
});

test("foreign HTTP listener cannot impersonate a freshly spawned WebDAV server", { timeout: 25_000 }, async () => {
  const f = fixture();
  let foreign;
  let spawned;
  try {
    // Retain the actual foreign listener's bound port. No freePort close/rebind
    // gap or assumption about IPv4/IPv6 port exclusivity is involved.
    foreign = http.createServer((_req, res) => res.writeHead(200).end("foreign"));
    await new Promise((resolve, reject) => {
      foreign.once("error", reject);
      foreign.listen(0, "127.0.0.1", resolve);
    });
    const port = foreign.address().port;
    const foreignResponse = await request(port, "/login.html");
    assert.equal(foreignResponse.status, 200);
    assert.equal(foreignResponse.body, "foreign");

    // A genuine spawned child exits before requiring the server. A HTTP-only
    // readiness check would accept the foreign 200, but child-owned stdout
    // can never confirm that this process started the WebDAV listener.
    await assert.rejects(startServer(f.dir, { CHILD_EXIT_BEFORE_SERVER_REQUIRE: "true" }, false, {
      occupiedPort: port,
      onSpawn: (child) => { spawned = child; },
    }), /server exited before readiness: 77;/);
    assert.ok(spawned, "the negative case must spawn a real child process");
    assert.equal(spawned.exitCode, 77, "the child must exit before loading the application");
  } finally {
    if (spawned) await stop(spawned);
    if (foreign) await new Promise((resolve) => foreign.close(resolve));
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

function fixture() {
  const dir = privateAuthorityDirectory("rootark-webdav-crash-");
  fs.mkdirSync(path.join(dir, "data"));
  fs.mkdirSync(path.join(dir, "uploads"));
  fs.writeFileSync(path.join(dir, "data", "users.json"), JSON.stringify([{ username: "agent", password: bcrypt.hashSync("password", 10), role: "admin", permissions: { upload: true }, sessionVersion: 0 }]));
  fs.writeFileSync(path.join(dir, "uploads", "source.txt"), "source bytes");
  fs.writeFileSync(path.join(dir, "uploads", "target.txt"), "old destination");
  fs.writeFileSync(path.join(dir, "provider-state.json"), JSON.stringify({ destination: false, source: true }));
  fs.mkdirSync(path.join(dir, "provider-calls"));
  return { dir, source: path.join(dir, "uploads", "source.txt"), target: path.join(dir, "uploads", "target.txt"), backup: path.join(dir, "uploads") };
}

async function move(dir, port) {
  const authorization = `Basic ${Buffer.from("agent:password").toString("base64")}`;
  return request(port, "/dav/source.txt", { method: "MOVE", headers: { authorization, destination: `http://127.0.0.1:${port}/dav/target.txt`, overwrite: "T" } });
}

function journalPaths(dir) {
  const incoming = path.join(dir, "temp", ".incoming");
  const journal = fs.existsSync(incoming) ? fs.readdirSync(incoming).find((name) => name.endsWith(".json") && name.startsWith("rootark-webdav-move-")) : null;
  return journal ? path.join(incoming, journal) : null;
}

function readJournal(dir) {
  const journalPath = journalPaths(dir);
  if (!journalPath) return null;
  try { return JSON.parse(fs.readFileSync(journalPath, "utf8")); } catch { return null; }
}

function calls(dir) {
  const logDirectory = path.join(dir, "provider-calls");
  return fs.readdirSync(logDirectory)
    .filter((name) => name.endsWith(".json"))
    .sort()
    .map((name) => JSON.parse(fs.readFileSync(path.join(logDirectory, name), "utf8")));
}

test("restart resumes a queued MOVE after a crash immediately after its first claim lock is written", async () => {
  const f = fixture();
  let crashed;
  let recovered;
  try {
    crashed = await startServer(f.dir, { CLAIM_CRASH_AFTER_LOCK: "true" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => crashed.child.exitCode !== null || crashed.child.signalCode !== null);
    const journal = readJournal(f.dir);
    assert.ok(journal, "the durable MOVE journal remains after the claim-lock crash");
    assert.equal(journal.phase, "metadata_installed");
    assert.equal(journal.cloud?.state, "queued");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 0, "the crash happens before any provider effect");

    recovered = await startServer(f.dir);
    await waitFor(() => !journalPaths(f.dir));
    assert.equal(fs.existsSync(f.source), false, "restart continues the committed local MOVE");
    assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
    const providerCalls = calls(f.dir);
    assert.equal(providerCalls.filter((entry) => entry.operation === "upload").length, 1, "queued recovery performs one provider upload");
    assert.equal(providerCalls.filter((entry) => entry.operation === "remove").length, 1, "queued recovery removes the remote source after upload");
  } finally {
    if (crashed?.child.exitCode === null && crashed?.child.signalCode === null) await stop(crashed.child);
    if (recovered?.child.exitCode === null && recovered?.child.signalCode === null) await stop(recovered.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("restart rolls back a queued local MOVE after a crash before reconciliation", async () => {
  const f = fixture();
  let crashed;
  let recovered;
  try {
    crashed = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "local", CLAIM_CRASH_AFTER_LOCK: "true" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => crashed.child.exitCode !== null || crashed.child.signalCode !== null);
    const journal = readJournal(f.dir);
    assert.ok(journal, "the durable local MOVE journal remains after the claim-lock crash");
    assert.equal(journal.phase, "metadata_installed");
    assert.equal(journal.cloud?.state, "queued");
    assert.equal(journal.cloud?.provider, "local");
    assert.equal(calls(f.dir).length, 0, "local-only recovery has no provider effects");

    recovered = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "local" });
    await waitFor(() => !journalPaths(f.dir));
    assert.equal(fs.readFileSync(f.source, "utf8"), "source bytes", "restart rolls the local MOVE back");
    assert.equal(fs.readFileSync(f.target, "utf8"), "old destination");
    assert.equal(calls(f.dir).length, 0, "local-only recovery does not call cloud operations");
  } finally {
    if (crashed?.child.exitCode === null && crashed?.child.signalCode === null) await stop(crashed.child);
    if (recovered?.child.exitCode === null && recovered?.child.signalCode === null) await stop(recovered.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("queued MOVE waits when the restart provider differs from the journal provider", async () => {
  const f = fixture();
  let crashed;
  let mismatched;
  let recovered;
  try {
    crashed = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "s3", CLAIM_CRASH_AFTER_LOCK: "true" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => crashed.child.exitCode !== null || crashed.child.signalCode !== null);
    assert.equal(readJournal(f.dir)?.cloud?.provider, "s3");

    mismatched = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "gdrive" });
    await new Promise((resolve) => setTimeout(resolve, 1_500));
    const journal = readJournal(f.dir);
    assert.equal(journal?.cloud?.provider, "s3", "the durable provider identity is retained");
    assert.equal(journal?.cloud?.state, "queued", "a mismatched provider cannot claim or advance the journal");
    assert.equal(calls(f.dir).length, 0, "a mismatched provider performs no remote operations");
    await stop(mismatched.child);
    mismatched = null;

    recovered = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "s3" });
    await waitFor(() => !journalPaths(f.dir));
    const providerCalls = calls(f.dir);
    assert.equal(providerCalls.filter((entry) => entry.operation === "upload").length, 1);
    assert.equal(providerCalls.filter((entry) => entry.operation === "remove").length, 1);
  } finally {
    if (crashed?.child.exitCode === null && crashed?.child.signalCode === null) await stop(crashed.child);
    if (mismatched?.child.exitCode === null && mismatched?.child.signalCode === null) await stop(mismatched.child);
    if (recovered?.child.exitCode === null && recovered?.child.signalCode === null) await stop(recovered.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("journal refresh fixture replaces the pathname without releasing the pinned descriptor", (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-journal-refresh-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const journalPath = path.join(dir, "journal.json");
  const replacement = journalPath + ".fixture-refresh";
  const originalBytes = Buffer.from('{"state":"original"}');
  const replacementBytes = Buffer.from('{"state":"replacement"}');
  fs.writeFileSync(journalPath, originalBytes, { flag: "wx" });
  fs.writeFileSync(replacement, replacementBytes, { flag: "wx" });
  const originalOpen = fs.openSync;
  const originalLstat = fs.lstatSync;
  let pinnedFd;
  let replaced = false;
  fs.openSync = function (target, ...args) {
    const fd = originalOpen.call(this, target, ...args);
    if (target === journalPath && !replaced) pinnedFd = fd;
    return fd;
  };
  fs.lstatSync = function (target, ...args) {
    if (target === journalPath && !replaced) {
      assert.ok(Number.isInteger(pinnedFd), "reader must open the descriptor before checking the pathname");
      const held = fs.fstatSync(pinnedFd, { bigint: true });
      publishFixtureJournalReplacement(fs, journalPath, replacement);
      const published = originalLstat.call(this, journalPath, { bigint: true });
      assert.ok(held.dev !== published.dev || held.ino !== published.ino, "replacement must have a different file identity");
      const heldBytes = Buffer.alloc(originalBytes.length);
      assert.equal(fs.readSync(pinnedFd, heldBytes, 0, heldBytes.length, 0), originalBytes.length);
      assert.deepEqual(heldBytes, originalBytes, "old descriptor must still reference the original bytes");
      replaced = true;
    }
    return originalLstat.call(this, target, ...args);
  };
  try {
    assert.throws(() => readBoundedRegularFile(journalPath, 1024),
      (error) => error.code === "INVALID_INTERNAL_FILE" && error.reason === "PATH_REPLACED");
  } finally {
    fs.openSync = originalOpen;
    fs.lstatSync = originalLstat;
  }
  assert.equal(replaced, true);
  assert.deepEqual(readBoundedRegularFile(journalPath, 1024).contents, replacementBytes);
});

test("restart reads a fresh complete journal after a concurrent atomic refresh", { timeout: 30_000 }, async () => {
  const f = fixture();
  let crashed;
  let restarted;
  let spawned;
  try {
    crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
    await stop(crashed.child);
    const marker = path.join(f.dir, "journal-refreshed");
    restarted = await startServer(f.dir, {
      REFRESH_JOURNAL_ON_READ: journalPaths(f.dir),
      REFRESH_JOURNAL_MARKER: marker,
    }, false, { onSpawn: (child) => { spawned = child; } });
    assert.equal(fs.readFileSync(marker, "utf8"), "refreshed");
    await waitFor(() => !journalPaths(f.dir));
    assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 2);
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "remove").length, 1);
  } finally {
    if (crashed) await stop(crashed.child);
    if (restarted || spawned) await stop(restarted?.child || spawned);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("WebDAV MOVE persists remote intent before provider effects", { timeout: 90_000 }, async (t) => {
  await t.test("uncertain upload is retained and reconciled without local rollback", async () => {
    const f = fixture();
    let first;
    let second;
    try {
      first = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
      try { await move(f.dir, first.port); } catch {}
      await waitFor(() => {
        const journal = readJournal(f.dir);
        let providerState;
        try { providerState = JSON.parse(fs.readFileSync(path.join(f.dir, "provider-state.json"), "utf8")); } catch { return false; }
        const uploadCalls = calls(f.dir).filter((entry) => entry.operation === "upload");
        return journal?.cloud?.state === "destination_upload_uncertain" && providerState.destination === true && uploadCalls.length === 1;
      });
      await stop(first.child);
      const journalPath = journalPaths(f.dir);
      assert.ok(journalPath);
      const journal = JSON.parse(fs.readFileSync(journalPath, "utf8"));
      assert.equal(journal.cloud.state, "destination_upload_uncertain");
      const preRestartEvidence = {
        phase: journal.phase,
        pendingOperation: journal.pendingOperation,
        completedOperations: journal.completedOperations,
        uploads: fs.readdirSync(path.join(f.dir, "uploads")),
      };
      assert.equal(journal.phase, "cloud_destination_upload_uncertain", JSON.stringify(preRestartEvidence));
      assert.ok(journal.completedOperations.includes("replacement.install"), JSON.stringify(preRestartEvidence));
      assert.equal(fs.existsSync(f.target), true, JSON.stringify(preRestartEvidence));
      assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes", JSON.stringify(preRestartEvidence));
      assert.equal(fs.existsSync(f.source), false);
      second = await startServer(f.dir);
      await waitFor(() => !journalPaths(f.dir)).catch((error) => { throw new Error(`${error.message}; stderr=${second.stderr()}`); });
      assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
      assert.equal(fs.existsSync(f.backup), true);
      const uploadCalls = calls(f.dir).filter((entry) => entry.operation === "upload");
      assert.equal(uploadCalls.length, 2);
      assert.equal(new Set(uploadCalls.map((entry) => entry.identity)).size, 1);
    } finally {
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });

  await t.test("uncertain source deletion is retried idempotently", async () => {
    const f = fixture();
    let first;
    let second;
    try {
      first = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-delete" });
      const moveOutcome = await move(f.dir, first.port).then(
        ({ status }) => ({ status }),
        (error) => ({ transportCode: String(error?.code || "TRANSPORT_ERROR") }));
      if (Number.isInteger(moveOutcome.status)) {
        assert.ok([201, 202, 204].includes(moveOutcome.status),
          `unexpected MOVE status before durable intent: ${moveOutcome.status}`);
      }
      await waitFor(() => readJournal(f.dir)?.cloud?.state === "source_delete_uncertain")
        .catch((error) => {
          const journal = readJournal(f.dir);
          const operationCounts = calls(f.dir).reduce((counts, entry) => {
            counts[entry.operation] = (counts[entry.operation] || 0) + 1;
            return counts;
          }, {});
          throw new Error(`${error.message}; moveOutcome=${JSON.stringify(moveOutcome)}; childExit=${String(first.child.exitCode ?? first.child.signalCode)}; journalPhase=${String(journal?.phase || "absent")}; journalCloudState=${String(journal?.cloud?.state || "absent")}; providerOperations=${JSON.stringify(operationCounts)}; stderrTail=${first.stderr().slice(-1000)}`);
        });
      await stop(first.child);
      const journal = readJournal(f.dir);
      assert.equal(journal.cloud.state, "source_delete_uncertain");
      second = await startServer(f.dir);
      await waitFor(() => !journalPaths(f.dir)).catch((error) => { throw new Error(`${error.message}; stderr=${second.stderr()}`); });
      const values = calls(f.dir);
      assert.equal(values.filter((entry) => entry.operation === "upload").length, 1);
      const deletes = values.filter((entry) => entry.operation === "remove");
      assert.equal(deletes.length, 2);
      assert.equal(new Set(deletes.map((entry) => entry.identity)).size, 1);
      assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
    } finally {
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });

  await t.test("durably completed remote effects are not repeated after restart", async () => {
    const f = fixture();
    let first;
    let second;
    try {
      first = await startServer(f.dir);
      const result = await move(f.dir, first.port);
      assert.ok([201, 204, 202].includes(result.status), result.body);
      await waitFor(() => !journalPaths(f.dir));
      const before = calls(f.dir).length;
      second = await startServer(f.dir);
      await new Promise((resolve) => setTimeout(resolve, 500));
      assert.equal(calls(f.dir).length, before);
    } finally {
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });

  await t.test("a crash after replacement rename rolls back using byte evidence", async () => {
    const f = fixture();
    const stage = path.join(f.dir, "uploads", ".rootark-move-crash.source");
    let first;
    let second;
    try {
      first = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "local", LOCAL_CRASH_FROM: stage, LOCAL_CRASH_TO: f.target }, true);
      try { await move(f.dir, first.port); } catch {}
      await waitFor(() => Boolean(journalPaths(f.dir)) && fs.existsSync(f.target) && !fs.existsSync(f.source));
      await stop(first.child);
      assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
      assert.equal(fs.existsSync(f.source), false);
      second = await startServer(f.dir, { CLOUD_STORAGE_PROVIDER: "local" });
      await waitFor(() => !journalPaths(f.dir));
      assert.equal(fs.readFileSync(f.source, "utf8"), "source bytes");
      assert.equal(fs.readFileSync(f.target, "utf8"), "old destination");
    } finally {
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });

  await t.test("two restart workers cannot claim one uncertain journal", async () => {
    const f = fixture();
    let crashed;
    let first;
    let second;
    const release = path.join(f.dir, "release-upload");
    try {
      crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
      try { await move(f.dir, crashed.port); } catch {}
      await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
      await stop(crashed.child);
      first = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: release });
      second = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: release });
      await waitFor(() => calls(f.dir).filter((entry) => entry.operation === "upload").length >= 2);
      assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 2);
      fs.writeFileSync(release, "go");
      await waitFor(() => !journalPaths(f.dir));
    } finally {
      if (crashed?.child.exitCode === null) await stop(crashed.child);
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });

  await t.test("stale takeover cannot remove a live claim during a slow provider call", async () => {
    const f = fixture();
    const releaseUpload = path.join(f.dir, "release-upload");
    const bObserved = path.join(f.dir, "b-observed");
    const bResume = path.join(f.dir, "b-resume");
    let crashed;
    let first;
    let second;
    let third;
    try {
      crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
      try { await move(f.dir, crashed.port); } catch {}
      await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
      await stop(crashed.child);
      const journal = readJournal(f.dir);
      const claimPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.lock`);
      const journalPath = journalPaths(f.dir);
      const heldUntil = new Date(Date.now() + 60_000).toISOString();
      fs.writeFileSync(journalPath, JSON.stringify({ ...journal, cloud: { ...journal.cloud, leaseUntil: heldUntil, nextAttemptAt: null } }));
      const stale = { ...JSON.parse(fs.readFileSync(claimPath, "utf8")), pid: 99999999, processStartIdentity: null, claimedAt: heldUntil };
      fs.writeFileSync(claimPath, JSON.stringify(stale));
      fs.utimesSync(claimPath, new Date(Date.now() + 60_000), new Date(Date.now() + 60_000));

      second = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: releaseUpload, CLAIM_PAUSE_LOCK_PATH: claimPath, CLAIM_PAUSE_OBSERVED: bObserved, CLAIM_PAUSE_RESUME: bResume });
      const expiredJournal = { ...journal, cloud: { ...journal.cloud, leaseUntil: new Date(Date.now() - 5000).toISOString(), nextAttemptAt: null } };
      fs.writeFileSync(journalPath, JSON.stringify(expiredJournal));
      const expiredClaim = { ...stale, claimedAt: new Date(Date.now() - 5000).toISOString() };
      fs.writeFileSync(claimPath, JSON.stringify(expiredClaim));
      fs.utimesSync(claimPath, new Date(0), new Date(0));
      await waitFor(() => fs.existsSync(bObserved));
      first = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: releaseUpload });
      await waitFor(() => calls(f.dir).filter((entry) => entry.operation === "upload").length >= 2);
      const ownerClaim = fs.readFileSync(claimPath, "utf8");
      assert.notEqual(JSON.parse(ownerClaim).token, stale.token);
      await new Promise((resolve) => setTimeout(resolve, 1600));
      assert.equal(first.child.exitCode, null);

      fs.writeFileSync(bResume, "resume");
      await new Promise((resolve) => setTimeout(resolve, 400));
      assert.equal(fs.readFileSync(claimPath, "utf8"), ownerClaim);

      third = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: releaseUpload });
      await new Promise((resolve) => setTimeout(resolve, 2200));
      assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 2);
      assert.equal(first.child.exitCode, null);
      fs.writeFileSync(releaseUpload, "go");
      await waitFor(() => !journalPaths(f.dir));
      assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes");
      assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 2);
    } finally {
      if (crashed?.child.exitCode === null) await stop(crashed.child);
      if (first?.child.exitCode === null) await stop(first.child);
      if (second?.child.exitCode === null) await stop(second.child);
      if (third?.child.exitCode === null) await stop(third.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });
  await t.test("same-inode lock replacement at stale takeover rename fails closed before provider retry", async () => {
    const f = fixture();
    let crashed;
    let second;
    const swapped = path.join(f.dir, "claim-swapped");
    try {
      crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
      try { await move(f.dir, crashed.port); } catch {}
      await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
      await stop(crashed.child);
      const journal = readJournal(f.dir);
      const lockPath = path.join(f.dir, "temp", ".incoming", "rootark-webdav-move-" + journal.transactionId + ".lock");
      const evidencePath = lockPath + ".takeover" + path.sep + "evidence";
      const original = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      const stale = { ...original, pid: findAbsentPid(), processStartIdentity: null, claimedAt: new Date(Date.now() - 5000).toISOString() };
      fs.writeFileSync(lockPath, JSON.stringify(stale));
      fs.utimesSync(lockPath, new Date(0), new Date(0));
      const replacement = JSON.stringify({ ...stale, token: "raced-replacement-token", pid: process.pid, claimedAt: new Date().toISOString() });
      const verified = path.join(f.dir, "claim-verification-complete");
      const timerSignal = path.join(f.dir, "reconciliation-timer-entered");
      second = await startServer(f.dir, { CLAIM_SWAP_LOCK_PATH: lockPath, CLAIM_SWAP_EVIDENCE_PATH: evidencePath, CLAIM_SWAP_CONTENTS: replacement, CLAIM_SWAP_OBSERVED: swapped, CLAIM_SWAP_COMPLETED: verified, CLAIM_TIMER_DELAY_MS: "1200", CLAIM_TIMER_SIGNAL: timerSignal, WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS: "1200", CLOUD_TEMP_RECONCILIATION_INTERVAL_MS: "30000", CLOUD_UPLOAD_RECONCILIATION_INTERVAL_MS: "30000" });
      await waitFor(() => fs.existsSync(swapped)).catch((error) => {
        const pendingJournal = journalPaths(f.dir);
        const stderrTail = second.stderr().slice(-4_000);
        let journalState = null;
        try { if (pendingJournal) journalState = JSON.parse(fs.readFileSync(pendingJournal, "utf8")); } catch (journalError) { journalState = { readError: journalError.message }; }
        throw new Error(`${error.message}; childExitCode=${second.child.exitCode}; stderrTail=${stderrTail}; swapped=${fs.existsSync(swapped)}; verified=${fs.existsSync(verified)}; timerSignal=${fs.existsSync(timerSignal)}; lockExists=${fs.existsSync(lockPath)}; evidenceExists=${fs.existsSync(evidencePath)}; journalPath=${pendingJournal}; journal=${JSON.stringify(journalState)}; providerCalls=${JSON.stringify(calls(f.dir))}`);
      });
      await waitFor(() => fs.existsSync(verified));
      await waitFor(() => fs.existsSync(timerSignal));
      assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 1, "a path replacement after identity validation must not trigger a provider retry");
      assert.ok(journalPaths(f.dir), "ambiguous takeover must remain pending for operator recovery");
      assert.equal(fs.readFileSync(evidencePath, "utf8"), replacement);
    } finally {
      if (crashed?.child.exitCode === null) await stop(crashed.child);
      if (second?.child.exitCode === null) await stop(second.child);
      fs.rmSync(f.dir, { recursive: true, force: true });
    }
  });
});

test("server startup tolerates a live WebDAV takeover owned by another worker", async () => {
  const f = fixture();
  let crashed;
  let server;
  try {
    crashed = await startServer(f.dir, { CLAIM_CRASH_AFTER_LOCK: "true" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => crashed.child.exitCode !== null || crashed.child.signalCode !== null);
    await stop(crashed.child);

    const journal = readJournal(f.dir);
    assert.equal(journal?.phase, "metadata_installed");
    assert.equal(journal?.cloud?.state, "queued");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 0, "the live takeover fixture starts before any provider effect");
    const lockPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.lock`);
    const takeoverDir = `${lockPath}.takeover`;
    const evidencePath = path.join(takeoverDir, "evidence");
    const takeoverMetaPath = path.join(takeoverDir, "authority.json");
    const previousToken = "live-takeover-previous-token";
    const observedContents = JSON.stringify({
      version: 1,
      token: previousToken,
      transactionId: journal.transactionId,
      pid: process.pid,
      claimedAt: new Date().toISOString(),
    });
    fs.writeFileSync(lockPath, observedContents);
    fs.mkdirSync(takeoverDir);
    fs.writeFileSync(evidencePath, observedContents, { flag: "wx" });
    const evidenceStat = fs.lstatSync(evidencePath);
    const authority = {
      version: 1,
      transactionId: journal.transactionId,
      lockPath,
      evidencePath,
      token: "live-takeover-owner-token",
      previousToken,
      pid: process.pid,
      claimedAt: new Date().toISOString(),
      observed: {
        sha256: crypto.createHash("sha256").update(observedContents).digest("hex"),
        size: Buffer.byteLength(observedContents),
        stat: {
          dev: evidenceStat.dev,
          ino: evidenceStat.ino,
          size: evidenceStat.size,
          mtimeMs: evidenceStat.mtimeMs,
          ctimeMs: evidenceStat.ctimeMs,
          birthtimeMs: evidenceStat.birthtimeMs,
        },
      },
    };
    fs.writeFileSync(takeoverMetaPath, JSON.stringify(authority), { flag: "wx" });

    const timerSignal = path.join(f.dir, "reconciliation-timer-completed");
    server = await startServer(f.dir, { FAKE_PROVIDER_MODE: "wait-upload", FAKE_PROVIDER_RELEASE: path.join(f.dir, "release-upload"), WEBDAV_TIMER_DELAY_MS: "1379", WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS: "1379", WEBDAV_TIMER_SIGNAL: timerSignal });
    await waitFor(() => fs.existsSync(timerSignal));
    assert.equal(server.child.exitCode, null, "an active takeover owned by another worker must not prevent this server from starting");
    assert.equal(readJournal(f.dir)?.phase, "metadata_installed", "startup must defer recovery for a queued journal owned by a live takeover");
    assert.equal(readJournal(f.dir)?.cloud?.state, "queued", "the live claimant's queued state must remain intact until it finalizes its claim");
    assert.equal(fs.existsSync(f.source), false, "startup must not roll back the live claimant's source path");
    assert.equal(fs.readFileSync(f.target, "utf8"), "source bytes", "startup must not roll back the live claimant's destination path");
    assert.equal(fs.readFileSync(takeoverMetaPath, "utf8"), JSON.stringify(authority), "startup must preserve the live owner's takeover authority");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 0, "startup must not run a provider upload while the active takeover is finalizing its claim");
  } finally {
    if (crashed?.child.exitCode === null) await stop(crashed.child);
    if (server?.child.exitCode === null) await stop(server.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("server startup defers recovery while a fresh WebDAV takeover marker is incomplete", async () => {
  const f = fixture();
  let crashed;
  let server;
  try {
    crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
    await stop(crashed.child);

    const journal = readJournal(f.dir);
    const journalPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.json`);
    const expiredJournal = { ...journal, cloud: { ...journal.cloud, leaseUntil: new Date(Date.now() - 5000).toISOString(), nextAttemptAt: null } };
    fs.writeFileSync(journalPath, JSON.stringify(expiredJournal));
    const lockPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.lock`);
    const takeoverDir = `${lockPath}.takeover`;
    fs.mkdirSync(takeoverDir);
    fs.writeFileSync(path.join(takeoverDir, "authority.json.partial"), "in-progress");

    const timerSignal = path.join(f.dir, "reconciliation-timer-completed");
    server = await startServer(f.dir, { WEBDAV_TIMER_DELAY_MS: "1379", WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS: "1379", WEBDAV_MOVE_RECONCILIATION_LEASE_MS: "30000", WEBDAV_TIMER_SIGNAL: timerSignal });
    await waitFor(() => fs.existsSync(timerSignal));
    assert.equal(server.child.exitCode, null, "a fresh incomplete takeover must defer that transaction without preventing startup");
    assert.equal(readJournal(f.dir)?.cloud?.state, "destination_upload_uncertain", "the remote-intent journal remains pending while takeover evidence is incomplete");
    assert.equal(fs.existsSync(path.join(takeoverDir, "authority.json.partial")), true, "ambiguous in-progress takeover evidence is preserved");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 1, "startup must not issue a competing provider upload");
  } finally {
    if (crashed?.child.exitCode === null) await stop(crashed.child);
    if (server?.child.exitCode === null) await stop(server.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});

test("server startup preserves stale ambiguous takeover evidence without blocking other service", async () => {
  const f = fixture();
  let crashed;
  let server;
  try {
    crashed = await startServer(f.dir, { FAKE_PROVIDER_MODE: "crash-after-upload" });
    try { await move(f.dir, crashed.port); } catch {}
    await waitFor(() => readJournal(f.dir)?.cloud?.state === "destination_upload_uncertain");
    await stop(crashed.child);

    const journal = readJournal(f.dir);
    const journalPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.json`);
    const expiredJournal = { ...journal, cloud: { ...journal.cloud, leaseUntil: new Date(Date.now() - 5000).toISOString(), nextAttemptAt: null } };
    fs.writeFileSync(journalPath, JSON.stringify(expiredJournal));
    const lockPath = path.join(f.dir, "temp", ".incoming", `rootark-webdav-move-${journal.transactionId}.lock`);
    const takeoverDir = `${lockPath}.takeover`;
    fs.mkdirSync(takeoverDir);
    const partialMarker = path.join(takeoverDir, "authority.json.partial");
    fs.writeFileSync(partialMarker, "in-progress");
    const staleTime = new Date(Date.now() - 5000);
    fs.utimesSync(takeoverDir, staleTime, staleTime);
    assert.ok(Date.now() - fs.statSync(takeoverDir).mtimeMs > 1000, "the ambiguous marker must be older than the test lease");

    const timerSignal = path.join(f.dir, "reconciliation-timer-completed");
    server = await startServer(f.dir, { WEBDAV_TIMER_DELAY_MS: "1379", WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS: "1379", WEBDAV_MOVE_RECONCILIATION_LEASE_MS: "1000", WEBDAV_TIMER_SIGNAL: timerSignal });
    await waitFor(() => fs.existsSync(timerSignal));
    assert.equal(server.child.exitCode, null, "stale ambiguous takeover evidence must defer only its transaction, not prevent server startup");
    assert.equal(readJournal(f.dir)?.cloud?.state, "destination_upload_uncertain", "stale ambiguous takeover evidence must preserve the remote-intent journal");
    assert.equal(fs.existsSync(partialMarker), true, "ambiguous takeover evidence must remain for explicit recovery");
    assert.equal(calls(f.dir).filter((entry) => entry.operation === "upload").length, 1, "ambiguous takeover evidence must not trigger a competing provider upload");
  } finally {
    if (crashed?.child.exitCode === null) await stop(crashed.child);
    if (server?.child.exitCode === null) await stop(server.child);
    fs.rmSync(f.dir, { recursive: true, force: true });
  }
});
