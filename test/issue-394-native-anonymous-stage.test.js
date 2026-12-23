"use strict";

// Issue #394: the native staging contract declares an unnamed O_TMPFILE stage
// with no pathname fallback. Without it, creation must fail closed instead of
// writing straight into the destination name.
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");

const contractPath = path.resolve(__dirname, "../sync-client/rootark-sync-native-root-session-contract.js");

// LD_PRELOAD shim that hides /proc/self/fd from the addon.
const HIDE_PROC_SHIM = `
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <string.h>
int faccessat(int dirfd, const char *path, int mode, int flags) {
  if (path && strcmp(path, "/proc/self/fd") == 0) { errno = ENOENT; return -1; }
  int (*real)(int, const char *, int, int) = dlsym(RTLD_NEXT, "faccessat");
  return real(dirfd, path, mode, flags);
}
`;

const PROBE = `
const fs = require("node:fs");
const path = require("node:path");
const [contract, root] = process.argv.slice(1);
const session = require(contract).openCompiledNativeRootSession(root);
let code = null;
try { session.createExclusiveFile("a.tmp", Buffer.from("payload")); }
catch (error) { code = error.code; }
process.stdout.write(JSON.stringify({ code, published: fs.existsSync(path.join(root, "a.tmp")) }));
session.close();
`;

test("issue 394: native create fails closed when no anonymous stage is available", {
  skip: process.platform !== "linux",
}, (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-stage-");
  t.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
  const root = path.join(scratch, "vault");
  fs.mkdirSync(root, { mode: 0o700 });
  const source = path.join(scratch, "hide-proc.c");
  const shim = path.join(scratch, "hide-proc.so");
  fs.writeFileSync(source, HIDE_PROC_SHIM);
  const built = spawnSync("gcc", ["-shared", "-fPIC", source, "-o", shim, "-ldl"], { encoding: "utf8" });
  assert.equal(built.status, 0, built.stderr);

  const run = spawnSync(process.execPath, ["-e", PROBE, contractPath, root], {
    encoding: "utf8",
    env: { ...process.env, LD_PRELOAD: shim },
    timeout: 120_000,
  });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout), { code: "root_session_native_unavailable", published: false });
});
