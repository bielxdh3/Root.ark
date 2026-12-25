"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const ROOT = path.resolve(__dirname, "..");
const read = (name) => fs.readFileSync(path.join(ROOT, name), "utf8");

function tempDir(t, prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("issue 392 F206: loading a missing native addon never starts a build", (t) => {
  const dir = tempDir(t, "rootark-f206-");
  const contract = "rootark-sync-native-root-session-contract.js";
  fs.mkdirSync(path.join(dir, "sync-client"));
  fs.mkdirSync(path.join(dir, "scripts"));
  fs.copyFileSync(path.join(ROOT, "sync-client", contract), path.join(dir, "sync-client", contract));
  fs.writeFileSync(path.join(dir, "scripts", "build-root-session-addon.js"),
    'exports.buildAddon = () => require("node:fs").writeFileSync(require("node:path").join(__dirname, "built"), "");\n');
  const { loadNativeRootSessionAddon } = require(path.join(dir, "sync-client", contract));
  assert.throws(loadNativeRootSessionAddon, { code: "root_session_native_unavailable", message: /npm run build:native/ });
  assert.equal(fs.existsSync(path.join(dir, "scripts", "built")), false);
});

test("issue 392 F206: the Windows build ignores headers cached for another Node version", (t) => {
  const dir = tempDir(t, "rootark-f206-cache-");
  const seed = (version) => {
    const base = path.join(dir, "node-gyp", "Cache", version);
    for (const file of [path.join("include", "node", "node_api.h"), path.join("x64", "node.lib")]) {
      fs.mkdirSync(path.dirname(path.join(base, file)), { recursive: true });
      fs.writeFileSync(path.join(base, file), "");
    }
  };
  const probe = () => {
    const result = spawnSync(process.execPath, ["-e",
      "process.stdout.write(JSON.stringify(require(process.argv[1]).findWindowsNodeCache()))",
      path.join(ROOT, "scripts", "build-root-session-addon.js")],
    { encoding: "utf8", timeout: 30_000, env: { ...process.env, LOCALAPPDATA: dir } });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  seed("999.0.0");
  assert.equal(probe(), null);
  seed(process.versions.node);
  assert.ok(probe().inc.includes(process.versions.node));
});

test("issue 392 F206: the guide asks for the native build before any Files On-Demand command", () => {
  const section = read("SYNC.md").split(/^## Files On-Demand no sync v2.*$/m)[1];
  const build = section.indexOf("npm run build:native");
  assert.ok(build !== -1 && build < section.indexOf("rootark-sync-v2.js browse"));
  assert.match(section.slice(0, section.indexOf("rootark-sync-v2.js browse")), /`start`, `browse`[^.]*`status`/);
});

test("issue 392 F210: setup docs install from the lockfile", () => {
  for (const name of ["README.md", "MIGRATION.md"]) {
    assert.doesNotMatch(read(name), /^\s*npm (?:install|i)\s*$/m, name);
  }
});

test("issue 392 F212: the lockfile resolves a current tar-stream for archives", () => {
  const { packages } = JSON.parse(read("package-lock.json"));
  const versions = Object.entries(packages)
    .filter(([name]) => name.endsWith("node_modules/tar-stream"))
    .map(([, record]) => record.version);
  assert.ok(versions.length > 0);
  for (const version of versions) {
    const [major, minor] = version.split(".").map(Number);
    assert.ok(major > 3 || (major === 3 && minor >= 3), version);
  }
});

test("issue 392 F215: the package manager is pinned and an SBOM can be generated", () => {
  const manifest = JSON.parse(read("package.json"));
  assert.match(manifest.packageManager || "", /^npm@\d+\.\d+\.\d+$/);
  assert.match(manifest.scripts.sbom || "", /^npm sbom --package-lock-only --sbom-format=cyclonedx$/);
});
