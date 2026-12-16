"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.resolve(__dirname, "..");
const SOURCE = path.join(ROOT, "native", "rootark_root_session.cc");
const OUT_DIR = path.join(ROOT, "native", "build");
const OUTPUT = path.join(OUT_DIR, `rootark_root_session_${process.platform}_${process.arch}.node`);
const NODE_GYP_VERSION = "11.5.0";

function assertTrustedBuildDirectories(directories) {
  if (process.platform !== "win32") return;
  if (!Array.isArray(directories) || !directories.length) {
    throw Object.assign(new Error("Windows addon build paths are untrusted"), { code: "addon_build_path_untrusted" });
  }

  const requestedPaths = [...new Set(directories.map((directory) => path.resolve(directory)))];
  const encodedPaths = Buffer.from(JSON.stringify(requestedPaths), "utf8").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$paths = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" + encodedPaths + "')) | ConvertFrom-Json",
    "$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    "$systemSid = 'S-1-5-18'",
    "$adminsSid = 'S-1-5-32-544'",
    "$installerSid = (New-Object Security.Principal.NTAccount('NT SERVICE', 'TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value",
    "$trustedSids = @($currentSid, $systemSid, $adminsSid)",
    "$trustedOwners = @($currentSid, $systemSid, $adminsSid, $installerSid)",
    "$unsafeRights = [long]0x500D0152",
    "foreach ($requested in $paths) {",
    "  $candidate = [System.IO.Path]::GetFullPath([string]$requested)",
    "  while ($candidate) {",
    "    $exists = [System.IO.Directory]::Exists($candidate) -or [System.IO.File]::Exists($candidate)",
    "    if ($exists) {",
    "      $item = Get-Item -LiteralPath $candidate -Force",
    "      if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Untrusted path' }",
    "      $acl = Get-Acl -LiteralPath $candidate",
    "      $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
    "      if ($owner -notin $trustedOwners) { throw 'Untrusted path owner' }",
    "      foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {",
    "        if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }",
    "        $sid = $rule.IdentityReference.Value",
    "        if (($sid -notin $trustedSids) -and (([long]$rule.FileSystemRights -band $unsafeRights) -ne 0)) { throw 'Untrusted path access' }",
    "      }",
    "    }",
    "    $parent = [System.IO.Path]::GetDirectoryName($candidate)",
    "    if (-not $parent -or $parent -eq $candidate) { break }",
    "    $candidate = $parent",
    "  }",
    "}",
  ].join("\r\n");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  const result = spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  });
  if (result.error || result.status !== 0) {
    throw Object.assign(new Error("Windows addon build paths are untrusted"), { code: "addon_build_path_untrusted" });
  }
}

function findWindowsNodeCache() {
  const cacheRoot = path.join(process.env.LOCALAPPDATA || "", "node-gyp", "Cache");
  if (!fs.existsSync(cacheRoot)) return null;
  const exact = process.versions.node;
  const candidates = [exact, ...fs.readdirSync(cacheRoot).filter((v) => v !== exact).sort().reverse()];
  for (const ver of candidates) {
    const inc = path.join(cacheRoot, ver, "include", "node");
    const lib = path.join(cacheRoot, ver, "x64", "node.lib");
    if (fs.existsSync(path.join(inc, "node_api.h")) && fs.existsSync(lib)) return { inc, lib };
  }
  return null;
}

function buildWindows() {
  const vswhere = "C:\\Program Files (x86)\\Microsoft Visual Studio\\Installer\\vswhere.exe";
  const cacheRoot = path.join(process.env.LOCALAPPDATA || "", "node-gyp", "Cache");
  assertTrustedBuildDirectories([ROOT, __filename, SOURCE, OUT_DIR, cacheRoot, os.tmpdir(), path.dirname(vswhere)]);
  if (!fs.existsSync(vswhere)) throw new Error("vswhere.exe not found");
  const where = spawnSync(vswhere, ["-all", "-products", "*", "-prerelease", "-find", "VC\\Auxiliary\\Build\\vcvars64.bat"],
    { encoding: "utf8", windowsHide: true });
  const vcvars = where.status === 0 ? where.stdout.trim().split(/\r?\n/).find(Boolean) : null;
  if (!vcvars) throw new Error("vcvars64.bat not found");
  let nodeCache = findWindowsNodeCache();
  if (!nodeCache) {
    // Pin the header/lib helper: never resolve an unpinned compiler helper at build time.
    const install = spawnSync("npx.cmd", ["--yes", `node-gyp@${NODE_GYP_VERSION}`, "install"],
      { encoding: "utf8", windowsHide: true });
    if (install.status !== 0) throw new Error(`node-gyp@${NODE_GYP_VERSION} install failed`);
    nodeCache = findWindowsNodeCache();
  }
  if (!nodeCache) throw new Error("node-gyp cache with node_api.h and node.lib not found");
  assertTrustedBuildDirectories([nodeCache.inc, nodeCache.lib]);

  fs.mkdirSync(OUT_DIR, { recursive: true });
  assertTrustedBuildDirectories([OUT_DIR]);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-napi-"));
  try {
    assertTrustedBuildDirectories([scratch]);
    const batPath = path.join(scratch, "build.bat");
    const cmd = `@echo off\r\ncall "${vcvars}" >nul || exit /b 1\r\ncl /nologo /std:c++17 /O2 /LD /EHsc /DUNICODE /D_UNICODE /DNODE_GYP_MODULE_NAME=rootark_root_session /I"${nodeCache.inc}" "${SOURCE}" /Fe:"${OUTPUT}" /Fo:"${path.join(scratch, "rootark_root_session.obj")}" /link "${nodeCache.lib}" cldapi.lib advapi32.lib\r\n`;
    fs.writeFileSync(batPath, cmd, "utf8");
    const res = spawnSync("cmd.exe", ["/d", "/c", batPath], { encoding: "utf8", windowsHide: true });
    if (res.status !== 0) throw new Error(`MSVC build failed:\n${res.stdout}\n${res.stderr}`);
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

function buildPosix() {
  const incCandidates = [
    "/usr/include/node",
    path.join(path.dirname(process.execPath), "..", "include", "node"),
  ].filter((d) => fs.existsSync(path.join(d, "node_api.h")));
  if (!incCandidates.length) throw new Error("node_api.h not found on POSIX");
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const args = [
    "-std=c++17", "-O2", "-shared", "-fPIC",
    "-DNODE_GYP_MODULE_NAME=rootark_root_session",
    `-I${incCandidates[0]}`,
    SOURCE, "-o", OUTPUT,
  ];
  const res = spawnSync("g++", args, { encoding: "utf8" });
  if (res.status !== 0) throw new Error(`g++ build failed:\n${res.stdout}\n${res.stderr}`);
}

function buildAddon() {
  if (process.platform === "win32") buildWindows();
  else buildPosix();
  return OUTPUT;
}

if (require.main === module) {
  console.log(buildAddon());
}

module.exports = { buildAddon, OUTPUT, assertTrustedBuildDirectories };
