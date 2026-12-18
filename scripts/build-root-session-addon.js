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

function configuredWindowsToolchain(environment = process.env, fileExists = fs.existsSync) {
  const overrideRoot = typeof environment.GYP_MSVS_OVERRIDE_PATH === "string"
    ? environment.GYP_MSVS_OVERRIDE_PATH.trim()
    : "";
  const vcDirValue = typeof environment.VCINSTALLDIR === "string" ? environment.VCINSTALLDIR.trim() : "";
  if (!overrideRoot && !vcDirValue) return null;

  const root = overrideRoot ? path.resolve(overrideRoot) : path.resolve(vcDirValue, "..");
  const vcDir = vcDirValue ? path.resolve(vcDirValue) : path.join(root, "VC");
  if (path.resolve(root, "VC").toLowerCase() !== vcDir.toLowerCase()) {
    throw new Error("inconsistent Visual Studio toolchain paths");
  }
  const vcvars = path.join(vcDir, "Auxiliary", "Build", "vcvars64.bat");
  if (!fileExists(vcvars)) throw new Error("configured Visual Studio toolchain lacks vcvars64.bat");
  return { root, vcDir, vcvars };
}

function guardDiscoveredWindowsToolchain(vcvarsValue) {
  const vcvars = path.resolve(vcvarsValue);
  const vcDir = path.resolve(path.dirname(vcvars), "..", "..");
  const root = path.dirname(vcDir);
  const expectedVcvars = path.join(vcDir, "Auxiliary", "Build", "vcvars64.bat");
  if (vcvars.toLowerCase() !== expectedVcvars.toLowerCase()) {
    throw new Error("vswhere returned an unexpected Visual Studio toolchain path");
  }
  assertTrustedBuildDirectories(
    [root, vcDir, vcvars],
    ["visual-studio-install", "visual-studio-vc", "visual-studio-vcvars"]
  );
  return { root, vcDir, vcvars };
}

function nodeGypInstallCommand(nodeExecutable = process.execPath) {
  const npxCli = path.join(path.dirname(nodeExecutable), "node_modules", "npm", "bin", "npx-cli.js");
  return {
    command: nodeExecutable,
    args: [npxCli, "--yes", `node-gyp@${NODE_GYP_VERSION}`, "install"],
  };
}

function retryTimedOutInspection(run) {
  if (typeof run !== "function") throw new TypeError("Windows ACL inspector runner must be a function");
  let result = run();
  let attempts = 1;
  if (result?.error?.code === "ETIMEDOUT") {
    result = run();
    attempts = 2;
  }
  return { result, attempts };
}

function inspectorFailureMessage(result, attempts) {
  const processCode = result.error && /^[A-Z0-9_]+$/.test(String(result.error.code || ""))
    ? result.error.code
    : `exit-${Number.isInteger(result.status) ? result.status : "unknown"}`;
  const reason = result.error?.code === "ETIMEDOUT" ? "inspector-timeout" : "inspector-process-error";
  return `Windows addon build path inspection failed (reason=${reason}, attempts=${attempts}, code=${processCode})`;
}

function isPathWithin(rootPath, candidatePath) {
  const relative = path.relative(rootPath, candidatePath);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function runnerWorkspaceBoundaryError() {
  return Object.assign(new Error("Windows addon build path rejected (path=runner-workspace, reason=invalid-runner-workspace-boundary)"), {
    code: "addon_build_path_untrusted",
  });
}

function resolveWindowsRunnerWorkspaceRoot(environment = process.env) {
  const values = [environment?.GITHUB_WORKSPACE, environment?.RUNNER_WORKSPACE, environment?.RUNNER_TEMP]
    .map((value) => typeof value === "string" ? value.trim() : "");
  if (values.every((value) => !value)) return null;
  if (values.some((value) => !value)) throw runnerWorkspaceBoundaryError();

  const [githubWorkspace, runnerWorkspace, runnerTemp] = values.map((value) => path.resolve(value));
  const runnerWorkRoot = path.dirname(runnerWorkspace);
  const volumeRoot = path.parse(runnerWorkRoot).root;
  if (runnerWorkRoot.toLowerCase() === volumeRoot.toLowerCase() ||
    !isPathWithin(runnerWorkRoot, runnerWorkspace) || runnerWorkspace.toLowerCase() === runnerWorkRoot.toLowerCase() ||
    !isPathWithin(runnerWorkRoot, runnerTemp) || runnerTemp.toLowerCase() === runnerWorkRoot.toLowerCase() ||
    !isPathWithin(runnerWorkspace, githubWorkspace) || githubWorkspace.toLowerCase() === runnerWorkspace.toLowerCase()) {
    throw runnerWorkspaceBoundaryError();
  }
  return runnerWorkspace;
}

function assertTrustedBuildDirectories(directories, labels = [], validationRoot = null) {
  if (process.platform !== "win32") return;
  if (!Array.isArray(directories) || !directories.length) {
    throw Object.assign(new Error("Windows addon build paths are untrusted"), { code: "addon_build_path_untrusted" });
  }

  const resolvedValidationRoot = typeof validationRoot === "string" && validationRoot.trim()
    ? path.resolve(validationRoot)
    : null;
  if (resolvedValidationRoot && path.parse(resolvedValidationRoot).root.toLowerCase() === resolvedValidationRoot.toLowerCase()) {
    throw runnerWorkspaceBoundaryError();
  }

  const requestedPaths = [];
  const seenPaths = new Set();
  for (const [index, directory] of directories.entries()) {
    const resolved = path.resolve(directory);
    if (seenPaths.has(resolved)) continue;
    seenPaths.add(resolved);
    const label = Array.isArray(labels) ? labels[index] : null;
    const safeLabel = typeof label === "string" && /^[a-z0-9-]{1,48}$/i.test(label) ? label : `requested-${index}`;
    if (resolvedValidationRoot && !isPathWithin(resolvedValidationRoot, resolved)) {
      throw Object.assign(new Error(`Windows addon build path rejected (path=${safeLabel}, reason=path-outside-validation-root)`), {
        code: "addon_build_path_untrusted",
      });
    }
    requestedPaths.push({
      label: safeLabel,
      path: resolved,
      validationRoot: resolvedValidationRoot,
    });
  }
  const encodedPaths = Buffer.from(JSON.stringify(requestedPaths), "utf8").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$writeDiagnostic = { param($pathLabel, $depth, $reason, $owner, $principal, $rightsMask, $inherited, $errorType, $commandName, $errorId) $record = [ordered]@{path=$pathLabel;ancestorDepth=[int]$depth;reason=$reason;owner=$owner;principal=$principal;rightsMask=$rightsMask;inherited=[bool]$inherited;errorType=$errorType;commandName=$commandName;errorId=$errorId}; [Console]::Out.WriteLine('ROOTARK_GUARD:' + ($record | ConvertTo-Json -Compress)) }",
    "try {",
    "  # pwsh callers can pass an incompatible PowerShell 7 module path to powershell.exe.",
    "  Import-Module Microsoft.PowerShell.Security -RequiredVersion 3.0.0.0 -ErrorAction Stop",
    "  $requests = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('" + encodedPaths + "')) | ConvertFrom-Json",
    "  $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
    "  $systemSid = 'S-1-5-18'",
    "  $adminsSid = 'S-1-5-32-544'",
    "  $installerSid = (New-Object Security.Principal.NTAccount('NT SERVICE', 'TrustedInstaller')).Translate([Security.Principal.SecurityIdentifier]).Value",
    "  # Windows servicing may update OS-managed toolchains and is also an accepted owner.",
    "  $trustedSids = @($currentSid, $systemSid, $adminsSid, $installerSid)",
    "  $trustedOwners = @($currentSid, $systemSid, $adminsSid, $installerSid)",
    "  $unsafeRights = [long]0x500D0152",
    "  foreach ($request in $requests) {",
    "    $candidate = $null",
    "    $depth = 0",
    "    $validationRoot = if ([string]::IsNullOrWhiteSpace([string]$request.validationRoot)) { $null } else { [System.IO.Path]::GetFullPath([string]$request.validationRoot) }",
    "    $boundaryReached = $null -eq $validationRoot",
    "    $validationRootEntryParent = if ($validationRoot) { [System.IO.Path]::GetDirectoryName($validationRoot) } else { $null }",
    "    try {",
    "      $candidate = [System.IO.Path]::GetFullPath([string]$request.path)",
    "      while ($candidate) {",
    "        $exists = [System.IO.Directory]::Exists($candidate) -or [System.IO.File]::Exists($candidate)",
    "        if ($exists) {",
    "          $item = Get-Item -LiteralPath $candidate -Force -ErrorAction Stop",
    "          if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { & $writeDiagnostic ([string]$request.label) $depth 'reparse-point' 'not-checked' 'not-checked' '' $false '' '' ''; exit 10 }",
    "          $acl = Get-Acl -LiteralPath $candidate -ErrorAction Stop",
    "          $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
    "          if ($owner -notin $trustedOwners) { & $writeDiagnostic ([string]$request.label) $depth 'owner-not-trusted' 'untrusted' 'not-checked' '' $false '' '' ''; exit 10 }",
    "          foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {",
    "            if ($rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { continue }",
    "            if (($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { continue }",
    "            $sid = $rule.IdentityReference.Value",
    "            $unsafe = ([long]$rule.FileSystemRights -band $unsafeRights)",
    "            if (($sid -notin $trustedSids) -and ($unsafe -ne 0)) { & $writeDiagnostic ([string]$request.label) $depth 'acl-writable-by-untrusted-principal' 'trusted' 'untrusted' ('0x{0:X}' -f $unsafe) ([bool]$rule.IsInherited) '' '' ''; exit 10 }",
    "          }",
    "          # A protected DACL stops inheritance, not rights to alter this entry through its parent.",
    "          if ($validationRoot -and $candidate.Equals($validationRoot, [System.StringComparison]::OrdinalIgnoreCase)) {",
    "            if ($item -isnot [System.IO.DirectoryInfo]) { & $writeDiagnostic ([string]$request.label) $depth 'workspace-boundary-not-directory' 'trusted' 'not-checked' '' $false '' '' ''; exit 10 }",
    "            if (-not $acl.AreAccessRulesProtected) { & $writeDiagnostic ([string]$request.label) $depth 'workspace-boundary-not-protected' 'trusted' 'not-checked' '' $false '' '' ''; exit 10 }",
    "            $boundaryReached = $true",
    "          }",
    "        }",
    "        if ($validationRootEntryParent -and $candidate.Equals($validationRootEntryParent, [System.StringComparison]::OrdinalIgnoreCase)) {",
    "          if (-not $exists -or $item -isnot [System.IO.DirectoryInfo]) { & $writeDiagnostic ([string]$request.label) $depth 'workspace-entry-parent-not-found' 'not-checked' 'not-checked' '' $false '' '' ''; exit 10 }",
    "          break",
    "        }",
    "        $parent = [System.IO.Path]::GetDirectoryName($candidate)",
    "        if (-not $parent -or $parent -eq $candidate) { break }",
    "        $candidate = $parent",
    "        $depth++",
    "      }",
    "      if (-not $boundaryReached) { & $writeDiagnostic ([string]$request.label) $depth 'workspace-boundary-not-found' 'not-checked' 'not-checked' '' $false '' '' ''; exit 10 }",
    "    } catch {",
    "      $commandName = if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) { $_.Exception.CommandName } else { '' }",
    "      $errorId = [regex]::Replace([string]$_.FullyQualifiedErrorId, '[^A-Za-z0-9_.-]', '_')",
    "      if ($errorId.Length -gt 128) { $errorId = $errorId.Substring(0, 128) }",
    "      & $writeDiagnostic ([string]$request.label) $depth 'path-inspection-error' 'unknown' 'not-checked' '' $false $_.Exception.GetType().Name ([string]$commandName) $errorId",
    "      exit 10",
    "    }",
    "  }",
    "} catch {",
    "  $commandName = if ($_.Exception -is [System.Management.Automation.CommandNotFoundException]) { $_.Exception.CommandName } else { '' }",
    "  $errorId = [regex]::Replace([string]$_.FullyQualifiedErrorId, '[^A-Za-z0-9_.-]', '_')",
    "  if ($errorId.Length -gt 128) { $errorId = $errorId.Substring(0, 128) }",
    "  & $writeDiagnostic 'inspector' 0 'inspector-setup-error' 'unknown' 'not-checked' '' $false $_.Exception.GetType().Name ([string]$commandName) $errorId",
    "  exit 10",
    "}",
  ].join("\r\n");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  const inspection = retryTimedOutInspection(() => spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  }));
  const { result, attempts } = inspection;
  if (result.error || result.status !== 0) {
    const diagnosticLine = String(result.stdout || "").split(/\r?\n/).find((line) => line.startsWith("ROOTARK_GUARD:"));
    let diagnostic = null;
    if (diagnosticLine) {
      try {
        diagnostic = JSON.parse(diagnosticLine.slice("ROOTARK_GUARD:".length));
      } catch {}
    }
    let message = "Windows addon build path inspection failed (reason=inspector-process-error)";
    if (diagnostic && typeof diagnostic === "object") {
      const pathLabel = typeof diagnostic.path === "string" && /^[a-z0-9-]{1,48}$/i.test(diagnostic.path)
        ? diagnostic.path
        : "unknown";
      const depth = Number.isInteger(diagnostic.ancestorDepth) && diagnostic.ancestorDepth >= 0
        ? diagnostic.ancestorDepth
        : 0;
      const reasons = new Set([
        "reparse-point",
        "owner-not-trusted",
        "acl-writable-by-untrusted-principal",
        "workspace-boundary-not-directory",
        "workspace-boundary-not-protected",
        "workspace-boundary-not-found",
        "workspace-entry-parent-not-found",
        "path-inspection-error",
        "inspector-setup-error",
      ]);
      const reason = reasons.has(diagnostic.reason) ? diagnostic.reason : "inspector-process-error";
      const fields = [`path=${pathLabel}`, `ancestorDepth=${depth}`, `reason=${reason}`];
      if (["trusted", "untrusted", "not-checked", "unknown"].includes(diagnostic.owner)) fields.push(`owner=${diagnostic.owner}`);
      if (["untrusted", "not-checked"].includes(diagnostic.principal)) fields.push(`principal=${diagnostic.principal}`);
      if (typeof diagnostic.rightsMask === "string" && /^0x[0-9a-f]{1,16}$/i.test(diagnostic.rightsMask)) fields.push(`rights=${diagnostic.rightsMask}`);
      if (typeof diagnostic.inherited === "boolean") fields.push(`inherited=${diagnostic.inherited}`);
      if (typeof diagnostic.errorType === "string" && /^[A-Za-z][A-Za-z0-9]{0,63}$/.test(diagnostic.errorType)) fields.push(`errorType=${diagnostic.errorType}`);
      if (typeof diagnostic.commandName === "string" && /^[A-Za-z][A-Za-z0-9-]{0,63}$/.test(diagnostic.commandName)) fields.push(`command=${diagnostic.commandName}`);
      if (typeof diagnostic.errorId === "string" && /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/.test(diagnostic.errorId)) fields.push(`errorId=${diagnostic.errorId}`);
      message = `Windows addon build path rejected (${fields.join(", ")})`;
    } else {
      message = inspectorFailureMessage(result, attempts);
    }
    const error = new Error(message);
    error.code = "addon_build_path_untrusted";
    error.stack = `${error.name}: ${error.message}`;
    throw error;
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
  const configuredToolchain = configuredWindowsToolchain();
  const runnerWorkspaceRoot = resolveWindowsRunnerWorkspaceRoot();
  const cacheRoot = path.join(process.env.LOCALAPPDATA || "", "node-gyp", "Cache");
  const workspacePaths = [ROOT, __filename, SOURCE, OUT_DIR];
  const workspaceLabels = ["repository-root", "build-script", "native-source", "native-output"];
  assertTrustedBuildDirectories(workspacePaths, workspaceLabels, runnerWorkspaceRoot);

  const buildPaths = [cacheRoot, os.tmpdir()];
  const buildLabels = ["node-gyp-cache", "system-temp"];
  if (configuredToolchain) {
    buildPaths.push(configuredToolchain.root, configuredToolchain.vcDir, configuredToolchain.vcvars);
    buildLabels.push("visual-studio-install", "visual-studio-vc", "visual-studio-vcvars");
  } else {
    buildPaths.push(path.dirname(vswhere));
    buildLabels.push("visual-studio-installer");
  }
  assertTrustedBuildDirectories(
    buildPaths,
    buildLabels
  );
  let vcvars = configuredToolchain?.vcvars;
  if (!vcvars) {
    if (!fs.existsSync(vswhere)) throw new Error("vswhere.exe not found");
    const where = spawnSync(vswhere, ["-all", "-products", "*", "-prerelease", "-find", "VC\\Auxiliary\\Build\\vcvars64.bat"],
      { encoding: "utf8", windowsHide: true });
    vcvars = where.status === 0 ? where.stdout.trim().split(/\r?\n/).find(Boolean) : null;
  }
  if (!vcvars) throw new Error("vcvars64.bat not found");
  if (!configuredToolchain) {
    vcvars = guardDiscoveredWindowsToolchain(vcvars).vcvars;
  }
  let nodeCache = findWindowsNodeCache();
  if (!nodeCache) {
    // Pin the header/lib helper: never resolve an unpinned compiler helper at build time.
    const installCommand = nodeGypInstallCommand();
    const install = spawnSync(installCommand.command, installCommand.args,
      { encoding: "utf8", windowsHide: true });
    if (install.status !== 0) throw new Error(`node-gyp@${NODE_GYP_VERSION} install failed`);
    nodeCache = findWindowsNodeCache();
  }
  if (!nodeCache) throw new Error("node-gyp cache with node_api.h and node.lib not found");
  assertTrustedBuildDirectories([nodeCache.inc, nodeCache.lib], ["node-gyp-headers", "node-gyp-library"]);

  fs.mkdirSync(OUT_DIR, { recursive: true });
  assertTrustedBuildDirectories([OUT_DIR], ["native-output"], runnerWorkspaceRoot);
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-napi-"));
  try {
    assertTrustedBuildDirectories([scratch], ["native-scratch"]);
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
  try {
    console.log(buildAddon());
  } catch (error) {
    if (error.code !== "addon_build_path_untrusted") throw error;
    console.error(error.message);
    process.exitCode = 1;
  }
}

module.exports = { buildAddon, OUTPUT, assertTrustedBuildDirectories, configuredWindowsToolchain, guardDiscoveredWindowsToolchain, nodeGypInstallCommand, retryTimedOutInspection, inspectorFailureMessage, resolveWindowsRunnerWorkspaceRoot };
