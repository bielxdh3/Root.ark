"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const addonBuild = require("../scripts/build-root-session-addon");
const { assertTrustedBuildDirectories } = addonBuild;
const { resolveWindowsRunnerWorkspaceRoot } = addonBuild;

function addEveryoneModify(directory, inheritOnly = false) {
  const encodedPath = Buffer.from(path.resolve(directory), "utf16le").toString("base64");
  const propagation = inheritOnly ? "InheritOnly" : "None";
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$target = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('" + encodedPath + "'))",
    "$acl = [System.IO.Directory]::GetAccessControl($target)",
    "$everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')",
    "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($everyone, [System.Security.AccessControl.FileSystemRights]::Modify, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [System.Security.AccessControl.PropagationFlags]::" + propagation + ", [System.Security.AccessControl.AccessControlType]::Allow)",
    "$acl.AddAccessRule($rule)",
    "[System.IO.Directory]::SetAccessControl($target, $acl)",
  ].join("; ");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  return spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  });
}

function addEveryoneDeleteChild(directory) {
  const encodedPath = Buffer.from(path.resolve(directory), "utf16le").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$target = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('" + encodedPath + "'))",
    "$acl = [System.IO.Directory]::GetAccessControl($target)",
    "$everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')",
    "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($everyone, [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles, [System.Security.AccessControl.InheritanceFlags]::None, [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)",
    "$acl.AddAccessRule($rule)",
    "[System.IO.Directory]::SetAccessControl($target, $acl)",
  ].join("; ");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  return spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  });
}

function protectDirectoryDacl(directory) {
  const encodedPath = Buffer.from(path.resolve(directory), "utf16le").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$target = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('" + encodedPath + "'))",
    "$acl = [System.IO.Directory]::GetAccessControl($target)",
    "$acl.SetAccessRuleProtection($true, $true)",
    "[System.IO.Directory]::SetAccessControl($target, $acl)",
    "$verified = [System.IO.Directory]::GetAccessControl($target)",
    "if (-not $verified.AreAccessRulesProtected) { throw 'directory DACL protection was not applied' }",
  ].join("; ");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  return spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  });
}

function addTrustedInstallerModify(directory) {
  const encodedPath = Buffer.from(path.resolve(directory), "utf16le").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$target = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('" + encodedPath + "'))",
    "$acl = [System.IO.Directory]::GetAccessControl($target)",
    "$installer = [System.Security.Principal.NTAccount]::new('NT SERVICE', 'TrustedInstaller').Translate([System.Security.Principal.SecurityIdentifier])",
    "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($installer, [System.Security.AccessControl.FileSystemRights]::Modify, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)",
    "$acl.AddAccessRule($rule)",
    "[System.IO.Directory]::SetAccessControl($target, $acl)",
  ].join("; ");
  const encodedCommand = Buffer.from(script, "utf16le").toString("base64");
  return spawnSync("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodedCommand], {
    encoding: "utf8",
    windowsHide: true,
    timeout: 20_000,
  });
}

function createDisposableBuildAclDirectory(t, prefix) {
  const profileRoot = fs.realpathSync(os.homedir());
  const directory = path.resolve(profileRoot, `${prefix}-${crypto.randomUUID()}`);
  assert.ok(directory.toLowerCase().startsWith(`${profileRoot.toLowerCase()}${path.sep}`));
  assert.ok(path.basename(directory).startsWith(`${prefix}-`));
  assert.equal(fs.existsSync(directory), false, "disposable ACL fixture path must be new");
  t.after(() => {
    if (!fs.existsSync(directory)) return;
    const resolvedDirectory = fs.realpathSync(directory);
    assert.ok(resolvedDirectory.toLowerCase().startsWith(`${profileRoot.toLowerCase()}${path.sep}`),
      "cleanup target must remain under the task-owned profile fixture root");
    assert.ok(path.basename(resolvedDirectory).startsWith(`${prefix}-`), "cleanup target must keep the task-owned prefix");
    fs.rmSync(resolvedDirectory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  ensureWindowsChunkUploadRoot(directory);
  return directory;
}

test("issue 392 F152: Windows servicing ACL is trusted on a disposable toolchain file", {
  skip: process.platform !== "win32",
}, (t) => {
  const directory = createDisposableBuildAclDirectory(t, "rootark-addon-acl");
  const toolchainFile = path.join(directory, "toolchain-probe.exe");
  fs.writeFileSync(toolchainFile, "disposable toolchain ACL probe\n", "utf8");
  assert.equal(addTrustedInstallerModify(directory).status, 0, "TrustedInstaller ACL fixture must be created");
  assert.doesNotThrow(() => assertTrustedBuildDirectories([toolchainFile], ["trusted-installer-toolchain-file"]),
    "TrustedInstaller may service the Windows toolchain without making it writable by ordinary principals");
});

test("issue 392 F152: a vswhere-selected toolchain path is accepted or rejected by ACL", {
  skip: process.platform !== "win32",
}, (t) => {
  const directory = createDisposableBuildAclDirectory(t, "rootark-discovered-vs");
  const vcvars = path.join(directory, "VC", "Auxiliary", "Build", "vcvars64.bat");
  fs.mkdirSync(path.dirname(vcvars), { recursive: true });
  fs.writeFileSync(vcvars, "@echo off\r\n", "utf8");
  assert.deepEqual(addonBuild.guardDiscoveredWindowsToolchain(vcvars), {
    root: path.resolve(directory),
    vcDir: path.resolve(directory, "VC"),
    vcvars: path.resolve(vcvars),
  }, "a protected disposable toolchain path must pass the same guard");
  assert.equal(addEveryoneModify(directory).status, 0, "disposable untrusted toolchain ACL fixture must be created");
  assert.throws(() => addonBuild.guardDiscoveredWindowsToolchain(vcvars), (error) => {
    assert.equal(error.code, "addon_build_path_untrusted");
    assert.match(error.message, /path=visual-studio-install/);
    assert.match(error.message, /reason=acl-writable-by-untrusted-principal/);
    return true;
  });
});

test("issue 392 F152: Windows addon build rejects unsafe ancestors with sanitized diagnostics", {
  skip: process.platform !== "win32",
}, (t) => {
  const profileRoot = os.homedir();
  let profileFailure;
  try {
    assertTrustedBuildDirectories([profileRoot], ["user-profile"]);
  } catch (error) {
    profileFailure = error;
  }
  if (profileFailure) {
    assert.equal(profileFailure.code, "addon_build_path_untrusted");
    assert.match(profileFailure.message, /path=user-profile/);
    assert.match(profileFailure.message, /ancestorDepth=\d+/);
    assert.doesNotMatch(profileFailure.message, /errorType=RuntimeException.*errorId=[A-Za-z0-9_.-]*FormatXmlUpdateException/, "the Windows PowerShell security module must load before ACL validation");
    assert.match(profileFailure.message, /reason=(owner-not-trusted|acl-writable-by-untrusted-principal|reparse-point)/);
    assert.equal(profileFailure.message.includes(path.resolve(profileRoot)), false, "diagnostic must not include the absolute profile path");
    assert.equal(/(?:[A-Za-z]:\\|\\\\)/.test(profileFailure.stack), false, "guard stack must not expose absolute paths");
    return;
  }

  const directory = path.join(profileRoot, `rootark-addon-acl-${crypto.randomUUID()}`);
  t.after(() => fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  ensureWindowsChunkUploadRoot(directory);
  assert.doesNotThrow(() => assertTrustedBuildDirectories([directory], ["protected-fixture"]), "the hardened disposable parent should be accepted");
  assert.equal(addEveryoneModify(directory, true).status, 0, "disposable inherit-only ACL fixture must be created");
  assert.doesNotThrow(() => assertTrustedBuildDirectories([directory], ["inherit-only-fixture"]), "inherit-only ACEs do not apply to the checked directory");
  const inheritedFile = path.join(directory, "inherited-everyone.txt");
  fs.writeFileSync(inheritedFile, "disposable inherited ACL probe\n", "utf8");
  let inheritedFailure;
  try { assertTrustedBuildDirectories([inheritedFile], ["inherited-everyone-fixture"]); }
  catch (error) { inheritedFailure = error; }
  assert.ok(inheritedFailure, "an inherited ACE that applies to a child file must fail closed");
  assert.match(inheritedFailure.message, /reason=acl-writable-by-untrusted-principal/);
  assert.equal(addEveryoneModify(directory).status, 0, "disposable ACL fixture must be created");

  let failure;
  try { assertTrustedBuildDirectories([directory], ["everyone-acl-fixture"]); }
  catch (error) { failure = error; }
  assert.ok(failure, "native addon output must fail closed on an unsafe ancestor");
  assert.equal(failure.code, "addon_build_path_untrusted");
  assert.match(failure.message, /path=everyone-acl-fixture/);
  assert.match(failure.message, /ancestorDepth=0/);
  assert.match(failure.message, /reason=acl-writable-by-untrusted-principal/);
  assert.equal(failure.message.includes(path.resolve(directory)), false, "diagnostic must not include the absolute fixture path");
  assert.equal(/(?:[A-Za-z]:\\|\\\\)/.test(failure.stack), false, "guard stack must not expose absolute paths");
});

test("issue 392 F152: a protected leaf still rejects unsafe parent child-entry rights", {
  skip: process.platform !== "win32",
}, (t) => {
  const root = createDisposableBuildAclDirectory(t, "rootark-protected-leaf-parent");
  assert.equal(protectDirectoryDacl(root).status, 0, "disposable runner workspace boundary must be protected");
  const parent = path.join(root, "parent");
  const leaf = path.join(parent, "leaf");
  fs.mkdirSync(leaf, { recursive: true });

  assert.equal(addEveryoneDeleteChild(parent).status, 0, "disposable parent delete-child ACL must be created");
  assert.equal(protectDirectoryDacl(leaf).status, 0, "disposable leaf DACL must be protected from inheritance");

  let failure;
  try { assertTrustedBuildDirectories([leaf], ["protected-leaf-parent"], root); }
  catch (error) { failure = error; }

  assert.ok(failure, "a protected leaf must not hide unsafe rights on its parent entry");
  assert.equal(failure.code, "addon_build_path_untrusted");
  assert.match(failure.message, /path=protected-leaf-parent/);
  assert.match(failure.message, /ancestorDepth=1/);
  assert.match(failure.message, /reason=acl-writable-by-untrusted-principal/);
  assert.match(failure.message, /rights=0x40\b/);
});

test("issue 392 F152: runner workspace boundary requires consistent runner paths", {
  skip: process.platform !== "win32",
}, () => {
  const environment = {
    RUNNER_WORKSPACE: "D:\\a\\Root.ark",
    GITHUB_WORKSPACE: "D:\\a\\Root.ark\\Root.ark",
    RUNNER_TEMP: "D:\\a\\_temp",
  };
  assert.equal(resolveWindowsRunnerWorkspaceRoot(environment), "D:\\a\\Root.ark");
  assert.throws(() => resolveWindowsRunnerWorkspaceRoot({
    ...environment,
    GITHUB_WORKSPACE: "D:\\outside\\Root.ark",
  }), (error) => {
    assert.equal(error.code, "addon_build_path_untrusted");
    assert.match(error.message, /reason=invalid-runner-workspace-boundary/);
    return true;
  });
});

test("issue 392 F152: unsafe workspace entry-parent rights are rejected", {
  skip: process.platform !== "win32",
}, (t) => {
  const fixtureRoot = createDisposableBuildAclDirectory(t, "rootark-workspace-boundary");
  const boundary = path.join(fixtureRoot, "workspace");
  const parent = path.join(boundary, "parent");
  const leaf = path.join(parent, "leaf");
  fs.mkdirSync(leaf, { recursive: true });
  ensureWindowsChunkUploadRoot(boundary);
  assert.equal(protectDirectoryDacl(boundary).status, 0, "disposable runner workspace boundary must be protected");
  assert.equal(addEveryoneDeleteChild(fixtureRoot).status, 0, "disposable ACL above the runner boundary must be created");
  assert.equal(protectDirectoryDacl(leaf).status, 0, "disposable leaf DACL must be protected from inheritance");

  assert.throws(() => assertTrustedBuildDirectories([leaf], ["boundary-leaf"], boundary), (error) => {
    assert.equal(error.code, "addon_build_path_untrusted");
    assert.match(error.message, /path=boundary-leaf/);
    assert.match(error.message, /ancestorDepth=3/);
    assert.match(error.message, /reason=acl-writable-by-untrusted-principal/);
    assert.match(error.message, /rights=0x40\b/);
    return true;
  }, "the guard must reject unsafe rights on the runner workspace root's entry parent");
});

test("issue 392 F152: a runner boundary cannot bless a path outside its root", {
  skip: process.platform !== "win32",
}, (t) => {
  const fixtureRoot = createDisposableBuildAclDirectory(t, "rootark-outside-boundary");
  const boundary = path.join(fixtureRoot, "workspace");
  const outside = path.join(fixtureRoot, "outside");
  fs.mkdirSync(boundary);
  fs.mkdirSync(outside);
  ensureWindowsChunkUploadRoot(boundary);
  assert.equal(protectDirectoryDacl(boundary).status, 0, "disposable runner workspace boundary must be protected");
  assert.equal(addEveryoneDeleteChild(fixtureRoot).status, 0, "disposable unsafe parent ACL must be created");

  assert.throws(() => assertTrustedBuildDirectories([outside], ["outside-boundary"], boundary), (error) => {
    assert.equal(error.code, "addon_build_path_untrusted");
    assert.match(error.message, /path=outside-boundary/);
    assert.match(error.message, /reason=path-outside-validation-root/);
    assert.equal(error.message.includes(path.resolve(fixtureRoot)), false, "diagnostic must not include the absolute fixture path");
    return true;
  });
});
