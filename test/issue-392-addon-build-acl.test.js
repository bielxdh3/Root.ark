"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");

const { assertTrustedBuildDirectories } = require("../scripts/build-root-session-addon");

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
