"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { assertTrustedBuildDirectories } = require("../scripts/build-root-session-addon");

function addEveryoneModify(directory) {
  const encodedPath = Buffer.from(path.resolve(directory), "utf16le").toString("base64");
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$target = [System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String('" + encodedPath + "'))",
    "$acl = [System.IO.Directory]::GetAccessControl($target)",
    "$everyone = [System.Security.Principal.SecurityIdentifier]::new('S-1-1-0')",
    "$rule = [System.Security.AccessControl.FileSystemAccessRule]::new($everyone, [System.Security.AccessControl.FileSystemRights]::Modify, [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit', [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)",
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

test("issue 392 F152: Windows addon build rejects an ancestor writable by Everyone", {
  skip: process.platform !== "win32",
}, (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-addon-acl-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  assert.equal(addEveryoneModify(directory).status, 0, "disposable ACL fixture must be created");

  let outcome = "missing-check";
  if (typeof assertTrustedBuildDirectories === "function") {
    try {
      assertTrustedBuildDirectories([directory]);
      outcome = "accepted";
    } catch (error) {
      outcome = error.code || "rejected";
    }
  }
  assert.equal(outcome, "addon_build_path_untrusted", "native addon output must fail closed on an unsafe ancestor");
});
