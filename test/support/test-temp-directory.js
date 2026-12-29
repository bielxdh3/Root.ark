"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { ensureWindowsChunkUploadRoot } =
  require("../../services/chunkUploadWindowsAcl");

let activeRoot = null;
let activeRootIdentity = null;
let exitCleanupRegistered = false;
const inheritedManagedRoot = process.env.ROOTARK_TEST_TMP_ACTIVE === "1"
  ? canonicalDirectory(process.env.ROOTARK_TEST_TMP)
  : "";

function canonicalDirectory(directory) {
  if (typeof directory !== "string" || !path.isAbsolute(directory)) {
    throw Error("INVALID_TEST_TEMP_ROOT");
  }
  const canonical = fs.realpathSync.native(path.resolve(directory));
  const info = fs.lstatSync(canonical);
  if (!info.isDirectory() || info.isSymbolicLink()
    || (process.platform === "win32"
      && path.resolve(directory).toLowerCase() !== canonical.toLowerCase())
    || (process.platform !== "win32" && path.resolve(directory) !== canonical)) {
    throw Error("INVALID_TEST_TEMP_ROOT");
  }
  return canonical;
}

function createPrivateDirectory(parent, prefix) {
  if (typeof prefix !== "string" || !/^[a-zA-Z0-9-]{1,65}$/.test(prefix)) {
    throw Error("INVALID_TEST_TEMP_PREFIX");
  }
  // Keep Windows ACL command lines bounded; callers may supply descriptive labels.
  const directoryPrefix = process.platform === "win32" && prefix.length > 2 ? "t-" : prefix;
  const directory = path.join(parent, directoryPrefix + crypto.randomBytes(10).toString("hex"));
  if (fs.existsSync(directory)) throw Error("TEST_TEMP_DIRECTORY_EXISTS");
  if (process.platform === "win32") {
    ensureWindowsChunkUploadRoot(directory);
  } else {
    try {
      fs.mkdirSync(directory, { mode: 0o700 });
      fs.chmodSync(directory, 0o700);
    } catch {
      try {
        if (fs.existsSync(directory)) {
          const info = fs.lstatSync(directory);
          if (info.isDirectory() && !info.isSymbolicLink()) {
            fs.rmSync(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
          }
        }
      } catch {}
      throw Error("TEST_TEMP_DIRECTORY_CREATE_FAILED");
    }
  }
  return directory;
}

function configuredBase() {
  return process.env.ROOTARK_TEST_TMP || process.env.ROOTARK_TEST_TMP_DIR || "";
}

function registerExitCleanup() {
  if (exitCleanupRegistered) return;
  exitCleanupRegistered = true;
  process.once("exit", () => {
    try {
      cleanupTestTempRoot();
    } catch {
      process.exitCode = 1;
      try { process.stderr.write("ROOTARK_TEST_TEMP_CLEANUP_FAILED\n"); } catch {}
    }
  });
}

function testTempRoot() {
  if (inheritedManagedRoot) return inheritedManagedRoot;
  if (activeRoot) return activeRoot;

  const configured = configuredBase();
  const candidates = configured
    ? [configured]
    : [os.tmpdir(), process.platform === "win32" ? process.env.LOCALAPPDATA : ""];
  for (const candidate of candidates) {
    if (typeof candidate !== "string" || !candidate) continue;
    try {
      // Keep nested Windows fixture paths short: ACL verification embeds the
      // full path in a bounded PowerShell command line.
      const root = createPrivateDirectory(canonicalDirectory(candidate), "r-");
      const identity = directoryIdentity(root);
      activeRoot = root;
      activeRootIdentity = identity;
      registerExitCleanup();
      return activeRoot;
    } catch {
      if (configured) break;
    }
  }
  throw Error("UNTRUSTED_TEST_TEMP_ROOT");
}

function directoryIdentity(directory) {
  const info = fs.lstatSync(directory, { bigint: true });
  if (!info.isDirectory() || info.isSymbolicLink()) throw Error("TEST_TEMP_ROOT_CHANGED");
  return [info.dev, info.ino, info.birthtimeNs].join(":");
}

function createTestTempDirectory(prefix) {
  return createPrivateDirectory(testTempRoot(), prefix);
}

function cleanupTestTempRoot() {
  if (!activeRoot) return;
  const root = activeRoot;
  let currentIdentity;
  try {
    currentIdentity = directoryIdentity(root);
  } catch (error) {
    if (error?.code === "ENOENT") {
      activeRoot = null;
      activeRootIdentity = null;
      return;
    }
    throw error;
  }
  if (currentIdentity !== activeRootIdentity) {
    throw Error("TEST_TEMP_ROOT_CHANGED");
  }
  fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  if (fs.existsSync(root)) throw Error("TEST_TEMP_CLEANUP_FAILED");
  activeRoot = null;
  activeRootIdentity = null;
}

module.exports = {
  cleanupTestTempRoot,
  createTestTempDirectory,
  createTestTempRoot: testTempRoot,
  testTempRoot,
};
