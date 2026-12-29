"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const {
  cleanupTestTempRoot,
  createTestTempRoot,
} = require("../test/support/test-temp-directory");

const repositoryRoot = path.resolve(__dirname, "..");
const testRoot = createTestTempRoot();
const environment = {
  ...process.env,
  ROOTARK_TEST_TMP: testRoot,
  ROOTARK_TEST_TMP_DIR: testRoot,
  ROOTARK_TEST_TMP_ACTIVE: "1",
  TEMP: testRoot,
  TMP: testRoot,
};

if (process.platform === "win32") {
  const localAppData = path.join(testRoot, "AppData", "Local");
  const appData = path.join(testRoot, "AppData", "Roaming");
  const tempDirectory = path.join(localAppData, "Temp");
  fs.mkdirSync(tempDirectory, { recursive: true });
  fs.mkdirSync(appData, { recursive: true });
  environment.USERPROFILE = testRoot;
  environment.LOCALAPPDATA = localAppData;
  environment.APPDATA = appData;
  environment.HOME = testRoot;
  environment.TEMP = tempDirectory;
  environment.TMP = tempDirectory;
} else {
  environment.TMPDIR = testRoot;
}

let exitCode = 1;
try {
  const result = spawnSync(process.execPath, ["--test", ...process.argv.slice(2)], {
    cwd: repositoryRoot,
    env: environment,
    stdio: "inherit",
    windowsHide: true,
  });
  if (result.error) {
    process.stderr.write("ROOTARK_TEST_RUNNER_FAILED\n");
  } else if (typeof result.status === "number") {
    exitCode = result.status;
  }
} finally {
  try {
    cleanupTestTempRoot();
  } catch {
    process.stderr.write("ROOTARK_TEST_TEMP_CLEANUP_FAILED\n");
    exitCode = 1;
  }
}

process.exitCode = exitCode;
