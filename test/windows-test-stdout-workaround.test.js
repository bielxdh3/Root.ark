"use strict";

const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const path = require("node:path");
const test = require("node:test");

const PRELOAD = path.resolve(__dirname, "..", "scripts", "windows-test-stdout-workaround.js").replaceAll("\\", "/");

test("the Windows TAP preload leaves fixture child stdout available", { skip: process.platform !== "win32" }, () => {
  const workerScript = `
    const { spawnSync } = require("node:child_process");
    const child = spawnSync(process.execPath, ["-e", "console.log('fixture stdout'); console.error('fixture stderr');"], {
      encoding: "utf8",
      timeout: 10_000,
      windowsHide: true,
    });
    process.stdout.write(JSON.stringify({ status: child.status, stdout: child.stdout, stderr: child.stderr }));
    if (child.error) process.exitCode = 1;
  `;
  const worker = spawnSync(process.execPath, ["-e", workerScript], {
    encoding: "utf8",
    timeout: 10_000,
    windowsHide: true,
    env: {
      ...process.env,
      NODE_TEST_CONTEXT: "child-v8",
      NODE_OPTIONS: `--require="${PRELOAD}"`,
    },
  });

  assert.equal(worker.status, 0, worker.stderr || worker.error?.message);
  const child = JSON.parse(worker.stdout);
  assert.equal(child.status, 0, child.stderr);
  assert.match(child.stdout, /fixture stdout/);
  assert.match(child.stderr, /fixture stderr/);
});
