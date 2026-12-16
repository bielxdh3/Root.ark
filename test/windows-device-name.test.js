"use strict";

const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const path = require("node:path");
const test = require("node:test");
const { isReservedWindowsDeviceName } = require("../src/utils/windowsDeviceName");

test("reserved Windows device names remain rejected after extension and trailing-dot normalization", () => {
  for (const name of ["CON", "con.txt", "NUL...", "COM9.log", "LPT³.txt", "CONIN$", "CONOUT$. "]) {
    assert.equal(isReservedWindowsDeviceName(name), true, name);
  }

  for (const name of ["CONSOLE.txt", "COM0", "COM10.txt", "ordinary.txt", "AUXILIARY"]) {
    assert.equal(isReservedWindowsDeviceName(name), false, name);
  }
});

test("long attacker-controlled dotted names are checked within a bounded time", { timeout: 10_000 }, () => {
  const helperPath = path.resolve(__dirname, "../src/utils/windowsDeviceName.js");
  const script = `
    const { isReservedWindowsDeviceName } = require(${JSON.stringify(helperPath)});
    if (isReservedWindowsDeviceName("x" + ".".repeat(48_000) + "x")) process.exit(1);
  `;
  assert.doesNotThrow(() => execFileSync(process.execPath, ["-e", script], { timeout: 1_500 }));
});
