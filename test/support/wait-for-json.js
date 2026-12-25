"use strict";
const fs = require("node:fs");

async function waitForJson(filename, { child, stderr }) {
  for (let i = 0; i < 150; i++) {
    // Sample the exit before reading: a CLI that already exited has finished writing.
    const exited = child.exitCode !== null;
    if (fs.existsSync(filename)) {
      try {
        return JSON.parse(fs.readFileSync(filename, "utf8"));
      } catch (error) {
        // The writer may still be filling the file.
        if (exited || !(error instanceof SyntaxError)) throw error;
      }
    }
    if (exited) throw Error("CLI early exit: " + stderr());
    await new Promise((resolve) => setTimeout(resolve, 70));
  }
  throw Error("CLI no file " + filename + ": " + stderr());
}

module.exports = { waitForJson };
