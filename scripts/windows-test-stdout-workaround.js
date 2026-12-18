"use strict";

// Node 22 on Windows can confuse non-ASCII console writes with its internal
// test-worker IPC on stdout. Keep worker console output on stderr so TAP stays
// intact on stdout and the canonical runner can still validate every test.
if (process.platform === "win32" && process.env.NODE_TEST_CONTEXT === "child-v8"
  && process.env.ROOTARK_TEST_WORKER_STDOUT_REDIRECT !== "1") {
  // Descendant fixture processes inherit NODE_TEST_CONTEXT but must keep their own stdout contract.
  process.env.ROOTARK_TEST_WORKER_STDOUT_REDIRECT = "1";
  const { Console } = require("node:console");
  global.console = new Console({ stdout: process.stderr, stderr: process.stderr });
}
