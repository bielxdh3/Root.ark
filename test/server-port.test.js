"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

let parsePort;
try {
  ({ parsePort } = require("../services/serverPort"));
} catch {
  // Keep the RED result an assertion about the missing behavior, not a module-load error.
}

test("issue 392 F149: PORT defaults safely, accepts valid boundaries, and rejects invalid values", () => {
  assert.equal(typeof parsePort, "function", "server must validate PORT before listening");
  assert.equal(parsePort(undefined), 3000);
  assert.equal(parsePort(""), 3000);
  assert.equal(parsePort("0"), 0);
  assert.equal(parsePort("1"), 1);
  assert.equal(parsePort("65535"), 65535);
  for (const value of ["-1", "65536", "1.5", "not-a-port", " "]) {
    assert.throws(() => parsePort(value), { code: "ERR_INVALID_PORT" });
  }
});
