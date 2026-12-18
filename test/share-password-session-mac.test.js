"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { getSharePasswordSessionMac } = require("../src/services/sharePasswordSessionMac");

test("share password sessions use a deterministic purpose-specific HMAC key", () => {
  const secret = "fixture-secret-with-at-least-thirty-two-bytes";
  const first = getSharePasswordSessionMac(secret, "link-token", "password-hash", 1_900_000_000_000);
  const same = getSharePasswordSessionMac(secret, "link-token", "password-hash", 1_900_000_000_000);
  const otherPassword = getSharePasswordSessionMac(secret, "link-token", "other-hash", 1_900_000_000_000);
  const otherSecret = getSharePasswordSessionMac(`${secret}!`, "link-token", "password-hash", 1_900_000_000_000);

  assert.equal(first.length, 32);
  assert.deepEqual(same, first);
  assert.notDeepEqual(otherPassword, first);
  assert.notDeepEqual(otherSecret, first);
});
