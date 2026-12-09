const assert = require("node:assert/strict");
const test = require("node:test");
const { isAccountPasswordAllowed, isPublishedSamplePassword } = require("../src/services/accountPasswordPolicy");

test("account passwords require 16 characters and accept the boundary", () => {
  assert.equal(isAccountPasswordAllowed("x".repeat(15)), false);
  assert.equal(isAccountPasswordAllowed("x".repeat(16)), true);
  assert.equal(isAccountPasswordAllowed("x".repeat(32)), true);
  assert.equal(isAccountPasswordAllowed(null), false);
});

test("published sample passwords remain disallowed", () => {
  assert.equal(isPublishedSamplePassword("admin123"), true);
  assert.equal(isPublishedSamplePassword("user123"), true);
  assert.equal(isPublishedSamplePassword("another-synthetic-password"), false);
  assert.equal(isAccountPasswordAllowed("admin123"), false);
});
