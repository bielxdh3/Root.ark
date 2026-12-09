const assert = require("node:assert/strict");
const test = require("node:test");
const {
  PUBLISHED_SAMPLE_PASSWORDS,
  isAccountPasswordAllowed,
  isPublishedSamplePassword,
} = require("../src/services/accountPasswordPolicy");

test("account passwords require at least 16 characters", () => {
  assert.equal(isAccountPasswordAllowed("x".repeat(15)), false);
  assert.equal(isAccountPasswordAllowed("x".repeat(16)), true);
  assert.equal(isAccountPasswordAllowed("x".repeat(32)), true);
  assert.equal(isAccountPasswordAllowed(null), false);
});

test("published sample passwords remain disallowed", () => {
  assert.ok(PUBLISHED_SAMPLE_PASSWORDS.length > 0);
  for (const password of PUBLISHED_SAMPLE_PASSWORDS) {
    assert.equal(isPublishedSamplePassword(password), true);
    assert.equal(isAccountPasswordAllowed(password), false);
  }
  assert.equal(isAccountPasswordAllowed("another-synthetic-password"), true);
});
