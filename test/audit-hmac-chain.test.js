"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { GENESIS_HASH, getAuditHmacKey, signAuditEvent, verifyAuditChain } = require("../src/services/auditHmacChain");

const TEST_KEY = Buffer.from("synthetic-audit-key-for-tests-only-32-bytes");
const FIRST_EVENT = {
  id: "event-1",
  timestamp: "2026-01-01T00:00:00.000Z",
  eventType: "file.view",
  severity: "info",
  actor: { username: "alice" },
  target: { type: "file", id: "fixture" },
  action: "read",
  result: "success",
  details: { name: "notes.txt" },
};

test("audit HMAC configuration requires a long key outside test mode", () => {
  assert.throws(() => getAuditHmacKey({ NODE_ENV: "production" }), { code: "AUDIT_HMAC_KEY_INVALID" });
  assert.throws(() => getAuditHmacKey({ AUDIT_HMAC_KEY: "too-short", NODE_ENV: "test" }), { code: "AUDIT_HMAC_KEY_INVALID" });
  assert.throws(() => getAuditHmacKey({ AUDIT_HMAC_KEY: "REPLACE_ME_WITH_A_SEPARATE_RANDOM_KEY" }), { code: "AUDIT_HMAC_KEY_INVALID" });
  assert.doesNotThrow(() => getAuditHmacKey({ NODE_ENV: "test" }));
});

test("audit event HMAC binds canonical event fields to its sequence and previous hash", () => {
  const first = signAuditEvent(FIRST_EVENT, 1, GENESIS_HASH, TEST_KEY);
  assert.equal(first.seq, 1);
  assert.equal(first.prevHash, "0".repeat(64));
  assert.equal(first.hmac, "1e61f7ca1615d278a190b72ac838e148ebf670be2859d63d45b7ea086f1f3022");

  const second = signAuditEvent({ ...FIRST_EVENT, id: "event-2", action: "download" }, 2, first.hmac, TEST_KEY);
  assert.equal(second.seq, 2);
  assert.equal(second.prevHash, first.hmac);
  assert.doesNotThrow(() => verifyAuditChain([first, second], TEST_KEY));
});

test("audit-chain verification rejects a changed event and a different configuration key", () => {
  const first = signAuditEvent(FIRST_EVENT, 1, GENESIS_HASH, TEST_KEY);
  const second = signAuditEvent({ ...FIRST_EVENT, id: "event-2", action: "download" }, 2, first.hmac, TEST_KEY);

  assert.throws(() => verifyAuditChain([
    first,
    { ...second, details: { name: "tampered.txt" } },
  ], TEST_KEY), /audit.*integrity/i);
  assert.throws(() => verifyAuditChain([first, second], Buffer.from("different-config-key-32-bytes-long")), /audit.*integrity/i);
  assert.throws(() => verifyAuditChain([second], TEST_KEY), /audit.*integrity/i);
});
