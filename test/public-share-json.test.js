"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { capabilityStorageKey, publicLinkStorageKey } = require("../db/capabilityTokenStorage");
const { publicShareJsonKey, publicShareEntryKey, publicShareTokenDigest } = require("./support/publicShareJson");

test("capability JSON lookup prefers the reserved C prefix over legacy hex tokens", () => {
  const token = `C${"a".repeat(47)}`;
  const storageKey = capabilityStorageKey(token);
  const entries = { [storageKey]: { shareKind: "capability-v1" } };

  assert.equal(publicShareJsonKey(token), storageKey);
  assert.equal(publicShareEntryKey(entries, token), storageKey);
});

test("marker-prefixed in-memory updates take precedence over a persisted snapshot", () => {
  const token = `C${"b".repeat(47)}`;
  const storageKey = capabilityStorageKey(token);
  const persisted = { version: "persisted" };
  const current = { version: "current" };
  const entries = { [storageKey]: persisted, [`$${token}`]: current };

  assert.equal(publicShareEntryKey(entries, token), `$${token}`);
  assert.equal(entries[publicShareEntryKey(entries, token)], current);
});

test("legacy JSON writes use a domain-separated verifier and read prior SHA-256 entries", () => {
  const token = "b".repeat(48);
  const storageKey = publicLinkStorageKey(token);
  const previousDigest = publicShareTokenDigest(token);

  assert.equal(publicShareJsonKey(token), storageKey);
  assert.equal(publicShareEntryKey({ [storageKey]: { version: "current" } }, token), storageKey);
  assert.equal(publicShareEntryKey({ [previousDigest]: { version: "previous" } }, token), previousDigest);
});
