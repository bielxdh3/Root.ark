"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

const { syncAuditActor, syncAuditDetails } = require("../src/services/syncAuditProvenance");

test("issue 67 audit actor preserves only a valid authenticated session epoch", () => {
  assert.deepEqual(syncAuditActor({
    username: "alice",
    role: "user",
    sessionVersion: 7,
  }), {
    username: "alice",
    role: "user",
    sessionVersion: 7,
  });
});

test("issue 67 audit actor omits invalid session epochs", () => {
  assert.deepEqual(syncAuditActor({ username: "alice", role: "user", sessionVersion: -1 }), {
    username: "alice",
    role: "user",
  });
});

test("issue 67 audit details preserve the authenticated session epoch", () => {
  assert.deepEqual(syncAuditDetails({ reason: "destructive_burst" }, { sessionVersion: 9 }), {
    reason: "destructive_burst",
    sessionVersion: 9,
  });
});

test("issue 67 audit details omit invalid session epochs", () => {
  assert.deepEqual(syncAuditDetails({ reason: "destructive_burst" }, { sessionVersion: "9" }), {
    reason: "destructive_burst",
  });
});
