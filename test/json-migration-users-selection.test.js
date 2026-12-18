"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { selectUsersForMigration } = require("../db/jsonMigrationUsers");

test("JSON migration refuses divergent populated user stores", () => {
  assert.throws(() => selectUsersForMigration(
    [{ username: "local-user", password: "local-hash" }],
    [{ username: "legacy-user", password: "legacy-hash" }],
  ), /Conflicting users\.local\.json and users\.json/);
});

test("JSON migration accepts identical stores and keeps established local precedence", () => {
  const localUsers = [{ username: "alice", password: "same", role: "user" }];
  const sameUsers = [{ role: "user", password: "same", username: "alice" }];
  assert.equal(selectUsersForMigration(localUsers, sameUsers), localUsers);
});

test("JSON migration falls back when the local user store is empty", () => {
  const users = [{ username: "alice", password: "hash" }];
  assert.equal(selectUsersForMigration([], users), users);
});
