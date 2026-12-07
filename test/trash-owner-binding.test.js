const assert = require("node:assert/strict");
const test = require("node:test");
const { isTrashOwner } = require("../services/trashOwnerBinding");

test("trash ownership requires an exact username and a valid matching session generation", () => {
  const owner = { username: "fixture-owner", sessionVersion: 0 };
  const item = { deletedBy: owner.username, metadata: { deleterSessionVersion: 0 } };
  assert.equal(isTrashOwner(owner, item), true);
  assert.equal(isTrashOwner({ ...owner, sessionVersion: 1 }, item), false);
  assert.equal(isTrashOwner({ ...owner, username: "other" }, item), false);
  assert.equal(isTrashOwner(owner, { deletedBy: owner.username }), false);
  assert.equal(isTrashOwner(owner, { ...item, metadata: { deleterSessionVersion: "0" } }), false);
  assert.equal(isTrashOwner({}, {}), false);
});
