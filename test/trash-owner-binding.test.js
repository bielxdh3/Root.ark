const assert = require("node:assert/strict");
const test = require("node:test");
const { isTrashOwner } = require("../services/trashOwnerBinding");

test("trash ownership follows the account, not its session generation", () => {
  const owner = { username: "fixture-owner", sessionVersion: 0 };
  const item = { deletedBy: owner.username, deletedAt: "2026-01-02T00:00:00.000Z", metadata: { deleterSessionVersion: 0 } };
  assert.equal(isTrashOwner(owner, item), true);
  // Logout, password, 2FA and permission changes bump the generation.
  assert.equal(isTrashOwner({ ...owner, sessionVersion: 3 }, item), true);
  assert.equal(isTrashOwner(owner, item, "2026-01-01T00:00:00.000Z"), true);
  // The name was recreated after the deletion.
  assert.equal(isTrashOwner(owner, item, "2026-01-03T00:00:00.000Z"), false);
  assert.equal(isTrashOwner({ ...owner, username: "other" }, item), false);
  assert.equal(isTrashOwner({}, {}), false);
});
