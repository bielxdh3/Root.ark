const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const { AtomicGroupsStore } = require("../src/routes/groups");

test("removing a deleted account from groups revokes persisted membership and stale key wraps", (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-394-groups-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const filePath = path.join(directory, "groups.json");
  const groupId = "retained-resource";
  fs.writeFileSync(filePath, JSON.stringify({
    version: 1,
    groups: {
      [groupId]: {
        id: groupId,
        name: "shared",
        members: ["agent"],
        keyEpoch: 4,
        keyManifest: { groupId, epoch: 4, wraps: [{ username: "agent" }] },
      },
    },
  }));

  const store = new AtomicGroupsStore(filePath);
  assert.equal(store.removeMember("agent"), 1);

  const persisted = new AtomicGroupsStore(filePath);
  assert.equal(persisted.isMember("agent", [groupId]), false);
  assert.deepEqual(persisted.get(groupId).members, []);
  assert.equal(persisted.get(groupId).keyEpoch, 5);
  assert.equal(persisted.get(groupId).keyManifest, null);
  assert.equal(persisted.removeMember("missing-account"), 0);
});
