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

const { revokeMembershipThenCommit } = require("../src/routes/groups");

function seedGroups(t) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-394-groups-rollback-"));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const filePath = path.join(directory, "groups.json");
  const manifest = { groupId: "team", epoch: 3, wraps: [{ username: "agent" }, { username: "peer" }] };
  fs.writeFileSync(filePath, JSON.stringify({
    version: 1,
    groups: { team: { id: "team", name: "team", members: ["agent", "peer"], keyEpoch: 3, keyManifest: manifest } },
  }));
  return { filePath, manifest };
}

test("a rejected account deletion restores group membership and the current key manifest", (t) => {
  const { filePath, manifest } = seedGroups(t);
  const store = new AtomicGroupsStore(filePath);
  let revokedBeforeCommit = false;

  assert.throws(() => revokeMembershipThenCommit(store, "agent", () => {
    revokedBeforeCommit = !store.isMember("agent", ["team"]);
    throw new Error("User deletion storage revision conflict");
  }, () => true), /User deletion storage revision conflict/);

  assert.equal(revokedBeforeCommit, true);
  const persisted = new AtomicGroupsStore(filePath).get("team");
  assert.deepEqual(persisted.members, ["agent", "peer"]);
  assert.equal(persisted.keyEpoch, 3);
  assert.deepEqual(persisted.keyManifest, manifest);
});

test("a failed account deletion stays revoked when the account may already be gone", (t) => {
  const { filePath } = seedGroups(t);
  for (const isAccountActive of [() => false, () => { throw new Error("unreadable"); }]) {
    const store = new AtomicGroupsStore(filePath);
    assert.throws(() => revokeMembershipThenCommit(store, "agent", () => {
      throw new Error("legacy users file write failed");
    }, isAccountActive), /legacy users file write failed/);
    assert.equal(new AtomicGroupsStore(filePath).isMember("agent", ["team"]), false);
  }
});

test("a committed account deletion keeps the revocation", (t) => {
  const { filePath } = seedGroups(t);
  const store = new AtomicGroupsStore(filePath);
  revokeMembershipThenCommit(store, "agent", () => {}, () => { throw new Error("must not be consulted"); });
  const persisted = new AtomicGroupsStore(filePath).get("team");
  assert.deepEqual(persisted.members, ["peer"]);
  assert.equal(persisted.keyManifest, null);
});
