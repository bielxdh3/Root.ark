"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const protocol = require("../sync-client/rootark-sync-protocol");
const { SyncEngine } = require("../sync-client/rootark-sync-engine");
const { createOpaqueSyncAdapter } = require("../public/client/rootark-sync-adapter");

test("#67: recovery-capacity rejection keeps the same client operation pending until a successful retry", async (t) => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), "rootark-67-recovery-capacity-client-"));
  t.after(() => fs.rm(directory, { recursive: true, force: true }));

  const rootDir = path.join(directory, "device");
  const pushes = [];
  let capacityAvailable = false;
  const adapter = createOpaqueSyncAdapter({
    baseUrl: "https://sync.example.test",
    fetchImpl: async (url, options) => {
      const method = options.method || "GET";
      if (url.endsWith("/sync/v1/objects") && method === "POST") {
        const envelope = JSON.parse(options.body);
        pushes.push(envelope);
        if (!capacityAvailable) {
          return new Response(JSON.stringify({
            error: "Recovery capacity is full",
            code: "SYNC_RECOVERY_CAPACITY",
          }), { status: 507, headers: { "Content-Type": "application/json" } });
        }
        return new Response(JSON.stringify({ protocolVersion: 2 }), {
          status: 201, headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/sync/v1/objects") && method === "GET") {
        return new Response(JSON.stringify({ protocolVersion: 2, objects: [] }), {
          status: 200, headers: { "Content-Type": "application/json" },
        });
      }
      throw new Error(`Unexpected simulated sync request: ${method} ${url}`);
    },
  });
  const key = crypto.randomBytes(32);
  const engine = await new SyncEngine({
    rootDir,
    adapter,
    deviceId: "device-a",
    keyEpoch: "epoch-1",
    compartmentId: "private",
    fileKey: key,
  }).open();
  const operation = protocol.createOperation({
    operation: "create",
    operationId: "capacity-retry-operation",
    objectId: "capacity-retry-object",
    fileId: "capacity-retry-file",
    versionId: "capacity-retry-version",
    deviceId: "device-a",
    keyEpoch: "epoch-1",
    compartmentId: "private",
    revision: { counter: 1, deviceId: "device-a" },
    baseRevision: null,
    metadata: { path: "pending.txt" },
    plaintext: Buffer.from("pending local operation"),
    fileKey: key,
  });
  await engine.journal.enqueue(operation);

  let successfulRuns = 0;
  let acknowledgements = 0;
  const markSeen = engine.journal.markSeen.bind(engine.journal);
  engine.journal.markSeen = async (operationId, ...args) => {
    if (operationId === operation.operationId) acknowledgements += 1;
    return markSeen(operationId, ...args);
  };

  await assert.rejects(engine.syncOnce(), (error) =>
    error.status === 507 && error.payload?.code === "SYNC_RECOVERY_CAPACITY");
  const pendingAfterRejection = await engine.journal.recover();
  assert.equal(pushes.length, 1, "the capacity response must not trigger an immediate retry");
  assert.equal(pushes[0].operationId, operation.operationId);
  assert.deepEqual(pendingAfterRejection.map((item) => item.operationId), [operation.operationId]);
  assert.equal(engine.journal.hasSeen(operation.operationId), false,
    "the refused operation must not be durably acknowledged");
  assert.equal(successfulRuns, 0, "a refused operation must not produce a success result");
  assert.equal(acknowledgements, 0, "a refused operation must not emit an acknowledgement");

  capacityAvailable = true;
  const result = await engine.syncOnce();
  successfulRuns += 1;

  assert.equal(pushes.length, 2);
  assert.deepEqual(pushes[1], pushes[0], "retry must send the exact same operation envelope");
  assert.equal(result.pushed, 1);
  assert.equal(successfulRuns, 1);
  assert.equal(acknowledgements, 1, "the successful retry must acknowledge exactly once");
  assert.equal(engine.journal.hasSeen(operation.operationId), true);
  assert.deepEqual(await engine.journal.recover(), [], "the acknowledged operation must leave the pending queue");
});
