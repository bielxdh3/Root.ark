"use strict";

const assert = require("node:assert/strict");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { SyncObjectStore } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");

test("issue 67 store: expired durable burst counters age out after restart while a fresh burst still pauses", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-burst-window-restart-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const burstGuard = () => createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 1, windowMs: 1000, env: {} });
  const record = (store, at) => store.transact((next) =>
    store.recordDurableBurst(store.user(next, "alice"), "device-a", "object-1", at));

  const original = await new SyncObjectStore(storagePath, { burstGuard: burstGuard() }).open();
  assert.equal((await record(original, 1000)).exceeded, false);

  const restarted = await new SyncObjectStore(storagePath, { burstGuard: burstGuard() }).open();
  assert.equal((await record(restarted, 2000)).exceeded, false,
    "an expired persisted counter must not pause the first operation after restart");
  assert.equal((await record(restarted, 2001)).exceeded, true,
    "new operations inside the window must still trip the configured limit");
});
