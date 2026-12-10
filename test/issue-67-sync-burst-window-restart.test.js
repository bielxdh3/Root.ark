"use strict";

const assert = require("node:assert/strict");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const { SyncObjectStore } = require("../src/routes/sync");
const { createSyncBurstGuard } = require("../src/services/syncBurstGuard");

test("issue 67 store: persisted burst counters expire across reopen while in-window counters still count", async (t) => {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), "rootark-issue67-burst-window-restart-"));
  t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const storagePath = path.join(dir, "objects.json");
  const burstGuard = createSyncBurstGuard({ maxDestructive: 1, maxPerObject: 1, windowMs: 1000, env: {} });
  const record = (store, deviceId, objectId, at) => store.transact((next) =>
    store.recordDurableBurst(store.user(next, "alice"), deviceId, objectId, at));

  const opened = await new SyncObjectStore(storagePath, { burstGuard }).open();
  assert.equal((await record(opened, "device-expired", "object-expired", 1000)).exceeded, false);
  assert.equal((await record(opened, "device-live", "object-live", 1500)).exceeded, false);

  const reopened = await new SyncObjectStore(storagePath, { burstGuard }).open();
  const expired = await record(reopened, "device-expired", "object-expired", 2000);
  assert.equal(expired.exceeded, false, "a persisted timestamp exactly at the cutoff is expired after reopen");

  const stillLive = await record(reopened, "device-live", "object-live", 2001);
  assert.equal(stillLive.exceeded, true, "a persisted timestamp newer than the cutoff still counts after reopen");
  assert.equal(stillLive.objectExceeded, true);
});
