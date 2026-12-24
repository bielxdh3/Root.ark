"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { SyncObjectStore } = require("../src/routes/sync");

function recoveryEvent(index) {
  const id = `00000000-0000-4000-8000-${String(index).padStart(12, "0")}`;
  return {
    id,
    timestamp: "2026-12-23T00:00:00.000Z",
    eventType: "sync.recovery.expired",
    username: "alice",
    role: null,
    deviceId: "device-a",
    action: "expire",
    result: "success",
    details: { objectId: `object-${index}`, versionCount: 1 },
  };
}

async function storeWithRecoveryEvents(t, events) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue67-audit-batch-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 4 }));
  const store = new SyncObjectStore(path.join(root, "sync-objects.json"));
  await store.open();
  await store.transact((next) => {
    next.recoveryAuditOutbox = Object.fromEntries(events.map((event) => [event.id, event]));
  });
  return store;
}

test("issue 67 recovery audits batch before their outbox entries are acknowledged", async (t) => {
  const events = [recoveryEvent(1), recoveryEvent(2), recoveryEvent(3)];
  const store = await storeWithRecoveryEvents(t, events);
  const individualCalls = [];
  const batches = [];
  let pendingWhileBatchWasBeingAccepted = [];
  const auditLog = (...args) => {
    individualCalls.push(args);
    return args[6].id;
  };
  const auditLogBatch = async (items) => {
    batches.push(items);
    pendingWhileBatchWasBeingAccepted = store.pendingRecoveryAudits().map((event) => event.id);
    return items.map((item) => item.options.id);
  };

  await store.flushRecoveryAuditBatch(auditLog, auditLogBatch);

  assert.equal(batches.length, 1);
  assert.deepEqual(batches[0].map((item) => item.options.id), events.map((event) => event.id));
  assert.deepEqual(pendingWhileBatchWasBeingAccepted, events.map((event) => event.id));
  assert.equal(individualCalls.length, 0);
  assert.deepEqual(store.pendingRecoveryAudits(), []);
});

test("issue 67 recovery audits remain queued when the batch sink rejects them", async (t) => {
  const events = [recoveryEvent(4)];
  const store = await storeWithRecoveryEvents(t, events);
  let individualCalls = 0;
  let batchCalls = 0;
  const auditLog = () => {
    individualCalls += 1;
    return events[0].id;
  };

  await assert.rejects(
    store.flushRecoveryAuditBatch(auditLog, async () => {
      batchCalls += 1;
      return false;
    }),
    (error) => error.code === "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
  );

  assert.equal(batchCalls, 1);
  assert.equal(individualCalls, 0);
  assert.deepEqual(store.pendingRecoveryAudits().map((event) => event.id), [events[0].id]);
});
