"use strict";

const fs = require("node:fs/promises");
const fsSync = require("node:fs");
const crypto = require("node:crypto");
const path = require("node:path");
const { rateLimit } = require("express-rate-limit");
const { PROTOCOL_VERSION, compareRevisions, validateOperation,
  validateFreshSignedOperation } = require("../../sync-client/rootark-sync-protocol");
const { verifyAuthorizationProof } = require("../../sync-client/rootark-sync-authorization");
const { attestCiphertextOnlySyncState } = require("../services/deploymentResilience");
const { createSyncBurstGuard, DEFAULT_MAX_DESTRUCTIVE, DEFAULT_MAX_PER_OBJECT,
  DEFAULT_WINDOW_MS: DEFAULT_BURST_WINDOW_MS } = require("../services/syncBurstGuard");
const { DEFAULT_WINDOW, decryptSecret, normalizeOtp, verifyRecoveryCodeAsync, verifyTotp } = require("../services/totp");
const { guardRefusalAudit } = require("../services/refusalAudit");
const { authorizationDigest } = require("../services/syncResumeAccountProof");
const { createSyncSqliteAccountWriteFence } = require("../services/syncSqliteAccountWriteFence");
const { createZk10HttpResponseLeaseGuard } = require("../services/zk10LegacyHttpResponseLease");
const {
  MAX_DEVICES, assertAtomicDeviceRegistry, emptyAtomicDeviceRegistry, invalidRegistry,
  validIdentifier, validPublicKey,
} = require("../services/syncAtomicDeviceRegistry");
const { assertAtomicRegistryStoragePermissions } =
  require("../services/syncAtomicRegistryStoragePermissions");
const { syncAuditActor, syncAuditDetails, syncAuditSessionVersion } = require("../services/syncAuditProvenance");

const STORE_VERSION = 2;
const MAX_HISTORY_PER_OBJECT = 32;
const MAX_SEEN_OPERATIONS = 10000;
const MAX_RECOVERY_AUDIT_OUTBOX = 4096;
const MAX_REQUEST_BYTES = 9 * 1024 * 1024;
const MAX_CIPHERTEXT_BYTES = 8 * 1024 * 1024;
// Per account. Every account shares one JSON store, which cannot outgrow V8's maximum string (~512 MiB).
const DEFAULT_RECOVERY_MAX_BYTES = 256 * 1024 * 1024;
// Extra room past the account limit, for deletes only, so a full account can still delete.
const DEFAULT_TOMBSTONE_RESERVE_BYTES = 16 * 1024 * 1024;
// The default `{}` tombstone encrypts to 3 base64url chars. A blind server can check length, not plaintext.
const DEFAULT_TOMBSTONE_CIPHERTEXT_CHARS = 3;
const WINDOWS_RENAME_MAX_ATTEMPTS = 3;
const WINDOWS_RENAME_RETRY_DELAY_MS = 10;
const SYNC_LOCK_WAIT_MS = 2000;
// The Windows native NTFS ACL audit must inspect the complete private
// directory before/inside each writer critical section. A 2s wait can expire
// before the first verified writer releases its lock; never steal a lock.
const ATOMIC_DEVICE_LOCK_WAIT_MS = 30000;

function isUnsupportedDirectorySync(error) {
  return ["EINVAL", "ENOTSUP"].includes(error?.code)
    || (process.platform === "win32" && error?.code === "EPERM");
}

async function syncDirectory(directory) {
  let handle;
  try {
    handle = await fs.open(directory, "r");
    await handle.sync();
  } catch (error) {
    if (!isUnsupportedDirectorySync(error)) throw error;
  } finally {
    if (handle) await handle.close();
  }
}

async function renameWithRetry(source, destination, beforeRename = null) {
  for (let attempt = 1; attempt <= WINDOWS_RENAME_MAX_ATTEMPTS; attempt += 1) {
    try {
      // The optional strict-batch authorization check runs synchronously
      // immediately before EACH rename attempt, including after a Windows
      // EPERM retry delay. No await separates this check from fs.rename().
      if (beforeRename) beforeRename();
      await fs.rename(source, destination);
      return;
    } catch (error) {
      if (process.platform !== "win32" || error?.code !== "EPERM" || attempt === WINDOWS_RENAME_MAX_ATTEMPTS) throw error;
      await new Promise((resolve) => setTimeout(resolve, WINDOWS_RENAME_RETRY_DELAY_MS));
    }
  }
}

function errorResponse(res, status, error, extra = {}) {
  return res.status(status).json({ error, ...extra });
}

function indeterminateCommitError() {
  const error = new Error("Sync commit state is indeterminate; restart and verify disk state before continuing");
  error.code = "SYNC_COMMIT_INDETERMINATE";
  return error;
}

function atomicDeviceAuthError() {
  return Object.assign(new Error("Atomic sync device authorization rejected"), {
    code: "SYNC_ATOMIC_DEVICE_AUTH_REJECTED",
  });
}

function atomicDeviceEpochError() {
  return Object.assign(new Error("Atomic sync device registry epoch mismatch"), {
    code: "SYNC_ATOMIC_DEVICE_EPOCH_CONFLICT",
  });
}

function signedBatchFailure(kind, current = null) {
  return Object.assign(new Error("Atomic signed Sync batch rejected"), {
    code: "SYNC_SIGNED_BATCH_REJECTED", kind, current,
  });
}

// JSON records are ordinary objects after JSON.parse: reserved account,
// operation, and object identifiers must never resolve inherited properties
// or invoke the __proto__ setter while persisting tenant-owned entries.
function ownRecord(record, key) {
  return record && Object.hasOwn(record, key) ? record[key] : undefined;
}
function setOwnRecord(record, key, value) {
  Object.defineProperty(record, key, {
    value, enumerable: true, configurable: true, writable: true,
  });
}
function ensureOwnMap(record, key) {
  let value = ownRecord(record, key);
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    value = {};
    setOwnRecord(record, key, value);
  }
  return value;
}

const INVENTORY_MAX_PAGE_ITEMS = 64;
const INVENTORY_MAX_RESPONSE_BYTES = 128 * 1024;
const INVENTORY_MAX_CURSOR_CHARS = 1024;
const INVENTORY_CACHE_MAX_BYTES = 32 * 1024 * 1024;
const PAUSE_REVIEW_MAX_OBJECTS = 32;
const INVENTORY_CACHE_TOTAL_MAX_BYTES = 64 * 1024 * 1024;
const INVENTORY_CACHE_MAX_TENANTS = 2;
const INVENTORY_OVERFLOW_MARKERS_MAX_TENANTS = 32;

const HISTORY_MAX_PAGE_ITEMS = 32;
const HISTORY_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const HISTORY_MAX_CURSOR_CHARS = 1024;

function summarizePauseEvidence(bucket, pausedAt, windowMs) {
  if (!bucket) return null;
  const cutoff = pausedAt - windowMs;
  const recentCount = (values) => {
    if (!Array.isArray(values) || values.some((value) => !Number.isSafeInteger(value))) {
      throw new Error("Invalid persisted sync pause review counters");
    }
    return values.filter((value) => value > cutoff && value <= pausedAt).length;
  };
  const events = recentCount(bucket.events);
  const objectCounters = bucket.objects;
  if (!objectCounters || typeof objectCounters !== "object" || Array.isArray(objectCounters)) {
    throw new Error("Invalid persisted sync pause review counters");
  }
  const affected = Object.entries(objectCounters).map(([key, values]) => {
    const objectId = key.startsWith("o:") ? key.slice(2) : "";
    if (!/^[A-Za-z0-9._:-]{1,160}$/.test(objectId)) {
      throw new Error("Invalid persisted sync pause review object");
    }
    return { objectId, count: recentCount(values), lastSeen: values.at(-1) || 0 };
  }).filter((entry) => entry.count > 0)
    .sort((left, right) => left.lastSeen - right.lastSeen || left.objectId.localeCompare(right.objectId));
  if (!events && !affected.length) return null;
  const affectedObjects = affected.slice(0, PAUSE_REVIEW_MAX_OBJECTS)
    .map(({ objectId, count }) => ({ objectId, count }));
  return {
    destructiveEvents: events,
    affectedObjectCount: affected.length,
    affectedObjects,
    truncated: affected.length > affectedObjects.length,
  };
}

function validatePauseEvidenceSummary(summary) {
  if (summary === null) return null;
  if (!summary || typeof summary !== "object" || Array.isArray(summary)
    || !Number.isSafeInteger(summary.destructiveEvents) || summary.destructiveEvents < 0
    || !Number.isSafeInteger(summary.affectedObjectCount) || summary.affectedObjectCount < 0
    || !Array.isArray(summary.affectedObjects) || summary.affectedObjects.length > PAUSE_REVIEW_MAX_OBJECTS
    || summary.affectedObjects.length !== Math.min(summary.affectedObjectCount, PAUSE_REVIEW_MAX_OBJECTS)
    || summary.truncated !== (summary.affectedObjectCount > summary.affectedObjects.length)
    || (!summary.destructiveEvents && !summary.affectedObjectCount)) {
    throw new Error("Invalid persisted sync pause review summary");
  }
  const affectedObjects = summary.affectedObjects.map((entry) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)
      || typeof entry.objectId !== "string" || !/^[A-Za-z0-9._:-]{1,160}$/.test(entry.objectId)
      || !Number.isSafeInteger(entry.count) || entry.count < 1) {
      throw new Error("Invalid persisted sync pause review summary");
    }
    return { objectId: entry.objectId, count: entry.count };
  });
  return {
    destructiveEvents: summary.destructiveEvents,
    affectedObjectCount: summary.affectedObjectCount,
    affectedObjects,
    truncated: summary.truncated,
  };
}

function pauseEvidenceSummaryFitsEventCount(summary) {
  if (summary === null) return true;
  let reviewedEventCount = 0;
  for (const entry of summary.affectedObjects) {
    if (entry.count > summary.destructiveEvents - reviewedEventCount) return false;
    reviewedEventCount += entry.count;
  }
  return true;
}

function parseHistoryCursor(value) {
  if (typeof value !== "string" || !value || value.length > HISTORY_MAX_CURSOR_CHARS
    || !/^[A-Za-z0-9_-]+$/.test(value)) return null;
  let cursor;
  try {
    const binary = Buffer.from(value, "base64url");
    if (binary.toString("base64url") !== value) return null;
    cursor = JSON.parse(binary.toString("utf8"));
  } catch { return null; }
  if (!cursor || typeof cursor !== "object" || Array.isArray(cursor)
    || Object.keys(cursor).sort().join(",") !== "after,index,snapshot,version"
    || cursor.version !== 3 || typeof cursor.after !== "string"
    || !cursor.after || cursor.after.length > 160
    || !Number.isSafeInteger(cursor.index) || cursor.index < 0
    || typeof cursor.snapshot !== "string" || !/^[a-f0-9]{32}$/.test(cursor.snapshot)) {
    return null;
  }
  return cursor;
}

function updateHistoryDigest(digest, value) {
  if (value === null) { digest.update("null;"); return; }
  if (typeof value === "string") {
    digest.update("s"); digest.update(String(value.length)); digest.update(":"); digest.update(value); digest.update(";");
    return;
  }
  if (typeof value === "number") { digest.update("n"); digest.update(String(value)); digest.update(";"); return; }
  if (typeof value === "boolean") { digest.update(value ? "b1;" : "b0;"); return; }
  if (Array.isArray(value)) {
    digest.update("a"); digest.update(String(value.length)); digest.update("[");
    for (const entry of value) updateHistoryDigest(digest, entry);
    digest.update("];");
    return;
  }
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    digest.update("o"); digest.update(String(keys.length)); digest.update("{");
    for (const key of keys) {
      updateHistoryDigest(digest, key);
      updateHistoryDigest(digest, value[key]);
    }
    digest.update("};");
    return;
  }
  digest.update("undefined;");
}

function historySnapshot(versions) {
  const digest = crypto.createHash("sha256");
  updateHistoryDigest(digest, versions);
  return digest.digest("hex").slice(0, 32);
}

function historyCursor(after, index, snapshot) {
  return Buffer.from(JSON.stringify({ version: 3, after, index, snapshot }), "utf8").toString("base64url");
}

async function durableWrite(filePath, value, requirePrivateStorage = false, beforeRename = null) {
  const directory = path.dirname(filePath);
  if (requirePrivateStorage) assertAtomicRegistryStoragePermissions(filePath);
  else await fs.mkdir(directory, { recursive: true });
  // A pre-planted temporary symlink/hardlink must never be truncated before
  // private-storage and inode checks. Random UUID names plus O_EXCL preserve
  // the original file on collisions, including across process restarts.
  const temporary = `${filePath}.tmp-${process.pid}-${crypto.randomUUID()}`;
  const handle = await fs.open(temporary, "wx", 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value)}\n`, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
  let renamed = false;
  try {
    if (requirePrivateStorage) assertAtomicRegistryStoragePermissions(filePath);
    await renameWithRetry(temporary, filePath, beforeRename);
    renamed = true;
    if (requirePrivateStorage) assertAtomicRegistryStoragePermissions(filePath);
  } catch (error) {
    await fs.unlink(temporary).catch(() => {});
    // The JSON may already have replaced the old registry. An ACL mismatch
    // discovered after rename cannot be returned as a retryable non-commit:
    // quarantine the cross-process lock until explicit operator recovery.
    if (renamed && requirePrivateStorage) error.syncCommitIndeterminate = true;
    throw error;
  }
  try {
    await syncDirectory(directory);
  } catch (error) {
    // rename() already replaced the destination. The new contents may be
    // visible even though the directory durability barrier was not confirmed.
    // Never schedule a write from the previous in-memory state over them.
    const ambiguous = new Error("Sync commit may have been renamed without a durable directory barrier", { cause: error });
    ambiguous.code = error?.code || "SYNC_COMMIT_INDETERMINATE";
    ambiguous.syncCommitIndeterminate = true;
    throw ambiguous;
  }
}

function publicRecord(record) {
  return {
    protocolVersion: record.protocolVersion,
    operationId: record.operationId,
    objectId: record.objectId,
    fileId: record.fileId,
    versionId: record.versionId,
    operation: record.operation,
    revision: record.revision,
    baseRevision: record.baseRevision,
    keyEpoch: record.keyEpoch,
    compartmentId: record.compartmentId,
    deviceId: record.deviceId,
    metadata: record.metadata,
    tombstone: Boolean(record.tombstone),
    ciphertext: record.ciphertext ?? null,
    nonce: record.nonce ?? null,
    tag: record.tag ?? null,
    aad: record.aad ?? null,
    ...(record.authorization ? { authorization: record.authorization } : {}),
  };
}

// Inventory is advisory metadata. It must never be passed to a signed
// operation admission path: callers fetch the full envelope by objectId
// before verifying, decrypting, materializing, or changing local state.
function inventoryRecord(record) {
  return {
    protocolVersion: record.protocolVersion,
    operationId: record.operationId,
    objectId: record.objectId,
    fileId: record.fileId,
    versionId: record.versionId,
    operation: record.operation,
    revision: record.revision,
    baseRevision: record.baseRevision,
    keyEpoch: record.keyEpoch,
    compartmentId: record.compartmentId,
    deviceId: record.deviceId,
    metadata: record.metadata,
    tombstone: Boolean(record.tombstone),
  };
}

function inventoryInputError() {
  return Object.assign(new Error("Invalid inventory cursor or limit"), { code: "SYNC_INVENTORY_INPUT" });
}

function inventoryIndexTooLarge() {
  return Object.assign(new Error("Metadata inventory exceeds the bounded server index"),
    { code: "SYNC_INVENTORY_INDEX_TOO_LARGE" });
}

function parseInventoryCursor(value) {
  if (typeof value !== "string" || !value || value.length > INVENTORY_MAX_CURSOR_CHARS
    || !/^[A-Za-z0-9_-]+$/.test(value)) throw inventoryInputError();
  let cursor;
  try {
    const binary = Buffer.from(value, "base64url");
    if (binary.toString("base64url") !== value) throw inventoryInputError();
    cursor = JSON.parse(binary.toString("utf8"));
  } catch { throw inventoryInputError(); }
  if (!cursor || typeof cursor !== "object" || Array.isArray(cursor)
    || Object.keys(cursor).sort().join(",") !== "after,snapshot,version"
    || cursor.version !== 1 || typeof cursor.after !== "string"
    || !cursor.after || cursor.after.length > 160
    || typeof cursor.snapshot !== "string" || !/^[a-f0-9]{64}$/.test(cursor.snapshot)) {
    throw inventoryInputError();
  }
  return cursor;
}

function inventoryCursor(snapshot, after) {
  return Buffer.from(JSON.stringify({ version: 1, snapshot, after }), "utf8").toString("base64url");
}

const DEFAULT_RECOVERY_RETENTION_MS = 24 * 60 * 60 * 1000;
const MIN_RECOVERY_RETENTION_MS = 60 * 60 * 1000;
const MAX_RECOVERY_RETENTION_MS = 365 * 24 * 60 * 60 * 1000;
const MIN_BURST_LIMIT = 1;
const MAX_BURST_LIMIT = 10000;
const MIN_BURST_WINDOW_MS = 60 * 1000;
const MAX_BURST_WINDOW_MS = 24 * 60 * 60 * 1000;

// Async, non-mutating proof verification. The proof is committed against freshly loaded user data after
// scrypt completes so concurrent resume requests cannot both consume the same TOTP step or recovery code.
async function verifySecondFactor(user, code, key) {
  const otp = normalizeOtp(code);
  if (otp) {
    const secret = decryptSecret(user.totpSecret, key, `Root.ark/TOTP/${user.username}`);
    const step = verifyTotp(secret, otp, { window: DEFAULT_WINDOW });
    if (step === null || (Number.isSafeInteger(user.totpLastUsedStep) && step <= user.totpLastUsedStep)) return null;
    return { type: "totp", step, secretRecord: JSON.stringify(user.totpSecret) };
  }
  if (!Array.isArray(user.totpRecoveryHashes)) return null;
  for (const hash of [...user.totpRecoveryHashes]) {
    if (await verifyRecoveryCodeAsync(code, hash)) return { type: "recovery", hash };
  }
  return null;
}

// Synchronous single-use enforcement on the fresh user record immediately before persistence.
function commitSecondFactorProof(target, proof) {
  if (!target || !proof) return false;
  if (proof.type === "totp") {
    if (JSON.stringify(target.totpSecret) !== proof.secretRecord) return false;
    if (Number.isSafeInteger(target.totpLastUsedStep) && proof.step <= target.totpLastUsedStep) return false;
    target.totpLastUsedStep = proof.step;
    return true;
  }
  if (proof.type === "recovery") {
    if (!Array.isArray(target.totpRecoveryHashes)) return false;
    const index = target.totpRecoveryHashes.indexOf(proof.hash);
    if (index === -1) return false;
    target.totpRecoveryHashes.splice(index, 1);
    return true;
  }
  return false;
}

// The sync store and the account store are distinct durable files. A verified factor
// must first acquire an immutable, MAC-bound resume intent in the sync store. If
// account persistence succeeds but the final sync write fails, the SAME factor can
// complete this specific pause after restart; it cannot authorize a later pause.
function resumeCodeMac(key, username, deviceId, pauseFence, code, intent) {
  return crypto.createHmac("sha256", key)
    .update("Root.ark/sync-resume-intent/v1\0")
    .update(JSON.stringify([username, deviceId, pauseFence, code,
      intent.version, intent.passwordHash, intent.sessionVersion, intent.secretDigest,
      intent.authorizationDigest,
      intent.proof, intent.expectedReplayDigest]))
    .digest("hex");
}

function equalMac(left, right) {
  return typeof left === "string" && typeof right === "string"
    && /^[0-9a-f]{64}$/.test(left) && /^[0-9a-f]{64}$/.test(right)
    && crypto.timingSafeEqual(Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function secondFactorReplayDigest(user) {
  return crypto.createHash("sha256").update(JSON.stringify([
    user.totpRecoveryHashes, user.totpLastUsedStep ?? null, user.totpSecret,
  ])).digest("hex");
}

function positiveEnvInteger(value, fallback) {
  const number = Number(value);
  return value !== undefined && value !== "" && Number.isSafeInteger(number) && number > 0 ? number : fallback;
}

function parseRecoveryPolicyBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  if (Object.keys(body).sort().join(",") !== "burstWindowMs,maxDestructive,maxPerObject,recoveryRetentionMs") return null;
  const { recoveryRetentionMs, maxDestructive, maxPerObject, burstWindowMs } = body;
  const bounded = (value, minimum, maximum) => Number.isSafeInteger(value) && value >= minimum && value <= maximum;
  if (!bounded(recoveryRetentionMs, MIN_RECOVERY_RETENTION_MS, MAX_RECOVERY_RETENTION_MS)
    || !bounded(maxDestructive, MIN_BURST_LIMIT, MAX_BURST_LIMIT)
    || !bounded(maxPerObject, MIN_BURST_LIMIT, MAX_BURST_LIMIT)
    || !bounded(burstWindowMs, MIN_BURST_WINDOW_MS, MAX_BURST_WINDOW_MS)) return null;
  return { recoveryRetentionMs, maxDestructive, maxPerObject, burstWindowMs };
}

// Pause keys carry a prefix so client-supplied device ids (e.g. "constructor", "__proto__") never hit Object.prototype.
function pausedKey(deviceId) {
  return `d:${String(deviceId)}`;
}

function versionDeadline(deadline, time, retentionMs) {
  if (!Number.isSafeInteger(time) || time <= 0) return null;
  const stored = Number.isSafeInteger(deadline) && deadline > 0 ? deadline : null;
  const nominal = Number.isSafeInteger(retentionMs) && retentionMs > 0
    && Number.isSafeInteger(time + retentionMs) ? time + retentionMs : null;
  if (stored === null) return nominal;
  if (nominal === null) return stored;
  return Math.max(stored, nominal);
}

function versionDeadlines(history, times, deadlines, retentionMs) {
  if (!history.length) return { times: [], deadlines: [] };
  const sourceTimes = Array.isArray(times) ? times.slice(-history.length) : [];
  const alignedTimes = [...Array(Math.max(0, history.length - sourceTimes.length)).fill(null),
    ...sourceTimes];
  const trusted = Array.isArray(deadlines) && deadlines.length === history.length;
  return {
    times: alignedTimes,
    deadlines: alignedTimes.map((time, index) =>
      versionDeadline(trusted ? deadlines[index] : null, time, retentionMs)),
  };
}

function versionRetentionFor(history, times, deadlines, pausedDevices, retentionMs, start = 0, now = Date.now()) {
  const trusted = Array.isArray(deadlines) && Array.isArray(times)
    && deadlines.length === times.length && deadlines.length >= start + history.length;
  return history.map((record, index) => {
    const time = times[start + index];
    const storedDeadline = trusted ? deadlines[start + index] : undefined;
    const nominalExpiresAt = versionDeadline(storedDeadline, time, retentionMs);
    return {
      nominalExpiresAt,
      retentionExpired: nominalExpiresAt !== null && nominalExpiresAt <= now,
      retainedByPausedDevice: Object.hasOwn(pausedDevices, pausedKey(record.deviceId)),
    };
  });
}

function isPausedDevice(user, deviceId) {
  const pausedDevices = ownRecord(user, "pausedDevices");
  return Boolean(pausedDevices && Object.hasOwn(pausedDevices, pausedKey(deviceId)));
}

// The one rule for dropping a stored version, shared by the per-object cap and the account byte reclaim:
// its protection deadline is the later of the stored deadline and the active policy window. Deadlines are
// pinned under the policy active when stored, so lowering policy never shortens old protection, while
// raising policy extends protection for versions that still exist.
function isExpired(deadline, now) {
  return Number.isFinite(deadline) && deadline > 0 && deadline < now;
}

function mayDiscard(record, deadline, now, pausedDevices) {
  return isExpired(deadline, now) && !Object.hasOwn(pausedDevices, pausedKey(record.deviceId));
}

// Keeps the newest pre-window checkpoint (the last version whose stored deadline is older than now),
// the current version, and as many recent versions as fit. Unknown-deadline, in-window and paused-device
// versions are never pruned; callers reject if preserving them and the checkpoint would exceed the cap.
// `times` and `deadlines` are parallel arrays kept outside the records (records are attested strictly).
function pruneObjectHistory(history, times, deadlines, now, pausedDevices) {
  if (history.length <= MAX_HISTORY_PER_OBJECT) {
    return { versions: history, times, deadlines, capacityReached: false };
  }
  const recentStart = history.length - MAX_HISTORY_PER_OBJECT;
  // Anchor: newest version older than its protection window, wherever a wall-clock rollback placed it.
  let checkpoint = history.findLastIndex((_, index) => isExpired(deadlines[index], now));
  if (checkpoint === -1) checkpoint = 0;
  const keep = history.map((record, index) => index >= recentStart || index === checkpoint
    || index === history.length - 1 || !mayDiscard(record, deadlines[index], now, pausedDevices));
  let keptCount = keep.filter(Boolean).length;
  for (let index = 0; index < history.length && keptCount > MAX_HISTORY_PER_OBJECT; index += 1) {
    if (keep[index] && index !== checkpoint && index !== history.length - 1
      && mayDiscard(history[index], deadlines[index], now, pausedDevices)) {
      keep[index] = false;
      keptCount -= 1;
    }
  }
  const versions = history.filter((_, index) => keep[index]);
  const nextTimes = times.filter((_, index) => keep[index]);
  const nextDeadlines = deadlines.filter((_, index) => keep[index]);
  const wouldDiscardProtectedVersion = history.some((record, index) => !keep[index]
    && !mayDiscard(record, deadlines[index], now, pausedDevices));
  return {
    versions,
    times: nextTimes,
    deadlines: nextDeadlines,
    capacityReached: versions.length > MAX_HISTORY_PER_OBJECT || wouldDiscardProtectedVersion,
  };
}

function payloadBytes(records) {
  // Whole serialized records: metadata (repeated in aad and authorization) takes room even for empty files.
  return records.reduce((total, record) => total + Buffer.byteLength(JSON.stringify(record), "utf8"), 0);
}

function storedBytes(history) {
  // The newest version is written twice: in `versions` and as the current record in `objects`.
  return payloadBytes(history) + payloadBytes(history.slice(-1));
}

// Aggregate limit on the retained records of one account, where `versions`, `times` and `deadlines` are the
// history about to be written for `objectId`. Returns that history plus the other objects' histories to shrink,
// or null when the limit cannot be met. Only versions that mayDiscard allows are reclaimed, and each object also
// keeps its checkpoint (the last version in history whose protection deadline already passed).
function planByteReclaim(user, objectId, { versions, times, deadlines }, now, maxBytes, reserveBytes, retentionMs) {
  const unchanged = { versions, times, deadlines, others: [] };
  const newest = versions.at(-1);
  // A delete without content is measured like any record, against a limit that includes the reserve.
  const bareDelete = newest.tombstone && newest.ciphertext?.length === DEFAULT_TOMBSTONE_CIPHERTEXT_CHARS;
  const limit = bareDelete ? maxBytes + reserveBytes : maxBytes;
  const others = Object.entries(user.versions).filter(([id]) => id !== objectId);
  let total = others.reduce((sum, [, history]) => sum + storedBytes(history), storedBytes(versions));
  const pausedDevices = ownRecord(user, "pausedDevices") || {};
  const reclaim = (history, storedTimes, storedDeadlines) => {
    const aligned = versionDeadlines(history, storedTimes, storedDeadlines, retentionMs);
    const checkpoint = aligned.deadlines.findLastIndex((deadline) => isExpired(deadline, now));
    // The newest version is either unexpired or the checkpoint, so the current record always stays.
    const keep = (index) => index === checkpoint
      || !mayDiscard(history[index], aligned.deadlines[index], now, pausedDevices);
    const kept = history.filter((_, index) => keep(index));
    total -= payloadBytes(history) - payloadBytes(kept);
    return {
      versions: kept,
      times: aligned.times.filter((_, index) => keep(index)),
      deadlines: aligned.deadlines.filter((_, index) => keep(index)),
      versionCount: history.length - kept.length,
    };
  };
  const own = total > limit ? reclaim(versions, times, deadlines) : unchanged;
  const plan = { versions: own.versions, times: own.times, deadlines: own.deadlines, others: [] };
  for (const [id, history] of others) {
    if (total <= limit) break;
    const shrunk = reclaim(history, ownRecord(user.versionTimes, id) || [],
      ownRecord(user.versionProtectUntil, id) || []);
    if (shrunk.versionCount) plan.others.push({ objectId: id, ...shrunk });
  }
  return total <= limit ? plan : null;
}

function applyByteReclaim(user, others) {
  for (const { objectId, versions, times, deadlines } of others) {
    setOwnRecord(user.versions, objectId, versions);
    setOwnRecord(user.versionTimes, objectId, times);
    setOwnRecord(ensureOwnMap(user, "versionProtectUntil"), objectId, deadlines);
  }
}

function recoveryAuditCapacity(state) {
  const outbox = ownRecord(state, "recoveryAuditOutbox") || {};
  return MAX_RECOVERY_AUDIT_OUTBOX - Object.keys(outbox).length;
}

function enqueueRecoveryAuditReclaims(next, reclaims, { username, role, sessionVersion, deviceId, at }) {
  for (const { objectId, versionCount } of reclaims) {
    enqueueRecoveryAudit(next, {
      username, role, sessionVersion, deviceId,
      eventType: "sync.recovery.expired", action: "expire", at,
      details: { objectId, versionCount },
    });
  }
}

// Expired history reclamation can be its own durable transaction when the
// outbox cannot hold every intent needed by this client operation. The
// caller revalidates and commits the client mutation separately after drain.
function commitRecoveryReclaimBatch(next, username, baselineUser, burstCounters, reclaims, capacity, auditContext) {
  const batch = reclaims.slice(0, capacity);
  const cleanupUser = JSON.parse(JSON.stringify(baselineUser));
  if (burstCounters) setOwnRecord(cleanupUser, "burstCounters", burstCounters);
  if (batch.length) applyByteReclaim(cleanupUser, batch);
  setOwnRecord(next.users, username, cleanupUser);
  if (batch.length) enqueueRecoveryAuditReclaims(next, batch, auditContext);
  return batch.length > 0;
}

function recoveryAuditUnavailable(cause) {
  return Object.assign(new Error("Sync recovery audit delivery is unavailable", { cause }), {
    code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
  });
}

function createBurstAttemptState() {
  return { operationIds: new Set(), objectIds: new Set() };
}

function mergeBurstAttemptState(target, source) {
  for (const operationId of source.operationIds) target.operationIds.add(operationId);
  for (const objectId of source.objectIds) target.objectIds.add(objectId);
}

function validRecoveryAuditEvent(id, event) {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id || "")
    || !event || typeof event !== "object" || Array.isArray(event) || event.id !== id
    || typeof event.timestamp !== "string" || event.timestamp.length > 40
    || !Number.isFinite(Date.parse(event.timestamp))
    || !validIdentifier(event.username, 512) || !validIdentifier(event.deviceId, MAX_DEVICE_ID_LENGTH)
    || !(event.role === null || typeof event.role === "string" && event.role.length <= 128)
    || (Object.hasOwn(event, "sessionVersion")
      && (!Number.isSafeInteger(event.sessionVersion) || event.sessionVersion < 0))
    || event.result !== "success" || !event.details || typeof event.details !== "object"
    || Array.isArray(event.details)) return false;
  const eventKeys = Object.keys(event).sort().join(",");
  if (!["action,details,deviceId,eventType,id,result,role,timestamp,username",
    "action,details,deviceId,eventType,id,result,role,sessionVersion,timestamp,username"].includes(eventKeys)) return false;
  if (event.eventType === "sync.recovery.expired") {
    return event.action === "expire"
      && Object.keys(event.details).sort().join(",") === "objectId,versionCount"
      && validIdentifier(event.details.objectId, 512)
      && Number.isSafeInteger(event.details.versionCount)
      && event.details.versionCount > 0 && event.details.versionCount <= MAX_HISTORY_PER_OBJECT;
  }
  if (event.eventType === "sync.recovery.restore_operation") {
    return event.action === "restore_operation"
      && Object.keys(event.details).sort().join(",") === "objectId,operationId,versionId"
      && validIdentifier(event.details.objectId, 512)
      && validIdentifier(event.details.versionId, 512)
      && validIdentifier(event.details.operationId, 512);
  }
  return false;
}

function enqueueRecoveryAudit(next, { username, role, sessionVersion, deviceId, eventType, action, details, at }) {
  const outbox = ensureOwnMap(next, "recoveryAuditOutbox");
  if (Object.keys(outbox).length >= MAX_RECOVERY_AUDIT_OUTBOX) {
    throw Object.assign(new Error("Sync recovery audit outbox is full"), {
      code: "SYNC_RECOVERY_AUDIT_OUTBOX_FULL",
    });
  }
  const id = crypto.randomUUID();
  const event = {
    id,
    timestamp: new Date(at).toISOString(),
    eventType,
    username,
    role: typeof role === "string" ? role.slice(0, 128) : null,
    deviceId,
    ...(syncAuditSessionVersion(sessionVersion) !== undefined ? { sessionVersion } : {}),
    action,
    result: "success",
    details,
  };
  if (!validRecoveryAuditEvent(id, event)) throw new Error("Invalid sync recovery audit intent");
  setOwnRecord(outbox, id, event);
  return id;
}

function readRecoveryAuditOutbox(state) {
  const outbox = ownRecord(state, "recoveryAuditOutbox");
  if (outbox === undefined) return [];
  if (!outbox || typeof outbox !== "object" || Array.isArray(outbox)
    || Object.keys(outbox).length > MAX_RECOVERY_AUDIT_OUTBOX) {
    throw new Error("Invalid sync recovery audit outbox");
  }
  return Object.entries(outbox).map(([id, event]) => {
    if (!validRecoveryAuditEvent(id, event)) throw new Error("Invalid sync recovery audit intent");
    return event;
  });
}

class SyncObjectStore {
  constructor(filePath, { burstGuard = createSyncBurstGuard(), retentionMs = DEFAULT_RECOVERY_RETENTION_MS,
    now = () => Date.now(), atomicDeviceRegistry = false, maxBytes = DEFAULT_RECOVERY_MAX_BYTES,
    tombstoneReserveBytes = DEFAULT_TOMBSTONE_RESERVE_BYTES } = {}) {
    this.filePath = path.resolve(filePath);
    this.atomicDeviceRegistry = atomicDeviceRegistry === true;
    this.state = { version: STORE_VERSION, users: {},
      ...(this.atomicDeviceRegistry ? { deviceRegistry: emptyAtomicDeviceRegistry() } : {}) };
    this.queue = Promise.resolve();
    this.commitIndeterminate = false;
    this.burstGuard = burstGuard;
    this.retentionMs = retentionMs;
    this.maxBytes = maxBytes;
    this.tombstoneReserveBytes = tombstoneReserveBytes;
    this.now = now;
    // At most two positive metadata indexes (64 MiB of serialized entries
    // combined), never ciphertext; each read rechecks the durable file stamp.
    this.inventoryCache = new Map();
    this.inventoryCacheBytes = 0;
    this.inventoryCacheMaxBytes = INVENTORY_CACHE_MAX_BYTES;
    // Tiny per-tenant negative LRU is independent of the positive indexes.
    // Browsing tenant B must not force a large unchanged tenant A to re-parse.
    this.inventoryOverflowMarkers = new Map();
    // History pages reuse the already-loaded durable state and a bounded
    // per-object snapshot digest while the atomic-rename file stamp is stable.
    this.historySnapshotStamp = null;
    this.historySnapshotCache = new Map();
    this.historySnapshotCacheMaxEntries = 64;
    this.recoveryAuditPending = false;
  }

  // Exclusive-create on the SAME local filesystem fences independent Node
  // processes. Never break an orphaned lock automatically: doing so after a
  // slow fsync or suspend would reintroduce split-brain writes. A crashed
  // writer therefore requires explicit operator recovery and remains NO-GO.
  async withWriteLock(callback) {
    const lockPath = `${this.filePath}.writer-lock`;
    if (this.atomicDeviceRegistry) assertAtomicRegistryStoragePermissions(this.filePath);
    else await fs.mkdir(path.dirname(this.filePath), { recursive: true });
    const deadline = Date.now() + (this.atomicDeviceRegistry
      ? ATOMIC_DEVICE_LOCK_WAIT_MS : SYNC_LOCK_WAIT_MS);
    let handle;
    while (!handle) {
      try {
        handle = await fs.open(lockPath, "wx", 0o600);
      } catch (error) {
        if (error?.code !== "EEXIST") throw error;
        if (Date.now() >= deadline) {
          throw Object.assign(new Error("Independent sync writer lock is busy or orphaned"), { code: "SYNC_STORE_LOCK_BUSY" });
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    }
    let quarantine = false;
    try {
      if (this.atomicDeviceRegistry) assertAtomicRegistryStoragePermissions(this.filePath);
      return await callback();
    } catch (error) {
      // rename succeeded but the parent-directory durability barrier did
      // not. A process-local flag is insufficient: keep this exclusive-create
      // marker in place so peers and restarts also fail closed. No automatic
      // stale-lock stealing or inferred commit from visible bytes is safe.
      if (error?.syncCommitIndeterminate === true || this.commitIndeterminate) {
        this.commitIndeterminate = true;
        quarantine = true;
      }
      throw error;
    } finally {
      try {
        await handle.close();
        if (!quarantine) await fs.unlink(lockPath);
      } catch (error) {
        this.commitIndeterminate = true;
        throw new Error("Sync writer lock release failed; restart and investigate before writing", { cause: error });
      }
    }
  }

  async readCurrentState() {
    if (this.atomicDeviceRegistry) assertAtomicRegistryStoragePermissions(this.filePath);
    const current = JSON.parse(await fs.readFile(this.filePath, "utf8"));
    if (![1, STORE_VERSION].includes(current.version) || !current.users || typeof current.users !== "object" || Array.isArray(current.users)) {
      throw new Error("Invalid sync object store");
    }
    attestCiphertextOnlySyncState(current);
    if (this.atomicDeviceRegistry && !Object.hasOwn(current, "deviceRegistry")) throw invalidRegistry();
    readRecoveryAuditOutbox(current);
    return current;
  }

  readSnapshot() {
    if (this.commitIndeterminate) throw indeterminateCommitError();
    if (this.atomicDeviceRegistry) assertAtomicRegistryStoragePermissions(this.filePath);
    const lockPath = `${this.filePath}.writer-lock`;
    const busy = () => Object.assign(new Error("Sync inventory writer is active"), { code: "SYNC_STORE_LOCK_BUSY" });
    // Atomic replacement permits a complete disk snapshot, but do not serve
    // one while another process has not yet confirmed its durability barrier.
    if (fsSync.existsSync(lockPath)) throw busy();
    const current = JSON.parse(fsSync.readFileSync(this.filePath, "utf8"));
    if (![1, STORE_VERSION].includes(current.version) || !current.users
      || typeof current.users !== "object" || Array.isArray(current.users)) {
      throw new Error("Invalid sync object store");
    }
    attestCiphertextOnlySyncState(current);
    readRecoveryAuditOutbox(current);
    if (fsSync.existsSync(lockPath)) throw busy();
    return current;
  }

  async open() {
    await this.withWriteLock(async () => {
      try {
        this.state = await this.readCurrentState();
        if (this.state.version === 1) {
          this.state.version = STORE_VERSION;
          for (const user of Object.values(this.state.users)) {
            const objects = ensureOwnMap(user, "objects");
            const versions = ensureOwnMap(user, "versions");
            const revisions = ensureOwnMap(user, "revisions");
            ensureOwnMap(user, "seen");
            for (const [objectId, record] of Object.entries(objects)) {
              if (!ownRecord(versions, objectId)) setOwnRecord(versions, objectId, [record]);
              if (!ownRecord(revisions, objectId)) setOwnRecord(revisions, objectId, record.revision);
            }
          }
          await durableWrite(this.filePath, this.state, this.atomicDeviceRegistry);
        }
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
        await durableWrite(this.filePath, this.state, this.atomicDeviceRegistry);
      }
      this.recoveryAuditPending = readRecoveryAuditOutbox(this.state).length > 0;
    });
    return this;
  }

  async transact(mutator, { beforeRename = null } = {}) {
    let result;
    // A failed mutator or fsync must reject its own caller, but must not
    // permanently poison every later transaction on this store instance.
    // State advances only after durableWrite succeeds; recover only the
    // scheduling chain, never the failed mutation or its result.
    this.queue = this.queue.catch(() => {}).then(async () => {
      if (this.commitIndeterminate) throw indeterminateCommitError();
      await this.withWriteLock(async () => {
        // Refresh *inside* the process-external lock: a sibling may have
        // advanced pause fences, committed resume intents or object revisions.
        const next = JSON.parse(JSON.stringify(await this.readCurrentState()));
        result = await mutator(next);
        const recoveryAuditPending = readRecoveryAuditOutbox(next).length > 0;
        try {
          await durableWrite(this.filePath, next, this.atomicDeviceRegistry, beforeRename);
        } catch (error) {
          if (error?.syncCommitIndeterminate === true) this.commitIndeterminate = true;
          throw error;
        }
        this.state = next;
        this.recoveryAuditPending = recoveryAuditPending;
        this.historySnapshotStamp = null;
        this.historySnapshotCache.clear();
      });
    });
    await this.queue;
    return result;
  }

  pendingRecoveryAudits() {
    const current = this.readSnapshot();
    return readRecoveryAuditOutbox(current);
  }

  async acknowledgeRecoveryAudits(ids) {
    return this.transact((next) => {
      const outbox = ownRecord(next, "recoveryAuditOutbox");
      if (!outbox) return 0;
      let acknowledged = 0;
      for (const id of ids) {
        if (!ownRecord(outbox, id)) continue;
        delete outbox[id];
        acknowledged += 1;
      }
      return acknowledged;
    });
  }

  async deliverRecoveryAudits(auditLog, { force = false, auditLogBatch = null } = {}) {
    if ((typeof auditLog !== "function" && typeof auditLogBatch !== "function")
      || (!force && !this.recoveryAuditPending)) return 0;
    const pending = this.pendingRecoveryAudits();
    const deliveredIds = [];
    if (typeof auditLogBatch === "function") {
      const batch = pending.map((event) => ({
        eventType: event.eventType,
        actor: syncAuditActor({ username: event.username, role: event.role, sessionVersion: event.sessionVersion }),
        target: { type: "sync_device", id: event.deviceId },
        action: event.action,
        result: event.result,
        details: syncAuditDetails(event.details, { sessionVersion: event.sessionVersion }),
        options: { id: event.id, timestamp: event.timestamp },
      }));
      if (batch.length && await auditLogBatch(batch) === false) {
        throw Object.assign(new Error("Sync recovery audit delivery was not accepted"), {
          code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
        });
      }
      deliveredIds.push(...pending.map((event) => event.id));
    } else {
      for (const event of pending) {
        const details = syncAuditDetails(event.details, { sessionVersion: event.sessionVersion });
        const accepted = await auditLog(event.eventType,
          syncAuditActor({ username: event.username, role: event.role, sessionVersion: event.sessionVersion }),
          { type: "sync_device", id: event.deviceId },
          event.action, event.result, details,
          { id: event.id, timestamp: event.timestamp });
        if (accepted === false) {
          throw Object.assign(new Error("Sync recovery audit delivery was not accepted"), {
            code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
          });
        }
        deliveredIds.push(event.id);
      }
    }
    if (deliveredIds.length) await this.acknowledgeRecoveryAudits(deliveredIds);
    return deliveredIds.length;
  }

  async flushRecoveryAuditBatch(auditLog, auditLogBatch = null) {
    if (typeof auditLog !== "function" && typeof auditLogBatch !== "function") {
      throw recoveryAuditUnavailable();
    }
    try {
      await this.deliverRecoveryAudits(auditLog, { force: true, auditLogBatch });
    } catch (error) {
      if (error?.code === "SYNC_RECOVERY_AUDIT_UNAVAILABLE") throw error;
      throw recoveryAuditUnavailable(error);
    }
  }

  async assertWritable() {
    // Exercise the SAME queued durable-rename/fsync path used by resumeDevice.
    // A mere commitIndeterminate check misses an already locked/read-only store.
    await this.transact(() => undefined);
  }

  user(next, username) {
    const current = ownRecord(next.users, username)
      || { objects: {}, versions: {}, revisions: {}, seen: {} };
    for (const key of ["objects", "versions", "revisions", "seen", "versionTimes"]) ensureOwnMap(current, key);
    setOwnRecord(next.users, username, current);
    return current;
  }

  defaultRecoveryPolicy() {
    const burst = this.burstGuard?.config || {};
    const retentionMs = positiveEnvInteger(this.retentionMs, DEFAULT_RECOVERY_RETENTION_MS);
    return {
      recoveryRetentionMs: retentionMs,
      maxDestructive: Number.isSafeInteger(burst.maxDestructive) && burst.maxDestructive > 0
        ? burst.maxDestructive : DEFAULT_MAX_DESTRUCTIVE,
      maxPerObject: Number.isSafeInteger(burst.maxPerObject) && burst.maxPerObject > 0
        ? burst.maxPerObject : DEFAULT_MAX_PER_OBJECT,
      burstWindowMs: Number.isSafeInteger(burst.windowMs) && burst.windowMs > 0
        ? burst.windowMs : DEFAULT_BURST_WINDOW_MS,
      maxKeys: Number.isSafeInteger(burst.maxKeys) && burst.maxKeys > 0 ? burst.maxKeys : 5000,
    };
  }

  effectiveRecoveryPolicy(state = this.state) {
    const defaults = this.defaultRecoveryPolicy();
    const stored = ownRecord(state, "recoveryPolicy");
    if (!stored || typeof stored !== "object" || Array.isArray(stored)) return defaults;
    const field = (value, fallback, min, max) => Number.isSafeInteger(value) && value >= min && value <= max
      ? value : fallback;
    return {
      recoveryRetentionMs: field(stored.recoveryRetentionMs, defaults.recoveryRetentionMs,
        MIN_RECOVERY_RETENTION_MS, MAX_RECOVERY_RETENTION_MS),
      maxDestructive: field(stored.maxDestructive, defaults.maxDestructive, MIN_BURST_LIMIT, MAX_BURST_LIMIT),
      maxPerObject: field(stored.maxPerObject, defaults.maxPerObject, MIN_BURST_LIMIT, MAX_BURST_LIMIT),
      burstWindowMs: field(stored.burstWindowMs, defaults.burstWindowMs, MIN_BURST_WINDOW_MS, MAX_BURST_WINDOW_MS),
      maxKeys: defaults.maxKeys,
    };
  }

  defaultPolicyView() {
    const policy = this.defaultRecoveryPolicy();
    return {
      recoveryRetentionMs: policy.recoveryRetentionMs,
      maxDestructive: policy.maxDestructive,
      maxPerObject: policy.maxPerObject,
      burstWindowMs: policy.burstWindowMs,
    };
  }

  policyView() {
    const policy = this.effectiveRecoveryPolicy(this.readSnapshot());
    return {
      recoveryRetentionMs: policy.recoveryRetentionMs,
      maxDestructive: policy.maxDestructive,
      maxPerObject: policy.maxPerObject,
      burstWindowMs: policy.burstWindowMs,
    };
  }

  backfillVersionDeadlines(state, retentionMs) {
    for (const user of Object.values(state.users)) {
      if (!user || typeof user !== "object") continue;
      const historyByObject = ownRecord(user, "versions");
      if (!historyByObject || typeof historyByObject !== "object") continue;
      const timesByObject = ownRecord(user, "versionTimes") || {};
      let deadlinesByObject = ownRecord(user, "versionProtectUntil");
      for (const [objectId, history] of Object.entries(historyByObject)) {
        if (!Array.isArray(history) || !history.length) continue;
        const storedTimes = Array.isArray(ownRecord(timesByObject, objectId))
          ? ownRecord(timesByObject, objectId) : [];
        const storedDeadlines = deadlinesByObject && Array.isArray(ownRecord(deadlinesByObject, objectId))
          ? ownRecord(deadlinesByObject, objectId) : [];
        const aligned = versionDeadlines(history, storedTimes, storedDeadlines, retentionMs);
        if (!deadlinesByObject || typeof deadlinesByObject !== "object" || Array.isArray(deadlinesByObject)) {
          deadlinesByObject = {};
          setOwnRecord(user, "versionProtectUntil", deadlinesByObject);
        }
        setOwnRecord(deadlinesByObject, objectId, aligned.deadlines);
      }
    }
  }

  async setRecoveryPolicy(policy) {
    let previous;
    let updated;
    await this.transact((next) => {
      previous = this.effectiveRecoveryPolicy(next);
      // Pin the strongest window across the change: lowering cannot shorten old deadlines, and raising
      // extends the deadlines of versions that still exist even if the policy is lowered later.
      this.backfillVersionDeadlines(next,
        Math.max(previous.recoveryRetentionMs, policy.recoveryRetentionMs));
      setOwnRecord(next, "recoveryPolicy", {
        recoveryRetentionMs: policy.recoveryRetentionMs,
        maxDestructive: policy.maxDestructive,
        maxPerObject: policy.maxPerObject,
        burstWindowMs: policy.burstWindowMs,
      });
      updated = this.effectiveRecoveryPolicy(next);
    });
    return { previous: {
      recoveryRetentionMs: previous.recoveryRetentionMs,
      maxDestructive: previous.maxDestructive,
      maxPerObject: previous.maxPerObject,
      burstWindowMs: previous.burstWindowMs,
    }, policy: {
      recoveryRetentionMs: updated.recoveryRetentionMs,
      maxDestructive: updated.maxDestructive,
      maxPerObject: updated.maxPerObject,
      burstWindowMs: updated.burstWindowMs,
    } };
  }

  recordDurableBurst(user, deviceId, objectId, at, policy = null, { recordDevice = true, recordObject = true } = {}) {
    const activePolicy = policy && typeof policy === "object" ? policy : this.effectiveRecoveryPolicy(this.state);
    const { maxDestructive, maxPerObject, burstWindowMs: windowMs, maxKeys } = activePolicy;
    const buckets = ensureOwnMap(user, "burstCounters");
    const deviceKey = pausedKey(deviceId);
    const cutoff = at - windowMs;
    const live = (values) => {
      if (!Array.isArray(values) || values.some((value) => !Number.isFinite(value))) {
        throw new Error("Invalid persisted sync burst timestamp");
      }
      return values.filter((value) => value > cutoff);
    };
    const pruneExpired = () => {
      for (const [key, entry] of Object.entries(buckets)) {
        if (!entry || typeof entry !== "object" || !entry.objects
          || typeof entry.objects !== "object" || Array.isArray(entry.objects)) {
          throw new Error("Invalid persisted sync burst state");
        }
        entry.events = live(entry.events);
        for (const [objectKey, values] of Object.entries(entry.objects)) {
          const remaining = live(values);
          if (remaining.length) entry.objects[objectKey] = remaining;
          else delete entry.objects[objectKey];
        }
        if (!entry.events.length && !Object.keys(entry.objects).length) delete buckets[key];
      }
    };
    let bucket = ownRecord(buckets, deviceKey);
    if (!bucket) {
      if (Object.keys(buckets).length >= maxKeys) pruneExpired();
      if (Object.keys(buckets).length >= maxKeys) {
        return { exceeded: true, reason: "capacity_limit", objectExceeded: false,
          limit: maxKeys, windowMs, objectLimit: maxPerObject };
      }
      bucket = { events: [], objects: {} };
      setOwnRecord(buckets, deviceKey, bucket);
    }
    if (!Array.isArray(bucket.events) || !bucket.objects || typeof bucket.objects !== "object"
      || Array.isArray(bucket.objects)) throw new Error("Invalid persisted sync burst state");
    const events = live(bucket.events);
    if (recordDevice) events.push(at);
    // Keep the full persisted live window if the process reopened with a lower
    // device threshold. Clipping to the new limit here would make the pause's
    // device total smaller than the per-object evidence still in the window.
    bucket.events = events;
    const objectKey = `o:${String(objectId)}`;
    let objectEvents = ownRecord(bucket.objects, objectKey);
    if (!objectEvents && recordObject) {
      const objectCount = () => Object.values(buckets)
        .reduce((total, entry) => total + Object.keys(entry.objects).length, 0);
      if (objectCount() >= maxKeys) pruneExpired();
      if (objectCount() >= maxKeys) {
        return { exceeded: true, reason: "capacity_limit", objectExceeded: false,
          limit: maxKeys, windowMs, objectLimit: maxPerObject };
      }
      objectEvents = [];
    }
    objectEvents = live(objectEvents || []);
    if (recordObject) objectEvents.push(at);
    // Preserve the live window for the pause summary when a reopened store has a lower limit.
    if (recordObject) setOwnRecord(bucket.objects, objectKey, objectEvents);
    const deviceExceeded = bucket.events.length > maxDestructive;
    const objectExceeded = objectEvents.length > maxPerObject;
    return { exceeded: deviceExceeded || objectExceeded,
      reason: objectExceeded ? "object_burst" : deviceExceeded ? "destructive_burst" : null,
      objectExceeded,
      limit: objectExceeded ? maxPerObject : maxDestructive,
      windowMs, objectLimit: maxPerObject };
  }

  async put(username, input, { actorRole = null, actorSessionVersion = undefined, auditLog = null, auditLogBatch = null,
    deferRecoveryAuditDrain = false, burstAttempt = null } = {}) {
    const sessionVersion = syncAuditSessionVersion(actorSessionVersion);
    const requestBurstAttempt = burstAttempt || createBurstAttemptState();
    let protectedWritePrepared = false;
    const assertProtectedFreshBeforeRename = () => {
      // File fsync happens after the last awaited verifier. A device grant
      // can expire during fsync; check again at the physical rename barrier
      // under the same cross-process writer lock. A defensive burst pause
      // never stores a protected object and must remain durable on expiry.
      if (protectedWritePrepared && input.authorization.expiresAt <= Date.now()) {
        throw atomicDeviceAuthError();
      }
    };
    while (true) {
      const burstDelta = createBurstAttemptState();
      const result = await this.transact(async (next) => {
      // A signed Sync v2 operation is protected data, even when a legacy
      // route/worker forgot to request device authorization. A separate
      // JSON/callback registry cannot fence revocation against durableWrite.
      // Never interpret a valid old signature as permission to bypass the
      // co-located, cross-process atomic registry.
      if (!this.atomicDeviceRegistry) {
        const account = ownRecord(next.users, username);
        const current = ownRecord(ownRecord(account, "objects"), input.objectId);
        const history = ownRecord(ownRecord(account, "versions"), input.objectId);
        const isProtected = (record) => record && typeof record === "object"
          && Object.hasOwn(record, "authorization");
        // A previously signed object cannot be downgraded by an unsigned
        // legacy writer. Check both the current record AND every retained
        // historical version, before replay/conflict handling and within the
        // freshly loaded cross-process transaction snapshot. A preflight
        // check in the HTTP route would race another writer's durable commit.
        if (isProtected(input) || isProtected(current)
          || (history !== undefined && (!Array.isArray(history)
            || history.some(isProtected)))) {
          throw Object.assign(new Error("Protected Sync v2 requires an atomic device registry"), {
            code: "SYNC_PROTECTED_ATOMIC_REQUIRED",
          });
        }
      }
      // A legacy process may point at the SAME storage file during a staged
      // rollout. Never allow its pre-transaction JSON/callback authorization
      // to bypass this registry merely because its constructor flag is off.
      if (!this.atomicDeviceRegistry && Object.hasOwn(next, "deviceRegistry")) {
        throw atomicDeviceAuthError();
      }
      // Validate the signed proof against the ACTIVE device binding in the
      // SAME exclusive cross-process transaction as the durable object write.
      // A revoke transaction that wins the lock first cannot be overtaken.
      if (this.atomicDeviceRegistry) {
        const registry = assertAtomicDeviceRegistry(next.deviceRegistry);
        const record = ownRecord(ownRecord(registry.devices, username), input.deviceId);
        if (!record || record.revokedAtEpoch !== null || !input.authorization) throw atomicDeviceAuthError();
        try {
          if (await verifyAuthorizationProof(input.authorization, input, {
            username, trustedDevicePublicKeys: { [input.deviceId]: record.publicKey },
            // The fresh device was checked against this same locked atomic registry.
            revokedDeviceIds: [],
          }) !== true) throw atomicDeviceAuthError();
        } catch { throw atomicDeviceAuthError(); }
        // The device proof may expire while the Ed25519 verifier awaits. Its
        // earlier check is not sufficient to authorize a later durable write.
        if (!Number.isSafeInteger(input.authorization.expiresAt)
          || input.authorization.expiresAt <= Date.now()) throw atomicDeviceAuthError();
      }
      const at = this.now();
      const policy = this.effectiveRecoveryPolicy(next);
      const user = this.user(next, username);
      const baselineUser = JSON.parse(JSON.stringify(user));
      if (ownRecord(user.seen, input.operationId)) return { kind: "replay", record: null };
      const current = ownRecord(user.objects, input.objectId) || null;
      const previousVersions = ownRecord(user.versions, input.objectId) || [];
      if (previousVersions.some((entry) => entry?.versionId === input.versionId)) {
        return { kind: "version_conflict", current };
      }
      // Destructive = delete, or any non-create operation that replaces an existing object's state.
      const destructive = Boolean(input.tombstone) || input.operation === "delete" || (input.operation !== "create" && Boolean(current));
      if (destructive && isPausedDevice(user, input.deviceId)) return { kind: "paused", newlyPaused: false, deviceId: input.deviceId };
      if (input.operation === "create" && current) return { kind: "conflict", current };
      if (input.operation !== "create" && !current) return { kind: "conflict", current: null };
      if (this.atomicDeviceRegistry && input.operation === "create"
        && Object.values(user.objects).some((record) =>
          record && !record.tombstone && record.objectId !== input.objectId
          && typeof record.metadata?.path === "string"
          && record.metadata.path.toLowerCase() === input.metadata.path.toLowerCase())) {
        // Every protected CREATE races against other devices, even after a
        // successful metadata preflight. Resolve occupancy from the freshly
        // loaded tenant state INSIDE the exclusive cross-process writer lock.
        // Check portable case aliases even on Linux: the same tenant may
        // later sync to a case-insensitive Windows filesystem.
        // A tombstone releases its path; UPDATE/MOVE/DELETE retain their
        // existing identity and revision semantics.
        return { kind: "path_conflict" };
      }
      if (current && input.baseRevision && compareRevisions(input.baseRevision, current.revision) !== 0) return { kind: "conflict", current };
      if (current && !input.baseRevision) return { kind: "conflict", current };
      if (current && compareRevisions(input.revision, current.revision) <= 0) return { kind: "stale", current };
      if (destructive) {
        const countDevice = !requestBurstAttempt.operationIds.has(input.operationId)
          && !burstDelta.operationIds.has(input.operationId);
        const countObject = !requestBurstAttempt.objectIds.has(input.objectId)
          && !burstDelta.objectIds.has(input.objectId);
        const burst = this.recordDurableBurst(user, input.deviceId, input.objectId, at, policy,
          { recordDevice: countDevice, recordObject: countObject });
        if (burst.exceeded) {
          const limit = burst.limit;
          ensureOwnMap(user, "pausedDevices");
          user.pausedDevices[pausedKey(input.deviceId)] = {
            pausedAt: new Date(at).toISOString(), pauseNonce: crypto.randomUUID(),
            reason: burst.reason,
            limit, limitKnown: true, windowMs: burst.windowMs,
            ...(sessionVersion !== undefined ? { sessionVersion } : {}),
            reviewSummary: summarizePauseEvidence(
              ownRecord(user.burstCounters, pausedKey(input.deviceId)), at, burst.windowMs),
          };
          return { kind: "paused", newlyPaused: true, deviceId: input.deviceId, limit, windowMs: burst.windowMs, objectLimit: burst.objectLimit };
        }
        if (countDevice) burstDelta.operationIds.add(input.operationId);
        if (countObject) burstDelta.objectIds.add(input.objectId);
      }
      const record = publicRecord(input);
      // Keep timestamp alignment; a missing legacy time is unknown, not proof of expiry.
      const previousTimes = ownRecord(user.versionTimes, input.objectId) || [];
      const padding = Array(Math.max(0, previousVersions.length - previousTimes.length)).fill(null);
      const previousDeadlines = ownRecord(ownRecord(user, "versionProtectUntil"), input.objectId) || [];
      const alignedDeadlines = versionDeadlines(previousVersions, previousTimes, previousDeadlines,
        policy.recoveryRetentionMs).deadlines;
      const newDeadline = Number.isSafeInteger(at + policy.recoveryRetentionMs) ? at + policy.recoveryRetentionMs : null;
      const candidateDeadlines = [...alignedDeadlines, newDeadline];
      const pruned = pruneObjectHistory([...previousVersions, record], [...padding, ...previousTimes, at],
        candidateDeadlines, at, ownRecord(user, "pausedDevices") || {});
      if (pruned.capacityReached) return { kind: "retention_capacity" };
      const retained = planByteReclaim(user, input.objectId, pruned, at,
        this.maxBytes, this.tombstoneReserveBytes, policy.recoveryRetentionMs);
      if (!retained) return { kind: "retention_capacity" };
      const reclaimed = retained.others;
      const historyPrunedCount = previousVersions.length + 1 - retained.versions.length;
      const expired = historyPrunedCount > 0
        ? [{ objectId: input.objectId, versionCount: historyPrunedCount }, ...reclaimed] : reclaimed;
      const restoreAudit = input.operation === "update" && input.operationId.startsWith("histrestore-");
      if (expired.length + Number(restoreAudit) > recoveryAuditCapacity(next)) {
        commitRecoveryReclaimBatch(next, username, baselineUser, ownRecord(user, "burstCounters"), reclaimed,
          recoveryAuditCapacity(next), {
            username, role: actorRole, sessionVersion, deviceId: input.deviceId, at,
          });
        return { kind: "recovery_audit_batch" };
      }
      applyByteReclaim(user, reclaimed);
      setOwnRecord(user.objects, input.objectId, record);
      setOwnRecord(user.versions, input.objectId, retained.versions);
      user.versionTimes ||= {};
      setOwnRecord(user.versionTimes, input.objectId, retained.times);
      setOwnRecord(ensureOwnMap(user, "versionProtectUntil"), input.objectId, retained.deadlines);
      setOwnRecord(user.revisions, input.objectId, input.revision);
      setOwnRecord(user.seen, input.operationId, true);
      const seenIds = Object.keys(user.seen);
      for (const oldId of seenIds.slice(0, Math.max(0, seenIds.length - MAX_SEEN_OPERATIONS))) delete user.seen[oldId];
      if (this.atomicDeviceRegistry && input.authorization.expiresAt <= Date.now()) {
        // No awaited processing remains inside this mutator. Reject if the
        // signed authorization expired while applying the bounded mutation.
        throw atomicDeviceAuthError();
      }
      protectedWritePrepared = this.atomicDeviceRegistry;
      enqueueRecoveryAuditReclaims(next, expired, {
        username, role: actorRole, sessionVersion, deviceId: input.deviceId, at,
      });
      if (restoreAudit) {
        enqueueRecoveryAudit(next, {
          username, role: actorRole, sessionVersion, deviceId: input.deviceId,
          eventType: "sync.recovery.restore_operation", action: "restore_operation", at,
          details: { objectId: input.objectId, versionId: input.versionId, operationId: input.operationId },
        });
      }
      return { kind: "stored", record, historyPrunedCount };
      }, { beforeRename: assertProtectedFreshBeforeRename });
      if (result.kind !== "recovery_audit_batch") return result;
      mergeBurstAttemptState(requestBurstAttempt, burstDelta);
      if (deferRecoveryAuditDrain) return result;
      await this.flushRecoveryAuditBatch(auditLog, auditLogBatch);
    }
  }

  // DEV-OFF bounded compound Sync v2 mutation: the signed DELETE and MOVE
  // commit together in one transaction. Expired-history cleanup may commit
  // separately with its audit intents, but never either client operation.
  async putSignedBatch(username, inputs, { actorRole = null, actorSessionVersion = undefined, auditLog = null, auditLogBatch = null,
    deferRecoveryAuditDrain = false, burstAttempt = null } = {}) {
    const sessionVersion = syncAuditSessionVersion(actorSessionVersion);
    const requestBurstAttempt = burstAttempt || createBurstAttemptState();
    if (!this.atomicDeviceRegistry) throw invalidRegistry();
    if (!Array.isArray(inputs) || inputs.length !== 2) throw signedBatchFailure("invalid");
    // The trusted atomic-registry feature flag is authoritative; unsigned
    // or expired batch envelopes are invalid regardless of caller metadata.
    const [deleted, moved] = inputs.map((input) => validateFreshSignedOperation(input));
    if (deleted.operation !== "delete" || moved.operation !== "move"
      || !deleted.tombstone || moved.tombstone
      || deleted.deviceId !== moved.deviceId
      // These signed envelopes describe ONE destination replacement, not
      // an unrelated delete plus an unrelated move.
      || deleted.metadata.path !== moved.metadata.path
      || deleted.compartmentId !== moved.compartmentId
      || deleted.keyEpoch !== moved.keyEpoch
      || deleted.objectId === moved.objectId
      || deleted.fileId === moved.fileId
      || deleted.operationId === moved.operationId
      || !deleted.authorization || !moved.authorization
      || deleted.authorization.replayId === moved.authorization.replayId
      || deleted.authorization.idempotencyKey === moved.authorization.idempotencyKey) {
      throw signedBatchFailure("invalid");
    }
    const assertSignedBatchFresh = () => {
      // Run again after temporary-file fsync, immediately before physical
      // rename under the SAME exclusive writer lock. Expiry during the
      // awaited durableWrite must not turn into a destructive batch commit.
      const now = Date.now();
      if (deleted.authorization.expiresAt <= now || moved.authorization.expiresAt <= now) {
        throw atomicDeviceAuthError();
      }
    };
    while (true) {
      const burstDelta = createBurstAttemptState();
      const result = await this.transact(async (next) => {
      const registry = assertAtomicDeviceRegistry(next.deviceRegistry);
      const committedUser = this.user(next, username);
      // Keep the destructive batch staged until BOTH revisions and burst
      // checks pass; a rejected MOVE must never leave the DELETE committed.
      const user = JSON.parse(JSON.stringify(committedUser));
      // Rebind the common signed destination to the actual DELETE target
      // freshly loaded inside the same exclusive writer transaction.
      const destination = ownRecord(user.objects, deleted.objectId);
      if (!destination || destination.metadata?.path !== deleted.metadata.path
        || moved.metadata.path !== destination.metadata.path
        || moved.compartmentId !== destination.compartmentId
        || deleted.keyEpoch !== destination.keyEpoch) {
        throw signedBatchFailure("conflict", destination || null);
      }
      const at = this.now();
      const policy = this.effectiveRecoveryPolicy(next);
      const records = [];
      const historyPruned = [];
      const batchTargets = new Set([deleted.objectId, moved.objectId]);
      const externalReclaimIds = new Set();
      for (const input of [deleted, moved]) {
        // Repeat verification for BOTH operations against the same registry
        // loaded INSIDE the exclusive writer lock, after any prior revoke.
        const device = ownRecord(ownRecord(registry.devices, username), input.deviceId);
        if (!device || device.revokedAtEpoch !== null) throw atomicDeviceAuthError();
        try {
          if (await verifyAuthorizationProof(input.authorization, input, {
            username, trustedDevicePublicKeys: { [input.deviceId]: device.publicKey },
            revokedDeviceIds: [],
          }) !== true) throw atomicDeviceAuthError();
        } catch { throw atomicDeviceAuthError(); }
        if (!Number.isSafeInteger(input.authorization.expiresAt)
          || input.authorization.expiresAt <= Date.now()) throw atomicDeviceAuthError();
        if (ownRecord(user.seen, input.operationId)) throw signedBatchFailure("replay");
        const current = ownRecord(user.objects, input.objectId) || null;
        const previousVersions = ownRecord(user.versions, input.objectId) || [];
        if (previousVersions.some((entry) => entry?.versionId === input.versionId)) {
          throw signedBatchFailure("version_conflict", current);
        }
        if (!current || !input.baseRevision
          || compareRevisions(input.baseRevision, current.revision) !== 0) {
          throw signedBatchFailure("conflict", current);
        }
        if (compareRevisions(input.revision, current.revision) <= 0) {
          throw signedBatchFailure("stale", current);
        }
        // A signed MOVE must move the same object from its actual current
        // source, not smuggle a new file or compartment under an old revision.
        if (input.fileId !== current.fileId
          || input.compartmentId !== current.compartmentId
          || input.keyEpoch !== current.keyEpoch
          || (input.operation === "move" && current.tombstone === true)
          || (input.operation === "move" && input.metadata.sourcePath !== current.metadata?.path)
          || (input.operation === "delete" && input.metadata.path !== current.metadata?.path)) {
          throw signedBatchFailure("conflict", current);
        }
        if (isPausedDevice(user, input.deviceId)) {
          return { kind: "paused", newlyPaused: false, deviceId: input.deviceId };
        }
        const countDevice = !requestBurstAttempt.operationIds.has(input.operationId)
          && !burstDelta.operationIds.has(input.operationId);
        const countObject = !requestBurstAttempt.objectIds.has(input.objectId)
          && !burstDelta.objectIds.has(input.objectId);
        const burst = this.recordDurableBurst(user, input.deviceId, input.objectId, at, policy,
          { recordDevice: countDevice, recordObject: countObject });
        if (burst.exceeded) {
          const limit = burst.limit;
          // Persist the sticky protective pause and attempt counters ONLY,
          // never the staged object/seen/version changes of either member.
          setOwnRecord(committedUser, "burstCounters", user.burstCounters);
          setOwnRecord(ensureOwnMap(committedUser, "pausedDevices"),
            pausedKey(input.deviceId), {
              pausedAt: new Date(at).toISOString(),
              pauseNonce: crypto.randomUUID(),
              reason: burst.reason,
              limit, limitKnown: true, windowMs: burst.windowMs,
              ...(sessionVersion !== undefined ? { sessionVersion } : {}),
              reviewSummary: summarizePauseEvidence(
                ownRecord(user.burstCounters, pausedKey(input.deviceId)), at, burst.windowMs),
            });
          return { kind: "paused", newlyPaused: true, deviceId: input.deviceId,
            limit, windowMs: burst.windowMs, objectLimit: burst.objectLimit };
        }
        if (countDevice) burstDelta.operationIds.add(input.operationId);
        if (countObject) burstDelta.objectIds.add(input.objectId);
        const record = publicRecord(input);
        const previousTimes = ownRecord(user.versionTimes, input.objectId) || [];
        const padding = Array(Math.max(0, previousVersions.length - previousTimes.length)).fill(null);
        const previousDeadlines = ownRecord(ownRecord(user, "versionProtectUntil"), input.objectId) || [];
        const alignedDeadlines = versionDeadlines(previousVersions, previousTimes, previousDeadlines,
          policy.recoveryRetentionMs).deadlines;
        const newDeadline = Number.isSafeInteger(at + policy.recoveryRetentionMs) ? at + policy.recoveryRetentionMs : null;
        const candidateDeadlines = [...alignedDeadlines, newDeadline];
        const pruned = pruneObjectHistory([...previousVersions, record],
          [...padding, ...previousTimes, at], candidateDeadlines, at,
          ownRecord(user, "pausedDevices") || {});
        const retained = pruned.capacityReached ? null : planByteReclaim(user, input.objectId,
          pruned, at, this.maxBytes, this.tombstoneReserveBytes, policy.recoveryRetentionMs);
        if (!retained) {
          // Keep only the attempt counters from the staged user. Neither
          // member of the atomic object batch may partially commit.
          setOwnRecord(committedUser, "burstCounters", user.burstCounters);
          return { kind: "retention_capacity" };
        }
        applyByteReclaim(user, retained.others);
        for (const { objectId, versionCount } of retained.others) {
          historyPruned.push({ objectId, versionCount });
          if (!batchTargets.has(objectId)) externalReclaimIds.add(objectId);
        }
        const prunedCount = previousVersions.length + 1 - retained.versions.length;
        if (prunedCount > 0) historyPruned.push({ objectId: input.objectId, versionCount: prunedCount });
        setOwnRecord(user.objects, input.objectId, record);
        setOwnRecord(user.versions, input.objectId, retained.versions);
        setOwnRecord(user.versionTimes, input.objectId, retained.times);
        setOwnRecord(ensureOwnMap(user, "versionProtectUntil"), input.objectId, retained.deadlines);
        setOwnRecord(user.revisions, input.objectId, input.revision);
        setOwnRecord(user.seen, input.operationId, true);
        const seenIds = Object.keys(user.seen);
        for (const oldId of seenIds.slice(0, Math.max(0, seenIds.length - MAX_SEEN_OPERATIONS))) {
          delete user.seen[oldId];
        }
        records.push(record);
      }
      const externalReclaims = [...externalReclaimIds].map((objectId) => {
        const original = ownRecord(committedUser.versions, objectId) || [];
        const versions = ownRecord(user.versions, objectId) || [];
        const versionCount = original.length - versions.length;
        return versionCount > 0 ? {
          objectId,
          versions,
          times: ownRecord(user.versionTimes, objectId) || [],
          deadlines: ownRecord(ownRecord(user, "versionProtectUntil"), objectId) || [],
          versionCount,
        } : null;
      }).filter(Boolean);
      if (historyPruned.length > recoveryAuditCapacity(next)) {
        commitRecoveryReclaimBatch(next, username, committedUser, ownRecord(user, "burstCounters"), externalReclaims,
          recoveryAuditCapacity(next), {
            username, role: actorRole, sessionVersion, deviceId: deleted.deviceId, at,
          });
        return { kind: "recovery_audit_batch" };
      }
      // The signatures may have expired during the second verifier's awaits.
      // No await remains before transact()'s single durableWrite.
      assertSignedBatchFresh();
      setOwnRecord(next.users, username, user);
      enqueueRecoveryAuditReclaims(next, historyPruned, {
        username, role: actorRole, sessionVersion, deviceId: deleted.deviceId, at,
      });
      Object.defineProperty(records, "historyPruned", { value: historyPruned });
      return records;
      }, { beforeRename: assertSignedBatchFresh });
      if (result?.kind !== "recovery_audit_batch") return result;
      mergeBurstAttemptState(requestBurstAttempt, burstDelta);
      if (deferRecoveryAuditDrain) return result;
      await this.flushRecoveryAuditBatch(auditLog, auditLogBatch);
    }
  }

  // These methods are for server-owned, already-authorized enrollment and
  // revocation flows. They are intentionally NOT exposed as HTTP routes.
  // Callers must authenticate the owner/admin independently before invoking.
  async enrollDevice({ username, deviceId, publicKey, expectedEpoch }) {
    if (!this.atomicDeviceRegistry) throw invalidRegistry();
    if (!validIdentifier(username, 512) || !validIdentifier(deviceId, 256)
      || !validPublicKey(publicKey)) throw invalidRegistry();
    return this.transact((next) => {
      const registry = assertAtomicDeviceRegistry(next.deviceRegistry);
      if (!Number.isSafeInteger(expectedEpoch) || expectedEpoch !== registry.epoch
        || registry.epoch === Number.MAX_SAFE_INTEGER) throw atomicDeviceEpochError();
      let records = ownRecord(registry.devices, username);
      if (!records) {
        records = {};
        setOwnRecord(registry.devices, username, records);
      }
      // Device IDs remain permanently reserved once revoked; enrollment
      // cannot silently reactivate an old key after a stale retry.
      if (ownRecord(records, deviceId)) throw atomicDeviceAuthError();
      let count = 0;
      for (const devices of Object.values(registry.devices)) count += Object.keys(devices).length;
      if (count >= MAX_DEVICES) throw invalidRegistry();
      registry.epoch += 1;
      setOwnRecord(records, deviceId, { publicKey, revokedAtEpoch: null });
      return { epoch: registry.epoch };
    });
  }

  async revokeDevice({ username, deviceId, expectedEpoch }) {
    if (!this.atomicDeviceRegistry) throw invalidRegistry();
    if (!validIdentifier(username, 512) || !validIdentifier(deviceId, 256)) throw invalidRegistry();
    return this.transact((next) => {
      const registry = assertAtomicDeviceRegistry(next.deviceRegistry);
      if (!Number.isSafeInteger(expectedEpoch) || expectedEpoch !== registry.epoch
        || registry.epoch === Number.MAX_SAFE_INTEGER) throw atomicDeviceEpochError();
      const record = ownRecord(ownRecord(registry.devices, username), deviceId);
      if (!record || record.revokedAtEpoch !== null) throw atomicDeviceAuthError();
      registry.epoch += 1;
      record.revokedAtEpoch = registry.epoch;
      return { epoch: registry.epoch };
    });
  }

  atomicRegistryEpoch() {
    if (!this.atomicDeviceRegistry) throw invalidRegistry();
    return assertAtomicDeviceRegistry(this.readSnapshot().deviceRegistry).epoch;
  }

  async resumeDevice(username, deviceId) {
    let wasPaused = false;
    await this.transact((next) => {
      const user = this.user(next, username);
      wasPaused = isPausedDevice(user, deviceId);
      if (wasPaused) delete user.pausedDevices[pausedKey(deviceId)];
      if (wasPaused && user.burstCounters) delete user.burstCounters[pausedKey(deviceId)];
      return wasPaused;
    });
    this.burstGuard.reset(username, deviceId);
    return { wasPaused };
  }

  pauseFence(username, deviceId) {
    const user = ownRecord(this.readSnapshot().users, username) || {};
    const pause = ownRecord(ownRecord(user, "pausedDevices"), pausedKey(deviceId));
    return pause ? (pause.pauseNonce || JSON.stringify(pause)) : null;
  }

  pendingResume(username) {
    return ownRecord(ownRecord(this.readSnapshot().users, username), "resumeIntent") || null;
  }

  async stageResume(username, intent, expectedPending = null) {
    return this.transact((next) => {
      const user = this.user(next, username);
      const current = ownRecord(user, "resumeIntent") || null;
      // A stale intent can only be replaced by an authenticated request that
      // observed its exact durable contents. Never overwrite a concurrent
      // resume, replacement, or new intent based on a stale snapshot.
      if (expectedPending
        ? !current || JSON.stringify(current) !== JSON.stringify(expectedPending)
        : current) {
        throw Object.assign(new Error("A sync resume intent is already pending"), { code: "SYNC_RESUME_PENDING" });
      }
      const pause = ownRecord(user.pausedDevices, pausedKey(intent.deviceId));
      const fence = pause ? (pause.pauseNonce || JSON.stringify(pause)) : null;
      if (fence !== intent.pauseFence) throw new Error("Sync pause changed during resume");
      user.resumeIntent = intent;
    });
  }

  async finishStagedResume(username, intent) {
    let wasPaused = false;
    await this.transact((next) => {
      const user = this.user(next, username);
      const current = ownRecord(user, "resumeIntent");
      if (!current || !equalMac(current.codeMac, intent.codeMac)
        || current.deviceId !== intent.deviceId || current.pauseFence !== intent.pauseFence) {
        throw new Error("Sync resume intent mismatch");
      }
      const pause = ownRecord(user.pausedDevices, pausedKey(intent.deviceId));
      const fence = pause ? (pause.pauseNonce || JSON.stringify(pause)) : null;
      if (fence !== intent.pauseFence) throw new Error("Sync pause changed before finalization");
      wasPaused = Boolean(pause);
      if (wasPaused) delete user.pausedDevices[pausedKey(intent.deviceId)];
      if (wasPaused && user.burstCounters) delete user.burstCounters[pausedKey(intent.deviceId)];
      delete user.resumeIntent;
    });
    this.burstGuard.reset(username, intent.deviceId);
    return { wasPaused };
  }

  // For paths a caller can repeat at will: the inventory is read again only after it changed on disk.
  // Throws when the answer is unknown: an unreadable inventory never confirms that a device is not paused.
  isDevicePausedCached(username, deviceId) {
    try {
      const stamp = this.inventoryFileStamp();
      if (this.pauseIndex?.stamp !== stamp) {
        const users = Object.entries(this.readSnapshot().users);
        this.pauseIndex = { stamp, byUser: new Map(users.map(([name, user]) => [name, new Set(Object.keys(ownRecord(user, "pausedDevices") || {}))])) };
      }
    } catch (error) {
      // A pause this process already loaded or committed still counts.
      if (isPausedDevice(ownRecord(this.state.users, username) || {}, deviceId)) return true;
      throw error;
    }
    return Boolean(this.pauseIndex.byUser.get(username)?.has(pausedKey(deviceId)));
  }

  isDevicePaused(username, deviceId) {
    return isPausedDevice(ownRecord(this.readSnapshot().users, username) || {}, deviceId);
  }

  pauseReview(username, deviceId) {
    const user = ownRecord(this.readSnapshot().users, username) || {};
    const pause = ownRecord(ownRecord(user, "pausedDevices"), pausedKey(deviceId));
    if (!pause) return { protocolVersion: PROTOCOL_VERSION, deviceId, paused: false };
    const pausedAt = Date.parse(pause.pausedAt);
    if (!Number.isSafeInteger(pausedAt) || pausedAt <= 0
      || !Number.isSafeInteger(pause.windowMs) || pause.windowMs < 1
      || !Number.isSafeInteger(pause.limit) || pause.limit < 1) {
      throw new Error("Invalid persisted sync pause review state");
    }
    const bucket = ownRecord(ownRecord(user, "burstCounters"), pausedKey(deviceId));
    const hasReviewSummary = Object.hasOwn(pause, "reviewSummary");
    const candidateSummary = validatePauseEvidenceSummary(hasReviewSummary
      ? pause.reviewSummary
      : summarizePauseEvidence(bucket, pausedAt, pause.windowMs));
    // Older stores could clip the device-wide event list independently of the
    // per-object arrays after a threshold was lowered. Pruning can also keep
    // both lists consistent while leaving too few events to explain a legacy
    // destructive-burst pause; mark either case unavailable.
    const legacyBurstCountIsInconclusive = !hasReviewSummary
      && pause.reason === "destructive_burst"
      && candidateSummary !== null
      && candidateSummary.destructiveEvents <= pause.limit;
    const summary = pauseEvidenceSummaryFitsEventCount(candidateSummary)
      && !legacyBurstCountIsInconclusive ? candidateSummary : null;
    const limit = pause.reason === "object_burst" && pause.limitKnown !== true ? null : pause.limit;
    return {
      protocolVersion: PROTOCOL_VERSION, deviceId, paused: true,
      reason: typeof pause.reason === "string" ? pause.reason.slice(0, 64) : "unknown",
      limit, windowMs: pause.windowMs,
      evidenceAvailable: summary !== null,
      destructiveEvents: summary?.destructiveEvents || 0,
      affectedObjectCount: summary?.affectedObjectCount || 0,
      affectedObjects: summary?.affectedObjects || [],
      truncated: summary?.truncated || false,
    };
  }

  list(username, objectId = null) {
    const user = ownRecord(this.readSnapshot().users, username) || { objects: {} };
    const objects = ownRecord(user, "objects") || {};
    if (objectId) {
      const record = ownRecord(objects, objectId);
      return record ? [publicRecord(record)] : [];
    }
    return Object.values(objects).map(publicRecord);
  }

  inventoryFileStamp() {
    if (this.commitIndeterminate) throw indeterminateCommitError();
    if (this.atomicDeviceRegistry) assertAtomicRegistryStoragePermissions(this.filePath);
    if (fsSync.existsSync(`${this.filePath}.writer-lock`)) {
      throw Object.assign(new Error("Sync inventory writer is active"), { code: "SYNC_STORE_LOCK_BUSY" });
    }
    // Writers publish by atomic rename. These BigInt attributes distinguish
    // the new durable file even across independent Node processes; don't
    // rely on a process-local generation counter or a TTL for correctness.
    const stat = fsSync.statSync(this.filePath, { bigint: true });
    if (!stat.isFile()) throw new Error("Invalid sync inventory file");
    return `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeNs}:${stat.ctimeNs}`;
  }

  inventoryIndex(username) {
    const before = this.inventoryFileStamp();
    for (const [tenant, entry] of this.inventoryCache) {
      if (entry.stamp !== before || entry.maxBytes !== this.inventoryCacheMaxBytes) {
        this.inventoryCache.delete(tenant);
        this.inventoryCacheBytes -= entry.metadataBytes;
      }
    }
    const cached = this.inventoryCache.get(username);
    if (cached) {
      // Refresh LRU position without re-attesting the same durable generation.
      this.inventoryCache.delete(username);
      this.inventoryCache.set(username, cached);
      return cached;
    }
    const rejected = this.inventoryOverflowMarkers.get(username);
    if (rejected && rejected.stamp === before && rejected.maxBytes === this.inventoryCacheMaxBytes) {
      // Refresh the bounded LRU position; no disk read or hash on retries.
      this.inventoryOverflowMarkers.delete(username);
      this.inventoryOverflowMarkers.set(username, rejected);
      throw inventoryIndexTooLarge();
    }
    if (rejected) this.inventoryOverflowMarkers.delete(username);

    const snapshot = this.readSnapshot();
    const after = this.inventoryFileStamp();
    if (before !== after) {
      throw Object.assign(new Error("Sync inventory changed while reading"), { code: "SYNC_STORE_LOCK_BUSY" });
    }
    const user = ownRecord(snapshot.users, username) || { objects: {} };
    const objects = ownRecord(user, "objects") || {};
    const ids = Object.keys(objects).sort();
    const entries = [];
    const byId = new Map();
    const hash = crypto.createHash("sha256").update(JSON.stringify(username), "utf8");
    let metadataBytes = 0;
    for (const objectId of ids) {
      const record = ownRecord(objects, objectId);
      hash.update(JSON.stringify([objectId, record.operationId, record.versionId,
        record.revision, record.metadata]), "utf8");
      const entry = inventoryRecord(record);
      metadataBytes += Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
      if (metadataBytes > this.inventoryCacheMaxBytes) {
        // Never silently rebuild a too-large index on every page. Retain
        // only a tiny failure marker for this tenant/durable generation.
        if (this.inventoryFileStamp() !== after) {
          throw Object.assign(new Error("Sync inventory changed while indexing"), { code: "SYNC_STORE_LOCK_BUSY" });
        }
        this.inventoryOverflowMarkers.set(username, {
          stamp: after, maxBytes: this.inventoryCacheMaxBytes,
        });
        if (this.inventoryOverflowMarkers.size > INVENTORY_OVERFLOW_MARKERS_MAX_TENANTS) {
          this.inventoryOverflowMarkers.delete(this.inventoryOverflowMarkers.keys().next().value);
        }
        throw inventoryIndexTooLarge();
      }
      entries.push(entry);
      byId.set(objectId, entries.length - 1);
    }
    const result = { username, stamp: after, entries, byId, fingerprint: hash.digest("hex"),
      metadataBytes, maxBytes: this.inventoryCacheMaxBytes };
    while (this.inventoryCache.size >= INVENTORY_CACHE_MAX_TENANTS
      || this.inventoryCacheBytes + metadataBytes > INVENTORY_CACHE_TOTAL_MAX_BYTES) {
      const oldest = this.inventoryCache.keys().next().value;
      if (oldest === undefined) break;
      this.inventoryCacheBytes -= this.inventoryCache.get(oldest).metadataBytes;
      this.inventoryCache.delete(oldest);
    }
    this.inventoryCache.set(username, result);
    this.inventoryCacheBytes += metadataBytes;
    return result;
  }

  listInventory(username, { limit = INVENTORY_MAX_PAGE_ITEMS, cursor = null } = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > INVENTORY_MAX_PAGE_ITEMS) throw inventoryInputError();
    const index = this.inventoryIndex(username);
    let start = 0;
    if (cursor !== null) {
      const parsed = parseInventoryCursor(cursor);
      if (parsed.snapshot !== index.fingerprint) {
        throw Object.assign(new Error("Sync inventory changed"), { code: "SYNC_INVENTORY_CHANGED" });
      }
      const after = index.byId.get(parsed.after);
      if (after === undefined) throw inventoryInputError();
      start = after + 1;
    }
    const entries = [];
    // Reserve space for response metadata and the next cursor as well as the
    // records. This caps HTTP response size independently of library size.
    let bytes = 1024;
    while (entries.length < limit && start + entries.length < index.entries.length) {
      const record = index.entries[start + entries.length];
      const entryBytes = Buffer.byteLength(JSON.stringify(record), "utf8") + 1;
      if (bytes + entryBytes > INVENTORY_MAX_RESPONSE_BYTES) break;
      entries.push(record);
      bytes += entryBytes;
    }
    if (!entries.length && start < index.entries.length) {
      throw Object.assign(new Error("Sync inventory entry exceeds page limit"), { code: "SYNC_INVENTORY_OVERSIZED" });
    }
    const nextIndex = start + entries.length;
    // Cross-process writes may replace the store while we build a page; do
    // not ship a page from an uncommitted/replaced source or an orphaned lock.
    if (this.inventoryFileStamp() !== index.stamp) {
      throw Object.assign(new Error("Sync inventory changed while paging"), { code: "SYNC_STORE_LOCK_BUSY" });
    }
    return {
      protocolVersion: PROTOCOL_VERSION, view: "metadata", objects: entries,
      nextCursor: nextIndex < index.entries.length
        ? inventoryCursor(index.fingerprint, index.entries[nextIndex - 1].objectId) : null,
    };
  }

  history(username, objectId) {
    const user = ownRecord(this.readSnapshot().users, username) || { versions: {} };
    const versions = ownRecord(user, "versions") || {};
    return (ownRecord(versions, objectId) || []).map(publicRecord);
  }

  historyPage(username, objectId, { start = 0, limit = HISTORY_MAX_PAGE_ITEMS,
    expectedSnapshot = null, after = null } = {}) {
    const before = this.inventoryFileStamp();
    if (this.historySnapshotStamp !== before) {
      const current = this.readSnapshot();
      const afterRead = this.inventoryFileStamp();
      if (before !== afterRead) {
        throw Object.assign(new Error("Sync history changed while reading"), { code: "SYNC_STORE_LOCK_BUSY" });
      }
      this.state = current;
      this.historySnapshotStamp = afterRead;
      this.historySnapshotCache.clear();
    }
    if (this.inventoryFileStamp() !== before) {
      throw Object.assign(new Error("Sync history changed while paging"), { code: "SYNC_STORE_LOCK_BUSY" });
    }
    const user = ownRecord(this.state.users, username) || { versions: {} };
    const versions = ownRecord(ownRecord(user, "versions") || {}, objectId) || [];
    if (!versions.length) return { kind: "not_found" };
    const cacheKey = `${username}\0${objectId}`;
    let cached = this.historySnapshotCache.get(cacheKey);
    if (!cached || cached.stamp !== before) {
      cached = { stamp: before, snapshot: historySnapshot(versions), total: versions.length };
      this.historySnapshotCache.delete(cacheKey);
      this.historySnapshotCache.set(cacheKey, cached);
      while (this.historySnapshotCache.size > this.historySnapshotCacheMaxEntries) {
        this.historySnapshotCache.delete(this.historySnapshotCache.keys().next().value);
      }
    } else {
      this.historySnapshotCache.delete(cacheKey);
      this.historySnapshotCache.set(cacheKey, cached);
    }
    const snapshot = cached.snapshot;
    if (expectedSnapshot !== null && expectedSnapshot !== snapshot) return { kind: "changed" };
    if (!Number.isSafeInteger(start) || start < 0 || !Number.isSafeInteger(limit)
      || limit < 1 || limit > HISTORY_MAX_PAGE_ITEMS
      || (start > 0 && versions[start - 1]?.versionId !== after)) {
      return { kind: "invalid" };
    }
    const page = versions.slice(start, start + limit);
    const times = ownRecord(ownRecord(user, "versionTimes") || {}, objectId) || [];
    const deadlines = ownRecord(ownRecord(user, "versionProtectUntil") || {}, objectId) || [];
    const pausedDevices = ownRecord(user, "pausedDevices") || {};
    return { kind: "ok", snapshot, total: cached.total,
      versions: page.map(publicRecord),
      versionRetention: versionRetentionFor(page, times, deadlines, pausedDevices,
        this.effectiveRecoveryPolicy(this.state).recoveryRetentionMs, start, this.now()) };
  }

  historyWithRetention(username, objectId) {
    const snapshot = this.readSnapshot();
    const user = ownRecord(snapshot.users, username) || { versions: {} };
    const versions = ownRecord(user, "versions") || {};
    const history = ownRecord(versions, objectId) || [];
    const times = ownRecord(ownRecord(user, "versionTimes"), objectId) || [];
    const deadlines = ownRecord(ownRecord(user, "versionProtectUntil"), objectId) || [];
    const pausedDevices = ownRecord(user, "pausedDevices") || {};
    // Keep advisory retention outside the strictly attested version records.
    return {
      versions: history.map(publicRecord),
      versionRetention: versionRetentionFor(history, times, deadlines, pausedDevices,
        this.effectiveRecoveryPolicy(snapshot).recoveryRetentionMs, 0, this.now()),
    };
  }
}

const MAX_DEVICE_ID_LENGTH = 256;
const RESUME_MAX_FAILED_ATTEMPTS = 5;
const RESUME_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const RESUME_TRACKED_USERS_MAX = 10000;
// Same public placeholder hash used by the auth route so unknown users cost one bcrypt compare too.
const DUMMY_PASSWORD_HASH = "$2a$10$C8U56P8wZK.G7zWKmqF88e3f64PIxJ1xdTJN9WxiHcSVkYCfaSeDG";

function registerSyncRoutes({ app, authenticate, requirePermission, storagePath = process.env.SYNC_OBJECTS_FILE || "./data/sync-objects.json", deviceAuthorization = null, requireDeviceAuthorization = false, deviceRegistryPath = process.env.SYNC_DEVICE_REGISTRY || "", atomicDeviceRegistry = false, burstGuard = null, auditLog = null, auditLogBatch = null, bcrypt = null, loadUsers = null, saveUsers = null, commitSyncResumeProof = null, getTotpKey = null, legacyCutoverStrict = false, legacyCutoverFence = null }) {
  if (typeof atomicDeviceRegistry !== "boolean") {
    throw Object.assign(new Error("Invalid atomic sync device registry mode"), {
      code: "SYNC_ATOMIC_DEVICE_CONFIGURATION",
    });
  }
  if (atomicDeviceRegistry && (!requireDeviceAuthorization || deviceRegistryPath || deviceAuthorization)) {
    throw Object.assign(new Error("Strict atomic sync device authorization requires sole co-located registry authority"), {
      code: "SYNC_ATOMIC_DEVICE_CONFIGURATION",
    });
  }
  // server.js counts every request in the global per-IP limiter first (it sets req.rateLimit), and that
  // decision stands: a second window would roll over at another moment and refuse calls the global
  // ceiling allows. This limiter only applies when these routes are mounted without the global one.
  const syncRateLimit = rateLimit({
    skip: (req) => req.rateLimit !== undefined,
    windowMs: Number(process.env.ROUTE_RATE_LIMIT_WINDOW_MS) || 15 * 60 * 1000,
    limit: Number(process.env.API_RATE_LIMIT_MAX)
      || Math.min((Number(process.env.ROUTE_RATE_LIMIT_MAX) || 60) * 10, 10_000),
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: "Muitas solicitações. Tente novamente mais tarde." },
  });
  // One mount covers every sync route and leaves the route declarations as they are.
  app.use("/sync/v1", syncRateLimit);
  const persistUnderAccountFence = atomicDeviceRegistry ? createSyncSqliteAccountWriteFence() : null;
  // EXPERIMENTAL ROUTE CONTRACT, NOT A PRODUCTION ZK10 CUTOVER.
  // Default OFF because no immutable, externally witnessed account-wide
  // enrollment authority has been connected at application boot. This mode
  // cannot be promoted to production by toggling an env flag: switching it
  // back off after protected_enforced is an account downgrade. A production
  // bootstrap MUST always enforce remotely authenticated enrollment/negative
  // membership on every account, independent of any operator-local toggle.
  // A JWT, username, client header or local protected flag is never proof.
  const requestedStrict = String(process.env.ROOTARK_ZK10_SYNC_CUTOVER_STRICT || "").trim();
  const strictLegacyCutover = legacyCutoverStrict === true
    || (requestedStrict !== "" && requestedStrict !== "0" && requestedStrict !== "off");
  const fenceLegacySync = (operation, handler) => async (req, res) => {
    // A refused resume is a refused re-authentication, wherever it is turned down.
    const auditResumeRefusal = (reason) => {
      if (operation === "resume") audit("sync.device.resume.failed", req, req.params.deviceId, "resume", "failure", { reason });
    };
    const deny = (status, message, extra) => {
      auditResumeRefusal("cutover_denied");
      return errorResponse(res, status, message, extra);
    };
    if (!strictLegacyCutover) {
      try {
        return await handler(req, res);
      } catch (error) {
        auditResumeRefusal("unavailable");
        throw error;
      }
    }
    // This capability must be supplied ONLY by server bootstrap after it
    // verifies the immutable account-UUID mapping, owner-signed CURRENT
    // account-wide protected_enforced/migration head or a CURRENT authenticated
    // never-enrolled nonmembership proof, independent external monotonic floor
    // and custody. Its with... method must hold the external write/read fence
    // throughout the callback, not issue an unprotected stale allow verdict.
    // Reject structurally compatible fakes. The independently implemented
    // authority factory must own an unforgeable module-private WeakSet brand,
    // and must explicitly attest that this capability came from that factory.
    // Until that owner-signed external verifier is actually present, strict
    // mode must not execute ANY legacy handler, even with a supplied object.
    let authentic = false;
    try {
      const { isAuthenticZk10LegacyCutoverFence } =
        require("../services/zk10LegacyCutoverFence");
      authentic = typeof isAuthenticZk10LegacyCutoverFence === "function"
        && isAuthenticZk10LegacyCutoverFence(legacyCutoverFence) === true;
    } catch { /* uninstalled/unavailable external verifier is denial */ }
    const authorize = legacyCutoverFence?.withCurrentAccountLegacyPolicy;
    if (!authentic || typeof authorize !== "function") {
      return deny(503, "ZK10 external cutover authority unavailable",
        { code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE" });
    }
    let invoked = false;
    try {
      await authorize.call(legacyCutoverFence, Object.freeze({
        authenticatedUsername: req.user.username, operation,
      }), async (lease) => {
        if (invoked) throw new Error("ZK10 authorization callback invoked twice");
        invoked = true;
        // Callback admission is restricted to a fresh authenticated negative
        // membership proof. W117's protected_enforced MUST throw before this
        // callback; a signed future migration window needs its own explicit
        // operation-specific contract and is not implicitly treated as legacy.
        if (lease?.status !== "never_enrolled"
          || typeof lease.assertActive !== "function"
          || typeof lease.immutableAccountId !== "string") {
          throw new Error("ZK10 verified never-enrolled lease missing");
        }
        lease.assertActive();
        // Arm BEFORE handler invocation: a streaming handler may keep its
        // Promise unresolved while the external signed lease expires.
        const responseGuard = createZk10HttpResponseLeaseGuard(res, lease.signal,
          lease.assertActive);
        try {
          lease.assertActive();
          const result = await handler(req, res, lease);
          // A handler may return after headers/chunks but before HTTP finish.
          // Never release the external legacy lease at handler return.
          await responseGuard.waitForFinish();
          lease.assertActive();
          return result;
        } finally {
          // A handler throwing after it sent headers must never leave a stream
          // emitting bytes after its lease is released.
          if (res.headersSent && !res.writableFinished && !res.destroyed) res.destroy();
          responseGuard.disarm();
        }
      });
      if (!invoked && !res.headersSent) {
        return deny(503, "ZK10 cutover authorization was not established",
          { code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE" });
      }
    } catch (error) {
      if (res.headersSent || res.destroyed) return;
      // A trusted external verifier can distinguish a signed and CURRENT
      // protected cutover (403) from unknown/stale/unreachable authority (503).
      // An ordinary error is NEVER proof that an account was never enrolled.
      if (error?.code === "ZK10_LEGACY_ENFORCED") {
        return deny(403, "Legacy Sync disabled by owner cutover",
          { code: "ZK10_LEGACY_ENFORCED" });
      }
      return deny(503, "ZK10 external cutover authority unavailable",
        { code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE" });
    }
  };
  const audit = (eventType, req, deviceId, action, result, details = {}) => {
    if (typeof auditLog !== "function") return;
    return guardRefusalAudit(auditLog)(eventType, syncAuditActor(req.user), { type: "sync_device", id: String(deviceId).slice(0, 200) },
      action, result, syncAuditDetails(details, req.user));
  };
  const recoveryAuditReady = Promise.resolve().then(() => ready)
    .then(() => store.deliverRecoveryAudits(auditLog, { force: true, auditLogBatch }))
    .catch(() => false);
  // In-memory, per-user resume re-authentication limiter. `count` is confirmed wrong passwords;
  // `pending` is password checks in flight. Both count toward the limit, and a reservation is taken
  // synchronously before any await, so parallel requests cannot all pass the check.
  const resumeFailures = new Map();
  const reserveResumeAttempt = (username) => {
    const now = Date.now();
    let state = resumeFailures.get(username);
    if (state && now - state.windowStart >= RESUME_ATTEMPT_WINDOW_MS) { resumeFailures.delete(username); state = null; }
    if (state && state.count + state.pending >= RESUME_MAX_FAILED_ATTEMPTS) {
      return { state: null, retryAfter: Math.ceil((state.windowStart + RESUME_ATTEMPT_WINDOW_MS - now) / 1000), lockedState: state };
    }
    if (!state) {
      if (resumeFailures.size >= RESUME_TRACKED_USERS_MAX) resumeFailures.delete(resumeFailures.keys().next().value);
      state = { count: 0, pending: 0, windowStart: now };
      resumeFailures.set(username, state);
    }
    state.pending += 1;
    return { state, retryAfter: 0 };
  };
  const findUser = async (username) => {
    const users = await loadUsers();
    return Array.isArray(users) ? users.find((entry) => entry?.username === username) || null : null;
  };
  const verifyRegisteredDevice = !atomicDeviceRegistry && (deviceAuthorization ||(deviceRegistryPath ? async ({ username, operation, proof }) => {
    let registry;
    try { registry = JSON.parse(await fs.readFile(deviceRegistryPath, "utf8")); } catch { return false; }
    const record = registry?.devices?.[operation.deviceId];
    if (!record || record.username !== username || record.revoked || record.active === false || record.publicKey !== proof.publicKey) return false;
    return verifyAuthorizationProof(proof, operation, {
      username, trustedDevicePublicKeys: { [operation.deviceId]: record.publicKey },
      revokedDeviceIds: [],
    });
  } : null));
  const retentionMs = positiveEnvInteger(process.env.SYNC_RECOVERY_RETENTION_MS, DEFAULT_RECOVERY_RETENTION_MS);
  const maxBytes = positiveEnvInteger(process.env.SYNC_RECOVERY_MAX_BYTES, DEFAULT_RECOVERY_MAX_BYTES);
  const store = new SyncObjectStore(storagePath, { burstGuard: burstGuard || createSyncBurstGuard(), retentionMs, atomicDeviceRegistry, maxBytes });
  const ready = store.open();
  // Keep the rejected startup promise observable to boot supervisors, but
  // allow HTTP to return a bounded 503 rather than an unhandled rejection.
  ready.catch(() => {});
  const requireAdminPolicy = (req, res, next) => {
    if (req.user?.role !== "admin") return errorResponse(res, 403, "Administrator required");
    next();
  };
  const recoveryPolicyResponse = (policy) => ({
    ...policy,
    defaults: store.defaultPolicyView(),
    minimums: {
      recoveryRetentionMs: MIN_RECOVERY_RETENTION_MS,
      maxDestructive: MIN_BURST_LIMIT,
      maxPerObject: MIN_BURST_LIMIT,
      burstWindowMs: MIN_BURST_WINDOW_MS,
    },
  });
  const recoveryPolicyView = () => recoveryPolicyResponse(store.policyView());
  app.get("/admin/sync-recovery", authenticate, requirePermission("manageUsers"), requireAdminPolicy, async (req, res) => {
    try { await ready; } catch {
      return errorResponse(res, 503, "Sync atomic registry unavailable", { code: "SYNC_ATOMIC_REGISTRY_UNAVAILABLE" });
    }
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    try { return res.json(recoveryPolicyView()); }
    catch { return errorResponse(res, 503, "Sync recovery policy unavailable"); }
  });
  app.put("/admin/sync-recovery", authenticate, requirePermission("manageUsers"), requireAdminPolicy, async (req, res) => {
    try { await ready; } catch {
      return errorResponse(res, 503, "Sync atomic registry unavailable", { code: "SYNC_ATOMIC_REGISTRY_UNAVAILABLE" });
    }
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    const policy = parseRecoveryPolicyBody(req.body);
    if (!policy) return errorResponse(res, 400, "Invalid recovery policy");
    let change;
    try { change = await store.setRecoveryPolicy(policy); }
    catch (error) {
      if (error?.code === "SYNC_COMMIT_INDETERMINATE" || store.commitIndeterminate) {
        return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
      }
      if (error?.code === "SYNC_STORE_LOCK_BUSY") return errorResponse(res, 503, "Sync writer lock unavailable", { code: "SYNC_STORE_LOCK_BUSY" });
      throw error;
    }
    if (typeof auditLog === "function") {
      auditLog("sync.recovery.policy_changed", syncAuditActor(req.user), { type: "sync_policy", id: "recovery" },
        "updated", "success", syncAuditDetails({ previous: change.previous, current: change.policy }, req.user));
    }
    return res.json(recoveryPolicyResponse(change.policy));
  });
  async function persistWithRecoveryAuditDrain(user, operation, persist, lease = null) {
    const burstAttempt = createBurstAttemptState();
    for (;;) {
      lease?.assertActive();
      const result = persistUnderAccountFence
        ? await persistUnderAccountFence(user, operation, () => persist(burstAttempt))
        : await persist(burstAttempt);
      if (result?.kind !== "recovery_audit_batch") return result;
      await store.flushRecoveryAuditBatch(auditLog, auditLogBatch);
    }
  }
  const sizeGuard = (req, res, next) => {
    const length = Number(req.headers["content-length"]);
    if (Number.isSafeInteger(length) && length > MAX_REQUEST_BYTES) return errorResponse(res, 413, "Sync payload too large");
    next();
  };
  const write = async (req, res, input, lease = null) => {
    try { await ready; } catch {
      return errorResponse(res, 503, "Sync atomic registry unavailable",
        { code: "SYNC_ATOMIC_REGISTRY_UNAVAILABLE" });
    }
    const payload = input === undefined ? req.body : input;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return errorResponse(res, 400, "Invalid sync payload");
    if (Object.hasOwn(payload, "plaintext") || Object.hasOwn(payload, "fileKey")) return errorResponse(res, 400, "Plaintext and keys are not accepted");
    if (typeof payload.ciphertext === "string" && Buffer.byteLength(payload.ciphertext, "base64url") > MAX_CIPHERTEXT_BYTES) return errorResponse(res, 413, "Ciphertext too large");
    let operation;
    // Only trusted server configuration may select signed ingress. A request
    // cannot choose the legacy parser by omitting its proof. The co-located
    // transaction still independently verifies Ed25519 and current revocation.
    try { operation = atomicDeviceRegistry
      ? validateFreshSignedOperation(payload) : validateOperation(payload); }
    catch (error) { return errorResponse(res, error.code === "payload_too_large" ? 413 : error.code?.startsWith("authorization") ? 403 : 400, "Invalid sync operation"); }
    // Safe rollout: old unsigned development writes may remain available when
    // no device auth is required. A signed envelope OR a route configured for
    // device authorization must fail closed until an operator explicitly
    // provisions a private same-file registry. Do not auto-migrate user data.
    // Checking the legacy external registry again here would still race PUT.
    if (!atomicDeviceRegistry && (requireDeviceAuthorization || operation.authorization)) {
      return errorResponse(res, 503, "Protected Sync v2 requires atomic device registry",
        { code: "SYNC_PROTECTED_ATOMIC_REQUIRED" });
    }
    // POST and PUT carry the operation kind inside the signed envelope, so
    // checking only the route's fixed "upload" permission would let an
    // upload-only account delete objects by submitting a tombstone there.
    // The account's current server-authenticated delete permission is required
    // for every entry point that can persist a delete operation.
    if (operation.operation === "delete" && req.user?.permissions?.delete !== true) {
      return errorResponse(res, 403, "Sync delete permission required");
    }
    if (!atomicDeviceRegistry && (requireDeviceAuthorization || verifyRegisteredDevice)) {
      if (typeof verifyRegisteredDevice !== "function" || !operation.authorization) return errorResponse(res, 403, "Sync device authorization required");
      try {
        if (await verifyRegisteredDevice({ username: req.user.username, operation, proof: operation.authorization }) !== true) return errorResponse(res, 403, "Sync device authorization rejected");
      } catch { return errorResponse(res, 403, "Sync device authorization rejected"); }
    }
    let result;
    try {
      // A cutover observed while validating the operation must prevent the
      // storage call; the external authority MUST hold an atomic write lease
      // across store.put and not authorize a concurrent account cutover.
      lease?.assertActive();
      result = await persistWithRecoveryAuditDrain(req.user, operation,
        (burstAttempt) => store.put(req.user.username, operation, {
          actorRole: req.user?.role, actorSessionVersion: req.user?.sessionVersion,
          auditLog, auditLogBatch, deferRecoveryAuditDrain: true,
          burstAttempt,
        }), lease);
    } catch (error) {
      if (error?.code === "SYNC_ATOMIC_DEVICE_AUTH_REJECTED"
        || error?.code === "SYNC_ATOMIC_ACCOUNT_AUTH_REJECTED") {
        return errorResponse(res, 403, "Sync device authorization rejected");
      }
      if (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") {
        return errorResponse(res, 503, "Sync account authorization unavailable");
      }
      if (error?.code === "SYNC_PROTECTED_ATOMIC_REQUIRED") {
        return errorResponse(res, 503, "Protected Sync v2 requires atomic device registry",
          { code: "SYNC_PROTECTED_ATOMIC_REQUIRED" });
      }
      if (error?.code === "SYNC_COMMIT_INDETERMINATE" || store.commitIndeterminate) {
        return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
      }
      if (error?.code === "SYNC_STORE_LOCK_BUSY") {
        return errorResponse(res, 503, "Sync writer lock unavailable",
          { code: "SYNC_STORE_LOCK_BUSY" });
      }
      if (error?.code === "SYNC_RECOVERY_AUDIT_OUTBOX_FULL"
        || error?.code === "SYNC_RECOVERY_AUDIT_UNAVAILABLE") {
        return errorResponse(res, 503, "Sync recovery audit unavailable",
          { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
      }
      throw error;
    }
    // In particular, stale/conflict responses can contain server-readable
    // legacy metadata. Do not emit them after a bounded lease has expired.
    lease?.assertActive();
    if (store.recoveryAuditPending) {
      try { await store.deliverRecoveryAudits(auditLog, { auditLogBatch }); } catch {
        return errorResponse(res, 503, "Sync recovery audit unavailable",
          { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
      }
    }
    if (result.kind === "paused") {
      if (result.newlyPaused) audit("sync.burst.paused", req, result.deviceId, "paused", "partial", { limit: result.limit, windowMs: result.windowMs });
      return errorResponse(res, 423, "sync_burst_paused", { code: "sync_burst_paused", deviceId: result.deviceId });
    }
    if (result.kind === "retention_capacity") {
      return errorResponse(res, 507, "sync_recovery_capacity", { code: "SYNC_RECOVERY_CAPACITY" });
    }
    if (result.kind === "replay") return errorResponse(res, 409, "Replay rejected");
    if (result.kind === "path_conflict") return errorResponse(res, 409,
      "Remote path occupied by another active object", { code: "remote_path_collision" });
    if (result.kind === "version_conflict") return errorResponse(res, 409,
      "Sync version identifier already exists for this object", { code: "SYNC_VERSION_ID_REUSED" });
    if (result.kind === "stale") return errorResponse(res, 409, "Stale revision rejected", { currentRevision: result.current.revision, current: publicRecord(result.current) });
    if (result.kind === "conflict") return errorResponse(res, 409, "Base revision conflict", { currentRevision: result.current?.revision || null, current: result.current ? publicRecord(result.current) : null });
    return res.status(req.method === "POST" ? 201 : 200).json(publicRecord(result.record));
  };

  app.get("/sync/v1/objects", authenticate, requirePermission("listFiles"), fenceLegacySync("list", async (req, res, lease) => {
    await ready;
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    try {
      lease?.assertActive();
      if (req.query.view !== undefined || req.query.limit !== undefined || req.query.cursor !== undefined) {
        if (req.query.view !== "metadata" || req.query.objectId !== undefined
          || Object.keys(req.query).some((key) => !["view", "limit", "cursor"].includes(key))
          || (req.query.limit !== undefined && (typeof req.query.limit !== "string"
            || !/^[1-9][0-9]*$/.test(req.query.limit)))) {
          return errorResponse(res, 400, "Invalid sync inventory request");
        }
        const limit = req.query.limit === undefined ? INVENTORY_MAX_PAGE_ITEMS : Number(req.query.limit);
        const inventory = store.listInventory(req.user.username, {
          limit, cursor: req.query.cursor === undefined ? null : req.query.cursor,
        });
        lease?.assertActive();
        return res.json(inventory);
      }
      const objects = store.list(req.user.username, req.query.objectId ? String(req.query.objectId) : null);
      lease?.assertActive();
      res.json({ protocolVersion: PROTOCOL_VERSION, objects });
    } catch (error) {
      if (error?.code === "SYNC_INVENTORY_INPUT") return errorResponse(res, 400, "Invalid sync inventory request");
      if (error?.code === "SYNC_INVENTORY_CHANGED") return errorResponse(res, 409, "Sync inventory changed; restart pagination");
      if (error?.code === "SYNC_INVENTORY_INDEX_TOO_LARGE") {
        return errorResponse(res, 507, "metadata_index_too_large", { code: "metadata_index_too_large" });
      }
      return errorResponse(res, 503, "Sync inventory unavailable");
    }
  }));
  app.get("/sync/v1/objects/:objectId", authenticate, requirePermission("listFiles"), fenceLegacySync("read", async (req, res, lease) => {
    await ready;
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    let objects;
    try { objects = store.list(req.user.username, req.params.objectId); }
    catch { return errorResponse(res, 503, "Sync inventory unavailable"); }
    if (!objects.length) return errorResponse(res, 404, "Sync object not found");
    lease?.assertActive();
    res.json(objects[0]);
  }));
  app.get("/sync/v1/objects/:objectId/history", authenticate, requirePermission("listFiles"), fenceLegacySync("read", async (req, res, lease) => {
    await ready;
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    if (Object.keys(req.query || {}).some((key) => !["limit", "cursor"].includes(key))
      || (req.query?.limit !== undefined && (typeof req.query.limit !== "string"
        || !/^[1-9][0-9]*$/.test(req.query.limit)))) {
      return errorResponse(res, 400, "Invalid sync history request");
    }
    const isPaginated = req.query?.limit !== undefined || req.query?.cursor !== undefined;
    if (!isPaginated) {
      let history;
      try { history = store.historyWithRetention(req.user.username, req.params.objectId); }
      catch { return errorResponse(res, 503, "Sync history unavailable"); }
      if (!history.versions.length) return errorResponse(res, 404, "Sync object not found");
      let totalBytes = 1024;
      for (let index = 0; index < history.versions.length; index += 1) {
        const entry = history.versions[index];
        totalBytes += Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
        totalBytes += Buffer.byteLength(JSON.stringify(history.versionRetention[index]), "utf8") + 1;
        if (totalBytes > HISTORY_MAX_RESPONSE_BYTES) {
          return errorResponse(res, 413, "Sync history exceeds response limit; pagination required", {
            code: "SYNC_HISTORY_TOO_LARGE",
          });
        }
      }
      lease?.assertActive();
      return res.json({ protocolVersion: PROTOCOL_VERSION, ...history });
    }
    let start = 0;
    let expectedSnapshot = null;
    let after = null;
    if (req.query.cursor !== undefined) {
      const parsed = parseHistoryCursor(req.query.cursor);
      if (!parsed) return errorResponse(res, 400, "Invalid sync history cursor");
      start = parsed.index + 1;
      expectedSnapshot = parsed.snapshot;
      after = parsed.after;
    }
    const limit = Math.min(req.query.limit === undefined ? HISTORY_MAX_PAGE_ITEMS : Number(req.query.limit), HISTORY_MAX_PAGE_ITEMS);
    let pageResult;
    try {
      pageResult = store.historyPage(req.user.username, req.params.objectId,
        { start, limit, expectedSnapshot, after });
    } catch { return errorResponse(res, 503, "Sync history unavailable"); }
    if (pageResult.kind === "not_found") return errorResponse(res, 404, "Sync object not found");
    if (pageResult.kind === "changed") return errorResponse(res, 409, "Sync history changed during pagination");
    if (pageResult.kind !== "ok") return errorResponse(res, 400, "Invalid sync history cursor");
    const page = pageResult.versions;
    const versionRetention = pageResult.versionRetention;
    const boundedPage = [];
    const boundedRetention = [];
    let pageBytes = 1024;
    for (let index = 0; index < page.length; index += 1) {
      const entry = page[index];
      const retention = versionRetention[index];
      const entryBytes = Buffer.byteLength(JSON.stringify(entry), "utf8") + 1;
      const retentionBytes = Buffer.byteLength(JSON.stringify(retention), "utf8") + 1;
      if (pageBytes + entryBytes + retentionBytes > HISTORY_MAX_RESPONSE_BYTES) {
        if (!boundedPage.length) {
          return errorResponse(res, 413, "Sync history entry exceeds response limit", {
            code: "SYNC_HISTORY_TOO_LARGE",
          });
        }
        break;
      }
      boundedPage.push(entry);
      boundedRetention.push(retention);
      pageBytes += entryBytes + retentionBytes;
    }
    const nextIndex = start + boundedPage.length;
    const nextCursor = nextIndex < pageResult.total
      ? historyCursor(boundedPage[boundedPage.length - 1].versionId, nextIndex - 1, pageResult.snapshot) : null;
    lease?.assertActive();
    return res.json({ protocolVersion: PROTOCOL_VERSION, versions: boundedPage,
      versionRetention: boundedRetention, nextCursor });
  }));
  const pauseReviewRoute = (readDeviceId) => fenceLegacySync("read", async (req, res, lease) => {
    await ready;
    if (store.commitIndeterminate) return errorResponse(res, 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    const deviceId = readDeviceId(req);
    if (typeof deviceId !== "string" || !/^[A-Za-z0-9._:-]{1,160}$/.test(deviceId)) {
      return errorResponse(res, 400, "Invalid sync device id");
    }
    let review;
    try { review = store.pauseReview(req.user.username, deviceId); }
    catch { return errorResponse(res, 503, "Sync pause review unavailable"); }
    lease?.assertActive();
    audit("sync.burst.reviewed", req, deviceId, "review", "success", {
      evidenceAvailable: review.evidenceAvailable === true,
      affectedObjectCount: review.affectedObjectCount || 0,
      destructiveEvents: review.destructiveEvents || 0,
    });
    return res.json(review);
  });
  app.get("/sync/v1/devices/:deviceId/pause-review", authenticate,
    requirePermission("listFiles"), pauseReviewRoute((req) => req.params.deviceId));
  app.get("/sync/v1/devices/pause-review", authenticate,
    requirePermission("listFiles"), pauseReviewRoute((req) => req.query.deviceId));
  app.post("/sync/v1/objects", sizeGuard, authenticate, requirePermission("upload"),
    fenceLegacySync("write", (req, res, lease) => write(req, res, undefined, lease)));
  app.post("/sync/v1/objects/batch", sizeGuard, authenticate, requirePermission("upload"), async (req, res) => {
    // Never silently downgrade a signed compound mutation to two legacy PUTs.
    if (!atomicDeviceRegistry || !persistUnderAccountFence) {
      return errorResponse(res, 503, "Protected Sync v2 requires atomic device registry",
        { code: "SYNC_PROTECTED_ATOMIC_REQUIRED" });
    }
    try { await ready; } catch {
      return errorResponse(res, 503, "Sync atomic registry unavailable",
        { code: "SYNC_ATOMIC_REGISTRY_UNAVAILABLE" });
    }
    const body = req.body;
    if (!body || typeof body !== "object" || Array.isArray(body)
      || Reflect.ownKeys(body).length !== 1 || !Object.hasOwn(body, "operations")
      || !Array.isArray(body.operations) || body.operations.length !== 2) {
      return errorResponse(res, 400, "Invalid atomic sync batch");
    }
    // The application installs express.json({ limit: "9mb" }) for all Sync
    // routes. Also bound the aggregate parsed JSON, NOT each of the two
    // ciphertext envelopes separately, even under an alternate parser or
    // transfer without Content-Length.
    let aggregateBytes;
    try { aggregateBytes = Buffer.byteLength(JSON.stringify(body), "utf8"); }
    catch { return errorResponse(res, 400, "Invalid atomic sync batch"); }
    if (aggregateBytes > MAX_REQUEST_BYTES) {
      return errorResponse(res, 413, "Sync payload too large");
    }
    let operations;
    try {
      operations = body.operations.map((payload) => {
        if (!payload || typeof payload !== "object" || Array.isArray(payload)
          || Object.hasOwn(payload, "plaintext") || Object.hasOwn(payload, "fileKey")
          || (typeof payload.ciphertext === "string"
            && Buffer.byteLength(payload.ciphertext, "base64url") > MAX_CIPHERTEXT_BYTES)) {
          throw signedBatchFailure("invalid");
        }
        return validateFreshSignedOperation(payload);
      });
    } catch (error) {
      return errorResponse(res, error?.code?.startsWith("authorization") ? 403 : 400,
        "Invalid atomic sync batch");
    }
    const [deleted, moved] = operations;
    if (deleted.operation !== "delete" || moved.operation !== "move"
      || !deleted.authorization || !moved.authorization
      || deleted.metadata.path !== moved.metadata.path
      || deleted.compartmentId !== moved.compartmentId
      || deleted.keyEpoch !== moved.keyEpoch
      || deleted.operationId === moved.operationId
      || deleted.objectId === moved.objectId
      || deleted.fileId === moved.fileId
      || deleted.deviceId !== moved.deviceId
      || deleted.authorization.replayId === moved.authorization.replayId
      || deleted.authorization.idempotencyKey === moved.authorization.idempotencyKey) {
      return errorResponse(res, 400, "Invalid atomic sync batch");
    }
    if (req.user?.permissions?.delete !== true) {
      return errorResponse(res, 403, "Sync delete permission required");
    }
    if (store.recoveryAuditPending) {
      try { await store.deliverRecoveryAudits(auditLog, { auditLogBatch }); } catch {
        return errorResponse(res, 503, "Sync recovery audit unavailable",
          { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
      }
    }
    let outcome;
    try {
      outcome = await persistWithRecoveryAuditDrain(req.user, deleted,
        (burstAttempt) => store.putSignedBatch(req.user.username, operations, {
          actorRole: req.user?.role, actorSessionVersion: req.user?.sessionVersion,
          auditLog, auditLogBatch, deferRecoveryAuditDrain: true,
          burstAttempt,
        }));
    } catch (error) {
      if (error?.code === "SYNC_SIGNED_BATCH_REJECTED") {
        if (error.kind === "replay") {
          try { await store.deliverRecoveryAudits(auditLog, { force: true, auditLogBatch }); } catch {
            return errorResponse(res, 503, "Sync recovery audit unavailable",
              { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
          }
        }
        if (error.kind === "paused") return errorResponse(res, 423, "sync_burst_paused",
          { code: "sync_burst_paused" });
        if (error.kind === "invalid") return errorResponse(res, 400, "Invalid atomic sync batch");
        if (error.kind === "version_conflict") return errorResponse(res, 409,
          "Sync version identifier already exists for this object", { code: "SYNC_VERSION_ID_REUSED" });
        return errorResponse(res, 409, "Atomic sync batch conflict");
      }
      if (error?.code === "SYNC_ATOMIC_DEVICE_AUTH_REJECTED"
        || error?.code === "SYNC_ATOMIC_ACCOUNT_AUTH_REJECTED") {
        return errorResponse(res, 403, "Sync device authorization rejected");
      }
      if (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") {
        return errorResponse(res, 503, "Sync account authorization unavailable");
      }
      if (error?.code === "SYNC_COMMIT_INDETERMINATE" || store.commitIndeterminate) {
        return errorResponse(res, 503, "sync_commit_indeterminate",
          { code: "SYNC_COMMIT_INDETERMINATE" });
      }
      if (error?.code === "SYNC_STORE_LOCK_BUSY") {
        return errorResponse(res, 503, "Sync writer lock unavailable",
          { code: "SYNC_STORE_LOCK_BUSY" });
      }
      if (error?.code === "SYNC_RECOVERY_AUDIT_OUTBOX_FULL"
        || error?.code === "SYNC_RECOVERY_AUDIT_UNAVAILABLE") {
        return errorResponse(res, 503, "Sync recovery audit unavailable",
          { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
      }
      throw error;
    }
    if (store.recoveryAuditPending) {
      try { await store.deliverRecoveryAudits(auditLog, { auditLogBatch }); } catch {
        return errorResponse(res, 503, "Sync recovery audit unavailable",
          { code: "SYNC_RECOVERY_AUDIT_UNAVAILABLE" });
      }
    }
    if (outcome?.kind === "paused") {
      if (outcome.newlyPaused) {
        audit("sync.burst.paused", req, outcome.deviceId, "paused", "partial",
          { limit: outcome.limit, windowMs: outcome.windowMs });
      }
      return errorResponse(res, 423, "sync_burst_paused",
        { code: "sync_burst_paused", deviceId: outcome.deviceId });
    }
    if (outcome?.kind === "retention_capacity") {
      return errorResponse(res, 507, "sync_recovery_capacity",
        { code: "SYNC_RECOVERY_CAPACITY" });
    }
    return res.status(200).json({ protocolVersion: PROTOCOL_VERSION,
      objects: outcome.map(publicRecord) });
  });
  // Atomic signed batches have their own same-file account/device fence;
  // legacy endpoints instead require the independent legacy-cutover lease.
  app.put("/sync/v1/objects/:objectId", sizeGuard, authenticate, requirePermission("upload"),
    fenceLegacySync("write", (req, res, lease) => {
    if (req.body?.objectId && req.body.objectId !== req.params.objectId) return errorResponse(res, 400, "Object id mismatch");
    return write(req, res, undefined, lease);
  }));
  app.delete("/sync/v1/objects/:objectId", sizeGuard, authenticate, requirePermission("upload"), fenceLegacySync("write", (req, res, lease) => {
    if (req.body?.objectId && req.body.objectId !== req.params.objectId) return errorResponse(res, 400, "Object id mismatch");
    return write(req, res, { ...req.body, objectId: req.params.objectId, operation: "delete", tombstone: true }, lease);
  }));
  // Resume is a legacy WRITE endpoint too: it persists pause transitions,
  // replay-resistant 2FA intent and account-store proof consumption. Cover
  // the entire async lifecycle, including its final response, with the same
  // externally held account lease as legacy object writes.
  app.post("/sync/v1/devices/:deviceId/resume", authenticate, requirePermission("upload"), fenceLegacySync("resume", async (req, res, lease) => {
    // Every refusal of a resume attempt is recorded, with a fixed reason and no request data.
    const reject = (reason, status, message, extra) => {
      audit("sync.device.resume.failed", req, req.params.deviceId, "resume", "failure", { reason });
      return errorResponse(res, status, message, extra);
    };
    await ready;
    lease?.assertActive();
    if (store.commitIndeterminate) return reject("unavailable", 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
    const deviceId = req.params.deviceId;
    if (!deviceId || deviceId.length > MAX_DEVICE_ID_LENGTH) return reject("invalid_device_id", 400, "Invalid sync device id");
    const username = req.user.username;
    const body = req.body && typeof req.body === "object" ? req.body : {};
    // Convenience check only, NOT a security boundary: the caller declares its device in the body, which a
    // compromised device can omit or forge. The password re-authentication below is the actual barrier.
    if (typeof body.deviceId === "string" && body.deviceId === deviceId) {
      audit("sync.device.resume.failed", req, deviceId, "resume", "failure", { reason: "self_resume" });
      return errorResponse(res, 403, "Paused device cannot resume itself");
    }
    if (!bcrypt || typeof loadUsers !== "function") return reject("unavailable", 503, "Sync re-authentication unavailable");
    if (typeof body.password !== "string" || !body.password) return reject("missing_password", 400, "Password required");
    // Reserve synchronously (no await since the limit check): concurrent requests see this reservation.
    const reservation = reserveResumeAttempt(username);
    if (reservation.retryAfter) {
      // One record per paused device; every other id, which the caller can make up, shares a single one.
      // Attempts made while the pause cannot be read share their own, so they consume neither.
      let paused = null;
      try { paused = store.isDevicePausedCached(username, deviceId); } catch { /* unknown */ }
      const audited = (reservation.lockedState.lockoutAudited ||= new Set());
      const marker = paused === null ? false : paused ? deviceId : null;
      if (!audited.has(marker) && audit("sync.device.resume.failed", req, deviceId, "resume", "failure", { reason: "rate_limited" })) {
        audited.add(marker);
        // This id already has its record if the inventory later confirms it is paused.
        if (paused === null) audited.add(deviceId);
      }
      res.setHeader("Retry-After", String(reservation.retryAfter));
      return errorResponse(res, 429, "Too many failed re-authentication attempts");
    }
    const state = reservation.state;
    const fail = (reason) => {
      state.count += 1;
      audit("sync.device.resume.failed", req, deviceId, "resume", "failure", { reason });
      return errorResponse(res, 401, "Re-authentication failed");
    };
    try {
      const snapshot = await findUser(username);
      lease?.assertActive();
      const hasPassword = Boolean(snapshot && !snapshot.disabled && typeof snapshot.password === "string" && snapshot.password);
      const matches = await bcrypt.compare(body.password, hasPassword ? snapshot.password : DUMMY_PASSWORD_HASH);
      lease?.assertActive();
      if (store.commitIndeterminate) return reject("unavailable", 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
      if (!hasPassword || !matches) return fail("reauth_failed");
      const checkedHash = snapshot.password;
      const checkedSessionVersion = snapshot.sessionVersion || 0;
      // Re-load after the awaits above and revalidate; the account may have changed meanwhile.
      const users = loadUsers();
      const user = Array.isArray(users) ? users.find((entry) => entry?.username === username) : null;
      if (!user || user.disabled || user.password !== checkedHash || (user.sessionVersion || 0) !== checkedSessionVersion) {
        return reject("account_changed", 401, "Re-authentication failed");
      }
      let stagedResume = null;
      if (user.totpEnabled) {
        // Fail closed: 2FA is required but the key or the persistence helper is not available.
        if (typeof getTotpKey !== "function" || typeof commitSyncResumeProof !== "function") return reject("unavailable", 503, "Sync re-authentication unavailable");
        if (typeof body.code !== "string" || body.code.length > 256) return fail("second_factor_failed");
        let key;
        try { key = getTotpKey(); } catch { return reject("unavailable", 503, "Sync re-authentication unavailable"); }
        if (!Buffer.isBuffer(key) || key.length !== 32) return reject("unavailable", 503, "Sync re-authentication unavailable");
        // A recovery code is irreversibly consumed by saveUsers below. Refuse
        // to spend it if the sync store cannot currently commit a durable write.
        try { lease?.assertActive(); await store.assertWritable(); lease?.assertActive(); } catch {
          return reject("unavailable", 503, store.commitIndeterminate ? "sync_commit_indeterminate" : "Sync re-authentication unavailable",
            store.commitIndeterminate ? { code: "SYNC_COMMIT_INDETERMINATE" } : {});
        }
        let pending;
        let pauseFence;
        try {
          pending = store.pendingResume(username);
          pauseFence = store.pauseFence(username, deviceId);
        } catch { return reject("unavailable", 503, "Sync inventory unavailable"); }
        const pendingMatches = Boolean(pending
          && pending.deviceId === deviceId && pending.pauseFence === pauseFence
          && pending.version === 2
          && pending.passwordHash === checkedHash && pending.sessionVersion === checkedSessionVersion
          && pending.secretDigest === crypto.createHash("sha256").update(JSON.stringify(user.totpSecret)).digest("hex")
          && pending.authorizationDigest === authorizationDigest(user)
          && equalMac(pending.codeMac, resumeCodeMac(key, username, deviceId, pauseFence, body.code, pending)));
        let proof = null;
        if (!pendingMatches) {
          try { proof = await verifySecondFactor(user, body.code, key); } catch { return reject("unavailable", 503, "Sync re-authentication unavailable"); }
          lease?.assertActive();
          if (store.commitIndeterminate) return reject("unavailable", 503, "sync_commit_indeterminate", { code: "SYNC_COMMIT_INDETERMINATE" });
          if (!proof) return fail("second_factor_failed");
          // Even if a prior account CAS failed, the same pending factor is not
          // fresh re-authentication for cancellation/replacement.
          if (pending && pending.proof?.type === proof.type
            && (proof.type === "recovery" ? pending.proof.hash === proof.hash
              : proof.type === "totp" && (!Number.isSafeInteger(pending.proof.step)
                || proof.step <= pending.proof.step))) {
            return fail("pending_factor_reuse");
          }
        }
        // Re-load after async recovery-code verification and revalidate the account before committing replay state.
        const freshUsers = loadUsers();
        const freshUser = Array.isArray(freshUsers) ? freshUsers.find((entry) => entry?.username === username) : null;
        if (!freshUser || freshUser.disabled || freshUser.password !== checkedHash || (freshUser.sessionVersion || 0) !== checkedSessionVersion || !freshUser.totpEnabled) {
          return reject("account_changed", 401, "Re-authentication failed");
        }
        const secretDigest = crypto.createHash("sha256").update(JSON.stringify(freshUser.totpSecret)).digest("hex");
        if (pendingMatches && (secretDigest !== pending.secretDigest
          || authorizationDigest(freshUser) !== pending.authorizationDigest)) return fail("second_factor_or_authority_rotated");
        if (pendingMatches) {
          stagedResume = pending;
        } else {
          if (!commitSecondFactorProof(freshUser, proof)) return fail("second_factor_failed");
          stagedResume = {
            version: 2, deviceId, pauseFence,
            passwordHash: checkedHash, sessionVersion: checkedSessionVersion, secretDigest,
            authorizationDigest: authorizationDigest(freshUser),
            proof: proof.type === "recovery" ? { type: "recovery", hash: proof.hash } : { type: "totp", step: proof.step },
            expectedReplayDigest: secondFactorReplayDigest(freshUser),
          };
          stagedResume.codeMac = resumeCodeMac(key, username, deviceId, pauseFence, body.code, stagedResume);
          // Prepare or atomically replace the durable intent *before* spending
          // the fresh factor. The previous intent must still match our read,
          // and an external ZK10 account lease must remain active.
          lease?.assertActive();
          try { await store.stageResume(username, stagedResume, pending); } catch (error) {
            // A concurrent valid factor cannot overtake an already staged
            // single-use proof, even if both verified before the first commit.
            if (error?.code === "SYNC_RESUME_PENDING") return fail("concurrent_resume_pending");
            return reject("unavailable", 503, store.commitIndeterminate ? "sync_commit_indeterminate" : "Sync re-authentication unavailable",
              store.commitIndeterminate ? { code: "SYNC_COMMIT_INDETERMINATE" } : {});
          }
        }
        // This is an atomic, selective account-store CAS. In SQLite the proof
        // is applied inside BEGIN IMMEDIATE against the CURRENT user row.
        // Never persist freshUsers: it was read before stageResume's await and
        // can be obsolete after administrative revocation or password rotation.
        let accountCommit;
        try {
          lease?.assertActive();
          accountCommit = commitSyncResumeProof({
            username, passwordHash: checkedHash, sessionVersion: checkedSessionVersion,
            secretDigest: stagedResume.secretDigest,
            authorizationDigest: stagedResume.authorizationDigest,
            deviceId: stagedResume.deviceId, pauseFence: stagedResume.pauseFence,
            codeMac: stagedResume.codeMac,
            proof: stagedResume.proof,
            expectedReplayDigest: stagedResume.expectedReplayDigest,
          });
          if (accountCommit && typeof accountCommit.then === "function") throw new Error("Async account CAS forbidden");
        } catch { return reject("unavailable", 503, "Sync re-authentication unavailable"); }
        if (accountCommit !== "committed" && accountCommit !== "already") return fail("account_state_changed");
      }
      // Staged intent fences the exact pause nonce. If final persistence fails,
      // it stays paused and the MAC-bound intent survives restart for retry.
      let wasPaused;
      try {
        lease?.assertActive();
        ({ wasPaused } = stagedResume
          ? await store.finishStagedResume(username, stagedResume)
          : await store.resumeDevice(username, deviceId));
      } catch {
        return reject("unavailable", 503, store.commitIndeterminate ? "sync_commit_indeterminate" : "Sync re-authentication unavailable",
          store.commitIndeterminate ? { code: "SYNC_COMMIT_INDETERMINATE" } : {});
      }
      state.count = 0;
      if (wasPaused) audit("sync.device.resumed", req, deviceId, "resumed", "success", {});
      lease?.assertActive();
      return res.json({ protocolVersion: PROTOCOL_VERSION, deviceId, paused: false, wasPaused });
    } finally {
      // Releases the reservation. An internal error is not counted as a wrong password.
      state.pending -= 1;
    }
  }));
  return { store, ready, recoveryAuditReady };
}

module.exports = { MAX_CIPHERTEXT_BYTES, MAX_REQUEST_BYTES, SyncObjectStore, registerSyncRoutes };
