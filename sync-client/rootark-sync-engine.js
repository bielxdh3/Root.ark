"use strict";

const crypto = require("node:crypto");
const {
  keyType: ATOMIC_NATIVE_TYPE,
  keyAlgorithm: ATOMIC_NATIVE_ALGORITHM,
  publicExport: ATOMIC_NATIVE_EXPORT,
  arrayIsArray: NATIVE_ARRAY_IS_ARRAY,
} = require("../src/crypto/rootark-zk10-native-intrinsics-v1");
const { AsyncLocalStorage } = require("node:async_hooks");
const childProcess = require("node:child_process");
const { types: nodeUtilTypes } = require("node:util");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const path = require("node:path");
const { types: { isProxy } } = require("node:util");

// These primitives are captured when the trusted module is loaded. Transport,
// witness and CAS callbacks are untrusted extension points and may mutate the
// shared crypto/Buffer objects while an asynchronous admission is in flight.
const NativeBuffer = Buffer;
const NativeUint8Array = Uint8Array;
const NativeArray = Array;
const NativeJSON = JSON;
const NativeObject = Object;
const NativeObjectPrototype = Object.prototype;
const NativeReflect = Reflect;
const NativeNumber = Number;
const NativeRegExp = RegExp;
const NativeTypeError = TypeError;
const NativePromise = Promise;
const NativeGlobalThis = globalThis;
const nativeIsProxy = nodeUtilTypes.isProxy;
const nativeIsPromise = nodeUtilTypes.isPromise;
const nativeIsUint8Array = nodeUtilTypes.isUint8Array;
const nativeIsKeyObject = nodeUtilTypes.isKeyObject;
const nativeFunctionHasInstance = Function.prototype[Symbol.hasInstance];
const nativeAsyncLocalStorageGetStore = AsyncLocalStorage.prototype.getStore;
const nativeAsyncLocalStorageRun = AsyncLocalStorage.prototype.run;
const nativeBufferFrom = NativeBuffer.from.bind(NativeBuffer);
const nativeBufferAlloc = NativeBuffer.alloc.bind(NativeBuffer);
const nativeBufferByteLength = NativeBuffer.byteLength.bind(NativeBuffer);
const nativeBufferIsBuffer = NativeBuffer.isBuffer.bind(NativeBuffer);
const nativeBufferToString = NativeBuffer.prototype.toString;
const nativeBufferEquals = NativeBuffer.prototype.equals;
const nativeBufferSubarray = NativeBuffer.prototype.subarray;
const nativeBufferFill = NativeBuffer.prototype.fill;
const nativeCreateHash = crypto.createHash.bind(crypto);
const nativeHashUpdate = crypto.Hash.prototype.update;
const nativeHashDigest = crypto.Hash.prototype.digest;
const nativeRandomBytes = crypto.randomBytes.bind(crypto);
const nativeRandomUUID = crypto.randomUUID.bind(crypto);
const nativeVerify = crypto.verify.bind(crypto);
const nativeCreatePublicKey = crypto.createPublicKey.bind(crypto);
const nativeBufferFromProperty = NativeBuffer.from;
const nativeBufferIsBufferProperty = NativeBuffer.isBuffer;
const nativeCryptoVerifyProperty = crypto.verify;
const nativeCryptoCreateHashProperty = crypto.createHash;
const nativeCryptoCreatePublicKeyProperty = crypto.createPublicKey;
const nativeCryptoHashUpdateProperty = crypto.Hash.prototype.update;
const nativeCryptoHashDigestProperty = crypto.Hash.prototype.digest;
const nativeJsonParseProperty = NativeJSON.parse;
const NativeKeyObject = crypto.KeyObject;
// Node 22 exposes export() on PublicKeyObject, not the KeyObject base class.
// Resolve its native method once from a fixed, public RFC 8032 test key.
// This bootstrap key is never used for owner or witness authorization.
const nativePublicKeyObjectPrototype = Object.getPrototypeOf(nativeCreatePublicKey({
  key: nativeBufferFrom("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "hex"),
  format: "der", type: "spki",
}));
const nativeKeyObjectExport = nativePublicKeyObjectPrototype.export;
const nativeReflectApply = Reflect.apply;
const nativeObjectFreeze = Object.freeze;
const nativeObjectKeys = Object.keys;
const nativeObjectEntries = Object.entries;
const nativeObjectValues = Object.values;
const nativeObjectHasOwn = Object.hasOwn;
const nativeObjectCreate = Object.create;
const nativeObjectDefineProperty = Object.defineProperty;
const nativeObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
const nativeObjectGetPrototypeOf = Object.getPrototypeOf;
const nativeObjectSetPrototypeOf = Object.setPrototypeOf;
const nativeReflectOwnKeys = Reflect.ownKeys;
const nativeArrayIsArray = Array.isArray;
const nativeArrayIncludes = Array.prototype.includes;
const nativeArraySort = Array.prototype.sort;
const nativeArraySome = Array.prototype.some;
const nativeArrayEvery = Array.prototype.every;
const nativeArrayPush = Array.prototype.push;
const nativeArrayMap = Array.prototype.map;
const nativeArrayFilter = Array.prototype.filter;
const NativeMap = Map;
const nativeMapGet = Map.prototype.get;
const nativeMapSet = Map.prototype.set;
const nativeMapHas = Map.prototype.has;
const nativeMapDelete = Map.prototype.delete;
const nativeMapValues = Map.prototype.values;
const nativeMapForEach = Map.prototype.forEach;
const NativeSet = Set;
const nativeSetAdd = Set.prototype.add;
const nativeSetHas = Set.prototype.has;
const nativeSetDelete = Set.prototype.delete;
const nativePromiseResolve = Promise.resolve.bind(Promise);
const nativePromiseReject = Promise.reject.bind(Promise);
const nativePromiseThen = Promise.prototype.then;
const nativePromiseCatch = Promise.prototype.catch;
const nativePromiseFinally = Promise.prototype.finally;
const nativeRegExpExec = RegExp.prototype.exec;
const nativeRegExpTest = RegExp.prototype.test;
const nativeNumberIsSafeInteger = Number.isSafeInteger;
const nativeNumberIsInteger = Number.isInteger;
const nativeNumberIsFinite = Number.isFinite;
const nativeDateNow = Date.now;
const nativeMathMax = Math.max;
const nativeMathMin = Math.min;
const nativeStringStartsWith = String.prototype.startsWith;
const nativeStringSlice = String.prototype.slice;
const nativeStringSplit = String.prototype.split;
const nativeStringIncludes = String.prototype.includes;
const nativeStringReplace = String.prototype.replace;
const nativeStringLocaleCompare = String.prototype.localeCompare;
const nativeStringToLowerCase = String.prototype.toLowerCase;
const nativeBigIntToString = BigInt.prototype.toString;
const nativeDecodeURIComponent = decodeURIComponent;
const nativeObjectAssign = Object.assign;
const nativeJsonParse = NativeJSON.parse.bind(NativeJSON);
const nativeJsonStringifyDescriptor = nativeObjectGetOwnPropertyDescriptor(NativeJSON, "stringify");

const protocol = require("./rootark-sync-protocol");
const { verifyPinnedAtomicOwnerProvision } = require("./rootark-sync-atomic-owner-provision");
const { validatePortableRelativePath } = require("./rootark-sync-paths");
const { SyncJournal, renameWithRetry, safeJsonStringify } = require("./rootark-sync-journal");
const { readExactOpenedControlBytes } = require("./rootark-sync-held-control-read");
const { SyncConflictError, assertInventoryEntry, assertOpaqueEnvelope } = require("../public/client/rootark-sync-adapter");
const {
  openNativeRootSession,
  openCompiledNativeRootSession,
  isVerifiedNativeRootSession,
} = require("./rootark-sync-native-root-session-contract");
const canonicalJson = protocol.canonicalJson;
const NATIVE_ROOT_SESSIONS = new WeakMap();
function hasNativeCustody(engine) {
  const session = NATIVE_ROOT_SESSIONS.get(engine);
  return Boolean(session && isVerifiedNativeRootSession(session));
}


const SNAPSHOT_VERSION = 1;
// A v2 snapshot fences old clients that do not know how to replay the
// fsynced per-object eviction overlay. Upgrade durably BEFORE first PREPARE,
// not after staging a file; old v1 binaries must reject version 2. The
// explicit required flag prevents a vanished *entire* active journal from
// looking like a successfully compacted empty journal.
const EVICTION_LEDGER_SNAPSHOT_VERSION = 2;
// v1 added portable case-folding on POSIX, but marked migration complete even
// when a dirty legacy alias was retained. Revisit v1 snapshots under v2 so
// an already-stranded alias gets a durable watch when its bytes become clean.
const EXCLUDED_PATHS_CASEFOLD_VERSION = 2;
// Root-local availability fence, never an independently trusted ownership or
// rollback witness. Its location MUST NOT depend on caller snapshotPath.
const EVER_FOD_MARKER_NAME = ".rootark-sync-ever-fod";
const EVER_FOD_MARKER_BYTES = "rootark-sync-ever-fod-v1\n";
const INTERNAL_NAMES = nativeObjectFreeze([".rootark-trash", ".rootark-conflicts", ".rootark-sync-journal.json", ".rootark-sync-index.json", ".rootark-sync-evictions", ".rootark-sync.lock", ".rootark-webdav-owner.lock", EVER_FOD_MARKER_NAME]);
const INTERNAL_NAME_PREFIXES = nativeObjectFreeze([
  ".rootark-sync-lock-init-", ".rootark-sync-evictions-archive-", ".rootark-recovery-execution-",
  // A failed O_EXCL temp publication must not be cleaned by mutable name.
  // Its orphan is nonauthorizing transaction debris, never user content to
  // upload or a physical-cache path to reject during safe cold replay.
  ".rootark-sync-index.json.tmp-", ".rootark-sync-journal.json.tmp-",
]);
const RESERVED_CONTROL_TEMP_PREFIXES = Object.freeze([
  ".rootark-sync-index.json.tmp-", ".rootark-sync-journal.json.tmp-",
]);
const INBOUND_PAYLOAD_TEMP_PREFIX = ".rootark-sync-index.json.tmp-inbound-";
function isReservedHistoricalControlTemp(relative) {
  // The portable path validator reserves these prefixes in EVERY segment,
  // not just at root. Historical legitimate nested names therefore need
  // the same explicit fail-closed migration fence, never implicit deletion.
  return typeof relative === "string"
    && relative.split(/[\\/]/).some((segment) =>
      RESERVED_CONTROL_TEMP_PREFIXES.some((prefix) =>
        segment.toLowerCase().startsWith(prefix)));
}
function internalRootMetadata(rootDir, snapshotPath, journalPath) {
  const names = [...INTERNAL_NAMES];
  const prefixes = [...INTERNAL_NAME_PREFIXES];
  const newlyReservedNames = new Set();
  const newlyReservedPrefixes = new Set(RESERVED_CONTROL_TEMP_PREFIXES);
  for (const candidate of [snapshotPath, journalPath]) {
    if (typeof candidate !== "string") continue;
    const relative = path.relative(rootDir, path.resolve(candidate));
    if (relative === ".." || relative.startsWith(".." + path.sep)
      || path.isAbsolute(relative)) continue;
    // A nested custom control file would require trusted traversal and
    // reservation of every parent. Fail closed instead of uploading its
    // metadata or misclassifying it as recovery evidence.
    if (!relative || relative.includes(path.sep)) {
      fail("Nested sync control metadata inside cache root is unsupported", "unsafe_path");
    }
    if (!names.some((name) => name.toLowerCase() === relative.toLowerCase())) {
      names.push(relative);
      newlyReservedNames.add(relative.toLowerCase());
    }
    const prefix = relative + ".tmp-";
    if (!prefixes.some((name) => name.toLowerCase() === prefix.toLowerCase())) {
      prefixes.push(prefix);
      newlyReservedPrefixes.add(prefix.toLowerCase());
    }
  }
  return { names, prefixes, newlyReservedNames, newlyReservedPrefixes };
}
function isReservedHistoricalControlTempInMetadata(relative, metadata) {
  if (isReservedHistoricalControlTemp(relative)) return true;
  if (typeof relative !== "string" || relative.includes("/") || relative.includes("\\")) return false;
  const lower = relative.toLowerCase();
  return metadata.newlyReservedNames.has(lower)
    || [...metadata.newlyReservedPrefixes].some((prefix) => lower.startsWith(prefix));
}
function denyHistoricallyTrackedControlTemp(snapshot, metadata) {
  // These prefixes were user-legal on older clients. Silently skipping a
  // previously tracked file makes _reconcileLocal synthesize a signed DELETE.
  // Treat legacy overlap as an explicit migration/availability blocker,
  // never as physical evidence of user-requested deletion.
  for (const name of Object.keys(snapshot.files || {})) {
    if (isReservedHistoricalControlTempInMetadata(name, metadata)) {
      fail("Legacy tracked file collides with reserved control temporary", "invalid_snapshot");
    }
  }
  for (const entry of Object.values(snapshot.remoteOnly || {})) {
    if (isReservedHistoricalControlTempInMetadata(entry?.path, metadata)) {
      fail("Legacy remote-only file collides with reserved control temporary", "invalid_snapshot");
    }
  }
  for (const entry of Object.values(snapshot.pendingEvictions || {})) {
    if (isReservedHistoricalControlTempInMetadata(entry?.path, metadata)
      || isReservedHistoricalControlTempInMetadata(entry?.localPath, metadata)) {
      fail("Legacy pending eviction collides with reserved control temporary", "invalid_snapshot");
    }
  }
  for (const entry of Object.values(snapshot.pinnedFiles || {})) {
    if (isReservedHistoricalControlTempInMetadata(entry?.path, metadata)) {
      fail("Legacy pinned file collides with reserved control temporary", "invalid_snapshot");
    }
  }
}
const HISTORICAL_RESTORE_TEMP_SUFFIX = /\.tmp-[1-9][0-9]*-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const ROOT_MUTATION_QUEUES = new NativeMap();
const MAX_EVICTION_ATTEMPTS = 3;
const TRANSIENT_EVICTION_CODES = new NativeSet(["EBUSY", "EPERM", "EAGAIN"]);
const TRANSIENT_REMOTE_CODES = new NativeSet([
  "ECONNREFUSED", "ECONNRESET", "EPIPE", "ENETUNREACH", "EHOSTUNREACH",
  "ETIMEDOUT", "EAI_AGAIN", "offline", "UND_ERR_SOCKET", "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_HEADERS_TIMEOUT", "UND_ERR_BODY_TIMEOUT", "UND_ERR_ABORTED",
  "ERR_SOCKET_CLOSED", "ERR_STREAM_PREMATURE_CLOSE", "ERR_HTTP2_STREAM_CANCEL",
]);
const ROOT_MUTATION_CONTEXT = new AsyncLocalStorage();
const ROOT_MUTATION_OPERATION_CONTEXT = new AsyncLocalStorage();
const ROOT_MUTATION_PROMISE_TICKETS = new WeakMap();
// Only the module's cold admission and marker writers may set this latch.
// A successful and verified step clears it; a rejected potentially mutating
// syscall keeps the physical lock despite any later wrapper error.
function noteColdAdmissionWrite(rootDir, uncertain) {
  const lease = ROOT_MUTATION_CONTEXT.getStore();
  const key = process.platform === "win32" ? rootDir.toLowerCase() : rootDir;
  if (lease?.active === true && lease.queueKey === key) {
    lease.coldAdmissionUncertain = Boolean(uncertain);
  }
}
// A successfully published FOD payload with a failed later checkpoint may
// look like an unrelated local CREATE during the next reconciliation. This
// module-private negative-only latch retains the existing cross-process lock
// until independent operator recovery; it grants NO native root authority.
const INDETERMINATE_FOD_INBOUND = new WeakSet();
function denyIndeterminateInbound(engine) {
  if (INDETERMINATE_FOD_INBOUND.has(engine)) {
    fail("Incoming payload was published without a durable snapshot checkpoint",
      "sync_inbound_indeterminate");
  }
}
// Internal native-required mutation methods may be called by other methods
// only AFTER withMutationLock has acquired the exclusive physical root lock.
// The AsyncLocalStorage lease is private and cannot be forged by assigning an
// engine property. It becomes INACTIVE BEFORE releasing the kernel lock: an
// asynchronous callback can otherwise inherit the stale context and mutate
// after the lock owner returned. This is a cooperative call-graph fence, NOT
// root custody or authorization against hostile same-SID/UID writers.
function requireNativeRootMutationContext(engine) {
  if (!engine.requireNativeRootRecovery) return null;
  const queueKey = process.platform === "win32" ? engine.rootDir.toLowerCase() : engine.rootDir;
  const lease = ROOT_MUTATION_CONTEXT.getStore();
  if (!lease || lease.queueKey !== queueKey || lease.active !== true) {
    fail("Native-required sync mutation lacks its physical root lock", "sync_root_busy");
  }
  return lease;
}
// A private operation may pass an entry guard, await an attacker-controlled
// adapter/key callback, and continue AFTER the owner's callback returned.
// Keep the actual OS lock until EVERY started native-required operation has
// settled. Never treat a scheduled-but-not-started stale callback as active.
function retainNativeRootMutation(engine) {
  const lease = requireNativeRootMutationContext(engine);
  if (!lease) return { finish() {}, fail() {} };
  const ticket = { lease, possibleMutation: false };
  lease.inFlight.add(ticket);
  let retained = true;
  return {
    ticket,
    fail(error) {
      // A rejected read-only preflight has not started a root/remote write.
      // Do NOT poison the process lock for local_changes_pending, invalid
      // inventory, or a deliberate native-custody denial before publication.
      // Once a potentially mutating syscall starts, the opposite rule holds.
      if (ticket.possibleMutation || INDETERMINATE_FOD_INBOUND.has(engine)
        || engine.pinnedPolicyIndeterminate) lease.failures.set(ticket, error);
    },
    finish() {
      if (!retained) return;
      retained = false;
      lease.inFlight.delete(ticket);
      if (lease.inFlight.size === 0) {
        for (const notify of lease.idleWaiters.splice(0)) notify();
      }
    },
  };
}
function markNativeRootMutationAttempt(engine) {
  if (!engine.requireNativeRootRecovery) return;
  const lease = requireNativeRootMutationContext(engine);
  const ticket = ROOT_MUTATION_OPERATION_CONTEXT.getStore();
  if (!ticket || ticket.lease !== lease) {
    fail("Root mutation has no live private operation context", "sync_root_busy");
  }
  ticket.possibleMutation = true;
}
function markNativeRootMutationCompleted(engine) {
  if (!engine.requireNativeRootRecovery) return;
  const lease = requireNativeRootMutationContext(engine);
  const ticket = ROOT_MUTATION_OPERATION_CONTEXT.getStore();
  if (!ticket || ticket.lease !== lease) {
    fail("Root mutation completion has no private operation context", "sync_root_busy");
  }
  ticket.possibleMutation = false;
}
async function withNativeDurableMutationIntent(engine, write) {
  // An I/O API may report EIO after the durable write actually completed.
  // Keep that specific private ticket unsafe until a successful return.
  markNativeRootMutationAttempt(engine);
  const result = await write();
  markNativeRootMutationCompleted(engine);
  return result;
}
// Only a trusted caller that has durably/completely handled the EXACT child
// promise can acknowledge its failure. Error-object equality alone is unsafe:
// an adapter could reject two independent operations with one shared Error.
function acknowledgeHandledNativeMutationPromise(engine, promise, error) {
  if (!engine.requireNativeRootRecovery || !promise) return;
  const lease = requireNativeRootMutationContext(engine);
  const ticket = ROOT_MUTATION_PROMISE_TICKETS.get(promise);
  if (ticket && lease.failures.get(ticket) === error) lease.handledFailures.add(ticket);
}
// Module-private and deliberately non-overridable. A future verified native
// opener returning successfully must NEVER resume the legacy pathname replay.
function denyLegacyNativeRootReplay() {
  openNativeRootSession(true);
  fail("Legacy eviction recovery is not authorized by native custody", "root_session_native_unavailable");
}
function denyUntrustedNativeEviction() {
  // The recovery fence alone cannot make pathname-based stage/rename/unlink
  // safe. Reject both explicit and automatic Files On-Demand eviction before
  // consulting a path or changing remote-only/durable eviction state.
  // A future native opener returning does not enable this legacy JS route.
  openNativeRootSession(true);
  fail("Native rooted cache eviction is not operational", "root_session_native_unavailable");
}
function denyUntrustedNativeSignedDelete() {
  // A disappearance in a pathname scan (or an old pending signed tombstone)
  // is not independently verified authority to delete a remote object.
  // Even a future native opener cannot authorize this old JS write path.
  openNativeRootSession(true);
  fail("Native rooted signed DELETE is not operational", "root_session_native_unavailable");
}
function denyUntrustedNativeInboundPublish() {
  // A verified remote envelope is not authority to replace a physical cache
  // entry. The legacy inbound path still uses pathname rename(), which can
  // clobber a foreign same-UID/SID destination planted after its last check.
  // Even if a future native opener starts returning, never resume that path.
  openNativeRootSession(true);
  fail("Native rooted inbound publication is not operational", "root_session_native_unavailable");
}
// Called under the ordinary root mutation lock for all public operations.
// Never accept a mutable snapshot or config flag as proof that a root which
// has run Files On-Demand can return to legacy pathname mutation. An actor
// with write access to this same root can remove/replace this marker: it is
// NOT protection against same-SID tampering, rollback or malicious ancestry.
async function enforceEverFodRootMode(rootDir, filesOnDemand) {
  const markerPath = path.join(rootDir, EVER_FOD_MARKER_NAME);
  const checkExisting = async () => {
    // Open the entry first, then inspect and read the SAME held handle.
    // Do not authorize a pathname which changed between lstat and readFile.
    // This does not establish independent parent custody against same-SID ABA.
    let markerHandle;
    try {
      // A hostile same-user writer may substitute a FIFO with no writer.
      // O_NONBLOCK makes open fail/return immediately for that special file;
      // the held-descriptor regular-file check below then fails closed.
      markerHandle = await fsp.open(markerPath,
        fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0)
          | (fs.constants.O_NONBLOCK || 0));
    } catch (error) {
      if (error.code === "ENOENT") {
        // A dangling symlink is NOT a virgin root. Only a genuinely absent
        // directory entry permits an ordinary never-FOD client to continue.
        try { await fsp.lstat(markerPath); }
        catch (probeError) {
          if (probeError.code === "ENOENT") return false;
        }
      }
      fail("Unreadable Files On-Demand root marker", "root_mode_marker_invalid");
    }
    try {
      const heldBefore = await markerHandle.stat({ bigint: true });
      if (!heldBefore.isFile() || heldBefore.nlink !== 1n
        || heldBefore.size !== BigInt(Buffer.byteLength(EVER_FOD_MARKER_BYTES))) {
        fail("Invalid Files On-Demand root marker", "root_mode_marker_invalid");
      }
      const pathBefore = await fsp.lstat(markerPath, { bigint: true });
      if (!pathBefore.isFile() || pathBefore.isSymbolicLink()
        || !sameFileVersion(heldBefore, pathBefore)) {
        fail("Replaced Files On-Demand root marker", "root_mode_marker_invalid");
      }
      // The size in the first fstat is only a precondition: another same-UID
      // writer could enlarge this file before a readFile() consumes EOF.
      // Read no more than the literal expected length plus one sentinel byte
      // through this same held descriptor, even under concurrent growth.
      const expected = Buffer.from(EVER_FOD_MARKER_BYTES, "utf8");
      const bounded = Buffer.alloc(expected.length + 1);
      let bytesReadTotal = 0;
      while (bytesReadTotal < bounded.length) {
        const { bytesRead } = await markerHandle.read(bounded, bytesReadTotal,
          bounded.length - bytesReadTotal, bytesReadTotal);
        if (bytesRead === 0) break;
        bytesReadTotal += bytesRead;
      }
      const heldAfter = await markerHandle.stat({ bigint: true });
      const pathAfter = await fsp.lstat(markerPath, { bigint: true });
      if (bytesReadTotal !== expected.length
        || !bounded.subarray(0, bytesReadTotal).equals(expected)
        || !sameFileVersion(heldBefore, heldAfter)
        || !sameFileVersion(heldBefore, pathAfter)) {
        fail("Changed Files On-Demand root marker", "root_mode_marker_invalid");
      }
      return true;
    } catch (error) {
      if (error.code === "root_mode_marker_invalid") throw error;
      fail("Unreadable Files On-Demand root marker", "root_mode_marker_invalid");
    } finally { await markerHandle.close(); }
  };
  const exists = await checkExisting();
  if (exists) {
    if (!filesOnDemand) fail("Files On-Demand root cannot return to legacy sync", "root_mode_fod_required");
    return;
  }
  if (!filesOnDemand) return;

  // Create the marker before opening the journal, initial snapshot, or any
  // path-based reconciliation. A crash before a complete write leaves an
  // invalid marker and therefore denies subsequent opens, not a downgrade.
  let handle;
  noteColdAdmissionWrite(rootDir, true);
  try { handle = await fsp.open(markerPath, "wx", 0o600); }
  catch (error) {
    if (error.code === "EEXIST") {
      if (!(await checkExisting())) fail("Missing Files On-Demand root marker", "root_mode_marker_invalid");
      noteColdAdmissionWrite(rootDir, false);
      return;
    }
    throw error;
  }
  try {
    await handle.writeFile(EVER_FOD_MARKER_BYTES, "utf8");
    await handle.sync();
  } finally { await handle.close(); }
  // Windows may reject opening a directory for fsync; POSIX can fsync the
  // parent directory to durably publish the O_EXCL entry.
  let directoryHandle;
  try {
    directoryHandle = await fsp.open(rootDir, "r");
    await directoryHandle.sync();
  } catch (error) {
    if (!(process.platform === "win32" && ["EPERM", "EACCES", "EINVAL"].includes(error.code))
      && !["ENOTSUP", "EINVAL"].includes(error.code)) throw error;
  } finally { if (directoryHandle) await directoryHandle.close(); }
  if (!(await checkExisting())) fail("Missing Files On-Demand root marker", "root_mode_marker_invalid");
  noteColdAdmissionWrite(rootDir, false);
}

function createPinnedSha256() {
  const hash = nativeCreateHash("sha256");
  return {
    update(value) {
      nativeReflectApply(nativeHashUpdate, hash, [value]);
      return this;
    },
    digest(encoding) {
      return encoding === undefined
        ? nativeReflectApply(nativeHashDigest, hash, [])
        : nativeReflectApply(nativeHashDigest, hash, [encoding]);
    },
  };
}

function sha256Hex(value) {
  return createPinnedSha256().update(value).digest("hex");
}

function bufferToString(value, encoding) {
  return nativeReflectApply(nativeBufferToString, value, [encoding]);
}

function randomBase64Url(byteLength) {
  return bufferToString(nativeRandomBytes(byteLength), "base64url");
}

function zeroBuffer(value) {
  if (nativeBufferIsBuffer(value)) nativeReflectApply(nativeBufferFill, value, [0]);
}

function deepFreezeJson(value) {
  if (!value || typeof value !== "object") return value;
  const keys = nativeObjectKeys(value);
  for (let index = 0; index < keys.length; index += 1) {
    const descriptor = nativeObjectGetOwnPropertyDescriptor(value, keys[index]);
    if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
      fail("Captured JSON cannot contain accessors", "restore_remote_admission_unproven");
    }
    deepFreezeJson(descriptor.value);
  }
  nativeObjectSetPrototypeOf(value, null);
  return nativeObjectFreeze(value);
}

function captureSignedEnvelope(operation) {
  let canonicalBytes;
  let detached;
  try {
    canonicalBytes = canonicalJson(operation);
    detached = nativeJsonParse(canonicalBytes);
  } catch {
    fail("Historical restore envelope cannot be captured safely",
      "restore_remote_admission_unproven");
  }
  if (!detached || typeof detached !== "object" || nativeArrayIsArray(detached)
    || typeof detached.operationId !== "string"
  ) {
    fail("Signed operation envelope identity is invalid",
      "restore_remote_admission_unproven");
  }
  deepFreezeJson(detached);
  return nativeObjectFreeze({
    operation: detached,
    operationId: detached.operationId,
    canonicalBytes,
    digest: sha256Hex(canonicalBytes),
  });
}

function assertCapturedSignedEnvelope(captured) {
  if (!captured || !captured.operation || typeof captured.operationId !== "string"
    || captured.operation.operationId !== captured.operationId
  ) {
    fail("Signed operation identity changed during admission",
      "restore_remote_admission_unproven");
  }
  let canonical;
  try { canonical = canonicalJson(captured.operation); }
  catch {
    fail("Historical restore envelope cannot be revalidated",
      "restore_remote_admission_unproven");
  }
  if (canonical !== captured.canonicalBytes || sha256Hex(canonical) !== captured.digest) {
    fail("Signed operation envelope changed during admission",
      "restore_remote_admission_unproven");
  }
}

function captureHistoricalRestoreEnvelope(operation, engine) {
  const captured = captureSignedEnvelope(operation);
  if (captured.operation.operation !== "update" || !stringStartsWith(captured.operationId, "histrestore-")) {
    fail("Historical restore envelope identity is invalid", "restore_remote_admission_unproven");
  }
  const journal = ownDataValue(engine, "journal");
  const journalState = ownDataValue(journal, "state");
  const journalPending = ownDataValue(journalState, "pending");
  const adapter = ownDataValue(engine, "adapter");
  const adapterPush = ownDataValue(adapter, "push");
  const adapterValidate = ownDataValue(adapter, "validate");
  if (!journal || !journalState || !nativeArrayIsArray(journalPending)
    || nativeIsProxy(journalPending)
    || typeof adapterPush !== "function") {
    fail("Historical restore pending journal or transport is unavailable",
      "restore_remote_admission_unproven");
  }
  const engineMethods = captureMethodSet(engine, HISTORICAL_ENGINE_METHODS);
  const journalMethods = captureMethodSet(journal, HISTORICAL_JOURNAL_METHODS);
  let pendingIndex = -1;
  let pendingRecord = null;
  for (let index = 0; index < journalPending.length; index += 1) {
    const descriptor = nativeObjectGetOwnPropertyDescriptor(journalPending, `${index}`);
    if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
      fail("Historical restore journal pending list is ambiguous",
        "restore_remote_admission_unproven");
    }
    const candidate = descriptor.value;
    if (ownDataValue(candidate, "operationId") !== captured.operationId) continue;
    if (pendingRecord || signedEnvelopeDigest(candidate) !== captured.digest) {
      fail("Historical restore journal does not contain the exact signed envelope",
        "restore_remote_admission_unproven");
    }
    pendingIndex = index;
    pendingRecord = candidate;
  }
  if (!pendingRecord) fail("Historical restore is not durably pending",
    "restore_remote_admission_unproven");
  return nativeObjectFreeze({
    ...captured,
    journal,
    journalState,
    journalPending,
    journalPendingIndex: pendingIndex,
    journalPendingRecord: pendingRecord,
    adapter,
    adapterPush,
    adapterValidate,
    engineMethods,
    journalMethods,
    serializedEnvelopeRequired: adapterValidate === assertOpaqueEnvelope,
  });
}

function assertCapturedHistoricalRestoreEnvelope(captured) {
  assertCapturedSignedEnvelope(captured);
  if (captured.operation.operation !== "update" || !stringStartsWith(captured.operationId, "histrestore-")) {
    fail("Historical restore envelope identity changed during admission", "restore_remote_admission_unproven");
  }
}

function assertCapturedHistoricalRestorePending(engine, captured) {
  assertCapturedHistoricalRestoreEnvelope(captured);
  const journal = captured && captured.journal;
  const journalState = ownDataValue(journal, "state");
  const journalPending = ownDataValue(journalState, "pending");
  if (ownDataValue(engine, "journal") !== journal || nativeIsProxy(journalPending)
    || journalState !== captured.journalState
    || journalPending !== captured.journalPending
    || engine.adapter !== captured.adapter
    || ownDataValue(captured.adapter, "push") !== captured.adapterPush
    || ownDataValue(captured.adapter, "validate") !== captured.adapterValidate) {
    fail("The original signed historical restore is no longer the exact pending envelope",
      "restore_remote_admission_unproven");
  }
  // Inspect the pending index only after proving the array is not a Proxy;
  // even getOwnPropertyDescriptor() can execute attacker-controlled traps.
  const pendingDescriptor = journalPending && nativeObjectGetOwnPropertyDescriptor(
    journalPending, `${captured.journalPendingIndex}`);
  assertMethodSet(engine, captured.engineMethods);
  assertMethodSet(journal, captured.journalMethods);
  if (!pendingDescriptor || !nativeObjectHasOwn(pendingDescriptor, "value")
    || pendingDescriptor.value !== captured.journalPendingRecord
    || signedEnvelopeDigest(pendingDescriptor.value) !== captured.digest) {
    fail("The original signed historical restore is no longer the exact pending envelope",
      "restore_remote_admission_unproven");
  }
  let matchingPendingIds = 0;
  for (let index = 0; index < journalPending.length; index += 1) {
    const descriptor = nativeObjectGetOwnPropertyDescriptor(journalPending, `${index}`);
    if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
      fail("Historical restore journal pending list is ambiguous",
        "restore_remote_admission_unproven");
    }
    if (ownDataValue(descriptor.value, "operationId") === captured.operationId) {
      matchingPendingIds += 1;
      if (index !== captured.journalPendingIndex || descriptor.value !== captured.journalPendingRecord) {
        fail("Historical restore journal contains a substituted operation identity",
          "restore_remote_admission_unproven");
      }
    }
  }
  if (matchingPendingIds !== 1) {
    fail("Historical restore journal operation identity is not unique",
      "restore_remote_admission_unproven");
  }
  assertCapturedHistoricalRestoreEnvelope(captured);
}

function assertHistoricalRestorePhysicalAuthority(engine) {
  if (!engine || !engine.requireAuthorization || !engine.atomicBatchWitnessPublicKey
    || !engine.atomicBatchWitnessReadback || !engine.atomicBatchWitnessScope
    || !engine.atomicBatchOwnerIdentity || !engine.atomicBatchOwnerProvisionerPublicKey
    || !engine.atomicBatchCasFloorPublicKey || !engine.atomicBatchCasFloorReadback) {
    fail("Historical restore requires independently provisioned physical CURRENT authority",
      "restore_remote_admission_unproven");
  }
}

function hasHistoricalRestorePhysicalAuthority(engine) {
  try {
    assertHistoricalRestorePhysicalAuthority(engine);
    return true;
  } catch {
    return false;
  }
}

function pushCapturedHistoricalRestore(captured) {
  assertCapturedHistoricalRestoreEnvelope(captured);
  if (!captured || !captured.adapter || typeof captured.adapterPush !== "function"
    || ownDataValue(captured.adapter, "push") !== captured.adapterPush
    || ownDataValue(captured.adapter, "validate") !== captured.adapterValidate) {
    fail("Historical restore transport identity changed before POST",
      "restore_remote_admission_unproven");
  }
  if (NativeGlobalThis.JSON !== NativeJSON || !nativeJsonStringifyDescriptor
    || nativeJsonStringifyDescriptor.configurable !== true) {
    fail("Historical restore transport serializer is not trusted", "restore_remote_admission_unproven");
  }
  const currentDescriptor = nativeObjectGetOwnPropertyDescriptor(NativeJSON, "stringify");
  if (!currentDescriptor || currentDescriptor.configurable !== true) {
    fail("Historical restore transport serializer cannot be fenced", "restore_remote_admission_unproven");
  }
  let serializedEnvelope = false;
  const safeStringify = (value, replacer, space) => {
    if (replacer !== undefined || space !== undefined) {
      fail("Historical restore adapter requested non-canonical JSON serialization", "restore_remote_admission_unproven");
    }
    const canonical = canonicalJson(value);
    if (value && typeof value === "object") {
      const operationId = nativeObjectGetOwnPropertyDescriptor(value, "operationId");
      const operation = nativeObjectGetOwnPropertyDescriptor(value, "operation");
      const ciphertext = nativeObjectGetOwnPropertyDescriptor(value, "ciphertext");
      const authorization = nativeObjectGetOwnPropertyDescriptor(value, "authorization");
      if (operationId && nativeObjectHasOwn(operationId, "value")
        && operation && nativeObjectHasOwn(operation, "value")
        && ciphertext && nativeObjectHasOwn(ciphertext, "value")
        && authorization && nativeObjectHasOwn(authorization, "value")) {
        // A custom adapter cannot serialize a different signed operation B
        // after first serializing A to satisfy a superficial envelope check.
        if (operationId.value !== captured.operationId || operation.value !== "update"
          || canonical !== captured.canonicalBytes || sha256Hex(canonical) !== captured.digest) {
          fail("Historical restore adapter serialized a non-matching signed envelope", "restore_remote_admission_unproven");
        }
        serializedEnvelope = true;
      }
    }
    return canonical;
  };
  const fencedDescriptor = {
    configurable: true,
    enumerable: nativeJsonStringifyDescriptor.enumerable,
    get: () => safeStringify,
  };
  nativeObjectDefineProperty(NativeJSON, "stringify", fencedDescriptor);
  let result;
  let restoreFailure = null;
  try {
    result = nativeReflectApply(captured.adapterPush, captured.adapter, [captured.operation]);
  } finally {
    try {
      const descriptor = nativeObjectGetOwnPropertyDescriptor(NativeJSON, "stringify");
      if (!descriptor || descriptor.configurable === true) {
        if (!descriptor || descriptor.get !== fencedDescriptor.get
          || nativeObjectHasOwn(descriptor, "value")) {
          restoreFailure = new Error("Transport callback replaced the signed-envelope serializer fence");
          restoreFailure.code = "restore_transport_global_tamper";
          restoreFailure.status = 503;
        }
        nativeObjectDefineProperty(NativeJSON, "stringify", nativeJsonStringifyDescriptor);
      } else {
        restoreFailure = new Error("Transport callback made JSON.stringify non-configurable");
        restoreFailure.code = "restore_transport_global_tamper";
        restoreFailure.status = 503;
      }
    } catch {
      restoreFailure = new Error("Transport callback prevented restoration of JSON.stringify");
      restoreFailure.code = "restore_transport_global_tamper";
      restoreFailure.status = 503;
    }
  }
  if (restoreFailure) throw restoreFailure;
  // The production opaque adapter exposes validate/normalize and must cross
  // this exact serializer fence. Test-only/custom in-process adapters may
  // implement their own authenticated transport without JSON serialization.
  if (captured.serializedEnvelopeRequired && !serializedEnvelope) {
    fail("Historical restore adapter did not serialize the captured envelope",
      "restore_remote_admission_unproven");
  }
  return result;
}

function captureHistoricalRestoreAuthority(engine) {
  let scopeCanonical;
  let ownerCanonical;
  let scope;
  let ownerIdentity;
  try {
    scopeCanonical = canonicalJson(engine.atomicBatchWitnessScope);
    ownerCanonical = canonicalJson(engine.atomicBatchOwnerIdentity);
    scope = deepFreezeJson(nativeJsonParse(scopeCanonical));
    ownerIdentity = deepFreezeJson(nativeJsonParse(ownerCanonical));
  } catch {
    fail("Historical restore physical authority configuration is ambiguous",
      "restore_remote_admission_unproven");
  }
  return nativeObjectFreeze({
    scopeSource: engine.atomicBatchWitnessScope,
    ownerIdentitySource: engine.atomicBatchOwnerIdentity,
    witnessPublicKey: engine.atomicBatchWitnessPublicKey,
    witnessReadback: engine.atomicBatchWitnessReadback,
    casFloorPublicKey: engine.atomicBatchCasFloorPublicKey,
    casFloorReadback: engine.atomicBatchCasFloorReadback,
    scopeCanonical,
    ownerCanonical,
    scope,
    ownerIdentity,
  });
}

function assertHistoricalRestoreAuthoritySnapshot(engine, captured) {
  let scopeCanonical;
  let ownerCanonical;
  try {
    scopeCanonical = canonicalJson(engine.atomicBatchWitnessScope);
    ownerCanonical = canonicalJson(engine.atomicBatchOwnerIdentity);
  } catch {
    fail("Historical restore physical authority changed during readback",
      "restore_remote_admission_unproven");
  }
  if (engine.atomicBatchWitnessScope !== captured.scopeSource
    || engine.atomicBatchOwnerIdentity !== captured.ownerIdentitySource
    || engine.atomicBatchWitnessPublicKey !== captured.witnessPublicKey
    || engine.atomicBatchWitnessReadback !== captured.witnessReadback
    || engine.atomicBatchCasFloorPublicKey !== captured.casFloorPublicKey
    || engine.atomicBatchCasFloorReadback !== captured.casFloorReadback
    || scopeCanonical !== captured.scopeCanonical || ownerCanonical !== captured.ownerCanonical) {
    fail("Historical restore physical authority changed during readback",
      "restore_remote_admission_unproven");
  }
}

function signedEnvelopeDigest(operation) {
  return sha256Hex(canonicalJson(operation));
}

function hasExactKeys(value, required) {
  if (!value || typeof value !== "object" || nativeArrayIsArray(value)) return false;
  const actual = nativeObjectKeys(value);
  if (actual.length !== required.length) return false;
  for (let index = 0; index < required.length; index += 1) {
    let found = false;
    for (let cursor = 0; cursor < actual.length; cursor += 1) {
      if (actual[cursor] === required[index]) {
        found = true;
        break;
      }
    }
    if (!found) return false;
  }
  return true;
}

// v2 is intentionally incompatible with v1: a v1 receipt has no immutable
// owner-provisioned account/store namespace and MUST NOT authorize new ACKs.
const ATOMIC_ADMISSION_DOMAIN = "rootark-sync-atomic-batch-witness-v2\0";
const ATOMIC_CAS_FLOOR_DOMAIN = "rootark-sync-atomic-batch-external-cas-floor-v2\0";
// A standalone historical UPDATE has different semantics from the protected
// two-member WebDAV DELETE+MOVE transaction. Never reuse the pair signature
// domain to admit a singleton or accept a server-supplied receipt.
const RESTORE_ADMISSION_DOMAIN = "rootark-sync-historical-restore-physical-witness-v1\0";
const RESTORE_CAS_FLOOR_DOMAIN = "rootark-sync-historical-restore-physical-current-v1\0";
const ATOMIC_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function pinnedAtomicOwnerIdentity(value) {
  if (value == null) return null;
  // Detach option-owned getters just once. An apparent immutable identity
  // must not be replaced between constructor validation and signed readback.
  let identity;
  try { identity = nativeJsonParse(canonicalJson(value)); }
  catch { fail("Atomic batch owner identity is not canonical JSON", "authorization_required"); }
  const actualKeys = identity && typeof identity === "object" && !nativeArrayIsArray(identity)
    ? nativeObjectKeys(identity) : [];
  const requiredKeys = ["accountId", "storeId", "username", "compartmentId"];
  let exactKeys = actualKeys.length === requiredKeys.length;
  for (let index = 0; exactKeys && index < requiredKeys.length; index += 1) {
    let found = false;
    for (let cursor = 0; cursor < actualKeys.length; cursor += 1) {
      if (actualKeys[cursor] === requiredKeys[index]) { found = true; break; }
    }
    if (!found) exactKeys = false;
  }
  if (!identity || typeof identity !== "object" || nativeArrayIsArray(identity)
    || !exactKeys
    || typeof identity.accountId !== "string" || !regexTest(ATOMIC_UUID, identity.accountId)
    || typeof identity.storeId !== "string" || !regexTest(ATOMIC_UUID, identity.storeId)
    || typeof identity.username !== "string" || !identity.username || identity.username.length > 512
    || typeof identity.compartmentId !== "string"
    || !identity.compartmentId || identity.compartmentId.length > 512) {
    fail("Atomic batch requires immutable externally provisioned account/store identity",
      "authorization_required");
  }
  return deepFreezeJson(identity);
}
function pinnedAtomicWitnessKey(value) {
  if (value == null) return null;
  if (nativeIsProxy(value)) fail("Atomic authority key must not be a proxy", "authorization_required");
  let key;
  if (nativeBufferIsBuffer(value) || nativeIsUint8Array(value)) {
    key = nativeCreatePublicKey({ key: nativeBufferFrom(value), format: "der", type: "spki" });
  } else if (typeof value === "string" && regexTest(/^[A-Za-z0-9_-]{40,512}$/, value)) {
    const der = nativeBufferFrom(value, "base64url");
    if (bufferToString(der, "base64url") !== value) {
      fail("Atomic batch witness key is not canonical", "authorization_required");
    }
    key = nativeCreatePublicKey({ key: der, format: "der", type: "spki" });
  } else if (nativeIsKeyObject(value) && ATOMIC_NATIVE_TYPE.call(value) === "public") {
    // createPublicKey(publicKeyObject) throws ERR_CRYPTO_INVALID_KEY_OBJECT_TYPE:
    // an independently supplied public pin is already a parsed KeyObject.
    key = value;
  } else {
    // createPublicKey({ key: getter }) executes caller code inside the
    // synchronous owner-verification boundary, before its crypto signature.
    fail("Atomic authority pin requires plain encoded Ed25519 key bytes",
      "authorization_required");
  }
  if (ATOMIC_NATIVE_TYPE.call(key) !== "public" || ATOMIC_NATIVE_ALGORITHM.call(key) !== "ed25519") {
    fail("Atomic batch witness pin must be an Ed25519 public key",
      "authorization_required");
  }
  return nativeCreatePublicKey({ key: ATOMIC_NATIVE_EXPORT.call(key, { type: "spki", format: "der" }),
    format: "der", type: "spki" });
}
function verifyAtomicBatchAdmission(response, operations, trustedWitnessKey, trustedScope, identity,
  historicalRestore = false) {
  // Client-signed envelopes echoed by the server are NOT evidence that the
  // server committed them. Only a separate pinned witness can attest the
  // exact physical store head AFTER the two operations become durable.
  if (!trustedWitnessKey || !nativeArrayIsArray(operations)
    || (historicalRestore
      ? operations.length !== 1 || operations[0]?.operation !== "update"
        || typeof operations[0]?.operationId !== "string"
        || !stringStartsWith(operations[0].operationId, "histrestore-")
      : operations.length !== 2)) fail("Independent atomic batch witness is unavailable",
    "sync_atomic_batch_indeterminate");
  const receipt = response?.atomicAdmission;
  const statement = receipt?.statement;
  const required = ["version", "scope", "accountId", "storeId", "username",
    "compartmentId", "nonce", "operationIds", "envelopeDigests",
    "commitId", "storeHeadSha256", "fencingEpoch", "physicalDurable"];
  let operationMismatch = false;
  for (let index = 0; index < operations.length; index += 1) {
    const operation = operations[index];
    if (!operation || typeof operation !== "object"
      || operation.authorization?.username !== identity?.username
      || operation.compartmentId !== identity?.compartmentId
      || statement?.operationIds?.[index] !== operation.operationId
      || statement?.envelopeDigests?.[index] !== signedEnvelopeDigest(operation)) {
      operationMismatch = true;
      break;
    }
  }
  if (!hasExactKeys(receipt, ["signature", "statement"])
    || !hasExactKeys(statement, required)
    || statement.version !== 2 || statement.scope !== trustedScope
    || !identity || statement.accountId !== identity.accountId
    || statement.storeId !== identity.storeId
    || statement.username !== identity.username
    || statement.compartmentId !== identity.compartmentId
    || statement.physicalDurable !== true
    || typeof statement.nonce !== "string"
    || !regexTest(/^[A-Za-z0-9_-]{43}$/, statement.nonce)
    || !nativeNumberIsSafeInteger(statement.fencingEpoch) || statement.fencingEpoch < 1
    || typeof statement.commitId !== "string" || !regexTest(/^[A-Za-z0-9_-]{16,128}$/, statement.commitId)
    || typeof statement.storeHeadSha256 !== "string"
    || !regexTest(/^[a-f0-9]{64}$/, statement.storeHeadSha256)
    || !nativeArrayIsArray(statement.operationIds) || statement.operationIds.length !== operations.length
    || !nativeArrayIsArray(statement.envelopeDigests) || statement.envelopeDigests.length !== operations.length
    || operationMismatch
    || typeof receipt.signature !== "string"
    || !regexTest(/^[A-Za-z0-9_-]{86}$/, receipt.signature)) {
    fail("Atomic batch lacks an exact independent durable admission receipt",
      "sync_atomic_batch_indeterminate");
  }
  const signature = nativeBufferFrom(receipt.signature, "base64url");
  if (signature.length !== 64
    || bufferToString(signature, "base64url") !== receipt.signature
    || !nativeVerify(null, nativeBufferFrom((historicalRestore ? RESTORE_ADMISSION_DOMAIN : ATOMIC_ADMISSION_DOMAIN)
      + canonicalJson(statement), "utf8"), trustedWitnessKey, signature)) {
    fail("Independent atomic batch witness signature invalid",
      "sync_atomic_batch_indeterminate");
  }
}
function verifyAtomicBatchCasFloor(floor, witnessStatement, trustedCasKey,
  trustedScope, expectedNonce, identity, historicalRestore = false) {
  // An independent, off-host CAS reader must attest the CURRENT retained
  // physical head with a separate pinned signer. A new witness nonce alone
  // cannot distinguish a re-signed stale head after physical rollback.
  // Detach any callback-owned objects/getters before checking fields or
  // verifying bytes; an accessor must not swap a value between comparison
  // against the physical witness and Ed25519 verification.
  let detached;
  try { detached = nativeJsonParse(canonicalJson(floor)); }
  catch { fail("External CAS floor is not canonical JSON", "sync_atomic_batch_indeterminate"); }
  const statement = detached?.statement;
  const keys = ["version", "scope", "accountId", "storeId", "nonce",
    "commitId", "storeHeadSha256", "fencingEpoch", "sequence", "current"];
  if (!trustedCasKey || !hasExactKeys(detached, ["statement", "signature"])
    || !hasExactKeys(statement, keys)
    || statement.version !== 2 || statement.scope !== trustedScope
    || !identity || statement.accountId !== identity.accountId
    || statement.storeId !== identity.storeId
    || statement.accountId !== witnessStatement.accountId
    || statement.storeId !== witnessStatement.storeId
    || statement.scope !== witnessStatement.scope
    || statement.nonce !== expectedNonce || statement.current !== true
    || !nativeNumberIsSafeInteger(statement.sequence) || statement.sequence < 1
    || statement.commitId !== witnessStatement.commitId
    || statement.storeHeadSha256 !== witnessStatement.storeHeadSha256
    || statement.fencingEpoch !== witnessStatement.fencingEpoch
    || typeof detached.signature !== "string"
    || !regexTest(/^[A-Za-z0-9_-]{86}$/, detached.signature)) {
    fail("External CAS floor does not attest the same current batch head",
      "sync_atomic_batch_indeterminate");
  }
  const signature = nativeBufferFrom(detached.signature, "base64url");
  if (signature.length !== 64 || bufferToString(signature, "base64url") !== detached.signature
    || !nativeVerify(null, nativeBufferFrom((historicalRestore ? RESTORE_CAS_FLOOR_DOMAIN : ATOMIC_CAS_FLOOR_DOMAIN)
      + canonicalJson(statement), "utf8"), trustedCasKey, signature)) {
    fail("External CAS current floor signature invalid",
      "sync_atomic_batch_indeterminate");
  }
}
function envelopeCopy(operation) {
  // Detach incoming JSON from transport/callback-owned mutable references.
  // An async key resolver must never be able to swap an already-verified
  // signed envelope before the filesystem is changed.
  return nativeJsonParse(canonicalJson(operation));
}

function assertInventoryMatchesEnvelope(operation, inventory) {
  if (operation.objectId !== inventory.objectId || operation.fileId !== inventory.fileId
    || operation.versionId !== inventory.versionId || operation.operationId !== inventory.operationId
    || operation.tombstone !== inventory.tombstone || operation.operation !== inventory.operation
    || operation.keyEpoch !== inventory.keyEpoch || operation.compartmentId !== inventory.compartmentId
    || operation.deviceId !== inventory.deviceId || operation.protocolVersion !== inventory.protocolVersion
    || protocol.canonicalJson(operation.baseRevision) !== protocol.canonicalJson(inventory.baseRevision)
    || protocol.canonicalJson(operation.revision) !== protocol.canonicalJson(inventory.revision)
    || protocol.canonicalJson(operation.metadata) !== protocol.canonicalJson(inventory.metadata)) {
    fail("Remote object changed since metadata inventory", "inventory_changed");
  }
}

function signedWebDavEventId(operation) {
  // Only an exact deterministic WebDAV operation ID can group two pending
  // signed envelopes. Never infer batch ownership from adjacent array order
  // alone, an untrusted metadata field or a caller-selected operation ID.
  if (!operation || typeof operation !== "object"
    || !nativeObjectHasOwn(operation, "authorization")
    || !nativeReflectApply(nativeArrayIncludes, ["delete", "move"], [operation.operation])
    || typeof operation.operationId !== "string"
    || typeof operation.metadata?.path !== "string") return null;
  const parts = nativeReflectApply(nativeRegExpExec,
    /^webdav-(.+)-([a-f0-9]{24})$/, [operation.operationId]);
  if (!parts || parts[1].length > 100) return null;
  const digest = stringSlice(sha256Hex(`${operation.operation}:${operation.metadata.path}`), 0, 24);
  return parts[2] === digest ? parts[1] : null;
}

function assertAtomicSignedOverwritePair(deleted, moved) {
  const event = signedWebDavEventId(deleted);
  if (!event || event !== signedWebDavEventId(moved)
    || deleted.operation !== "delete" || moved.operation !== "move"
    || deleted.metadata.path !== moved.metadata.path
    || !moved.metadata.sourcePath || deleted.deviceId !== moved.deviceId
    || deleted.compartmentId !== moved.compartmentId
    || deleted.keyEpoch !== moved.keyEpoch
    || deleted.objectId === moved.objectId || deleted.fileId === moved.fileId
    || deleted.operationId === moved.operationId
    || deleted.authorization.replayId === moved.authorization.replayId
    || deleted.authorization.idempotencyKey === moved.authorization.idempotencyKey) {
    fail("Signed WebDAV overwrite batch identity or order mismatch", "authorization_rejected");
  }
  return true;
}

function fail(message, code = "sync_engine_error") {
  throw nativeObjectAssign(new Error(message), { code });
}

function ownDataValue(value, key) {
  if (!value || (typeof value !== "object" && typeof value !== "function")
    || nativeIsProxy(value)) return undefined;
  const descriptor = nativeObjectGetOwnPropertyDescriptor(value, key);
  return descriptor && nativeObjectHasOwn(descriptor, "value") ? descriptor.value : undefined;
}

function ownDataOption(options, key) {
  if (!options || typeof options !== "object" || nativeIsProxy(options)) {
    fail("Sync options must be a non-proxy data object", "invalid_sync_options");
  }
  const descriptor = nativeObjectGetOwnPropertyDescriptor(options, key);
  if (descriptor && !nativeObjectHasOwn(descriptor, "value")) {
    fail(`Sync option ${key} must be an own data property`, "invalid_sync_options");
  }
  return descriptor ? descriptor.value : undefined;
}

function assertPlainJsonDataGraph(value, label, seen = new NativeSet(), checked = new NativeSet(),
  budget = { nodes: 0 }, depth = 1) {
  if (depth > 24) fail(`${label} exceeds the owner JSON depth budget`, "authorization_required");
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!nativeNumberIsFinite(value)) fail(`${label} contains a non-finite number`, "authorization_required");
    return;
  }
  if (!value || typeof value !== "object" || nativeIsProxy(value)) {
    fail(`${label} must contain only plain JSON data`, "authorization_required");
  }
  if (nativeReflectApply(nativeSetHas, seen, [value])) fail(`${label} must not contain cycles`, "authorization_required");
  // Only visit a shared object once. The protocol's memoized expansion budget
  // separately counts every alias in the eventual serialized JSON.
  if (nativeReflectApply(nativeSetHas, checked, [value])) return;
  if (++budget.nodes > 1024) fail(`${label} exceeds the owner JSON node budget`, "authorization_required");
  nativeReflectApply(nativeSetAdd, seen, [value]);
  if (nativeArrayIsArray(value)) {
    if (value.length > 1024 || nativeObjectGetPrototypeOf(value) !== NativeArray.prototype
      || nativeObjectKeys(value).length !== value.length
      || nativeReflectOwnKeys(value).length !== value.length + 1) {
      fail(`${label} contains an ambiguous array`, "authorization_required");
    }
    for (let index = 0; index < value.length; index += 1) {
      const descriptor = nativeObjectGetOwnPropertyDescriptor(value, `${index}`);
      if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
        fail(`${label} contains an array accessor or hole`, "authorization_required");
      }
      assertPlainJsonDataGraph(descriptor.value, label, seen, checked, budget, depth + 1);
    }
    nativeReflectApply(nativeSetDelete, seen, [value]);
    nativeReflectApply(nativeSetAdd, checked, [value]);
    return;
  }
  const prototype = nativeObjectGetPrototypeOf(value);
  if (prototype !== NativeObjectPrototype && prototype !== null) {
    fail(`${label} must contain only plain objects`, "authorization_required");
  }
  const keys = nativeObjectKeys(value);
  if (keys.length > 1024 || nativeReflectOwnKeys(value).length !== keys.length) {
    fail(`${label} contains hidden or symbol properties`, "authorization_required");
  }
  for (let index = 0; index < keys.length; index += 1) {
    const descriptor = nativeObjectGetOwnPropertyDescriptor(value, keys[index]);
    if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
      fail(`${label} contains an accessor`, "authorization_required");
    }
    assertPlainJsonDataGraph(descriptor.value, label, seen, checked, budget, depth + 1);
  }
  nativeReflectApply(nativeSetDelete, seen, [value]);
  nativeReflectApply(nativeSetAdd, checked, [value]);
}

function assertOwnerProvisionPrimitives() {
  if (NativeGlobalThis.Buffer !== NativeBuffer || NativeGlobalThis.Uint8Array !== NativeUint8Array
    || NativeGlobalThis.Array !== NativeArray || NativeGlobalThis.Object !== NativeObject
    || NativeGlobalThis.Reflect !== NativeReflect || NativeGlobalThis.Number !== NativeNumber
    || NativeGlobalThis.RegExp !== NativeRegExp || NativeGlobalThis.JSON !== NativeJSON
    || NativeBuffer.from !== nativeBufferFromProperty || NativeBuffer.isBuffer !== nativeBufferIsBufferProperty
    || NativeBuffer.prototype.toString !== nativeBufferToString || NativeBuffer.prototype.equals !== nativeBufferEquals
    || crypto.verify !== nativeCryptoVerifyProperty || crypto.createHash !== nativeCryptoCreateHashProperty
    || crypto.createPublicKey !== nativeCryptoCreatePublicKeyProperty || crypto.KeyObject !== NativeKeyObject
    || crypto.Hash.prototype.update !== nativeCryptoHashUpdateProperty
    || crypto.Hash.prototype.digest !== nativeCryptoHashDigestProperty
    || nativePublicKeyObjectPrototype.export !== nativeKeyObjectExport
    || NativeArray.isArray !== nativeArrayIsArray || NativeArray.prototype.includes !== nativeArrayIncludes
    || NativeArray.prototype.some !== nativeArraySome || NativeArray.prototype.every !== nativeArrayEvery
    || NativeRegExp.prototype.test !== nativeRegExpTest || NativeRegExp.prototype.exec !== nativeRegExpExec
    || NativeNumber.isSafeInteger !== nativeNumberIsSafeInteger || NativeReflect.ownKeys !== nativeReflectOwnKeys
    || NativeObject.freeze !== nativeObjectFreeze || NativeJSON.parse !== nativeJsonParseProperty
    || Function.prototype[Symbol.hasInstance] !== nativeFunctionHasInstance
    || protocol.canonicalJson !== canonicalJson) {
    fail("Atomic owner provisioning requires pristine native crypto and serialization primitives",
      "authorization_required");
  }
}

function captureDataMethod(receiver, key) {
  let current = receiver;
  while (current) {
    if (nativeIsProxy(current)) {
      fail(`Trusted method receiver for ${key} is a Proxy`, "restore_remote_admission_unproven");
    }
    const descriptor = nativeObjectGetOwnPropertyDescriptor(current, key);
    if (descriptor) {
      if (!nativeObjectHasOwn(descriptor, "value") || typeof descriptor.value !== "function"
        || nativeIsProxy(descriptor.value)) {
        fail(`Trusted method ${key} is not an own data method`, "restore_remote_admission_unproven");
      }
      return descriptor.value;
    }
    current = nativeObjectGetPrototypeOf(current);
  }
  fail(`Trusted method ${key} is unavailable`, "restore_remote_admission_unproven");
}

function captureMethodSet(receiver, names) {
  const methods = nativeObjectCreate(null);
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    methods[name] = captureDataMethod(receiver, name);
  }
  return nativeObjectFreeze(methods);
}

function assertMethodSet(receiver, methods) {
  const names = nativeObjectKeys(methods);
  for (let index = 0; index < names.length; index += 1) {
    const name = names[index];
    if (captureDataMethod(receiver, name) !== methods[name]) {
      fail(`Trusted method ${name} changed during historical restore`,
        "restore_remote_admission_unproven");
    }
  }
}

const HISTORICAL_ENGINE_METHODS = nativeObjectFreeze([
  "keyFor", "verifyIncomingOperation", "buildOperation", "assertOutgoingAuthorized",
  "isSelected", "operationIsSelected", "localAdmissionDigestIfFresh", "retryPush",
  "confirmHistoricalRestorePhysicalAdmission", "hashPendingPayload", "rememberOperation",
  "persistSnapshot", "recoverConflict", "_apply", "_pushPending",
  "_applyExcludedPaths", "_reconcileLocal", "_pullRemote", "translateWebDavMutation", "_evictLocal",
]);
const HISTORICAL_JOURNAL_METHODS = nativeObjectFreeze([
  "commit", "recover", "enqueue", "discardUnsent", "markSeen", "markSeenMany",
  "markSeenExact", "replace", "update", "hasSeen",
  "durableSignedReceiptDigest", "recordRestoreMaterialization", "restoreStagingInfo",
  "hasMaterializedRestore", "atomicSignedGroups", "assertCompatibleAdmission",
  "hasLocalAdmission", "observeAdmission",
]);

function regexTest(pattern, value) {
  return nativeReflectApply(nativeRegExpExec, pattern, [value]) !== null;
}

function stringStartsWith(value, prefix) {
  return nativeReflectApply(nativeStringStartsWith, value, [prefix]);
}

function stringSlice(value, start, end) {
  return nativeReflectApply(nativeStringSlice, value, end === undefined ? [start] : [start, end]);
}

function stringToLowerCase(value) {
  return nativeReflectApply(nativeStringToLowerCase, value, []);
}

function stringSplit(value, separator, limit) {
  return nativeReflectApply(nativeStringSplit, value,
    limit === undefined ? [separator] : [separator, limit]);
}

function stringIncludes(value, search) {
  return nativeReflectApply(nativeStringIncludes, value, [search]);
}

function stringLocaleCompare(value, other) {
  return nativeReflectApply(nativeStringLocaleCompare, value, [other]);
}

function bigIntToString(value) {
  return nativeReflectApply(nativeBigIntToString, value, []);
}

function exportPublicKeySpki(key) {
  return nativeReflectApply(nativeKeyObjectExport, key, [{ type: "spki", format: "der" }]);
}

function buffersEqual(left, right) {
  return nativeReflectApply(nativeBufferEquals, left, [right]);
}

function snapshotArrayOfData(value, errorCode = "invalid_sync_response") {
  if (!nativeArrayIsArray(value)) fail("Expected an array of own data values", errorCode);
  const length = value.length;
  const keys = nativeObjectKeys(value);
  const ownKeys = nativeReflectOwnKeys(value);
  if (keys.length !== length || ownKeys.length !== length + 1) {
    fail("Array response contains holes, symbols, or hidden properties", errorCode);
  }
  const snapshot = new NativeArray(length);
  for (let index = 0; index < length; index += 1) {
    const descriptor = nativeObjectGetOwnPropertyDescriptor(value, `${index}`);
    if (!descriptor || !nativeObjectHasOwn(descriptor, "value") || descriptor.enumerable !== true) {
      fail("Array response contains an accessor or missing index", errorCode);
    }
    snapshot[index] = descriptor.value;
  }
  nativeObjectSetPrototypeOf(snapshot, null);
  return nativeObjectFreeze(snapshot);
}

function transient(error) {
  let current = error;
  const visited = new NativeSet();
  for (let depth = 0; current && depth < 6; depth += 1) {
    // An adapter-supplied Proxy must not run prototype traps while deciding
    // whether a failed request can be replayed or independently witnessed.
    if (nativeIsProxy(current)) return false;
    if (nativeReflectApply(nativeSetHas, visited, [current])) break;
    nativeReflectApply(nativeSetAdd, visited, [current]);
    const code = ownDataValue(current, "code");
    if (typeof code === "string" && nativeReflectApply(nativeSetHas, TRANSIENT_REMOTE_CODES, [code])) return true;
    const message = ownDataValue(current, "message");
    if (nativeObjectGetPrototypeOf(current) === NativeTypeError.prototype && message === "fetch failed") return true;
    current = ownDataValue(current, "cause");
  }
  return false;
}

function uncertainHttpStatus(status) {
  if (typeof status !== "number" || !nativeNumberIsSafeInteger(status)) return false;
  const value = status;
  return value === 408 || value === 409 || value === 425 || value === 429
    || (value >= 500 && value <= 599);
}

function uncertainRemoteOutcome(error) {
  return transient(error) || uncertainHttpStatus(ownDataValue(error, "status"));
}

async function exists(filePath) {
  try {
    await fsp.lstat(filePath);
    return true;
  } catch (error) {
    if (ownDataValue(error, "code") === "ENOENT") return false;
    throw error;
  }
}

async function containedAbsolute(rootDir, target, allowMissing = true) {
  const root = path.resolve(rootDir);
  const resolved = path.resolve(target);
  if (!(resolved === root || stringStartsWith(resolved, `${root}${path.sep}`))) fail("Sync path escaped root", "unsafe_path");
  const rootStats = await fsp.lstat(root);
  if (rootStats.isSymbolicLink()) fail("Sync root symlink is not supported", "unsafe_path");
  let current = root;
  const segments = stringSplit(path.relative(root, resolved), path.sep);
  for (let index = 0; index < segments.length; index += 1) {
    const segment = segments[index];
    if (!segment) continue;
    current = path.join(current, segment);
    try {
      const stats = await fsp.lstat(current);
      if (stats.isSymbolicLink()) fail("Sync symlink path is not supported", "unsafe_path");
    } catch (error) {
    if (!allowMissing || ownDataValue(error, "code") !== "ENOENT") throw error;
      break;
    }
  }
  return resolved;
}

async function contained(rootDir, relativePath, allowMissing = true) {
  const safe = protocol.safeRelativePath(relativePath, "path");
  return containedAbsolute(rootDir, path.resolve(rootDir, safe), allowMissing);
}

function sameFileIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.ino !== 0n;
}

function sameFileVersion(left, right) {
  return sameFileIdentity(left, right) && left.size === right.size
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs
    && left.birthtimeNs === right.birthtimeNs && left.mode === right.mode;
}

// Track metadata changes to a deliberately retained dirty excluded file without
// rereading or hashing its private content on every future sync. Any detected
// change still goes through the full verified _evictLocal guard before eviction.
function evictionFileVersionStamp(stats) {
  if (!stats.isFile() || stats.isSymbolicLink()) return null;
  return crypto.createHash("sha256").update([
    stats.dev, stats.ino, stats.size, stats.mtimeNs, stats.ctimeNs,
    stats.birthtimeNs, stats.mode, stats.nlink,
  ].map(String).join(":"), "utf8").digest("hex");
}

function isWithinPath(root, target) {
  const relative = path.relative(root, target);
  return relative === "" || (relative !== ".." && !stringStartsWith(relative, `..${path.sep}`) && !path.isAbsolute(relative));
}

async function readContainedFile(rootDir, relativePath, expectedStats = null, internalLedgerRead = false, syncPhysical = false) {
  const root = path.resolve(rootDir);
  // The internal eviction ledger must be invisible to normal local/remote
  // sync paths, but still needs the same nofollow + FD/inode verification.
  // Only its fixed, hash-validated record names take this internal branch.
  const target = internalLedgerRead
    ? await containedAbsolute(root, path.resolve(root, ...relativePath.split("/")), false)
    : await contained(root, relativePath, false);
  const before = expectedStats || await fsp.lstat(target, { bigint: true });
  // A hardlink into the selected root can alias an unrelated file outside it.
  // Canonical path and FD identity checks alone cannot detect that provenance.
  if (!before.isFile() || before.isSymbolicLink() || before.ino === 0n || before.nlink !== 1n) {
    fail("Sync file must be a regular file with a stable identity", "unsafe_path");
  }

  // A pending historical restore without a committed materialization witness
  // must re-flush its *actual opened file* and parent directory before POST.
  // A pathname hash alone cannot prove crash-durable bytes after a failed
  // materialization, including a failed directory fsync after hardlink().
  const flags = (syncPhysical ? fs.constants.O_RDWR : fs.constants.O_RDONLY)
    | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
  const handle = await fsp.open(target, flags);
  try {
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || opened.nlink !== 1n || !sameFileVersion(before, opened)) fail("Sync file changed while opening", "unsafe_path");

    await containedAbsolute(root, target, false);
    const canonicalRoot = await fsp.realpath(root);
    const canonicalTarget = await fsp.realpath(target);
    if (!isWithinPath(canonicalRoot, canonicalTarget)) fail("Sync file escaped root", "unsafe_path");
    const pathStats = await fsp.lstat(target, { bigint: true });
    if (!pathStats.isFile() || pathStats.isSymbolicLink() || pathStats.nlink !== 1n
      || !sameFileIdentity(opened, pathStats)) {
      fail("Sync file changed while opening", "unsafe_path");
    }

    const data = await handle.readFile();
    try {
      const openedAfterRead = await handle.stat({ bigint: true });
      const pathAfterRead = await fsp.lstat(target, { bigint: true });
      if (!sameFileVersion(opened, openedAfterRead) || openedAfterRead.nlink !== 1n
        || !sameFileIdentity(openedAfterRead, pathAfterRead)
        || !pathAfterRead.isFile() || pathAfterRead.isSymbolicLink() || pathAfterRead.nlink !== 1n) {
        fail("Sync file changed while reading", "unsafe_path");
      }
      await containedAbsolute(root, target, false);
      const finalRoot = await fsp.realpath(root);
      const finalTarget = await fsp.realpath(target);
      if (!isWithinPath(finalRoot, finalTarget)) fail("Sync file escaped root", "unsafe_path");
      if (syncPhysical) {
        await handle.sync();
        await syncDirectoryChain(root, path.dirname(target));
        // Verify both the FD generation and pathname once more after the
        // durable file+directory barrier. A concurrent replacement must not
        // turn our fsync of A into authorization of a pathname now holding B.
        const afterSync = await handle.stat({ bigint: true });
        const linkedAfterSync = await fsp.lstat(target, { bigint: true });
        if (!sameFileVersion(opened, afterSync)
          || !sameFileVersion(afterSync, linkedAfterSync)
          || afterSync.nlink !== 1n || !linkedAfterSync.isFile()
          || linkedAfterSync.isSymbolicLink()) {
          fail("Sync file changed while durably flushing", "unsafe_path");
        }
        await containedAbsolute(root, target, false);
        const syncedRoot = await fsp.realpath(root);
        const syncedTarget = await fsp.realpath(target);
        if (!isWithinPath(syncedRoot, syncedTarget)) fail("Sync file escaped root", "unsafe_path");
      }
      return data;
    } catch (error) {
      zeroBuffer(data);
      throw error;
    }
  } finally {
    await handle.close();
  }
}

async function hashPinnedRestoredFile(handle, length) {
  // Never hash a path for restore materialization. The writer's original FD
  // stays open through link(target), so a swapped temporary pathname cannot
  // promote unrelated bytes into a durable signed restore witness.
  const initial = await handle.stat({ bigint: true });
  if (!initial.isFile() || initial.size !== BigInt(length)) {
    fail("Restore staging physical length changed", "restore_local_materialization_missing");
  }
  const block = nativeBufferAlloc(Math.min(length, 64 * 1024));
  const digest = createPinnedSha256();
  let offset = 0;
  try {
    while (offset < length) {
      const { bytesRead } = await handle.read(block, 0,
        Math.min(block.length, length - offset), offset);
      if (!bytesRead || bytesRead > block.length) {
        fail("Restore staging FD truncated while reading", "restore_local_materialization_missing");
      }
      digest.update(nativeReflectApply(nativeBufferSubarray, block, [0, bytesRead]));
      offset += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    if (!sameFileVersion(initial, after)) {
      fail("Restore staging FD changed while verifying signed bytes", "restore_local_materialization_missing");
    }
    return digest.digest("hex");
  } finally { zeroBuffer(block); }
}

async function syncDirectoryChain(rootDir, directoryName) {
  if (process.platform === "win32") return; // No portable directory fsync via Node/NTFS.
  const root = path.resolve(rootDir);
  let current = path.resolve(directoryName);
  if (!isWithinPath(root, current)) {
    fail("Restore durability directory escaped root", "unsafe_path");
  }
  while (true) {
    await containedAbsolute(root, current, false);
    const fd = await fsp.open(current, fs.constants.O_RDONLY
      | (fs.constants.O_DIRECTORY || 0) | (fs.constants.O_NOFOLLOW || 0));
    try {
      const checked = await fd.stat({ bigint: true });
      if (!checked.isDirectory() || checked.isSymbolicLink()) {
        fail("Restore durability parent is not a directory", "unsafe_path");
      }
      await fd.sync();
    } finally { await fd.close(); }
    if (current === root) break;
    current = path.dirname(current);
  }
}

function historicalRestoreStagingPath(rootDir, target, staging, operationId) {
  if (!staging || typeof staging.name !== "string"
    || typeof operationId !== "string" || !stringStartsWith(operationId, "histrestore-")) {
    fail("Historical restore staging identity is not proven", "restore_local_materialization_missing");
  }
  const legacyBase = path.basename(target);
  const privateBase = `restore-materialize-${sha256Hex(operationId)}`;
  const legacy = stringStartsWith(staging.name, `${legacyBase}.tmp-`)
    && regexTest(HISTORICAL_RESTORE_TEMP_SUFFIX,
      stringSlice(staging.name, legacyBase.length));
  const privateStage = stringStartsWith(staging.name, `${privateBase}.tmp-`)
    && regexTest(HISTORICAL_RESTORE_TEMP_SUFFIX,
      stringSlice(staging.name, privateBase.length));
  if (!legacy && !privateStage) {
    fail("Historical restore staging name is invalid", "restore_local_materialization_missing");
  }
  return path.join(privateStage ? path.join(rootDir, ".rootark-trash") : path.dirname(target),
    staging.name);
}

async function recoverHistoricalRestoreTempLink(rootDir, relativePath, expectedHash, staging, operationId) {
  // Never infer staging ownership from a filename pattern, content digest or
  // same-inode hardlink alone: a regular user can create all three. Require
  // the exact temp name + physical identity fsynced in the signed outbox
  // BEFORE the engine linked its private staging file into the target.
  if (!staging) return;
  const target = await contained(rootDir, relativePath, false);
  // Required after the held descriptor closes and the durable hardlink removal
  // has been verified; keep this scope outside the descriptor's try block.
  const directoryName = path.dirname(target);
  let staged = null;
  // Acquire and pin the target descriptor BEFORE using the pathname to
  // decide whether the old hardlink is eligible for recovery. A concurrent
  // writer may swap a name at any time; only fstat of this held descriptor
  // and a subsequent lstat equality check can authenticate the candidate.
  const handle = await fsp.open(target, fs.constants.O_RDONLY
    | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
  try {
  const current = await fsp.lstat(target, { bigint: true });
  if (!current.isFile() || current.isSymbolicLink() || current.ino === 0n
    || current.nlink !== 2n) return;
  staged = historicalRestoreStagingPath(rootDir, target, staging, operationId);
  if (bigIntToString(current.dev) !== staging.dev
    || bigIntToString(current.ino) !== staging.ino) {
    fail("Historical restore staging identity is not proven", "restore_local_materialization_missing");
  }
  await containedAbsolute(rootDir, staged, false);
  const stageDirEntries = await nativeReflectApply(nativePromiseCatch,
    fsp.readdir(path.dirname(staged)), [(error) => ownDataValue(error, "code") === "ENOENT"
      ? [] : nativePromiseReject(error)]);
  let exactCaseFound = false;
  for (let index = 0; index < stageDirEntries.length; index += 1) {
    if (stageDirEntries[index] === staging.name) {
      exactCaseFound = true;
      break;
    }
  }
  if (!exactCaseFound) {
    fail("Recorded historical restore staging file missing", "restore_local_materialization_missing");
  }
  const stagedStats = await nativeReflectApply(nativePromiseCatch,
    fsp.lstat(staged, { bigint: true }), [(error) => {
    if (ownDataValue(error, "code") === "ENOENT") {
      fail("Recorded historical restore staging file missing", "restore_local_materialization_missing");
    }
    throw error;
  }]);
  if (!stagedStats.isFile() || stagedStats.isSymbolicLink()
    || !sameFileVersion(current, stagedStats) || stagedStats.nlink !== 2n
    || bigIntToString(stagedStats.dev) !== staging.dev
    || bigIntToString(stagedStats.ino) !== staging.ino) {
    fail("Recorded historical restore staging file changed", "restore_local_materialization_missing");
  }
    const opened = await handle.stat({ bigint: true });
    if (!sameFileVersion(current, opened) || opened.nlink !== 2n) {
      fail("Historical restore hardlink identity changed", "restore_local_materialization_missing");
    }
    const data = await handle.readFile();
    try {
      if (sha256Hex(data) !== expectedHash) {
        fail("Historical restore hardlink bytes differ from signed operation", "restore_local_materialization_missing");
      }
    } finally { zeroBuffer(data); }
    const afterRead = await handle.stat({ bigint: true });
    const liveTarget = await fsp.lstat(target, { bigint: true });
    const liveStaged = await fsp.lstat(staged, { bigint: true });
    if (!sameFileVersion(opened, afterRead)
      || !sameFileVersion(afterRead, liveTarget)
      || !sameFileVersion(afterRead, liveStaged)
      || afterRead.nlink !== 2n || liveTarget.nlink !== 2n) {
      fail("Historical restore hardlink changed during recovery", "restore_local_materialization_missing");
    }
    await containedAbsolute(rootDir, target, false);
    await containedAbsolute(rootDir, staged, false);
    const canonicalRoot = await fsp.realpath(rootDir);
    for (const location of [target, staged]) {
      if (!isWithinPath(canonicalRoot, await fsp.realpath(location))) {
        fail("Historical restore hardlink escaped root", "unsafe_path");
      }
    }
    await fsp.unlink(staged);
  } finally { await handle.close(); }
  await syncDirectoryChain(rootDir, directoryName);
  if (staged && path.dirname(staged) !== directoryName) {
    await syncDirectoryChain(rootDir, path.dirname(staged));
  }
  // The caller now reopens and physically flushes target as nlink=1, and
  // rechecks its signed bytes and pathname *after* this recovery barrier.
}

async function canonicalRelativePath(rootDir, relativePath) {
  const safe = protocol.safeRelativePath(relativePath, "path");
  if (process.platform !== "win32") return safe;
  const root = path.resolve(rootDir);
  await containedAbsolute(root, root, false);
  const segments = stringSplit(safe, "/");
  let current = root;
  for (let index = 0; index < segments.length; index += 1) {
    const requested = segments[index];
    const names = await fsp.readdir(current);
    const matches = [];
    let exactMatch = false;
    for (let nameIndex = 0; nameIndex < names.length; nameIndex += 1) {
      const name = names[nameIndex];
      if (name === requested) exactMatch = true;
      if (stringToLowerCase(name) === stringToLowerCase(requested)) matches[matches.length] = name;
    }
    const selected = exactMatch ? requested : matches.length === 1 ? matches[0] : null;
    if (!selected) {
      if (matches.length > 1) fail("Ambiguous case-insensitive sync path", "unsafe_path");
      let remaining = "";
      for (let restIndex = index; restIndex < segments.length; restIndex += 1) {
        if (remaining) remaining += path.sep;
        remaining += segments[restIndex];
      }
      current = path.join(current, remaining);
      break;
    }
    current = path.join(current, selected);
    const stats = await fsp.lstat(current);
    if (stats.isSymbolicLink()) fail("Sync symlink path is not supported", "unsafe_path");
    if (index < segments.length - 1 && !stats.isDirectory()) fail("Sync path parent must be a directory", "unsafe_path");
  }
  await containedAbsolute(root, current, true);
  const relative = stringSplit(path.relative(root, current), path.sep);
  let portable = "";
  for (let index = 0; index < relative.length; index += 1) {
    if (index > 0) portable += "/";
    portable += relative[index];
  }
  return portable;
}

// Resolve a *negative* (excluded) tracked path on both NTFS and POSIX, where
// the casing on disk may differ from the remote/snapshot identity. This never
// confers selection or authorization: callers must verify both the tracked
// key and physical alias before evicting. Reject ambiguous aliases and links;
// cap each directory read so a damaged root cannot trigger an unbounded scan.
async function uniqueExcludedPhysicalPath(rootDir, trackedPath, directoryCache) {
  const safe = protocol.safeRelativePath(trackedPath, "path");
  const root = path.resolve(rootDir);
  await containedAbsolute(root, root, false);
  const segments = safe.split("/");
  let current = root;
  for (let i = 0; i < segments.length; i += 1) {
    const directoryStats = await fsp.lstat(current, { bigint: true });
    if (directoryStats.isSymbolicLink() || !directoryStats.isDirectory()) {
      fail("Excluded path parent is not a regular directory", "unsafe_path");
    }
    // Cache only for this migration pass. Validate directory identity/version
    // on every lookup; if a concurrent rename/create changes it, rescan.
    // This avoids opening the same parent N times for N dirty sibling files.
    let cached = directoryCache.get(current);
    if (!cached || !sameFileVersion(cached.stats, directoryStats)) {
      const names = new Map();
      let count = 0;
      for await (const entry of await fsp.opendir(current)) {
        if (++count > 16384) fail("Excluded path directory has too many entries", "unsafe_path");
        const key = entry.name.toLowerCase();
        if (names.has(key)) names.set(key, null); // ambiguous portable alias
        else names.set(key, entry.name);
      }
      const afterRead = await fsp.lstat(current, { bigint: true });
      if (!sameFileVersion(directoryStats, afterRead)) {
        fail("Excluded path directory changed during casefold lookup", "unsafe_path");
      }
      cached = { stats: afterRead, names };
      directoryCache.set(current, cached);
    }
    const chosen = cached.names.get(segments[i].toLowerCase());
    if (chosen === null) fail("Ambiguous excluded portable case alias", "unsafe_path");
    if (chosen === undefined) return null;
    current = path.join(current, chosen);
    const stats = await fsp.lstat(current, { bigint: true });
    if (stats.isSymbolicLink() || (i < segments.length - 1 && !stats.isDirectory())) {
      fail("Excluded path contains a link or non-directory parent", "unsafe_path");
    }
  }
  await containedAbsolute(root, current, false);
  return path.relative(root, current).split(path.sep).join("/");
}

// After a successful, *fully verified* eviction the sync engine itself moved
// a single cache file out of its parent directory and rewrote its own snapshot
// in the root. Account for only those known local operations in the in-pass
// index, rather than rescanning N siblings for each of N safe evictions.
// All affected directories are independently re-enumerated before a migration
// is certified complete; unknown additions/aliases never become authorized.
async function observeVerifiedExcludedEviction(rootDir, physicalPath, directoryCache) {
  const root = path.resolve(rootDir);
  const target = path.resolve(root, ...protocol.safeRelativePath(physicalPath, "path").split("/"));
  const parent = path.dirname(target);
  const parentCache = directoryCache.get(parent);
  if (!parentCache) fail("Verified eviction lost its physical directory index", "unsafe_path");
  const basename = path.basename(target);
  const casefold = basename.toLowerCase();
  if (parentCache.names.get(casefold) !== basename || await exists(target)) {
    fail("Verified eviction left an unexpected physical cache entry", "unsafe_path");
  }
  const afterParent = await fsp.lstat(parent, { bigint: true });
  if (!afterParent.isDirectory() || !sameFileIdentity(parentCache.stats, afterParent)) {
    fail("Verified eviction changed its parent directory identity", "unsafe_path");
  }
  parentCache.names.delete(casefold);
  parentCache.stats = afterParent;
  await refreshExcludedInternalRoot(root, directoryCache);
}

// stageExisting creates the dedicated trash directory *before* a rename. A
// transient EBUSY can therefore leave that empty, safe internal directory
// behind even when no eviction succeeded. Keep that one known root entry in
// the in-pass index, but still compare the entire directory at the end.
async function refreshExcludedInternalRoot(rootDir, directoryCache) {
  const root = path.resolve(rootDir);
  const rootCache = directoryCache.get(root);
  if (!rootCache) return;
  const afterRoot = await fsp.lstat(root, { bigint: true });
  if (!afterRoot.isDirectory() || !sameFileIdentity(rootCache.stats, afterRoot)) {
    fail("Excluded sync root identity changed", "unsafe_path");
  }
  for (const internalName of [".rootark-trash", EVICTION_LEDGER_DIR]) {
    const internalPath = path.join(root, internalName);
    if (!(await exists(internalPath))) continue;
    const stats = await fsp.lstat(internalPath);
    if (!stats.isDirectory() || stats.isSymbolicLink()) fail("Unsafe internal sync directory", "unsafe_path");
    if (rootCache.names.has(internalName) && rootCache.names.get(internalName) !== internalName) {
      fail("Ambiguous internal sync directory", "unsafe_path");
    }
    rootCache.names.set(internalName, internalName);
  }
  rootCache.stats = afterRoot;
}

// The engine's own removals were the only names subtracted from the cache.
// Compare against physical names once per directory after the batch: external
// concurrent additions, case collisions and unexpected replacements fail
// closed instead of being recorded as an entirely applied exclusion.
async function verifyExcludedDirectoryIndexes(directoryCache) {
  for (const [directory, cached] of directoryCache) {
    const before = await fsp.lstat(directory, { bigint: true });
    if (!before.isDirectory() || !sameFileIdentity(cached.stats, before)) {
      fail("Excluded directory identity changed during batch", "unsafe_path");
    }
    const actual = new Map();
    let count = 0;
    for await (const entry of await fsp.opendir(directory)) {
      if (++count > 16384) fail("Excluded path directory has too many entries", "unsafe_path");
      const key = entry.name.toLowerCase();
      if (actual.has(key)) fail("Ambiguous excluded portable case alias", "unsafe_path");
      actual.set(key, entry.name);
    }
    const after = await fsp.lstat(directory, { bigint: true });
    if (!sameFileVersion(before, after) || actual.size !== cached.names.size) {
      fail("Excluded directory changed outside verified evictions", "unsafe_path");
    }
    for (const [key, name] of actual) {
      if (cached.names.get(key) !== name) {
        fail("Excluded directory names changed outside verified evictions", "unsafe_path");
      }
    }
  }
}

function canonicalMapPath(relativePath, ...maps) {
  if (process.platform !== "win32") return relativePath;
  for (const map of maps) {
    if (nativeObjectHasOwn(map, relativePath)) return relativePath;
  }
  const matches = [];
  for (const map of maps) {
    const keys = nativeObjectKeys(map);
    for (let index = 0; index < keys.length; index += 1) {
      const candidate = keys[index];
      if (stringToLowerCase(candidate) === stringToLowerCase(relativePath)) {
        if (!nativeReflectApply(nativeArrayIncludes, matches, [candidate])) matches[matches.length] = candidate;
      }
    }
  }
  if (matches.length > 1) fail("Ambiguous case-insensitive sync snapshot path", "unsafe_path");
  return matches.length === 1 ? matches[0] : relativePath;
}

async function durableJson(filePath, value) {
  const temporary = `${filePath}.tmp-${process.pid}-${nativeRandomUUID()}`;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
    | (fs.constants.O_SYNC || 0);
  // FileHandle.writeFile(string) consults mutable global Buffer.from inside
  // Node after its await. Persist already captured bytes through write().
  const serialized = nativeBufferFrom(`${safeJsonStringify(value)}\n`, "utf8");
  let handle;
  let published = false;
  try {
    handle = await fsp.open(temporary, flags, 0o600);
    for (let offset = 0; offset < serialized.length;) {
      const { bytesWritten } = await handle.write(serialized, offset, serialized.length - offset, offset);
      if (!nativeNumberIsSafeInteger(bytesWritten) || bytesWritten <= 0
        || bytesWritten > serialized.length - offset) {
        fail("Durable snapshot write made no valid progress", "sync_disk_write_failed");
      }
      offset += bytesWritten;
    }
    await handle.sync();
    await handle.close();
    handle = null;
    await renameWithRetry(temporary, filePath);
    published = true;
    // Node cannot reliably fsync directory handles on Windows. Flush the
    // containing directory where the platform supports it; the file itself
    // is opened with O_SYNC and explicitly synced before the atomic rename.
    if (process.platform !== "win32") {
      const directory = await fsp.open(path.dirname(filePath), fs.constants.O_RDONLY);
      try { await directory.sync(); } finally { await directory.close(); }
    }
  } catch (error) {
    if (handle) await nativeReflectApply(nativePromiseCatch, handle.close(), [() => {}]);
    // An untrusted same-UID/SID writer can replace the temp filename
    // after the original FD was closed but before rename() fails. An
    // unchecked rm(temp) would then delete the FOREIGN replacement.
    // Do not cleanup by mutable name on failed or indeterminate publish.
    // The orphan .tmp cannot itself authorize snapshot/ledger recovery.
    if (published) {
      // The new metadata inode already replaced the old filename. Any
      // subsequent parent fsync failure is an indeterminate publication,
      // not a retryable per-file EIO. Use the existing invalid_snapshot
      // admission fence to abort the entire pass before signed reconcile.
      throw evictionError("invalid_snapshot",
        "Metadata rename completed but parent durability is indeterminate", error);
    }
    throw error;
  }
}
// The default snapshot temp prefix is already a reserved, nonauthorizing
// namespace in normal scanning and cold required-v2 replay. Keep inbound
// temporaries IN the target directory, so nested mount/bind-mounted subtrees
// can still use same-volume atomic rename. Their reserved names cannot become
// user uploads or authoritative metadata after a failed publication.
// There must be no pathname unlink/rm in this helper: a same-SID/UID writer
// can replace a temp entry after an error. Retain the original temporary FD
// across the entire publication and compare it with the resulting named
// inode: equal bytes from a substituted foreign inode grant no authority.
// This is ONLY a fail-closed identity check *after* legacy pathname rename.
// It cannot stop a hostile late-destination overwrite or same-UID ABA;
// fully safe publication still requires trusted native RootSession custody.
async function publishInboundPayload(target, bytes, prepareTarget = null,
  beforeTargetPublication = null) {
  const temporary = path.join(path.dirname(target),
    `${INBOUND_PAYLOAD_TEMP_PREFIX}${process.pid}-${crypto.randomUUID()}`);
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
    | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_SYNC || 0);
  const handle = await fsp.open(temporary, flags, 0o600);
  try {
    await handle.writeFile(bytes);
    await handle.sync();
    const original = await handle.stat({ bigint: true });
    if (!original.isFile() || original.ino === 0n || original.nlink !== 1n
      || original.size !== BigInt(bytes.length)) {
      fail("Inbound staged file is not an exclusive original inode", "invalid_snapshot");
    }
    if (prepareTarget) await prepareTarget();
    // The temporary uses a reserved, nonauthorizing name; only this syscall
    // can place its inode at the user-visible target. Mark a potential target
    // mutation BEFORE invoking it: EIO can be reported after a real rename.
    if (beforeTargetPublication) beforeTargetPublication();
    await fsp.rename(temporary, target);
    const heldAfter = await handle.stat({ bigint: true });
    const namedAfter = await fsp.lstat(target, { bigint: true });
    if (!namedAfter.isFile() || namedAfter.isSymbolicLink()
      || heldAfter.nlink !== 1n || namedAfter.nlink !== 1n
      || !sameFileIdentity(original, heldAfter)
      || !sameFileIdentity(original, namedAfter)
      || heldAfter.size !== original.size || namedAfter.size !== original.size
      || heldAfter.mtimeNs !== original.mtimeNs
      || namedAfter.mtimeNs !== original.mtimeNs) {
      fail("Inbound publish replaced the original staged inode", "invalid_snapshot");
    }
  } finally { await handle.close(); }
}

// A bounded, per-object write-ahead snapshot overlay. Full snapshots remain
// the authoritative compaction format; small independently synced PREPARE and
// COMMIT records only protect the window between verified remote content and
// removing its local cache file. No record ever authorizes a remote write.
const EVICTION_LEDGER_DIR = ".rootark-sync-evictions";
const EVICTION_LEDGER_VERSION = 1;
const EVICTION_LEDGER_MAX = 16384;
const EVICTION_LEDGER_HASH = /^[a-f0-9]{64}$/;
const EVICTION_LEDGER_ZERO = "0".repeat(64);
const EVICTION_LEDGER_ARCHIVE = ".rootark-sync-evictions-archive-";
// v1 clients already ignore .rootark-trash. Atomically stage the synced
// head file there until v2 is durable; a crash must not strand a half-built
// genesis directory that would block startup before any PREPARE.
const EVICTION_GENESIS_STAGE = ".rootark-eviction-genesis-head.json";
const EVICTION_LEDGER_EPOCH = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
function evictionLedgerDirectory(rootDir) { return path.join(rootDir, EVICTION_LEDGER_DIR); }
function evictionLedgerName(objectId, phase) {
  return `${crypto.createHash("sha256").update(objectId, "utf8").digest("hex")}.${phase}.json`;
}
function evictionLedgerDigest(item) {
  return crypto.createHash("sha256").update(protocol.canonicalJson(item), "utf8").digest("hex");
}
function validEvictionLedgerHead(head) {
  return head && typeof head === "object" && !Array.isArray(head)
    && Object.keys(head).sort().join(",") === "digest,epoch,sequence"
    && typeof head.epoch === "string" && EVICTION_LEDGER_EPOCH.test(head.epoch)
    && Number.isSafeInteger(head.sequence) && head.sequence >= 0 && head.sequence <= EVICTION_LEDGER_MAX
    && typeof head.digest === "string" && EVICTION_LEDGER_HASH.test(head.digest);
}
async function fsyncEvictionDirectory(directory) {
  if (process.platform === "win32") return;
  const handle = await fsp.open(directory, fs.constants.O_RDONLY);
  try { await handle.sync(); } finally { await handle.close(); }
}
// Immutable ledger records must never overwrite an existing name between a
// preflight and rename; a torn exclusive file is deliberately fail-closed.
async function createDurableEvictionRecord(filePath, value) {
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
    | (fs.constants.O_SYNC || 0) | (fs.constants.O_NOFOLLOW || 0)
    | (fs.constants.O_NONBLOCK || 0);
  const handle = await fsp.open(filePath, flags, 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value)}\n`, "utf8");
    await handle.sync();
  } finally { await handle.close(); }
  await fsyncEvictionDirectory(path.dirname(filePath));
}
// Unlike durableJson's replaceable rename, a staged genesis is a reserved
// authority-bearing name: a competing file must NEVER be overwritten after
// the earlier absence preflight. Sync a unique temporary, publish by atomic
// no-replace hard link, sync the containing directory on Linux, then retire
// the temp name after a fresh identity check. That name-based unlink is NOT
// race-free under a hostile same-UID/SID writer with directory write access.
// A hard exit after link leaves nlink=2 and
// intentionally blocks staged-genesis recovery instead of manufacturing GO.
// This remains a *legacy cooperative* fence, not trusted same-UID/SID custody.
async function createDurableExclusiveGenesisStage(filePath, value) {
  const temporary = `${filePath}.tmp-${process.pid}-${crypto.randomUUID()}`;
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL
    | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_SYNC || 0);
  let handle;
  let original;
  let linked = false;
  try {
    handle = await fsp.open(temporary, flags, 0o600);
    await handle.writeFile(`${JSON.stringify(value)}\n`, "utf8");
    await handle.sync();
    original = await handle.stat({ bigint: true });
    if (!original.isFile() || original.isSymbolicLink()
      || original.ino === 0n || original.nlink !== 1n || original.size > 8192n) {
      fail("Unsafe staged genesis temporary inode", "invalid_snapshot");
    }
    await handle.close();
    handle = null;
    const namedTemp = await fsp.lstat(temporary, { bigint: true });
    if (!namedTemp.isFile() || namedTemp.isSymbolicLink()
      || !sameFileVersion(original, namedTemp)) {
      fail("Staged genesis temporary changed before publication", "invalid_snapshot");
    }
    try { await fsp.link(temporary, filePath); }
    catch (error) {
      if (error.code === "EEXIST") {
        fail("Existing staged genesis blocks exclusive creation", "invalid_snapshot");
      }
      throw error;
    }
    linked = true;
    const verifyLinked = async () => {
      const stage = await fsp.lstat(filePath, { bigint: true });
      const temp = await fsp.lstat(temporary, { bigint: true });
      if (!stage.isFile() || stage.isSymbolicLink()
        || !temp.isFile() || temp.isSymbolicLink()
        || !sameFileIdentity(original, stage)
        || !sameFileIdentity(original, temp)
        || stage.size !== original.size || temp.size !== original.size
        || stage.mtimeNs !== original.mtimeNs || temp.mtimeNs !== original.mtimeNs
        || stage.nlink !== 2n || temp.nlink !== 2n) {
        fail("Indeterminate exclusive staged genesis publication", "invalid_snapshot");
      }
    };
    await verifyLinked();
    await fsyncEvictionDirectory(path.dirname(filePath));
    await verifyLinked();
    await fsp.unlink(temporary);
    await fsyncEvictionDirectory(path.dirname(filePath));
  } catch (error) {
    if (handle) await handle.close().catch(() => {});
    // Do not delete a temp pathname on a failed/indeterminate transaction:
    // even an lstat immediately beforehand cannot make this unlink atomic
    // against an untrusted same-UID writer. An orphan unique .tmp name does
    // NOT authorize genesis; preserve it for independently reviewed cleanup.
    // The successful link→unlink path still requires external root custody
    // before native RootSession may be activated.
    throw error;
  }
}
async function openEvictionLedger(rootDir, create = false) {
  const directory = evictionLedgerDirectory(rootDir);
  if (process.platform === "linux") {
    if (!Number.isInteger(fs.constants.O_DIRECTORY)
      || !Number.isInteger(fs.constants.O_NOFOLLOW)) {
      fail("Held eviction ledger directories are unavailable", "root_session_native_unavailable");
    }
    const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
      | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
    // Only follow a fixed child name relative to a retained root descriptor.
    // The root itself still needs independently protected initial custody;
    // this is NOT a same-UID or same-mount recovery-authority proof.
    const root = await fsp.open(rootDir, flags);
    let held;
    try {
      const childPath = `/proc/self/fd/${root.fd}/${EVICTION_LEDGER_DIR}`;
      if (create) {
        let created = false;
        try {
          await fsp.mkdir(childPath, { mode: 0o700 });
          created = true;
        } catch (error) {
          if (error.code !== "EEXIST") throw error;
        }
        if (created) await root.sync();
      }
      try {
        held = await fsp.open(childPath, flags);
      } catch (error) {
        if (!create && error.code === "ENOENT") return null;
        fail("Unsafe eviction ledger directory", "invalid_snapshot");
      }
      const rootBefore = await root.stat({ bigint: true });
      const childBefore = await held.stat({ bigint: true });
      const rootPathStats = await fsp.lstat(rootDir, { bigint: true });
      const childPathStats = await fsp.lstat(directory, { bigint: true });
      if (!rootBefore.isDirectory() || !childBefore.isDirectory()
        || !sameFileVersion(rootBefore, rootPathStats)
        || !sameFileVersion(childBefore, childPathStats)) {
        fail("Eviction ledger root or directory changed", "invalid_snapshot");
      }
      await containedAbsolute(rootDir, directory, false);
      if (!sameFileVersion(rootBefore, await root.stat({ bigint: true }))
        || !sameFileVersion(childBefore, await held.stat({ bigint: true }))) {
        fail("Eviction ledger root or directory changed", "invalid_snapshot");
      }
      return directory;
    } finally {
      if (held) await held.close();
      await root.close();
    }
  }
  if (create) {
    // Do not walk an existing junction or symlink via recursive mkdir.
    // This remains a path-based Windows compatibility route; native NTFS
    // RootDirectory handles are still mandatory for hostile same-SID trust.
    try { await fsp.mkdir(directory, { mode: 0o700 }); }
    catch (error) { if (error.code !== "EEXIST") throw error; }
  }
  let stats;
  try { stats = await fsp.lstat(directory, { bigint: true }); }
  catch (error) {
    if (!create && error.code === "ENOENT") return null;
    throw error;
  }
  if (!stats.isDirectory() || stats.isSymbolicLink()) fail("Unsafe eviction ledger directory", "invalid_snapshot");
  await containedAbsolute(rootDir, directory, false);
  return directory;
}
// A crash after the durable full checkpoint can leave an old archive before
// its records are retired. The snapshot may already say "required: false";
// absence of an ACTIVE ledger is not proof that the archive was reconciled.
// Never silently drop that evidence or automatically delete it. A separate
// independent recovery authority is required for destructive archive repair.
async function assertNoOrphanedEvictionArchive(rootDir) {
  if (process.platform !== "linux") {
    // A Windows legacy writer can also crash immediately after moving the
    // full, checkpointed ledger into an archive. An empty/missing ACTIVE
    // ledger does not authorize replay while that archive survives.
    // Windows Node directory traversal is pathname-based, not a native
    // RootDirectory/NTFS lease: this is cooperative fail-closed recovery,
    // NOT a same-SID hostile-root custody proof.
    const before = await fsp.lstat(rootDir, { bigint: true });
    if (!before.isDirectory() || before.isSymbolicLink()) {
      fail("Unsafe eviction archive root", "invalid_snapshot");
    }
    // Avoid unbounded readdir arrays; the root may legitimately have more
    // than 16,384 unrelated cache names. Every reserved archive alias must
    // block cold replay, regardless of the snapshot's required marker.
    for await (const entry of await fsp.opendir(rootDir)) {
      if (entry.name.toLowerCase().startsWith(EVICTION_LEDGER_ARCHIVE)) {
        fail("Orphaned eviction archive needs independent recovery", "invalid_snapshot");
      }
    }
    const after = await fsp.lstat(rootDir, { bigint: true });
    if (!after.isDirectory() || after.isSymbolicLink()
      || !sameFileIdentity(before, after)) {
      fail("Eviction archive root changed during cold inspection", "invalid_snapshot");
    }
    return;
  }
  const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
    | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
  const root = await fsp.open(rootDir, flags);
  try {
    const before = await root.stat({ bigint: true });
    const directory = `/proc/self/fd/${root.fd}`;
    // Stream at constant memory: a genuine sync root may contain many valid
    // physical files, and an attacker can create arbitrarily many names.
    for await (const entry of await fsp.opendir(directory)) {
      if (entry.name.toLowerCase().startsWith(EVICTION_LEDGER_ARCHIVE)) {
        fail("Orphaned eviction archive needs independent recovery", "invalid_snapshot");
      }
    }
    const visible = await fsp.lstat(rootDir, { bigint: true });
    if (!before.isDirectory() || !visible.isDirectory()
      || visible.isSymbolicLink()
      || !sameFileIdentity(before, visible)
      || !sameFileIdentity(before, await root.stat({ bigint: true }))) {
      fail("Eviction archive root changed during cold inspection", "invalid_snapshot");
    }
  } finally { await root.close(); }
}
// The read path above deliberately returns a public pathname only to legacy
// callers. Linux ledger mutations must instead retain the SAME opened root
// and child directory across PREPARE/COMMIT and every fsync. A same-UID writer
// can still alter content or replace the namespace before acquisition: this
// does NOT authorize native RootSession, malicious-root recovery or rollback.
async function withHeldEvictionLedgerWrite(rootDir, work) {
  if (process.platform !== "linux") {
    // Windows legacy operation remains outside the native root-custody gate.
    return work(evictionLedgerDirectory(rootDir), async () => {});
  }
  if (!Number.isInteger(fs.constants.O_DIRECTORY)
    || !Number.isInteger(fs.constants.O_NOFOLLOW)) {
    fail("Held eviction ledger write is unavailable", "root_session_native_unavailable");
  }
  const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
    | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
  const rootPath = path.resolve(rootDir);
  const ledgerPath = evictionLedgerDirectory(rootPath);
  let heldRoot;
  let heldLedger;
  try {
    heldRoot = await fsp.open(rootPath, flags);
    heldLedger = await fsp.open(
      `/proc/self/fd/${heldRoot.fd}/${EVICTION_LEDGER_DIR}`, flags);
    const rootBefore = await heldRoot.stat({ bigint: true });
    const ledgerBefore = await heldLedger.stat({ bigint: true });
    const verify = async () => {
      const currentRoot = await fsp.lstat(rootPath, { bigint: true });
      const currentLedger = await fsp.lstat(ledgerPath, { bigint: true });
      // Our own O_EXCL PREPARE/COMMIT and atomic HEAD replacement mutate
      // ledger directory mtime/ctime. Require the SAME inode/volume while
      // retaining the handles; comparing the old *version* here incorrectly
      // rejected every legitimate transaction after its first write.
      if (!rootBefore.isDirectory() || !ledgerBefore.isDirectory()
        || !currentRoot.isDirectory() || !currentLedger.isDirectory()
        || !sameFileIdentity(rootBefore, currentRoot)
        || !sameFileIdentity(ledgerBefore, currentLedger)
        || !sameFileIdentity(rootBefore, await heldRoot.stat({ bigint: true }))
        || !sameFileIdentity(ledgerBefore, await heldLedger.stat({ bigint: true }))) {
        fail("Eviction ledger changed during durable write", "invalid_snapshot");
      }
      await containedAbsolute(rootPath, ledgerPath, false);
    };
    await verify();
    const result = await work(`/proc/self/fd/${heldLedger.fd}`, verify);
    await verify();
    return result;
  } finally {
    if (heldLedger) await heldLedger.close();
    if (heldRoot) await heldRoot.close();
  }
}
async function stagedEvictionGenesis(rootDir) {
  const trash = path.join(rootDir, ".rootark-trash");
  // No count bound here: legacy trash can contain arbitrarily many legitimate
  // retained files when a process crashes after the required-v2 checkpoint.
  // Scan the *entire* directory in O(1) memory for every portable case alias
  // of the sole authoritative marker, not just the first 16,384 entries.
  // Other trash content does not witness an eviction and grants no authority.
  // Linux must traverse root -> trash, enumerate and read the genesis relative
  // to retained directory FDs. A validated pathname and a held stat alone do
  // not anchor later opendir/readFile calls across a rename or junction swap.
  // Node lacks openat2; /proc/self/fd provides a bounded Linux FD-relative
  // route. Failure to resolve procfd is fatal; never fall back to a pathname.
  // Neither root acquisition nor the local head is independent same-UID proof.
  // Windows has no portable directory FD traversal via fs.promises.open and
  // retains its existing checked pathname behavior.
  const linux = process.platform === "linux";
  let heldRoot = null;
  let held = null;
  let candidate = null;
  let rootStats;
  let trashStats;
  const assertUnchanged = async () => {
    await containedAbsolute(rootDir, trash, false);
    const currentRoot = await fsp.lstat(rootDir, { bigint: true });
    const currentTrash = await fsp.lstat(trash, { bigint: true });
    if (!sameFileVersion(rootStats, currentRoot)
      || !sameFileVersion(trashStats, currentTrash)
      || (heldRoot && !sameFileVersion(rootStats, await heldRoot.stat({ bigint: true })))
      || (held && !sameFileVersion(trashStats, await held.stat({ bigint: true })))) {
      fail("Eviction genesis parent changed during streamed proof", "invalid_snapshot");
    }
  };
  try {
    if (linux) {
      if (!Number.isInteger(fs.constants.O_DIRECTORY)
        || !Number.isInteger(fs.constants.O_NOFOLLOW)) {
        fail("Held eviction directories are unavailable", "root_session_native_unavailable");
      }
      const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
        | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
      // Acquire the parent first; a pathname lstat/containment check BEFORE
      // open is not an authority for the eventual opened inode. The retained
      // handle is compared against its pathname only AFTER acquisition.
      heldRoot = await fsp.open(rootDir, flags);
      // The child lookup is relative to the live root handle. POSIX path
      // rebinding after the handle is acquired cannot redirect it elsewhere.
      try { held = await fsp.open(`/proc/self/fd/${heldRoot.fd}/.rootark-trash`, flags); }
      catch (error) {
        if (error.code !== "ENOENT") {
          fail("Unsafe pre-upgrade eviction genesis parent", "invalid_snapshot");
        }
        const currentRoot = await fsp.lstat(rootDir, { bigint: true });
        const openedRoot = await heldRoot.stat({ bigint: true });
        if (!currentRoot.isDirectory() || currentRoot.isSymbolicLink()
          || !sameFileIdentity(currentRoot, openedRoot)
          || await exists(trash)) {
          fail("Eviction genesis parent changed during absent-stage check", "invalid_snapshot");
        }
        return null;
      }
    } else if (process.platform !== "win32") {
      fail("Held eviction directories are unavailable on this platform",
        "root_session_native_unavailable");
    } else if (!(await exists(trash))) {
      return null;
    }
    await containedAbsolute(rootDir, trash, false);
    rootStats = await fsp.lstat(rootDir, { bigint: true });
    trashStats = await fsp.lstat(trash, { bigint: true });
    if (!rootStats.isDirectory() || rootStats.isSymbolicLink() || rootStats.ino === 0n
      || !trashStats.isDirectory() || trashStats.isSymbolicLink() || trashStats.ino === 0n) {
      fail("Unsafe pre-upgrade eviction genesis parent", "invalid_snapshot");
    }
    await assertUnchanged();
    for await (const entry of await fsp.opendir(linux ? `/proc/self/fd/${held.fd}` : trash)) {
      if (entry.name.toLowerCase() !== EVICTION_GENESIS_STAGE) continue;
      if (candidate !== null || entry.name !== EVICTION_GENESIS_STAGE) {
        fail("Ambiguous staged eviction genesis", "invalid_snapshot");
      }
      candidate = entry.name;
    }
    await assertUnchanged();
    if (candidate === null) return null;
    const headFile = path.join(trash, EVICTION_GENESIS_STAGE);
    let head;
    try {
      let raw;
      if (linux) {
        const heldHeadPath = `/proc/self/fd/${held.fd}/${EVICTION_GENESIS_STAGE}`;
        const headHandle = await fsp.open(
          heldHeadPath,
          fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | (fs.constants.O_NONBLOCK || 0));
        try {
          const before = await headHandle.stat({ bigint: true });
          if (!before.isFile() || before.ino === 0n || before.nlink !== 1n
            || before.size > 8192n) {
            fail("Unsafe staged eviction genesis head", "invalid_snapshot");
          }
          // Bounded read: a concurrent writer cannot turn an 8 KiB head into
          // an unbounded allocation while the directory FD is pinned.
          const bytes = Buffer.alloc(8193);
          let count = 0;
          while (count < bytes.length) {
            const { bytesRead } = await headHandle.read(bytes, count, bytes.length - count, count);
            if (bytesRead === 0) break;
            count += bytesRead;
          }
          const after = await headHandle.stat({ bigint: true });
          const stillNamed = await fsp.lstat(heldHeadPath, { bigint: true });
          if (count > 8192 || BigInt(count) !== before.size || !after.isFile()
            || after.nlink !== 1n || !stillNamed.isFile()
            || stillNamed.isSymbolicLink() || stillNamed.nlink !== 1n
            || !sameFileIdentity(after, stillNamed)
            || !sameFileVersion(before, after)) {
            fail("Staged eviction genesis changed during read", "invalid_snapshot");
          }
          raw = bytes.subarray(0, count);
        } finally { await headHandle.close(); }
      } else {
        const headStats = await fsp.lstat(headFile, { bigint: true });
        if (!headStats.isFile() || headStats.isSymbolicLink()
          || headStats.nlink !== 1n || headStats.size > 8192n) {
          fail("Unsafe staged eviction genesis head", "invalid_snapshot");
        }
        raw = await readContainedFile(rootDir, `.rootark-trash/${EVICTION_GENESIS_STAGE}`,
          headStats, true);
      }
      head = JSON.parse(raw.toString("utf8"));
    } catch {
      fail("Unreadable staged eviction genesis head", "invalid_snapshot");
    }
    await assertUnchanged();
    if (!validEvictionLedgerHead(head) || head.sequence !== 0
      || head.digest !== EVICTION_LEDGER_ZERO) {
      fail("Invalid staged eviction genesis", "invalid_snapshot");
    }
    return { trash, file: headFile, head };
  } finally {
    if (held) await held.close();
    if (heldRoot) await heldRoot.close();
  }
}
async function createStagedEvictionGenesis(rootDir) {
  const existing = await stagedEvictionGenesis(rootDir);
  if (existing) return existing;
  const trash = path.join(rootDir, ".rootark-trash");
  if (process.platform === "linux") {
    const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
      | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
    let root;
    let heldTrash;
    try {
      root = await fsp.open(rootDir, flags);
      const relativeTrash = `/proc/self/fd/${root.fd}/.rootark-trash`;
      let created = false;
      try {
        await fsp.mkdir(relativeTrash, { mode: 0o700 });
        created = true;
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
      }
      if (created) await root.sync();
      heldTrash = await fsp.open(relativeTrash, flags);
      const rootBefore = await root.stat({ bigint: true });
      const trashBefore = await heldTrash.stat({ bigint: true });
      const verify = async () => {
        const rootNow = await fsp.lstat(rootDir, { bigint: true });
        const trashNow = await fsp.lstat(trash, { bigint: true });
        if (!rootBefore.isDirectory() || !trashBefore.isDirectory()
          || !rootNow.isDirectory() || !trashNow.isDirectory()
          || !sameFileIdentity(rootBefore, rootNow)
          || !sameFileIdentity(trashBefore, trashNow)
          || !sameFileIdentity(rootBefore, await root.stat({ bigint: true }))
          || !sameFileIdentity(trashBefore, await heldTrash.stat({ bigint: true }))) {
          fail("Staged genesis parent changed during creation", "invalid_snapshot");
        }
        await containedAbsolute(rootDir, trash, false);
      };
      await verify();
      const head = { epoch: crypto.randomUUID(), sequence: 0, digest: EVICTION_LEDGER_ZERO };
      await createDurableExclusiveGenesisStage(
        `/proc/self/fd/${heldTrash.fd}/${EVICTION_GENESIS_STAGE}`, head);
      await verify();
      return { trash, file: path.join(trash, EVICTION_GENESIS_STAGE), head };
    } finally {
      if (heldTrash) await heldTrash.close();
      if (root) await root.close();
    }
  }
  if (!(await exists(trash))) {
    await fsp.mkdir(trash, { mode: 0o700 });
    await fsyncEvictionDirectory(rootDir);
  }
  await containedAbsolute(rootDir, trash, false);
  const stats = await fsp.lstat(trash, { bigint: true });
  if (!stats.isDirectory() || stats.isSymbolicLink()) {
    fail("Unsafe pre-upgrade eviction genesis parent", "invalid_snapshot");
  }
  const head = { epoch: crypto.randomUUID(), sequence: 0, digest: EVICTION_LEDGER_ZERO };
  const file = path.join(trash, EVICTION_GENESIS_STAGE);
  // The staged authority name must never replace a concurrently created
  // head. A hard-link publication with two names is fail-closed if crashed
  // before temporary-name retirement.
  await createDurableExclusiveGenesisStage(file, head);
  return { trash, file, head };
}
async function promoteStagedEvictionGenesis(rootDir, staged) {
  const active = await readEvictionLedger(rootDir);
  if (active.head || active.entries.size) {
    fail("Existing eviction journal prevents genesis promotion", "invalid_snapshot");
  }
  const directory = active.directory || await openEvictionLedger(rootDir, true);
  const headFile = path.join(directory, "head.json");
  if (await exists(headFile)) fail("Eviction head appeared during promotion", "invalid_snapshot");
  if (process.platform === "linux") {
    // A pathname rename could overwrite head.json in a replaced ledger (or
    // erase a competing head). Keep both parent directories pinned and
    // publish via an EXCLUSIVE hard link: unlike rename, link fails EEXIST
    // without replacing any preexisting destination. This remains a bounded
    // legacy gate, NOT same-UID root custody or a powercut proof.
    const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
      | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
    let root;
    let trash;
    let ledger;
    let heldHead;
    try {
      root = await fsp.open(rootDir, flags);
      const parent = `/proc/self/fd/${root.fd}`;
      trash = await fsp.open(`${parent}/.rootark-trash`, flags);
      ledger = await fsp.open(`${parent}/${EVICTION_LEDGER_DIR}`, flags);
      const rootBefore = await root.stat({ bigint: true });
      const trashBefore = await trash.stat({ bigint: true });
      const ledgerBefore = await ledger.stat({ bigint: true });
      const source = `/proc/self/fd/${trash.fd}/${EVICTION_GENESIS_STAGE}`;
      const dest = `/proc/self/fd/${ledger.fd}/head.json`;
      const verifyDirectories = async () => {
        for (const [name, fd, original] of [
          [rootDir, root, rootBefore],
          [path.join(rootDir, ".rootark-trash"), trash, trashBefore],
          [directory, ledger, ledgerBefore],
        ]) {
          const current = await fsp.lstat(name, { bigint: true });
          if (!current.isDirectory() || current.isSymbolicLink()
            || !sameFileIdentity(original, current)
            || !sameFileIdentity(original, await fd.stat({ bigint: true }))) {
            fail("Genesis publication parent changed", "invalid_snapshot");
          }
        }
      };
      await verifyDirectories();
      heldHead = await fsp.open(source, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW
        | (fs.constants.O_NONBLOCK || 0) | (fs.constants.O_CLOEXEC || 0));
      const before = await heldHead.stat({ bigint: true });
      if (!before.isFile() || before.nlink !== 1n || before.size > 8192n) {
        fail("Unsafe staged genesis publication source", "invalid_snapshot");
      }
      const bytes = Buffer.alloc(8193);
      let count = 0;
      while (count < bytes.length) {
        const { bytesRead } = await heldHead.read(bytes, count, bytes.length - count, count);
        if (!bytesRead) break;
        count += bytesRead;
      }
      let head;
      try { head = JSON.parse(bytes.subarray(0, count).toString("utf8")); }
      catch { fail("Invalid staged genesis publication bytes", "invalid_snapshot"); }
      const named = await fsp.lstat(source, { bigint: true });
      if (count > 8192 || BigInt(count) !== before.size
        || !named.isFile() || named.isSymbolicLink()
        || !sameFileVersion(before, await heldHead.stat({ bigint: true }))
        || !sameFileVersion(before, named)
        || !validEvictionLedgerHead(head)
        || head.epoch !== staged.head.epoch
        || head.sequence !== 0 || head.digest !== EVICTION_LEDGER_ZERO) {
        fail("Staged genesis changed before publication", "invalid_snapshot");
      }
      await verifyDirectories();
      try { await fsp.link(source, dest); }
      catch (error) {
        if (error.code === "EEXIST") fail("Existing genesis head blocks exclusive publication", "invalid_snapshot");
        throw error;
      }
      // Do not remove the stage unless the new destination is exactly the
      // retained source inode. If a hostile writer substituted a leaf during
      // the link, leave the ambiguous state for fail-closed recovery.
      const published = await fsp.lstat(dest, { bigint: true });
      const stagedNow = await fsp.lstat(source, { bigint: true });
      if (!published.isFile() || published.isSymbolicLink()
        || !stagedNow.isFile() || stagedNow.isSymbolicLink()
        || !sameFileIdentity(before, published)
        || !sameFileIdentity(before, stagedNow)) {
        fail("Indeterminate exclusive genesis publication", "invalid_snapshot");
      }
      await ledger.sync();
      await verifyDirectories();
      // The prior post-link source stat happens before directory fsync and
      // parent revalidation. A hostile same-UID writer can swap the STAGE
      // leaf during that gap; never unlink it without a fresh check against
      // the original held inode. This still cannot make unlink atomic.
      const finalSource = await fsp.lstat(source, { bigint: true });
      const finalHeld = await heldHead.stat({ bigint: true });
      if (!finalSource.isFile() || finalSource.isSymbolicLink()
        || finalSource.nlink !== 2n
        || !sameFileIdentity(before, finalSource)
        || !sameFileIdentity(before, finalHeld)
        || finalSource.size !== before.size
        || finalSource.mtimeNs !== before.mtimeNs
        || finalHeld.size !== before.size
        || finalHeld.mtimeNs !== before.mtimeNs) {
        fail("Staged genesis changed before final unlink", "invalid_snapshot");
      }
      await fsp.unlink(source);
      await trash.sync();
      await ledger.sync();
    } finally {
      if (heldHead) await heldHead.close();
      if (ledger) await ledger.close();
      if (trash) await trash.close();
      if (root) await root.close();
    }
  } else if (process.platform === "win32") {
    // A Windows RenameFile over a competing head can silently replace it,
    // even after the earlier existence preflight. NTFS hard-link creation
    // refuses an existing destination atomically. This is only a legacy
    // no-overwrite fence; same-SID directory substitution and durability
    // still require native RootDirectory handles and an external custodian.
    // Never precheck a mutable staged pathname and THEN open it. Hold the
    // actual source inode first, inspect it through the same HANDLE, and
    // only afterwards confirm the public stage name still points to it.
    const heldSource = await fsp.open(staged.file, fs.constants.O_RDONLY
      | (fs.constants.O_NONBLOCK || 0));
    try {
      const beforeRead = await heldSource.stat({ bigint: true });
      const namedAtOpen = await fsp.lstat(staged.file, { bigint: true });
      if (!beforeRead.isFile() || beforeRead.ino === 0n
        || beforeRead.nlink !== 1n || beforeRead.size > 8192n
        || !namedAtOpen.isFile() || namedAtOpen.isSymbolicLink()
        || !sameFileVersion(beforeRead, namedAtOpen)) {
        fail("Staged genesis changed before publication", "invalid_snapshot");
      }
      // The source can grow after HANDLE.stat on NTFS. Read at most one
      // byte beyond the 8 KiB contract from the retained HANDLE.
      const buffer = Buffer.alloc(8193);
      let count = 0;
      while (count < buffer.length) {
        const { bytesRead } = await heldSource.read(buffer, count, buffer.length - count, count);
        if (!bytesRead) break;
        count += bytesRead;
      }
      const afterRead = await heldSource.stat({ bigint: true });
      const namedBefore = await fsp.lstat(staged.file, { bigint: true });
      if (count > 8192 || BigInt(count) !== beforeRead.size
        || !namedBefore.isFile() || namedBefore.isSymbolicLink()
        || !sameFileVersion(beforeRead, afterRead)
        || !sameFileVersion(beforeRead, namedBefore)) {
        fail("Staged genesis changed before publication", "invalid_snapshot");
      }
      let candidate;
      try { candidate = JSON.parse(buffer.subarray(0, count).toString("utf8")); }
      catch { fail("Invalid staged genesis publication bytes", "invalid_snapshot"); }
      if (!validEvictionLedgerHead(candidate)
        || candidate.epoch !== staged.head.epoch
        || candidate.sequence !== 0 || candidate.digest !== EVICTION_LEDGER_ZERO) {
        fail("Staged genesis changed before publication", "invalid_snapshot");
      }
      try { await fsp.link(staged.file, headFile); }
      catch (error) {
        if (error.code === "EEXIST") {
          fail("Existing genesis head blocks exclusive publication", "invalid_snapshot");
        }
        throw error;
      }
      // A hard link updates ctime/nlink, so only identity + size/mtime can
      // be compared after publication; never treat this as same-SID custody.
      const afterLink = await heldSource.stat({ bigint: true });
      const published = await fsp.lstat(headFile, { bigint: true });
      const remaining = await fsp.lstat(staged.file, { bigint: true });
      if (!published.isFile() || published.isSymbolicLink()
        || !remaining.isFile() || remaining.isSymbolicLink()
        || !sameFileIdentity(beforeRead, published)
        || !sameFileIdentity(beforeRead, remaining)
        || !sameFileIdentity(beforeRead, afterLink)
        || afterLink.size !== beforeRead.size
        || afterLink.mtimeNs !== beforeRead.mtimeNs) {
        fail("Indeterminate exclusive genesis publication", "invalid_snapshot");
      }
      const finalStage = await fsp.lstat(staged.file, { bigint: true });
      if (!finalStage.isFile() || finalStage.isSymbolicLink()
        || finalStage.nlink !== 2n
        || !sameFileIdentity(beforeRead, finalStage)
        || finalStage.size !== beforeRead.size
        || finalStage.mtimeNs !== beforeRead.mtimeNs) {
        fail("Staged genesis changed before final unlink", "invalid_snapshot");
      }
      await fsp.unlink(staged.file);
    } finally { await heldSource.close(); }
  } else {
    await fsp.rename(staged.file, headFile);
    await fsyncEvictionDirectory(directory);
    await fsyncEvictionDirectory(staged.trash);
  }
  const promoted = await readEvictionLedger(rootDir, staged.head.epoch);
  if (promoted.entries.size || !promoted.head
    || promoted.head.sequence !== 0 || promoted.head.digest !== EVICTION_LEDGER_ZERO) {
    fail("Durable genesis promotion is indeterminate", "invalid_snapshot");
  }
}
function validateEvictionPrepare(item, filename) {
  if (!item || typeof item !== "object" || Array.isArray(item)
    || Object.keys(item).sort().join(",") !== "epoch,fileId,hash,objectId,path,physical,previousDigest,record,remoteDigest,sequence,tx,version"
    || item.version !== EVICTION_LEDGER_VERSION
    || typeof item.tx !== "string" || !/^[a-f0-9-]{36}$/.test(item.tx)
    || typeof item.epoch !== "string" || !EVICTION_LEDGER_EPOCH.test(item.epoch)
    || !Number.isSafeInteger(item.sequence) || item.sequence < 1 || item.sequence > EVICTION_LEDGER_MAX
    || typeof item.previousDigest !== "string" || !EVICTION_LEDGER_HASH.test(item.previousDigest)
    || typeof item.remoteDigest !== "string" || !EVICTION_LEDGER_HASH.test(item.remoteDigest)
    || typeof item.objectId !== "string" || !item.objectId || item.objectId.length > 512
    || ["__proto__", "prototype", "constructor"].includes(item.objectId)
    || typeof item.fileId !== "string" || !item.fileId || item.fileId.length > 512
    || !EVICTION_LEDGER_HASH.test(item.hash)
    || filename !== evictionLedgerName(item.objectId, "prepare")) {
    fail("Invalid durable eviction PREPARE", "invalid_snapshot");
  }
  try {
    protocol.safeRelativePath(item.path, "path");
    protocol.safeRelativePath(item.physical, "physical");
  } catch { fail("Invalid durable eviction path", "invalid_snapshot"); }
  if (item.path.toLowerCase() !== item.physical.toLowerCase()
    || !item.record || item.record.objectId !== item.objectId
    || item.record.fileId !== item.fileId || item.record.path !== item.path
    || item.record.hash !== item.hash || item.record.reason !== "evicted"
    || item.record.directory !== false || item.record.deleted !== false
    || Object.keys(item.record).sort().join(",") !== "deleted,directory,fileId,hash,objectId,path,reason,revision,versionId") {
    fail("Invalid durable eviction identity", "invalid_snapshot");
  }
  return item;
}
// Linux-only bounded read via the exact retained ledger directory. The
// pathname is used only for a descriptor-relative child lookup, never as
// authority to reopen the ledger directory after enumeration.
async function readHeldEvictionEntry(heldDirectory, filename) {
  const child = `/proc/self/fd/${heldDirectory.fd}/${filename}`;
  const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW
    | (fs.constants.O_NONBLOCK || 0) | (fs.constants.O_CLOEXEC || 0);
  let handle;
  try { handle = await fsp.open(child, flags); }
  catch { fail("Unsafe eviction ledger entry", "invalid_snapshot"); }
  try {
    const before = await handle.stat({ bigint: true });
    if (!before.isFile() || before.ino === 0n || before.nlink !== 1n
      || before.size > 8192n) {
      fail("Unsafe eviction ledger entry", "invalid_snapshot");
    }
    const namedBefore = await fsp.lstat(child, { bigint: true });
    if (!namedBefore.isFile() || namedBefore.isSymbolicLink()
      || !sameFileVersion(before, namedBefore)) {
      fail("Eviction ledger entry changed before read", "invalid_snapshot");
    }
    const buffer = Buffer.alloc(8193);
    let count = 0;
    while (count < buffer.length) {
      const { bytesRead } = await handle.read(buffer, count, buffer.length - count, count);
      if (bytesRead === 0) break;
      count += bytesRead;
    }
    const after = await handle.stat({ bigint: true });
    const namedAfter = await fsp.lstat(child, { bigint: true });
    if (count > 8192 || BigInt(count) !== before.size
      || !after.isFile() || !namedAfter.isFile()
      || namedAfter.isSymbolicLink() || namedAfter.nlink !== 1n
      || !sameFileVersion(before, after)
      || !sameFileVersion(before, namedAfter)) {
      fail("Eviction ledger entry changed during read", "invalid_snapshot");
    }
    return { bytes: buffer.subarray(0, count), identity: before };
  } finally { await handle.close(); }
}
async function readEvictionLedger(rootDir, expectedEpoch = null) {
  const directory = await openEvictionLedger(rootDir);
  if (!directory) return { directory: null, entries: new Map(), head: null };
  const linux = process.platform === "linux";
  let heldRoot;
  let heldDirectory;
  let heldRootStats;
  let heldDirectoryStats;
  let windowsDirectoryStats;
  const verifyHeldLedger = async () => {
    if (!linux) return;
    const currentRoot = await fsp.lstat(rootDir, { bigint: true });
    const currentDirectory = await fsp.lstat(directory, { bigint: true });
    if (!sameFileVersion(heldRootStats, currentRoot)
      || !sameFileVersion(heldDirectoryStats, currentDirectory)
      || !sameFileVersion(heldRootStats, await heldRoot.stat({ bigint: true }))
      || !sameFileVersion(heldDirectoryStats, await heldDirectory.stat({ bigint: true }))) {
      fail("Eviction ledger root or directory changed during read", "invalid_snapshot");
    }
    await containedAbsolute(rootDir, directory, false);
  };
  try {
    if (linux) {
      const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
        | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
      heldRoot = await fsp.open(rootDir, flags);
      heldDirectory = await fsp.open(
        `/proc/self/fd/${heldRoot.fd}/${EVICTION_LEDGER_DIR}`, flags);
      heldRootStats = await heldRoot.stat({ bigint: true });
      heldDirectoryStats = await heldDirectory.stat({ bigint: true });
      await verifyHeldLedger();
    } else if (process.platform === "win32") {
      // The legacy Windows reader cannot pin an NTFS directory across
      // operations, but it must at least bind its output to a particular
      // named directory identity before any later destructive retirement.
      windowsDirectoryStats = await fsp.lstat(directory, { bigint: true });
      if (!windowsDirectoryStats.isDirectory() || windowsDirectoryStats.isSymbolicLink()) {
        fail("Unsafe eviction ledger directory", "invalid_snapshot");
      }
    }
  // A same-UID writer can place an arbitrary number of junk names here.
  // readdir() would allocate the ENTIRE name array before checking the cap;
  // stream via the already pinned Linux dirfd, and stop at the fixed bound.
  const files = [];
  const listPath = linux ? `/proc/self/fd/${heldDirectory.fd}` : directory;
  for await (const entry of await fsp.opendir(listPath)) {
    if (files.length >= EVICTION_LEDGER_MAX * 2 + 1) {
      fail("Eviction ledger capacity exceeded", "invalid_snapshot");
    }
    files.push(entry.name);
  }
  let head = null;
  let headIdentity = null;
  const entries = new Map();
  for (const filename of files) {
    const match = /^([a-f0-9]{64})\.(prepare|commit)\.json$/.exec(filename);
    if (!match && filename !== "head.json") fail("Malformed or torn eviction ledger entry", "invalid_snapshot");
    let item;
    let recordIdentity = null;
    try {
      let bytes;
      if (linux) {
        const opened = await readHeldEvictionEntry(heldDirectory, filename);
        bytes = opened.bytes;
        recordIdentity = opened.identity;
      } else {
        const file = path.join(directory, filename);
        const stats = await fsp.lstat(file, { bigint: true });
        if (!stats.isFile() || stats.isSymbolicLink()
          || stats.nlink !== 1n || stats.size > 8192n) {
          fail("Unsafe eviction ledger entry", "invalid_snapshot");
        }
        bytes = await readContainedFile(rootDir, `${EVICTION_LEDGER_DIR}/${filename}`, stats, true);
        // Carry the identity of the exact validated record into retirement.
        // A held directory alone does not prevent a same-SID process from
        // replacing a record leaf under the original directory.
        recordIdentity = stats;
      }
      if (bytes.length > 8192) fail("Oversized eviction ledger entry", "invalid_snapshot");
      item = JSON.parse(bytes.toString("utf8"));
    }
    catch { fail("Torn eviction ledger entry", "invalid_snapshot"); }
    if (filename === "head.json") {
      if (!validEvictionLedgerHead(item)) fail("Invalid eviction ledger head", "invalid_snapshot");
      head = item;
      headIdentity = recordIdentity;
      continue;
    }
    const row = entries.get(match[1]) || {};
    if (row[match[2]]) fail("Duplicated eviction ledger entry", "invalid_snapshot");
    row[match[2]] = { item, filename, identity: recordIdentity };
    entries.set(match[1], row);
  }
  // A synced zero-sequence genesis may precede the snapshot's v2 upgrade.
  // No cache file may leave its path until the v2 required marker is durable.
  if ((!head && entries.size > 0)
    || (head && entries.size === 0
      && (head.sequence !== 0 || head.digest !== EVICTION_LEDGER_ZERO))) {
    fail("Missing eviction ledger head or PREPARE entries", "invalid_snapshot");
  }
  let sequence = 0;
  let digest = EVICTION_LEDGER_ZERO;
  const ordered = [...entries.values()].sort((left, right) =>
    left.prepare?.item?.sequence - right.prepare?.item?.sequence);
  for (const row of ordered) {
    if (!row.prepare) fail("Eviction COMMIT without PREPARE", "invalid_snapshot");
    validateEvictionPrepare(row.prepare.item, row.prepare.filename);
    if (row.prepare.item.sequence !== sequence + 1
      || row.prepare.item.previousDigest !== digest
      || row.prepare.item.epoch !== head.epoch) {
      fail("Eviction journal sequence or chain is not monotonic", "invalid_snapshot");
    }
    sequence += 1;
    digest = evictionLedgerDigest(row.prepare.item);
  }
  if (head && (head.sequence !== sequence || head.digest !== digest
    || (expectedEpoch !== null && head.epoch !== expectedEpoch))) {
    fail("Eviction ledger head is not anchored to the sync snapshot", "invalid_snapshot");
  }
  for (const [id, row] of entries) {
    if (!row.prepare) fail("Eviction COMMIT without PREPARE", "invalid_snapshot");
    validateEvictionPrepare(row.prepare.item, row.prepare.filename);
    if (evictionLedgerName(row.prepare.item.objectId, "prepare").slice(0, 64) !== id) {
      fail("Conflicting eviction ledger identity", "invalid_snapshot");
    }
    if (row.commit && (!row.commit.item || row.commit.item.version !== EVICTION_LEDGER_VERSION
      || row.commit.item.tx !== row.prepare.item.tx
      || row.commit.item.digest !== crypto.createHash("sha256")
        .update(JSON.stringify(row.prepare.item)).digest("hex")
      || Object.keys(row.commit.item).sort().join(",") !== "digest,tx,version")) {
      fail("Eviction COMMIT differs from PREPARE", "invalid_snapshot");
    }
  }
  if (entries.size > EVICTION_LEDGER_MAX) fail("Eviction ledger has too many objects", "invalid_snapshot");
  await verifyHeldLedger();
  if (windowsDirectoryStats) {
    const after = await fsp.lstat(directory, { bigint: true });
    if (!after.isDirectory() || after.isSymbolicLink()
      || !sameFileIdentity(windowsDirectoryStats, after)) {
      fail("Eviction ledger changed during Windows read", "invalid_snapshot");
    }
  }
  return { directory, entries, head, headIdentity,
    directoryIdentity: linux
      ? { dev: heldDirectoryStats.dev, ino: heldDirectoryStats.ino }
      : windowsDirectoryStats
        ? { dev: windowsDirectoryStats.dev, ino: windowsDirectoryStats.ino }
        : null };
  } finally {
    if (heldDirectory) await heldDirectory.close();
    if (heldRoot) await heldRoot.close();
  }
}
async function writeEvictionPrepare(rootDir, prepare, currentHead) {
  const filename = evictionLedgerName(prepare.objectId, "prepare");
  validateEvictionPrepare(prepare, filename);
  if (!validEvictionLedgerHead(currentHead) || currentHead.epoch !== prepare.epoch
    || prepare.sequence !== currentHead.sequence + 1
    || prepare.previousDigest !== currentHead.digest) {
    fail("Eviction PREPARE lost its monotonic snapshot anchor", "invalid_snapshot");
  }
  await openEvictionLedger(rootDir, true);
  return withHeldEvictionLedgerWrite(rootDir, async (directory, verify) => {
    const file = path.join(directory, filename);
    const headPath = path.join(directory, "head.json");
    if (!(await exists(headPath))) {
      fail("Unreconciled eviction journal head", "invalid_snapshot");
    }
    if (currentHead.sequence === 0) {
      const initial = await readEvictionLedger(rootDir, currentHead.epoch);
      if (initial.entries.size || !initial.head || initial.head.sequence !== 0
        || initial.head.digest !== EVICTION_LEDGER_ZERO) {
        fail("Missing or replaced durable eviction genesis", "invalid_snapshot");
      }
    }
    // One in-flight version per object; never overwrite an earlier PREPARE
    // whose physical state might still be awaiting replay.
    if (await exists(file)
      || await exists(path.join(directory, evictionLedgerName(prepare.objectId, "commit")))) {
      fail("Unreconciled durable eviction PREPARE/COMMIT", "invalid_snapshot");
    }
    await verify();
    await createDurableEvictionRecord(file, prepare);
    await verify();
    const head = { epoch: prepare.epoch, sequence: prepare.sequence,
      digest: evictionLedgerDigest(prepare) };
    await durableJson(headPath, head);
    await verify();
    return head;
  });
}
async function writeEvictionCommit(rootDir, prepare) {
  const digest = crypto.createHash("sha256").update(JSON.stringify(prepare)).digest("hex");
  await withHeldEvictionLedgerWrite(rootDir, async (directory, verify) => {
    await createDurableEvictionRecord(path.join(directory,
      evictionLedgerName(prepare.objectId, "commit")),
    { version: EVICTION_LEDGER_VERSION, tx: prepare.tx, digest });
    await verify();
  });
}
async function clearEvictionLedger(rootDir, expectedEpoch = null) {
  const { directory, entries, directoryIdentity, headIdentity } =
    await readEvictionLedger(rootDir, expectedEpoch);
  if (!directory || !entries.size) return;
  // The full snapshot is durable. Atomically retire the whole old ledger
  // before removing individual files, so a crash during cleanup cannot
  // expose a partial active chain to the next process.
  const archivedName = `${EVICTION_LEDGER_ARCHIVE}${crypto.randomUUID()}`;
  if (process.platform === "linux") {
    // A returned path from the read helper is NOT an authority to rename or
    // delete. Reacquire the actual inode read above from a held parent, then
    // retire relative to that parent. Never follow an archive symlink when
    // removing individual records: all unlinks target the held OLD ledger FD.
    // Same-UID adversarial A->B->A remains unsolved without protected parent
    // custody; this is narrow legacy-path containment only, not RootSession.
    const flags = fs.constants.O_RDONLY | fs.constants.O_DIRECTORY
      | fs.constants.O_NOFOLLOW | (fs.constants.O_CLOEXEC || 0);
    let heldRoot;
    let heldLedger;
    try {
      heldRoot = await fsp.open(rootDir, flags);
      const rootPath = `/proc/self/fd/${heldRoot.fd}`;
      const current = `${rootPath}/${EVICTION_LEDGER_DIR}`;
      const archived = `${rootPath}/${archivedName}`;
      heldLedger = await fsp.open(current, flags);
      const ledgerStats = await heldLedger.stat({ bigint: true });
      if (!directoryIdentity || !sameFileIdentity(directoryIdentity, ledgerStats)) {
        fail("Eviction ledger changed after authenticated read", "invalid_snapshot");
      }
      const verifyCurrent = async () => {
        const visible = await fsp.lstat(current, { bigint: true });
        if (!visible.isDirectory() || visible.isSymbolicLink()
          || !sameFileIdentity(ledgerStats, visible)
          || !sameFileIdentity(ledgerStats, await heldLedger.stat({ bigint: true }))) {
          fail("Eviction ledger replaced before retirement", "invalid_snapshot");
        }
      };
      const verifyArchived = async () => {
        const visible = await fsp.lstat(archived, { bigint: true });
        if (!visible.isDirectory() || visible.isSymbolicLink()
          || !sameFileIdentity(ledgerStats, visible)
          || !sameFileIdentity(ledgerStats, await heldLedger.stat({ bigint: true }))) {
          fail("Eviction ledger archive identity is indeterminate", "invalid_snapshot");
        }
      };
      const verifyRecord = async (filename, identity) => {
        if (!identity || identity.nlink !== 1n) {
          fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
        }
        let visible;
        try {
          visible = await fsp.lstat(
            `/proc/self/fd/${heldLedger.fd}/${filename}`, { bigint: true });
        } catch {
          fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
        }
        if (!visible.isFile() || visible.isSymbolicLink()
          || visible.nlink !== 1n || !sameFileVersion(identity, visible)) {
          fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
        }
      };
      await verifyCurrent();
      await fsp.rename(current, archived);
      // If a same-UID process swapped the name just before rename, the moved
      // archive may be a symlink or a different directory. Reject *before*
      // touching any child name and leave all foreign bytes unchanged.
      await verifyArchived();
      await heldRoot.sync();
      await fsp.mkdir(current, { mode: 0o700 });
      await heldRoot.sync();
      for (const row of entries.values()) {
        await verifyArchived();
        if (row.commit) {
          await verifyRecord(row.commit.filename, row.commit.identity);
          await fsp.unlink(`/proc/self/fd/${heldLedger.fd}/${row.commit.filename}`);
        }
        await verifyArchived();
        await verifyRecord(row.prepare.filename, row.prepare.identity);
        await fsp.unlink(`/proc/self/fd/${heldLedger.fd}/${row.prepare.filename}`);
      }
      await verifyArchived();
      await verifyRecord("head.json", headIdentity);
      await fsp.unlink(`/proc/self/fd/${heldLedger.fd}/head.json`);
      await verifyArchived();
      await fsp.rmdir(archived);
      await heldRoot.sync();
    } finally {
      if (heldLedger) await heldLedger.close();
      if (heldRoot) await heldRoot.close();
    }
    return;
  }
  const archived = path.join(rootDir, archivedName);
  if (process.platform === "win32") {
    // Never use a successfully parsed journal's filenames as delete
    // authority against an archive that does not identify the same
    // directory. Real NTFS tests demonstrated that a same-SID writer can
    // swap the source name just before rename and redirect legacy cleanup.
    // This narrow check blocks that substitution; it is NOT a protected
    // RootDirectory/ACL or ABA guarantee for an actively hostile SID.
    const current = await fsp.lstat(directory, { bigint: true });
    if (!directoryIdentity || !current.isDirectory() || current.isSymbolicLink()
      || !sameFileIdentity(directoryIdentity, current)) {
      fail("Eviction ledger changed before Windows retirement", "invalid_snapshot");
    }
    await fsp.rename(directory, archived);
    const verifyArchived = async () => {
      const actual = await fsp.lstat(archived, { bigint: true });
      if (!actual.isDirectory() || actual.isSymbolicLink()
        || !sameFileIdentity(directoryIdentity, actual)) {
        fail("Eviction ledger archive identity is indeterminate", "invalid_snapshot");
      }
    };
    const verifyRecord = async (filename, identity) => {
      if (!identity || identity.nlink !== 1n) {
        fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
      }
      let actual;
      try { actual = await fsp.lstat(path.join(archived, filename), { bigint: true }); }
      catch {
        fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
      }
      if (!actual.isFile() || actual.isSymbolicLink()
        || actual.nlink !== 1n || !sameFileVersion(identity, actual)) {
        fail("Eviction ledger record identity changed before removal", "invalid_snapshot");
      }
    };
    await verifyArchived();
    await fsyncEvictionDirectory(rootDir);
    await fsp.mkdir(directory, { mode: 0o700 });
    await fsyncEvictionDirectory(rootDir);
    for (const row of entries.values()) {
      await verifyArchived();
      if (row.commit) {
        await verifyRecord(row.commit.filename, row.commit.identity);
        await fsp.unlink(path.join(archived, row.commit.filename));
      }
      await verifyArchived();
      await verifyRecord(row.prepare.filename, row.prepare.identity);
      await fsp.unlink(path.join(archived, row.prepare.filename));
    }
    await verifyArchived();
    await verifyRecord("head.json", headIdentity);
    await fsp.unlink(path.join(archived, "head.json"));
    await verifyArchived();
    await fsp.rmdir(archived);
    await fsyncEvictionDirectory(rootDir);
    return;
  }
  await fsp.rename(directory, archived);
  await fsyncEvictionDirectory(rootDir);
  await fsp.mkdir(directory, { mode: 0o700 });
  await fsyncEvictionDirectory(rootDir);
  for (const row of entries.values()) {
    if (row.commit) await fsp.unlink(path.join(archived, row.commit.filename));
    await fsp.unlink(path.join(archived, row.prepare.filename));
  }
  await fsp.unlink(path.join(archived, "head.json"));
  await fsp.rmdir(archived);
  await fsyncEvictionDirectory(rootDir);
}

async function createDurableRestoreProgress(filePath, value) {
  // Never publish an incomplete final manifest. Hard-linking a completely
  // fsynced private temporary inode is atomic and NO-REPLACE on both NTFS and
  // POSIX, including when another invocation already owns the destination.
  // A failure before link leaves only an ignored temporary, never a final
  // empty/partial manifest that would brick an otherwise untouched plan.
  const temporary = `${filePath}.tmp-${process.pid}-${crypto.randomUUID()}`;
  const handle = await fsp.open(temporary, "wx", 0o600);
  try {
    await handle.writeFile(`${JSON.stringify(value)}\n`);
    await handle.sync();
  } finally { await handle.close(); }
  await containedAbsolute(path.dirname(filePath), temporary, false);
  await fsp.link(temporary, filePath);
  // Do not unlink the temporary by its mutable pathname (#66 hardening). A
  // same-SID writer could replace it with a foreign inode after link() and
  // before unlink(). The validated two-link alias stays inert; neither link
  // grants restore authority, and readDurableRestoreProgress verifies it.
  if (process.platform !== "win32") {
    const directory = await fsp.open(path.dirname(filePath), fs.constants.O_RDONLY);
    try { await directory.sync(); } finally { await directory.close(); }
  }
}

async function readDurableRestoreProgress(filePath, { expectedPlanDigest, expectedScope }) {
  let handle;
  try {
    // Node on Windows has no O_NOFOLLOW. Refuse a preexisting reparse/symlink
    // before opening its target, then bind the descriptor to this exact inode.
    // POSIX retains open-first O_NOFOLLOW to avoid a pathname check/use gap.
    let windowsBefore;
    if (process.platform === "win32") {
      windowsBefore = await fsp.lstat(filePath, { bigint: true });
      if (!windowsBefore.isFile() || windowsBefore.isSymbolicLink()
        || (windowsBefore.nlink !== 1n && windowsBefore.nlink !== 2n)
        || windowsBefore.size > 65536n) throw Error();
    }
    handle = await fsp.open(filePath, fs.constants.O_RDONLY
      | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const opened = await handle.stat({ bigint: true });
    if (!opened.isFile() || opened.isSymbolicLink()
      || (opened.nlink !== 1n && opened.nlink !== 2n)
      || opened.size > 65536n
      || (windowsBefore && !sameFileVersion(windowsBefore, opened))) throw Error();
    // Bind pathname inspection to the already-open descriptor. No pathname
    // bytes are trusted before this FD's type, links and version are checked.
    const before = await fsp.lstat(filePath, { bigint: true });
    if (!before.isFile() || before.isSymbolicLink() || before.nlink !== opened.nlink
      || !sameFileVersion(opened, before)) throw Error();
    const contents = await handle.readFile();
    const after = await handle.stat({ bigint: true });
    const pathname = await fsp.lstat(filePath, { bigint: true });
    if (!after.isFile() || after.nlink !== opened.nlink || !sameFileVersion(opened, after)
      || !pathname.isFile() || pathname.isSymbolicLink()
      || pathname.nlink !== opened.nlink || !sameFileVersion(after, pathname)) throw Error();
    const parsed = JSON.parse(contents.toString("utf8"));
    if (parsed?.version !== 1 || parsed.planDigest !== expectedPlanDigest
      || protocol.canonicalJson(parsed.scope) !== protocol.canonicalJson(expectedScope)
      || !Array.isArray(parsed.items)) throw Error();
    if (before.nlink === 2n) {
      // Accept only our own *complete*, pre-fsynced, dual-linked manifest.
      // Never unlink a foreign hardlink or accept nlink>2. Other unrelated
      // abandoned temporaries (e.g. older ENOSPC) remain untouched.
      const basename = path.basename(filePath);
      if (!/^\.rootark-recovery-execution-[a-f0-9]{64}\.json$/.test(basename)) throw Error();
      const prefix = `${basename}.tmp-`;
      const candidates = (await fsp.readdir(path.dirname(filePath)))
        .filter((name) => name.startsWith(prefix)
          && /^\d+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(name.slice(prefix.length)));
      const matching = [];
      for (const name of candidates) {
        const target = path.join(path.dirname(filePath), name);
        const stats = await fsp.lstat(target, { bigint: true });
        if (!stats.isFile() || stats.isSymbolicLink()) continue;
        if (sameFileIdentity(stats, before)) {
          if (!sameFileVersion(stats, before)) throw Error();
          matching.push(target);
        }
      }
      // Accept exactly our own inert dual-linked alias; never unlink it by
      // pathname, so a later foreign inode at that name cannot be deleted.
      if (matching.length !== 1) throw Error();
      await containedAbsolute(path.dirname(filePath), matching[0], false);
    }
    return parsed;
  } catch {
    fail("Controlled restore progress is missing or untrusted", "restore_plan_unavailable");
  } finally { if (handle) await handle.close(); }
}

function normalizeWebDavPath(value) {
  let decoded;
  if (typeof value !== "string") fail("Invalid WebDAV path", "unsafe_path");
  try { decoded = nativeDecodeURIComponent(value); } catch { fail("Invalid WebDAV path", "unsafe_path"); }
  let start = 0;
  let end = decoded.length;
  while (start < end && decoded[start] === "/") start += 1;
  while (end > start && decoded[end - 1] === "/") end -= 1;
  return protocol.safeRelativePath(stringSlice(decoded, start, end), "path");
}

function pathWithin(relativePath, parentPath) {
  const relative = process.platform === "win32" ? stringToLowerCase(relativePath) : relativePath;
  const parent = process.platform === "win32" ? stringToLowerCase(parentPath) : parentPath;
  return relative === parent || stringStartsWith(relative, `${parent}/`);
}

function pathsEqual(left, right) {
  return pathWithin(left, right) && pathWithin(right, left);
}

// A custom adapter is an untrusted source of advisory UI data. Snapshot only
// JSON primitives, dense arrays and plain/null-prototype records without
// invoking getters, toString, valueOf or Proxy traps. Share ONE resource
// budget across the complete page, not a per-record allocation allowance.
const ADVISORY_DTO_MAX_BYTES = 128 * 1024;
const ADVISORY_DTO_MAX_NODES = 4096;
const ADVISORY_DTO_MAX_KEYS = 4096;
function detachedAdvisoryData(value, depth = 0, budget = { nodes: 0, keys: 0, bytes: 0 }) {
  if (++budget.nodes > ADVISORY_DTO_MAX_NODES || depth > 4) {
    fail("Invalid metadata inventory budget", "invalid_inventory");
  }
  const addBytes = (count) => {
    budget.bytes += count;
    if (budget.bytes > ADVISORY_DTO_MAX_BYTES) {
      fail("Invalid metadata inventory size", "invalid_inventory");
    }
  };
  if (value === null || typeof value !== "object") {
    if (value !== null && typeof value !== "string" && typeof value !== "boolean"
      && (typeof value !== "number" || !Number.isFinite(value))) {
      fail("Non-JSON metadata inventory value", "invalid_inventory");
    }
    // Restrict length before encoding to avoid constructing a huge JSON string.
    if (typeof value === "string" && value.length > ADVISORY_DTO_MAX_BYTES) {
      fail("Invalid metadata inventory size", "invalid_inventory");
    }
    addBytes(Buffer.byteLength(JSON.stringify(value), "utf8"));
    return value;
  }
  if (isProxy(value)) fail("Invalid metadata inventory Proxy", "invalid_inventory");
  const array = Array.isArray(value);
  const prototype = Object.getPrototypeOf(value);
  if (array ? prototype !== Array.prototype || value.length > 64
    : prototype !== Object.prototype && prototype !== null) {
    fail("Invalid metadata inventory object type", "invalid_inventory");
  }
  addBytes(2); // JSON array/object punctuation.
  const entries = [];
  // Walk enumerable JSON fields one at a time, stopping at the local/global
  // cap. Do not enumerate all own keys up front (including thousands of
  // nonenumerable/symbol keys) and do not evaluate hidden properties: they
  // are never copied into the returned advisory DTO.
  for (const key in value) {
    if (!Object.hasOwn(value, key)) continue;
    if (entries.length >= (array ? 64 : 32) || ++budget.keys > ADVISORY_DTO_MAX_KEYS) {
      fail("Invalid metadata inventory key budget", "invalid_inventory");
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !Object.hasOwn(descriptor, "value")) {
      fail("Invalid metadata inventory accessor", "invalid_inventory");
    }
    addBytes(Buffer.byteLength(JSON.stringify(key), "utf8") + (array ? 1 : 2));
    entries.push([key, descriptor.value]);
  }
  if (array) {
    if (entries.length !== value.length || entries.some(([key], index) => key !== String(index))) {
      fail("Invalid metadata inventory array", "invalid_inventory");
    }
    return entries.map(([, child]) => detachedAdvisoryData(child, depth + 1, budget));
  }
  const detached = Object.create(null);
  for (const [key, child] of entries) {
    detached[key] = detachedAdvisoryData(child, depth + 1, budget);
  }
  return detached;
}

function requireAdvisoryInventoryFieldTypes(entry) {
  for (const key of ["operationId", "objectId", "fileId", "versionId",
    "operation", "keyEpoch", "compartmentId", "deviceId"]) {
    if (typeof entry[key] !== "string") fail("Invalid metadata inventory id", "invalid_inventory");
  }
  for (const revision of [entry.revision, entry.baseRevision]) {
    if (revision !== null && (!revision || typeof revision !== "object"
      || typeof revision.deviceId !== "string")) {
      fail("Invalid metadata inventory revision", "invalid_inventory");
    }
  }
  if (!entry.metadata || typeof entry.metadata !== "object") {
    fail("Invalid metadata inventory metadata", "invalid_inventory");
  }
  for (const [key, value] of Object.entries(entry.metadata)) {
    if (key === "size" ? !Number.isSafeInteger(value) || value < 0
      : typeof value !== "string") {
      fail("Invalid metadata inventory field type", "invalid_inventory");
    }
  }
}

function evictionError(code, message, cause, rollbackCause) {
  return nativeObjectAssign(new Error(message), { code, cause, ...(rollbackCause ? { rollbackCause } : {}) });
}

function normalizeExcludedPaths(value) {
  if (value == null) return [];
  if (!nativeArrayIsArray(value)) fail("Excluded paths must be an array", "invalid_excluded_paths");
  const snapshot = snapshotArrayOfData(value, "invalid_excluded_paths");
  const normalized = nativeReflectApply(nativeArrayMap, snapshot, [(item) => {
    try {
      return protocol.safeRelativePath(item, "excludedPath");
    } catch {
      fail("Excluded sync path is unsafe", "unsafe_path");
    }
  }]);
  const seen = new NativeSet();
  const unique = [];
  for (let index = 0; index < normalized.length; index += 1) {
    const item = normalized[index];
    if (!nativeReflectApply(nativeSetHas, seen, [item])) {
      nativeReflectApply(nativeSetAdd, seen, [item]);
      nativeReflectApply(nativeArrayPush, unique, [item]);
    }
  }
  nativeReflectApply(nativeArraySort, unique, [stringLocaleCompare]);
  return nativeObjectFreeze(unique);
}

function pathKey(relativePath) {
  return process.platform === "win32" ? stringToLowerCase(relativePath) : relativePath;
}

function pinnedKey(objectId) {
  // Never index a parsed JSON object by an untrusted objectId such as
  // "__proto__"; a SHA-256 hex key also stays portable across devices.
  return crypto.createHash("sha256").update(objectId, "utf8").digest("hex");
}

function sameSnapshotRevision(left, right) {
  return Boolean(left && right && left.dev === right.dev && left.ino === right.ino
    && left.size === right.size && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs);
}

// The largest accepted plan has 32 independently signed 512-character paths.
// Use one bound in preview and execution so a ready plan remains executable.
const MAX_RESTORE_PLAN_BYTES = 128 * 1024;
const MAX_SERVER_HISTORY_PER_OBJECT = 32;
function normalizeHistoricalRestorePlan(requests) {
  let length;
  try {
    // Array.isArray(proxyOfArray) is true. Reject Proxy containers before
    // querying any descriptors: a Proxy trap can mutate state or invoke
    // arbitrary callbacks despite the absence of ordinary JS getters.
    if (!Array.isArray(requests) || nodeUtilTypes.isProxy(requests)) throw Error();
    length = Object.getOwnPropertyDescriptor(requests, "length")?.value;
  } catch { fail("Invalid historical restore plan array", "invalid_restore_plan"); }
  if (!Number.isSafeInteger(length) || length < 1 || length > 32) {
    fail("Historical restore plan must contain 1 to 32 objects", "invalid_restore_plan");
  }
  const seen = new Set();
  const entries = [];
  // A JavaScript array may override Symbol.iterator to yield more than its
  // bounded length (or never terminate). Read only its own indexed data slots;
  // never invoke an inherited iterator or an index accessor/getter.
  for (let index = 0; index < length; index++) {
    let request;
    let fields;
    try {
      const slot = Object.getOwnPropertyDescriptor(requests, String(index));
      if (!slot || !Object.hasOwn(slot, "value")) throw Error();
      request = slot.value;
      if (!request || typeof request !== "object" || Array.isArray(request)
        || nodeUtilTypes.isProxy(request)) throw Error();
      fields = Object.getOwnPropertyDescriptors(request);
      const names = Reflect.ownKeys(fields);
      if (names.length !== 2 || names.some((name) => !["objectId", "versionId"].includes(name))
        || !Object.hasOwn(fields.objectId, "value") || !Object.hasOwn(fields.versionId, "value")) {
        throw Error();
      }
    } catch { fail("Invalid historical restore plan entry", "invalid_restore_plan"); }
    const objectId = fields.objectId.value;
    const versionId = fields.versionId.value;
    if (typeof objectId !== "string" || !/^[A-Za-z0-9._:-]{1,160}$/.test(objectId)
      || typeof versionId !== "string" || !/^[A-Za-z0-9._:-]{1,160}$/.test(versionId)
      || seen.has(objectId)) {
      fail("Invalid or duplicate historical restore identifier", "invalid_restore_plan");
    }
    seen.add(objectId);
    entries.push(Object.freeze({ objectId, versionId }));
  }
  return Object.freeze(entries);
}

function activeIdentityPath(files, operation, exceptPath) {
  const keys = nativeObjectKeys(files);
  for (let index = 0; index < keys.length; index += 1) {
    const relativePath = keys[index];
    const prior = ownDataValue(files, relativePath);
    if (relativePath !== exceptPath && prior && !prior.deleted && prior.directory
      && prior.objectId === operation.objectId && prior.fileId === operation.fileId) return relativePath;
  }
  return null;
}

function activeFileIdentityPath(files, operation, exceptPath) {
  const keys = nativeObjectKeys(files);
  for (let index = 0; index < keys.length; index += 1) {
    const relativePath = keys[index];
    const prior = ownDataValue(files, relativePath);
    if (relativePath !== exceptPath && prior && !prior.deleted && !prior.directory
      && prior.objectId === operation.objectId && prior.fileId === operation.fileId) return relativePath;
  }
  return null;
}

async function windowsScopeHasNoReparsePoints(observed) {
  // Node's fs.Stats.isSymbolicLink() does not cover all Win32 reparse tags
  // (e.g. cloud/projection filter points). Query the native FILE_ATTRIBUTE
  // REPARSE_POINT for every existing ancestor/leaf, without evaluating any
  // user-controlled pathname as PowerShell source. Absent/unavailable probe
  // means UNKNOWN, not permission to continue after a signed 409.
  const encodedPaths = [...new Set(observed.map(({ target }) => target))]
    .map((target) => Buffer.from(target, "utf8").toString("base64"));
  if (!encodedPaths.length) return false;
  const powershell = [
    "$ErrorActionPreference = 'Stop'",
    "try {",
    `  foreach ($encoded in @('${encodedPaths.join("','")}')) {`,
    "    $target = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($encoded))",
    "    if (([IO.File]::GetAttributes($target) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { exit 4 }",
    "  }",
    "  exit 0",
    "} catch { exit 5 }",
  ].join("\n");
  const script = Buffer.from(powershell, "utf16le").toString("base64");
  const executable = path.join(process.env.SystemRoot || "C:\\Windows",
    "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  try {
    await new Promise((resolve, reject) => {
      childProcess.execFile(executable, ["-NoProfile", "-NonInteractive",
        "-EncodedCommand", script], { windowsHide: true, timeout: 10000,
        maxBuffer: 4096 }, (error) => error ? reject(error) : resolve());
    });
    return true;
  } catch {
    return false;
  }
}

async function hasDisjointSyncScope(left, right, files, rootDir) {
  // Only continue an independent operation after a strict 409. The server's
  // signed CURRENT is NOT admission evidence for the disputed object. Treat
  // both path ancestors and case-folded aliases as shared local scope; a
  // directory relocation may source its old path from the tracked snapshot.
  if (!left || !right || typeof left.objectId !== "string"
    || typeof right.objectId !== "string" || left.objectId === right.objectId) return false;
  const affected = (operation) => {
    const metadata = operation.metadata;
    if (!metadata || typeof metadata.path !== "string" || !metadata.path
      || (metadata.sourcePath !== undefined && typeof metadata.sourcePath !== "string")) return null;
    const paths = [metadata.path, metadata.sourcePath].filter(Boolean);
    for (const [relative, prior] of Object.entries(files)) {
      // A signed update/restore can rotate fileId while retaining objectId.
      // The old active pathname still belongs to the disputed object's
      // physical scope even when the pending envelope names a new fileId.
      if (prior && !prior.deleted && prior.objectId === operation.objectId) paths.push(relative);
    }
    return paths;
  };
  const leftPaths = affected(left);
  const rightPaths = affected(right);
  if (!leftPaths || !rightPaths || !leftPaths.every((leftPath) =>
    rightPaths.every((rightPath) => {
      const leftFolded = leftPath.toLowerCase();
      const rightFolded = rightPath.toLowerCase();
      return leftFolded !== rightFolded
        && !leftFolded.startsWith(`${rightFolded}/`)
        && !rightFolded.startsWith(`${leftFolded}/`);
    }))) return false;
  // POSIX hardlinks and Windows 8.3 names can alias the same physical inode
  // despite distinct textual paths. Resolve existing components by volume
  // and file ID on BOTH platforms; append textual components only after a
  // genuinely missing parent/leaf. Any error, alias, reparse point or
  // unstable/zero file ID is UNKNOWN: do not advance after a signed 409.
  const root = path.resolve(rootDir);
  const scope = async (relative) => {
    const safe = protocol.safeRelativePath(relative, "path");
    const rootStat = await fsp.lstat(root, { bigint: true });
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink() || rootStat.ino === 0n) return null;
    const canonicalRoot = await fsp.realpath(root);
    const segments = safe.split("/");
    const tokens = [];
    const observed = [{ target: root, stats: rootStat }];
    let current = root;
    let lastExisting = root;
    let firstMissing = segments.length;
    let leaf = null;
    for (let index = 0; index < segments.length; index += 1) {
      current = path.join(current, segments[index]);
      let stats;
      try { stats = await fsp.lstat(current, { bigint: true }); }
      catch (error) {
        if (error?.code !== "ENOENT") return null;
        firstMissing = index;
        break;
      }
      if (stats.isSymbolicLink() || stats.ino === 0n
        || (index < segments.length - 1 && !stats.isDirectory())) return null;
      tokens.push(`i:${stats.dev}:${stats.ino}`);
      observed.push({ target: current, stats });
      lastExisting = current;
      if (index === segments.length - 1) leaf = stats;
    }
    // JS lowercasing is not a complete oracle for Windows' filesystem
    // Unicode name equivalence. When an unresolved suffix is non-ASCII,
    // there is no physical identity to consult: defer instead of guessing.
    if (process.platform === "win32"
      && segments.slice(firstMissing).some((segment) => /[^\x20-\x7e]/.test(segment))) return null;
    for (let index = firstMissing; index < segments.length; index += 1) {
      tokens.push(`n:${segments[index].toLowerCase()}`);
    }
    const physicalBase = await fsp.realpath(lastExisting);
    if (!isWithinPath(canonicalRoot, physicalBase)) return null;
    const physical = path.join(physicalBase, ...segments.slice(firstMissing)).toLowerCase();
    return { tokens, physical, observed,
      leafId: leaf ? `${leaf.dev}:${leaf.ino}` : null };
  };
  try {
    const scopes = await Promise.all([...leftPaths, ...rightPaths].map(scope));
    if (scopes.some((entry) => !entry)) return false;
    if (process.platform === "win32") {
      const observed = scopes.flatMap((entry) => entry.observed);
      if (!(await windowsScopeHasNoReparsePoints(observed))) return false;
    }
    // On POSIX, realpath(lastExisting) also awaits and permits a concurrent
    // replacement AFTER the first lstat but BEFORE this decision. Revalidate
    // every observed physical component on both platforms, not just Windows.
    // This is a final check-time fence, not a held-handle guarantee against
    // an external writer changing paths after the comparison.
    for (const { target, stats } of scopes.flatMap((entry) => entry.observed)) {
      const after = await fsp.lstat(target, { bigint: true });
      if (!sameFileVersion(stats, after) || after.nlink !== stats.nlink
        || after.isSymbolicLink()) return false;
    }
    const leftScopes = scopes.slice(0, leftPaths.length);
    const rightScopes = scopes.slice(leftPaths.length);
    const prefix = (first, second) => first.length <= second.length
      && first.every((token, index) => token === second[index]);
    return leftScopes.every((one) => rightScopes.every((two) =>
      one.physical !== two.physical
      && !(one.leafId && two.leafId && one.leafId === two.leafId)
      && !prefix(one.tokens, two.tokens) && !prefix(two.tokens, one.tokens)));
  } catch {
    return false;
  }
}

async function overlapsIndeterminate(indeterminate, candidates, files, rootDir) {
  for (const blocked of indeterminate || []) {
    for (const candidate of candidates) {
      if (!(await hasDisjointSyncScope(blocked, candidate, files, rootDir))) return true;
    }
  }
  return false;
}

class SyncEngine {
  constructor(options = {}) {
    if (!options || typeof options !== "object" || nativeArrayIsArray(options) || nativeIsProxy(options)) {
      fail("Sync options must be a plain data object", "invalid_sync_options");
    }
    this.options = options;
    const option = (key) => ownDataOption(options, key);
    const adapterOption = option("adapter");
    const journalOption = option("journal");
    if (!adapterOption || typeof adapterOption !== "object" || nativeIsProxy(adapterOption)
      || typeof ownDataValue(adapterOption, "push") !== "function"
      || typeof ownDataValue(adapterOption, "list") !== "function") {
      fail("Sync adapter with push and list is required");
    }
    if (journalOption != null && (typeof journalOption !== "object" || nativeIsProxy(journalOption))) {
      fail("Sync journal must be a trusted non-proxy object", "invalid_sync_options");
    }
    this.rootDir = path.resolve(option("rootDir") || process.cwd());
    this.journal = journalOption || new SyncJournal(option("journalPath") || path.join(this.rootDir, ".rootark-sync-journal.json"));
    this.snapshotPath = path.resolve(option("snapshotPath") || path.join(this.rootDir, ".rootark-sync-index.json"));
    // The adapter reference is part of every authorization boundary. Keep the
    // injected object stable even for ordinary strict engines; callers may
    // still instrument its methods without replacing the transport identity.
    nativeObjectDefineProperty(this, "adapter", {
      configurable: false, enumerable: true, writable: false, value: adapterOption,
    });
    const deviceIdOption = option("deviceId");
    const keyEpochOption = option("keyEpoch");
    const compartmentIdOption = option("compartmentId");
    if ((deviceIdOption != null && typeof deviceIdOption !== "string")
      || (keyEpochOption != null && typeof keyEpochOption !== "string")
      || (compartmentIdOption != null && typeof compartmentIdOption !== "string")) {
      fail("Sync device, key epoch and compartment identifiers must be strings", "invalid_sync_identity");
    }
    this.deviceId = deviceIdOption || "";
    this.keyEpoch = keyEpochOption || "";
    this.compartmentId = compartmentIdOption || "";
    const clockOption = option("clock");
    const clock = clockOption === undefined ? nativeDateNow : clockOption;
    if (typeof clock !== "function") fail("Sync clock must be a trusted function", "invalid_sync_clock");
    nativeObjectDefineProperty(this, "clock", {
      configurable: false, enumerable: false, writable: false, value: clock,
    });
    const fallbackFileKey = option("fileKey");
    const fileKeyResolverOption = option("fileKeyResolver");
    const authorizeOption = option("authorize");
    const authorizeOutgoingOption = option("authorizeOutgoing");
    const currentDeviceAuthorizationOption = option("currentDeviceAuthorization");
    const authorizationFactoryOption = option("authorizationFactory");
    const verifyIncomingOption = option("verifyIncoming");
    const translateWebDavOperationOption = option("translateWebDavOperation");
    for (const [name, callback] of [
      ["fileKeyResolver", fileKeyResolverOption], ["authorize", authorizeOption],
      ["authorizeOutgoing", authorizeOutgoingOption], ["currentDeviceAuthorization", currentDeviceAuthorizationOption],
      ["authorizationFactory", authorizationFactoryOption], ["verifyIncoming", verifyIncomingOption],
      ["translateWebDavOperation", translateWebDavOperationOption],
    ]) {
      if (callback != null && (typeof callback !== "function" || nativeIsProxy(callback))) {
        fail(`Sync callback ${name} must be a trusted function`, "invalid_sync_options");
      }
    }
    this.fileKeyResolver = fileKeyResolverOption || (() => fallbackFileKey);
    this.authorize = authorizeOption || (() => true);
    this.authorizeOutgoing = authorizeOutgoingOption || (() => true);
    // Supplied by the embedding process from independently trusted, CURRENT
    // device policy. Config snapshots and the local journal are not authority.
    this.currentDeviceAuthorization = currentDeviceAuthorizationOption || null;
    this.requireCurrentOutgoingAuthorization = option("requireCurrentOutgoingAuthorization") === true;
    // Must be supplied from an independent, trusted owner-pinned source.
    // NEVER accept a key sent by the sync server or serialized in the journal.
    const witnessPublicKeyInput = option("atomicBatchWitnessPublicKey");
    const witnessReadbackInput = option("atomicBatchWitnessReadback");
    const witnessScopeInput = option("atomicBatchWitnessScope");
    const ownerIdentityInput = option("atomicBatchOwnerIdentity");
    const ownerProvisionerPublicKeyInput = option("atomicBatchOwnerProvisionerPublicKey");
    const ownerProvisioningInput = option("atomicBatchOwnerProvisioning");
    const ownerProvisionDigestInput = option("atomicBatchOwnerProvisionDigest");
    const casFloorPublicKeyInput = option("atomicBatchCasFloorPublicKey");
    const casFloorReadbackInput = option("atomicBatchCasFloorReadback");
    const hasPhysicalAuthorityOptions = witnessPublicKeyInput != null || witnessReadbackInput != null
      || witnessScopeInput != null || ownerIdentityInput != null || ownerProvisionerPublicKeyInput != null
      || ownerProvisioningInput != null || ownerProvisionDigestInput != null
      || casFloorPublicKeyInput != null || casFloorReadbackInput != null;
    if (hasPhysicalAuthorityOptions) assertOwnerProvisionPrimitives();
    // The adjacent owner verifier uses RegExp.test(expectedDigest), which
    // coerces objects via caller-controlled Symbol.toPrimitive/toString.
    // Pin a primitive digest before crossing its dynamic-crypto boundary.
    if (hasPhysicalAuthorityOptions && (typeof ownerProvisionDigestInput !== "string"
      || !regexTest(/^[a-f0-9]{64}$/, ownerProvisionDigestInput))) {
      fail("Atomic owner provision digest must be an independently pinned SHA256 string",
        "authorization_required");
    }
    if (ownerIdentityInput != null) assertPlainJsonDataGraph(ownerIdentityInput, "Atomic owner identity");
    let detachedOwnerIdentity = null;
    if (ownerIdentityInput != null) {
      try { detachedOwnerIdentity = nativeJsonParse(canonicalJson(ownerIdentityInput, true)); }
      catch { fail("Atomic owner identity exceeds safe JSON limits", "authorization_required"); }
    }
    let detachedOwnerProvisioning = null;
    if (typeof ownerProvisioningInput === "string") {
      if (nativeBufferByteLength(ownerProvisioningInput, "utf8") > 64 * 1024) {
        fail("Atomic owner provisioning exceeds safe JSON byte budget", "authorization_required");
      }
      detachedOwnerProvisioning = nativeJsonParse(ownerProvisioningInput);
      assertPlainJsonDataGraph(detachedOwnerProvisioning, "Atomic owner provisioning");
    } else if (ownerProvisioningInput != null) {
      assertPlainJsonDataGraph(ownerProvisioningInput, "Atomic owner provisioning");
      try { detachedOwnerProvisioning = nativeJsonParse(canonicalJson(ownerProvisioningInput, true)); }
      catch { fail("Atomic owner provisioning exceeds safe JSON limits", "authorization_required"); }
    }
    if ((ownerProvisionerPublicKeyInput != null && nativeIsProxy(ownerProvisionerPublicKeyInput))
      || (witnessReadbackInput != null && (typeof witnessReadbackInput !== "function" || nativeIsProxy(witnessReadbackInput)))
      || (casFloorReadbackInput != null && (typeof casFloorReadbackInput !== "function" || nativeIsProxy(casFloorReadbackInput)))) {
      fail("Atomic authority keys and readback callbacks must be trusted non-proxy values",
        "authorization_required");
    }
    const witnessPublicKey = pinnedAtomicWitnessKey(witnessPublicKeyInput);
    const witnessReadback = witnessReadbackInput || null;
    const witnessScope = witnessScopeInput || null;
    const ownerIdentity = pinnedAtomicOwnerIdentity(detachedOwnerIdentity);
    const casFloorPublicKey = pinnedAtomicWitnessKey(casFloorPublicKeyInput);
    const ownerProvisionerPublicKey = pinnedAtomicWitnessKey(ownerProvisionerPublicKeyInput);
    const casFloorReadback = casFloorReadbackInput || null;
    if (casFloorReadback !== null
      && typeof casFloorReadback !== "function") {
      fail("Independent external CAS floor reader must be a function",
        "authorization_required");
    }
    if (witnessPublicKey && casFloorPublicKey
      && buffersEqual(exportPublicKeySpki(witnessPublicKey), exportPublicKeySpki(casFloorPublicKey))) {
      fail("External CAS floor and physical witness require distinct pinned keys",
        "authorization_required");
    }
    if (witnessScope !== null
      && (typeof witnessScope !== "string"
        || !regexTest(/^[A-Za-z0-9._:-]{1,256}$/, witnessScope))) {
      fail("Atomic batch witness scope must be a trusted account/store identifier",
        "authorization_required");
    }
    if (witnessReadback !== null
      && typeof witnessReadback !== "function") {
      fail("Independent atomic batch witness readback must be a function",
        "authorization_required");
    }
    const ownerProvision = (witnessPublicKey || witnessReadback || witnessScope
      || ownerIdentity || casFloorPublicKey || casFloorReadback)
      ? (() => {
        // The adjacent verifier is synchronous but still uses some dynamic
        // intrinsics. It must only receive detached data/native KeyObjects,
        // with pristine primitives checked immediately at the boundary.
        assertOwnerProvisionPrimitives();
        const provision = verifyPinnedAtomicOwnerProvision({
        identity: ownerIdentity,
        scope: witnessScope,
        provisionerPublicKey: ownerProvisionerPublicKey,
        provisioning: detachedOwnerProvisioning,
        expectedDigest: ownerProvisionDigestInput,
        witnessPublicKey, casPublicKey: casFloorPublicKey,
        });
        assertOwnerProvisionPrimitives();
        return provision;
      })() : null;
    if (ownerProvision) {
      const authorityKeys = [witnessPublicKey, casFloorPublicKey];
      const ownerKeyDer = exportPublicKeySpki(ownerProvision.publicKey);
      for (let index = 0; index < authorityKeys.length; index += 1) {
        const key = authorityKeys[index];
        if (key && buffersEqual(exportPublicKeySpki(key), ownerKeyDer)) {
          fail("Owner provisioner, witness and CAS must have distinct pinned keys",
            "authorization_required");
        }
      }
    }
    // Never let an async callback swap the signer, CAS identity, scope or
    // direct-readback function after construction. Ordinary instance fields
    // would allow a witness callback to mutate `this.*` between awaited
    // signature checks and silently defeat the separate-authority contract.
    nativeObjectDefineProperty(this, "atomicBatchWitnessPublicKey", { value: witnessPublicKey });
    nativeObjectDefineProperty(this, "atomicBatchWitnessReadback", { value: witnessReadback });
    nativeObjectDefineProperty(this, "atomicBatchWitnessScope", { value: witnessScope });
    nativeObjectDefineProperty(this, "atomicBatchOwnerIdentity", { value: ownerIdentity });
    nativeObjectDefineProperty(this, "atomicBatchOwnerProvisionerPublicKey", { value: ownerProvision?.publicKey || null });
    nativeObjectDefineProperty(this, "atomicBatchCasFloorPublicKey", { value: casFloorPublicKey });
    nativeObjectDefineProperty(this, "atomicBatchCasFloorReadback", { value: casFloorReadback });
    if (this.requireCurrentOutgoingAuthorization && !this.currentDeviceAuthorization) {
      fail("Current device authorization callback is required", "authorization_required");
    }
    this.verifyIncoming = verifyIncomingOption || null;
    this.reverifySeenIncoming = option("reverifySeenIncoming") === true;
    // Preview and restore require independent custody supplied by trusted
    // embedding code, never by a mutable sync config or journal.
    this.requireIndependentHistoricalAdmission = option("requireIndependentHistoricalAdmission") === true;
    this.authorizationFactory = authorizationFactoryOption || null;
    this.requireAuthorization = option("requireAuthorization") === true;
    this.translateWebDavOperation = translateWebDavOperationOption || null;
    const maxRetriesOption = option("maxRetries");
    if (maxRetriesOption !== undefined && (!nativeNumberIsSafeInteger(maxRetriesOption) || maxRetriesOption < 1)) {
      fail("Sync maxRetries must be a positive safe integer", "invalid_sync_options");
    }
    this.maxRetries = nativeMathMin(5, nativeMathMax(1, maxRetriesOption === undefined ? 3 : maxRetriesOption));
    const selectedPathsInput = option("selectedPaths");
    if (selectedPathsInput != null && !nativeArrayIsArray(selectedPathsInput)) {
      fail("Selected paths must be an array", "invalid_selected_paths");
    }
    if (selectedPathsInput == null) this.selectedPaths = null;
    else {
      const selectedSnapshot = snapshotArrayOfData(selectedPathsInput, "invalid_selected_paths");
      const selectedSet = new NativeSet();
      const selectedPaths = [];
      for (let index = 0; index < selectedSnapshot.length; index += 1) {
        const relative = protocol.safeRelativePath(selectedSnapshot[index], "selectedPath");
        if (!nativeReflectApply(nativeSetHas, selectedSet, [relative])) {
          nativeReflectApply(nativeSetAdd, selectedSet, [relative]);
          nativeReflectApply(nativeArrayPush, selectedPaths, [relative]);
        }
      }
      nativeReflectApply(nativeArraySort, selectedPaths, [stringLocaleCompare]);
      this.selectedPaths = nativeObjectFreeze(selectedPaths);
    }
    this.excludedPaths = normalizeExcludedPaths(option("excludedPaths"));
    nativeObjectDefineProperty(this, "filesOnDemand", {
      value: option("filesOnDemand") === true,
    });
    // The explicit nativeRootSession + Files-On-Demand path uses native,
    // independently rooted custody. Path-based required-v2 replay remains
    // unsafe against same-principal A->B->A and must fail closed without it.
    nativeObjectDefineProperty(this, "nativeRootSession", {
      value: option("nativeRootSession") === true,
    });
    nativeObjectDefineProperty(this, "requireNativeRootRecovery", {
      value: this.filesOnDemand || option("requireNativeRootRecovery") === true,
    });
    if (this.filesOnDemand && typeof this.adapter.listInventory !== "function") {
      fail("Files On-Demand requires a metadata inventory adapter", "inventory_unavailable");
    }
    this.snapshot = { version: SNAPSHOT_VERSION, files: {}, remoteOnly: {} };
    this.snapshotDiskRevision = null;
    this.evictionLedgerHead = null;
    // If a failed pin-policy compensation cannot be durably verified, keep
    // the pre-existing process lock on disk: no restart may silently evict.
    this.pinnedPolicyIndeterminate = false;
    this.opened = false;
    // Only trusted physical-authority engines can admit historical restores.
    // Leave ordinary SyncEngine instances instrumentable (cache eviction and
    // rollback tests replace methods), but pin the strict admission boundary.
    if (this.requireAuthorization && ownerProvision) {
      for (let index = 0; index < HISTORICAL_ENGINE_METHODS.length; index += 1) {
        const name = HISTORICAL_ENGINE_METHODS[index];
        const descriptor = nativeObjectGetOwnPropertyDescriptor(SyncEngine.prototype, name);
        if (!descriptor || !nativeObjectHasOwn(descriptor, "value") || typeof descriptor.value !== "function") {
          fail(`Historical restore method ${name} is unavailable`, "authorization_required");
        }
        nativeObjectDefineProperty(this, name, {
          configurable: false, enumerable: false, writable: false, value: descriptor.value,
        });
      }
    }
  }

  withMutationLock(work, { requireExistingState = false } = {}) {
    const queueKey = process.platform === "win32" ? stringToLowerCase(this.rootDir) : this.rootDir;
    const inherited = nativeReflectApply(nativeAsyncLocalStorageGetStore, ROOT_MUTATION_CONTEXT, []);
    if (inherited?.queueKey === queueKey && inherited.active === true) {
      fail("Sync mutations cannot re-enter a root operation", "sync_root_busy");
    }
    const previous = nativeReflectApply(nativeMapGet, ROOT_MUTATION_QUEUES, [queueKey]) || nativePromiseResolve();
    let releaseQueue;
    const queueGate = new NativePromise((resolve) => { releaseQueue = resolve; });
    nativeReflectApply(nativeMapSet, ROOT_MUTATION_QUEUES, [queueKey, queueGate]);
    const run = async () => {
      if (!requireExistingState) await fsp.mkdir(this.rootDir, { recursive: true });
      await containedAbsolute(this.rootDir, this.rootDir, false);
      const processLock = await this.acquireProcessLock();
      const lease = { queueKey, active: true, inFlight: new Set(),
        failures: new Map(), handledFailures: new Set(), idleWaiters: [],
        coldAdmissionUncertain: false };
      let ownerFulfilled = false;
      try {
        denyIndeterminateInbound(this);
        const result = await nativeReflectApply(nativeAsyncLocalStorageRun, ROOT_MUTATION_CONTEXT, [lease, async () => {
          // Cold admission can create the journal/genesis snapshot. It must
          // hold the SAME lease as the following mutation, not run before
          // the AsyncLocalStorage context exists.
          await openEngineBuiltIn.call(this, { readOnly: requireExistingState });
          lease.coldAdmissionUncertain = false;
          return await work();
        }]);
        ownerFulfilled = true;
        return result;
      } finally {
        // A returned callback is not necessarily its last I/O. An unawaited
        // native-required private operation can still hold the original
        // lease; draining it is required BEFORE dropping the process lock.
        // No timeout may silently convert pending writes into authorization
        // to remove the cross-process exclusion marker.
        while (lease.inFlight.size !== 0) {
          await new Promise((resolve) => lease.idleWaiters.push(resolve));
        }
        lease.active = false;
        // A failed child can settle and leave inFlight BEFORE the owner
        // callback returns. A snapshot of *active* tickets alone would
        // silently lose that error and authorize release of the real lock.
        // A failed owner may propagate the same Error object from an awaited
        // child, but a DIFFERENT detached operation may independently reject
        // with that identical object. Error identity is not operation proof.
        // Only a trusted exact-Promise acknowledgement can clear a recorded
        // failure. Prefer conservative physical-lock custody to a false
        // release after an unknown remote/local side effect.
        const failedDetached = [...lease.failures.keys()].find((ticket) =>
          !lease.handledFailures.has(ticket));
        // The same exclusive mkdir marker is understood by fresh processes.
        // Never release it after an indeterminate failed unpin rollback;
        // explicit operator recovery is required instead of trusting disk.
        if (!failedDetached && !lease.coldAdmissionUncertain
          && !this.pinnedPolicyIndeterminate
          && !INDETERMINATE_FOD_INBOUND.has(this)) {
          await this.releaseProcessLock(processLock);
        }
        // Preserve an already-throwing owner's original error; its physical
        // exclusion still remains if another detached child failed too.
        if (failedDetached && ownerFulfilled) throw lease.failures.get(failedDetached);
      }
    };
    const operation = nativeReflectApply(nativePromiseThen, previous, [run, run]);
    return nativeReflectApply(nativePromiseFinally, operation, [() => {
      releaseQueue();
      if (nativeReflectApply(nativeMapGet, ROOT_MUTATION_QUEUES, [queueKey]) === queueGate) {
        nativeReflectApply(nativeMapDelete, ROOT_MUTATION_QUEUES, [queueKey]);
      }
    }]);
  }

  withReadOnlyRoot(work, { allowUnopened = false } = {}) {
    // Join the same in-process writer queue without creating the on-disk
    // exclusive writer marker. Preview is advisory; restore always rechecks.
    const queueKey = process.platform === "win32" ? this.rootDir.toLowerCase() : this.rootDir;
    if (ROOT_MUTATION_CONTEXT.getStore() === queueKey) {
      fail("Sync root operation cannot be re-entered", "sync_root_busy");
    }
    const previous = ROOT_MUTATION_QUEUES.get(queueKey) || Promise.resolve();
    let releaseQueue;
    const queueGate = new Promise((resolve) => { releaseQueue = resolve; });
    ROOT_MUTATION_QUEUES.set(queueKey, queueGate);
    const checkDiskState = async () => {
      try {
        await fsp.lstat(path.join(this.rootDir, ".rootark-sync.lock"));
        fail("Another sync writer may own this root", "sync_root_busy");
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
      const stamps = [];
      for (const filePath of [this.snapshotPath, this.journal.filePath]) {
        let stats;
        try { stats = await fsp.lstat(filePath, { bigint: true }); }
        catch (error) {
          if (error.code !== "ENOENT") throw error;
          fail("Required read-only preview state is missing", "history_preview_unavailable");
        }
        if (!stats.isFile() || stats.isSymbolicLink()) {
          fail("Read-only preview state is not a regular file", "history_preview_unavailable");
        }
        stamps.push(stats);
      }
      return stamps;
    };
    const run = async () => {
      if (!this.opened && !allowUnopened) fail("Historical preview requires an initialized sync root", "history_preview_unavailable");
      const before = await checkDiskState();
      await this._open({ readOnly: true });
      const result = await ROOT_MUTATION_CONTEXT.run(queueKey, work);
      const after = await checkDiskState();
      if (before.some((stamp, index) => !sameSnapshotRevision(stamp, after[index]))) {
        fail("Sync state changed during read-only historical preview", "history_preview_stale");
      }
      return result;
    };
    const operation = previous.then(run, run);
    return operation.finally(() => {
      releaseQueue();
      if (ROOT_MUTATION_QUEUES.get(queueKey) === queueGate) ROOT_MUTATION_QUEUES.delete(queueKey);
    });
  }

  async close() {
    const session = NATIVE_ROOT_SESSIONS.get(this);
    if (session) {
      try { session.close(); } catch { /* best-effort close */ }
      NATIVE_ROOT_SESSIONS.delete(this);
    }
    this.opened = false;
  }

  async open({ readOnly = false } = {}) {
    return readOnly
      ? this.withReadOnlyRoot(() => this, { allowUnopened: true })
      : this.withMutationLock(async () => this);
  }

  async acquireProcessLock() {
    const lockPath = path.join(this.rootDir, ".rootark-sync.lock");
    try {
      // mkdir is an atomic no-overwrite claim. The lock directory is empty so
      // release can use rmdir, which itself refuses to remove a replacement
      // directory if it contains anything.
      await fsp.mkdir(lockPath, { mode: 0o700 });
      return lockPath;
    } catch (error) {
      if (ownDataValue(error, "code") === "EEXIST") {
        fail("Another sync writer owns this folder, or its leftover lock needs manual recovery", "sync_root_busy");
      }
      throw error;
    }
  }

  async releaseProcessLock(lockPath) {
    try {
      // The operation is atomic with respect to directory contents: if an
      // unexpected actor replaced this marker with a nonempty lock directory,
      // rmdir refuses to remove it instead of deleting by checked pathname.
      await fsp.rmdir(lockPath);
    } catch (error) {
      if (ownDataValue(error, "code") !== "ENOENT") throw error;
    }
  }

  async _open({ readOnly = false } = {}) {
    denyIndeterminateInbound(this);
    if (!readOnly) requireNativeRootMutationContext(this);
    const configuredMetadata = internalRootMetadata(
      this.rootDir, this.snapshotPath, this.journal?.filePath);
    noteColdAdmissionWrite(this.rootDir, true);
    if (!readOnly) await fsp.mkdir(this.rootDir, { recursive: true });
    noteColdAdmissionWrite(this.rootDir, false);
    await containedAbsolute(this.rootDir, this.rootDir, false);
    // Always recheck, including previously opened non-FOD instances whose
    // snapshot cache looks unchanged after another instance marked the root.
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    noteColdAdmissionWrite(this.rootDir, true);
    const journal = ownDataValue(this, "journal");
    const journalOpen = captureDataMethod(journal, "open");
    const openedJournal = await nativeReflectApply(journalOpen, journal,
      [{ requireExisting: readOnly }]);
    if (openedJournal !== journal) fail("Sync journal identity changed while opening", "invalid_sync_options");
    const journalDescriptor = nativeObjectGetOwnPropertyDescriptor(this, "journal");
    if (journalDescriptor?.writable) {
      nativeObjectDefineProperty(this, "journal", {
        configurable: false, enumerable: true, writable: false, value: journal,
      });
    } else if (ownDataValue(this, "journal") !== journal) {
      fail("Sync journal identity changed while opening", "invalid_sync_options");
    }
    noteColdAdmissionWrite(this.rootDir, false);
    // A rejected native-required cold open must never let a later open use
    // public, mutable this.snapshot as if it were still the disk contents.
    // Re-parse the durable snapshot on every strict entry, including retries
    // after a previously failed recovery. This is a JS-state safeguard; it
    // does not authenticate the disk or protect against hostile root swaps.
    if (this.requireNativeRootRecovery) this.snapshotDiskRevision = null;
    const snapshotOpenFlags = fs.constants.O_RDONLY
      | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    let snapshotHandle;
    let snapshotStats;
    let snapshotBytes = null;
    try {
      // Acquire the exact inode BEFORE observing its pathname. lstat followed
      // by readFile(path) could open a different, attacker-rebound snapshot.
      snapshotHandle = await fsp.open(this.snapshotPath, snapshotOpenFlags);
    } catch (error) {
      if (ownDataValue(error, "code") !== "ENOENT" || this.opened || readOnly) {
        fail("Sync snapshot is unavailable", "invalid_snapshot");
      }
      noteColdAdmissionWrite(this.rootDir, true);
      await durableJson(this.snapshotPath, this.snapshot);
      noteColdAdmissionWrite(this.rootDir, false);
      snapshotHandle = await fsp.open(this.snapshotPath, snapshotOpenFlags);
    }
    try {
      snapshotStats = await snapshotHandle.stat({ bigint: true });
      const namedBefore = await fsp.lstat(this.snapshotPath, { bigint: true });
      if (!snapshotStats.isFile() || snapshotStats.ino === 0n
        || snapshotStats.nlink !== 1n
        || !namedBefore.isFile() || namedBefore.isSymbolicLink()
        || !sameSnapshotRevision(snapshotStats, namedBefore)) {
        fail("Sync snapshot inode differs from the opened file", "invalid_snapshot");
      }
      if (!sameSnapshotRevision(this.snapshotDiskRevision, snapshotStats)) {
        snapshotBytes = await readExactOpenedControlBytes(snapshotHandle,
          snapshotStats.size, () => evictionError("invalid_snapshot",
            "Sync snapshot grew beyond its original size or safety budget"));
        const heldAfter = await snapshotHandle.stat({ bigint: true });
        const namedAfter = await fsp.lstat(this.snapshotPath, { bigint: true });
        if (!sameSnapshotRevision(snapshotStats, heldAfter)
          || !sameSnapshotRevision(snapshotStats, namedAfter)
          || BigInt(snapshotBytes.length) !== snapshotStats.size) {
          fail("Sync snapshot changed during held-inode read", "invalid_snapshot");
        }
      }
    } finally {
      await snapshotHandle.close();
    }
    if (snapshotBytes !== null) {
      let parsed;
      try { parsed = nativeJsonParse(snapshotBytes.toString("utf8")); }
      catch { fail("Invalid sync snapshot", "invalid_snapshot"); }
      if ((parsed.version !== SNAPSHOT_VERSION && parsed.version !== EVICTION_LEDGER_SNAPSHOT_VERSION)
        || !parsed.files || typeof parsed.files !== "object" || NATIVE_ARRAY_IS_ARRAY(parsed.files)) fail("Invalid sync snapshot", "invalid_snapshot");
      if ((parsed.version === EVICTION_LEDGER_SNAPSHOT_VERSION
        && (typeof parsed.evictionLedgerEpoch !== "string"
          || !EVICTION_LEDGER_EPOCH.test(parsed.evictionLedgerEpoch)
          || typeof parsed.evictionLedgerRequired !== "boolean"))
        || (parsed.version === SNAPSHOT_VERSION
          && (parsed.evictionLedgerEpoch !== undefined
            || parsed.evictionLedgerRequired !== undefined))) {
        fail("Sync snapshot has an invalid eviction replay epoch", "invalid_snapshot");
      }
      if (parsed.remoteOnly === undefined) parsed.remoteOnly = {};
      if (!parsed.remoteOnly || typeof parsed.remoteOnly !== "object" || NATIVE_ARRAY_IS_ARRAY(parsed.remoteOnly)) fail("Invalid remote-only sync state", "invalid_snapshot");
      denyHistoricallyTrackedControlTemp(parsed, configuredMetadata);
      if (parsed.excludedPaths !== undefined) {
        try { parsed.excludedPaths = normalizeExcludedPaths(parsed.excludedPaths); } catch { fail("Invalid excluded sync paths", "invalid_snapshot"); }
      }
      if (parsed.excludedPathsCasefoldVersion !== undefined
        && ![1, EXCLUDED_PATHS_CASEFOLD_VERSION].includes(parsed.excludedPathsCasefoldVersion)) {
        fail("Unknown excluded sync policy version", "invalid_snapshot");
      }
      if (parsed.pendingEvictions !== undefined) {
        if (!parsed.pendingEvictions || typeof parsed.pendingEvictions !== "object" || Array.isArray(parsed.pendingEvictions)) fail("Invalid pending evictions", "invalid_snapshot");
        const pendingEvictionEntries = nativeObjectEntries(parsed.pendingEvictions);
        for (let index = 0; index < pendingEvictionEntries.length; index += 1) {
          const entry = pendingEvictionEntries[index][1];
      if (!entry || typeof entry !== "object" || typeof entry.code !== "string" || !nativeNumberIsInteger(entry.attempts) || entry.attempts < 0) fail("Invalid pending eviction", "invalid_snapshot");
          try { protocol.safeRelativePath(entry.path, "path"); } catch { fail("Invalid pending eviction path", "invalid_snapshot"); }
          if (entry.localVersionStamp !== undefined
            && (entry.code !== "local_changes_pending" || typeof entry.localVersionStamp !== "string"
              || !/^[a-f0-9]{64}$/.test(entry.localVersionStamp))) {
            fail("Invalid retained excluded-file version", "invalid_snapshot");
          }
          if (entry.localPath !== undefined) {
            try {
              protocol.safeRelativePath(entry.localPath, "localPath");
              if (entry.code !== "local_changes_pending" || entry.localVersionStamp === undefined
                || entry.localPath.toLowerCase() !== entry.path.toLowerCase()) {
                fail("Invalid retained excluded-file path", "invalid_snapshot");
              }
            } catch { fail("Invalid retained excluded-file path", "invalid_snapshot"); }
          }
        }
      }
      if (parsed.pinnedFiles !== undefined) {
        if (!parsed.pinnedFiles || typeof parsed.pinnedFiles !== "object"
          || Array.isArray(parsed.pinnedFiles)
          || Object.keys(parsed.pinnedFiles).length > 65536) {
          fail("Invalid local pinned-file policy", "invalid_snapshot");
        }
        const pinnedPaths = new Set();
        for (const [key, item] of Object.entries(parsed.pinnedFiles)) {
          if (!item || typeof item !== "object" || Array.isArray(item)
            || Object.keys(item).sort().join(",") !== "fileId,objectId,path"
            || typeof item.objectId !== "string" || !item.objectId
            || typeof item.fileId !== "string" || !item.fileId
            || key !== pinnedKey(item.objectId)
            || typeof item.path !== "string") {
            fail("Invalid local pinned-file identity", "invalid_snapshot");
          }
          try { protocol.safeRelativePath(item.path, "pinnedPath"); }
          catch { fail("Invalid local pinned-file path", "invalid_snapshot"); }
          const portablePath = item.path.toLowerCase();
          if (pinnedPaths.has(portablePath)) fail("Ambiguous local pinned-file path", "invalid_snapshot");
          pinnedPaths.add(portablePath);
          const tracked = parsed.files[item.path];
          if (!tracked || tracked.deleted || tracked.directory
            || tracked.objectId !== item.objectId || tracked.fileId !== item.fileId) {
            fail("Pinned-file identity differs from the local snapshot", "invalid_snapshot");
          }
        }
      }
      if (parsed.pendingHydrations !== undefined) {
        if (!Array.isArray(parsed.pendingHydrations)) fail("Invalid pending hydrations", "invalid_snapshot");
        for (const entry of parsed.pendingHydrations) {
          if (!entry || typeof entry !== "object" || !/^[a-f0-9]{64}$/.test(entry.hash || "")
            || typeof entry.stagedName !== "string" || !/^[A-Za-z0-9._-]+$/.test(entry.stagedName)
            || (entry.payloadHash !== undefined && !/^[a-f0-9]{64}$/.test(entry.payloadHash || ""))
            || (entry.tempName !== null && entry.tempName !== undefined && (typeof entry.tempName !== "string" || !/^[A-Za-z0-9._-]+$/.test(entry.tempName)))) {
            fail("Invalid pending hydration entry", "invalid_snapshot");
          }
          try {
            protocol.safeRelativePath(entry.path, "path");
            if (entry.targetPath) protocol.safeRelativePath(entry.targetPath, "targetPath");
          } catch { fail("Invalid pending hydration path", "invalid_snapshot"); }
        }
      }
      if (parsed.hydrationParents !== undefined) {
        if (!Array.isArray(parsed.hydrationParents)) fail("Invalid hydration parents", "invalid_snapshot");
        for (const parentPath of parsed.hydrationParents) {
          try { protocol.safeRelativePath(parentPath, "hydrationParent"); }
          catch { fail("Invalid hydration parent path", "invalid_snapshot"); }
        }
      }
      const remoteOnlyEntries = nativeObjectEntries(parsed.remoteOnly);
      for (let index = 0; index < remoteOnlyEntries.length; index += 1) {
        const objectId = remoteOnlyEntries[index][0];
        const item = remoteOnlyEntries[index][1];
        if (!item || typeof item !== "object" || item.objectId !== objectId || typeof item.path !== "string") fail("Invalid remote-only sync entry", "invalid_snapshot");
        try {
          protocol.safeRelativePath(item.path, "path");
          if (item.sourcePath) protocol.safeRelativePath(item.sourcePath, "sourcePath");
        } catch { fail("Invalid remote-only sync path", "invalid_snapshot"); }
      if (!nativeReflectApply(nativeArrayIncludes, ["excluded", "evicted"], [item.reason])
        || typeof item.deleted !== "boolean") fail("Invalid remote-only sync entry", "invalid_snapshot");
      }
      this.snapshot = parsed;
      this.snapshotDiskRevision = snapshotStats;
    }
    // A crash between a per-object durable PREPARE and the final full
    // checkpoint must be recovered BEFORE local reconciliation or outbound
    // sync. Replay never unlinks anything or authorizes a remote operation.
    this.evictionLedgerHead = null;
    if (this.nativeRootSession && this.filesOnDemand) {
      await fsp.mkdir(this.rootDir, { recursive: true });
      const existingSession = NATIVE_ROOT_SESSIONS.get(this);
      if (existingSession && isVerifiedNativeRootSession(existingSession)) {
        existingSession.reacquireRoot();
      } else {
        NATIVE_ROOT_SESSIONS.set(this, openCompiledNativeRootSession(this.rootDir));
      }
    }
    if (this.requireNativeRootRecovery && this.snapshot.evictionLedgerRequired && !hasNativeCustody(this)) {
      denyLegacyNativeRootReplay();
    }
    // Run the module-captured implementation, never a caller-replaced
    // instance or prototype hook which could silently disarm required-v2.
    if (!readOnly) {
      await replayEvictionLedgerBuiltIn.call(this);
      if (!this.requireNativeRootRecovery) await this.recoverPendingHydrations();
    }
    this.opened = true;
    return this;
  }

  async replayEvictionLedger() {
    if (this.requireNativeRootRecovery && this.snapshot.evictionLedgerRequired && !hasNativeCustody(this)) {
      // The only currently available RootSession contract rejects activation.
      // Do not read legacy path-based staging/ledger trees, clear the required
      // marker, emit operations, or accept a caller-supplied fake native object.
      denyLegacyNativeRootReplay();
    }
    requireNativeRootMutationContext(this);
    await assertNoOrphanedEvictionArchive(this.rootDir);
    const { entries, head } = await readEvictionLedger(this.rootDir,
      this.snapshot.evictionLedgerRequired ? this.snapshot.evictionLedgerEpoch : null);
    if (this.requireNativeRootRecovery && entries.size && !hasNativeCustody(this)) {
      // Even if a future native backend can be opened, legacy JS path replay
      // must never be selected for an unfinished ledger transaction.
      denyLegacyNativeRootReplay();
    }
    // A normal v1 snapshot or an already-compacted v2 checkpoint has no
    // active eviction to replay. Do not inspect accumulated .rootark-trash
    // here: its legitimate contents can exceed the strict genesis scan cap,
    // and its staged head is only authoritative while a v2 snapshot explicitly
    // requires replay (or an active ledger must be reconciled). A subsequent
    // migration still validates the staged genesis before any PREPARE.
    if (!this.snapshot.evictionLedgerRequired && !entries.size) {
      if (!head) return;
      // A successfully recovered zero-PREPARE epoch may retain head.json
      // after its full durable checkpoint. No cached file was moved by it;
      // a later ordinary restart must not scan unrelated retained trash.
      if (head.sequence === 0 && head.digest === EVICTION_LEDGER_ZERO) {
        if (this.snapshot.version === EVICTION_LEDGER_SNAPSHOT_VERSION
          && head.epoch !== this.snapshot.evictionLedgerEpoch) {
          fail("Inactive eviction genesis epoch differs from durable checkpoint", "invalid_snapshot");
        }
        return;
      }
    }
    const staged = await stagedEvictionGenesis(this.rootDir);
    if (this.snapshot.evictionLedgerRequired && !head) {
      // A crash after the v2 snapshot but before promoting the genesis can
      // leave the only durable head in v1's already-internal trash namespace.
      // No PREPARE is allowed before promotion. Still demand full physical
      // proof, since a forged staged genesis cannot attest to lost files.
      if (!staged || staged.head.epoch !== this.snapshot.evictionLedgerEpoch) {
        fail("Required active eviction ledger is missing", "invalid_snapshot");
      }
      await this.recoverUnstartedEvictionLedger(staged);
      return;
    }
    if (head && !entries.size) {
      if (staged) fail("Conflicting staged and active eviction genesis", "invalid_snapshot");
      if (this.snapshot.evictionLedgerRequired) {
        if (head.epoch !== this.snapshot.evictionLedgerEpoch
          || head.sequence !== 0 || head.digest !== EVICTION_LEDGER_ZERO) {
          fail("Eviction genesis is not anchored to required snapshot", "invalid_snapshot");
        }
        // An empty genesis alone could have been fabricated after losing a
        // post-PREPARE ledger. Require all original plaintext cache files to
        // be present and clean before disarming its required marker.
        await this.recoverUnstartedEvictionLedger();
      }
      return;
    }
    if (entries.size && (this.snapshot.version !== EVICTION_LEDGER_SNAPSHOT_VERSION
      || head.epoch !== this.snapshot.evictionLedgerEpoch || staged)) {
      fail("Eviction journal requires a matching v2 snapshot", "invalid_snapshot");
    }
    if (!entries.size) return;
    if (this.snapshot.version !== EVICTION_LEDGER_SNAPSHOT_VERSION) {
      fail("Eviction overlay requires durable snapshot version fence", "invalid_snapshot");
    }
    const recovered = JSON.parse(JSON.stringify(this.snapshot));
    const directoryCache = new Map();
    for (const row of entries.values()) {
      const item = row.prepare.item;
      const tracked = Object.hasOwn(recovered.files, item.path)
        ? recovered.files[item.path] : null;
      const marker = Object.hasOwn(recovered.remoteOnly, item.objectId)
        ? recovered.remoteOnly[item.objectId] : null;
      if (!tracked && (!marker
        || protocol.canonicalJson(marker) !== protocol.canonicalJson(item.record))) {
        fail("Eviction journal has neither its tracked file nor a committed marker", "invalid_snapshot");
      }
      if (tracked && (tracked.deleted || tracked.directory || tracked.objectId !== item.objectId
        || tracked.fileId !== item.fileId || tracked.hash !== item.hash)) {
        fail("Eviction journal no longer matches its tracked identity", "invalid_snapshot");
      }
      const physical = await uniqueExcludedPhysicalPath(this.rootDir, item.path, directoryCache);
      if (physical === null) {
        if (recovered.pinnedFiles?.[pinnedKey(item.objectId)]?.fileId === item.fileId) {
          fail("Pinned file cannot be replay-evicted", "invalid_snapshot");
        }
        if (tracked) {
          // A PREPARE is local intent, never proof that the remote copy still
          // exists. Re-fetch its exact previously authenticated envelope and
          // verify the owner signature/current revocation policy and AEAD
          // plaintext hash before trusting a missing local cache file.
          let remote;
          try {
            const response = await this.adapter.list(item.objectId);
            const records = Array.isArray(response) ? response
              : Array.isArray(response?.objects) ? response.objects : response ? [response] : [];
            if (records.length !== 1) throw new Error("Missing exact remote eviction witness");
            remote = protocol.validateStoredOperation(records[0]);
            if (remote.objectId !== item.objectId || remote.fileId !== item.fileId
              || remote.versionId !== item.record.versionId
              || remote.metadata.path !== item.path
              || remote.tombstone || remote.operation === "delete"
              || signedEnvelopeDigest(remote) !== item.remoteDigest
              || protocol.canonicalJson(remote.revision) !== protocol.canonicalJson(item.record.revision)) {
              throw new Error("Remote eviction witness no longer matches PREPARE");
            }
            await this.verifyIncomingOperation(remote, { preObserve: false });
            const key = await this.keyFor(remote);
            const plaintext = protocol.decryptPayload(remote, key);
            const content = remote.operation === "move"
              ? protocol.decodeMovePayload(plaintext, key) || plaintext : plaintext;
            if (crypto.createHash("sha256").update(content).digest("hex") !== item.hash) {
              throw new Error("Remote content no longer matches evicted cache");
            }
          } catch {
            fail("Missing or unauthenticated remote eviction replay witness", "invalid_snapshot");
          }
        }
        // JSON object indexes may legally contain names like "__proto__";
        // assigning through [] would mutate the prototype rather than store
        // a durable own remote-only entry on those names.
        Object.defineProperty(recovered.remoteOnly, item.objectId, {
          value: item.record, enumerable: true, writable: true, configurable: true,
        });
        if (tracked) delete recovered.files[item.path];
        if (recovered.pendingEvictions) delete recovered.pendingEvictions[item.objectId];
      } else if (tracked) {
        // PREPARE alone is not a deletion receipt. An existing local file
        // could contain new dirty bytes; preserve it and arrange a fresh full
        // signed verification once the engine resumes, never unlink on replay.
        recovered.pendingEvictions = recovered.pendingEvictions || {};
        if (!Object.hasOwn(recovered.pendingEvictions, item.objectId)) {
          Object.defineProperty(recovered.pendingEvictions, item.objectId, {
            value: { path: item.path, code: "sync_operation_pending", attempts: 0 },
            enumerable: true, writable: true, configurable: true,
          });
        }
      } else {
        // A stale old journal record must not suppress an unrelated new file
        // whose local identity was never part of this eviction.
        fail("Untracked file occupies a recorded eviction path", "invalid_snapshot");
      }
    }
    if (recovered.pendingEvictions && !Object.keys(recovered.pendingEvictions).length) {
      delete recovered.pendingEvictions;
    }
    // Every committed eviction now has a durable remote-only marker, and
    // every still-present local file retains its tracked identity/watch.
    // Retire the guard in that same full durable checkpoint, before cleanup.
    recovered.evictionLedgerRequired = false;
    const previous = this.snapshot;
    this.snapshot = recovered;
    try { await this.persistSnapshot(); }
    catch (error) { this.snapshot = previous; throw error; }
    await clearEvictionLedger(this.rootDir, this.snapshot.evictionLedgerEpoch);
  }

  async recoverUnstartedEvictionLedger(staged = null) {
    if (this.requireNativeRootRecovery) denyLegacyNativeRootReplay();
    // Called under the cross-process exclusive root lock, only when required
    // is true and the anchored genesis exists without any PREPARE records.
    // Repeated full-file verification is intentional: this exceptional path
    // must not use a metadata-only stamp as proof of clean retained bytes.
    const assertAllTrackedBytesPresent = async () => {
      try {
        const live = Object.entries(this.snapshot.files).filter(([, item]) => !item.deleted);
        if (!live.some(([, item]) => !item.directory)) {
          fail("Empty active eviction recovery has no tracked cache files", "invalid_snapshot");
        }
        const names = await fsp.readdir(this.rootDir);
        if (names.length > 16384 || names.some((name) =>
          (name.toLowerCase() === EVICTION_LEDGER_DIR && name !== EVICTION_LEDGER_DIR)
          || name.toLowerCase().startsWith(EVICTION_LEDGER_ARCHIVE))) {
          fail("An ambiguous or archived eviction ledger remains", "invalid_snapshot");
        }
        // The regular sync scanner obeys the *current* mutable selection and
        // exclusion policy. A restart with the same excluded path as before
        // the crash would hide its intact tracked bytes and strand required
        // genesis forever. Recovery must inspect physical entries regardless
        // of that policy, without silently ignoring unknown names or links.
        const scanned = await this.scanPhysicalCacheForEvictionRecovery();
        const trackedKeys = new Set();
        const physicalCache = new Map();
        const emptyHash = crypto.createHash("sha256").update(Buffer.alloc(0)).digest("hex");
        for (const [relative, prior] of live) {
          protocol.safeRelativePath(relative, "path");
          const folded = relative.toLowerCase();
          if (trackedKeys.has(folded) || !EVICTION_LEDGER_HASH.test(prior.hash)) {
            fail("Ambiguous or unhashable tracked cache file", "invalid_snapshot");
          }
          trackedKeys.add(folded);
          // Reject case-only aliases even on POSIX: reconcileLocal could
          // otherwise DELETE the old tracked spelling and CREATE the alias.
          const physical = await uniqueExcludedPhysicalPath(this.rootDir, relative, physicalCache);
          if (physical !== relative) fail("Tracked cache path is not physically intact", "invalid_snapshot");
          const target = await contained(this.rootDir, relative, false);
          const stats = await fsp.lstat(target, { bigint: true });
          if (prior.directory) {
            if (!stats.isDirectory() || stats.isSymbolicLink() || prior.hash !== emptyHash) {
              fail("Tracked cache directory is not intact", "invalid_snapshot");
            }
          } else {
            if (!stats.isFile() || stats.isSymbolicLink()) {
              fail("Tracked cache file is not intact", "invalid_snapshot");
            }
            const bytes = await readContainedFile(this.rootDir, relative, stats);
            if (crypto.createHash("sha256").update(bytes).digest("hex") !== prior.hash) {
              fail("Tracked cache bytes differ from the last durable snapshot", "invalid_snapshot");
            }
          }
          if (!Object.hasOwn(scanned, relative)
            || scanned[relative].directory !== Boolean(prior.directory)
            || scanned[relative].hash !== prior.hash) {
            fail("Tracked file is absent from the complete local scan", "invalid_snapshot");
          }
        }
        for (const relative of Object.keys(scanned)) {
          if (!Object.hasOwn(this.snapshot.files, relative)
            || this.snapshot.files[relative].deleted) {
            fail("Untracked local content prevents empty-ledger recovery", "invalid_snapshot");
          }
        }
      } catch {
        fail("Unproven physical state after required eviction ledger loss", "invalid_snapshot");
      }
    };
    await assertAllTrackedBytesPresent();
    const reread = async () => {
      const { entries, head } = await readEvictionLedger(this.rootDir, this.snapshot.evictionLedgerEpoch);
      const stagedNow = staged ? await stagedEvictionGenesis(this.rootDir) : null;
      if (entries.size || (staged ? (head || !stagedNow
        || stagedNow.file !== staged.file || stagedNow.head.epoch !== staged.head.epoch)
        : (!head || head.epoch !== this.snapshot.evictionLedgerEpoch
          || head.sequence !== 0 || head.digest !== EVICTION_LEDGER_ZERO))) {
        fail("Eviction genesis changed during physical proof", "invalid_snapshot");
      }
    };
    await reread();
    await assertAllTrackedBytesPresent();
    await reread();
    this.snapshot.evictionLedgerRequired = false;
    try { await this.persistSnapshot(); }
    catch (error) {
      this.snapshot.evictionLedgerRequired = true;
      throw error;
    }
  }

  async recoverPendingHydrations() {
    const entries = this.snapshot.pendingHydrations;
    if (!Array.isArray(entries) || !entries.length) return;
    const trashDir = path.join(this.rootDir, ".rootark-trash");
    for (const entry of entries) {
      if (entry.tempName && entry.targetPath) {
        const tempPath = path.join(trashDir, entry.tempName);
        const target = await contained(this.rootDir, entry.targetPath, true);
        if (await exists(tempPath) && await exists(target)) {
          const [tempStats, targetStats] = await Promise.all([
            fsp.lstat(tempPath, { bigint: true }),
            fsp.lstat(target, { bigint: true }),
          ]);
          if (sameFileIdentity(tempStats, targetStats)) {
            await fsp.unlink(target);
            await fsp.rm(tempPath, { force: true });
          }
        }
      }
      const stagedPath = path.join(trashDir, entry.stagedName);
      await containedAbsolute(this.rootDir, stagedPath, true);
      if (await exists(stagedPath)) {
        const source = await contained(this.rootDir, entry.path, true);
        if (!(await exists(source))) {
          await this.restoreStagedTrackedFile(entry.path, stagedPath);
        }
      }
    }
    delete this.snapshot.pendingHydrations;
    await this.persistSnapshot();
  }

  async persistSnapshot() {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    markNativeRootMutationAttempt(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    await durableJson(this.snapshotPath, this.snapshot);
    this.snapshotDiskRevision = await fsp.lstat(this.snapshotPath, { bigint: true });
  }

  async keyFor(operation) {
    const captured = captureSignedEnvelope(operation);
    const authorize = ownDataValue(this, "authorize");
    const resolver = ownDataValue(this, "fileKeyResolver");
    const keyEpoch = ownDataValue(this, "keyEpoch");
    const adapter = ownDataValue(this, "adapter");
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    if (typeof authorize !== "function" || typeof resolver !== "function") {
      fail("Historical restore key callbacks are unavailable", "authorization_required");
    }
    if (typeof adapterPush !== "function") fail("Sync adapter is unavailable", "authorization_required");
    const assertKeySnapshot = () => {
      assertCapturedSignedEnvelope(captured);
      if (ownDataValue(this, "authorize") !== authorize || ownDataValue(this, "fileKeyResolver") !== resolver
        || this.adapter !== adapter || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate || ownDataValue(this, "keyEpoch") !== keyEpoch) {
        fail("Historical restore callback identity changed during key resolution",
          "historical_restore_callback_changed");
      }
    };
    if (await nativeReflectApply(authorize, undefined, [captured.operation]) !== true) {
      fail("Sync authorization rejected", "authorization_rejected");
    }
    assertKeySnapshot();
    if (ownDataValue(this, "keyEpoch") !== keyEpoch || (captured.operation.keyEpoch !== keyEpoch && keyEpoch)) {
      fail("Stale sync key epoch", "sync_key_epoch_mismatch");
    }
    const resolved = await nativeReflectApply(resolver, undefined, [captured.operation]);
    assertKeySnapshot();
    if (ownDataValue(this, "keyEpoch") !== keyEpoch || (captured.operation.keyEpoch !== keyEpoch && keyEpoch)) {
      fail("Stale sync key epoch", "sync_key_epoch_mismatch");
    }
    if (!resolved) fail("No authorized file key is available", "key_unavailable");
    return nativeBufferFrom(resolved);
  }

  // Restore by creating a NEW signed CAS update. A historical envelope is
  // untrusted until the existing incoming authority and AEAD checks accept it.
  async restoreHistoricalVersion(objectId, versionId) {
    return this.withMutationLock(() => this._restoreHistoricalVersion(objectId, versionId));
  }

  // An advisory, read-only preflight. It does NOT reserve the current head or
  // grant permission for a later restore; restore rechecks every condition.
  async previewHistoricalRestore(objectId, versionId) {
    // Opening a new engine would create a journal/snapshot. Require an
    // initialized root so preview itself never creates durable state.
    if (!this.opened) fail("Historical preview requires an initialized sync root", "history_preview_unavailable");
    return this.withReadOnlyRoot(() => this._previewHistoricalRestore(objectId, versionId));
  }

  // One advisory answer for a bounded selection. No signed operation, journal
  // entry or local file is written; a later restore still runs per-object CAS.
  async previewHistoricalRestorePlan(requests) {
    const selected = normalizeHistoricalRestorePlan(requests);
    if (!this.opened) fail("Historical preview requires an initialized sync root", "history_preview_unavailable");
    return this.withReadOnlyRoot(() => this._previewHistoricalRestorePlan(selected));
  }

  async _previewHistoricalRestorePlan(selected) {
      const entries = [];
      const destinations = [];
      const rechecks = [];
      for (const { objectId, versionId } of selected) {
        const preview = await this._previewHistoricalRestore(objectId, versionId,
          { rechecks, includeDigests: true });
        // Protect mixed Windows/POSIX restore targets, including case aliases
        // and file-vs-descendant collisions, before presenting a ready plan.
        const destination = preview.path.normalize("NFC").toLowerCase();
        if (destinations.some((prior) => prior === destination
          || prior.startsWith(`${destination}/`) || destination.startsWith(`${prior}/`))) {
          fail("Historical restore plan targets conflicting local paths", "restore_plan_conflict");
        }
        destinations.push(destination);
        entries.push(preview);
      }
      // The first destination and HEAD can change while a later history is
      // fetched. Recheck all observed state after the last item; still advisory.
      for (const recheck of rechecks) await recheck();
      const plan = {
        readOnly: true, ready: true, atomic: false,
        objectCount: entries.length,
        localOverwriteCount: entries.filter((entry) => entry.localAction === "replace-clean-tracked").length,
        requiresFreshRestoreCheck: true, entries,
      };
      if (Buffer.byteLength(protocol.canonicalJson(plan)) > MAX_RESTORE_PLAN_BYTES) {
        fail("Historical restore plan is too large", "invalid_restore_plan");
      }
      return plan;
  }

  async _assertRestorablePlanMember(requested) {
    const actual = await this._previewHistoricalRestore(requested.objectId,
      requested.sourceVersionId, { includeDigests: true });
    if (protocol.canonicalJson(actual) !== protocol.canonicalJson(requested)) {
      fail("Historical restore plan changed before execution", "restore_plan_stale");
    }
    return actual;
  }

  // Explicit execution of a previously reviewed advisory plan. Every first
  // run re-previews ALL entries before writing any state; every subsequent
  // mutation re-previews the selected entry and runs the normal signed CAS
  // restore. The progress file is only a stop/retry journal, never authority.
  async restoreHistoricalPlan(expectedPlan,
    { confirm = false, confirmCleanOverwrite = false, resume = false } = {}) {
    if (confirm !== true || typeof resume !== "boolean") {
      fail("Controlled historical restore requires explicit confirmation", "restore_plan_confirmation_required");
    }
    let detached;
    try {
      const serialized = protocol.canonicalJson(expectedPlan);
      if (Buffer.byteLength(serialized) > MAX_RESTORE_PLAN_BYTES) throw Error();
      detached = JSON.parse(serialized);
    } catch { fail("Invalid controlled restore plan", "invalid_restore_plan"); }
    if (detached?.readOnly !== true || detached.ready !== true
      || detached.atomic !== false || !Array.isArray(detached.entries)
      || detached.objectCount !== detached.entries.length
      || detached.requiresFreshRestoreCheck !== true) {
      fail("Valid signed historical preview plan is required", "invalid_restore_plan");
    }
    const requests = normalizeHistoricalRestorePlan(detached.entries.map((item) =>
      ({ objectId: item?.objectId, versionId: item?.sourceVersionId })));
    if (detached.entries.some((item) => item.localAction === "replace-clean-tracked")
      && confirmCleanOverwrite !== true) {
      fail("Controlled restore requires separate confirmation to replace clean files",
        "restore_plan_overwrite_confirmation_required");
    }
    if (!this.opened) fail("Historical restore requires initialized sync root", "history_preview_unavailable");
    const scope = { rootDir: this.rootDir, deviceId: this.deviceId,
      keyEpoch: this.keyEpoch, compartmentId: this.compartmentId };
    const planDigest = crypto.createHash("sha256")
      .update(protocol.canonicalJson({ scope, plan: detached })).digest("hex");
    const filePath = path.join(this.rootDir, `.rootark-recovery-execution-${planDigest}.json`);
    return this.withMutationLock(async () => {
      let lastPersisted = null;
      const persist = async (state) => {
        await containedAbsolute(this.rootDir, filePath, true);
        const onDisk = await readDurableRestoreProgress(filePath,
          { expectedPlanDigest: planDigest, expectedScope: scope });
        if (lastPersisted === null
          || protocol.canonicalJson(onDisk) !== lastPersisted) {
          fail("Controlled restore progress changed during execution", "restore_plan_unavailable");
        }
        await durableJson(filePath, state);
        lastPersisted = protocol.canonicalJson(state);
      };
      let state;
      if (resume) {
        state = await readDurableRestoreProgress(filePath,
          { expectedPlanDigest: planDigest, expectedScope: scope });
        if (state?.version !== 1 || state.planDigest !== planDigest
          || protocol.canonicalJson(state.scope) !== protocol.canonicalJson(scope)
          || !Array.isArray(state.items) || state.items.length !== requests.length
          || state.items.some((item, index) => item?.objectId !== requests[index].objectId
            || item?.sourceVersionId !== requests[index].versionId
            || !["pending", "blocked", "committed", "indeterminate"].includes(item?.status))) {
          fail("Controlled restore progress does not match this trusted selection", "restore_plan_unavailable");
        }
        lastPersisted = protocol.canonicalJson(state);
        // Only independently verified ALREADY-COMMITTED exact signed heads
        // may resolve an uncertain ACK. Never re-send a pending operation or
        // manufacture a new signature from an interrupted progress record.
        for (const item of state.items.filter((record) => record.status === "indeterminate")) {
          const requested = detached.entries.find((entry) => entry.objectId === item.objectId);
          try {
            const pending = await this.journal.recover();
            if (pending.length > 1 || (pending.length === 1
              && (pending[0].operationId !== item.operationId
                || signedEnvelopeDigest(pending[0]) !== item.envelopeDigest))) {
              fail("Unrelated pending signed operation blocks reconciliation", "restore_plan_indeterminate");
            }
            await this._verifyCommittedRestorePlanItem(item, requested);
            if (pending.length === 1) {
              const captured = captureHistoricalRestoreEnvelope(pending[0], this);
              await this.confirmHistoricalRestorePhysicalAdmission(captured);
              await this.journal.markSeenExact(captured.operationId, captured.digest, captured.digest);
            }
            item.status = "committed";
            delete item.code;
            await persist(state);
          } catch {
            fail("Controlled restore has an unproven signed operation", "restore_plan_indeterminate");
          }
        }
        for (const item of state.items.filter((record) => record.status === "committed")) {
          const requested = detached.entries.find((entry) => entry.objectId === item.objectId);
          await this._verifyCommittedRestorePlanItem(item, requested);
        }
        // An intent whose enqueue was proven never to begin (or whose exact
        // never-dispatched outbox entry was durably discarded) may be retried.
        // Require fresh signed remote absence plus an empty authoritative
        // journal; a bare editable 'blocked' field grants no retry authority.
        for (const item of state.items.filter((record) => record.status !== "committed")) {
          if (item.operationId || item.envelopeDigest || item.versionId) {
            const requested = detached.entries.find((entry) => entry.objectId === item.objectId);
            await this._assertNeverDispatchedRestoreIntent(item, requested);
          }
        }
      } else {
        let current;
        try { current = await fsp.lstat(filePath); }
        catch (error) { if (error.code !== "ENOENT") throw error; }
        if (current) fail("Controlled restore plan already has durable progress", "restore_plan_exists");
        const actual = await this._previewHistoricalRestorePlan(requests);
        if (protocol.canonicalJson(actual) !== protocol.canonicalJson(detached)) {
          fail("Historical restore plan changed before execution", "restore_plan_stale");
        }
        state = { version: 1, planDigest, scope,
          items: requests.map(({ objectId, versionId }) => ({
            objectId, sourceVersionId: versionId, status: "pending",
          })) };
        await containedAbsolute(this.rootDir, filePath, true);
        await createDurableRestoreProgress(filePath, state);
      }
      lastPersisted = protocol.canonicalJson(state);
      const response = () => {
        const items = state.items.map((item, index) => ({
          ...item, path: detached.entries[index].path,
          localAction: detached.entries[index].localAction,
        }));
        const completed = items.filter((item) => item.status === "committed").length;
        return { atomic: false, completed, remaining: items.length - completed,
          partial: completed !== items.length,
          localOverwriteCount: detached.localOverwriteCount,
          planDigest, items };
      };
      const safeErrorCode = (error) => typeof error?.code === "string"
        && /^[a-z0-9_]{1,64}$/.test(error.code)
        ? error.code : "restore_preflight_failed";
      const remaining = state.items.filter((item) => item.status !== "committed");
      // A fully validated selection can go stale while previous items commit.
      // On resume, check ALL remaining entries before starting a new write;
      // committed entries were independently re-verified above.
      for (const item of remaining) {
        try {
          const requested = detached.entries.find((entry) => entry.objectId === item.objectId);
          await this._assertRestorablePlanMember(requested);
        } catch (error) {
          if (resume && state.items.some((item) => item.status === "committed")) {
            item.status = "blocked";
            item.code = safeErrorCode(error);
            await persist(state);
            return response();
          }
          throw error;
        }
      }
      for (const item of remaining) {
        const requested = detached.entries.find((entry) => entry.objectId === item.objectId);
        let intentStored = false;
        let provenNeverDispatched = false;
        try {
          await this._assertRestorablePlanMember(requested);
          // An unrelated writer's pending outbox cannot be safely pushed by
          // this execution. The standard restore itself requires an empty one.
          if ((await this.journal.recover()).length !== 0) {
            fail("Controlled restore requires settled signed outbox", "sync_operation_pending");
          }
          const result = await this._restoreHistoricalVersion(item.objectId, item.sourceVersionId,
            { reviewedPlanEntry: requested, beforeEnqueue: async (intent) => {
              item.status = "indeterminate";
              delete item.neverDispatched;
              Object.assign(item, intent);
              await persist(state);
              intentStored = true;
            }, onProvenUnsent: async (error) => {
              // Invoked only when the final authorization gate never called
              // enqueue OR when discardUnsent fsynced the exact envelope.
              // This callback itself must commit before retry becomes legal.
              item.status = "blocked";
              item.neverDispatched = true;
              item.code = safeErrorCode(error);
              await persist(state);
              provenNeverDispatched = true;
            } });
          if (result?.pushed !== true || result.pending === true) {
            await persist(state);
            return response();
          }
          const committed = await this._verifyCommittedRestorePlanItem(item, requested);
          item.status = "committed";
          item.code = undefined;
          item.operationId = committed.operationId;
          item.versionId = committed.versionId;
          item.envelopeDigest = signedEnvelopeDigest(committed);
          await persist(state);
        } catch (error) {
          if (provenNeverDispatched) {
            // Persisted signed never-dispatched proof is retained for a fresh
            // journal + remote HEAD check on resume; no new PUT in this turn.
            item.status = "blocked";
            item.code = safeErrorCode(error);
          } else if (!intentStored) {
            item.status = "blocked";
            item.code = safeErrorCode(error);
          } else {
            // The operation may already have committed remotely. Retain its
            // signed identity and refuse automatic re-issuance after a crash.
            item.status = "indeterminate";
            item.code = "restore_plan_indeterminate";
          }
          await persist(state);
          return response();
        }
      }
      return response();
    }, { requireExistingState: true });
  }

  async _assertNeverDispatchedRestoreIntent(item, requested) {
    if (item.status !== "blocked" || item.neverDispatched !== true
      || typeof item.operationId !== "string"
      || !/^histrestore-[A-Za-z0-9-]{36}$/.test(item.operationId)
      || typeof item.envelopeDigest !== "string"
      || !/^[a-f0-9]{64}$/.test(item.envelopeDigest)) {
      fail("Unproven historical restore retry", "restore_plan_indeterminate");
    }
    if ((await this.journal.recover()).length || this.journal.hasSeen(item.operationId)
      || this.journal.hasDurableSignedReceipt(item.operationId)
      || this.journal.hasLocalAdmission(item.operationId, item.envelopeDigest)) {
      fail("Signed restore outbox or admission exists", "restore_plan_indeterminate");
    }
    const history = await this.adapter.history(item.objectId);
    const versions = Array.isArray(history?.versions) ? history.versions : [];
    if (!versions.length || versions.length > 256) {
      fail("Untrusted historical retry history", "restore_plan_indeterminate");
    }
    const validated = versions.map((operation) => protocol.validateStoredOperation(operation));
    if (validated.some((operation) => operation.operationId === item.operationId)
      || signedEnvelopeDigest(validated[validated.length - 1]) !== requested.currentEnvelopeDigest) {
      fail("Signed restore may already have been admitted", "restore_plan_indeterminate");
    }
    const head = await this.adapter.list(item.objectId);
    const records = Array.isArray(head) ? head : Array.isArray(head?.objects)
      ? head.objects : head ? [head] : [];
    if (records.length !== 1
      || signedEnvelopeDigest(protocol.validateStoredOperation(records[0]))
        !== requested.currentEnvelopeDigest) {
      fail("Signed restore HEAD is not unchanged", "restore_plan_indeterminate");
    }
    await this.verifyIncomingOperation(records[0], { preObserve: false });
  }

  async _verifyCommittedRestorePlanItem(item, requested) {
    if (typeof item.operationId !== "string" || !/^histrestore-[A-Za-z0-9-]{36}$/.test(item.operationId)
      || typeof item.envelopeDigest !== "string" || !/^[a-f0-9]{64}$/.test(item.envelopeDigest)
      || typeof item.versionId !== "string") {
      fail("Controlled restore lacks signed outcome identity", "restore_plan_indeterminate");
    }
    const remote = await this.adapter.list(item.objectId);
    const records = Array.isArray(remote) ? remote : Array.isArray(remote?.objects)
      ? remote.objects : remote ? [remote] : [];
    if (records.length !== 1) fail("Signed restore HEAD is unavailable", "restore_plan_indeterminate");
    const current = protocol.validateStoredOperation(records[0]);
    if (current.objectId !== item.objectId || current.operation !== "update"
      || current.operationId !== item.operationId
      || current.versionId !== item.versionId
      || current.metadata.path !== requested.path
      || protocol.compareRevisions(current.baseRevision, requested.baseRevision) !== 0
      || signedEnvelopeDigest(current) !== item.envelopeDigest
      || this.journal.durableSignedReceiptDigest(item.operationId) !== item.envelopeDigest) {
      fail("Signed restore HEAD differs from durable progress", "restore_plan_indeterminate");
    }
    await this.verifyIncomingOperation(current, { preObserve: false });
    await this.assertOutgoingAuthorized({ ...current, deviceId: this.deviceId });
    const history = await this.adapter.history(item.objectId);
    if (!Array.isArray(history?.versions)
      || history.versions.length < 1 || history.versions.length > 256) {
      fail("Bounded signed restore history unavailable", "restore_plan_indeterminate");
    }
    const versions = history.versions.map((entry) => protocol.validateStoredOperation(entry));
    if (versions.some((entry) => entry.objectId !== current.objectId
      || entry.compartmentId !== current.compartmentId)
      || signedEnvelopeDigest(versions[versions.length - 1]) !== signedEnvelopeDigest(current)) {
      fail("Signed restore history identity or HEAD changed", "restore_plan_indeterminate");
    }
    for (const entry of versions) await this.verifyIncomingOperation(entry, { preObserve: false });
    const source = versions.filter((entry) => entry.versionId === item.sourceVersionId);
    if (source.length !== 1
      || signedEnvelopeDigest(protocol.validateStoredOperation(source[0]))
        !== requested.sourceEnvelopeDigest) {
      fail("Original signed restore source is missing", "restore_plan_indeterminate");
    }
    const sourceKey = await this.keyFor(source[0]);
    const sourceRaw = protocol.decryptPayload(source[0], sourceKey);
    let sourceBytes = sourceRaw;
    try {
      if (source[0].operation === "move") {
        sourceBytes = protocol.decodeMovePayload(sourceRaw, sourceKey);
        if (sourceBytes === null) fail("Original signed MOVE is unavailable", "restore_plan_indeterminate");
      }
      const key = await this.keyFor(current);
      const plain = protocol.decryptPayload(current, key);
      try {
        if (!crypto.createHash("sha256").update(plain).digest().equals(
          crypto.createHash("sha256").update(sourceBytes).digest())) {
          fail("Restored signed content differs from selected history", "restore_plan_indeterminate");
        }
        const relative = await canonicalRelativePath(this.rootDir, current.metadata.path);
        const local = await readContainedFile(this.rootDir, relative);
        try {
          const snapshot = this.snapshot.files[relative];
          if (!snapshot || snapshot.deleted || snapshot.objectId !== current.objectId
            || snapshot.fileId !== current.fileId || snapshot.versionId !== current.versionId
            || snapshot.hash !== crypto.createHash("sha256").update(plain).digest("hex")) {
            fail("Signed restore snapshot is not durable", "restore_plan_indeterminate");
          }
          if (crypto.createHash("sha256").update(local).digest("hex")
            !== crypto.createHash("sha256").update(plain).digest("hex")) {
            fail("Signed restore local bytes differ from committed contents", "restore_plan_indeterminate");
          }
        } finally { local.fill(0); }
      } finally { plain.fill(0); }
    } finally {
      if (sourceBytes && sourceBytes !== sourceRaw) sourceBytes.fill(0);
      sourceRaw.fill(0);
    }
    return current;
  }

  async _previewHistoricalRestore(objectId, versionId,
    { rechecks = null, includeDigests = false } = {}) {
    if (!this.requireIndependentHistoricalAdmission || !this.requireAuthorization
      || !this.reverifySeenIncoming || !this.requireCurrentOutgoingAuthorization
      || typeof this.verifyIncoming !== "function"
      || typeof this.currentDeviceAuthorization !== "function"
      || typeof this.authorizationFactory !== "function") {
      fail("Independent historical custody and current device grant are required",
        "authorization_required");
    }
    const { historical, current, relative, existing, versions, assertCleanDestination } =
      await this._inspectHistoricalRestore(objectId, versionId, { verifyRetained: true });
    const proposed = { ...current, deviceId: this.deviceId, keyEpoch: this.keyEpoch };
    // This validates the live grant but never signs/enqueues a new envelope.
    await this.assertOutgoingAuthorized(proposed);
    const key = await this.keyFor(historical);
    const decrypted = protocol.decryptPayload(historical, key);
    let bytes = decrypted;
    try {
      if (historical.operation === "move") {
        bytes = protocol.decodeMovePayload(decrypted, key);
        if (bytes === null) fail("Historical MOVE has no recoverable content", "history_version_unavailable");
      }
      // The current head must also have decryptable signed AEAD, including
      // deleted heads. A signature over corrupted ciphertext is insufficient.
      const headKey = await this.keyFor(current);
      const headBytes = protocol.decryptPayload(current, headKey);
      headBytes.fill(0);
      await assertCleanDestination();
      await this.assertOutgoingAuthorized(proposed);
      if (rechecks) rechecks.push(async () => {
        const head = await this.adapter.list(objectId);
        const records = Array.isArray(head) ? head : Array.isArray(head?.objects)
          ? head.objects : head ? [head] : [];
        if (records.length !== 1
          || signedEnvelopeDigest(protocol.validateStoredOperation(records[0]))
            !== signedEnvelopeDigest(current)) {
          fail("Historical restore plan HEAD changed during preview", "history_preview_stale");
        }
        await assertCleanDestination();
        await this.assertOutgoingAuthorized(proposed);
      });
      return {
        readOnly: true, ready: true, objectId, sourceVersionId: versionId,
        currentVersionId: current.versionId, baseRevision: { ...current.revision },
        path: relative, sizeBytes: bytes.length,
        localAction: existing && !existing.deleted ? "replace-clean-tracked" : "create-from-deleted",
        verifiedRetainedVersions: versions.length, requiresFreshRestoreCheck: true,
        ...(includeDigests ? {
          sourceEnvelopeDigest: signedEnvelopeDigest(historical),
          currentEnvelopeDigest: signedEnvelopeDigest(current),
        } : {}),
      };
    } finally {
      if (bytes && bytes !== decrypted) bytes.fill(0);
      decrypted.fill(0);
    }
  }

  async _inspectHistoricalRestore(objectId, versionId, { verifyRetained = false } = {}) {
    if (!this.opened) await this._open();
    const journal = this.journal;
    const journalMethods = captureMethodSet(journal, HISTORICAL_JOURNAL_METHODS);
    const engineMethods = captureMethodSet(this, HISTORICAL_ENGINE_METHODS);
    const adapter = this.adapter;
    const adapterHistory = ownDataValue(adapter, "history");
    const adapterList = ownDataValue(adapter, "list");
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    const assertAdapterSnapshot = () => {
      if (this.adapter !== adapter || ownDataValue(adapter, "history") !== adapterHistory
        || ownDataValue(adapter, "list") !== adapterList || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate) {
        fail("Historical restore adapter identity changed during a callback",
          "historical_restore_callback_changed");
      }
    };
    const assertRestoreRuntime = () => {
      if (this.journal !== journal) {
        fail("Historical restore journal identity changed during a callback",
          "historical_restore_callback_changed");
      }
      assertMethodSet(journal, journalMethods);
      assertMethodSet(this, engineMethods);
      assertAdapterSnapshot();
    };
    const validId = (value) => typeof value === "string" && regexTest(/^[A-Za-z0-9._:-]{1,160}$/, value);
    if (!validId(objectId) || !validId(versionId)) fail("Invalid historical restore identifier", "invalid_restore_id");
    // Read-only preview verification does not mutate state or enqueue an outbox
    // entry, whereas restore execution requires separately provisioned physical
    // witness and CURRENT CAS authority before staging local bytes.
    if (verifyRetained !== true) assertHistoricalRestorePhysicalAuthority(this);
    if (typeof adapterHistory !== "function" || typeof adapterList !== "function"
      || typeof adapterPush !== "function") fail("Sync history is unavailable", "history_unavailable");
    if ((await nativeReflectApply(journalMethods.recover, journal, [])).length) {
      fail("Sync pending writes must be settled before restore", "sync_operation_pending");
    }
    assertRestoreRuntime();
    const historyResult = await nativeReflectApply(adapterHistory, adapter, [objectId]);
    assertRestoreRuntime();
    const historySource = snapshotArrayOfData(ownDataValue(historyResult, "versions"), "invalid_history");
    if (historySource.length < 1 || historySource.length > 256) {
      fail("Invalid historical version list", "invalid_history");
    }
    const versions = new NativeArray(historySource.length);
    for (let index = 0; index < historySource.length; index += 1) {
      versions[index] = protocol.validateStoredOperation(historySource[index]);
    }
    for (let index = 0; index < versions.length; index += 1) {
      if (versions[index].objectId !== objectId) {
        fail("History contains another object", "invalid_history");
      }
    }
    const selected = [];
    for (let index = 0; index < versions.length; index += 1) {
      if (versions[index].versionId === versionId) selected[selected.length] = versions[index];
    }
    if (selected.length !== 1 || selected[0].tombstone) fail("Restorable historical version not found", "history_version_unavailable");
    // A restore appends one signed revision. Server retention guarantees only
    // the newest 31 after append; older source rows may be pruned immediately.
    // With no independent checkpoint/paused-device retention attestation, reject
    // such selections BEFORE signing, mutating local bytes or sending a PUT.
    const sourceIndex = versions.findIndex((record) => record.versionId === versionId);
    const guaranteedAfterAppend = versions.length + 1 - (MAX_SERVER_HISTORY_PER_OBJECT - 1);
    if (versions.length >= MAX_SERVER_HISTORY_PER_OBJECT
      && sourceIndex < guaranteedAfterAppend) {
      fail("Selected signed historical source may be pruned by its restore",
        "history_source_prune_risk");
    }
    const remote = await nativeReflectApply(adapterList, adapter, [objectId]);
    assertRestoreRuntime();
    let records;
    if (nativeArrayIsArray(remote)) records = snapshotArrayOfData(remote, "invalid_history");
    else {
      const remoteObjects = ownDataValue(remote, "objects");
      if (nativeArrayIsArray(remoteObjects)) records = snapshotArrayOfData(remoteObjects, "invalid_history");
      else if (remote && typeof remote === "object") {
        records = new NativeArray(1);
        records[0] = remote;
      } else records = new NativeArray(0);
    }
    if (records.length !== 1) fail("Current sync version unavailable", "history_version_unavailable");
    const currentCandidate = protocol.validateStoredOperation(records[0]);
    const historicalCandidate = selected[0];
    // File identifiers can rotate between signed versions. The objectId and
    // compartment remain the security identity, including across MOVE.
    if (currentCandidate.objectId !== objectId
      || currentCandidate.compartmentId !== historicalCandidate.compartmentId
      || signedEnvelopeDigest(versions[versions.length - 1]) !== signedEnvelopeDigest(currentCandidate)) {
      fail("Current signed version does not match history", "invalid_history");
    }
    // The selected historical source and current head cross verifier and key
    // resolver callbacks. Detach both signed envelopes before the first await.
    const currentCapture = captureSignedEnvelope(currentCandidate);
    const historicalCapture = captureSignedEnvelope(historicalCandidate);
    const current = currentCapture.operation;
    const historical = historicalCapture.operation;
    if (verifyRetained) {
      // Validate every retained signature for a read-only preview. Each
      // envelope must be detached before the first callback can run.
      const retainedCaptures = new NativeArray(versions.length);
      for (let index = 0; index < versions.length; index += 1) {
        const record = versions[index];
        if (record.objectId !== objectId
          || record.compartmentId !== historical.compartmentId) {
          fail("Retained history mixes file or compartment identities", "invalid_history");
        }
        retainedCaptures[index] = captureSignedEnvelope(record);
      }
      for (let index = 0; index < retainedCaptures.length; index += 1) {
        const capture = retainedCaptures[index];
        await nativeReflectApply(engineMethods.verifyIncomingOperation, this,
          [capture.operation, { preObserve: false }]);
        assertRestoreRuntime();
        assertCapturedSignedEnvelope(capture);
      }
    } else {
      await nativeReflectApply(engineMethods.verifyIncomingOperation, this,
        [historical, { preObserve: false }]);
      assertRestoreRuntime();
      assertCapturedSignedEnvelope(historicalCapture);
      await nativeReflectApply(engineMethods.verifyIncomingOperation, this,
        [current, { preObserve: false }]);
      assertRestoreRuntime();
      assertCapturedSignedEnvelope(currentCapture);
    }
    if (historical.metadata.contentType === "inode/directory"
      || (!current.tombstone && current.metadata.contentType === "inode/directory")) {
      fail("Directory restoration is not supported", "history_version_unavailable");
    }
    const relative = await canonicalRelativePath(this.rootDir, current.metadata.path);
    if (!this.isSelected(relative)) fail("Historical restore path is excluded", "path_not_selected");
    const existing = this.snapshot.files[relative];
    if (existing && !existing.deleted && (existing.objectId !== objectId || existing.fileId !== current.fileId)) {
      fail("Historical restore would overwrite a different local object", "restore_local_conflict");
    }
    const assertNoStaleLocalIdentity = () => {
      // A remote MOVE may be signed and current while our local snapshot still
      // tracks the same file at its old path. Restoring directly to the new
      // path would duplicate that identity instead of reconciling the MOVE.
      // fileId is not immutable across signed updates, so an old tracked
      // revision can retain the same objectId with a DIFFERENT fileId.
      const trackedEntries = nativeObjectEntries(this.snapshot.files);
      for (let index = 0; index < trackedEntries.length; index += 1) {
        const trackedPath = trackedEntries[index][0];
        const prior = trackedEntries[index][1];
        if (trackedPath !== relative && prior && !prior.deleted && prior.objectId === objectId) {
          fail("Historical restore requires local MOVE reconciliation", "restore_local_conflict");
        }
      }
    };
    assertNoStaleLocalIdentity();
    const destination = await contained(this.rootDir, relative, true);
    const assertCleanDestination = async () => {
      const present = await exists(destination);
      if (present && (!existing || existing.deleted)) {
        fail("Historical restore would overwrite an untracked local file", "restore_local_conflict");
      }
      if (existing && !existing.deleted) {
        // A tracked identity is not permission to overwrite unsent local edits
        // (including local deletion). Require the exact last-synchronized bytes.
        if (!present || existing.directory || !regexTest(/^[a-f0-9]{64}$/, existing.hash || "")) {
          fail("Historical restore requires a clean local file", "restore_local_conflict");
        }
        const actual = await readContainedFile(this.rootDir, relative);
        if (sha256Hex(actual) !== existing.hash) {
          fail("Historical restore would overwrite unsent local edits", "restore_local_conflict");
        }
      }
    };
    await assertCleanDestination();
    // A stale old-version restore temp (or an ordinary same-shaped local
    // name) must be detected BEFORE a new signed outbox is fsynced. Otherwise
    // the later post-enqueue guard turns an otherwise clean restore into a
    // permanently indeterminate pending operation with no dispatch.
    await this.assertNoHistoricalRestoreLegacyTempResidue(relative);
    assertRestoreRuntime();
    assertCapturedSignedEnvelope(currentCapture);
    assertCapturedSignedEnvelope(historicalCapture);
    return { historical, current, relative, existing, versions,
      assertCleanDestination, assertNoStaleLocalIdentity,
      currentCapture, historicalCapture, assertRestoreRuntime,
      journal, journalMethods, engineMethods };
  }

  async _restoreHistoricalVersion(objectId, versionId,
    { reviewedPlanEntry = null, beforeEnqueue = null, onProvenUnsent = null } = {}) {
    const { historical, current, relative, existing,
      assertCleanDestination, assertNoStaleLocalIdentity,
      currentCapture, historicalCapture, assertRestoreRuntime,
      journal, journalMethods, engineMethods } =
      await this._inspectHistoricalRestore(objectId, versionId);
    // The execution coordinator signed its reviewed CAS base before this
    // second asynchronous inspection; reject any unreviewed head.
    if (reviewedPlanEntry !== null) {
      if (reviewedPlanEntry.objectId !== objectId
        || reviewedPlanEntry.sourceVersionId !== versionId
        || reviewedPlanEntry.currentVersionId !== current.versionId
        || typeof reviewedPlanEntry.currentEnvelopeDigest !== "string"
        || !regexTest(/^[a-f0-9]{64}$/, reviewedPlanEntry.currentEnvelopeDigest)
        || reviewedPlanEntry.currentEnvelopeDigest !== signedEnvelopeDigest(current)
        || typeof reviewedPlanEntry.sourceEnvelopeDigest !== "string"
        || !regexTest(/^[a-f0-9]{64}$/, reviewedPlanEntry.sourceEnvelopeDigest)
        || reviewedPlanEntry.sourceEnvelopeDigest !== signedEnvelopeDigest(historical)
        || protocol.compareRevisions(current.revision, reviewedPlanEntry.baseRevision) !== 0) {
        fail("Signed restore HEAD differs from reviewed plan", "restore_plan_stale");
      }
    }
    assertRestoreRuntime();
    assertCapturedSignedEnvelope(historicalCapture);
    assertCapturedSignedEnvelope(currentCapture);
    const key = await nativeReflectApply(engineMethods.keyFor, this, [historical]);
    assertRestoreRuntime();
    assertCapturedSignedEnvelope(historicalCapture);
    const decrypted = protocol.decryptPayload(historical, key);
    const plaintext = historical.operation === "move"
      ? protocol.decodeMovePayload(decrypted, key) : decrypted;
    if (plaintext === null) fail("Historical MOVE has no recoverable content", "history_version_unavailable");
    let restored;
    try {
      const { sourcePath: _oldMoveSource, ...historicalMetadata } = historical.metadata;
      const currentKeyCapture = captureSignedEnvelope({ ...current, keyEpoch: this.keyEpoch });
      const currentKey = await nativeReflectApply(engineMethods.keyFor, this, [currentKeyCapture.operation]);
      assertRestoreRuntime();
      assertCapturedSignedEnvelope(currentCapture);
      assertCapturedSignedEnvelope(historicalCapture);
      assertCapturedSignedEnvelope(currentKeyCapture);
      restored = await nativeReflectApply(engineMethods.buildOperation, this, [{ operation: "update", objectId, fileId: current.fileId,
        operationId: `histrestore-${nativeRandomUUID()}`,
        baseRevision: current.revision, revision: protocol.nextRevision(current.revision, this.deviceId),
        metadata: { ...historicalMetadata, path: relative, name: path.basename(relative), size: plaintext.length },
        plaintext, fileKey: currentKey }]);
      assertRestoreRuntime();
      assertCapturedSignedEnvelope(currentCapture);
      assertCapturedSignedEnvelope(historicalCapture);
    } finally { zeroBuffer(plaintext); }
    // Signing may await an external key provider. Recheck after that boundary,
    // before the signed outbox can cause a later remote write.
    await assertCleanDestination();
    assertNoStaleLocalIdentity();
    // An execution coordinator persists an exact signed intent BEFORE the
    // outbox fsync. A crash afterwards must never create a second signature.
    if (beforeEnqueue) {
      await beforeEnqueue({
        operationId: restored.operationId, versionId: restored.versionId,
        envelopeDigest: signedEnvelopeDigest(restored),
      });
      assertRestoreRuntime();
      assertCapturedSignedEnvelope(historicalCapture);
      assertCapturedSignedEnvelope(currentCapture);
    }
    // The outbox is durable BEFORE local materialization. Failure to send is
    // recoverable by the existing signed journal; no old operation is replayed.
    let enqueueStarted = false;
    try {
      await nativeReflectApply(engineMethods.assertOutgoingAuthorized, this, [restored, () => {
        assertRestoreRuntime();
        enqueueStarted = true;
        return nativeReflectApply(journalMethods.enqueue, journal, [restored]);
      }]);
      assertRestoreRuntime();
    } catch (error) {
      // A final authorization denial BEFORE the callback is a proven
      // never-enqueued envelope. If enqueue even started, its fsync outcome
      // may be ambiguous: preserve the indeterminate recovery gate instead.
      if (!enqueueStarted && onProvenUnsent) await onProvenUnsent(error);
      throw error;
    }
    try {
      // Fail before moving existing user bytes if an older attempt left
      // unverified plaintext at the restore destination or in private trash.
      await this.assertNoHistoricalRestoreTempResidue(restored);
      assertRestoreRuntime();
      await nativeReflectApply(engineMethods._apply, this,
        [restored, null, null, null, existing && !existing.deleted ? existing.hash : null]);
      assertRestoreRuntime();
    } catch (error) {
      if (ownDataValue(error, "code") === "restore_local_conflict") {
        // discardUnsent guarantees this exact signed envelope has never been
        // admitted or dispatched; report recoverable status only AFTER its
        // durable removal. Any failure to discard stays indeterminate.
        assertRestoreRuntime();
        await nativeReflectApply(journalMethods.discardUnsent, journal, [restored]);
        if (onProvenUnsent) await onProvenUnsent(error);
      }
      throw error;
    }
    // The already-fsynced physical materialization and snapshot precede a
    // separate exact-envelope durable journal observation. A later user edit
    // is NOT proof that this earlier signed restore was never materialized.
    await nativeReflectApply(journalMethods.recordRestoreMaterialization, journal, [restored]);
    assertRestoreRuntime();
    const summary = { pushed: 0, pulled: 0, applied: 0, conflicts: [], offline: false };
    await nativeReflectApply(engineMethods._pushPending, this, [summary]);
    assertRestoreRuntime();
    if (summary.offline) return { restored: true, pushed: false, pending: true,
      objectId, sourceVersionId: versionId, versionId: restored.versionId };
    // _pushPending has authenticated the physical CURRENT and committed our
    // local journal/snapshot. A server-controlled LIST cannot add evidence;
    // rejecting or accepting an ACK on LIST would reintroduce the same bug.
    return { restored: true, pushed: true, objectId, sourceVersionId: versionId,
      versionId: restored.versionId, operationId: restored.operationId };
  }

  async verifyIncomingOperation(operation, { preObserve = true } = {}) {
    const captured = captureSignedEnvelope(operation);
    operation = captured.operation;
    const digest = captured.digest;
    const journal = ownDataValue(this, "journal");
    const journalRecover = captureDataMethod(journal, "recover");
    const journalAssertCompatibleAdmission = captureDataMethod(journal, "assertCompatibleAdmission");
    const journalHasLocalAdmission = captureDataMethod(journal, "hasLocalAdmission");
    const journalObserveAdmission = captureDataMethod(journal, "observeAdmission");
    const adapter = ownDataValue(this, "adapter");
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    const authorize = ownDataValue(this, "authorize");
    const verifyIncoming = ownDataValue(this, "verifyIncoming");
    const requireAuthorization = ownDataValue(this, "requireAuthorization") === true;
    const keyEpoch = ownDataValue(this, "keyEpoch");
    const deviceId = ownDataValue(this, "deviceId");
    const compartmentId = ownDataValue(this, "compartmentId");
    const assertAdmissionSnapshot = () => {
      assertCapturedSignedEnvelope(captured);
      if (ownDataValue(this, "journal") !== journal
        || captureDataMethod(journal, "recover") !== journalRecover
        || captureDataMethod(journal, "assertCompatibleAdmission") !== journalAssertCompatibleAdmission
        || captureDataMethod(journal, "hasLocalAdmission") !== journalHasLocalAdmission
        || captureDataMethod(journal, "observeAdmission") !== journalObserveAdmission
        || this.adapter !== adapter || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate
        || ownDataValue(this, "authorize") !== authorize || ownDataValue(this, "verifyIncoming") !== verifyIncoming
        || ownDataValue(this, "requireAuthorization") !== requireAuthorization
        || ownDataValue(this, "keyEpoch") !== keyEpoch || ownDataValue(this, "deviceId") !== deviceId
        || ownDataValue(this, "compartmentId") !== compartmentId) {
        fail("Remote sync admission configuration changed during verification", "remote_authorization_rejected");
      }
    };
    // Strict mode is local policy, never a request-controlled proof opt-in.
    // Historical expiry is allowed only for a structurally bound SIGNED
    // record; the trusted verifier below must still check key and revocation.
    if (requireAuthorization) {
      if (!operation || !nativeObjectHasOwn(operation, "authorization")) {
        fail("Remote sync device authorization is required", "remote_authorization_rejected");
      }
      try { protocol.validateStoredOperation(operation); }
      catch { fail("Remote sync device authorization is invalid", "remote_authorization_rejected"); }
    }
    // A valid signer can sign two different envelopes using one operation ID.
    // Reject a conflicting identity BEFORE mutating the filesystem or snapshot.
    if (typeof journalAssertCompatibleAdmission !== "function") {
      fail("Sync admission journal is unavailable", "remote_authorization_rejected");
    }
    nativeReflectApply(journalAssertCompatibleAdmission, journal, [operation.operationId, digest]);
    // A remote LIST/materialization can race with an unsent signed local
    // operation. `markSeen` removes pending by ID: require the FULL exact
    // signed envelope match so an incoming same-ID variant cannot erase it.
    if (typeof journalRecover !== "function") fail("Sync admission journal is unavailable", "remote_authorization_rejected");
    const queuedOperations = await nativeReflectApply(journalRecover, journal, []);
    assertAdmissionSnapshot();
    for (let index = 0; index < queuedOperations.length; index += 1) {
      const queued = queuedOperations[index];
      if (queued.operationId !== operation.operationId) continue;
      let queuedDigest;
      try {
        queuedDigest = signedEnvelopeDigest(protocol.validateStoredOperation(queued));
      } catch {
        fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
      }
      if (queuedDigest !== digest) {
        fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
      }
    }
    if (!verifyIncoming) {
      if (requireAuthorization) fail("Remote sync authorization verifier is required", "remote_authorization_rejected");
      return null;
    }
    // Capture freshness before asynchronous verification and I/O. Successful
    // authentication can cross the expiry deadline before the journal fsync.
    const candidate = this.localAdmissionDigestIfFresh(operation);
    if (typeof journalHasLocalAdmission !== "function" || typeof authorize !== "function") {
      fail("Remote sync authorization callbacks are required", "remote_authorization_rejected");
    }
    const locallyAdmitted = nativeReflectApply(journalHasLocalAdmission, journal, [operation.operationId, digest]);
    if (await nativeReflectApply(verifyIncoming, undefined, [operation, { locallyAdmitted }]) !== true) {
      fail("Remote sync authorization rejected", "remote_authorization_rejected");
    }
    assertAdmissionSnapshot();
    // A well-signed remote envelope must not consume finite durable journal
    // capacity if this client does not authorize its operation at all.
    if (await nativeReflectApply(authorize, undefined, [operation]) !== true) {
      fail("Sync authorization rejected", "authorization_rejected");
    }
    assertAdmissionSnapshot();
    nativeReflectApply(journalAssertCompatibleAdmission, journal, [operation.operationId, digest]);
    if (candidate && preObserve) {
      if (typeof journalObserveAdmission !== "function") fail("Sync admission journal is unavailable", "remote_authorization_rejected");
      await withNativeDurableMutationIntent(this, () =>
        nativeReflectApply(journalObserveAdmission, journal, [operation.operationId, candidate]));
      assertAdmissionSnapshot();
    }
    // The exact historical digest already pinned locally can complete its
    // observed->admitted transition after a crash, even after expiry. Never
    // derive this from operation-ID-only legacy `seen` entries.
    return candidate || (locallyAdmitted ? digest : null);
  }
  localAdmissionDigestIfFresh(operation) {
    return this.requireAuthorization && this.verifyIncoming && operation.authorization
        && nativeNumberIsSafeInteger(operation.authorization.expiresAt)
        && operation.authorization.expiresAt > this.clock()
      ? signedEnvelopeDigest(operation) : null;
  }

  isInScope(relativePath) {
    if (this.selectedPaths === null) return true;
    for (let index = 0; index < this.selectedPaths.length; index += 1) {
      if (pathWithin(relativePath, this.selectedPaths[index])) return true;
    }
    return false;
  }

  isExcluded(relativePath) {
    // Exclusion is a DENY policy, so apply the portable Windows case-fold
    // comparison on POSIX too. Otherwise an excluded "private" silently
    // permits "PRIVATE/secret.txt" to be uploaded or hydrated on Linux.
    // Keep selectedPaths and object-identity comparisons platform-specific:
    // those positive decisions must not gain access through a case alias.
    const portablePath = stringToLowerCase(relativePath);
    for (let index = 0; index < this.excludedPaths.length; index += 1) {
      const portableExcluded = stringToLowerCase(this.excludedPaths[index]);
      if (portablePath === portableExcluded || stringStartsWith(portablePath, `${portableExcluded}/`)) return true;
    }
    return false;
  }

  isSelected(relativePath) {
    return this.isInScope(relativePath) && !this.isExcluded(relativePath);
  }

  needsTraversal(relativePath) {
    if (this.isExcluded(relativePath)) return false;
    if (this.selectedPaths === null || this.isSelected(relativePath)) return true;
    for (let index = 0; index < this.selectedPaths.length; index += 1) {
      if (pathWithin(this.selectedPaths[index], relativePath)) return true;
    }
    return false;
  }

  operationIsSelected(operation) {
    const pathName = operation.metadata?.path;
    const sourcePath = operation.metadata?.sourcePath;
    if (typeof pathName !== "string" && typeof sourcePath !== "string") return false;
    return (typeof pathName !== "string" || this.isSelected(pathName))
      && (typeof sourcePath !== "string" || this.isSelected(sourcePath));
  }

  operationDestinationIsSelected(operation) {
    return typeof operation.metadata?.path === "string" && this.isSelected(operation.metadata.path);
  }

  async browseRemoteInventory({ limit = 64, cursor = null } = {}) {
    if (typeof this.adapter.listInventory !== "function") {
      fail("Metadata inventory is not supported by this sync adapter", "inventory_unavailable");
    }
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 64
      || (cursor !== null && (typeof cursor !== "string" || !cursor
        || cursor.length > 1024 || !/^[A-Za-z0-9_-]+$/.test(cursor)))) {
      fail("Invalid metadata inventory request", "invalid_inventory");
    }
    // Browsing is read-only and advisory. No remote-only pins, journal entries
    // or local files may be created from metadata without fetching and
    // independently verifying the complete signed envelope.
    const page = detachedAdvisoryData(await this.adapter.listInventory({ limit, cursor }));
    if (!page || typeof page !== "object" || Array.isArray(page)
      || Object.keys(page).sort().join(",") !== "nextCursor,objects,protocolVersion,view"
      || page.protocolVersion !== 2 || page.view !== "metadata"
      || !Array.isArray(page.objects) || page.objects.length > limit
      || (page.objects.length === 0 && page.nextCursor !== null)
      || (page.nextCursor !== null && (typeof page.nextCursor !== "string"
        || !page.nextCursor || page.nextCursor.length > 1024
        || !/^[A-Za-z0-9_-]+$/.test(page.nextCursor)))) {
      fail("Invalid metadata inventory page", "invalid_inventory");
    }
    let objects;
    try {
      // Custom adapters must not make browser/picker output a full ciphertext
      // envelope or extra metadata. Reuse the canonical adapter's exact
      // inventory schema, not the untrusted source object's spread shape.
      objects = page.objects.map((entry) => {
        requireAdvisoryInventoryFieldTypes(entry);
        return assertInventoryEntry(entry);
      });
    } catch {
      fail("Invalid metadata inventory entry", "invalid_inventory");
    }
    return {
      protocolVersion: 2, view: "metadata", nextCursor: page.nextCursor, advisory: true,
      objects: objects.map((record) => ({
        ...record, selectedOnDevice: this.operationDestinationIsSelected(record),
      })),
    };
  }

  async scanOnDemandInventory(requestedPath = null) {
    let cursor = null;
    let available = 0;
    let matching = null;
    let cachedTombstoneMatch = null;
    const tombstones = [];
    const tracked = new Map();
    for (const [relativePath, entry] of Object.entries(this.snapshot.files)) {
      if (entry && !entry.deleted && !entry.directory && this.isSelected(relativePath)) {
        const existing = tracked.get(entry.objectId) || [];
        existing.push(relativePath);
        tracked.set(entry.objectId, existing);
      }
    }
    const seenCursors = new Set();
    for (let pageNumber = 0; pageNumber < 1024; pageNumber += 1) {
      const page = await this.browseRemoteInventory({ limit: 64, cursor });
      if (page.objects.length > 64 || (page.objects.length === 0 && page.nextCursor !== null)) {
        fail("Invalid metadata inventory page", "invalid_inventory");
      }
      for (const entry of page.objects) {
        const remotePath = protocol.safeRelativePath(entry.metadata?.path, "path");
        const tombstone = Boolean(entry.tombstone || entry.operation === "delete");
        const localPaths = tracked.get(entry.objectId) || [];
        const cachedTombstone = tombstone && localPaths.length > 0;
        if (!this.isSelected(remotePath) && !cachedTombstone) continue;
        if (!tombstone && entry.metadata?.contentType !== "inode/directory") available += 1;
        if (cachedTombstone) tombstones.push(entry);
        const requestedLive = requestedPath !== null && !tombstone
          && pathsEqual(remotePath, requestedPath);
        const requestedCachedTombstone = requestedPath !== null && cachedTombstone
          && localPaths.some((relativePath) => pathsEqual(relativePath, requestedPath));
        if (requestedLive) {
          if (matching) fail("More than one remote object matches this path", "remote_object_ambiguous");
          matching = entry;
        } else if (requestedCachedTombstone) {
          if (cachedTombstoneMatch) fail("More than one cached tombstone matches this path", "remote_object_ambiguous");
          cachedTombstoneMatch = entry;
        }
      }
      if (page.nextCursor === null) return { available, matching: matching || cachedTombstoneMatch, tombstones };
      if (typeof page.nextCursor !== "string" || !page.nextCursor
        || seenCursors.has(page.nextCursor)) fail("Repeated or invalid metadata cursor", "invalid_inventory");
      seenCursors.add(page.nextCursor);
      cursor = page.nextCursor;
    }
    fail("Metadata inventory exceeds the supported page bound", "invalid_inventory");
  }

  rememberRemoteOnly(operation, reason, options = {}) {
    const pathName = operation.metadata?.path;
    if (!pathName) return;
    const prior = this.snapshot.remoteOnly[operation.objectId] || {};
    this.snapshot.remoteOnly[operation.objectId] = {
      objectId: operation.objectId,
      fileId: operation.fileId,
      versionId: operation.versionId,
      revision: operation.revision,
      path: pathName,
      ...(operation.metadata.sourcePath ? { sourcePath: operation.metadata.sourcePath } : {}),
      directory: operation.metadata.contentType === "inode/directory" || options.directory === true || prior.directory === true,
      deleted: Boolean(operation.tombstone || operation.operation === "delete"),
      reason: prior.reason === "evicted" ? "evicted" : reason,
      ...(prior.hash ? { hash: prior.hash } : {}),
    };
  }

  preflightOutOfScopeMove(operation) {
    const tombstone = Boolean(operation.tombstone || operation.operation === "delete");
    const directoryMove = operation.operation === "update" && operation.metadata?.contentType === "inode/directory";
    if ((operation.operation !== "move" && !directoryMove && !tombstone)
      || typeof operation.metadata?.path !== "string" || this.isSelected(operation.metadata.path)) return null;
    if (!tombstone && !directoryMove && !operation.metadata?.sourcePath) return null;

    let sourcePath;
    if (tombstone) {
      sourcePath = activeIdentityPath(this.snapshot.files, operation, operation.metadata.path)
        || activeFileIdentityPath(this.snapshot.files, operation, operation.metadata.path);
    } else if (directoryMove) {
      sourcePath = activeIdentityPath(this.snapshot.files, operation, operation.metadata.path);
    } else {
      sourcePath = activeFileIdentityPath(this.snapshot.files, operation, operation.metadata.path)
        || (this.snapshot.files[operation.metadata.sourcePath]?.objectId === operation.objectId
        && this.snapshot.files[operation.metadata.sourcePath]?.fileId === operation.fileId
        && !this.snapshot.files[operation.metadata.sourcePath]?.deleted
        && !this.snapshot.files[operation.metadata.sourcePath]?.directory
        ? operation.metadata.sourcePath : null);
    }
    if (!sourcePath || !this.isSelected(sourcePath)) return null;

    const prior = this.snapshot.files[sourcePath];
    const directoryRecord = directoryMove || (tombstone && Boolean(prior?.directory));
    if (!prior || prior.deleted || Boolean(prior.directory) !== directoryRecord
      || prior.objectId !== operation.objectId || prior.fileId !== operation.fileId) return null;

    // The destination is outside the selected scope but a tracked origin is
    // inside it. Reconciliation can stage/rename/unlink that local origin via
    // paths without passing through _apply(). Deny BEFORE remote verification
    // side effects or any local reads, for direct and pull callers alike.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this)) denyUntrustedNativeEviction();

    // Reconciliation can stage/rename the origin and then discard its tracked
    // snapshot entry. A signed MOVE/DELETE outside selectedPaths must never
    // sidestep the local pin policy merely because _apply() is not called.
    // Fold case on every OS so a POSIX path remains safe after Windows replay.
    const originKey = sourcePath.toLowerCase();
    if (Object.values(this.snapshot.pinnedFiles || {}).some((pin) => {
      const pinnedPath = pin.path.toLowerCase();
      return pinnedPath === originKey || pinnedPath.startsWith(`${originKey}/`);
    })) {
      fail("Pinned local origin cannot be reconciled outside selected paths", "file_pinned");
    }

    return { sourcePath, prior, tombstone, directoryRecord };
  }

  async reconcileOutOfScopeMove(operation, summary, options = {}) {
    denyIndeterminateInbound(this);
    // The module-captured negative FOD origin fence is purely a snapshot
    // calculation; it must run BEFORE the lock-context rejection so even
    // direct callers receive the original native-custody denial rather
    // than ever attempting a pathname-based cache stage or mode write.
    if (this.requireNativeRootRecovery) preflightOutOfScopeMoveBuiltIn.call(this, operation);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    // The same side-effect-free check runs BEFORE signature pre-observation.
    // Keep it here too for direct callers and changes during verification.
    const source = preflightOutOfScopeMoveBuiltIn.call(this, operation);
    // No pull/reconciliation entry point may separately advance a member of
    // a locally durable signed DELETE+MOVE remote transaction. A partial LIST
    // or out-of-scope sweep is not a two-envelope atomic admission receipt.
    if (nativeObjectKeys(this.journal.atomicSignedGroups?.() || {}).length) {
      fail("Cannot reconcile remote changes while an atomic WebDAV batch is pending",
        "sync_atomic_batch_indeterminate");
    }
    if (!source) return false;
    const { sourcePath, prior, tombstone, directoryRecord } = source;

    // This path bypasses _apply and can move an offline pinned source into
    // trash. Refuse before signed pre-observation or snapshot/journal changes.
    const sourceKey = sourcePath.toLowerCase();
    if (Object.values(this.snapshot.pinnedFiles || {}).some((pin) => {
      const pinnedPath = pin.path.toLowerCase();
      return pinnedPath === sourceKey || pinnedPath.startsWith(`${sourceKey}/`);
    })) fail("Pinned local origin cannot be reconciled outside selected paths", "file_pinned");

    return { sourcePath, prior, tombstone, directoryRecord };
  }

  async reconcileOutOfScopeMove(operation, summary, options = {}) {
    const source = this.preflightOutOfScopeMove(operation);
    // A signed DELETE+MOVE remote transaction cannot be separately admitted.
    if (nativeObjectKeys(this.journal.atomicSignedGroups?.() || {}).length) {
      fail("Cannot reconcile remote changes while an atomic WebDAV batch is pending",
        "sync_atomic_batch_indeterminate");
    }
    if (!source) return false;
    const { sourcePath, prior, tombstone, directoryRecord } = source;
    const recoveredPending = await this.journal.recover();
    const pending = [];
    for (let index = 0; index < recoveredPending.length; index += 1) {
      const item = recoveredPending[index];
      if (item.protocolVersion && item.objectId === operation.objectId) {
        nativeReflectApply(nativeArrayPush, pending, [item]);
      }
    }
    const target = await contained(this.rootDir, sourcePath, true);
    const sourceExists = await exists(target);
    let changedLocally = false;
    if (sourceExists) {
      const stats = await fsp.lstat(target, { bigint: true });
      if (stats.isSymbolicLink() || (directoryRecord ? !stats.isDirectory() : !stats.isFile())) {
        fail("Tracked sync source has an unexpected type", "unsafe_path");
      }
      if (directoryRecord) {
        const currentFiles = await this.scanFiles();
        const snapshotEntries = nativeObjectEntries(this.snapshot.files);
        const trackedEntries = [];
        const trackedKeys = [];
        for (let index = 0; index < snapshotEntries.length; index += 1) {
          const relativePath = snapshotEntries[index][0];
          const item = snapshotEntries[index][1];
          if (!item.deleted && pathWithin(relativePath, sourcePath)) {
            nativeReflectApply(nativeArrayPush, trackedEntries, [[relativePath, item]]);
            nativeReflectApply(nativeArrayPush, trackedKeys, [pathKey(relativePath)]);
          }
        }
        for (let index = 0; index < trackedEntries.length; index += 1) {
          const relativePath = trackedEntries[index][0];
          const item = trackedEntries[index][1];
          const currentPath = canonicalMapPath(relativePath, currentFiles);
          const current = currentFiles[currentPath];
          if (!current || current.hash !== item.hash || Boolean(current.directory) !== Boolean(item.directory)) changedLocally = true;
        }
        const currentKeys = nativeObjectKeys(currentFiles);
        for (let index = 0; index < currentKeys.length; index += 1) {
          const relativePath = currentKeys[index];
          if (pathWithin(relativePath, sourcePath)
            && !nativeReflectApply(nativeArrayIncludes, trackedKeys, [pathKey(relativePath)])) {
            changedLocally = true;
            break;
          }
        }
      } else {
        const bytes = await readContainedFile(this.rootDir, sourcePath, stats);
        changedLocally = sha256Hex(bytes) !== prior.hash;
      }
    }

    const hasLocalConflict = changedLocally || pending.length > 0;
    if (hasLocalConflict) {
      for (const item of pending) {
        if (item.protocolVersion && !nativeReflectApply(nativeArrayIncludes,
          options.preservedOperationIds || [], [item.operationId])) await this.recoverConflict(item, summary);
      }
      if (sourceExists && !directoryRecord) {
        const conflictRoot = path.join(this.rootDir, ".rootark-conflicts");
        await fsp.mkdir(conflictRoot, { recursive: true });
        await containedAbsolute(this.rootDir, conflictRoot, false);
      const operationKey = stringSlice(sha256Hex(operation.operationId), 0, 16);
        const conflictPath = path.join(conflictRoot, `${operationKey}-${nativeRandomUUID()}.local.conflict`);
        await containedAbsolute(this.rootDir, conflictPath, true);
        await fsp.rename(target, conflictPath);
      }
      if (!directoryRecord && !nativeReflectApply(nativeArrayIncludes,
        options.preservedOperationIds || [], [operation.operationId])) await this.recoverConflict(operation, summary);
      summary.conflicts ||= [];
      let conflictAlreadyPresent = false;
      for (let index = 0; index < summary.conflicts.length; index += 1) {
        if (summary.conflicts[index].operationId === operation.operationId) {
          conflictAlreadyPresent = true;
          break;
        }
      }
      if (!options.conflictAlreadyRecorded && !conflictAlreadyPresent) {
        nativeReflectApply(nativeArrayPush, summary.conflicts, [{ operationId: operation.operationId,
          policy: "preserve-local-and-remote", reason: tombstone
            ? "remote-delete-outside-selected-scope" : "remote-move-outside-selected-scope" }]);
      }
    } else if (sourceExists) {
      if (!directoryRecord) {
        await this.stageExisting(target);
      } else if ((await fsp.readdir(target)).length === 0) {
        let hasActiveDescendant = false;
        const snapshotEntries = nativeObjectEntries(this.snapshot.files);
        for (let index = 0; index < snapshotEntries.length; index += 1) {
          const relativePath = snapshotEntries[index][0];
          const item = snapshotEntries[index][1];
          if (relativePath !== sourcePath && !item.deleted && pathWithin(relativePath, sourcePath)) {
            hasActiveDescendant = true;
            break;
          }
        }
        if (!hasActiveDescendant) await this.stageExisting(target);
      }
    }

    for (const relativePath of nativeObjectKeys(this.snapshot.files)) {
      if (pathsEqual(relativePath, sourcePath)) delete this.snapshot.files[relativePath];
    }
    this.rememberRemoteOnly(operation, "excluded", { directory: directoryRecord });
    for (const item of pending) {
      await withNativeDurableMutationIntent(this, () => this.journal.markSeen(item.operationId));
    }
    await this.pruneEmptyUntrackedParents(path.dirname(target));
    await this.persistSnapshot();
    return true;
  }

  async buildOperation(input) {
    denyIndeterminateInbound(this);
    const keyEpoch = ownDataValue(this, "keyEpoch");
    const deviceId = ownDataValue(this, "deviceId");
    const compartmentId = ownDataValue(this, "compartmentId");
    const fileKeyResolver = ownDataValue(this, "fileKeyResolver");
    const authorizationFactory = ownDataValue(this, "authorizationFactory");
    const adapter = ownDataValue(this, "adapter");
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    const requireAuthorization = ownDataValue(this, "requireAuthorization") === true;
    const assertBuildConfiguration = () => {
      if (ownDataValue(this, "keyEpoch") !== keyEpoch || ownDataValue(this, "deviceId") !== deviceId
        || ownDataValue(this, "compartmentId") !== compartmentId
        || ownDataValue(this, "fileKeyResolver") !== fileKeyResolver
        || ownDataValue(this, "authorizationFactory") !== authorizationFactory
        || this.adapter !== adapter || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate) {
        fail("Sync signing configuration changed during operation construction",
          "historical_restore_callback_changed");
      }
    };
    let key = input.fileKey;
    if (!key) {
      if (typeof fileKeyResolver !== "function") fail("No authorized file key resolver is available", "key_unavailable");
      key = await nativeReflectApply(fileKeyResolver, undefined, [input]);
      assertBuildConfiguration();
    }
    let operationInput = input;
    if (input.operation === "move") {
      let movePlaintext = input.plaintext;
      if (movePlaintext === undefined) {
        const target = await contained(this.rootDir, input.metadata?.path, false);
        const stats = await fsp.lstat(target, { bigint: true });
        if (stats.isFile()) movePlaintext = await readContainedFile(this.rootDir, input.metadata?.path, stats);
        else if (!stats.isDirectory()) fail("Sync move source must be a regular file or directory", "unsafe_path");
      }
      if (movePlaintext !== undefined) operationInput = { ...input, plaintext: protocol.encodeMovePayload(movePlaintext, key) };
    }
    const operation = protocol.createOperation({
      ...operationInput,
      deviceId: input.deviceId || deviceId,
      keyEpoch: input.keyEpoch || keyEpoch,
      compartmentId: input.compartmentId || compartmentId,
      operationId: input.operationId || nativeRandomUUID(),
      fileKey: key,
    });
    const unsignedCapture = captureSignedEnvelope(operation);
    await this.assertOutgoingAuthorized(unsignedCapture.operation);
    assertCapturedSignedEnvelope(unsignedCapture);
    assertBuildConfiguration();
    if (!authorizationFactory) {
      if (requireAuthorization) fail("Device authorization is required", "authorization_required");
      return unsignedCapture.operation;
    }
    let authorization;
    try { authorization = await nativeReflectApply(authorizationFactory, undefined, [unsignedCapture.operation]); }
    catch { fail("Device authorization signing failed", "authorization_required"); }
    assertCapturedSignedEnvelope(unsignedCapture);
    assertBuildConfiguration();
    let detachedAuthorization;
    try {
      detachedAuthorization = nativeJsonParse(canonicalJson(authorization));
      deepFreezeJson(detachedAuthorization);
    } catch {
      fail("Device authorization proof could not be detached safely", "authorization_required");
    }
    const signedOperation = protocol.validateOperation({
      ...unsignedCapture.operation,
      authorization: detachedAuthorization,
    });
    const signedCapture = captureSignedEnvelope(signedOperation);
    // Signing can await an external key provider. Revocation after the initial
    // check must stop the signed operation before it reaches the journal.
    await this.assertOutgoingAuthorized(signedCapture.operation);
    assertCapturedSignedEnvelope(signedCapture);
    assertBuildConfiguration();
    return signedCapture.operation;
  }

  async assertOutgoingAuthorized(operation, authorizedAction = null) {
    denyIndeterminateInbound(this);
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && (operation.operation === "delete" || operation.tombstone)) {
      denyUntrustedNativeSignedDelete();
    }
    const authorizeOutgoing = ownDataValue(this, "authorizeOutgoing");
    const currentDeviceAuthorization = ownDataValue(this, "currentDeviceAuthorization");
    const requireCurrentOutgoingAuthorization = ownDataValue(this, "requireCurrentOutgoingAuthorization") === true;
    const requireAuthorization = ownDataValue(this, "requireAuthorization") === true;
    const keyEpoch = ownDataValue(this, "keyEpoch");
    const deviceId = ownDataValue(this, "deviceId");
    const compartmentId = ownDataValue(this, "compartmentId");
    const adapter = ownDataValue(this, "adapter");
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    if (typeof authorizeOutgoing !== "function") fail("Local sync authorization callback is unavailable", "authorization_required");
    const assertAuthorizationConfiguration = () => {
      if (ownDataValue(this, "authorizeOutgoing") !== authorizeOutgoing
        || ownDataValue(this, "currentDeviceAuthorization") !== currentDeviceAuthorization
        || ownDataValue(this, "requireCurrentOutgoingAuthorization") !== requireCurrentOutgoingAuthorization
        || ownDataValue(this, "requireAuthorization") !== requireAuthorization
        || ownDataValue(this, "keyEpoch") !== keyEpoch || ownDataValue(this, "deviceId") !== deviceId
        || ownDataValue(this, "compartmentId") !== compartmentId
        || this.adapter !== adapter || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate) {
        fail("Sync authorization configuration changed during admission", "historical_restore_callback_changed");
      }
    };
    let locallyAuthorized;
    try { locallyAuthorized = await nativeReflectApply(authorizeOutgoing, undefined, [operation]); } catch {
      fail("Local sync authorization rejected", "authorization_rejected");
    }
    assertAuthorizationConfiguration();
    if (locallyAuthorized !== true) {
      fail("Local sync authorization rejected", "authorization_rejected");
    }
    if (requireCurrentOutgoingAuthorization && operation.deviceId !== deviceId) {
      fail("Local sync device authorization rejected", "authorization_rejected");
    }
    if (currentDeviceAuthorization) {
      let currentDecision;
      try { currentDecision = nativeReflectApply(currentDeviceAuthorization, undefined, [operation]); } catch {
        fail("Current sync device authorization rejected", "authorization_rejected");
      }
      assertAuthorizationConfiguration();
      if (requireCurrentOutgoingAuthorization) {
        // Strict mode must use a synchronous, operator-trusted current policy.
        // Awaiting even a resolved Promise would let a queued microtask revoke
        // the device between reading true and beginning the HTTP PUT.
        const isAsyncDecision = currentDecision !== null
          && (typeof currentDecision === "object" || typeof currentDecision === "function");
        if (isAsyncDecision) {
          if (nativeIsPromise(currentDecision)) {
            nativeReflectApply(nativePromiseCatch, currentDecision, [() => {}]);
          }
          fail("Synchronous current device authorization is required", "authorization_required");
        }
        if (currentDecision !== true) {
          fail("Current sync device authorization rejected", "authorization_rejected");
        }
      } else if (await currentDecision !== true) {
        // Backward compatibility for explicitly non-strict integrations.
        fail("Current sync device authorization rejected", "authorization_rejected");
      }
      assertAuthorizationConfiguration();
    }
    // Local journals and translation callbacks are NOT an authorization
    // authority. Enforce the mandatory signed-envelope boundary at every
    // action (journal enqueue or HTTP dispatch), not just during creation.
    // Build-time pre-sign current-device checks intentionally have no action.
    if (authorizedAction && requireAuthorization) {
      const authorization = ownDataValue(operation, "authorization");
      const expiresAt = ownDataValue(authorization, "expiresAt");
      if (!nativeNumberIsSafeInteger(expiresAt) || expiresAt <= this.clock()) {
        fail("Fresh outgoing sync device authorization is required", "authorization_expired");
      }
      try { protocol.validateFreshSignedOperation(operation); }
      catch { fail("Fresh outgoing sync device authorization is required",
        "authorization_required"); }
    }
    // No await after the strict synchronous policy + signed-envelope checks.
    // HTTP dispatch runs here, before a queued revocation microtask can run.
    if (authorizedAction) return authorizedAction();
  }

  async enqueueChange(input) {
    return this.withMutationLock(() => this._enqueueChange(input));
  }

  async assertOutgoingPinnedPolicy(operation) {
    // Direct enqueueChange() does not go through _apply() or reconcileLocal().
    // Check its final signed operation BEFORE admitting it to the durable
    // outbox: a pinned tombstone would poison the next persisted snapshot.
    const pinned = Object.values(this.snapshot.pinnedFiles || {});
    if (!pinned.length) return;
    const target = operation.metadata?.path?.toLowerCase();
    const source = operation.operation === "move"
      ? operation.metadata?.sourcePath?.toLowerCase() : null;
    const affected = [target, source].filter(Boolean);
    if (["update", "move", "delete"].includes(operation.operation)) {
      for (const [relative, prior] of Object.entries(this.snapshot.files)) {
        if (prior && !prior.deleted && prior.objectId === operation.objectId
          && prior.fileId === operation.fileId) affected.push(relative.toLowerCase());
      }
    }
    // A CREATE for an already existing ancestor is harmless only when it
    // names that exact directory and does not replace a tracked identity.
    // Case-folded aliases must not become parents of pinned files on Windows.
    let safeAncestorCreate = false;
    if (operation.operation === "create"
      && operation.metadata?.contentType === "inode/directory"
      && target && pinned.some((pin) => pin.path.toLowerCase().startsWith(`${target}/`))) {
      const exactPrefix = `${operation.metadata.path}/`;
      const tracked = Object.entries(this.snapshot.files).filter(([relative]) =>
        relative.toLowerCase() === target);
      if (pinned.some((pin) => pin.path.toLowerCase().startsWith(`${target}/`)
          && !pin.path.startsWith(exactPrefix))
        || tracked.length > 1
        || tracked.some(([relative, prior]) => relative !== operation.metadata.path
          || !prior || prior.deleted || !prior.directory
          || prior.objectId !== operation.objectId || prior.fileId !== operation.fileId)) {
        fail("Pinned descendant requires the existing directory identity", "file_pinned");
      }
      const ancestor = await contained(this.rootDir, operation.metadata.path, true);
      let stats;
      try { stats = await fsp.lstat(ancestor); }
      catch (error) { if (error.code !== "ENOENT") throw error; }
      if (!stats?.isDirectory() || stats.isSymbolicLink()) {
        fail("Pinned descendant requires an existing directory", "file_pinned");
      }
      safeAncestorCreate = true;
    }
    for (const pin of pinned) {
      const pinnedPath = pin.path.toLowerCase();
      const sameIdentity = pin.objectId === operation.objectId && pin.fileId === operation.fileId;
      if (operation.operation === "delete" && (sameIdentity || target === pinnedPath)) {
        fail("A pinned local file cannot be enqueued for deletion", "file_pinned");
      }
      if (affected.some((pathName) => pinnedPath.startsWith(`${pathName}/`))
        && !safeAncestorCreate) {
        fail("A pinned file is inside a directory affected by a local mutation", "file_pinned");
      }
      if (["create", "update", "move"].includes(operation.operation)
        && (target === pinnedPath && (!sameIdentity
          || operation.metadata?.contentType === "inode/directory")
          || source === pinnedPath && !sameIdentity)) {
        fail("A pinned file owns this local mutation path", "file_pinned");
      }
    }
  }

  async _enqueueChange(input) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (!this.opened) await openEngineBuiltIn.call(this);
    const remoteOnly = this.snapshot.remoteOnly[input.objectId];
    if (remoteOnly?.reason === "evicted") fail("Materialize a remote-only file before enqueuing changes", "remote_only_object");
    const key = input.fileKey || await this.fileKeyResolver(input);
    const operation = captureSignedEnvelope(protocol.validateOperation(
      await this.buildOperation({ ...input, fileKey: key }),
    )).operation;
    await this.assertOutgoingPinnedPolicy(operation);
    await this.assertOutgoingAuthorized(operation, () => {
      markNativeRootMutationAttempt(this);
      return this.journal.enqueue(operation);
    });
    let hash;
    if (operation.operation === "move") {
      const plaintext = protocol.decodeMovePayload(protocol.decryptPayload(operation, key), key);
      if (plaintext !== null) hash = sha256Hex(plaintext);
    }
    this.rememberOperation(operation, hash);
    await this.persistSnapshot();
    return operation;
  }

  async translateWebDavMutation(event) {
    // Translation can open a cold FOD root, installing its durable mode
    // marker. It must acquire the kernel-backed root exclusion FIRST, not
    // call enforceEverFodRootMode outside withMutationLock.
    // Preserve the module-private negative latch on an already-indeterminate
    // engine before attempting another physical lock acquisition.
    denyIndeterminateInbound(this);
    return this.withMutationLock(() => this._translateWebDavMutation(event));
  }

  async _translateWebDavMutation(event) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (!event || typeof event.operationId !== "string" || !event.operationId) fail("WebDAV mutation id is required", "invalid_webdav_mutation");
    if (!event || typeof event !== "object" || nativeIsProxy(event)) {
      fail("WebDAV mutation must be a non-proxy data object", "invalid_webdav_mutation");
    }
    const eventOperationId = ownDataValue(event, "operationId");
    const kind = ownDataValue(event, "kind");
    const eventSource = ownDataValue(event, "source");
    const eventPath = ownDataValue(event, "path");
    const eventDestination = ownDataValue(event, "destination");
    if (typeof eventOperationId !== "string" || !eventOperationId) {
      fail("WebDAV mutation id is required", "invalid_webdav_mutation");
    }
    if (typeof kind !== "string" || !nativeReflectApply(nativeArrayIncludes,
      ["put", "move", "delete"], [kind])) {
      fail("Unsupported WebDAV mutation", "invalid_webdav_mutation");
    }
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && (kind === "delete" || kind === "move")) {
      // MOVE may also generate a destination tombstone in an overwrite pair.
      denyUntrustedNativeSignedDelete();
    }
    const operationPrefixes = [`webdav-${eventOperationId}-`, `webdavsolo-${eventOperationId}-`];
    const recoveredForEvent = await this.journal.recover();
    const pendingForEvent = [];
    for (let index = 0; index < recoveredForEvent.length; index += 1) {
      const operation = recoveredForEvent[index];
      const operationId = ownDataValue(operation, "operationId");
      if (typeof operationId !== "string") continue;
      let matchesPrefix = false;
      for (let prefixIndex = 0; prefixIndex < operationPrefixes.length; prefixIndex += 1) {
        if (stringStartsWith(operationId, operationPrefixes[prefixIndex])) {
          matchesPrefix = true;
          break;
        }
      }
      if (matchesPrefix) nativeReflectApply(nativeArrayPush, pendingForEvent, [operation]);
    }
    if (pendingForEvent.length) return pendingForEvent;
    const journalState = ownDataValue(this.journal, "state");
    const seen = ownDataValue(journalState, "seen");
    if (nativeArrayIsArray(seen)) {
      for (let index = 0; index < seen.length; index += 1) {
        const descriptor = nativeObjectGetOwnPropertyDescriptor(seen, `${index}`);
        if (!descriptor || !nativeObjectHasOwn(descriptor, "value")) {
          fail("WebDAV mutation journal seen list is ambiguous", "invalid_sync_journal");
        }
        const operationId = descriptor.value;
        if (typeof operationId !== "string") continue;
        for (let prefixIndex = 0; prefixIndex < operationPrefixes.length; prefixIndex += 1) {
          if (stringStartsWith(operationId, operationPrefixes[prefixIndex])) return [];
        }
      }
    }
    const requestedSourcePath = normalizeWebDavPath(eventSource || eventPath);
    const requestedDestinationPath = normalizeWebDavPath(eventDestination || eventPath || eventSource);
    const current = await this.scanFiles();
    const snapshotFiles = { ...this.snapshot.files };
    for (const pending of await this.journal.recover()) {
      if (!pending.protocolVersion || pending.journalType) continue;
      const relativePath = pending.metadata?.path;
      if (!relativePath) continue;
      const source = pending.operation === "move" ? pending.metadata.sourcePath
        : (pending.operation === "update" && pending.metadata.contentType === "inode/directory"
          ? activeIdentityPath(snapshotFiles, pending, relativePath) : null);
      const prior = source
        ? snapshotFiles[source] || (source === relativePath ? snapshotFiles[relativePath] : null) || {}
        : snapshotFiles[relativePath] || {};
      if (source && source !== relativePath) delete snapshotFiles[source];
      snapshotFiles[relativePath] = {
        ...prior,
        objectId: pending.objectId,
        fileId: pending.fileId,
        versionId: pending.versionId,
        revision: pending.revision,
        deleted: Boolean(pending.tombstone || pending.operation === "delete"),
        directory: pending.metadata.contentType === "inode/directory"
          || ((pending.operation === "move" || pending.operation === "delete") && Boolean(prior.directory)),
      };
    }
    const sourcePath = canonicalMapPath(requestedSourcePath, snapshotFiles, current);
    const destinationPath = canonicalMapPath(requestedDestinationPath, current, snapshotFiles);
    const operations = [];
    const mappedSourcePaths = new NativeSet();
    const stableOperationId = (verbAndPath) => {
      // Standalone DELETE has distinct Ed25519-bound ID namespace. A legacy
      // `webdav-` DELETE alone is ambiguous with a displaced-target tombstone
      // from an atomic overwrite and must never be pushed by itself after a
      // local journal manifest was deleted/corrupted. The same applies to an
      // orphaned atomic MOVE if its DELETE and group manifest were stripped.
      const soloDelete = kind === "delete" && stringStartsWith(verbAndPath, "delete:");
      const soloMove = kind === "move" && !event.previousDestinationIdentity
        && stringStartsWith(verbAndPath, "move:");
    return `${soloDelete || soloMove ? "webdavsolo" : "webdav"}-${event.operationId}-${stringSlice(sha256Hex(verbAndPath), 0, 24)}`;
    };
    const identityFor = (relativePath, prior) => {
      const deletedPrior = snapshotFiles[relativePath]?.deleted ? snapshotFiles[relativePath] : null;
      const identitySeed = deletedPrior ? nativeReflectApply(nativeStringReplace, nativeRandomUUID(), [/-/g, ""])
      : stringSlice(sha256Hex(relativePath), 0, 32);
      return {
        objectId: prior?.objectId || `object-${identitySeed}`,
        fileId: prior?.fileId || `file-${identitySeed}`,
      };
    };
    const buildForPath = async ({ operation, relativePath, source, prior, content, directory }) => {
      const identity = identityFor(relativePath, prior);
      const fileContext = { ...prior, ...identity, path: source || relativePath, keyEpoch: this.keyEpoch };
      const fileKey = await this.fileKeyResolver(fileContext);
      if (!fileKey) fail("No authorized file key is available", "key_unavailable");
      const baseRevision = prior?.revision || null;
      const revision = { counter: (baseRevision?.counter || 0) + 1, deviceId: this.deviceId };
      const metadata = operation === "delete"
        ? { path: relativePath }
        : operation === "move"
          ? { path: relativePath, sourcePath: source }
          : { path: relativePath, name: path.posix.basename(relativePath), size: content.length, ...(directory ? { contentType: "inode/directory" } : {}) };
      const built = protocol.validateOperation(await this.buildOperation({
        operation,
        objectId: identity.objectId,
        fileId: identity.fileId,
        versionId: nativeRandomUUID(),
        operationId: stableOperationId(`${operation}:${relativePath}`),
        baseRevision,
        revision,
        metadata,
        plaintext: operation === "delete" ? undefined : content,
        fileKey,
      }));
      await this.assertOutgoingPinnedPolicy(built);
      return built;
    };

    if (kind === "delete") {
      const deletedPaths = [];
      const snapshotEntries = nativeObjectEntries(snapshotFiles);
      for (let index = 0; index < snapshotEntries.length; index += 1) {
        const relativePath = snapshotEntries[index][0];
        const prior = snapshotEntries[index][1];
        if (pathWithin(relativePath, sourcePath) && !prior.deleted) {
          nativeReflectApply(nativeArrayPush, deletedPaths, [{ relativePath, prior }]);
        }
      }
      nativeReflectApply(nativeArraySort, deletedPaths, [(left, right) =>
        stringSplit(right.relativePath, "/").length - stringSplit(left.relativePath, "/").length]);
      for (const { relativePath, prior } of deletedPaths) {
        operations.push(await buildForPath({ operation: "delete", relativePath, prior }));
      }
      return operations;
    }

    let destinationStats;
    if (kind === "move") {
      await contained(this.rootDir, sourcePath, true);
      const destinationTarget = await contained(this.rootDir, destinationPath, false);
      destinationStats = await fsp.lstat(destinationTarget);
      if (destinationStats.isDirectory()) {
    for (const [priorPath, prior] of nativeObjectEntries(snapshotFiles)) {
          if (!pathWithin(priorPath, sourcePath) || prior.deleted || !prior.directory) continue;
        const suffix = priorPath === sourcePath ? "" : stringSlice(priorPath, sourcePath.length);
          const mappedPath = `${destinationPath}${suffix}`;
          if (current[mappedPath]) continue;
          const mappedTarget = await contained(this.rootDir, mappedPath, true);
          if (await exists(mappedTarget) && (await fsp.lstat(mappedTarget)).isDirectory()) current[mappedPath] = { size: 0, directory: true };
        }
      }
    }

    if (kind === "put" || destinationStats?.isFile()) {
      const relativePath = destinationPath;
      const file = current[relativePath];
      if (!file || file.directory) fail("WebDAV file mutation is missing its destination", "unsafe_path");
      const priorSource = kind === "move" ? snapshotFiles[sourcePath] : null;
      const priorDestination = snapshotFiles[relativePath];
      const sourceIsActive = priorSource && !priorSource.deleted;
      const destinationIsActive = priorDestination && !priorDestination.deleted;
      const content = await readContainedFile(this.rootDir, relativePath);
      if (sourceIsActive && destinationIsActive
        && (priorSource.objectId !== priorDestination.objectId || priorSource.fileId !== priorDestination.fileId)) {
        nativeReflectApply(nativeSetAdd, mappedSourcePaths, [sourcePath]);
        operations.push(await buildForPath({ operation: "delete", relativePath, prior: priorDestination }));
        operations.push(await buildForPath({ operation: "move", relativePath, source: sourcePath, prior: priorSource, content, directory: false }));
      } else {
        const prior = sourceIsActive ? priorSource : (destinationIsActive ? priorDestination : null);
        if (sourceIsActive && !priorSource.directory) nativeReflectApply(nativeSetAdd, mappedSourcePaths, [sourcePath]);
        const operation = kind === "move" && sourceIsActive && !priorSource.directory
          ? "move"
          : prior ? "update" : "create";
        operations.push(await buildForPath({ operation, relativePath, source: operation === "move" ? sourcePath : null, prior, content, directory: false }));
      }
    } else if (kind === "move" && destinationStats?.isDirectory()) {
      const destinationTypes = {};
      const walkTypes = async (relativePath) => {
        const target = await contained(this.rootDir, relativePath, false);
        const stats = await fsp.lstat(target);
        destinationTypes[relativePath] = stats.isDirectory();
        if (!stats.isDirectory()) return;
        for (const entry of await fsp.readdir(target, { withFileTypes: true })) {
          const childPath = `${relativePath}/${entry.name}`;
          try { protocol.safeRelativePath(childPath, "path"); } catch { continue; }
          await containedAbsolute(this.rootDir, path.join(target, entry.name), false);
          if (entry.isDirectory()) await walkTypes(childPath);
          else if (entry.isFile()) destinationTypes[childPath] = false;
        }
      };
      await walkTypes(destinationPath);
      const priorDescendantPaths = new NativeSet();
    for (const [priorPath, prior] of nativeObjectEntries(snapshotFiles)) {
        if (!pathWithin(priorPath, destinationPath) || prior.deleted) continue;
        let ancestor = path.posix.dirname(priorPath);
        while (ancestor !== "." && pathWithin(ancestor, destinationPath)) {
          nativeReflectApply(nativeSetAdd, priorDescendantPaths, [ancestor]);
          if (ancestor === destinationPath) break;
          ancestor = path.posix.dirname(ancestor);
        }
      }
    for (const [relativePath, currentType] of nativeObjectEntries(destinationTypes)) {
        if (!pathWithin(relativePath, destinationPath)) continue;
        const prior = snapshotFiles[relativePath];
        const priorIsActive = prior && !prior.deleted;
        const priorHasActiveChildren = nativeReflectApply(nativeSetHas, priorDescendantPaths, [relativePath]);
        if (!priorIsActive && !priorHasActiveChildren) continue;
        const priorType = Boolean(priorIsActive && prior.directory) || priorHasActiveChildren;
        if (priorType !== currentType) {
          throw nativeObjectAssign(new Error("Cannot overwrite a nested file with a collection or vice versa"), { statusCode: 409, code: "webdav_type_conflict" });
        }
      }

      const movedPaths = [];
      const currentKeys = nativeObjectKeys(current);
      for (let index = 0; index < currentKeys.length; index += 1) {
        const relativePath = currentKeys[index];
        if (stringStartsWith(relativePath, `${destinationPath}/`)
          || (relativePath === destinationPath && current[relativePath].directory)) {
          nativeReflectApply(nativeArrayPush, movedPaths, [relativePath]);
        }
      }
      nativeReflectApply(nativeArraySort, movedPaths, [stringLocaleCompare]);
      const mappedDestinationPaths = new NativeSet();
      for (let index = 0; index < movedPaths.length; index += 1) {
        nativeReflectApply(nativeSetAdd, mappedDestinationPaths, [movedPaths[index]]);
      }
      const destinationDeletes = new NativeMap();
    for (const [relativePath, prior] of nativeObjectEntries(snapshotFiles)) {
        if (pathWithin(relativePath, destinationPath) && !prior.deleted
          && !nativeReflectApply(nativeSetHas, mappedDestinationPaths, [relativePath])) {
          nativeReflectApply(nativeMapSet, destinationDeletes, [relativePath, prior]);
        }
      }
      for (const relativePath of movedPaths) {
        if (!current[relativePath].directory) continue;
        const suffix = relativePath === destinationPath ? "" : stringSlice(relativePath, destinationPath.length);
        const priorSource = snapshotFiles[`${sourcePath}${suffix}`];
        const priorDestination = snapshotFiles[relativePath];
        if (priorSource && !priorSource.deleted && priorSource.directory
          && priorDestination && !priorDestination.deleted
          && (priorDestination.objectId !== priorSource.objectId || priorDestination.fileId !== priorSource.fileId)) {
          nativeReflectApply(nativeMapSet, destinationDeletes, [relativePath, priorDestination]);
        }
      }
      const orderedDestinationDeletes = [];
      nativeReflectApply(nativeMapForEach, destinationDeletes, [(prior, relativePath) => {
        nativeReflectApply(nativeArrayPush, orderedDestinationDeletes, [{ relativePath, prior }]);
      }]);
      nativeReflectApply(nativeArraySort, orderedDestinationDeletes, [(left, right) =>
        stringSplit(right.relativePath, "/").length - stringSplit(left.relativePath, "/").length
          || stringLocaleCompare(left.relativePath, right.relativePath)]);
      for (const { relativePath, prior } of orderedDestinationDeletes) {
        operations.push(await buildForPath({ operation: "delete", relativePath, prior }));
      }
      for (const relativePath of movedPaths) {
        const suffix = relativePath === destinationPath ? "" : stringSlice(relativePath, destinationPath.length);
        const oldPath = `${sourcePath}${suffix}`;
        const file = current[relativePath];
        const priorSource = snapshotFiles[oldPath];
        const priorDestination = snapshotFiles[relativePath];
        const sourceIsActive = priorSource && !priorSource.deleted;
        const destinationIsActive = priorDestination && !priorDestination.deleted;
        if (sourceIsActive) nativeReflectApply(nativeSetAdd, mappedSourcePaths, [oldPath]);

        if (file.directory) {
          if (sourceIsActive && priorSource.directory) {
            operations.push(await buildForPath({ operation: "update", relativePath, prior: priorSource, content: nativeBufferAlloc(0), directory: true }));
          } else {
            if (sourceIsActive) operations.push(await buildForPath({ operation: "delete", relativePath: oldPath, prior: priorSource }));
            const directoryPrior = destinationIsActive ? priorDestination : null;
            operations.push(await buildForPath({ operation: directoryPrior ? "update" : "create", relativePath, prior: directoryPrior, content: nativeBufferAlloc(0), directory: true }));
          }
          continue;
        }

        const content = await readContainedFile(this.rootDir, relativePath);
        if (sourceIsActive && destinationIsActive
          && (priorSource.objectId !== priorDestination.objectId || priorSource.fileId !== priorDestination.fileId)) {
          operations.push(await buildForPath({ operation: "delete", relativePath, prior: priorDestination }));
          operations.push(await buildForPath({ operation: "move", relativePath, source: oldPath, prior: priorSource, content, directory: false }));
        } else {
          const prior = sourceIsActive && !priorSource.directory ? priorSource : (destinationIsActive && !priorDestination.directory ? priorDestination : null);
          const operation = sourceIsActive && !priorSource.directory ? "move" : (prior ? "update" : "create");
          operations.push(await buildForPath({ operation, relativePath, source: operation === "move" ? oldPath : null, prior, content, directory: false }));
        }
      }
    for (const [oldPath, prior] of nativeObjectEntries(snapshotFiles)) {
        if (!pathWithin(oldPath, sourcePath) || prior.deleted
          || nativeReflectApply(nativeSetHas, mappedSourcePaths, [oldPath])) continue;
        operations.push(await buildForPath({ operation: "delete", relativePath: oldPath, prior }));
      }
    } else {
      fail("WebDAV move destination is not a regular file or directory", "unsafe_path");
    }

    return operations;
  }

  async retryPush(operation, guard = null) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    // The public instance method assertOutgoingAuthorized is replaceable JS.
    // A direct retryPush caller must NEVER use that override to dispatch a
    // destructive signed DELETE while required-v2 native root custody is
    // unavailable. This negative guard is module-owned, runs before mode
    // I/O or any adapter callback and cannot be waived by an object flag.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this)
      && (operation?.operation === "delete" || operation?.tombstone === true)) {
      denyUntrustedNativeSignedDelete();
    }
    // Bind the exact stored envelope before any asynchronous authorization.
    // A caller-owned object may be mutated by a replaceable JavaScript
    // authorization callback; a one-time operation/tombstone check is NOT a
    // custody fence against a signed DELETE substituted before dispatch.
    const nativeRequiredEnvelopeDigest = this.requireNativeRootRecovery
      ? signedEnvelopeDigest(protocol.validateStoredOperation(operation)) : null;
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    let lastError;
    const assertOutgoingAuthorized = captureDataMethod(this, "assertOutgoingAuthorized");
    const maxRetries = this.maxRetries;
    for (let attempt = 0; attempt < maxRetries; attempt += 1) {
      // The journal's prior authorization is not a live device grant. Check
      // again on EVERY attempt, after all queue/retry waits, before HTTP PUT.
      // An in-flight request still needs independent server-side revocation
      // fencing in the atomic PUT transaction.
      let result;
      try {
        result = await nativeReflectApply(assertOutgoingAuthorized, this, [operation, () => {
          let dispatchEnvelope = operation;
          let nativePush;
          let nativeAdapter;
          if (nativeRequiredEnvelopeDigest !== null) {
            // Resolve a potentially hostile adapter getter BEFORE the final
            // verification. A getter can synchronously replace the original
            // caller-owned object without yielding to the event loop.
            nativeAdapter = this.adapter;
            nativePush = nativeAdapter.push;
            try {
              // validateStoredOperation reconstructs all nested signed fields;
              // the transport must receive this detached normalized envelope,
              // never the caller-controlled reference that was checked.
              dispatchEnvelope = protocol.validateStoredOperation(operation);
            } catch {
              fail("Outgoing signed envelope changed before dispatch", "invalid_snapshot");
            }
            if (signedEnvelopeDigest(dispatchEnvelope) !== nativeRequiredEnvelopeDigest) {
              fail("Outgoing signed envelope changed before dispatch", "invalid_snapshot");
            }
            // Check exactly the detached object that will reach the transport.
            // Neither a late caller getter nor adapter.push lookup can change
            // the object after this comparison.
            if (dispatchEnvelope.operation === "delete" || dispatchEnvelope.tombstone === true) {
              if (!hasNativeCustody(this)) denyUntrustedNativeSignedDelete();
            }
          }
          guard?.beforeDispatch?.();
          markNativeRootMutationAttempt(this);
          if (typeof guard?.push === "function") return guard.push();
          return nativeRequiredEnvelopeDigest !== null
            ? Reflect.apply(nativePush, nativeAdapter, [dispatchEnvelope])
            : this.adapter.push(operation);
        }]);
        if (captureDataMethod(this, "assertOutgoingAuthorized") !== assertOutgoingAuthorized) {
          fail("Sync authorization method changed during retry", "authorization_required");
        }
      } catch (error) {
        guard?.afterAttempt?.();
        lastError = error;
        const errorCode = ownDataValue(error, "code");
        if (errorCode === "authorization_rejected" || errorCode === "authorization_required"
          || errorCode === "authorization_expired") throw error;
        if (!transient(error) || attempt + 1 === maxRetries) throw error;
        continue;
      }
      guard?.afterAttempt?.();
      return result;
    }
    throw lastError;
  }

  async recoverHistoricalRestoreConflictIfVerified(operation, historicalRestoreEnvelope, rawCurrent, currentRevision, summary) {
    assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
    const tryCandidate = async (rawCandidate) => {
      if (!rawCandidate || typeof rawCandidate !== "object") return null;
      const candidate = envelopeCopy(protocol.validateStoredOperation(rawCandidate));
      if (candidate.operationId === operation.operationId) return null;
      if (canonicalJson(candidate.revision) === canonicalJson(operation.revision)) return null;
      if (candidate.objectId !== operation.objectId
        && candidate.metadata?.path !== operation.metadata?.path) {
        return null;
      }
      if (operation.baseRevision
        && (canonicalJson(candidate.revision) === canonicalJson(operation.baseRevision)
          || protocol.compareRevisions(candidate.revision, operation.baseRevision) < 0)) {
        return null;
      }
      const verifiedFreshDigest = await this.verifyIncomingOperation(candidate);
      return { candidate, verifiedFreshDigest };
    };
    let verified = null;
    if (rawCurrent) {
      verified = await tryCandidate(rawCurrent);
    } else if (typeof this.adapter?.list === "function") {
      const listed = await this.adapter.list();
      const operations = nativeArrayIsArray(listed) ? listed : listed ? [listed] : [];
      for (let index = 0; index < operations.length; index += 1) {
        const entry = operations[index];
        if (!entry || entry.operationId === operation.operationId || this.journal.hasSeen(entry.operationId)) continue;
        try {
          const candidate = await tryCandidate(entry);
          if (candidate) verified = candidate;
        } catch {
          // Ignore unrelated or unverified entries while scanning for a newer matching winner.
        }
      }
    }
    if (!verified) return false;
    const { candidate } = verified;
    summary.conflicts.push({
      operationId: operation.operationId,
      policy: "remote-wins",
      currentRevision: currentRevision || candidate.revision || null,
    });
    try {
      await this.recoverConflict(operation, summary);
    } catch (error) {
      if (!nativeReflectApply(nativeArrayIncludes,
        ["authorization_rejected", "stale_key_epoch", "sync_key_epoch_mismatch", "key_unavailable"],
        [ownDataValue(error, "code")])) {
        throw error;
      }
    }
    let appliedDigest;
    if (this.operationDestinationIsSelected(candidate)) {
      appliedDigest = await this._apply(candidate, summary);
    } else {
      appliedDigest = verified.verifiedFreshDigest;
      const reconciled = await this.reconcileOutOfScopeMove(candidate, summary, {
        preservedOperationIds: [operation.operationId], conflictAlreadyRecorded: true,
      });
      if (!reconciled) {
        this.rememberRemoteOnly(candidate, "excluded");
        await this.persistSnapshot();
      }
    }
    await this.journal.markSeen(candidate.operationId, appliedDigest);
    await nativeReflectApply(historicalRestoreEnvelope.journalMethods.markSeenExact,
      this.journal, [historicalRestoreEnvelope.operationId, historicalRestoreEnvelope.digest, null]);
    return true;
  }

  async recoverConflict(operation, summary) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    // Direct callers must not bypass the persisted root-mode fence by writing
    // conflict recovery payloads outside the ordinary mutation lock.
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (operation.operation === "delete" || operation.tombstone) return;
    const key = await this.keyFor(operation);
    const decrypted = protocol.decryptPayload(operation, key);
    let recoveryBytes = decrypted;
    try {
      if (operation.operation === "move") {
        recoveryBytes = protocol.decodeMovePayload(decrypted, key) || decrypted;
      }
      const conflictRoot = path.join(this.rootDir, ".rootark-conflicts");
      markNativeRootMutationAttempt(this);
      await fsp.mkdir(conflictRoot, { recursive: true });
      await containedAbsolute(this.rootDir, conflictRoot, false);
      const target = path.join(conflictRoot, `${operation.operationId}.conflict`);
      await containedAbsolute(this.rootDir, target, true);
      const contents = operation.authorization
        ? canonicalJson({
          schemaVersion: 1,
          type: "rootark-sync-encrypted-conflict-v1",
          operation: protocol.validateStoredOperation(operation),
        })
        : recoveryBytes;
      await fsp.writeFile(target, contents, { mode: 0o600 });
    } finally {
      if (recoveryBytes !== decrypted) recoveryBytes.fill(0);
      decrypted.fill(0);
    }
    summary.conflictRecovery = (summary.conflictRecovery || 0) + 1;
  }

  async pushPending(summary) {
    return this.withMutationLock(() => this._pushPending(summary));
  }

  assertHistoricalRestorePhysicalAuthority() {
    assertHistoricalRestorePhysicalAuthority(this);
  }

  assertHistoricalRestorePending(captured) {
    assertCapturedHistoricalRestorePending(this, captured);
  }

  async confirmHistoricalRestorePhysicalAdmission(captured) {
    assertHistoricalRestorePhysicalAuthority(this);
    const authority = captureHistoricalRestoreAuthority(this);
    assertCapturedHistoricalRestorePending(this, captured);
    // A client Ed25519 signature authenticates the request, not its fsync.
    // A fresh challenge goes directly to an independently pinned witness,
    // then a second nonce to a separate physical CURRENT CAS signer.
    const entry = captured.operation;
    // `entry` is the detached, frozen copy of the exact signed envelope.
    // Recheck its digest and pending identity around each untrusted readback.
    if (entry.operation !== "update" || !stringStartsWith(entry.operationId, "histrestore-")
      || !entry.authorization) {
      fail("Historical restore operation identity is invalid",
        "restore_remote_admission_unproven");
    }
    const witnessNonce = randomBase64Url(32);
    let signedWitness;
    try {
      const witnessReadback = await nativeReflectApply(authority.witnessReadback, undefined, [{
        scope: authority.scope,
        accountId: authority.ownerIdentity.accountId,
        storeId: authority.ownerIdentity.storeId,
        nonce: witnessNonce,
        operationIds: [captured.operationId],
        envelopeDigests: [captured.digest],
      }]);
      assertCapturedHistoricalRestorePending(this, captured);
      assertHistoricalRestoreAuthoritySnapshot(this, authority);
      signedWitness = nativeJsonParse(canonicalJson(witnessReadback));
      if (signedWitness?.statement?.nonce !== witnessNonce) throw new Error("Witness replay");
      verifyAtomicBatchAdmission({ atomicAdmission: signedWitness }, [entry],
        authority.witnessPublicKey, authority.scope, authority.ownerIdentity, true);
      assertCapturedHistoricalRestorePending(this, captured);
      assertHistoricalRestoreAuthoritySnapshot(this, authority);
    } catch {
      fail("Historical restore has no independently signed physical admission",
        "restore_remote_admission_unproven");
    }
    const physical = signedWitness.statement;
    const casNonce = randomBase64Url(32);
    try {
      const floor = await nativeReflectApply(authority.casFloorReadback, undefined, [{
        scope: authority.scope,
        accountId: authority.ownerIdentity.accountId,
        storeId: authority.ownerIdentity.storeId,
        nonce: casNonce, commitId: physical.commitId,
        storeHeadSha256: physical.storeHeadSha256,
        fencingEpoch: physical.fencingEpoch,
      }]);
      assertCapturedHistoricalRestorePending(this, captured);
      assertHistoricalRestoreAuthoritySnapshot(this, authority);
      verifyAtomicBatchCasFloor(floor, physical, authority.casFloorPublicKey,
        authority.scope, casNonce, authority.ownerIdentity, true);
      assertCapturedHistoricalRestorePending(this, captured);
      assertHistoricalRestoreAuthoritySnapshot(this, authority);
    } catch {
      fail("Historical restore has no independently signed CURRENT physical head",
        "restore_remote_admission_unproven");
    }
    assertCapturedHistoricalRestorePending(this, captured);
  }

  async pushAtomicSignedOverwritePair(pending, summary) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    if (!this.requireAuthorization || !this.requireCurrentOutgoingAuthorization
      || typeof this.currentDeviceAuthorization !== "function"
      || typeof this.adapter.pushBatch !== "function"
      || typeof this.journal.markSeenMany !== "function"
      || !this.atomicBatchWitnessPublicKey
      || !this.atomicBatchWitnessReadback || !this.atomicBatchWitnessScope
      || !this.atomicBatchOwnerIdentity
      || !this.atomicBatchCasFloorPublicKey || !this.atomicBatchCasFloorReadback) {
      fail("Atomic protected WebDAV remote batch transport unavailable",
        "sync_atomic_batch_unavailable");
    }
    // A persisted batch can be older than the device grant that admitted it.
    // Historical readback MUST NOT turn an expired/revoked grant into a new
    // POST. Structural validation is enough to identify immutable bytes for
    // an independently signed physical witness; live policy is still required
    // by assertOutgoingAuthorized before EVERY new network write.
    const deleted = protocol.validateStoredOperation(pending[0]);
    const moved = protocol.validateStoredOperation(pending[1]);
    if (!deleted.authorization || !moved.authorization) {
      fail("Atomic protected WebDAV batch lacks original signed envelopes",
        "sync_atomic_batch_indeterminate");
    }
    assertAtomicSignedOverwritePair(deleted, moved);
    if (!this.operationIsSelected(deleted) || !this.operationIsSelected(moved)) {
      fail("Atomic WebDAV destination selection cannot split the batch",
        "sync_atomic_batch_unavailable");
    }
    const digests = [signedEnvelopeDigest(deleted), signedEnvelopeDigest(moved)];
    const currentDeviceAuthorization = ownDataValue(this, "currentDeviceAuthorization");
    let response;
    const expiredBeforeRequest = !nativeNumberIsSafeInteger(deleted.authorization.expiresAt)
      || deleted.authorization.expiresAt <= this.clock()
      || !nativeNumberIsSafeInteger(moved.authorization.expiresAt)
      || moved.authorization.expiresAt <= this.clock();
    let uncertainRequest = expiredBeforeRequest
      ? nativeObjectAssign(new Error("Historical signed batch requires read-only witness"),
        { code: "authorization_required" }) : null;
    if (!expiredBeforeRequest) try {
      // The second member's async authorizeOutgoing() can outlive the first
      // member's expiry or current revocation decision. Recheck BOTH signed
      // envelopes and the synchronous owner-trusted policy in one no-await
      // window immediately before beginning the single remote batch POST.
      const dispatchIfBothStillFresh = () => {
        // This call graph is still the legacy JavaScript publisher, NOT an
        // independently rooted native RootSession. Even a caller that
        // overrides assertOutgoingAuthorized on this instance must not
        // turn its JS callback into authority for a destructive signed
        // DELETE + MOVE. Historical read-only witness verification above
        // remains permitted without attempting any new remote POST.
        if (this.requireNativeRootRecovery && !hasNativeCustody(this)) denyUntrustedNativeSignedDelete();
        const members = [deleted, moved];
        for (let index = 0; index < members.length; index += 1) {
          const member = members[index];
          // Both grants must also remain fresh under the constructor-pinned
          // engine clock after the second asynchronous authorization. The
          // protocol's independently pinned native clock is an additional
          // check, not a replacement for this per-engine expiry barrier.
          if (!nativeNumberIsSafeInteger(member.authorization.expiresAt)
            || member.authorization.expiresAt <= this.clock()) {
            fail("Atomic batch member expired before dispatch", "authorization_required");
          }
          try { protocol.validateFreshSignedOperation(member); }
          catch { fail("Atomic batch member expired before dispatch", "authorization_required"); }
          let current;
      try {
        if (typeof currentDeviceAuthorization !== "function") throw new Error("missing current device policy");
        current = nativeReflectApply(currentDeviceAuthorization, undefined, [member]);
      }
          catch { fail("Atomic batch current device grant unavailable", "authorization_rejected"); }
          if (current !== true) {
        if (current !== null && (typeof current === "object" || typeof current === "function")
          && nativeIsPromise(current)) {
          nativeReflectApply(nativePromiseCatch, current, [() => {}]);
        }
            fail("Atomic batch device grant changed before dispatch", "authorization_rejected");
          }
        }
        markNativeRootMutationAttempt(this);
        return this.adapter.pushBatch([deleted, moved]);
      };
      // The final synchronous current-policy checks begin ONE network
      // request. Remote registry must fence BOTH signatures under one lock.
      response = await this.assertOutgoingAuthorized(deleted, () =>
        this.assertOutgoingAuthorized(moved, () =>
          dispatchIfBothStillFresh()));
    } catch (error) {
      // A 409 or a dropped ACK may mean the remote atomic transaction was
      // committed, or may mean neither write happened. A plain LIST echo of
      // the two envelopes proves neither signed server admission nor durable
      // physical custody. Never fabricate a successful pair ACK from LIST.
      // Preserve both pending until independently signed atomic admission
      // readback proves the exact pair; no remote-wins partial repair. A
      // genuine commit followed by a lost HTTP ACK can return 409 on retry.
      // That must be checked with a fresh direct witness challenge, not kept
      // in a permanent 409 loop.
            if (transient(error) || nativeReflectApply(nativeArrayIncludes, [403, 409, 423, 503],
              [ownDataValue(error, "status")])
              || nativeReflectApply(nativeArrayIncludes, ["authorization_rejected", "authorization_required"],
                [ownDataValue(error, "code")])) {
        // Revocation and current-policy denial prohibit another write, not
        // the separate read-only verification of an old physical commit.
        // A remote denial after previous admission may also arrive after
        // an earlier lost ACK; only the separate witness can disambiguate.
        uncertainRequest = error;
      }
      else fail("Atomic signed WebDAV remote batch outcome indeterminate",
        "sync_atomic_batch_indeterminate");
    }
    if (!uncertainRequest) {
      if (!nativeArrayIsArray(response?.objects) || response.objects.length !== 2) {
        fail("Atomic signed WebDAV remote batch lacks exact two-envelope ACK", "sync_atomic_batch_indeterminate");
      }
      for (let index = 0; index < response.objects.length; index += 1) {
        let acknowledgedDigest;
        try { acknowledgedDigest = signedEnvelopeDigest(protocol.validateStoredOperation(response.objects[index])); }
        catch { fail("Atomic signed WebDAV remote batch lacks exact two-envelope ACK", "sync_atomic_batch_indeterminate"); }
        if (acknowledgedDigest !== digests[index]) {
          fail("Atomic signed WebDAV remote batch lacks exact two-envelope ACK", "sync_atomic_batch_indeterminate");
        }
      }
    }
    // A successful HTTP status (including an exact two-envelope echo) does
    // not authenticate remote fsync, CAS fencing, or physical admission.
    // In the absence of an independent signed durable witness, keep BOTH
    // original operations pending and never persist an invented success.
    // Fresh unpredictable challenge goes DIRECTLY to the independent witness
    // AFTER HTTP admission. A cached receipt in the sync server's response
    // can be replayed after the server rolls its physical state backwards.
    // The readback transport must independently attest its current durable
    // head/floor, not fetch unsigned LIST or re-sign the server's JSON.
    const witnessNonce = randomBase64Url(32);
    let witnessed;
    try {
      witnessed = await this.atomicBatchWitnessReadback({
        scope: this.atomicBatchWitnessScope,
        accountId: this.atomicBatchOwnerIdentity.accountId,
        storeId: this.atomicBatchOwnerIdentity.storeId,
        nonce: witnessNonce,
        operationIds: [deleted.operationId, moved.operationId],
        envelopeDigests: digests,
      });
    } catch {
      if (uncertainRequest && transient(uncertainRequest)) {
        summary.offline = true;
        return;
      }
      fail("Independent atomic admission readback unavailable",
        "sync_atomic_batch_indeterminate");
    }
    let detachedWitness;
    try { detachedWitness = nativeJsonParse(canonicalJson(witnessed)); }
    catch { fail("Independent witness receipt is not canonical JSON",
      "sync_atomic_batch_indeterminate"); }
    if (detachedWitness?.statement?.nonce !== witnessNonce) {
      if (uncertainRequest && transient(uncertainRequest) && !witnessed) {
        summary.offline = true;
        return;
      }
      fail("Independent atomic admission readback nonce mismatch",
        "sync_atomic_batch_indeterminate");
    }
    // The independent readback callback returns the receipt itself, not the
    // sync server's unsigned HTTP payload. Keep that distinction explicit:
    // accepting a server-supplied `atomicAdmission` would undermine the
    // separate witness and a valid direct receipt must not be rejected.
    verifyAtomicBatchAdmission({ atomicAdmission: detachedWitness }, [deleted, moved],
      this.atomicBatchWitnessPublicKey, this.atomicBatchWitnessScope,
      this.atomicBatchOwnerIdentity);
    // An independently retained CAS floor must independently sign a second
    // fresh challenge AFTER witness verification. Only an exact current
    // physical head can authorize a local ACK; never use a journal/PG row or
    // the original sync HTTP response as this readback.
    const verifiedWitnessStatement = detachedWitness.statement;
    const floorNonce = randomBase64Url(32);
    let floor;
    try {
      floor = await this.atomicBatchCasFloorReadback({
        scope: this.atomicBatchWitnessScope,
        accountId: this.atomicBatchOwnerIdentity.accountId,
        storeId: this.atomicBatchOwnerIdentity.storeId,
        nonce: floorNonce,
        commitId: verifiedWitnessStatement.commitId,
        storeHeadSha256: verifiedWitnessStatement.storeHeadSha256,
        fencingEpoch: verifiedWitnessStatement.fencingEpoch,
      });
    } catch {
      fail("Independent external CAS floor unavailable",
        "sync_atomic_batch_indeterminate");
    }
    verifyAtomicBatchCasFloor(floor, verifiedWitnessStatement,
      this.atomicBatchCasFloorPublicKey, this.atomicBatchWitnessScope, floorNonce,
      this.atomicBatchOwnerIdentity);
    // Remote admission is one transaction. Local advancement may still crash;
    // keep BOTH original outbox entries pending until one atomic markSeenMany
    // after the verified response and local snapshot are durably written.
    let moveHash = null;
    let historicalKeyUnavailable = false;
    try {
      moveHash = await this.hashPendingPayload(moved);
    } catch (error) {
      // A cryptographically verified PHYSICAL historical admission is not a
      // new decrypt permission. After rekey or device revocation the old file
      // key can be unavailable; that must not make a previously committed
      // remote pair forever unacknowledgeable. Never invent a new plaintext
      // hash: rememberOperation may only carry forward a previously trusted
      // snapshot hash, if one exists. Any other error still fails closed.
        if (!nativeReflectApply(nativeArrayIncludes,
          ["authorization_rejected", "stale_key_epoch", "sync_key_epoch_mismatch", "key_unavailable"], [ownDataValue(error, "code")])) {
        throw error;
      }
      historicalKeyUnavailable = true;
    }
    const members = [deleted, moved];
    const observed = [];
    for (let index = 0; index < members.length; index += 1) {
      observed[index] = this.localAdmissionDigestIfFresh(members[index]) === digests[index] ? digests[index] : null;
    }
    for (let index = 0; index < pending.length; index++) {
      if (observed[index]) {
        await withNativeDurableMutationIntent(this,
          () => this.journal.observeAdmission(pending[index].operationId, observed[index]));
      }
    }
    this.rememberOperation(deleted);
    this.rememberOperation(moved, moveHash);
    if (historicalKeyUnavailable) {
      // Even a previously trusted source hash cannot certify CURRENT local
      // bytes after the file key becomes unavailable. Preserve the signed
      // remote admission, but make local content identity explicitly unknown.
      this.snapshot.files[moved.metadata.path].hash = null;
    }
    await this.persistSnapshot();
    const seenEntries = [];
    for (let index = 0; index < pending.length; index += 1) {
      seenEntries[index] = { operationId: pending[index].operationId, admittedDigest: observed[index] };
    }
    await withNativeDurableMutationIntent(this, () => this.journal.markSeenMany(seenEntries));
    summary.pushed += 2;
  }

  async _pushPending(summary, indeterminate = null) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    const journal = this.journal;
    const journalMethods = captureMethodSet(journal, HISTORICAL_JOURNAL_METHODS);
    const engineMethods = captureMethodSet(this, HISTORICAL_ENGINE_METHODS);
    const adapter = this.adapter;
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    const translateWebDavOperation = this.translateWebDavOperation;
    const assertPushRuntime = () => {
      if (this.journal !== journal || this.adapter !== adapter
        || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate
        || this.translateWebDavOperation !== translateWebDavOperation) {
        fail("Historical restore runtime identity changed during push admission",
          "restore_remote_admission_unproven");
      }
      assertMethodSet(journal, journalMethods);
      assertMethodSet(this, engineMethods);
    };
    const recovered = await nativeReflectApply(journalMethods.recover, journal, []);
    assertPushRuntime();
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && recovered.some((operation) =>
      !this.journal.hasSeen(operation.operationId)
      && (operation.operation === "delete" || operation.tombstone))) {
      // Pre-existing outboxes must not bypass current native custody rules.
      denyUntrustedNativeSignedDelete();
    }
    // The journal's durable group manifest—not adjacency—is the local
    // evidence that the DELETE and MOVE entered the outbox together.
    // enqueueMany can leave unrelated records between two group members.
    const groups = nativeReflectApply(journalMethods.atomicSignedGroups, journal, []);
    const groupedById = new NativeMap();
    const pendingById = new NativeMap();
    for (let index = 0; index < recovered.length; index += 1) {
      const item = recovered[index];
      nativeReflectApply(nativeMapSet, pendingById, [item.operationId, item]);
    }
    const groupEntries = nativeObjectEntries(groups);
    for (let index = 0; index < groupEntries.length; index += 1) {
      const eventId = groupEntries[index][0];
      const pair = groupEntries[index][1];
      if (!pair || typeof pair.deleteId !== "string" || typeof pair.moveId !== "string"
        || nativeReflectApply(nativeMapHas, groupedById, [pair.deleteId])
        || nativeReflectApply(nativeMapHas, groupedById, [pair.moveId])
        || !nativeReflectApply(nativeMapHas, pendingById, [pair.deleteId])
        || !nativeReflectApply(nativeMapHas, pendingById, [pair.moveId])
        || signedWebDavEventId(nativeReflectApply(nativeMapGet, pendingById, [pair.deleteId])) !== eventId
        || signedWebDavEventId(nativeReflectApply(nativeMapGet, pendingById, [pair.moveId])) !== eventId) {
        fail("Atomic signed WebDAV outbox group has missing/mismatched member",
          "sync_atomic_batch_indeterminate");
      }
      assertAtomicSignedOverwritePair(nativeReflectApply(nativeMapGet, pendingById, [pair.deleteId]),
        nativeReflectApply(nativeMapGet, pendingById, [pair.moveId]));
      nativeReflectApply(nativeMapSet, groupedById, [pair.deleteId, pair]);
      nativeReflectApply(nativeMapSet, groupedById, [pair.moveId, pair]);
    }
    // Old local outboxes can contain two valid-looking WebDAV envelopes
    // admitted separately before group provenance existed. Detect pairs
    // across the ENTIRE queue; never let an intervening unrelated item cause
    // the DELETE to escape via adapter.push. Without durable enqueueMany
    // provenance there is no safe automatic remote transaction to infer.
    const ungroupedCandidates = new NativeMap();
    const ungroupedCandidateLists = [];
    for (const operation of recovered) {
      const event = signedWebDavEventId(operation);
      if (!event || nativeReflectApply(nativeMapHas, groupedById, [operation.operationId])) continue;
      let candidates = nativeReflectApply(nativeMapGet, ungroupedCandidates, [event]);
      if (!candidates) {
        candidates = [];
        nativeReflectApply(nativeMapSet, ungroupedCandidates, [event, candidates]);
        nativeReflectApply(nativeArrayPush, ungroupedCandidateLists, [candidates]);
      }
      nativeReflectApply(nativeArrayPush, candidates, [operation]);
    }
    for (let index = 0; index < ungroupedCandidateLists.length; index += 1) {
      if (ungroupedCandidateLists[index].length > 1) {
        fail("Unproven historical atomic WebDAV outbox group", "sync_atomic_batch_indeterminate");
      }
    }
    const pushedGroups = new NativeSet();
    for (let index = 0; index < recovered.length; index += 1) {
      assertPushRuntime();
      const original = recovered[index];
      if (nativeReflectApply(journalMethods.hasSeen, journal, [original.operationId])) continue;
      const group = nativeReflectApply(nativeMapGet, groupedById, [original.operationId]);
      if (group) {
        if (nativeReflectApply(nativeSetHas, pushedGroups, [group.deleteId])) continue;
        const deleteOp = nativeReflectApply(nativeMapGet, pendingById, [group.deleteId]);
        const moveOp = nativeReflectApply(nativeMapGet, pendingById, [group.moveId]);
        const pair = [deleteOp, moveOp];
        if (await overlapsIndeterminate(indeterminate, pair, this.snapshot.files, this.rootDir)) {
          // Never dispatch just one side of an overlapping atomic group.
          nativeReflectApply(nativeSetAdd, pushedGroups, [group.deleteId]);
          continue;
        }
        await this.assertOutgoingPinnedPolicy(deleteOp);
        await this.assertOutgoingPinnedPolicy(moveOp);
        await this.pushAtomicSignedOverwritePair(pair, summary);
        nativeReflectApply(nativeSetAdd, pushedGroups, [group.deleteId]);
        if (summary.offline) break;
        continue;
      }
      if (await overlapsIndeterminate(indeterminate, [original], this.snapshot.files, this.rootDir)) continue;
      await this.assertOutgoingPinnedPolicy(original);
      const next = recovered[index + 1];
      const event = signedWebDavEventId(original);
      if (event && next && signedWebDavEventId(next) === event) {
        // Two adjacent lookalikes are not proof of one fsynced group.
        fail("Unproven atomic WebDAV journal batch provenance",
          "sync_atomic_batch_indeterminate");
      }
      // A prior version may have acknowledged DELETE but crashed before the
      // companion MOVE. Such legacy partial evidence must NOT send MOVE as a
      // standalone remote write; only manual independent reconciliation can
      // determine whether the DELETE was ever committed remotely.
      if (event && original.operation === "move") {
        // An old `webdav-` MOVE can be the surviving half of a tampered
        // overwrite batch. Its signature says MOVE, not that a destination
        // tombstone was never required. Only new `webdavsolo-` IDs may be
        // independently dispatched without a durable group manifest.
        fail("Ambiguous legacy WebDAV MOVE cannot be remotely committed alone",
          "sync_atomic_batch_indeterminate");
      }
      if (event && original.operation === "delete") {
        // The only secure standalone WebDAV DELETE namespace is the new
        // signed `webdavsolo-` variant. Old `webdav-` DELETE IDs could be a
        // missing half of a poisoned DELETE+MOVE journal; presence/absence of
        // locally editable manifest or seen IDs is not cryptographic proof.
        fail("Ambiguous legacy WebDAV DELETE cannot be remotely committed alone",
          "sync_atomic_batch_indeterminate");
      }
      let pending = original;
      if (pending.journalType === "webdav-mutation") {
        if (!translateWebDavOperation) continue;
        const translated = await nativeReflectApply(translateWebDavOperation, undefined, [pending]);
        assertPushRuntime();
        if (!translated) continue;
        await withNativeDurableMutationIntent(this, () => typeof journalMethods.replace === "function"
          ? nativeReflectApply(journalMethods.replace, journal, [pending.operationId, translated])
          : nativeReflectApply(journalMethods.update, journal, [pending.operationId, translated]));
        assertPushRuntime();
        pending = translated;
      }
      let operation;
      let pendingDispatch = null;
      let historicalRestoreEnvelope = null;
      let historicalRestorePayloadHash = null;
      try {
        const pendingOperationId = ownDataValue(pending, "operationId");
        const isHistoricalRestorePending = typeof pendingOperationId === "string"
          && stringStartsWith(pendingOperationId, "histrestore-");
        // An expired grant cannot authorize another PUT, but it must not make
        // an already-committed lost-ACK restore impossible to verify read-only.
        operation = isHistoricalRestorePending
          ? protocol.validateStoredOperation(pending)
          : protocol.validateOperation(pending);
        if (!nativeReflectApply(engineMethods.operationIsSelected, this, [operation])) continue;
        if (stringStartsWith(operation.operationId, "histrestore-")) {
          historicalRestoreEnvelope = captureHistoricalRestoreEnvelope(operation, this);
          operation = historicalRestoreEnvelope.operation;
          assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          const staging = nativeReflectApply(historicalRestoreEnvelope.journalMethods.restoreStagingInfo,
            journal, [operation]);
          // The signed outbox can survive a crash between staging and local
          // materialization. An exact signed-envelope journal observation is
          // recorded only AFTER _apply has durably persisted restored local
          // bytes and its snapshot. Never trust a replaceable snapshot alone
          // as evidence; a local edit or deletion after successful restore
          // must still be reconciled in a later signed CAS revision.
          let expected = null;
          let expectedKeyError = null;
          try {
            expected = await nativeReflectApply(historicalRestoreEnvelope.engineMethods.hashPendingPayload,
              this, [operation]);
            historicalRestorePayloadHash = expected;
          } catch (error) {
            if (!nativeReflectApply(nativeArrayIncludes,
              ["authorization_rejected", "stale_key_epoch", "sync_key_epoch_mismatch", "key_unavailable"],
              [ownDataValue(error, "code")])) {
              throw error;
            }
            expectedKeyError = error;
          }
          assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          const snapshot = this.snapshot.files[operation.metadata.path];
          const snapshotMatches = Boolean(snapshot && !snapshot.deleted && !snapshot.directory
            && snapshot.objectId === operation.objectId
            && snapshot.fileId === operation.fileId
            && snapshot.versionId === operation.versionId
            && regexTest(/^[a-f0-9]{64}$/, snapshot.hash || "")
            && canonicalJson(snapshot.revision) === canonicalJson(operation.revision));
          const durablyMaterialized = nativeReflectApply(historicalRestoreEnvelope.journalMethods.hasMaterializedRestore,
            journal, [operation])
            && snapshotMatches
            && (expectedKeyError ? true : snapshot.hash === expected);
          if (durablyMaterialized && expectedKeyError) {
            historicalRestorePayloadHash = snapshot.hash;
          }
          if (durablyMaterialized || !hasHistoricalRestorePhysicalAuthority(this)
            || !staging || staging.dev === null || staging.ino === null) {
            await this.assertNoHistoricalRestoreTempResidue(operation);
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          }
          if (!durablyMaterialized) {
            if (expectedKeyError) throw expectedKeyError;
            let observed;
            try {
              const relative = await canonicalRelativePath(this.rootDir, operation.metadata.path);
              assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
              await recoverHistoricalRestoreTempLink(this.rootDir, relative, expected,
                staging, operation.operationId);
              assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
              if (staging) {
                // pushPending is public and can bypass reconcileLocal. Before
                // the materialization witness clears staging provenance, the
                // exact recorded temp must no longer exist, even if an
                // independent target already matches the signed plaintext.
                const target = await contained(this.rootDir, relative, false);
                const staged = historicalRestoreStagingPath(this.rootDir, target,
                  staging, operation.operationId);
                await containedAbsolute(this.rootDir, staged, true);
                const remaining = await fsp.lstat(staged, { bigint: true })
                  .catch((error) => error?.code === "ENOENT" ? null : Promise.reject(error));
                if (remaining) {
                  fail("Historical restore staging remains unresolved", "restore_local_materialization_missing");
                }
              }
              await this.assertNoHistoricalRestoreTempResidue(operation);
              assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
              const local = await readContainedFile(this.rootDir, relative, null, false, true);
              assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
              try { observed = sha256Hex(local); }
              finally { zeroBuffer(local); }
            } catch {
              fail("Historical restore was not materialized locally", "restore_local_materialization_missing");
            }
            if (observed !== expected) {
              fail("Historical restore local bytes differ from the signed outbox", "restore_local_materialization_missing");
            }
            // A crash can occur after the physical file and parent directories
            // were flushed but before _apply's snapshot or the journal witness
            // became durable. Re-establish both records before any remote POST.
            nativeReflectApply(historicalRestoreEnvelope.engineMethods.rememberOperation,
              this, [operation, expected]);
            await nativeReflectApply(historicalRestoreEnvelope.engineMethods.persistSnapshot, this, []);
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
            await nativeReflectApply(historicalRestoreEnvelope.journalMethods.recordRestoreMaterialization,
              journal, [operation]);
            // The awaited witness commit must not bless a changed transport or
            // engine/journal method when the durable pending state is recaptured.
            assertPushRuntime();
            // recordRestoreMaterialization commits a new journal state object;
            // capture that exact pending envelope again before transport.
            historicalRestoreEnvelope = captureHistoricalRestoreEnvelope(operation, this);
            const refreshedPending = await nativeReflectApply(historicalRestoreEnvelope.journalMethods.recover,
              journal, []);
            const refreshed = refreshedPending.find((queued) =>
              queued.operationId === operation.operationId);
            if (!refreshed || signedEnvelopeDigest(protocol.validateStoredOperation(refreshed))
              !== signedEnvelopeDigest(operation)
              || !nativeReflectApply(historicalRestoreEnvelope.journalMethods.hasMaterializedRestore,
                journal, [refreshed])) {
              fail("Recovered restore lost its exact durable signed outbox",
                "restore_local_materialization_missing");
            }
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          }
        }
        if (this.filesOnDemand && operation.operation === "create") {
          // A metadata-only pull cannot establish that a new local path is free remotely.
          // Recheck EVERY pending CREATE immediately before push, including old outbox
          // entries replayed after a crash/offline interval. Never treat the mutable
          // local snapshot (or a previous successful inventory read) as a path lock.
          let inventory;
          try {
            inventory = await this.scanOnDemandInventory(operation.metadata.path);
          } catch (error) {
            // A 409 on metadata paging signals a stale inventory cursor, NOT
            // a rejected outgoing push. Never run remote-wins conflict recovery
            // or mark a pending local CREATE seen because metadata changed.
            if (error?.status === 409 || error?.code === "sync_conflict"
              || error instanceof SyncConflictError) {
              fail("Metadata inventory changed during CREATE preflight", "inventory_changed");
            }
            throw error;
          }
          if (inventory.matching) {
            // A server can echo the exact genuine Ed25519 CREATE without ever
            // committing it. A signed request is proof of authorship, NOT
            // independent physical admission. Preserve the pending outbox
            // until a non-colluding durable admission receipt is available.
            const candidate = inventory.matching;
            if (candidate.objectId === operation.objectId
              && candidate.fileId === operation.fileId
              && candidate.operationId === operation.operationId) {
              fail("Exact signed CREATE echo does not prove physical admission",
                "remote_admission_unproven");
            }
            if (operation.metadata?.contentType === "inode/directory"
              && Array.isArray(this.snapshot.hydrationParents)
              && this.snapshot.hydrationParents.some((p) => pathsEqual(p, operation.metadata.path))) {
              const listed = await this.adapter.list(candidate.objectId);
              const records = Array.isArray(listed) ? listed : Array.isArray(listed?.objects) ? listed.objects : listed ? [listed] : [];
              if (records.length === 1) {
                const remote = protocol.validateStoredOperation(records[0]);
                await this.verifyIncomingOperation(remote);
                if (!remote.tombstone && remote.operation !== "delete"
                  && remote.metadata?.contentType === "inode/directory"
                  && pathsEqual(remote.metadata.path, operation.metadata.path)) {
                  const dirKey = await this.keyFor(remote);
                  const dirPayload = remote.operation === "move"
                    ? protocol.decodeMovePayload(protocol.decryptPayload(remote, dirKey), dirKey) || Buffer.alloc(0)
                    : protocol.decryptPayload(remote, dirKey);
                  this.rememberOperation(remote, crypto.createHash("sha256").update(dirPayload).digest("hex"));
                  this.snapshot.hydrationParents = this.snapshot.hydrationParents.filter((p) => !pathsEqual(p, operation.metadata.path));
                  if (!this.snapshot.hydrationParents.length) delete this.snapshot.hydrationParents;
                  await this.persistSnapshot();
                  await this.journal.markSeen(operation.operationId);
                  continue;
                }
              }
            }
            fail("A remote object already owns the Files On-Demand CREATE path",
              "remote_path_collision");
          }
        }
        const outboundFreshDigest = historicalRestoreEnvelope
          ? nativeReflectApply(historicalRestoreEnvelope.engineMethods.localAdmissionDigestIfFresh, this, [operation])
          : nativeReflectApply(engineMethods.localAdmissionDigestIfFresh, this, [operation]);
        const historicalRestore = stringStartsWith(operation.operationId, "histrestore-");
        let result;
        if (historicalRestore) {
          assertHistoricalRestorePhysicalAuthority(this);
          assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          let uncertain = null;
          try {
            pendingDispatch = nativeReflectApply(historicalRestoreEnvelope.engineMethods.retryPush, this, [operation, {
              beforeDispatch: () => assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope),
              afterAttempt: () => assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope),
              push: () => {
                const pushed = pushCapturedHistoricalRestore(historicalRestoreEnvelope);
                assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
                return pushed;
              },
            }]);
            result = await pendingDispatch;
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          }
          catch (error) {
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
            const errorCode = ownDataValue(error, "code");
            if (uncertainRemoteOutcome(error)
              || nativeReflectApply(nativeArrayIncludes,
                ["authorization_rejected", "authorization_required", "authorization_expired", "stale_key_epoch", "sync_key_epoch_mismatch", "key_unavailable", "sync_conflict"], [errorCode])) {
              // A lost ACK may be followed by 409, an offline retry, or an
              // expired grant. None of those responses proves the exact
              // restore is durable. The independent read is still allowed.
              uncertain = error;
            } else throw error;
          }
          if (result && (typeof result === "object" || typeof result === "function")
            && nativeIsProxy(result)) {
            fail("Historical restore transport returned a proxy response",
              "restore_remote_admission_unproven");
          }
          const resultStatusDescriptor = result && typeof result === "object"
            ? nativeObjectGetOwnPropertyDescriptor(result, "status") : null;
          if (resultStatusDescriptor && !nativeObjectHasOwn(resultStatusDescriptor, "value")) {
            fail("Historical restore transport returned an accessor status", "restore_remote_admission_unproven");
          }
          const resultStatus = resultStatusDescriptor ? resultStatusDescriptor.value : undefined;
          if (resultStatus !== undefined && !nativeNumberIsSafeInteger(resultStatus)) {
            fail("Historical restore transport returned an invalid status", "restore_remote_admission_unproven");
          }
          if (uncertainHttpStatus(resultStatus)) {
            uncertain = nativeObjectAssign(new Error(`Historical restore HTTP response ${resultStatus} is ambiguous`), {
              status: resultStatus,
              code: resultStatus === 409 ? "sync_conflict" : "sync_remote_uncertain",
            });
          }
          if (typeof resultStatus === "number" && resultStatus >= 400 && !uncertainHttpStatus(resultStatus)) {
            fail("Historical restore HTTP admission rejected", "restore_remote_admission_unproven");
          }
          try {
            await nativeReflectApply(historicalRestoreEnvelope.engineMethods.confirmHistoricalRestorePhysicalAdmission,
              this, [historicalRestoreEnvelope]);
            assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          }
          catch (error) {
            const uncertainStatus = uncertain ? ownDataValue(uncertain, "status") : undefined;
            const uncertainCode = uncertain ? ownDataValue(uncertain, "code") : undefined;
            if (uncertain && (uncertainStatus === 409 || uncertainCode === "sync_conflict")) {
              const recovered = await this.recoverHistoricalRestoreConflictIfVerified(
                operation,
                historicalRestoreEnvelope,
                ownDataValue(uncertain, "current") || ownDataValue(result, "current"),
                ownDataValue(uncertain, "currentRevision") || ownDataValue(result, "currentRevision") || null,
                summary,
              );
              assertPushRuntime();
              if (recovered) continue;
            }
            // A disconnected readback cannot prove a lost transport ACK. Keep
            // the exact signed operation queued for a later independent read.
            if (uncertain && uncertainRemoteOutcome(uncertain)) { summary.offline = true; continue; }
            throw error;
          }
          result = null;
        } else {
          pendingDispatch = nativeReflectApply(engineMethods.retryPush, this, [operation]);
          result = await pendingDispatch;
        }
        assertPushRuntime();
        if (result?.status >= 400) {
          if (result.status === 409 && (result.code === "remote_path_collision"
            || result.payload?.code === "remote_path_collision")) {
            fail("A protected remote CREATE path was occupied after preflight", "remote_path_collision");
          }
          if (result.status !== 409) fail("Sync push rejected", "push_rejected");
          throw new SyncConflictError(result);
        }
        // Ordinary exact echoed operations need a pre-observation before
        // snapshot writes. Historical restores instead have an independently
        // signed physical witness and CURRENT CAS proof, and are durably
        // admitted in markSeenExact's single journal transaction below.
        // Do not consume a bounded observation slot for a proven restore:
        // the other 10,000 slots may legitimately contain pending evidence.
        const acknowledgedDigest = historicalRestore ? historicalRestoreEnvelope.digest
          : outboundFreshDigest && result?.operationId === operation.operationId
            && signedEnvelopeDigest(result) === outboundFreshDigest ? outboundFreshDigest : null;
        if (!historicalRestore && acknowledgedDigest) {
          await withNativeDurableMutationIntent(this, () => nativeReflectApply(journalMethods.observeAdmission, journal,
            [operation.operationId, acknowledgedDigest]));
        }
        if (operation.operation === "move" || operation.operation === "delete") {
          const hash = operation.operation === "move"
            ? await nativeReflectApply(engineMethods.hashPendingPayload, this, [operation]) : undefined;
          assertPushRuntime();
          if (historicalRestore) assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          nativeReflectApply(historicalRestoreEnvelope
            ? historicalRestoreEnvelope.engineMethods.rememberOperation : engineMethods.rememberOperation,
          this, [operation, hash]);
          await nativeReflectApply(historicalRestoreEnvelope
            ? historicalRestoreEnvelope.engineMethods.persistSnapshot : engineMethods.persistSnapshot, this, []);
        } else {
          const hash = historicalRestore ? historicalRestorePayloadHash
            : await nativeReflectApply(engineMethods.hashPendingPayload, this, [operation]);
          assertPushRuntime();
          if (historicalRestore) assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
          nativeReflectApply(historicalRestoreEnvelope
            ? historicalRestoreEnvelope.engineMethods.rememberOperation : engineMethods.rememberOperation,
          this, [operation, hash]);
          await nativeReflectApply(historicalRestoreEnvelope
            ? historicalRestoreEnvelope.engineMethods.persistSnapshot : engineMethods.persistSnapshot, this, []);
        }
        if (historicalRestore) assertCapturedHistoricalRestorePending(this, historicalRestoreEnvelope);
        // For ordinary operations an HTTP 2xx still does not pin admission:
        // only our locally signed exact echo can carry a fresh local digest.
        // Historical restores reached here only after an independently
        // signed physical witness and a second CURRENT CAS confirmation.
        if (historicalRestore) {
          await withNativeDurableMutationIntent(this, () => nativeReflectApply(
            historicalRestoreEnvelope.journalMethods.markSeenExact, journal, [
              historicalRestoreEnvelope.operationId, historicalRestoreEnvelope.digest, acknowledgedDigest,
            ]));
          if (!nativeReflectApply(historicalRestoreEnvelope.journalMethods.hasSeen, journal,
            [historicalRestoreEnvelope.operationId])
            || nativeReflectApply(historicalRestoreEnvelope.journalMethods.durableSignedReceiptDigest, journal,
              [historicalRestoreEnvelope.operationId])
              !== historicalRestoreEnvelope.digest) {
            fail("Historical restore exact ACK was not durably recorded",
              "restore_remote_admission_unproven");
          }
        } else {
          await withNativeDurableMutationIntent(this, () => nativeReflectApply(journalMethods.markSeen, journal,
            [operation.operationId, acknowledgedDigest]));
        }
        assertPushRuntime();
        summary.pushed += 1;
      } catch (error) {
        if (error?.code === "remote_path_collision"
          || error?.payload?.code === "remote_path_collision") {
          fail("A protected remote CREATE path was occupied after preflight", "remote_path_collision");
        }
        // A local authorization failure is never an HTTP conflict. Even a
        // callback that throws status:409 must not consume a pending journal
        // operation or trigger remote-wins recovery without a real response.
        const errorCode = ownDataValue(error, "code");
        const errorStatus = ownDataValue(error, "status");
        if (errorCode === "authorization_rejected" || errorCode === "authorization_required") throw error;
        if (error instanceof SyncConflictError || errorStatus === 409 || errorCode === "sync_conflict") {
        const errorCurrent = ownDataValue(error, "current");
          const current = errorCurrent
            ? envelopeCopy(protocol.validateStoredOperation(errorCurrent)) : null;
          // A bare HTTP 409 is not a signed remote admission receipt. Without
          // an authenticated, specific winner, remote-wins would discard our
          // pending signed operation even if the server never committed it.
          if (!current) {
            fail("Unsigned conflict response has no verifiable remote winner",
              "remote_authorization_rejected");
          }
          // A valid device signature authenticates *an operation*, not the
          // server's claim that it won THIS object's HTTP 409. A compromised
          // transport may replay a genuine, unrelated signed object and make
          // remote-wins discard our still-pending local outbox. Require the
          // same object and compartment before any local recovery files,
          // summary updates or durable journal ACKs (fileId may rotate).
          if (current.objectId !== operation.objectId
            || current.compartmentId !== operation.compartmentId) {
            fail("Unrelated remote winner cannot acknowledge pending operation",
              "remote_authorization_rejected");
          }
          if (current?.operationId === operation?.operationId
            && signedEnvelopeDigest(current) !== signedEnvelopeDigest(operation)) {
            fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
          }
          // A conflict response for A can point to B, whose operation ID may
          // already be reserved by a DIFFERENT pending signed envelope. Never
          // let markSeen(B) silently consume that still-unsent local operation.
          if (current) {
            const currentDigest = signedEnvelopeDigest(current);
            const queuedOperations = await nativeReflectApply(journalMethods.recover, journal, []);
            assertPushRuntime();
            for (let index = 0; index < queuedOperations.length; index += 1) {
              const queued = queuedOperations[index];
              if (queued.operationId !== current.operationId) continue;
              let queuedDigest;
              try {
                queuedDigest = signedEnvelopeDigest(protocol.validateStoredOperation(queued));
              } catch {
                fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
              }
              if (queuedDigest !== currentDigest) {
                fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
              }
            }
          }
          if (current) {
            await this.verifyIncomingOperation(current, { preObserve: false });
            if (!this.operationDestinationIsSelected(current)) {
              preflightOutOfScopeMoveBuiltIn.call(this, current);
            }
          }
          // A device signature alone cannot certify that the remote server
          // actually committed CURRENT. A malicious 409 may echo our OWN
          // freshly signed pending operation or replay an old same-object
          // signature. Neither is an independent admission receipt. Until a
          // separately trusted current-state/CAS witness is available, strict
          // sync must preserve its pending outbox for explicit reconciliation
          // instead of writing recovery plaintext or silently marking it seen.
          if (this.requireAuthorization) {
            if (indeterminate) {
              // Only syncOnce opts in: direct pushPending keeps its explicit
              // rejection contract. Keep the signed outbox entirely unchanged
              // and allow only disjoint later items to proceed in this cycle.
              indeterminate.push(operation);
              summary.indeterminate = (summary.indeterminate || 0) + 1;
              continue;
            }
            fail("Signed 409 winner lacks independent durable admission evidence",
              "remote_admission_unproven");
          }
          summary.conflicts.push({ operationId: operation?.operationId || pending.operationId, policy: "remote-wins", currentRevision: error.currentRevision || error.payload?.currentRevision || null });
          await this.recoverConflict(operation, summary);
          if (current) {
            let verifiedFreshDigest;
            if (this.operationDestinationIsSelected(current)) {
              verifiedFreshDigest = await this._apply(current, summary);
            } else {
              // Recheck current revocation/identity after asynchronous local
              // conflict recovery. Only now may a successfully preflighted
              // exact signed envelope reserve a durable journal observation.
              verifiedFreshDigest = await this.verifyIncomingOperation(current,
                { preObserve: false });
              this.preflightOutOfScopeMove(current);
              if (verifiedFreshDigest) {
                await this.journal.observeAdmission(current.operationId, verifiedFreshDigest);
              }
              const reconciled = await this.reconcileOutOfScopeMove(current, summary, {
                preservedOperationIds: [operation.operationId], conflictAlreadyRecorded: true,
              });
              if (!reconciled) {
                this.rememberRemoteOnly(current, "excluded");
                await this.persistSnapshot();
              }
            }
            // A verified remote winner is not the local pending operation.
            // Its separately signed envelope needs its own durable admission
            // pin after the remote snapshot/materialization is persisted.
            await withNativeDurableMutationIntent(this,
              () => this.journal.markSeen(current.operationId, verifiedFreshDigest));
          }
          await withNativeDurableMutationIntent(this,
            () => this.journal.markSeen(operation.operationId));
          summary.pushed += 1;
          acknowledgeHandledNativeMutationPromise(this, pendingDispatch, error);
          continue;
        }
        if (transient(error)) {
          // A timeout/offline code from an already-invoked adapter is NOT a
          // cryptographic no-write receipt. retryPush has recorded an active
          // outbound write attempt, so an unconfirmed remote COMMIT must
          // quarantine the physical lock even if the summary says offline.
          // Trusted pre-dispatch failures never set the per-ticket hazard.
          summary.offline = true;
          continue;
        }
        throw error;
      }
    }
  }

  async hashPendingPayload(operation) {
    const keyFor = captureDataMethod(this, "keyFor");
    const key = await nativeReflectApply(keyFor, this, [operation]);
    if (captureDataMethod(this, "keyFor") !== keyFor) {
      fail("Historical restore key lookup changed during payload verification",
        "restore_remote_admission_unproven");
    }
    const decrypted = protocol.decryptPayload(operation, key);
    const content = operation.operation === "move"
      ? protocol.decodeMovePayload(decrypted, key) || decrypted
      : decrypted;
    return sha256Hex(content);
  }

  async assertNoHistoricalRestoreLegacyTempResidue(relativePath) {
    // Detect old root-level temps without excluding similarly named user
    // files from normal sync. A restore must not adopt that ambiguity.
    const relative = await canonicalRelativePath(this.rootDir, relativePath);
    const segments = stringSplit(relative, "/");
    let target = this.rootDir;
    for (let index = 0; index < segments.length; index += 1) {
      target = path.join(target, segments[index]);
    }
    const prefix = `${path.basename(target)}.tmp-`;
    const suffix = /^\d+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    let neighbors;
    try { neighbors = await fsp.readdir(path.dirname(target)); }
    catch (error) {
      if (error?.code !== "ENOENT") throw error;
      neighbors = [];
    }
    const normalizedPrefix = process.platform === "win32" ? stringToLowerCase(prefix) : prefix;
    for (let index = 0; index < neighbors.length; index += 1) {
      const name = neighbors[index];
      const candidate = process.platform === "win32" ? stringToLowerCase(name) : name;
      if (stringStartsWith(candidate, normalizedPrefix)
        && regexTest(suffix, stringSlice(candidate, normalizedPrefix.length))) {
        fail("Historical restore has an unresolved syncable temporary", "restore_local_materialization_missing");
      }
    }
  }

  async assertNoHistoricalRestoreTempResidue(operation) {
    // Recheck after enqueue and before remote POST to catch write races, plus
    // private leftovers from this exact signed operation's prior attempt.
    await this.assertNoHistoricalRestoreLegacyTempResidue(operation.metadata.path);
    const trash = path.join(this.rootDir, ".rootark-trash");
    let privateNames;
    try {
      await containedAbsolute(this.rootDir, trash, false);
      privateNames = await fsp.readdir(trash);
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
      privateNames = [];
    }
    // Scope private residue to the exact signed outbox operation. A leftover
    // for another restore must not permanently wedge unrelated pending work.
    const privatePrefix = `restore-materialize-${sha256Hex(operation.operationId)}.tmp-`;
    const suffix = /^\d+-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
    for (let index = 0; index < privateNames.length; index += 1) {
      const name = privateNames[index];
      // NTFS resolves mixed-case aliases. Neither a case-only rename nor a
      // change to the hexadecimal UUID's case may bypass the pending gate.
      const candidate = process.platform === "win32" ? stringToLowerCase(name) : name;
      if (stringStartsWith(candidate, privatePrefix)
        && regexTest(suffix, stringSlice(candidate, privatePrefix.length))) {
        fail("Historical restore has an unresolved private temporary", "restore_local_materialization_missing");
      }
    }
  }

  async stageExisting(target, customTrashTarget = null) {
    // No Files On-Demand caller may move cached bytes into legacy pathname
    // trash until an independently rooted native mutation session exists.
    // Deny BEFORE the mode-fence helper can itself write an ever-FOD marker
    // under a foreign process lock. This is a negative fence, not custody.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this)) denyUntrustedNativeEviction();
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    // A public caller may pass an absolute source. Never stage a file from
    // outside this root, even when the trash destination itself is contained.
    // This rejects static escapes, NOT concurrent same-SID ancestor swaps.
    const safeTarget = await containedAbsolute(this.rootDir, target, true);
    if (!(await exists(safeTarget))) return null;
    if (hasNativeCustody(this)) {
      const session = NATIVE_ROOT_SESSIONS.get(this);
      session.openChildDirectory(".rootark-trash");
      const trashTarget = customTrashTarget || path.join(this.rootDir, ".rootark-trash", `${Date.now()}-${crypto.randomUUID()}-${path.basename(safeTarget)}`);
      await containedAbsolute(this.rootDir, trashTarget, true);
      const relSrc = path.relative(this.rootDir, safeTarget).split(path.sep).join("/");
      const relDst = path.relative(this.rootDir, trashTarget).split(path.sep).join("/");
      session.renameNoReplace(relSrc, relDst);
      session.syncDirectory(".rootark-trash");
      return trashTarget;
    }
    const trashDir = path.join(this.rootDir, ".rootark-trash");
    await fsp.mkdir(trashDir, { recursive: true });
    await containedAbsolute(this.rootDir, trashDir, false);
    const trashTarget = customTrashTarget || path.join(trashDir, `${nativeDateNow()}-${nativeRandomUUID()}-${path.basename(safeTarget)}`);
    await containedAbsolute(this.rootDir, trashTarget, true);
    await fsp.rename(safeTarget, trashTarget);
    return trashTarget;
  }

  async stageHistoricalRestore(target, relative, expectedHash) {
    const present = await exists(target);
    if (expectedHash === null) {
      if (present) fail("Historical restore would overwrite a new local file", "restore_local_conflict");
      return null;
    }
    if (!present) fail("Historical restore would overwrite an unsent local deletion", "restore_local_conflict");
    let before;
    try {
      before = await fsp.lstat(target, { bigint: true });
      const current = await readContainedFile(this.rootDir, relative, before);
      if (sha256Hex(current) !== expectedHash) {
        fail("Historical restore would overwrite unsent local edits", "restore_local_conflict");
      }
    } catch (error) {
        if (ownDataValue(error, "code") === "restore_local_conflict") throw error;
      fail("Historical restore target changed before replacement", "restore_local_conflict");
    }
    const staged = await this.stageExisting(target);
    if (!staged) fail("Historical restore target disappeared", "restore_local_conflict");
    let unchanged = false;
    try {
      // Bind the moved inode to an open descriptor before pathname checks.
      // The attacker must never replace a checked pathname to change bytes
      // chosen for historical restore or to bypass rollback protections.
      await containedAbsolute(this.rootDir, staged, false);
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0)
        | (fs.constants.O_NONBLOCK || 0);
      const handle = await fsp.open(staged, flags);
      try {
        const opened = await handle.stat({ bigint: true });
        const after = await fsp.lstat(staged, { bigint: true });
        // Windows rename may legitimately change ctimeNs. Verify stable
        // inode, size, mtime, birthtime and mode on both FD and pathname.
        unchanged = opened.isFile() && !opened.isSymbolicLink()
          && after.isFile() && !after.isSymbolicLink()
          && opened.nlink === 1n && after.nlink === 1n
          && sameFileIdentity(before, opened) && sameFileIdentity(opened, after)
          && before.size === opened.size && opened.size === after.size
          && before.mtimeNs === opened.mtimeNs && opened.mtimeNs === after.mtimeNs
          && before.birthtimeNs === opened.birthtimeNs && opened.birthtimeNs === after.birthtimeNs
          && before.mode === opened.mode && opened.mode === after.mode;
        if (unchanged) {
          const bytes = await handle.readFile();
          try {
            const readEnd = await handle.stat({ bigint: true });
            const pathEnd = await fsp.lstat(staged, { bigint: true });
            unchanged = sameFileVersion(opened, readEnd)
              && sameFileVersion(readEnd, pathEnd)
              && sha256Hex(bytes) === expectedHash;
          } finally { zeroBuffer(bytes); }
        }
      } finally { await handle.close(); }
    } catch { /* Reject unexpected staging identity and preserve the old bytes. */ }
    if (!unchanged) {
      // Return a concurrently *edited* original inode to its vacant path
      // (no-replace link) so the next sync cannot read the vacated path as a
      // local DELETE and tombstone the user's file remotely. A staged name
      // that now names a different (substituted) inode is never linked back
      // or unlinked; it stays in trash for manual recovery.
      let ours = false;
      try {
        const stagedNow = await fsp.lstat(staged, { bigint: true });
        ours = stagedNow.isFile() && !stagedNow.isSymbolicLink() && stagedNow.nlink === 1n
          && sameFileIdentity(before, stagedNow);
      } catch { ours = false; }
      if (ours) await this.replaceStagedIfVacant(staged, target);
      fail("Historical restore target changed during replacement", "restore_local_conflict");
    }
    return staged;
  }

  async replaceStagedIfVacant(staged, target) {
    try {
      // A hard link claims an absent path atomically; unlike rename, it never
      // replaces another writer's file. The staged bytes remain if it fails.
      await fsp.link(staged, target);
      await fsp.unlink(staged);
    } catch { /* Retain the staged data for manual recovery when path is occupied. */ }
  }

  async stageCleanTrackedFile(relativePath, tracked, customTrashTarget = null) {
    // Checking a path before stageExisting is insufficient: a local writer
    // may change it before the rename. Verify the staged inode and bytes too,
    // restoring the changed file instead of admitting a remote overwrite.
    if (!tracked || !/^[a-f0-9]{64}$/.test(tracked.hash || "")) {
      fail("Tracked cache has no verified content hash", "local_changes_pending");
    }
    const source = await contained(this.rootDir, relativePath, true);
    const before = await fsp.lstat(source, { bigint: true }).catch((error) => {
      if (error.code === "ENOENT") fail("Tracked local source disappeared", "local_changes_pending");
      throw error;
    });
    const contents = await readContainedFile(this.rootDir, relativePath, before);
    if (crypto.createHash("sha256").update(contents).digest("hex") !== tracked.hash) {
      fail("Tracked local source has unsynced changes", "local_changes_pending");
    }
    const staged = await this.stageExisting(source, customTrashTarget);
    if (!staged) fail("Tracked local source disappeared during staging", "local_changes_pending");
    try {
      await containedAbsolute(this.rootDir, staged, false);
      const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
      const handle = await fsp.open(staged, flags);
      try {
        const opened = await handle.stat({ bigint: true });
        if (!opened.isFile() || opened.nlink !== 1n || !sameFileIdentity(before, opened)) {
          fail("Tracked local source changed during staging", "local_changes_pending");
        }
        const stagedBytes = await handle.readFile();
        const openedAfterRead = await handle.stat({ bigint: true });
        const stagedAfterRead = await fsp.lstat(staged, { bigint: true });
        if (!sameFileVersion(opened, openedAfterRead)
          || !sameFileVersion(openedAfterRead, stagedAfterRead)
          || stagedAfterRead.isSymbolicLink()
          || crypto.createHash("sha256").update(stagedBytes).digest("hex") !== tracked.hash) {
          fail("Tracked local source changed during staging", "local_changes_pending");
        }
      } finally {
        await handle.close();
      }
    } catch {
      await this.restoreStagedTrackedFile(relativePath, staged);
      fail("Tracked local source changed during staging", "local_changes_pending");
    }
    return staged;
  }

  async restoreStagedTrackedFile(relativePath, staged) {
    const source = await contained(this.rootDir, relativePath, true);
    // A concurrently recreated path belongs to the local writer. Keep its
    // predecessor in trash for recovery instead of overwriting new user bytes.
    if (await exists(source)) fail("Local source was recreated; staged copy retained", "local_changes_pending");
    try {
      // Atomic no-clobber restoration: a writer may recreate source between
      // the check above and publication, and rename() would replace it.
      await fsp.link(staged, source);
      await fsp.unlink(staged).catch(() => {});
    } catch {
      fail("Cannot restore staged local source; recoverable copy retained", "local_changes_pending");
    }
  }
  async apply(operation, summary = null) {
    return this.withMutationLock(() => this._apply(operation, summary));
  }

  async _apply(operation, summary = null, beforeHydrationWrite = null, tombstoneSourceOverride = null, historicalRestoreHash = undefined) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    operation = envelopeCopy(operation);
    // Incoming authenticated DELETE/tombstone is not independent authority
    // to stage or unlink cached bytes when the native root is unavailable.
    // This also protects direct _apply() callers, not just public apply().
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && (operation.operation === "delete" || operation.tombstone)) {
      denyUntrustedNativeSignedDelete();
    }
    const verifiedFreshDigest = await this.verifyIncomingOperation(operation, { preObserve: false });
    const key = await this.keyFor(operation);
    const plaintext = protocol.decryptPayload(operation, key);
    const incomingMetadata = operation.metadata || {};
    if (!incomingMetadata.path) fail("Sync operation path is required", "unsafe_path");
    const canonicalSourcePath = incomingMetadata.sourcePath
      ? await canonicalRelativePath(this.rootDir, incomingMetadata.sourcePath)
      : null;
    let canonicalPath = await canonicalRelativePath(this.rootDir, incomingMetadata.path);
    const requestedPath = incomingMetadata.path;
    const sourceName = canonicalSourcePath ? path.posix.basename(canonicalSourcePath) : null;
    const requestedName = path.posix.basename(requestedPath);
    const requestedCaseOnlyMove = process.platform === "win32" && operation.operation === "move"
      && typeof incomingMetadata.sourcePath === "string"
      && stringToLowerCase(incomingMetadata.sourcePath) === stringToLowerCase(requestedPath)
      && incomingMetadata.sourcePath !== requestedPath;
    if (process.platform === "win32" && operation.operation === "move" && canonicalSourcePath
      && stringToLowerCase(canonicalSourcePath) === stringToLowerCase(canonicalPath)
      && stringToLowerCase(sourceName) === stringToLowerCase(requestedName) && sourceName !== requestedName) {
      canonicalPath = path.posix.join(path.posix.dirname(canonicalSourcePath), path.posix.basename(incomingMetadata.path));
    }
    const metadata = {
      ...incomingMetadata,
      path: canonicalPath,
      ...(canonicalSourcePath ? { sourcePath: canonicalSourcePath } : {}),
    };
    operation = { ...operation, metadata };
    const configuredMetadata = internalRootMetadata(
      this.rootDir, this.snapshotPath, this.journal?.filePath);
    if (isReservedHistoricalControlTempInMetadata(metadata.path, configuredMetadata)
      || isReservedHistoricalControlTempInMetadata(metadata.sourcePath, configuredMetadata)) {
      fail("Remote operation targets reserved local sync metadata", "unsafe_path");
    }
    const target = await contained(this.rootDir, metadata.path, true);
    // A cached-source MOVE or occupied destination would invoke legacy
    // pathname rename/staging. Deny before journal admission, even when the
    // source bytes are clean. An absent-source MOVE is also denied by the
    // unconditional native-required inbound fence below, even if signed;
    // no branch here authorizes RootSession custody.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && operation.operation === "move") {
      if (await exists(target)) denyUntrustedNativeEviction();
      const trackedSource = activeFileIdentityPath(this.snapshot.files, operation, metadata.path);
      for (const sourcePath of new Set([metadata.sourcePath, trackedSource].filter(Boolean))) {
        if (await exists(await contained(this.rootDir, sourcePath, true))) denyUntrustedNativeEviction();
      }
    }
    // A directory's path may also change through a signed UPDATE, not just a
    // MOVE. The legacy UPDATE branch may physically rename the entire cached
    // subtree based on the mutable snapshot AFTER multiple awaits. Checking
    // source absence now would be a new TOCTOU: a same-SID/UID writer could
    // create the tracked source later and turn this into a destructive rename.
    // Deny ALL native-required directory UPDATEs until a real trusted native
    // RootSession implements this operation. Even signed CREATE of an absent
    // directory is denied by the native-required inbound fence below.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && operation.operation === "update"
      && metadata.contentType === "inode/directory") {
      denyUntrustedNativeEviction();
    }
    // A signed operation may target a directory which contains a device-local
    // pinned file. stageExisting() moves whole directory trees, so check every
    // path it could remove or relocate BEFORE recording admission or touching
    // the filesystem. Use portable case-folding even on POSIX: a source made
    // on Linux must not become destructive if replayed on Windows.
    const protectedPaths = nativeObjectValues(this.snapshot.pinnedFiles || {});
    const affectedPaths = [metadata.path];
    if (operation.operation === "move" && metadata.sourcePath) {
      affectedPaths.push(metadata.sourcePath);
    }
    if (["update", "move", "delete"].includes(operation.operation)) {
      for (const [relativePath, entry] of nativeObjectEntries(this.snapshot.files)) {
        if (entry && !entry.deleted && entry.objectId === operation.objectId
          && entry.fileId === operation.fileId) affectedPaths.push(relativePath);
      }
    }
    const pinnedDescendant = protectedPaths.some((pin) => affectedPaths.some((candidate) =>
      pin.path.toLowerCase().startsWith(`${candidate.toLowerCase()}/`)));
    // A signed CREATE can register an existing directory after child hydration
    // without replacing it. Never allow a case-distinct alias, conflicting
    // tracked identity or non-directory target to bypass pin protection.
    let existingAncestorCreate = false;
    if (pinnedDescendant && operation.operation === "create"
      && !operation.tombstone && !metadata.sourcePath
      && metadata.contentType === "inode/directory") {
      const ancestorPrefix = `${metadata.path}/`;
      const sameSpelling = protectedPaths.every((pin) =>
        !pin.path.toLowerCase().startsWith(ancestorPrefix.toLowerCase())
        || pin.path.startsWith(ancestorPrefix));
      const existing = nativeObjectEntries(this.snapshot.files).find(([relative]) =>
        relative.toLowerCase() === metadata.path.toLowerCase());
      if (sameSpelling && (!existing || (!existing[1].deleted && existing[1].directory
        && existing[1].objectId === operation.objectId && existing[1].fileId === operation.fileId))) {
        let stats;
        try { stats = await fsp.lstat(target); }
        catch (error) { if (error.code !== "ENOENT") throw error; }
        existingAncestorCreate = Boolean(stats?.isDirectory() && !stats.isSymbolicLink());
      }
    }
    if (pinnedDescendant && !existingAncestorCreate) {
      fail("A pinned file is inside a directory affected by the signed operation", "file_pinned");
    }
    if (operation.operation === "delete" || operation.tombstone) {
      const pin = this.snapshot.pinnedFiles?.[pinnedKey(operation.objectId)];
      const deletionSource = tombstoneSourceOverride
        || (this.snapshot.files[metadata.path] && !this.snapshot.files[metadata.path].deleted
          && this.snapshot.files[metadata.path].objectId === operation.objectId
          && this.snapshot.files[metadata.path].fileId === operation.fileId ? metadata.path : null)
        || activeIdentityPath(this.snapshot.files, operation, metadata.path)
        || activeFileIdentityPath(this.snapshot.files, operation, metadata.path);
      const trackedDeletion = deletionSource ? this.snapshot.files[deletionSource] : null;
      if (pin && (pin.fileId === operation.fileId
        || (trackedDeletion && !trackedDeletion.deleted
          && trackedDeletion.objectId === pin.objectId && trackedDeletion.fileId === pin.fileId)
        || (tombstoneSourceOverride && pathsEqual(pin.path, tombstoneSourceOverride)))) {
        fail("Pinned file must be unpinned before applying a remote delete", "file_pinned");
      }
    }
    if (["create", "update", "move"].includes(operation.operation)
      && protectedPaths.some((pin) =>
        pin.path.toLowerCase() === metadata.path.toLowerCase()
        && (pin.objectId !== operation.objectId || pin.fileId !== operation.fileId
          || metadata.contentType === "inode/directory"))) {
      // Guard the destination BEFORE the first journal observation, mkdir,
      // stageExisting or rename. Signed operations from another object can
      // never replace a device-pinned target, even via direct apply() or
      // when Files-On-Demand is disabled on the reopened client.
      fail("A pinned file owns the destination path", "file_pinned");
    }
    // A native-required inbound mutation must not reach journal admission,
    // recursive parent creation, stageExisting or replace-capable JS rename.
    // Browsing and full signed reads remain possible; the positive publish
    // path requires independent native root custody and no-replace semantics.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this)) denyUntrustedNativeInboundPublish();
    // Incoming remote operations require a durable pre-observation before
    // local mutation. A locally staged historical restore instead has its
    // exact signed outbox journaled BEFORE this call, and its materialization
    // is recorded separately. No remote admission has happened yet: only the
    // later independent physical witness + CURRENT CAS may atomically admit
    // it. Do not allocate an observation slot for that local materialization.
    const locallyStagedRestore = historicalRestoreHash !== undefined
      && stringStartsWith(operation.operationId, "histrestore-");
    if (verifiedFreshDigest && !locallyStagedRestore) {
      markNativeRootMutationAttempt(this);
      await this.journal.observeAdmission(operation.operationId, verifiedFreshDigest);
      markNativeRootMutationCompleted(this);
    }
    let cleanupPath = null;
    // A directory CREATE (or a newly created parent) can be just as unsafe
    // as a file rename when the later snapshot checkpoint fails. Keep this
    // local to the trusted mutation pass; it cannot grant replay authority.
    let inboundCacheChanged = false;
    let privatePublishedTemp = null;
    const ensureInboundParent = async () => {
      try {
        const created = await fsp.mkdir(path.dirname(target), { recursive: true });
        if (created !== undefined) inboundCacheChanged = true;
      } catch (error) {
        // Recursive mkdir may create one or more intermediate ancestors and
        // then reject before returning the first created path. We cannot
        // safely prove non-mutation from that rejection, so quarantine even
        // when EIO occurs before the final child directory exists.
        inboundCacheChanged = true;
        throw error;
      }
    };
    try {
    if (operation.operation === "delete" || operation.tombstone) {
      const priorAtTarget = this.snapshot.files[metadata.path];
      const targetMatchesIdentity = priorAtTarget && !priorAtTarget.deleted
        && priorAtTarget.objectId === operation.objectId && priorAtTarget.fileId === operation.fileId;
      // Only the verified on-demand tombstone path can bypass fileId equality:
      // an authenticated successor can legitimately rotate F0 -> F1.
      if (tombstoneSourceOverride && (!beforeHydrationWrite
        || this.snapshot.files[tombstoneSourceOverride]?.objectId !== operation.objectId
        || this.snapshot.files[tombstoneSourceOverride]?.deleted)) {
        fail("Tracked tombstone source changed", "local_changes_pending");
      }
      const sourcePath = tombstoneSourceOverride || (targetMatchesIdentity ? metadata.path
        : (activeIdentityPath(this.snapshot.files, operation, metadata.path)
          || activeFileIdentityPath(this.snapshot.files, operation, metadata.path)));
      if (!sourcePath) {
        delete this.snapshot.remoteOnly[operation.objectId];
        await this.persistSnapshot();
        return verifiedFreshDigest;
      }
      cleanupPath = sourcePath;
      const pathOccupiedByOther = priorAtTarget && !priorAtTarget.deleted
        && (priorAtTarget.objectId !== operation.objectId || priorAtTarget.fileId !== operation.fileId);
      // An on-demand tombstone retires only the verified selected cache name.
      // Its signed remote path may have moved outside our selection or be
      // occupied by a different local object since the original hydration.
      const tombstonePath = (tombstoneSourceOverride || pathOccupiedByOther) ? sourcePath : metadata.path;
      const deleteTarget = await contained(this.rootDir, sourcePath, true);
      if (beforeHydrationWrite) await beforeHydrationWrite();
      if (tombstoneSourceOverride) {
        await this.stageCleanTrackedFile(sourcePath, this.snapshot.files[sourcePath]);
      } else {
        await this.stageExisting(deleteTarget);
      }
      this.rememberOperation({ ...operation, metadata: { ...metadata, path: tombstonePath } }, undefined, sourcePath);
    } else if (operation.operation === "move") {
      if (!metadata.sourcePath) fail("Move source path is required", "unsafe_path");
      if (metadata.sourcePath === metadata.path && !requestedCaseOnlyMove) fail("Move source and destination must differ", "move_source_missing");
      const priorAtSource = this.snapshot.files[metadata.sourcePath];
      const sourceMatchesIdentity = priorAtSource && !priorAtSource.deleted && !priorAtSource.directory
        && priorAtSource.objectId === operation.objectId && priorAtSource.fileId === operation.fileId;
      const sourcePath = sourceMatchesIdentity ? metadata.sourcePath
        : activeFileIdentityPath(this.snapshot.files, operation, metadata.path);
      cleanupPath = sourcePath;
      const source = sourcePath ? await contained(this.rootDir, sourcePath, true) : null;
      const sourceExists = source ? await exists(source) : false;
      const movePayload = protocol.decodeMovePayload(plaintext, key);
      if (!sourceExists && movePayload === null) fail("Moved file is unavailable and the operation has no recovery payload", "move_source_missing");
      await ensureInboundParent();
      await containedAbsolute(this.rootDir, path.dirname(target), false);
      if (beforeHydrationWrite) await beforeHydrationWrite();
      let hash;
      if (sourceExists && beforeHydrationWrite) {
        // The cached source may be a clean revision A, while a later signed
        // UPDATE and MOVE already carry revision B. Preserve A in trash, then
        // publish only the authenticated MOVE payload. Never rename A into
        // B or overwrite a local writer's newly created destination.
        const stagedSource = await this.stageCleanTrackedFile(
          sourcePath, this.snapshot.files[sourcePath]);
        try {
          if (await exists(target)) fail("Moved destination was occupied locally", "local_changes_pending");
          // Keep in-flight verified MOVE plaintext outside the sync scanner,
          // even if this process stops before the no-replace hardlink.
          const moveTempDir = path.join(this.rootDir, ".rootark-trash");
          await fsp.mkdir(moveTempDir, { recursive: true, mode: 0o700 });
          await containedAbsolute(this.rootDir, moveTempDir, false);
          const temporary = path.join(moveTempDir, `.rootark-move-${crypto.randomUUID()}`);
          try {
            await fsp.writeFile(temporary, movePayload, { mode: 0o600, flag: "wx" });
            // Hard-link publication is exclusive (no replace), unlike rename
            // on platforms where an intervening local file could be clobbered.
            try {
              await fsp.link(temporary, target);
              privatePublishedTemp = temporary;
            }
            catch (error) {
              if (await exists(target)) fail("Local destination appeared before MOVE publication", "local_changes_pending");
              throw error;
            }
          } finally {
            // Do not drop the last extra link before persistSnapshot().
            // Failures before link still remove their uncommitted private temp.
            if (privatePublishedTemp !== temporary) await fsp.rm(temporary, { force: true });
          }
        } catch (error) {
          await this.restoreStagedTrackedFile(sourcePath, stagedSource);
          throw error;
        }
        hash = crypto.createHash("sha256").update(movePayload).digest("hex");
      } else if (sourceExists) {
        if (source !== target) {
          const sameWindowsPath = process.platform === "win32"
            && stringToLowerCase(path.resolve(source)) === stringToLowerCase(path.resolve(target));
          if (!sameWindowsPath && await exists(target)) {
            inboundCacheChanged = true;
            await this.stageExisting(target);
          }
          // The OS rename may succeed and still surface an EIO to the caller.
          // Once it is attempted, a rejection cannot prove no disk mutation.
          inboundCacheChanged = true;
          await fsp.rename(source, target);
        }
        const movedStats = await fsp.lstat(target, { bigint: true });
        if (movedStats.isFile()) hash = sha256Hex(await readContainedFile(this.rootDir, metadata.path, movedStats));
      } else {
        // Preserve the original denial-before-write ordering when a MOVE
        // would replace existing FOD bytes: native custody must refuse it
        // without first creating a speculative payload temporary.
        if (await exists(target)) await this.stageExisting(target);
        await publishInboundPayload(target, movePayload, null,
          () => { inboundCacheChanged = true; });
        hash = sha256Hex(movePayload);
      }
      this.rememberOperation(operation, hash, sourcePath);
    } else {
      await ensureInboundParent();
      await containedAbsolute(this.rootDir, path.dirname(target), false);
      if (beforeHydrationWrite) await beforeHydrationWrite();
      if (metadata.contentType === "inode/directory") {
        if (existingAncestorCreate) {
          const still = await fsp.lstat(target);
          if (!still.isDirectory() || still.isSymbolicLink()) {
            fail("Pinned ancestor directory changed during admission", "file_pinned");
          }
        }
        const sourcePath = operation.operation === "update" ? activeIdentityPath(this.snapshot.files, operation, metadata.path) : null;
        let relocated = false;
        if (sourcePath) {
          const source = await contained(this.rootDir, sourcePath, true);
          if (await exists(source)) {
            if (!(await fsp.lstat(source)).isDirectory()) fail("Tracked directory identity points to a non-directory", "unsafe_path");
            if (source !== target) {
              if (await exists(target)) {
                inboundCacheChanged = true;
                await this.stageExisting(target);
              }
              inboundCacheChanged = true;
              await fsp.rename(source, target);
            }
            relocated = true;
          }
        }
        if (!relocated && !existingAncestorCreate) {
          try {
            await fsp.mkdir(target, { recursive: false });
            inboundCacheChanged = true;
          } catch (error) {
            if (ownDataValue(error, "code") !== "EEXIST") {
              // An injected/physical I/O failure may follow a successful
              // mkdir syscall but precede its reported completion.
              inboundCacheChanged = true;
              throw error;
            }
            if (!(await fsp.lstat(target)).isDirectory()) {
              inboundCacheChanged = true;
              await this.stageExisting(target);
              await fsp.mkdir(target, { recursive: false });
            }
          }
        }
        // Even when an existing directory was legitimately reused, the
        // durable snapshot must authenticate the new remote identity first.
        // A later failed checkpoint leaves ambiguous cache ancestry.
        inboundCacheChanged = true;
      } else if (historicalRestoreHash !== undefined) {
        if (ownDataOption(this.options, "requireNativeRootSession")) {
          fail("Native root session required for historical restore", "restore_local_conflict");
        }
        // Restore materialization is journaled before this write. A crash or
        // failed cleanup must not leave its plaintext temp in the sync scan:
        // that would look like an independent, unsanctioned CREATE on retry.
        const restoreTempDir = historicalRestoreHash !== undefined
          ? path.join(this.rootDir, ".rootark-trash") : null;
        if (restoreTempDir) {
          await fsp.mkdir(restoreTempDir, { recursive: true, mode: 0o700 });
          await containedAbsolute(this.rootDir, restoreTempDir, false);
        }
        const temporary = restoreTempDir
          ? path.join(restoreTempDir, `restore-materialize-${sha256Hex(operation.operationId)}.tmp-${process.pid}-${nativeRandomUUID()}`)
          : `${target}.tmp-${process.pid}-${nativeRandomUUID()}`;
        if (restoreTempDir) await containedAbsolute(this.rootDir, temporary, true);
        let restoreHandle = null;
        let restoreTempCreated = false;        try {
          if (historicalRestoreHash !== undefined) {
            // A signed historical restore must not acquire a durable
            // "materialized" witness for a file that only reached the OS
            // page cache. Flush the exact plaintext before linking it into
            // the visible directory and before persisting snapshot/journal.
            // Record the exact random pathname BEFORE creating ANY plaintext
            // staging file. A process kill before binding its inode now fails
            // closed on restart instead of treating the temp as a user CREATE.
            await this.journal.recordRestoreStagingIntent(operation, path.basename(temporary));
            restoreHandle = await fsp.open(temporary,
              fs.constants.O_RDWR | fs.constants.O_CREAT | fs.constants.O_EXCL
                | (fs.constants.O_SYNC || 0), 0o600);
            restoreTempCreated = true;
            await restoreHandle.writeFile(plaintext);
            await restoreHandle.sync();
            const physical = await restoreHandle.stat({ bigint: true });
            if (!physical.isFile() || physical.isSymbolicLink()
              || physical.ino === 0n || physical.nlink !== 1n) {
              fail("Historical restore staging file identity is invalid", "unsafe_path");
            }
            const named = await fsp.lstat(temporary, { bigint: true });
            if (!sameFileVersion(physical, named)) {
              fail("Historical restore staging pathname changed", "unsafe_path");
            }
            await this.journal.bindRestoreStagingIdentity(operation,
              path.basename(temporary), {
      dev: bigIntToString(physical.dev), ino: bigIntToString(physical.ino),
              });
          } else {
            await fsp.writeFile(temporary, plaintext, { mode: 0o600 });
          }
          if (historicalRestoreHash !== undefined) {
            const staged = await this.stageHistoricalRestore(target, metadata.path, historicalRestoreHash);
            try {
              if (staged) {
                // The old revision is recoverable in trash only after the
                // trash entry and every newly-created ancestor is durable.
                // Flushing the target parent alone cannot prove rollback.
                await syncDirectoryChain(this.rootDir, path.dirname(staged));
                await syncDirectoryChain(this.rootDir, path.dirname(target));
              }
              // Atomic no-replace materialization; do not clobber files
              // created by another process after the last restore preflight.
              const recordedStage = this.journal.restoreStagingInfo(operation);
              if (!recordedStage || recordedStage.name !== path.basename(temporary)) {
                fail("Restore staging has no durable signed provenance", "restore_local_materialization_missing");
              }
              const beforeLink = await restoreHandle.stat({ bigint: true });
              const namedBeforeLink = await fsp.lstat(temporary, { bigint: true });
              if (!sameFileVersion(beforeLink, namedBeforeLink) || beforeLink.nlink !== 1n
      || bigIntToString(beforeLink.dev) !== recordedStage.dev
      || bigIntToString(beforeLink.ino) !== recordedStage.ino) {
                fail("Restore staged pathname replaced before linking", "restore_local_materialization_missing");
              }
              await fsp.link(temporary, target);
              const linkedStage = await fsp.lstat(temporary, { bigint: true });
              const linkedTarget = await fsp.lstat(target, { bigint: true });
              const openedLinked = await restoreHandle.stat({ bigint: true });
              if (!linkedStage.isFile() || linkedStage.isSymbolicLink()
                || linkedStage.nlink !== 2n || !linkedTarget.isFile()
                || linkedTarget.isSymbolicLink() || linkedTarget.nlink !== 2n
                || !sameFileVersion(linkedStage, linkedTarget)
                || !sameFileVersion(openedLinked, linkedTarget)
      || bigIntToString(linkedStage.dev) !== recordedStage.dev) {
                fail("Linked restore physical identity changed", "restore_local_materialization_missing");
              }
              // historicalRestoreHash identifies the PREVIOUS local bytes;
              // the new payload must match the authenticated decrypted
              // signed operation's plaintext, not that prior local hash.
              if (await hashPinnedRestoredFile(restoreHandle, plaintext.length)
                !== sha256Hex(plaintext)) {
                fail("Linked restore FD differs from signed historical content",
                  "restore_local_materialization_missing");
              }
              // Some Windows filesystems can report a new file index when a
              // second hardlink is created. The exact two-name linked inode
              // must become journal-durable before the alias can be cleaned.
      if (bigIntToString(linkedStage.ino) !== recordedStage.ino) {
                await this.journal.recordLinkedRestoreStagingIdentity(operation,
                  recordedStage.name, recordedStage, {
        dev: bigIntToString(linkedStage.dev), ino: bigIntToString(linkedStage.ino),
                  });
              }
              // Close the verified original FD before unlinking, including on
              // Windows where unlinking an open file can be disallowed.
              await restoreHandle.close();
              restoreHandle = null;
              // Remove the temporary hardlink before the durable parent-dir
              // barrier. Without this, a crash can resurrect an unflushed
              // tmp name and strand an otherwise valid signed outbox on nlink=2.
              await fsp.unlink(temporary);
              // Both the target link and temporary unlink (including .rootark-trash),
              // as well as any freshly created nested parent chain, must become
              // durable before independently committed restore evidence is allowed.
              if (path.dirname(temporary) !== path.dirname(target)) {
                await syncDirectoryChain(this.rootDir, path.dirname(temporary));
              }
              await syncDirectoryChain(this.rootDir, path.dirname(target));
            } catch (error) {
              if (staged) await this.replaceStagedIfVacant(staged, target);
          if (ownDataValue(error, "code") === "EEXIST") fail("Historical restore path was recreated", "restore_local_conflict");
              throw error;
            }
          } else {
            if (await exists(target)) await this.stageExisting(target);
            await fsp.rename(temporary, target);
          }
        } finally {
          // A durable intent is NOT proof of file ownership: O_EXCL may
          // collide with a user-created file after the intent was persisted.
          // Never delete that foreign pathname (or a substituted name).
          let owned = null;
          if (restoreHandle) {
            try { owned = await restoreHandle.stat({ bigint: true }); }
            finally { await restoreHandle.close(); }
          }
          if (historicalRestoreHash === undefined) {
            await nativeReflectApply(nativePromiseCatch, fsp.rm(temporary, { force: true }), [() => {}]);
          } else if (restoreTempCreated) {
            // The temp lives in .rootark-trash, outside the ordinary sync
            // scan. Preserve its signed intent until a verified unlink.
            const current = await nativeReflectApply(nativePromiseCatch,
              fsp.lstat(temporary, { bigint: true }), [(error) => ownDataValue(error, "code") === "ENOENT"
                ? null : nativePromiseReject(error)]);
            const pinned = owned || this.journal.restoreStagingInfo(operation);
            const matchesPinned = pinned && current && current.isFile()
              && !current.isSymbolicLink()
        && bigIntToString(current.dev) === (owned ? bigIntToString(owned.dev) : pinned.dev)
        && bigIntToString(current.ino) === (owned ? bigIntToString(owned.ino) : pinned.ino);
            if (matchesPinned) {
              // A failed unlink must preserve the signed staging intent. Do
              // not swallow cleanup errors and then discard provenance while
              // a plaintext temp file can still be discovered by scanFiles().
              await fsp.rm(temporary, { force: true });
            }
            const remaining = await nativeReflectApply(nativePromiseCatch,
              fsp.lstat(temporary, { bigint: true }), [(error) => ownDataValue(error, "code") === "ENOENT"
                ? null : nativePromiseReject(error)]);
            if (remaining) {
              fail("Historical restore staging cleanup is incomplete; explicit recovery is required",
                "restore_local_materialization_missing");
            }
          }
        }
      } else {
        // A failed target preflight must not quarantine a clean existing
        // parent merely because an inert reserved temporary was created.
        // Conversely, an actual rename may complete before reporting EIO:
        // the target-publication callback flips the negative latch BEFORE
        // entering the potentially mutating syscall, not after its result.
        let customTrashTarget = null;
        const trackedTarget = beforeHydrationWrite && operation.operation === "update"
          ? this.snapshot.files[metadata.path] : null;
        if (!this.requireNativeRootRecovery && trackedTarget && !trackedTarget.deleted && !trackedTarget.directory
          && trackedTarget.objectId === operation.objectId && trackedTarget.fileId === operation.fileId) {
          const trashDir = path.join(this.rootDir, ".rootark-trash");
          await fsp.mkdir(trashDir, { recursive: true });
          await containedAbsolute(this.rootDir, trashDir, false);
          const stagedName = `stage-${crypto.randomUUID()}.tmp`;
          customTrashTarget = path.join(trashDir, stagedName);
          this.snapshot.pendingHydrations = [{
            path: metadata.path,
            stagedName,
            hash: trackedTarget.hash || "",
            tempName: null,
            targetPath: metadata.path,
          }];
          await this.persistSnapshot();
        }
        if (hasNativeCustody(this)) {
          const session = NATIVE_ROOT_SESSIONS.get(this);
          const parentRel = path.posix.dirname(metadata.path);
          if (parentRel && parentRel !== ".") session.openChildDirectory(parentRel);
          const tmpName = `${INBOUND_PAYLOAD_TEMP_PREFIX}${process.pid}-${crypto.randomUUID()}`;
          const tmpRel = parentRel && parentRel !== "." ? `${parentRel}/${tmpName}` : tmpName;
          session.createExclusiveFile(tmpRel, Buffer.from(plaintext));
          try {
            if (await exists(target)) await this.stageExisting(target, customTrashTarget);
            inboundCacheChanged = true;
            session.renameNoReplace(tmpRel, metadata.path);
            session.syncDirectory(parentRel === "." ? "" : parentRel);
          } catch (error) {
            try { session.removeEntry(tmpRel); } catch { /* best-effort cleanup */ }
            throw error;
          }
        } else {
          await publishInboundPayload(target, plaintext,
            async () => { if (await exists(target)) await this.stageExisting(target, customTrashTarget); },
            () => { inboundCacheChanged = true; });
        }
      }
      if (operation.operation === "update" && metadata.contentType !== "inode/directory") {
        const relocated = activeFileIdentityPath(this.snapshot.files, operation, metadata.path);
        if (relocated && !pathsEqual(relocated, metadata.path)) {
          cleanupPath = relocated;
          const src = await contained(this.rootDir, relocated, true);
          if (await exists(src)) await this.stageExisting(src);
        }
      }
      this.rememberOperation(operation, sha256Hex(plaintext),
        cleanupPath || undefined);
    }
    if ((operation.operation === "move" || operation.operation === "update") && cleanupPath) {
      await this.pruneEmptyUntrackedParents(path.dirname(await contained(this.rootDir, cleanupPath, true)));
    } else if (operation.operation === "delete" || operation.tombstone) {
      await this.pruneEmptyUntrackedParents(path.dirname(await contained(this.rootDir, cleanupPath || metadata.path, true)));
    }
    delete this.snapshot.pendingHydrations;
    await this.persistSnapshot();
    // The durable snapshot now binds the visible bytes to their remote
    // identity. Only now may the private hardlink alias be removed. If
    // persistence or cleanup fails, do not claim hydration success; leaving
    // the alias prevents the scanner from queuing an unauthorized CREATE.
    if (privatePublishedTemp) await fsp.rm(privatePublishedTemp, { force: true });
    if (summary) summary.applied = (summary.applied || 0) + 1;
    return verifiedFreshDigest;
    } catch (error) {
      // A successful rename, directory CREATE or newly created ancestor
      // followed by any failed local checkpoint is indeterminate. Retain
      // .rootark-sync.lock: a subsequent sync pass must not mistake incoming
      // cache bytes or directories for a signed local CREATE.
      // This does NOT cure the earlier target-overwrite race or allow a cold
      // operator to trust the same-SID root without native custody.
      if (this.requireNativeRootRecovery && inboundCacheChanged) {
        INDETERMINATE_FOD_INBOUND.add(this);
      }
      throw error;
    }
  }

  // Only for a required-v2, zero-PREPARE genesis under the exclusive root
  // mutation lock. Unlike scanFiles(), this walks every physical cache path
  // without isSelected()/needsTraversal() and rejects untracked entries.
  // The extra conservative checks never grant a server-side DELETE.
  async scanPhysicalCacheForEvictionRecovery() {
    const root = this.rootDir;
    const internal = internalRootMetadata(root, this.snapshotPath, this.journal?.filePath);
    const expected = new Set();
    const parents = new Set();
    for (const [relative, item] of Object.entries(this.snapshot.files)) {
      if (!item || item.deleted) continue;
      protocol.safeRelativePath(relative, "path");
      expected.add(relative);
      let ancestor = path.posix.dirname(relative);
      while (ancestor !== ".") {
        parents.add(ancestor);
        ancestor = path.posix.dirname(ancestor);
      }
    }
    const scanned = Object.create(null);
    const emptyHash = crypto.createHash("sha256").update(Buffer.alloc(0)).digest("hex");
    let visited = 0;
    const walk = async (directory, prefix = "") => {
      const before = await fsp.lstat(directory, { bigint: true });
      if (!before.isDirectory() || before.isSymbolicLink() || before.ino === 0n) {
        fail("Unsafe physical cache directory during eviction recovery", "invalid_snapshot");
      }
      const names = new Set();
      let directoryCount = 0;
      for await (const entry of await fsp.opendir(directory)) {
        if (++directoryCount > 16384) {
          fail("Physical recovery directory capacity exceeded", "invalid_snapshot");
        }
        if (++visited > EVICTION_LEDGER_MAX * 2) {
          fail("Physical recovery traversal capacity exceeded", "invalid_snapshot");
        }
        const folded = entry.name.toLowerCase();
        if (names.has(folded)) fail("Ambiguous physical casefold alias in cache", "invalid_snapshot");
        names.add(folded);
        // Failed same-volume inbound publishes may leave a leaf below a
        // selected directory. This pre-existing reserved control prefix is
        // not user content or signed recovery authority, but other untracked
        // entries must still fail closed. Do not follow a link or skip a
        // directory under the reserved prefix.
        if (folded.startsWith(INBOUND_PAYLOAD_TEMP_PREFIX)) {
          if (!entry.name.startsWith(INBOUND_PAYLOAD_TEMP_PREFIX)) {
            fail("Ambiguous inbound temporary cache prefix", "invalid_snapshot");
          }
          const inert = await fsp.lstat(path.join(directory, entry.name), { bigint: true });
          if (!inert.isFile() || inert.isSymbolicLink() || inert.ino === 0n
            || inert.nlink !== 1n) {
            fail("Unsafe inbound temporary during physical recovery", "invalid_snapshot");
          }
          continue;
        }
        if (!prefix) {
          const internalName = internal.names.find((name) => name.toLowerCase() === folded);
          if (internalName) {
            if (entry.name !== internalName) fail("Ambiguous internal cache entry", "invalid_snapshot");
            continue;
          }
          if (internal.prefixes.some((name) => folded.startsWith(name.toLowerCase()))) {
            if (!internal.prefixes.some((name) => entry.name.startsWith(name))) {
              fail("Ambiguous internal cache prefix", "invalid_snapshot");
            }
            continue;
          }
        }
        const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
        protocol.safeRelativePath(relative, "path");
        if (!expected.has(relative) && !parents.has(relative)) {
          fail("Untracked physical path during eviction recovery", "invalid_snapshot");
        }
        const target = path.join(directory, entry.name);
        await containedAbsolute(root, target, false);
        const stats = await fsp.lstat(target, { bigint: true });
        if (stats.isSymbolicLink() || stats.ino === 0n) {
          fail("Unsafe cache link during eviction recovery", "invalid_snapshot");
        }
        if (stats.isDirectory()) {
          await walk(target, relative);
          if (expected.has(relative)) {
            scanned[relative] = { directory: true, hash: emptyHash };
          }
        } else if (stats.isFile()) {
          if (!expected.has(relative)) {
            fail("Untracked physical file during eviction recovery", "invalid_snapshot");
          }
          const bytes = await readContainedFile(root, relative, stats);
          scanned[relative] = { directory: false,
            hash: crypto.createHash("sha256").update(bytes).digest("hex") };
        } else {
          fail("Unsupported physical cache entry during eviction recovery", "invalid_snapshot");
        }
      }
      const after = await fsp.lstat(directory, { bigint: true });
      if (!sameFileVersion(before, after)) {
        fail("Physical cache directory changed during recovery", "invalid_snapshot");
      }
    };
    await walk(root);
    return scanned;
  }

  async scanFiles() {
    const result = {};
    const internal = internalRootMetadata(
      this.rootDir, this.snapshotPath, this.journal?.filePath);
    const emptyHash = sha256Hex(nativeBufferAlloc(0));
    const walk = async (directory, prefix = "") => {
      let hasSyncEntries = false;
      for (const entry of await fsp.readdir(directory, { withFileTypes: true })) {
        let internalName = false;
        if (prefix === "") {
          const normalizedEntryName = stringToLowerCase(entry.name);
          for (let index = 0; index < internal.names.length; index += 1) {
            if (stringToLowerCase(internal.names[index]) === normalizedEntryName) internalName = true;
          }
          for (let index = 0; index < internal.prefixes.length; index += 1) {
            if (stringStartsWith(normalizedEntryName, stringToLowerCase(internal.prefixes[index]))) internalName = true;
          }
        }
        if (internalName) continue;
        if (stringStartsWith(entry.name, ".rootark-put-") || stringStartsWith(entry.name, ".rootark-move-")) continue;
        const relative = prefix ? `${prefix}/${entry.name}` : entry.name;
        try { protocol.safeRelativePath(relative, "path"); } catch { continue; }
        const target = path.join(directory, entry.name);
        await containedAbsolute(this.rootDir, target, false);
        if (entry.isDirectory()) {
          if (!this.needsTraversal(relative)) continue;
          const childHasSyncEntries = await walk(target, relative);
          const prior = this.snapshot.files[relative];
          if (this.selectedPaths === null
            ? (!childHasSyncEntries || (prior && !prior.deleted && prior.directory))
            : (this.isSelected(relative) && (!childHasSyncEntries || (prior && !prior.deleted && prior.directory)))) {
            result[relative] = { hash: emptyHash, size: 0, directory: true };
          }
          if (childHasSyncEntries || this.isSelected(relative) || this.selectedPaths === null) hasSyncEntries = true;
        } else if (entry.isFile() && this.isSelected(relative)) {
          const data = await readContainedFile(this.rootDir, relative);
          result[relative] = { hash: sha256Hex(data), size: data.length, directory: false };
          hasSyncEntries = true;
        }
      }
      return hasSyncEntries;
    };
    await walk(this.rootDir);
    return result;
  }

  async pruneEmptyUntrackedParents(directory) {
    // Public/direct callers must not delete an ancestor created by an
    // uncheckpointed inbound FOD operation while the root is quarantined.
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    // A previously opened legacy instance must not prune physical cache paths
    // after another instance has durably marked this root as Files On-Demand.
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    const root = path.resolve(this.rootDir);
    let current = path.resolve(directory);
    while (current !== root && stringStartsWith(current, `${root}${path.sep}`)) {
      await containedAbsolute(root, current, true);
    const relativeParts = stringSplit(path.relative(root, current), path.sep);
    let relative = "";
    for (let index = 0; index < relativeParts.length; index += 1) {
      if (index > 0) relative += "/";
      relative += relativeParts[index];
    }
      const prior = this.snapshot.files[relative];
      if (prior && !prior.deleted && prior.directory) break;
      try {
        markNativeRootMutationAttempt(this);
        await fsp.rmdir(current);
      } catch (error) {
        if (ownDataValue(error, "code") === "ENOENT") {
          current = path.dirname(current);
          continue;
        }
          if (nativeReflectApply(nativeArrayIncludes, ["ENOTEMPTY", "EEXIST"], [ownDataValue(error, "code")])) break;
        throw error;
      }
      current = path.dirname(current);
    }
  }

  async reconcileLocal() {
    return this.withMutationLock(() => this._reconcileLocal());
  }

  async assertPinnedLocalTree() {
    const pinned = Object.values(this.snapshot.pinnedFiles || {});
    if (!pinned.length) return;
    // A selected/excluded scan can omit the *actual* pinned inode while still
    // yielding a case-fold alias. Inspect the filesystem namespace independently
    // of picker filters before enqueueing anything or changing the snapshot.
    const root = path.resolve(this.rootDir);
    const rootStats = await fsp.lstat(root);
    if (!rootStats.isDirectory() || rootStats.isSymbolicLink()) {
      fail("Pinned sync root is not an ordinary directory", "unsafe_path");
    }
    const bucketsByDirectory = new Map();
    const buckets = async (directory) => {
      if (bucketsByDirectory.has(directory)) return bucketsByDirectory.get(directory);
      const groups = new Map();
      for (const name of await fsp.readdir(directory)) {
        const key = name.toLowerCase();
        const matches = groups.get(key) || [];
        matches.push(name);
        groups.set(key, matches);
      }
      bucketsByDirectory.set(directory, groups);
      return groups;
    };
    for (const pin of pinned) {
      let directory = root;
      const segments = pin.path.split("/");
      for (const [index, segment] of segments.entries()) {
        const matches = (await buckets(directory)).get(segment.toLowerCase()) || [];
        if (matches.length > 1 || (matches.length === 1 && matches[0] !== segment)) {
          fail("Pinned path has a case-fold directory or file alias", "file_pinned");
        }
        // A genuinely absent pin retains the existing pinned_file_missing
        // handling for selected paths; a hidden excluded pin stays unmodified.
        if (!matches.length) break;
        const target = path.join(directory, segment);
        const stats = await fsp.lstat(target);
        if (stats.isSymbolicLink() || (index === segments.length - 1
          ? !stats.isFile() : !stats.isDirectory())) {
          fail("Pinned path is a symlink or has changed its inode type", "file_pinned");
        }
        directory = target;
      }
    }
  }

  async _reconcileLocal() {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    denyHistoricallyTrackedControlTemp(this.snapshot,
      internalRootMetadata(this.rootDir, this.snapshotPath, this.journal?.filePath));
    for (const operation of await this.journal.recover()) {
      // Private historical restore temps are never syncable user files. Do
      // not infer ownership from their names or silently adopt an orphan.
      if (typeof operation.operationId === "string"
        && stringStartsWith(operation.operationId, "histrestore-")) {
        if (hasHistoricalRestorePhysicalAuthority(this) && typeof operation.metadata?.path === "string") {
          const staging = this.journal.restoreStagingInfo(operation);
          if (staging && staging.dev !== null && staging.ino !== null) {
            try {
              const relative = await canonicalRelativePath(this.rootDir, operation.metadata.path);
              const expected = await this.hashPendingPayload(operation);
              await recoverHistoricalRestoreTempLink(this.rootDir, relative, expected,
                staging, operation.operationId);
            } catch (error) {
              if (ownDataValue(error, "code") !== "ENOENT") throw error;
            }
          }
        }
        await this.assertNoHistoricalRestoreTempResidue(operation);
      }
    }
    const scanned = await this.scanFiles();
    // Keep every scanned spelling when checking pinned regular files. A Map
    // built directly from lowercased entries can let docs/a.txt overwrite a
    // directory at pinned docs/A.txt on case-sensitive filesystems.
    const pinnedPortablePaths = new Set(Object.values(this.snapshot.pinnedFiles || {})
      .map((pin) => pin.path.toLowerCase()));
    const seenPinnedPaths = new Map();
    for (const [relative, file] of Object.entries(scanned)) {
      const key = relative.toLowerCase();
      if (!pinnedPortablePaths.has(key)) continue;
      const previous = seenPinnedPaths.get(key);
      if (file.directory || (previous && previous !== relative)) {
        fail("Pinned regular file has a directory or case-fold path collision", "file_pinned");
      }
      seenPinnedPaths.set(key, relative);
    }
    const current = {};
    const snapshotPathByKey = new NativeMap();
    if (process.platform === "win32") {
    for (const relative of nativeObjectKeys(this.snapshot.files)) {
        const key = pathKey(relative);
        const prior = nativeReflectApply(nativeMapGet, snapshotPathByKey, [key]);
        if (prior && prior !== relative) fail("Ambiguous case-insensitive sync snapshot path", "unsafe_path");
        nativeReflectApply(nativeMapSet, snapshotPathByKey, [key, relative]);
      }
    }
    for (const [relative, file] of nativeObjectEntries(scanned)) {
      const canonical = process.platform === "win32"
        ? nativeReflectApply(nativeMapGet, snapshotPathByKey, [pathKey(relative)]) || relative : relative;
      current[canonical] = file;
    }
    // A local inode/directory at the path of a pinned regular file is not an
    // authorized edit to that identity. Block before enqueuing any operations
    // or persisting a restart-invalid tracked directory beside the pin.
    const currentByPortablePath = new Map(Object.entries(current)
      .map(([relative, entry]) => [relative.toLowerCase(), entry]));
    for (const pin of Object.values(this.snapshot.pinnedFiles || {})) {
      if (currentByPortablePath.get(pin.path.toLowerCase())?.directory) {
        fail("Pinned regular file cannot become a directory", "file_pinned");
      }
    }
    const evictedByPath = new NativeMap();
    for (const item of nativeObjectValues(this.snapshot.remoteOnly)) {
      if (item.reason !== "evicted" || item.deleted || item.directory) continue;
      const key = pathKey(item.path);
      const matches = nativeReflectApply(nativeMapGet, evictedByPath, [key]) || [];
      nativeReflectApply(nativeArrayPush, matches, [item]);
      nativeReflectApply(nativeMapSet, evictedByPath, [key, matches]);
    }
    const protectedPaths = new NativeSet();
    for (const operation of await this.journal.recover()) {
      if (operation.metadata?.path) nativeReflectApply(nativeSetAdd, protectedPaths, [pathKey(operation.metadata.path)]);
      if (operation.metadata?.sourcePath) nativeReflectApply(nativeSetAdd, protectedPaths, [pathKey(operation.metadata.sourcePath)]);
      if (operation.operation === "update" && operation.metadata?.contentType === "inode/directory") {
        const sourcePath = activeIdentityPath(this.snapshot.files, operation, operation.metadata.path);
        if (sourcePath) nativeReflectApply(nativeSetAdd, protectedPaths, [pathKey(sourcePath)]);
      }
      if (operation.journalType === "webdav-mutation") {
        for (const value of [operation.path, operation.source, operation.destination]) {
          if (typeof value !== "string") continue;
          try {
            const decoded = nativeDecodeURIComponent(value);
            let start = 0;
            while (start < decoded.length && decoded[start] === "/") start += 1;
            nativeReflectApply(nativeSetAdd, protectedPaths,
              [pathKey(protocol.safeRelativePath(stringSlice(decoded, start), "path"))]);
          } catch {}
        }
      }
    }
    // Preflight every missing retained file as a group. The snapshot normally
    // lists parent directories before their children; detecting a missing pin
    // inside the DELETE loop is too late once an ancestor has been journaled.
    for (const pin of Object.values(this.snapshot.pinnedFiles || {})) {
      if (current[pin.path]) continue;
      // The scanner intentionally omits excluded files; pending UPDATE paths
      // can also be protected from a second journal write. Neither condition
      // licenses deleting their selected ancestor, so inspect the actual pin.
      const retainedPath = await contained(this.rootDir, pin.path, true);
      let stats;
      try { stats = await fsp.lstat(retainedPath); }
      catch (error) {
        if (["ENOENT", "ENOTDIR"].includes(error.code)) {
          fail("Pinned local file is missing; refusing to enqueue remote DELETE", "pinned_file_missing");
        }
        throw error;
      }
      if (!stats.isFile() || stats.isSymbolicLink()) {
        fail("Pinned local file is no longer a regular file", "file_pinned");
      }
    }
    for (const [relative, prior] of nativeObjectEntries(this.snapshot.files)) {
      if (nativeReflectApply(nativeSetHas, protectedPaths, [pathKey(relative)])) continue;
      if (!this.isSelected(relative)) continue;
      if (prior.deleted || current[relative]) continue;
      if (this.snapshot.pinnedFiles?.[pinnedKey(prior.objectId)]?.fileId === prior.fileId) {
        fail("Pinned local file is missing; refusing to enqueue remote DELETE", "pinned_file_missing");
      }
      const eviction = this.snapshot.remoteOnly[prior.objectId];
      if (eviction?.reason === "evicted" && pathsEqual(eviction.path, relative)) {
        delete this.snapshot.files[relative];
        continue;
      }
      if (this.requireNativeRootRecovery) denyUntrustedNativeSignedDelete();
      const key = await this.fileKeyResolver(prior);
      const operation = await this.buildOperation({ operation: "delete", objectId: prior.objectId, fileId: prior.fileId, versionId: nativeRandomUUID(), baseRevision: prior.revision, revision: { counter: (prior.revision?.counter || 0) + 1, deviceId: this.deviceId }, metadata: { path: relative }, fileKey: key });
      await this.assertOutgoingAuthorized(operation, () => {
        markNativeRootMutationAttempt(this);
        return this.journal.enqueue(operation);
      });
      markNativeRootMutationCompleted(this);
      this.rememberOperation(operation);
    }
    for (const [relative, file] of nativeObjectEntries(current)) {
      if (nativeReflectApply(nativeSetHas, protectedPaths, [pathKey(relative)])) continue;
      let prior = this.snapshot.files[relative];
      if (prior && !prior.deleted && this.snapshot.remoteOnly[prior.objectId]?.reason === "evicted"
        && pathsEqual(this.snapshot.remoteOnly[prior.objectId].path, relative)) delete this.snapshot.remoteOnly[prior.objectId];
      const evicted = !prior || prior.deleted
        ? nativeReflectApply(nativeMapGet, evictedByPath, [pathKey(relative)]) || [] : [];
      if (evicted.length > 1) fail("More than one evicted remote object matches this path", "remote_object_ambiguous");
      const evictedEntry = evicted[0] || null;
      if (evictedEntry) {
        prior = evictedEntry;
        if (prior.hash === file.hash) {
          this.snapshot.files[relative] = { ...prior, hash: file.hash, deleted: false };
          delete this.snapshot.remoteOnly[prior.objectId];
          continue;
        }
      }
      const isDirectory = Boolean(file.directory);
      if (prior && !prior.deleted && prior.hash === file.hash && Boolean(prior.directory) === isDirectory) continue;
      const isUpdate = prior && !prior.deleted;
      const identitySeed = prior?.deleted
        ? nativeReflectApply(nativeStringReplace, nativeRandomUUID(), [/-/g, ""])
      : stringSlice(sha256Hex(relative), 0, 32);
      const objectId = isUpdate ? prior.objectId : `object-${identitySeed}`;
      const fileId = isUpdate ? prior.fileId : `file-${identitySeed}`;
      const data = isDirectory ? nativeBufferAlloc(0) : await readContainedFile(this.rootDir, relative);
      const contentHash = sha256Hex(data);
      const key = await this.fileKeyResolver({ objectId, fileId, path: relative, keyEpoch: this.keyEpoch });
      const metadata = { path: relative, name: path.basename(relative), size: data.length, ...(isDirectory ? { contentType: "inode/directory" } : {}) };
      const operation = await this.buildOperation({ operation: isUpdate ? "update" : "create", objectId, fileId, versionId: nativeRandomUUID(), baseRevision: isUpdate ? prior.revision : null, revision: { counter: (prior?.revision?.counter || 0) + 1, deviceId: this.deviceId }, metadata, plaintext: data, fileKey: key });
      await this.assertOutgoingAuthorized(operation, () => {
        markNativeRootMutationAttempt(this);
        return this.journal.enqueue(operation);
      });
      markNativeRootMutationCompleted(this);
      this.rememberOperation(operation, contentHash);
    }
    await this.persistSnapshot();
  }

  rememberOperation(operation, hash, sourcePathOverride) {
    const pathName = operation.metadata?.path;
    if (!pathName) return;
    const sourcePath = sourcePathOverride !== undefined ? sourcePathOverride
      : operation.operation === "move" ? operation.metadata.sourcePath
        : (operation.operation === "update" && operation.metadata.contentType === "inode/directory"
          ? activeIdentityPath(this.snapshot.files, operation, pathName) : null);
    const prior = sourcePath
      ? this.snapshot.files[sourcePath] || (sourcePath === pathName ? this.snapshot.files[pathName] : null) || {}
      : this.snapshot.files[pathName] || {};
    if (sourcePath && sourcePath !== pathName) delete this.snapshot.files[sourcePath];
    this.snapshot.files[pathName] = {
      objectId: operation.objectId, fileId: operation.fileId, versionId: operation.versionId,
      revision: operation.revision, hash: hash || prior.hash, deleted: Boolean(operation.tombstone),
      directory: operation.tombstone || operation.operation === "move" || operation.operation === "delete"
        ? Boolean(prior.directory)
        : operation.metadata?.contentType === "inode/directory",
    };
    // A verified MOVE (or an authenticated UPDATE relocating a cached file)
    // retains object/file identity; carry device-local retention intent
    // without trusting advisory inventory metadata.
    if (operation.operation === "move"
      || (operation.operation === "update" && sourcePath && sourcePath !== pathName)) {
      const pin = this.snapshot.pinnedFiles?.[pinnedKey(operation.objectId)];
      if (pin && pin.fileId === operation.fileId) {
        this.snapshot.pinnedFiles[pinnedKey(operation.objectId)] = { ...pin, path: pathName };
      }
    }
    delete this.snapshot.remoteOnly[operation.objectId];
  }

  async evictLocal(relativePath) {
    return this.withMutationLock(() => this._evictLocal(relativePath));
  }

  // Pinning is a durable DEVICE-LOCAL retention policy, not a remote trust pin
  // or an authorization to decrypt. A successful pin first materializes the
  // exact signed full envelope through the regular Files On-Demand verifier.
  async pinLocal(relativePath) {
    return this.withMutationLock(() => this._pinLocal(relativePath));
  }

  async _pinLocal(relativePath) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    if (!this.filesOnDemand) fail("Files On-Demand is not enabled", "files_on_demand_disabled");
    if (!this.requireAuthorization || typeof this.verifyIncoming !== "function") {
      // Ordinary non-strict sync is allowed to use a caller-supplied AEAD
      // key without any device signature. That is insufficient to establish
      // a new durable PIN from an adversarial remote metadata inventory.
      fail("Pinning requires independently verified signed remote authorization", "authorization_required");
    }
    const safePath = await canonicalRelativePath(this.rootDir, relativePath);
    if (!this.isSelected(safePath)) fail("Pinned file must be selected and not excluded", "path_not_selected");
    const oldPins = this.snapshot.pinnedFiles || {};
    if (Object.values(oldPins).some((entry) =>
      entry.path.toLowerCase() === safePath.toLowerCase() && entry.path !== safePath)) {
      // Match the portable validation performed on restart, not POSIX
      // pathsEqual: legacy signed case-distinct objects may exist on Linux.
      // Reject the alias BEFORE hydration or any snapshot mutation.
      fail("Portable case-fold alias collides with a pinned path", "pinned_path_alias");
    }
    const priorPinned = Object.values(oldPins).find((entry) => entry.path === safePath);
    if (priorPinned && (!this.snapshot.files[safePath]
      || this.snapshot.files[safePath].objectId !== priorPinned.objectId
      || this.snapshot.files[safePath].fileId !== priorPinned.fileId)) {
      fail("Pinned identity must not be silently replaced", "pinned_identity_changed");
    }
    await this._materializeOnDemand(safePath);
    const tracked = this.snapshot.files[safePath];
    if (!tracked || tracked.deleted || tracked.directory || !/^[a-f0-9]{64}$/.test(tracked.hash || "")) {
      fail("Only a verified hydrated regular file can be pinned", "cache_entry_unavailable");
    }
    if (priorPinned && (priorPinned.objectId !== tracked.objectId || priorPinned.fileId !== tracked.fileId)) {
      fail("Pinned identity changed during hydration", "pinned_identity_changed");
    }
    const previous = this.snapshot.pinnedFiles;
    this.snapshot.pinnedFiles = { ...oldPins,
      [pinnedKey(tracked.objectId)]: { objectId: tracked.objectId, fileId: tracked.fileId, path: safePath } };
    try { await this.persistSnapshot(); }
    catch (error) {
      this.snapshot.pinnedFiles = previous;
      // The atomic snapshot rename can succeed before a directory fsync
      // reports failure. A memory-only rollback would leave a durable PIN
      // that this running process does not enforce during later eviction.
      // Compensate under the same root lock, then verify the on-disk policy.
      try {
        await this.persistSnapshot();
        const disk = nativeJsonParse(await fsp.readFile(this.snapshotPath, "utf8"));
        if (JSON.stringify(disk.pinnedFiles || {}) !== JSON.stringify(previous || {})) {
          throw new Error("Compensated pin policy does not match durable snapshot");
        }
      } catch (rollbackError) {
        this.pinnedPolicyIndeterminate = true;
        throw Object.assign(new Error("Pinned policy persistence is indeterminate; recover the root explicitly", {
          cause: error,
        }), { code: "pinned_policy_indeterminate", rollbackCause: rollbackError });
      }
      throw error;
    }
    return { path: safePath, pinned: true, objectId: tracked.objectId };
  }

  async unpinLocal(relativePath) {
    return this.withMutationLock(() => this._unpinLocal(relativePath));
  }

  async _unpinLocal(relativePath) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    if (!this.filesOnDemand) fail("Files On-Demand is not enabled", "files_on_demand_disabled");
    const safePath = await canonicalRelativePath(this.rootDir, relativePath);
    const previous = this.snapshot.pinnedFiles || {};
    const match = Object.values(previous).find((entry) => pathsEqual(entry.path, safePath));
    if (!match) return { path: safePath, pinned: false, applied: false };
    const next = { ...previous };
    delete next[pinnedKey(match.objectId)];
    this.snapshot.pinnedFiles = next;
    const priorPending = this.snapshot.pendingEvictions;
    if (this.isExcluded(safePath)) {
      // Exclusion may already be marked applied while retention prevented
      // eviction. Keep one durable retry intent together with the unpin,
      // so the next sync can apply its existing verified eviction path.
      this.snapshot.pendingEvictions = { ...(priorPending || {}),
        [match.objectId]: { path: safePath, code: "file_unpinned", attempts: 0 } };
    }
    try { await this.persistSnapshot(); }
    catch (error) {
      this.snapshot.pinnedFiles = previous;
      this.snapshot.pendingEvictions = priorPending;
      // A directory fsync can fail AFTER atomic rename: restoring only the
      // in-memory pin would leave a durably unpinned file on restart. Rewrite
      // the previous policy under the SAME root lock, fsync it and read it
      // back before returning the original failed-unpin error.
      try {
        await this.persistSnapshot();
        const disk = nativeJsonParse(await fsp.readFile(this.snapshotPath, "utf8"));
        if (JSON.stringify(disk.pinnedFiles || {}) !== JSON.stringify(previous)
          || JSON.stringify(disk.pendingEvictions || {}) !== JSON.stringify(priorPending || {})) {
          throw new Error("Compensated pin policy does not match durable snapshot");
        }
      } catch (rollbackError) {
        this.pinnedPolicyIndeterminate = true;
        throw Object.assign(new Error("Pinned policy persistence is indeterminate; recover the root explicitly", {
          cause: error,
        }), { code: "pinned_policy_indeterminate", rollbackCause: rollbackError });
      }
      throw error;
    }
    // Removing retention intent does not remove local bytes or write to server.
    return { path: safePath, pinned: false, applied: true };
  }

  async pinStatus(relativePath = null) {
    return this.withMutationLock(async () => {
      if (!this.filesOnDemand) fail("Files On-Demand is not enabled", "files_on_demand_disabled");
      const status = async (safePath, knownPin = null) => {
        const pin = knownPin || Object.values(this.snapshot.pinnedFiles || {}).find((entry) => pathsEqual(entry.path, safePath));
        const target = await contained(this.rootDir, safePath, true);
        const present = await exists(target);
        return { path: safePath, pinned: Boolean(pin), localPresent: present, objectId: pin?.objectId || null };
      };
      if (relativePath !== null) return status(await canonicalRelativePath(this.rootDir, relativePath));
      const all = Object.values(this.snapshot.pinnedFiles || {}).sort((a, b) => a.path.localeCompare(b.path));
      return { localOnly: true, files: await Promise.all(all.map((item) => status(item.path, item))) };
    });
  }

  async _evictLocal(relativePath, excludedTrackedPath = null, trustedCasefoldIndex = null, batchDurable = false) {
    denyIndeterminateInbound(this);
    if (this.requireNativeRootRecovery) denyUntrustedNativeEviction();
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (!this.opened) await openEngineBuiltIn.call(this);
    // The internal exclusion path was already case-resolved with a bounded
    // directory index; do not enumerate the same Windows parent 640 times.
    const safePath = excludedTrackedPath === null
      ? await canonicalRelativePath(this.rootDir, relativePath)
      : protocol.safeRelativePath(relativePath, "path");
    const snapshotPath = excludedTrackedPath === null
      ? safePath : protocol.safeRelativePath(excludedTrackedPath, "trackedPath");
    if (!this.isInScope(safePath) || !this.isInScope(snapshotPath)) {
      fail("Only selected paths can be evicted", "path_not_selected");
    }
    if (excludedTrackedPath !== null) {
      if (!this.isExcluded(safePath) || !this.isExcluded(snapshotPath)
        || snapshotPath.toLowerCase() !== safePath.toLowerCase()
        || (trustedCasefoldIndex
          ? trustedCasefoldIndex.get(snapshotPath.toLowerCase()) !== snapshotPath
          : Object.keys(this.snapshot.files).filter((candidate) =>
            candidate.toLowerCase() === snapshotPath.toLowerCase()).length !== 1)) {
        fail("Excluded tracked path does not uniquely match the physical alias", "unsafe_path");
      }
    }
    const prior = this.snapshot.files[snapshotPath];
    if (!prior || prior.deleted || prior.directory || !regexTest(/^[a-f0-9]{64}$/, prior.hash || "")) fail("Only a tracked file can be evicted", "cache_entry_unavailable");
    if (this.snapshot.pinnedFiles?.[pinnedKey(prior.objectId)]?.fileId === prior.fileId) {
      fail("Pinned file cannot be evicted before unpin", "file_pinned");
    }
    const pending = await this.journal.recover();
    let hasPendingOperation = false;
    for (let index = 0; index < pending.length; index += 1) {
      const operation = pending[index];
      const metadata = ownDataValue(operation, "metadata");
      const operationPath = ownDataValue(metadata, "path");
      const operationSource = ownDataValue(metadata, "sourcePath");
      if (ownDataValue(operation, "objectId") === prior.objectId
        || operationPath === snapshotPath || operationSource === snapshotPath
        || operationPath === safePath || operationSource === safePath) {
        hasPendingOperation = true;
        break;
      }
    }
    if (hasPendingOperation) {
      fail("A pending sync operation prevents cache eviction", "sync_operation_pending");
    }
    const target = await contained(this.rootDir, safePath, false);
    const before = await fsp.lstat(target, { bigint: true });
    if (!before.isFile() || before.isSymbolicLink()) fail("Only regular files can be evicted", "unsafe_path");
    const bytes = await readContainedFile(this.rootDir, safePath, before);
    const hash = sha256Hex(bytes);
    const afterRead = await fsp.lstat(target, { bigint: true });
    if (hash !== prior.hash || !sameFileVersion(before, afterRead)) fail("Local file changed since its last sync", "local_changes_pending");

    const remoteResult = await this.adapter.list(prior.objectId);
    const remoteRecords = NATIVE_ARRAY_IS_ARRAY(remoteResult) ? remoteResult
      : NATIVE_ARRAY_IS_ARRAY(remoteResult?.objects) ? remoteResult.objects : remoteResult ? [remoteResult] : [];
    if (remoteRecords.length !== 1) fail("Current remote object is unavailable", "remote_object_missing");
    const remote = protocol.validateStoredOperation(remoteRecords[0]);
    if (remote.objectId !== prior.objectId || remote.fileId !== prior.fileId
      || (excludedTrackedPath !== null ? remote.metadata.path !== snapshotPath
        : !pathsEqual(remote.metadata.path, safePath))) {
      fail("Current remote object no longer matches the local cache", "remote_object_changed");
    }
    // Eviction verifies an existing signed remote object but does not APPLY
    // that envelope. Its exact digest is separately persisted in PREPARE,
    // so a per-file observed[] journal fsync would be redundant and turn a
    // signed exclusion batch quadratic again.
    await this.verifyIncomingOperation(remote, { preObserve: false });
    if (remote.tombstone || remote.operation === "delete") fail("Current remote object has been deleted", "remote_object_deleted");
    const remoteKey = await this.keyFor(remote);
    const remotePlaintext = protocol.decryptPayload(remote, remoteKey);
    const remoteContent = remote.operation === "move"
      ? protocol.decodeMovePayload(remotePlaintext, remoteKey) || remotePlaintext
      : remotePlaintext;
    if (sha256Hex(remoteContent) !== hash) {
      fail("Current remote content differs from the local cache", "remote_content_changed");
    }

    const beforeStage = await fsp.lstat(target, { bigint: true });
    if (!sameFileVersion(before, beforeStage)) fail("Local file changed during cache verification", "local_changes_pending");
    const confirmedBytes = await readContainedFile(this.rootDir, safePath, beforeStage);
    const afterConfirm = await fsp.lstat(target, { bigint: true });
    if (sha256Hex(confirmedBytes) !== hash || !sameFileVersion(beforeStage, afterConfirm)) {
      fail("Local file changed during cache verification", "local_changes_pending");
    }

    const hadPriorMarker = nativeObjectHasOwn(this.snapshot.remoteOnly, prior.objectId);
    const priorMarker = hadPriorMarker ? this.snapshot.remoteOnly[prior.objectId] : undefined;
    const restoreMemoryMarker = () => {
      if (hadPriorMarker) this.snapshot.remoteOnly[prior.objectId] = priorMarker;
      else delete this.snapshot.remoteOnly[prior.objectId];
    };
    // Only used while the file is back at its path, so a failed rollback persist leaves a state the
    // next reconcile resolves (the file is local and the stale marker is dropped) without a remote delete.
    const rollbackEviction = async (cause) => {
      restoreMemoryMarker();
      // In a batch the small PREPARE already protects the crash window. The
      // previous full snapshot is still on disk, so no large rollback write
      // is needed before restoring the same physically present local file.
      if (batchDurable) throw cause;
      try {
        await this.persistSnapshot();
      } catch (persistError) {
        throw evictionError("eviction_rollback_failed", "Eviction rollback could not be persisted; the next sync reconciles this file", cause, persistError);
      }
      throw cause;
    };

    // The marker is committed before the file leaves its path, so the file is never outside its path
    // without a durable record that the remote object is the only copy.
    const evictedMarker = {
      objectId: remote.objectId, fileId: remote.fileId, versionId: remote.versionId,
      revision: remote.revision, path: snapshotPath, directory: false, deleted: false, reason: "evicted", hash,
    };
    const prepare = batchDurable ? {
      version: EVICTION_LEDGER_VERSION, tx: crypto.randomUUID(),
      objectId: prior.objectId, fileId: prior.fileId,
      path: snapshotPath, physical: safePath, hash, record: evictedMarker,
      remoteDigest: signedEnvelopeDigest(remote),
    } : null;
    if (prepare) {
      if (!this.evictionLedgerHead) {
        // Stage the genesis under v1-recognized .rootark-trash. Old v1
        // clients must NEVER see a new .rootark-sync-evictions name before
        // the incompatible v2 snapshot is durable.
        const { entries: pendingEntries, head: priorHead } =
          await readEvictionLedger(this.rootDir);
        if (pendingEntries.size || (priorHead
          && (priorHead.sequence !== 0 || priorHead.digest !== EVICTION_LEDGER_ZERO))) {
          fail("Unreconciled eviction ledger before snapshot upgrade", "invalid_snapshot");
        }
        // A prior zero-head is usable only when its old staged genesis has
        // actually disappeared. Concurrent/stale copies cannot be silently
        // combined with a fresh PREPARE: doing so would brick cold replay.
        if (priorHead && await stagedEvictionGenesis(this.rootDir)) {
          fail("Conflicting staged and active eviction genesis", "invalid_snapshot");
        }
        const staged = priorHead ? null : await createStagedEvictionGenesis(this.rootDir);
        const genesis = priorHead || staged.head;
        const priorVersion = this.snapshot.version;
        const priorEpoch = this.snapshot.evictionLedgerEpoch;
        const priorRequired = this.snapshot.evictionLedgerRequired;
        this.snapshot.version = EVICTION_LEDGER_SNAPSHOT_VERSION;
        this.snapshot.evictionLedgerEpoch = genesis.epoch;
        this.snapshot.evictionLedgerRequired = true;
        try { await this.persistSnapshot(); }
        catch (error) {
          this.snapshot.version = priorVersion;
          if (priorEpoch === undefined) delete this.snapshot.evictionLedgerEpoch;
          else this.snapshot.evictionLedgerEpoch = priorEpoch;
          if (priorRequired === undefined) delete this.snapshot.evictionLedgerRequired;
          else this.snapshot.evictionLedgerRequired = priorRequired;
          throw error;
        }
        if (staged) await promoteStagedEvictionGenesis(this.rootDir, staged);
        this.evictionLedgerHead = genesis;
      }
      if (this.snapshot.version !== EVICTION_LEDGER_SNAPSHOT_VERSION
        || this.snapshot.evictionLedgerEpoch !== this.evictionLedgerHead.epoch
        || this.snapshot.evictionLedgerRequired !== true) {
        fail("Eviction journal is not anchored to its durable snapshot", "invalid_snapshot");
      }
      prepare.epoch = this.evictionLedgerHead.epoch;
      prepare.sequence = this.evictionLedgerHead.sequence + 1;
      prepare.previousDigest = this.evictionLedgerHead.digest;
      try {
        this.evictionLedgerHead = await writeEvictionPrepare(this.rootDir,
          prepare, this.evictionLedgerHead);
      } catch (error) {
        throw evictionError("invalid_snapshot", "Eviction PREPARE durability is indeterminate", error);
      }
    }
    this.snapshot.remoteOnly[prior.objectId] = evictedMarker;
    try {
      if (!batchDurable) await this.persistSnapshot();
    } catch (error) {
      await rollbackEviction(error);
    }

    let staged;
    try {
      staged = await this.stageExisting(target);
      if (!staged) fail("Local cache entry disappeared during eviction", "cache_entry_unavailable");
    } catch (error) {
      // A stage helper can move the file and then fail. A durable PREPARE is
      // now the only restart-safe evidence that a missing local cache is not
      // a user-requested deletion. Never roll it back or compact it away.
      if (!(await exists(target))) {
        throw evictionError("eviction_restore_failed",
          "Eviction stage returned an error after the cache path disappeared; recover the durable PREPARE", error);
      }
      await rollbackEviction(error);
    }
    // Renames the staged copy back only if nothing now occupies the path. Never deletes the staged copy.
    const restoreStagedFile = async () => {
      if (await exists(target)) return false;
      await fsp.rename(staged, target);
      return true;
    };
    try {
      const stagedStats = await fsp.lstat(staged, { bigint: true });
      if (!stagedStats.isFile() || !sameFileIdentity(beforeStage, stagedStats) || stagedStats.size !== beforeStage.size
        || stagedStats.mtimeNs !== beforeStage.mtimeNs || stagedStats.mode !== beforeStage.mode) {
        fail("Local file changed during cache eviction", "unsafe_path");
      }
    } catch (error) {
      // The marker is committed and the file is out of its path. Restore the file when possible; otherwise
      // keep the eviction (marker stays) and the staged copy, so reconciliation never pushes a delete.
      let restored;
      try {
        restored = await restoreStagedFile();
      } catch (restoreError) {
        throw evictionError("eviction_restore_failed", "Eviction could not restore the local file; the staged copy is kept in the trash folder", error, restoreError);
      }
      if (!restored) throw evictionError("eviction_restore_failed", "The local path was recreated during eviction; the staged copy is kept in the trash folder", error);
      await rollbackEviction(error);
    }
    // The eviction is committed and the file is out of its path, so a failed cleanup only leaves the staged copy in the trash folder.
    await nativeReflectApply(nativePromiseCatch, fsp.unlink(staged), [() => {}]);
    if (this.snapshot.files[snapshotPath]?.objectId === prior.objectId) delete this.snapshot.files[snapshotPath];
    if (prepare) await writeEvictionCommit(this.rootDir, prepare);
    else await this.persistSnapshot();
    return true;
  }

  async materializeRemote(relativePath) {
    return this.withMutationLock(() => this._materializeRemote(relativePath));
  }

  async assertPendingMaterializationDisjoint(operation) {
    // syncOnce's indeterminate list is only in-memory and expires at the
    // end of that cycle. An explicit hydrate (including after restart) must
    // NOT use signed LIST/inventory B to advance inside a pending signed A's
    // directory, previous tracked path, or physical alias after a 409.
    // Re-read durable pending envelopes at each pre-write boundary and use
    // the same conservative physical/ancestor comparison as push and pull.
    if (await overlapsIndeterminate(await this.journal.recover(), [operation],
      this.snapshot.files, this.rootDir)) {
      fail("Pending signed sync overlaps the requested materialization",
        "sync_operation_pending");
    }
  }

  async _materializeRemote(relativePath) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (!this.opened) await openEngineBuiltIn.call(this);
    const safePath = await canonicalRelativePath(this.rootDir, relativePath);
    if (!this.isSelected(safePath)) fail("Remote-only path is outside the selected scope", "path_not_selected");
    if (this.filesOnDemand) return this._materializeOnDemand(safePath);
    const remoteOnlyItems = nativeObjectValues(this.snapshot.remoteOnly);
    const matches = [];
    for (let index = 0; index < remoteOnlyItems.length; index += 1) {
      if (pathsEqual(remoteOnlyItems[index].path, safePath)) {
        nativeReflectApply(nativeArrayPush, matches, [remoteOnlyItems[index]]);
      }
    }
    const activeMatches = nativeReflectApply(nativeArrayFilter, matches,
      [(item) => !ownDataValue(item, "deleted")]);
    if (activeMatches.length > 1) fail("More than one remote-only object matches this path", "remote_object_ambiguous");
    const entry = activeMatches[0] || matches[0];
    if (!entry) fail("No remote-only object is recorded for this path", "remote_object_unavailable");
    const result = await this.adapter.list(entry.objectId);
    const records = nativeArrayIsArray(result) ? result
      : nativeArrayIsArray(result?.objects) ? result.objects : result ? [result] : [];
    if (!records.length) fail("Remote object is no longer available", "remote_object_unavailable");
    const operation = envelopeCopy(protocol.validateStoredOperation(records[0]));
    if (operation.objectId !== entry.objectId || !this.operationDestinationIsSelected(operation)) {
      fail("Remote object is outside the selected scope", "path_not_selected");
    }
    const verifiedFreshDigest = await this.verifyIncomingOperation(operation, { preObserve: false });
    await this.assertPendingMaterializationDisjoint(operation);
    if (operation.tombstone) {
      if (verifiedFreshDigest) {
        await withNativeDurableMutationIntent(this,
          () => this.journal.observeAdmission(operation.operationId, verifiedFreshDigest));
      }
      this.rememberRemoteOnly(operation, entry.reason);
      await this.persistSnapshot();
      return false;
    }
    const appliedDigest = await this._apply(operation);
    await withNativeDurableMutationIntent(this,
      () => this.journal.markSeen(operation.operationId, verifiedFreshDigest || appliedDigest));
    return true;
  }

  async _materializeOnDemand(safePath) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    if (Object.keys(this.journal.atomicSignedGroups?.() || {}).length) {
      fail("Cannot hydrate while a signed atomic sync batch is pending", "sync_atomic_batch_indeterminate");
    }
    const { matching, tombstones } = await this.scanOnDemandInventory(safePath);
    if (!matching) fail("Remote object is not in the metadata inventory", "remote_object_unavailable");
    if (matching.tombstone || matching.operation === "delete") {
      await this._reconcileOnDemandTombstone(matching);
      return false;
    }
    // A path may have been deleted under its old objectId and recreated under
    // a new one. Verify and retire the old cached tombstone before hydrating
    // the new live identity, without treating the two as duplicate live paths.
    for (const tombstone of tombstones) {
      const priorAtPath = this.snapshot.files[safePath];
      if (priorAtPath && !priorAtPath.deleted && priorAtPath.objectId === tombstone.objectId
        && tombstone.objectId !== matching.objectId) {
        await this._reconcileOnDemandTombstone(tombstone);
      }
    }

    const prior = this.snapshot.files[safePath];
    const target = await contained(this.rootDir, safePath, true);
    const evicted = this.snapshot.remoteOnly[matching.objectId];
    const checkLocalCache = async () => {
      const present = await exists(target);
      if (prior && !prior.deleted && (prior.objectId !== matching.objectId
        || prior.fileId !== matching.fileId || !present)) {
        fail("Tracked local file changed or disappeared", "local_changes_pending");
      }
      if (present) {
        if (!prior || prior.deleted || prior.directory || !/^[a-f0-9]{64}$/.test(prior.hash || "")) {
          fail("Untracked local file cannot be overwritten by hydration", "local_changes_pending");
        }
        const before = await fsp.lstat(target, { bigint: true });
        const bytes = await readContainedFile(this.rootDir, safePath, before);
        if (crypto.createHash("sha256").update(bytes).digest("hex") !== prior.hash) {
          fail("Local file changed since its last sync", "local_changes_pending");
        }
      } else if (evicted) {
        // Eviction pins an object identity/revision, not an immutable pathname.
        // A later authenticated MOVE then UPDATE can rename an evicted object
        // before this device reconnects. UPDATE has no sourcePath, so require
        // stable file identity and a strictly newer revision. The full
        // envelope must match inventory and pass verification before writing.
        const relocated = !pathsEqual(evicted.path, safePath);
        if (evicted.deleted || (relocated && (
          !["move", "update"].includes(matching.operation) || matching.fileId !== evicted.fileId
          || (matching.operation === "move" && !matching.metadata?.sourcePath)
          || protocol.compareRevisions(matching.revision, evicted.revision) <= 0))) {
          fail("Evicted file no longer matches this path", "remote_object_changed");
        }
      }
    };
    await checkLocalCache();
    const pending = await this.journal.recover();
    if (pending.some((operation) => operation.objectId === matching.objectId
      || operation.metadata?.path === safePath || operation.metadata?.sourcePath === safePath)) {
      fail("Pending local sync prevents hydration", "sync_operation_pending");
    }

    const result = await this.adapter.list(matching.objectId);
    const records = Array.isArray(result) ? result : Array.isArray(result?.objects) ? result.objects : result ? [result] : [];
    if (records.length !== 1) fail("Remote object is not available", "remote_object_unavailable");
    const operation = envelopeCopy(protocol.validateStoredOperation(records[0]));
    assertInventoryMatchesEnvelope(operation, matching);
    if (operation.metadata.contentType === "inode/directory") {
      fail("Files On-Demand materializes regular files only", "cache_entry_unavailable");
    }
    await this.assertPendingMaterializationDisjoint(operation);
    const moveKey = operation.operation === "move" ? await this.keyFor(operation) : null;
    const movePayload = moveKey
      ? protocol.decodeMovePayload(protocol.decryptPayload(operation, moveKey), moveKey) : null;
    if (moveKey && movePayload === null) {
      fail("Remote MOVE has no verified recovery payload", "move_source_missing");
    }
    const assertNoSignedInventoryRollback = () => {
      // A server can replay an internally consistent inventory page and its
      // ORIGINAL, genuinely signed old ciphertext. Authentication alone does
      // not prove freshness. Never let that response lower a locally durable
      // object revision, including when the object was evicted or moved.
      // This local floor is not independent anti-rollback custody: restoring
      // the entire snapshot also requires a separate monotonic authority.
      const known = [...Object.values(this.snapshot.files),
        this.snapshot.remoteOnly[operation.objectId]];
      for (const previous of known) {
        if (!previous || previous.objectId !== operation.objectId
          || !previous.revision) continue;
        const order = protocol.compareRevisions(operation.revision, previous.revision);
        if (order < 0 || (order === 0 && previous.versionId
          && previous.versionId !== operation.versionId)) {
          fail("Older signed inventory cannot roll back local cache", "remote_rollback_detected");
        }
      }
    };
    const checkBeforeWrite = async () => {
      assertNoSignedInventoryRollback();
      await checkLocalCache();
      await this.assertPendingMaterializationDisjoint(operation);
      const assertNoPendingRelocatedSource = async (sourcePath) => {
        const pendingSource = await this.journal.recover();
        if (pendingSource.some((item) => item.objectId === operation.objectId
          || (typeof item.metadata?.path === "string" && pathsEqual(item.metadata.path, sourcePath))
          || (typeof item.metadata?.sourcePath === "string" && pathsEqual(item.metadata.sourcePath, sourcePath)))) {
          fail("Pending local sync prevents relocated hydration", "sync_operation_pending");
        }
      };
      if (operation.operation === "update") {
        const candidates = Object.entries(this.snapshot.files).filter(([relativePath, tracked]) =>
          !pathsEqual(relativePath, safePath) && tracked && !tracked.deleted
          && tracked.objectId === operation.objectId);
        if (candidates.length > 1 || candidates.some(([, tracked]) =>
          tracked.directory || tracked.fileId !== operation.fileId)
          || candidates.some(([relativePath]) => !this.isSelected(relativePath))) {
          fail("Tracked local object identity requires reconciliation", "local_changes_pending");
        }
        if (candidates.length === 1) {
          const [sourcePath, tracked] = candidates[0];
          await assertNoPendingRelocatedSource(sourcePath);
          const source = await contained(this.rootDir, sourcePath, true);
          if (!(await exists(source))) fail("Tracked local source was removed", "local_changes_pending");
          const bytes = await readContainedFile(this.rootDir, sourcePath);
          if (!tracked.hash || crypto.createHash("sha256").update(bytes).digest("hex") !== tracked.hash) {
            fail("Tracked local source has unsynced changes", "local_changes_pending");
          }
        }
      }
      if (!moveKey) return;
      // A signed UPDATE may change fileId without changing objectId. Until
      // the local old identity is reconciled, its missing bytes may be an
      // unsynced deletion. The MOVE must not bypass that pending local state.
      if (Object.entries(this.snapshot.files).some(([trackedPath, tracked]) =>
        !pathsEqual(trackedPath, safePath) && tracked && !tracked.deleted
          && tracked.objectId === operation.objectId
          && tracked.fileId !== operation.fileId)) {
        fail("Tracked local object identity requires reconciliation", "local_changes_pending");
      }
      const sourcePath = activeFileIdentityPath(this.snapshot.files, operation, safePath);
      if (!sourcePath) return;
      await assertNoPendingRelocatedSource(sourcePath);
      const source = await contained(this.rootDir, sourcePath, true);
      if (!(await exists(source))) fail("Tracked moved source was removed locally", "local_changes_pending");
      const tracked = this.snapshot.files[sourcePath];
      const bytes = await readContainedFile(this.rootDir, sourcePath);
      const hash = crypto.createHash("sha256").update(bytes).digest("hex");
      if (!tracked || hash !== tracked.hash) {
        fail("Moved source has uncommitted local changes", "local_changes_pending");
      }
    };
    await checkBeforeWrite();
    const verifiedFreshDigest = await this._apply(operation, null, checkBeforeWrite);
    markNativeRootMutationAttempt(this);
    await this.journal.markSeen(operation.operationId, verifiedFreshDigest);
    markNativeRootMutationCompleted(this);
    return true;
  }

  async _reconcileOnDemandTombstone(inventory, summary = null) {
    // Inventory is advisory. It may only select an already tracked identity;
    // deletion requires the complete matching envelope and normal verifier.
    const matches = Object.entries(this.snapshot.files).filter(([relativePath, entry]) =>
      entry && !entry.deleted && !entry.directory && this.isSelected(relativePath)
      && entry.objectId === inventory.objectId);
    if (!matches.length) return false;
    if (matches.length !== 1) fail("Ambiguous tracked object identity", "remote_object_ambiguous");
    const [sourcePath, currentPrior] = matches[0];
    const prior = { ...currentPrior };
    let operation = null;
    const checkBeforeWrite = async () => {
      const current = this.snapshot.files[sourcePath];
      if (!current || current.deleted || current.directory
        || current.objectId !== inventory.objectId || current.fileId !== prior.fileId
        || current.versionId !== prior.versionId || current.hash !== prior.hash
        || !/^[a-f0-9]{64}$/.test(current.hash || "")) {
        fail("Tracked local cache changed", "local_changes_pending");
      }
      if (operation) await this.assertPendingMaterializationDisjoint(operation);
      const pending = await this.journal.recover();
      if (pending.some((item) => item.objectId === inventory.objectId
        || item.metadata?.path === sourcePath || item.metadata?.sourcePath === sourcePath)) {
        fail("Pending local sync prevents tombstone reconciliation", "sync_operation_pending");
      }
      const source = await contained(this.rootDir, sourcePath, true);
      if (!(await exists(source))) fail("Tracked local cache was removed", "local_changes_pending");
      const bytes = await readContainedFile(this.rootDir, sourcePath);
      if (crypto.createHash("sha256").update(bytes).digest("hex") !== current.hash) {
        fail("Tracked local cache has unsynced changes", "local_changes_pending");
      }
    };
    await checkBeforeWrite();
    const result = await this.adapter.list(inventory.objectId);
    const records = Array.isArray(result) ? result : Array.isArray(result?.objects) ? result.objects : result ? [result] : [];
    if (records.length !== 1) fail("Remote tombstone is unavailable", "remote_object_unavailable");
    operation = envelopeCopy(protocol.validateStoredOperation(records[0]));
    assertInventoryMatchesEnvelope(operation, inventory);
    if (!operation.tombstone && operation.operation !== "delete") {
      fail("Remote tombstone is not a delete operation", "inventory_changed");
    }
    if (!prior.revision || protocol.compareRevisions(operation.revision, prior.revision) <= 0) {
      fail("Old signed tombstone cannot delete newer local cache", "remote_rollback_detected");
    }
    await checkBeforeWrite();
    const verifiedFreshDigest = await this._apply(operation, summary, checkBeforeWrite, sourcePath);
    await this.journal.markSeen(operation.operationId, verifiedFreshDigest);
    if (summary) summary.pulled += 1;
    return true;
  }

  async pullRemote(summary) {
    return this.withMutationLock(() => this._pullRemote(summary));
  }

  async _pullRemote(summary, indeterminate = []) {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    // A remotely visible single side of a just-committed/lost-ACK pair must
    // NOT consume that local pending ID via _apply, markSeen or the excluded-
    // path reconciliation path. Recover the atomic pair through its outbound
    // transaction/readback first; never split a journal group in pullRemote.
    if (nativeObjectKeys(this.journal.atomicSignedGroups?.() || {}).length) {
      fail("Remote pull blocked by pending atomic signed WebDAV batch",
        "sync_atomic_batch_indeterminate");
    }
    // LIST cannot certify a pending historical restore. Even an exact
    // signed echo may not consume its outbox or the pre-admission local bytes.
    const pendingRestoreDigests = nativeObjectCreate(null);
    const pendingRestores = await this.journal.recover();
    for (let index = 0; index < pendingRestores.length; index += 1) {
      const pending = pendingRestores[index];
      if (typeof pending?.operationId !== "string"
        || !stringStartsWith(pending.operationId, "histrestore-")) continue;
      const restore = protocol.validateStoredOperation(pending);
      const digest = signedEnvelopeDigest(restore);
      if (nativeObjectHasOwn(pendingRestoreDigests, restore.operationId)
        && pendingRestoreDigests[restore.operationId] !== digest) {
        fail("Conflicting pending historical restore identity", "remote_authorization_rejected");
      }
      pendingRestoreDigests[restore.operationId] = digest;
    }
    let result;
    try {
      result = await this.adapter.list();
    } catch (error) {
      if (transient(error)) { summary.offline = true; return; }
      throw error;
    }
    const records = nativeArrayIsArray(result) ? result : result?.objects;
    if (!nativeArrayIsArray(records)) fail("Sync pull returned an invalid record list", "invalid_pull");
    const rank = (operation) => {
      if (operation.tombstone || operation.operation === "delete") return 0;
      if (operation.metadata?.contentType === "inode/directory"
        || (operation.operation === "move" && activeIdentityPath(this.snapshot.files, operation, operation.metadata?.path))) return 1;
      return 2;
    };
    const ordered = [];
    for (let index = 0; index < records.length; index += 1) ordered[ordered.length] = records[index];
    nativeReflectApply(nativeArraySort, ordered, [(left, right) => {
      const rankDifference = rank(left) - rank(right);
      if (rankDifference) return rankDifference;
      if (rank(left) === 1) {
        const leftDepth = stringSplit(left.metadata.path, "/").length;
        const rightDepth = stringSplit(right.metadata.path, "/").length;
        if (leftDepth !== rightDepth) return leftDepth - rightDepth;
        const pathOrder = stringLocaleCompare(left.metadata.path, right.metadata.path);
        if (pathOrder) return pathOrder;
      }
      return stringLocaleCompare(left.objectId, right.objectId)
        || stringLocaleCompare(left.versionId, right.versionId);
    }]);
    // Fail before touching any local state if this single untrusted response
    // contains incompatible signatures for one operation ID. Remote-only pins
    // are intentionally fsynced after the snapshot and cannot guard the batch.
    const batchDigests = nativeObjectCreate(null);
    const inspected = [];
    for (let index = 0; index < ordered.length; index += 1) {
      inspected[inspected.length] = envelopeCopy(protocol.validateStoredOperation(ordered[index]));
    }
    for (let index = 0; index < inspected.length; index += 1) {
      const operation = inspected[index];
      const digest = signedEnvelopeDigest(operation);
      this.journal.assertCompatibleAdmission(operation.operationId, digest);
      if (nativeObjectHasOwn(pendingRestoreDigests, operation.operationId)
        && pendingRestoreDigests[operation.operationId] !== digest) {
        fail("Remote LIST conflicts with pending historical restore", "remote_authorization_rejected");
      }
      const previous = nativeObjectHasOwn(batchDigests, operation.operationId)
        ? batchDigests[operation.operationId] : undefined;
      if (previous !== undefined && previous !== digest) {
        fail("Conflicting local sync admission evidence", "remote_authorization_rejected");
      }
      batchDigests[operation.operationId] = digest;
    }
    const REMOTE_ONLY_ADMISSION_BATCH = 128;
    const observedRemoteOnly = [];
    const flushRemoteOnly = async () => {
      if (!observedRemoteOnly.length) return;
      // Bounded durability boundaries: a 10k-object response must not hold
      // 10k unpromoted pre-observations until the very end of the LIST.
      // Fsync the current snapshot before converting any pin to applied.
      await this.persistSnapshot();
      for (let index = 0; index < observedRemoteOnly.length; index += 1) {
        const { operation, verifiedFreshDigest } = observedRemoteOnly[index];
        await withNativeDurableMutationIntent(this,
          () => this.journal.markSeen(operation.operationId, verifiedFreshDigest));
      }
      observedRemoteOnly.length = 0;
    };
    for (let index = 0; index < inspected.length; index += 1) {
      const operation = inspected[index];
      if (nativeObjectHasOwn(pendingRestoreDigests, operation.operationId)) {
        // Only the outbound independent physical-admission flow can clear
        // this identity, whether its destination is selected or excluded.
        continue;
      }
      if (await overlapsIndeterminate(indeterminate, [operation], this.snapshot.files, this.rootDir)) {
        // An untrusted LIST is not an independent CURRENT/CAS witness. Neither
        // observe nor apply the disputed object, aliases or its ancestors.
        continue;
      }
      if (!this.operationDestinationIsSelected(operation)) {
        // A refused pinned origin must not consume the finite, durable
        // observed[] window before reconciliation rejects its signed MOVE.
        if (this.requireNativeRootRecovery && !hasNativeCustody(this)) {
          preflightOutOfScopeMoveBuiltIn.call(this, operation);
        }
        await this.verifyIncomingOperation(operation, { preObserve: false });
        preflightOutOfScopeMoveBuiltIn.call(this, operation);
        const verifiedFreshDigest = await this.verifyIncomingOperation(operation);
        await this.reconcileOutOfScopeMove(operation, summary);
        this.rememberRemoteOnly(operation, "excluded");
        observedRemoteOnly[observedRemoteOnly.length] = { operation, verifiedFreshDigest };
        if (observedRemoteOnly.length >= REMOTE_ONLY_ADMISSION_BATCH) await flushRemoteOnly();
        continue;
      }
      const remoteOnly = this.snapshot.remoteOnly[operation.objectId];
      if (remoteOnly?.reason === "evicted") {
        const verifiedFreshDigest = await this.verifyIncomingOperation(operation);
        this.rememberRemoteOnly(operation, "evicted");
        observedRemoteOnly[observedRemoteOnly.length] = { operation, verifiedFreshDigest };
        if (observedRemoteOnly.length >= REMOTE_ONLY_ADMISSION_BATCH) await flushRemoteOnly();
        continue;
      }
      // A folder re-included after an exclusion must hydrate even if this operation was seen before.
      if (this.journal.hasSeen(operation.operationId) && remoteOnly?.reason !== "excluded") {
        // The local seen JSON is mutable. In independently enforced historical
        // mode it cannot suppress verification of remote signed envelopes on
        // a restarted pull; a forged seen ID only risks local availability.
        if (this.reverifySeenIncoming) await this.verifyIncomingOperation(operation,
          { preObserve: false });
        continue;
      }
      const verifiedFreshDigest = await this._apply(operation, summary);
      await withNativeDurableMutationIntent(this,
        () => this.journal.markSeen(operation.operationId, verifiedFreshDigest));
      summary.pulled += 1;
    }
    await flushRemoteOnly();
  }

  // Applies the configured exclusions once per change. Excluded tracked files are evicted
  // through the guarded _evictLocal path; excluded files with no local copy become remote-only
  // records so that no remote delete can ever be pushed for them. Remote objects are never deleted.
  async _applyExcludedPaths() {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    const applied = this.snapshot.excludedPaths || [];
    const listChanged = safeJsonStringify(applied) !== safeJsonStringify(this.excludedPaths);
    // A pre-upgrade snapshot may claim that ["private"] was already applied
    // while retaining tracked "PRIVATE/secret.txt" bytes on POSIX. Revisit
    // those entries once even if the configured list has not changed.
    const needsCasefoldMigration = this.excludedPaths.length > 0
      && this.snapshot.excludedPathsCasefoldVersion !== EXCLUDED_PATHS_CASEFOLD_VERSION;
    // Exclusion-policy changes can cause automatic destructive eviction,
    // but the old path-based helper cannot establish native root custody.
    // Deny BEFORE creating retry state, inspecting mutable names, or
    // persisting exclusion policy / remote-only markers. A harmless no-op
    // with the same already-applied policy remains permitted.
    if (this.requireNativeRootRecovery && !hasNativeCustody(this) && (listChanged || needsCasefoldMigration
      || nativeObjectKeys(this.snapshot.pendingEvictions || {}).length)) {
      denyUntrustedNativeEviction();
    }
    this.snapshot.pendingEvictions = this.snapshot.pendingEvictions || {};
    const pendingEvictions = this.snapshot.pendingEvictions;
    if (!listChanged && !needsCasefoldMigration && !nativeObjectKeys(pendingEvictions).length) return null;
    const report = { evicted: 0, released: 0, kept: [], failed: [] };
    let needsPersistence = listChanged || needsCasefoldMigration;
    const pending = await this.journal.recover();
    const excludedObjectIds = new NativeSet();
    const directoryCache = new Map(); // never persist stale filesystem names across syncs
    // Never begin a ledger-backed destructive batch that cannot be fully
    // recovered within the bounded ledger reader's object limit.
    const candidateCount = Object.entries(this.snapshot.files).filter(([relative, prior]) =>
      !prior.deleted && !prior.directory && this.isExcluded(relative)
      && (listChanged || needsCasefoldMigration || pendingEvictions[prior.objectId])).length;
    if (candidateCount > EVICTION_LEDGER_MAX) {
      fail("Excluded cache migration exceeds durable ledger capacity", "eviction_capacity_exceeded");
    }
    const snapshotCasefoldIndex = new Map();
    for (const relative of Object.keys(this.snapshot.files)) {
      const folded = relative.toLowerCase();
      if (snapshotCasefoldIndex.has(folded)) snapshotCasefoldIndex.set(folded, null);
      else snapshotCasefoldIndex.set(folded, relative);
    }
    for (const [relative, prior] of nativeObjectEntries(this.snapshot.files)) {
      if (prior.deleted || prior.directory || !this.isExcluded(relative)) continue;
      const retry = pendingEvictions[prior.objectId];
      if (!listChanged && !needsCasefoldMigration && !retry) continue;
      nativeReflectApply(nativeSetAdd, excludedObjectIds, [prior.objectId]);
      if (this.snapshot.pinnedFiles?.[pinnedKey(prior.objectId)]?.fileId === prior.fileId) {
        if (retry) needsPersistence = true;
        delete pendingEvictions[prior.objectId];
        report.kept.push({ path: relative, code: "file_pinned" });
        continue;
      }
      if (retry && retry.attempts >= MAX_EVICTION_ATTEMPTS) {
        report.failed.push({ path: relative, code: retry.code });
        continue;
      }
      // A path may be renamed only by case after the migration watch was
      // stored. A missing old-cased path on POSIX is not proof of no local
      // bytes; on Windows the filesystem may canonicalize to a different key.
      const physicalPath = await uniqueExcludedPhysicalPath(this.rootDir, relative, directoryCache);
      const target = physicalPath === null ? null : await contained(this.rootDir, physicalPath, false);
      // A dirty legacy alias is kept until its local file metadata changes.
      // With no change, do not hash potentially large private bytes repeatedly.
      // The final eviction still compares complete remote and local content.
      // A failed metadata probe provides NO safe version evidence. Abort this
      // pass (preserving the durable dirty watch / pending migration marker)
      // rather than converting an EIO into terminal local_changes_pending.
      const localVersionStamp = target === null ? null
        : evictionFileVersionStamp(await fsp.lstat(target, { bigint: true }));
      if (retry?.code === "local_changes_pending" && localVersionStamp
        && localVersionStamp === retry.localVersionStamp
        && physicalPath === retry.localPath) continue;
      let hasPendingOperation = false;
      for (let pendingIndex = 0; pendingIndex < pending.length; pendingIndex += 1) {
        const operation = pending[pendingIndex];
        const metadata = ownDataValue(operation, "metadata");
        if (ownDataValue(operation, "objectId") === prior.objectId
          || ownDataValue(metadata, "path") === relative
          || ownDataValue(metadata, "sourcePath") === relative) {
          hasPendingOperation = true;
          break;
        }
      }
      if (hasPendingOperation) {
        // The pending operation must settle first. Preserve a dirty-file watch
        // so an alias that became clean during that operation is not stranded.
        if (!retry) {
          pendingEvictions[prior.objectId] = {
            path: relative, code: "sync_operation_pending", attempts: 0,
          };
          needsPersistence = true;
        }
        report.kept.push({ path: relative, code: "sync_operation_pending" });
        continue;
      }
      needsPersistence = true;
      delete pendingEvictions[prior.objectId];
      if (target === null || !(await exists(target))) {
        this.snapshot.remoteOnly[prior.objectId] = {
          objectId: prior.objectId, fileId: prior.fileId, versionId: prior.versionId, revision: prior.revision,
          path: relative, directory: false, deleted: false, reason: "excluded", ...(prior.hash ? { hash: prior.hash } : {}),
        };
        delete this.snapshot.files[relative];
        report.released += 1;
        continue;
      }
      try {
        await this._evictLocal(physicalPath, relative, snapshotCasefoldIndex, true);
        await observeVerifiedExcludedEviction(this.rootDir, physicalPath, directoryCache);
        report.evicted += 1;
      } catch (error) {
        if (nativeReflectApply(nativeArrayIncludes,
          ["invalid_snapshot", "eviction_restore_failed", "eviction_rollback_failed"], [ownDataValue(error, "code")])) {
          // The file may be out of its former path while the durable
          // PREPARE is the only crash-recovery witness. Never compact away
          // that witness after a failed physical restore/ledger mutation.
          throw error;
        }
        await refreshExcludedInternalRoot(this.rootDir, directoryCache);
        const code = ownDataValue(error, "code") || "unknown";
        // Transient failures (for example a file held open on Windows) are retried on later cycles, up to a bound.
        // Dirty local edits are retained, and rechecked only after an observed
        // local metadata change; other nontransient failures are durably quarantined.
        if (nativeReflectApply(nativeSetHas, TRANSIENT_EVICTION_CODES, [code]) || code === "cache_entry_unavailable") {
          const attempts = (retry?.attempts || 0) + 1;
          pendingEvictions[prior.objectId] = { path: relative, code, attempts };
          if (attempts >= MAX_EVICTION_ATTEMPTS) report.failed.push({ path: relative, code });
          else report.kept.push({ path: relative, code });
        } else if (code === "local_changes_pending" && localVersionStamp) {
          pendingEvictions[prior.objectId] = {
            path: relative, code, attempts: 0, localVersionStamp, localPath: physicalPath,
          };
          report.kept.push({ path: relative, code });
        } else if (code === "sync_operation_pending") {
          // An operation can arrive after the initial journal check. Retain
          // its retry intent until the operation settles, as above.
          pendingEvictions[prior.objectId] = { path: relative, code, attempts: 0 };
          report.kept.push({ path: relative, code });
        } else {
          // A rejected physical alias must never be considered migrated. A
          // bounded durable failure remains visible across restarts without
          // retrying an unsafe unlink or scanning the tree indefinitely.
          pendingEvictions[prior.objectId] = {
            path: relative, code, attempts: MAX_EVICTION_ATTEMPTS,
          };
          report.failed.push({ path: relative, code });
        }
      }
    }
    // Drop retry records for objects that are no longer tracked as excluded local files.
    for (const objectId of nativeObjectKeys(pendingEvictions)) {
      if (!nativeReflectApply(nativeSetHas, excludedObjectIds, [objectId])) {
        delete pendingEvictions[objectId];
        needsPersistence = true;
      }
    }
    await verifyExcludedDirectoryIndexes(directoryCache);
    if (!needsPersistence) return report.failed.length || report.kept.length ? report : null;
    if (nativeObjectKeys(pendingEvictions).length) this.snapshot.pendingEvictions = pendingEvictions;
    else delete this.snapshot.pendingEvictions;
    // The applied list is stored only when exclusions are configured, so snapshots of devices that never use them keep their existing shape.
    if (this.excludedPaths.length) {
      this.snapshot.excludedPaths = [...this.excludedPaths];
      // Every tracked entry has been checked. Locally dirty legacy aliases
      // retain a durable version watch until safely evicted, while pinned
      // entries remain under explicit retention and unpin retry semantics.
      this.snapshot.excludedPathsCasefoldVersion = EXCLUDED_PATHS_CASEFOLD_VERSION;
    } else {
      delete this.snapshot.excludedPaths;
      delete this.snapshot.excludedPathsCasefoldVersion;
    }
    const compacting = this.evictionLedgerHead !== null;
    if (compacting) {
      // Verify that the on-disk chain still contains every PREPARE produced
      // in this batch before retiring the active flag. The full checkpoint
      // is already populated with remote-only markers for staged files.
      const { head } = await readEvictionLedger(this.rootDir, this.snapshot.evictionLedgerEpoch);
      if (!head || this.snapshot.evictionLedgerRequired !== true
        || head.epoch !== this.evictionLedgerHead.epoch
        || head.sequence !== this.evictionLedgerHead.sequence
        || head.digest !== this.evictionLedgerHead.digest) {
        fail("Active eviction ledger changed before durable checkpoint", "invalid_snapshot");
      }
      this.snapshot.evictionLedgerRequired = false;
    }
    try { await this.persistSnapshot(); }
    catch (error) {
      if (compacting) this.snapshot.evictionLedgerRequired = true;
      throw error;
    }
    await clearEvictionLedger(this.rootDir, this.snapshot.evictionLedgerEpoch || null);
    this.evictionLedgerHead = null;
    return report;
  }

  async syncOnce() {
    return this.withMutationLock(() => this._syncOnce());
  }

  async _syncOnce() {
    denyIndeterminateInbound(this);
    requireNativeRootMutationContext(this);
    await enforceEverFodRootMode(this.rootDir, this.filesOnDemand);
    if (!this.opened) await openEngineBuiltIn.call(this);
    const adapter = this.adapter;
    const adapterPush = ownDataValue(adapter, "push");
    const adapterValidate = ownDataValue(adapter, "validate");
    const journal = this.journal;
    const journalMethods = captureMethodSet(journal, HISTORICAL_JOURNAL_METHODS);
    const engineMethods = captureMethodSet(this, HISTORICAL_ENGINE_METHODS);
    const assertSyncRuntime = () => {
      if (this.adapter !== adapter || this.journal !== journal
        || ownDataValue(adapter, "push") !== adapterPush
        || ownDataValue(adapter, "validate") !== adapterValidate) {
        fail("Sync runtime identity changed during a remote callback",
          "restore_remote_admission_unproven");
      }
      assertMethodSet(journal, journalMethods);
      assertMethodSet(this, engineMethods);
    };
    const summary = { pushed: 0, pulled: 0, applied: 0, conflicts: [], offline: false };
    let excluded;
    try { excluded = await this._applyExcludedPaths(); }
    catch (error) {
      // A partial batch may have durable PREPARE records but no compacted
      // snapshot yet. Reopen from disk and replay them under the next lock,
      // rather than retaining a speculative in-memory snapshot after EIO.
      this.opened = false;
      this.snapshotDiskRevision = null;
      this.evictionLedgerHead = null;
      throw error;
    }
    assertSyncRuntime();
    if (excluded) summary.excluded = excluded;
    await this._reconcileLocal();
    const indeterminate = [];
    assertSyncRuntime();
    await this._pushPending(summary, indeterminate);
    assertSyncRuntime();
    if (!summary.offline) {
      if (this.filesOnDemand) {
        // Metadata-only inventory has no independent signed per-object
        // materialization fence. Defer it when any 409 is unresolved.
        if (!indeterminate.length) {
          try {
            const inventory = await this.scanOnDemandInventory();
            summary.available = inventory.available;
            for (const tombstone of inventory.tombstones) {
              try {
                await this._reconcileOnDemandTombstone(tombstone, summary);
              } catch (error) {
                // One dirty or locally pending cache must be preserved, not
                // abort reconciliation of other independently clean tombstones.
                if (error.code !== "local_changes_pending" && error.code !== "sync_operation_pending") throw error;
              }
            }
          } catch (error) {
            if (transient(error)) summary.offline = true;
            else throw error;
          }
        }
      } else await this._pullRemote(summary, indeterminate);
    }
    assertSyncRuntime();
    return summary;
  }
}

// Captured once while loading the trusted module. A caller or callback may
// override an engine method, but cannot authorize an unverified native replay
// by replacing this local binding. This is not OS-level writer custody.
const replayEvictionLedgerBuiltIn = SyncEngine.prototype.replayEvictionLedger;
const openEngineBuiltIn = SyncEngine.prototype._open;
// A caller can shadow public instance methods. Always use this module-captured
// preflight for out-of-scope origin custody checks, including direct reconcile.
const preflightOutOfScopeMoveBuiltIn = SyncEngine.prototype.preflightOutOfScopeMove;

// Capture each trusted implementation once. Track the entire async lifetime,
// not merely its entry, even if a caller forgets to await a private method.
// These are cooperative process-lock leases ONLY; no JS wrapper can grant
// native RootSession, independent ancestry custody or same-SID isolation.
for (const name of [
  "_open", "persistSnapshot", "replayEvictionLedger", "_translateWebDavMutation", "_apply",
  "reconcileOutOfScopeMove", "pushAtomicSignedOverwritePair",
  "_reconcileLocal", "_materializeOnDemand",
  "_materializeRemote", "_enqueueChange",
  "retryPush", "recoverConflict", "_pushPending", "pruneEmptyUntrackedParents",
  "_pinLocal", "_unpinLocal", "_pullRemote", "_applyExcludedPaths", "_syncOnce",
]) {
  const implementation = SyncEngine.prototype[name];
  Object.defineProperty(SyncEngine.prototype, name, {
    configurable: true,
    writable: true,
    value: function (...args) {
      // Attach the non-swallowing error observer to the EXACT promise
      // returned to the caller. A detached rejection must not terminate
      // Node before the root lease can record and quarantine its failure.
      let retained;
      const operation = (async () => {
        denyIndeterminateInbound(this);
        // A directly invoked out-of-scope MOVE/DELETE affecting cached FOD
        // bytes must retain its ORIGINAL negative native-custody error,
        // even without an acquired root lock. This immutable module-captured
        // preflight has no filesystem/network I/O or state mutation.
        if (name === "reconcileOutOfScopeMove" && this.requireNativeRootRecovery) {
          preflightOutOfScopeMoveBuiltIn.call(this, args[0]);
        }
        if (name === "_open" && args[0]?.readOnly === true) {
          return await implementation.apply(this, args);
        }
        retained = retainNativeRootMutation(this);
        try {
          return await ROOT_MUTATION_OPERATION_CONTEXT.run(retained.ticket || null, async () => {
            // These private paths may perform destructive or remote actions
            // before they return. Read-only hydration and signed preflight
            // remain unmarked until their first real mutating syscall.
            return await implementation.apply(this, args);
          });
        } catch (error) {
          retained.fail(error);
          throw error;
        } finally {
          retained.finish();
        }
      })();
      if (retained?.ticket) ROOT_MUTATION_PROMISE_TICKETS.set(operation, retained.ticket);
      // Only a started native-required lease uses this internal rejection
      // observer. Preserve legacy/non-strict Promise rejection semantics.
      if (retained?.ticket) operation.catch(() => {});
      return operation;
    },
  });
}

module.exports = { SyncEngine, contained, containedAbsolute, normalizeExcludedPaths,
  normalizeHistoricalRestorePlan };
