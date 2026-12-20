(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("../../sync-client/rootark-sync-paths"));
  else root.RootarkSyncAdapter = factory(root.RootarkSyncPaths);
}(typeof globalThis === "object" ? globalThis : this, function (sharedPaths) {
  "use strict";

  class SyncConflictError extends Error {
    constructor(payload = {}) {
      super(payload.error || "Sync conflict");
      this.name = "SyncConflictError";
      this.code = "sync_conflict";
      this.status = 409;
      this.current = payload.current || null;
      this.currentRevision = payload.currentRevision || this.current?.revision || null;
      this.payload = payload;
    }
  }

  const PROTOCOL_VERSION = 2;
  const INVENTORY_MAX_PAGE_ITEMS = 64;
  const HISTORY_MAX_PAGE_ITEMS = 32;
  const HISTORY_MAX_CURSOR_CHARS = 1024;
  // Match the engine's existing 256-version restore bound. The page and total
  // byte budgets are derived from the server's 16 MiB response cap.
  const HISTORY_MAX_PAGES = 256;
  const HISTORY_MAX_TOTAL_ITEMS = 256;
  const HISTORY_MAX_PAGE_BYTES = 16 * 1024 * 1024;
  // 256 engine-supported records × the 8 MiB ciphertext ceiling.
  const HISTORY_MAX_TOTAL_BYTES = HISTORY_MAX_TOTAL_ITEMS * 9 * 1024 * 1024;
  // Browsing is streamed page-by-page and can inspect paused-device retention
  // beyond the engine's separate 256-version restore limit.
  const HISTORY_BROWSE_MAX_PAGES = 4096;
  const HISTORY_BROWSE_MAX_TOTAL_ITEMS = HISTORY_BROWSE_MAX_PAGES * HISTORY_MAX_PAGE_ITEMS;
  const HISTORY_BROWSE_MAX_TOTAL_BYTES = 4 * 1024 * 1024 * 1024;
  const OPERATION_FIELDS = ["protocolVersion", "operationId", "objectId", "fileId", "versionId", "operation", "revision", "baseRevision", "keyEpoch", "compartmentId", "deviceId", "metadata", "tombstone", "ciphertext", "nonce", "tag", "aad", "authorization"];
  const INVENTORY_FIELDS = OPERATION_FIELDS.filter((field) => !["ciphertext", "nonce", "tag", "aad", "authorization"].includes(field));
  const OPTIONAL_FIELDS = new Set(["authorization"]);
  const AUTHORIZATION_FIELDS = ["schemaVersion", "type", "suite", "protocolVersion", "username", "deviceId", "operationId", "objectId", "fileId", "versionId", "operation", "revision", "baseRevision", "keyEpoch", "compartmentId", "metadata", "aadDigest", "ciphertextDigest", "nonceDigest", "tagDigest", "expiresAt", "replayId", "idempotencyKey", "publicKey", "signature"];
  const METADATA = {
    create: new Set(["fileId", "versionId", "path", "parentId", "name", "contentType", "size", "keyEpoch", "compartmentId", "deviceId"]),
    update: new Set(["fileId", "versionId", "path", "parentId", "name", "contentType", "size", "keyEpoch", "compartmentId", "deviceId"]),
    move: new Set(["fileId", "versionId", "path", "sourcePath", "keyEpoch", "compartmentId", "deviceId"]),
    delete: new Set(["fileId", "versionId", "path", "keyEpoch", "compartmentId", "deviceId"]),
  };
  const RESERVED = new Set([".rootark-trash", ".rootark-sync", ".rootark-sync-state.json", ".rootark-sync.json", ".rootark-sync-journal.json", ".rootark-sync-index.json", ".rootark-sync.lock"]);
  const RESERVED_PREFIXES = [".rootark-sync-lock-init-"];

  function fail(message) { throw new Error(message); }

  function canonicalize(value) {
    if (value === null || typeof value !== "object") return value;
    if (Array.isArray(value)) return value.map(canonicalize);
    return Object.keys(value).sort().reduce((result, key) => { result[key] = canonicalize(value[key]); return result; }, {});
  }

  function canonicalJson(value) { return JSON.stringify(canonicalize(value)); }

  function exact(value, keys, name) {
    if (!value || typeof value !== "object" || Array.isArray(value)) fail(`Invalid ${name}`);
    const allowed = new Set(keys);
    Object.keys(value).forEach((key) => { if (!allowed.has(key)) fail(`Unknown ${name} field`); });
    keys.forEach((key) => { if (!OPTIONAL_FIELDS.has(key) && !Object.hasOwn(value, key)) fail(`Missing ${name} field`); });
  }

  function allowedOnly(value, keys, name) {
    if (!value || typeof value !== "object" || Array.isArray(value)) fail(`Invalid ${name}`);
    const allowed = new Set(keys);
    Object.keys(value).forEach((key) => { if (!allowed.has(key)) fail(`Unknown ${name} field`); });
  }

  function portablePath(value) {
    if (sharedPaths?.validatePortableRelativePath) return sharedPaths.validatePortableRelativePath(value, "path");
    const text = String(value || "");
    if (!text || text.includes("%") || text.includes("\\") || text.includes(":") || text.startsWith("/") || /[\u0000-\u001f\u007f]/.test(text)) fail("Invalid metadata path");
    const dos = /^(?:con|prn|aux|nul|clock\$|com[1-9]|lpt[1-9])(?:\..*)?$/i;
    if (text.split("/").some((part) => !part || part === "." || part === ".." || RESERVED.has(part.toLowerCase()) || RESERVED_PREFIXES.some((prefix) => part.toLowerCase().startsWith(prefix)) || dos.test(part) || /[. ]$/.test(part))) fail("Invalid metadata path");
    return text;
  }

  function id(value) {
    const text = String(value || "");
    if (!text || text.length > 160 || !/^[A-Za-z0-9._:-]+$/.test(text)) fail("Invalid sync id");
    return text;
  }

  function historyCursorAfter(value) {
    if (typeof value !== "string" || !value || value.length > HISTORY_MAX_CURSOR_CHARS
      || !/^[A-Za-z0-9_-]+$/.test(value)) fail("Invalid sync history cursor");
    let binary;
    try { binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")); }
    catch { fail("Invalid sync history cursor"); }
    let roundTrip = "";
    for (let index = 0; index < binary.length; index += 1) roundTrip += String.fromCharCode(binary.charCodeAt(index));
    if (btoa(roundTrip).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "") !== value) {
      fail("Non-canonical sync history cursor");
    }
    let cursor;
    try { cursor = JSON.parse(new TextDecoder().decode(Uint8Array.from(binary, (character) => character.charCodeAt(0)))); }
    catch { fail("Invalid sync history cursor"); }
    if (!cursor || typeof cursor !== "object" || Array.isArray(cursor)
      || Object.keys(cursor).sort().join(",") !== "after,index,snapshot,version" || cursor.version !== 3
      || !Number.isSafeInteger(cursor.index) || cursor.index < 0
      || typeof cursor.snapshot !== "string" || !/^[a-f0-9]{32}$/.test(cursor.snapshot)) {
      fail("Invalid sync history cursor");
    }
    return { after: id(cursor.after), index: cursor.index, snapshot: cursor.snapshot };
  }

  function revision(value, optional) {
    if (value === null && optional) return null;
    exact(value, ["counter", "deviceId"], "revision");
    if (!Number.isSafeInteger(value.counter) || value.counter < 0) fail("Invalid revision");
    return { counter: value.counter, deviceId: id(value.deviceId) };
  }

  function decoded(value, field) {
    if (typeof value !== "string" || (field !== "ciphertext" && !value) || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) fail("Invalid encrypted field");
    let binary;
    try { binary = atob(value.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")); } catch { fail("Invalid encrypted field"); }
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    let roundTrip = "";
    bytes.forEach((byte) => { roundTrip += String.fromCharCode(byte); });
    if (btoa(roundTrip).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "") !== value) fail("Non-canonical encrypted field");
    if (field === "nonce" && bytes.length !== 12 || field === "tag" && bytes.length !== 16) fail("Invalid encrypted field length");
    return new TextDecoder().decode(bytes);
  }

  function metadata(value, operation) {
    allowedOnly(value, [...METADATA[operation]], "metadata");
    const result = {};
    for (const key of Object.keys(value)) {
      const item = value[key];
      if (key === "size") { if (!Number.isSafeInteger(item) || item < 0) fail("Invalid metadata size"); result[key] = item; }
      else if (["path", "sourcePath"].includes(key)) {
        result[key] = portablePath(item);
      } else if (["name", "contentType"].includes(key)) {
        const text = String(item || "");
        if (!text || text.length > 512 || /[\u0000-\u001f\u007f]/.test(text)) fail("Invalid metadata text");
        result[key] = text;
      } else result[key] = id(item);
    }
    if (!result.path || (operation === "move" && !result.sourcePath)) fail("Operation path is required");
    return canonicalize(result);
  }

  function authorization(value, requireFresh = true) {
    exact(value, AUTHORIZATION_FIELDS, "authorization");
    if (value.schemaVersion !== 1 || value.type !== "rootark-sync-device-authorization-v1" || value.suite !== "rootark-zk-1") fail("Invalid device authorization");
    for (const field of ["aadDigest", "ciphertextDigest", "nonceDigest", "tagDigest", "replayId", "idempotencyKey", "publicKey", "signature"]) decoded(value[field], "authorization");
    if (!Number.isSafeInteger(value.expiresAt) || value.expiresAt <= 0
      || (requireFresh && value.expiresAt <= Date.now())) fail("Expired device authorization");
    return canonicalize(value);
  }

  function aadFor(operation) {
    return canonicalJson({ protocolVersion: PROTOCOL_VERSION, objectId: operation.objectId, fileId: operation.fileId, versionId: operation.versionId, operation: operation.operation, revision: operation.revision, baseRevision: operation.baseRevision, keyEpoch: operation.keyEpoch, compartmentId: operation.compartmentId, deviceId: operation.deviceId, metadata: operation.metadata, tombstone: operation.tombstone });
  }

  function assertOpaqueEnvelope(input, requireFreshAuthorization = true) {
    exact(input, OPERATION_FIELDS, "operation");
    if (input.protocolVersion !== PROTOCOL_VERSION || !["create", "update", "move", "delete"].includes(input.operation)) fail("Unsupported sync operation");
    const operation = { ...input, objectId: id(input.objectId), fileId: id(input.fileId), versionId: id(input.versionId), operationId: id(input.operationId), keyEpoch: id(input.keyEpoch), compartmentId: id(input.compartmentId), deviceId: id(input.deviceId), revision: revision(input.revision), baseRevision: revision(input.baseRevision, true), metadata: metadata(input.metadata, input.operation), tombstone: input.operation === "delete" };
    if (input.authorization !== undefined) operation.authorization = authorization(input.authorization, requireFreshAuthorization);
    if (input.tombstone !== operation.tombstone) fail("Invalid tombstone flag");
    const aad = decoded(input.aad, "aad");
    decoded(input.ciphertext, "ciphertext");
    decoded(input.nonce, "nonce");
    decoded(input.tag, "tag");
    if (aad !== aadFor(operation)) fail("AAD binding mismatch");
    return { ...operation, ciphertext: input.ciphertext, nonce: input.nonce, tag: input.tag, aad: input.aad };
  }

  function assertInventoryEntry(input) {
    // Metadata-only listings are advisory. They do not establish signed
    // admission, and must never substitute for a full verified envelope.
    exact(input, INVENTORY_FIELDS, "inventory entry");
    if (input.protocolVersion !== PROTOCOL_VERSION || !["create", "update", "move", "delete"].includes(input.operation)) {
      fail("Invalid inventory operation");
    }
    if (typeof input.tombstone !== "boolean" || input.tombstone !== (input.operation === "delete")) fail("Invalid inventory tombstone");
    return {
      protocolVersion: PROTOCOL_VERSION,
      operationId: id(input.operationId), objectId: id(input.objectId),
      fileId: id(input.fileId), versionId: id(input.versionId),
      operation: input.operation, revision: revision(input.revision),
      baseRevision: revision(input.baseRevision, true),
      keyEpoch: id(input.keyEpoch), compartmentId: id(input.compartmentId),
      deviceId: id(input.deviceId), metadata: metadata(input.metadata, input.operation),
      tombstone: input.tombstone,
    };
  }

  function createOpaqueSyncAdapter({ fetchImpl = fetch, baseUrl = "" } = {}) {
    const responseByteLengths = new WeakMap();
    const cancelBodyBestEffort = (body) => {
      try {
        const pending = body?.cancel?.();
        if (pending && typeof pending.catch === "function") pending.catch(() => {});
      } catch { /* cancellation is best-effort; never hold the caller open */ }
    };
    const request = async (url, options = {}, maxResponseBytes = null) => {
      // A 307/308 replays the complete signed encrypted operation to the
      // redirect target. Never let an untrusted sync endpoint or proxy choose
      // a different recipient for ciphertext, AAD filenames or bearer tokens.
      const response = await fetchImpl(`${baseUrl}${url}`, { ...options,
        redirect: "error",
        headers: { "Content-Type": "application/json", ...(options.headers || {}) } });
      let payload;
      let responseBytes = null;
      if (maxResponseBytes !== null) {
        const declaredLength = response.headers?.get?.("content-length");
        if (declaredLength && /^[0-9]+$/.test(declaredLength)
          && Number(declaredLength) > maxResponseBytes) {
          cancelBodyBestEffort(response.body);
          fail("Sync history page exceeds response limit");
        }
        const reader = response.body?.getReader?.();
        if (!reader) {
          cancelBodyBestEffort(response.body);
          fail("Bounded sync history requires a streaming response body");
        }
        const chunks = [];
        let total = 0;
        try {
          while (true) {
            const part = await reader.read();
            if (part.done) break;
            total += part.value.byteLength;
            if (total > maxResponseBytes) {
              try {
                const pending = reader.cancel();
                if (pending && typeof pending.catch === "function") pending.catch(() => {});
              } catch { /* cancellation is best-effort */ }
              fail("Sync history page exceeds response limit");
            }
            chunks.push(part.value);
          }
        } finally {
          try { reader.releaseLock?.(); } catch { /* cancellation may already release it */ }
        }
        const bytes = new Uint8Array(total);
        let offset = 0;
        for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
        try { payload = JSON.parse(new TextDecoder().decode(bytes)); }
        catch { payload = {}; }
        responseBytes = total;
      } else {
        payload = await response.json().catch(() => ({}));
      }
      if (maxResponseBytes !== null && payload && typeof payload === "object") {
        responseByteLengths.set(payload, responseBytes);
      }
      if (response.status === 409) throw new SyncConflictError(payload);
      if (!response.ok) throw Object.assign(new Error(payload.error || "Falha de sincronizacao"), { status: response.status, payload });
      return payload;
    };
    const iterateHistoryPages = async function* (objectId, {
      maxPages, maxTotalItems, maxTotalBytes, requireUniqueVersions, signal = null,
    }) {
      const requestedId = id(objectId);
      const versionIds = requireUniqueVersions ? new Set() : null;
      const cursors = new Set();
      let pages = 0;
      let totalItems = 0;
      let totalBytes = 0;
      let cursor = null;
      let snapshot = null;
      while (true) {
        if (signal?.aborted) fail("Sync history request aborted");
        if (pages >= maxPages) fail("Sync history exceeds bounded read limits");
        const query = `?limit=${HISTORY_MAX_PAGE_ITEMS}${cursor === null
          ? "" : `&cursor=${encodeURIComponent(cursor)}`}`;
        const payload = await request(`/sync/v1/objects/${encodeURIComponent(requestedId)}/history${query}`,
          signal ? { signal } : {}, HISTORY_MAX_PAGE_BYTES);
        pages += 1;
        const pageBytes = responseByteLengths.get(payload);
        if (!Number.isSafeInteger(pageBytes) || pageBytes > HISTORY_MAX_PAGE_BYTES
          || totalBytes + pageBytes > maxTotalBytes) {
          fail("Sync history exceeds bounded read limits");
        }
        if (!payload || typeof payload !== "object" || Array.isArray(payload)
          || payload.protocolVersion !== PROTOCOL_VERSION || !Array.isArray(payload.versions)
          || payload.versions.length > HISTORY_MAX_PAGE_ITEMS
          || !Object.hasOwn(payload, "nextCursor")) {
          fail("Invalid sync history response");
        }
        if (payload.nextCursor !== null && (typeof payload.nextCursor !== "string"
          || !payload.nextCursor || payload.nextCursor.length > HISTORY_MAX_CURSOR_CHARS
          || !/^[A-Za-z0-9_-]+$/.test(payload.nextCursor))) {
          fail("Invalid sync history cursor");
        }
        if (payload.nextCursor !== null && cursors.has(payload.nextCursor)) {
          fail("Sync history pagination cursor repeated");
        }
        if ((cursor !== null || payload.nextCursor !== null) && !payload.versions.length) {
          fail("Sync history pagination made no progress");
        }
        // History is untrusted read data, never a new device grant or proof
        // that a version was durably admitted before its signature expired.
        const page = payload.versions.map((record) => assertOpaqueEnvelope(record, false));
        const nextTotalItems = totalItems + page.length;
        if (nextTotalItems > maxTotalItems) {
          fail(maxTotalItems === HISTORY_MAX_TOTAL_ITEMS
            ? "Sync history exceeds the 256-version restore bound"
            : "Sync history exceeds the supported read item bound");
        }
        if (payload.nextCursor !== null) {
          const decodedCursor = historyCursorAfter(payload.nextCursor);
          if (decodedCursor.after !== page[page.length - 1].versionId
            || decodedCursor.index !== nextTotalItems - 1) {
            fail("Sync history cursor does not follow its page");
          }
          if (snapshot !== null && decodedCursor.snapshot !== snapshot) {
            fail("Sync history snapshot changed during pagination");
          }
          snapshot = decodedCursor.snapshot;
        }
        for (const record of page) {
          if (record.objectId !== requestedId) fail("Sync history includes a different object");
          if (versionIds && versionIds.has(record.versionId)) fail("Sync history repeats a version");
          versionIds?.add(record.versionId);
        }
        totalItems = nextTotalItems;
        totalBytes += pageBytes;
        yield page;
        if (payload.nextCursor === null) return;
        cursors.add(payload.nextCursor);
        cursor = payload.nextCursor;
      }
    };
    return {
      listInventory: async ({ limit = INVENTORY_MAX_PAGE_ITEMS, cursor = null } = {}) => {
        if (!Number.isSafeInteger(limit) || limit < 1 || limit > INVENTORY_MAX_PAGE_ITEMS) fail("Invalid inventory page limit");
        if (cursor !== null && (typeof cursor !== "string" || !cursor || cursor.length > 1024
          || !/^[A-Za-z0-9_-]+$/.test(cursor))) fail("Invalid inventory cursor");
        const query = `?view=metadata&limit=${limit}${cursor === null ? "" : `&cursor=${encodeURIComponent(cursor)}`}`;
        const payload = await request(`/sync/v1/objects${query}`);
        if (!payload || payload.protocolVersion !== PROTOCOL_VERSION || payload.view !== "metadata"
          || !Array.isArray(payload.objects) || payload.objects.length > limit
          || (payload.nextCursor !== null && (typeof payload.nextCursor !== "string"
            || !payload.nextCursor || payload.nextCursor.length > 1024
            || !/^[A-Za-z0-9_-]+$/.test(payload.nextCursor)))) fail("Invalid inventory response");
        return { protocolVersion: PROTOCOL_VERSION, view: "metadata",
          objects: payload.objects.map(assertInventoryEntry), nextCursor: payload.nextCursor };
      },
      list: async (objectId = "") => {
        const payload = await request(`/sync/v1/objects${objectId ? `/${encodeURIComponent(objectId)}` : ""}`);
        // LIST is an untrusted historical read, not ingress authorization.
        // Preserve expired signed bytes for the engine's independent
        // signature/pin/revocation checks; POST and the public normalize API
        // continue to require a fresh authorization.
        if (Array.isArray(payload.objects)) return { ...payload, protocolVersion: PROTOCOL_VERSION, objects: payload.objects.map((record) => assertOpaqueEnvelope(record, false)) };
        return assertOpaqueEnvelope(payload, false);
      },
      history: async (objectId) => {
        const versions = [];
        for await (const page of iterateHistoryPages(objectId, {
          maxPages: HISTORY_MAX_PAGES,
          maxTotalItems: HISTORY_MAX_TOTAL_ITEMS,
          maxTotalBytes: HISTORY_MAX_TOTAL_BYTES,
          requireUniqueVersions: true,
        })) versions.push(...page);
        return { protocolVersion: PROTOCOL_VERSION, versions };
      },
      historyPages: async function* (objectId, {
        signal = null,
        maxPages = HISTORY_BROWSE_MAX_PAGES,
        maxTotalItems = HISTORY_BROWSE_MAX_TOTAL_ITEMS,
        maxTotalBytes = HISTORY_BROWSE_MAX_TOTAL_BYTES,
      } = {}) {
        if (!Number.isSafeInteger(maxPages) || maxPages < 1
          || !Number.isSafeInteger(maxTotalItems) || maxTotalItems < 1
          || !Number.isSafeInteger(maxTotalBytes) || maxTotalBytes < 1
          || maxPages > HISTORY_BROWSE_MAX_PAGES
          || maxTotalItems > HISTORY_BROWSE_MAX_TOTAL_ITEMS
          || maxTotalBytes > HISTORY_BROWSE_MAX_TOTAL_BYTES) {
          fail("Invalid sync history page limits");
        }
        yield* iterateHistoryPages(objectId, {
          maxPages,
          maxTotalItems,
          maxTotalBytes,
          requireUniqueVersions: false,
          signal,
        });
      },
      pauseReview: async (targetDeviceId) => {
        if (typeof targetDeviceId !== "string") fail("Valid sync device id is required");
        const target = id(targetDeviceId);
        const payload = await request(`/sync/v1/devices/pause-review?deviceId=${encodeURIComponent(target)}`, {}, 16 * 1024);
        if (!payload || typeof payload !== "object" || Array.isArray(payload)
          || payload.protocolVersion !== PROTOCOL_VERSION || payload.deviceId !== target
          || typeof payload.paused !== "boolean") fail("Invalid sync pause review response");
        if (!payload.paused) {
          if (Object.keys(payload).sort().join(",") !== "deviceId,paused,protocolVersion") {
            fail("Invalid sync pause review response");
          }
          return { protocolVersion: PROTOCOL_VERSION, deviceId: target, paused: false };
        }
        const allowed = ["protocolVersion", "deviceId", "paused", "reason", "limit", "windowMs",
          "evidenceAvailable", "destructiveEvents", "affectedObjectCount", "affectedObjects", "truncated"];
        allowedOnly(payload, allowed, "sync pause review response");
        const evidenceAvailable = payload.evidenceAvailable === undefined
          ? Boolean(payload.destructiveEvents || payload.affectedObjectCount)
          : payload.evidenceAvailable;
        if (!new Set(["destructive_burst", "object_burst", "capacity_limit", "unknown"]).has(payload.reason)
          || (payload.limit === null ? payload.reason !== "object_burst"
            : !Number.isSafeInteger(payload.limit) || payload.limit < 1)
          || !Number.isSafeInteger(payload.windowMs) || payload.windowMs < 1
          || typeof evidenceAvailable !== "boolean"
          || !Number.isSafeInteger(payload.destructiveEvents) || payload.destructiveEvents < 0
          || !Number.isSafeInteger(payload.affectedObjectCount) || payload.affectedObjectCount < 0
          || !Array.isArray(payload.affectedObjects)
          || payload.affectedObjects.length > 32
          || typeof payload.truncated !== "boolean"
          || (evidenceAvailable
            ? !payload.destructiveEvents && !payload.affectedObjectCount
            : payload.destructiveEvents || payload.affectedObjectCount || payload.affectedObjects.length || payload.truncated)) {
          fail("Invalid sync pause review response");
        }
        const seenObjects = new Set();
        let reviewedEventCount = 0;
        const affectedObjects = payload.affectedObjects.map((entry) => {
          exact(entry, ["objectId", "count"], "sync pause review object");
          const objectId = id(entry.objectId);
          if (seenObjects.has(objectId) || !Number.isSafeInteger(entry.count) || entry.count < 1) {
            fail("Invalid sync pause review object");
          }
          seenObjects.add(objectId);
          reviewedEventCount += entry.count;
          return { objectId, count: entry.count };
        });
        if (payload.affectedObjectCount < affectedObjects.length
          || payload.truncated !== (payload.affectedObjectCount > affectedObjects.length)
          || reviewedEventCount > payload.destructiveEvents) fail("Invalid sync pause review response");
        return { protocolVersion: PROTOCOL_VERSION, deviceId: target, paused: true,
          reason: payload.reason, limit: payload.limit, windowMs: payload.windowMs,
          evidenceAvailable,
          destructiveEvents: payload.destructiveEvents,
          affectedObjectCount: payload.affectedObjectCount,
          affectedObjects, truncated: payload.truncated };
      },
      // Releasing a ransomware-shield pause is NEVER a sync-device proof or
      // a new ciphertext admission. The server independently re-authenticates
      // the account and (when enabled) consumes a one-use second factor.
      resumeDevice: async (targetDeviceId, credentials) => {
        const target = id(targetDeviceId);
        if (!credentials || typeof credentials !== "object" || Array.isArray(credentials)
          || typeof credentials.password !== "string" || !credentials.password
          || credentials.password.length > 1024) fail("Resume password required");
        const caller = id(credentials.deviceId);
        if (target === caller) fail("Paused device cannot resume itself");
        if (credentials.code !== undefined
          && (typeof credentials.code !== "string" || credentials.code.length > 256)) {
          fail("Invalid second factor");
        }
        const body = { password: credentials.password, deviceId: caller };
        if (credentials.code !== undefined) body.code = credentials.code;
        const payload = await request(`/sync/v1/devices/${encodeURIComponent(target)}/resume`, {
          method: "POST", body: JSON.stringify(body),
        });
        if (payload.protocolVersion !== PROTOCOL_VERSION || payload.deviceId !== target
          || payload.paused !== false || typeof payload.wasPaused !== "boolean") {
          fail("Invalid sync resume response");
        }
        return { protocolVersion: PROTOCOL_VERSION, deviceId: target,
          paused: false, wasPaused: payload.wasPaused };
      },
      push: (envelope) => {
        const normalized = assertOpaqueEnvelope(envelope);
        const deleteRequest = normalized.operation === "delete";
        return request(`/sync/v1/objects${deleteRequest ? `/${encodeURIComponent(normalized.objectId)}` : ""}`, { method: deleteRequest ? "DELETE" : "POST", body: JSON.stringify(normalized) });
      },
      // The protected overwrite handshake must be ONE remote transaction.
      // Two consecutive push() calls would delete the displaced destination
      // before a separately rejected MOVE; callers must use this endpoint
      // only when their store/authority actually supports atomic batch CAS.
      pushBatch: (envelopes) => {
        if (!Array.isArray(envelopes) || envelopes.length !== 2) {
          fail("Protected compound sync requires exactly two signed operations");
        }
        const [deleted, moved] = envelopes.map((entry) => assertOpaqueEnvelope(entry));
        if (deleted.operation !== "delete" || moved.operation !== "move"
          || !deleted.authorization || !moved.authorization
          || deleted.metadata.path !== moved.metadata.path
          || deleted.compartmentId !== moved.compartmentId
          || deleted.keyEpoch !== moved.keyEpoch
          || deleted.objectId === moved.objectId || deleted.fileId === moved.fileId
          || deleted.operationId === moved.operationId
          || deleted.deviceId !== moved.deviceId
          || deleted.authorization.replayId === moved.authorization.replayId
          || deleted.authorization.idempotencyKey === moved.authorization.idempotencyKey) {
          fail("Invalid authenticated DELETE-before-MOVE transaction");
        }
        return request("/sync/v1/objects/batch", {
          method: "POST", body: JSON.stringify({ operations: [deleted, moved] }),
        });
      },
      validate: assertOpaqueEnvelope,
      normalize: assertOpaqueEnvelope,
      protocolVersion: PROTOCOL_VERSION,
    };
  }

  return { PROTOCOL_VERSION, OPERATION_FIELDS, SyncConflictError, assertOpaqueEnvelope,
    assertInventoryEntry, createOpaqueSyncAdapter, normalizeOpaqueEnvelope: assertOpaqueEnvelope };
}));
