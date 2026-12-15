(function (root, factory) {
  if (typeof module === "object" && module.exports)
    module.exports = factory(require("node:crypto").webcrypto);
  else root.RootarkZk1ProtectedLocalSearch = factory(root.crypto);
}(typeof globalThis === "object" ? globalThis : this, function (webCrypto) {
  "use strict";

  // Browser-only materialized view of an independently verified signed catalog.
  // No query, filename, metadata key or index ever crosses the HTTP boundary.
  const DB = "rootark-zk1-protected-local-search-v1";
  const STORE = "catalogs";
  const FORMAT = "rootark-zk1-protected-local-search/v2";
  const CLEARED = "rootark-zk1-protected-local-search/clear/v1";
  const PAGE_SIZE = 100;
  const MAX_INDEX_BYTES = 4 * 1024 * 1024;
  const localGenerations = new Map();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const id = /^[A-Za-z0-9_-]{22}$/;
  const digest = /^[A-Za-z0-9_-]{43}$/;
  const emptyHeadDigest = "A".repeat(43);
  function deny() { throw new Error("ZK_LOCAL_SEARCH_DENIED"); }
  function live(check) {
    const value = check();
    if (value === false || value && typeof value.then === "function") deny();
  }
  function generationChanged() {
    const error = Error("INDEXEDDB_GENERATION_CHANGED");
    error.code = "INDEXEDDB_GENERATION_CHANGED";
    return error;
  }
  function sameScope(a, b) {
    return ["account_id", "compartment_id", "keyring_id"]
      .every((name) => {
        if (a?.[name] !== b?.[name]) return false;
        try {
          decode64(a[name], name === "compartment_id" ? 1 : 16,
            name === "compartment_id" ? 128 : 16);
          return true;
        } catch (_) { return false; }
      });
  }
  function scopeOf(grant) {
    return { account_id: grant.account_id, compartment_id: grant.compartment_id,
      keyring_id: grant.keyring_id };
  }
  function headOf(value) {
    if (!Number.isSafeInteger(value?.sequence) || value.sequence < 0
      || !digest.test(value?.digest)
      || (value.sequence === 0 && value.digest !== emptyHeadDigest)) deny();
    return { sequence: value.sequence, digest: value.digest };
  }
  async function context(input) {
    const { grant, baseline, ownerRevision, ownerEpoch, ownerDigest } = input;
    if (!grant || grant.revoked_at_epoch !== null
      || typeof grant.device_id !== "string" || grant.device_id.length < 1
      || grant.device_id.length > 128
      || !Number.isSafeInteger(ownerRevision) || ownerRevision < 1
      || !Number.isSafeInteger(ownerEpoch) || ownerEpoch < 1
      || !digest.test(ownerDigest)
      || grant.manifest_revision !== ownerRevision
      || grant.manifest_digest !== ownerDigest
      || grant.current_epoch !== ownerEpoch
      || !Array.isArray(baseline?.entries) || baseline.entries.length > 4096) deny();
    const grantJSON = JSON.stringify(grant);
    const scope = scopeOf(grant);
    const deviceId = grant.device_id;
    const head = headOf(baseline.head);
    const grantDigest = encode64(new Uint8Array(await webCrypto.subtle.digest(
      "SHA-256", encoder.encode(grantJSON))));
    return { format: FORMAT, scope, deviceId, grantDigest,
      ownerRevision, ownerEpoch, ownerDigest, head,
      count: baseline.entries.length };
  }
  function encode64(bytes) {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function decode64(value, minimum, maximum = minimum) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)
      || value.length > Math.ceil(maximum * 4 / 3) + 4) deny();
    let output;
    try { output = Uint8Array.from(atob(value.replace(/-/g, "+")
      .replace(/_/g, "/").padEnd(Math.ceil(value.length / 4) * 4, "=")),
    (char) => char.charCodeAt(0)); } catch (_) { deny(); }
    if (output.length < minimum || output.length > maximum
      || encode64(output) !== value) deny();
    return output;
  }
  async function sealingKey(raw, scope, deviceId) {
    if (!(raw instanceof Uint8Array) || raw.length !== 32
      || !webCrypto?.subtle) deny();
    const base = await webCrypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
    const salt = await webCrypto.subtle.digest("SHA-256",
      encoder.encode(JSON.stringify([FORMAT, scope.account_id,
        scope.compartment_id, scope.keyring_id, deviceId])));
    return webCrypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt,
      info: encoder.encode("Root.ark/zk-1/protected-local-search/aes-gcm/v2") },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  }
  function store(indexedDBImpl) {
    if (typeof indexedDBImpl?.open !== "function") throw Error("INDEXEDDB_UNAVAILABLE");
    async function transaction(mode, operation, key, value, assertCurrent, expectedGeneration) {
      const database = await new Promise((resolve, reject) => {
        const request = indexedDBImpl.open(DB, 1);
        request.onupgradeneeded = () => {
          if (!request.result.objectStoreNames.contains(STORE))
            request.result.createObjectStore(STORE);
        };
        request.onerror = request.onblocked = () => reject(Error("INDEXEDDB_UNAVAILABLE"));
        request.onsuccess = () => resolve(request.result);
      });
      try {
        return await new Promise((resolve, reject) => {
          let result;
          try {
            const tx = database.transaction(STORE, mode);
            const objectStore = tx.objectStore(STORE);
            if (operation === "write") assertCurrent?.();
            const request = operation === "read" || operation === "write"
              ? objectStore.get(key)
              : operation === "clear" ? objectStore.put(value, key)
                : objectStore.delete(key);
            request.onsuccess = () => {
              result = request.result;
              if (operation !== "write") return;
              let write;
              try {
                assertCurrent?.();
                if ((request.result?.generation ?? null) !== expectedGeneration)
                  throw generationChanged();
                write = objectStore.put(value, key);
              } catch (error) {
                try { tx.abort(); } catch (_) { /* The transaction may already be ending. */ }
                reject(error);
                return;
              }
              write.onsuccess = () => {
                try { assertCurrent?.(); }
                catch (error) {
                  try { tx.abort(); } catch (_) { /* The transaction may already be ending. */ }
                  reject(error);
                }
              };
              write.onerror = () => reject(Error("INDEXEDDB_UNAVAILABLE"));
            };
            request.onerror = () => reject(Error("INDEXEDDB_UNAVAILABLE"));
            tx.oncomplete = () => resolve(result);
            tx.onerror = tx.onabort = () => reject(Error("INDEXEDDB_UNAVAILABLE"));
          } catch (error) { reject(error); }
        });
      } finally { database.close(); }
    }
    return {
      read: (key) => transaction("readonly", "read", key),
      write: (key, value, expectedGeneration, assertCurrent) =>
        transaction("readwrite", "write", key, value, assertCurrent, expectedGeneration),
      clear: (key, value) => transaction("readwrite", "clear", key, value),
      delete: (key) => transaction("readwrite", "delete", key),
    };
  }
  function cacheKey(scope, deviceId) {
    return JSON.stringify([scope.account_id, scope.compartment_id, scope.keyring_id, deviceId]);
  }
  function legacyCacheKey(scope) {
    return JSON.stringify([scope.account_id, scope.compartment_id, scope.keyring_id]);
  }
  function generation(key) {
    return localGenerations.get(key) || 0;
  }
  function advanceGeneration(key) {
    const next = generation(key) + 1;
    localGenerations.set(key, next);
    return next;
  }
  function snapshotAad(contextJSON, generationId) {
    return encoder.encode(JSON.stringify([contextJSON, generationId]));
  }
  function validGeneration(value) {
    try { decode64(value, 16); return true; } catch (_) { return false; }
  }
  function latestEntries(baseline) {
    const latest = new Map();
    const seen = new Set();
    for (const entry of baseline.entries) {
      if (!entry || !id.test(entry.objectId)
        || !Number.isSafeInteger(entry.revision) || entry.revision < 1
        || !Number.isSafeInteger(entry.epoch) || entry.epoch < 1) deny();
      const key = entry.objectId + ":" + entry.revision;
      if (seen.has(key)) deny();
      seen.add(key);
      const prev = latest.get(entry.objectId);
      if (!prev || entry.revision > prev.revision) {
        latest.delete(entry.objectId);
        latest.set(entry.objectId, entry);
      }
    }
    return [...latest.values()];
  }
  function validRows(rows, expected) {
    if (!Array.isArray(rows) || rows.length !== expected.length
      || rows.length > 4096) deny();
    for (let i = 0; i < rows.length; i++) {
      const row = rows[i];
      const signed = expected[i];
      if (!row || !signed || !id.test(row.objectId)
        || row.objectId !== signed.objectId || row.revision !== signed.revision
        || row.epoch !== signed.epoch || !Number.isSafeInteger(row.revision)
        || row.revision < 1 || !Number.isSafeInteger(row.epoch) || row.epoch < 1
        || typeof row.logicalTrashCandidate !== "boolean"
        || (row.logicalTrashCandidate ? row.name !== null
          : typeof row.name !== "string" || row.name.length < 1
            || row.name.length > 220)) deny();
    }
    return rows;
  }
  function validCachedRows(rows, expected) {
    if (!Array.isArray(rows) || rows.length > expected.length || rows.length > 4096) deny();
    const signed = new Map(expected.map((entry) =>
      [entry.objectId + ":" + entry.revision, entry]));
    const seen = new Set();
    for (const row of rows) {
      const key = row?.objectId + ":" + row?.revision;
      const source = signed.get(key);
      if (!row || !source || seen.has(key) || row.epoch !== source.epoch
        || !id.test(row.objectId) || !Number.isSafeInteger(row.revision) || row.revision < 1
        || !Number.isSafeInteger(row.epoch) || row.epoch < 1
        || row.logicalTrashCandidate !== false
        || typeof row.name !== "string" || row.name.length < 1 || row.name.length > 220) deny();
      seen.add(key);
    }
    return rows;
  }
  function verifyOpening(opened, contextValue, baseline) {
    const expected = latestEntries(baseline);
    if (opened?.independentlySignedCatalog !== true
      || opened.plaintextSentToServer !== false
      || opened.authorizesMutation !== false
      || !sameScope(opened.scope, contextValue.scope)
      || opened.deviceId !== contextValue.deviceId
      || opened.grantDigest !== contextValue.grantDigest
      || opened.head?.sequence !== contextValue.head.sequence
      || opened.head.digest !== contextValue.head.digest
      || opened.totalMatches !== expected.length) deny();
    return validRows(opened.entries, expected)
      .filter((row) => row.logicalTrashCandidate !== true);
  }
  function checkedOffset(offset) {
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > 4000
      || offset % PAGE_SIZE !== 0) deny();
    return offset;
  }
  function filtered(rows, term, head, persisted, offset = 0) {
    checkedOffset(offset);
    const query = term.normalize("NFC").toLowerCase();
    let totalMatches = 0;
    const entries = [];
    for (const row of rows) {
      if (!query || row.name.normalize("NFC").toLowerCase().includes(query)) {
        if (totalMatches >= offset && entries.length < PAGE_SIZE) entries.push(row);
        totalMatches++;
      }
    }
    if (offset !== 0 && offset >= totalMatches) deny();
    return Object.freeze({ head, entries: Object.freeze(entries), totalMatches,
      offset, pageSize: PAGE_SIZE, hasPrevious: offset > 0,
      hasNext: offset + entries.length < totalMatches,
      persistedIndex: persisted, plaintextSentToServer: false,
      independentlySignedCatalog: true, authorizesMutation: false });
  }
  function renderVerifiedResults(container, entries, selectedInput, assertLive,
    revisionInput, paging) {
    if (!container?.ownerDocument || typeof container.replaceChildren !== "function"
      || !selectedInput || typeof assertLive !== "function"
      || !Array.isArray(entries) || entries.length > 4096) deny();
    if (paging !== undefined) {
      if (!paging || !Number.isSafeInteger(paging.totalMatches)
        || paging.totalMatches < entries.length || paging.totalMatches > 4096
        || paging.offset + entries.length > paging.totalMatches
        || paging.pageSize !== PAGE_SIZE || entries.length > PAGE_SIZE
        || typeof paging.readPage !== "function"
        || (paging.onPage !== undefined && typeof paging.onPage !== "function")
        || (paging.onDenied !== undefined && typeof paging.onDenied !== "function")) deny();
      checkedOffset(paging.offset);
    }
    const fragment = container.ownerDocument.createDocumentFragment();
    for (const entry of entries) {
      if (!entry || !id.test(entry.objectId)
        || !Number.isSafeInteger(entry.revision) || entry.revision < 1
        || typeof entry.logicalTrashCandidate !== "boolean"
        || (entry.logicalTrashCandidate ? entry.name !== null
          : typeof entry.name !== "string" || !entry.name || entry.name.length > 220)) deny();
      const item = container.ownerDocument.createElement("div");
      item.textContent = (entry.logicalTrashCandidate
        ? "Lixeira lógica (verifique o tombstone assinado)" : entry.name)
        + " · revisão " + entry.revision + " ";
      const button = container.ownerDocument.createElement("button");
      button.type = "button";
      button.className = "button button-quiet";
      button.textContent = "Selecionar objeto";
      button.addEventListener("click", () => {
        try {
          if (!container.contains(button) || assertLive() === false) return;
          selectedInput.value = entry.objectId;
          if (revisionInput) revisionInput.value = String(entry.revision);
          selectedInput.focus();
        } catch (_) { /* Logout/session switch invalidates this local selection. */ }
      });
      item.append(button);
      fragment.append(item);
    }
    if (paging && paging.totalMatches > PAGE_SIZE) {
      const navigation = container.ownerDocument.createElement("div");
      navigation.className = "zk1-workspace-actions";
      const label = container.ownerDocument.createElement("span");
      label.textContent = "Resultados " + (paging.offset + 1) + "–"
        + (paging.offset + entries.length) + " de " + paging.totalMatches;
      navigation.append(label);
      const addButton = (direction, offset, title) => {
        const button = container.ownerDocument.createElement("button");
        button.type = "button";
        button.className = "button button-quiet";
        button.dataset.zk1Page = direction;
        button.textContent = title;
        button.addEventListener("click", async () => {
          try {
            if (!container.contains(button) || assertLive() === false) return;
            button.disabled = true;
            const page = await paging.readPage(offset);
            if (!container.contains(button) || assertLive() === false) return;
            if (page?.offset !== offset || page.totalMatches !== paging.totalMatches
              || page.plaintextSentToServer !== false
              || page.independentlySignedCatalog !== true
              || page.authorizesMutation !== false) deny();
            renderVerifiedResults(container, page.entries, selectedInput,
              assertLive, revisionInput, { ...page, readPage: paging.readPage,
                onPage: paging.onPage, onDenied: paging.onDenied });
            paging.onPage?.(page);
          } catch (_) {
            // Only the still-mounted page may clear results on denial.
            // An older pending request must never erase a newer verified search.
            if (container.contains(button)) {
              container.replaceChildren();
              try { paging.onDenied?.(); } catch (_) { /* Fail closed. */ }
            }
          } finally { button.disabled = false; }
        });
        navigation.append(button);
      };
      if (paging.offset > 0)
        addButton("previous", paging.offset - PAGE_SIZE, "Anterior");
      if (paging.offset + entries.length < paging.totalMatches)
        addButton("next", paging.offset + PAGE_SIZE, "Próxima");
      fragment.append(navigation);
    }
    container.replaceChildren(fragment);
  }
  async function search(input) {
    let metadataRaw;
    try {
      if (typeof input?.assertLive !== "function" || typeof input.term !== "string"
        || input.term.length > 120
        || (input.onProgress !== undefined && typeof input.onProgress !== "function")
        || typeof input.client?.readPrivateListing !== "function"
        || typeof input.client?.verifyPrivateListingHead !== "function"
        || !input.grant || typeof input.grant !== "object" || Array.isArray(input.grant)
        || !(input.metadataRaw instanceof Uint8Array) || input.metadataRaw.length !== 32) deny();
      // Keep the original session guard and independently signed readers across
      // IndexedDB/WebCrypto awaits. Caller-owned callbacks can be replaced while
      // an operation is pending; the replacement must never become authority.
      const assertLive = input.assertLive.bind(input);
      const readPrivateListing = input.client.readPrivateListing.bind(input.client);
      const verifyPrivateListingHead = input.client.verifyPrivateListingHead.bind(input.client);
      const baseline = input.baseline;
      const term = input.term;
      const grant = Object.freeze({ ...input.grant });
      const indexedDBImpl = input.indexedDBImpl;
      const onProgress = input.onProgress?.bind(input);
      metadataRaw = new Uint8Array(input.metadataRaw);
      const ownedInput = { ...input, baseline, term, grant };
      const key = cacheKey(scopeOf(grant), grant.device_id);
      const invocationGeneration = generation(key);
      const assertCurrent = () => {
        live(assertLive);
        if (generation(key) !== invocationGeneration) deny();
      };
      assertCurrent();
      const pinned = await context(ownedInput);
      assertCurrent();
      if (cacheKey(pinned.scope, pinned.deviceId) !== key) deny();
      const contextJSON = JSON.stringify(pinned);
      const oldCacheKey = legacyCacheKey(pinned.scope);
      let database = null, record;
      try {
        database = store(indexedDBImpl);
        record = await database.read(key);
      } catch (_) { database = null; }
      assertCurrent();
    const expectedGeneration = record?.generation ?? null;
      let rows, usedCache = false, generationId = null;
      const matching = record?.format === FORMAT && record.context === contextJSON
        && validGeneration(record.generation);
      if (matching) {
        // Revalidate CAS, witness and device grant before any cached name is released.
        const verified = await verifyPrivateListingHead(baseline);
        assertCurrent();
        if (!sameScope(verified?.scope, pinned.scope)
          || verified.deviceId !== pinned.deviceId
          || verified.grantDigest !== pinned.grantDigest
          || verified.head?.sequence !== pinned.head.sequence
          || verified.head.digest !== pinned.head.digest) deny();
        const secret = await sealingKey(metadataRaw, pinned.scope, pinned.deviceId);
        assertCurrent();
        const opened = new Uint8Array(await webCrypto.subtle.decrypt({ name: "AES-GCM",
          iv: decode64(record.iv, 12),
          additionalData: snapshotAad(record.context, record.generation), tagLength: 128 },
        secret, decode64(record.ciphertext, 16, MAX_INDEX_BYTES + 16)));
        try {
          assertCurrent();
          if (opened.byteLength > MAX_INDEX_BYTES) deny();
          rows = validCachedRows(JSON.parse(decoder.decode(opened)), latestEntries(baseline));
        } finally { opened.fill(0); }
        generationId = record.generation;
        usedCache = true;
      } else {
        const sourceKey = await webCrypto.subtle.importKey("raw", metadataRaw,
          { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
        assertCurrent();
        const opened = await readPrivateListing(baseline, sourceKey, "", onProgress);
        assertCurrent();
        rows = verifyOpening(opened, pinned, baseline);
        if (database) {
          const secret = await sealingKey(metadataRaw, pinned.scope, pinned.deviceId);
          assertCurrent();
          const raw = encoder.encode(JSON.stringify(rows));
          let iv, ciphertext;
          try {
            if (raw.byteLength > MAX_INDEX_BYTES) deny();
            generationId = encode64(webCrypto.getRandomValues(new Uint8Array(16)));
            iv = webCrypto.getRandomValues(new Uint8Array(12));
            ciphertext = await webCrypto.subtle.encrypt({ name: "AES-GCM",
              iv, additionalData: snapshotAad(contextJSON, generationId), tagLength: 128 },
            secret, raw);
          } finally {
            raw.fill(0);
          }
          assertCurrent();
          try {
            await database.write(key, { format: FORMAT, context: contextJSON, generation: generationId,
              iv: encode64(iv), ciphertext: encode64(new Uint8Array(ciphertext)) },
            expectedGeneration, assertCurrent);
            if (oldCacheKey !== key) await database.delete(oldCacheKey);
          } catch (error) {
            if (error?.code === "INDEXEDDB_GENERATION_CHANGED") deny();
            // Persistence is optional; the full catalog is already authenticated.
            // Continue in-memory, never falling back to unverified cached bytes.
            database = null;
            generationId = null;
          }
          assertCurrent();
        }
      }
      const persisted = Boolean(database);
      const assertStoredGeneration = async () => {
        if (!database || !generationId) return;
        const current = await database.read(key);
        assertCurrent();
        if (current?.format !== FORMAT || current.context !== contextJSON
          || current.generation !== generationId) deny();
      };
      // Even a genuinely verified head can advance while IndexedDB or AEAD
      // is pending. Release no cached or freshly indexed private names until
      // a second independent signed read proves the same pinned CAS/scope.
      const finalVerified = await verifyPrivateListingHead(baseline);
      assertCurrent();
      if (!sameScope(finalVerified?.scope, pinned.scope)
        || finalVerified.deviceId !== pinned.deviceId
        || finalVerified.grantDigest !== pinned.grantDigest
        || finalVerified.head?.sequence !== pinned.head.sequence
        || finalVerified.head.digest !== pinned.head.digest) deny();
      await assertStoredGeneration();
      // The initial action can release and zero its imported metadata key.
      // Keep only the authenticated in-memory rows for page navigation.
      rows = Object.freeze(rows.map((row) => Object.freeze({
        objectId: row.objectId, revision: row.revision, epoch: row.epoch,
        name: row.name, logicalTrashCandidate: row.logicalTrashCandidate,
      })));
      const readPage = async (offset) => {
        try {
          checkedOffset(offset);
          assertCurrent();
          // Every page requires a fresh independent CAS/witness/grant check.
          // No page fetch sends its term, any name, or the metadata key.
          const verified = await verifyPrivateListingHead(baseline);
          assertCurrent();
          if (!sameScope(verified?.scope, pinned.scope)
            || verified.deviceId !== pinned.deviceId
            || verified.grantDigest !== pinned.grantDigest
            || verified.head?.sequence !== pinned.head.sequence
            || verified.head.digest !== pinned.head.digest) deny();
          await assertStoredGeneration();
          const latest = await verifyPrivateListingHead(baseline);
          assertCurrent();
          if (!sameScope(latest?.scope, pinned.scope)
            || latest.deviceId !== pinned.deviceId
            || latest.grantDigest !== pinned.grantDigest
            || latest.head?.sequence !== pinned.head.sequence
            || latest.head.digest !== pinned.head.digest) deny();
          await assertStoredGeneration();
          return filtered(rows, term, pinned.head, persisted, offset);
        } catch (_) { deny(); }
      };
      return Object.freeze({ ...filtered(rows, term, pinned.head, persisted),
        readPage, reusedIndex: usedCache });
    } catch (_) { deny(); }
    finally { metadataRaw?.fill(0); }
  }
  async function clear(input) {
    try {
      if (!input?.grant || typeof input.assertLive !== "function"
        || typeof input.grant.device_id !== "string" || !input.grant.device_id) deny();
      const assertLive = input.assertLive.bind(input);
      live(assertLive);
      const scope = scopeOf(input.grant);
      const key = cacheKey(scope, input.grant.device_id);
      advanceGeneration(key);
      const database = store(input.indexedDBImpl);
      const generationId = encode64(webCrypto.getRandomValues(new Uint8Array(16)));
      await database.clear(key, { format: CLEARED, generation: generationId });
      await database.delete(legacyCacheKey(scope));
      live(assertLive);
    } catch (_) { deny(); }
  }
  return Object.freeze({ search, clear, renderVerifiedResults });
}));
