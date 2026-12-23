"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const search = require("../public/client/rootark-zk1-protected-local-search");

// Only IndexedDB and independent catalog I/O are substituted. AES-GCM/HKDF is real.
function indexedDBMemory() {
  const rows = new Map();
  let opened = false;
  let rejectWrites = false;
  return {
    rows,
    denyWrites() { rejectWrites = true; },
    open() {
      const req = {};
      const db = {
        objectStoreNames: { contains: (name) => name === "catalogs" && opened },
        createObjectStore(name) { assert.equal(name, "catalogs"); },
        close() {},
        transaction(name, mode) {
          assert.equal(name, "catalogs");
          let pending = 0;
          let aborted = false;
          const tx = {
            abort() {
              if (aborted) return;
              aborted = true;
              queueMicrotask(() => tx.onabort?.());
            },
            objectStore() {
              return {
                get(key) { return request(() => rows.get(key)); },
                put(value, key) {
                  assert.equal(mode, "readwrite");
                  if (rejectWrites) {
                    const call = {};
                    queueMicrotask(() => { call.onerror?.(); tx.onabort?.(); });
                    return call;
                  }
                  return request(() => { rows.set(key, structuredClone(value)); return key; });
                },
                delete(key) {
                  assert.equal(mode, "readwrite");
                  return request(() => { rows.delete(key); return undefined; });
                },
              };
            },
          };
          function request(fn) {
            const call = {};
            pending++;
            queueMicrotask(() => {
              if (aborted) return;
              try {
                call.result = fn();
                call.onsuccess?.();
              } catch (error) {
                call.error = error;
                call.onerror?.();
                tx.onerror?.();
              }
              pending--;
              if (pending === 0) queueMicrotask(() => {
                if (!aborted && pending === 0) tx.oncomplete?.();
              });
            });
            return call;
          }
          return tx;
        },
      };
      queueMicrotask(() => {
        req.result = db;
        if (!opened) req.onupgradeneeded?.();
        opened = true;
        queueMicrotask(() => req.onsuccess?.());
      });
      return req;
    },
  };
}

function fixture(database, names = ["Relato\u0301rio [2026].txt", "secret-private-name.txt", null]) {
  const scope = Object.fromEntries(["account_id", "compartment_id", "keyring_id"]
    .map((key) => [key, crypto.randomBytes(16).toString("base64url")]));
  scope.compartment_id = Buffer.from("fixture-compartment").toString("base64url");
  const ownerDigest = crypto.randomBytes(32).toString("base64url");
  const grant = { ...scope, device_id: "device-current", revoked_at_epoch: null,
    manifest_revision: 7, manifest_digest: ownerDigest, current_epoch: 2 };
  const grantDigest = crypto.createHash("sha256").update(JSON.stringify(grant)).digest("base64url");
  const entries = names.map((name, i) => ({
    objectId: crypto.randomBytes(16).toString("base64url"),
    revision: 1, epoch: 2,
    name, logicalTrashCandidate: name === null,
  }));
  const baseline = { head: { sequence: 12,
    digest: crypto.randomBytes(32).toString("base64url") },
    entries: entries.map(({ objectId, revision, epoch }) => ({ objectId, revision, epoch })) };
  let remoteReads = 0, opened = 0, denied = false;
  const client = {
    async verifyPrivateListingHead() {
      remoteReads++;
      if (denied) throw Error("CAS_CHANGED_OR_REVOKED");
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest };
    },
    async readPrivateListing(_previous, _key, term, onProgress) {
      remoteReads++;
      assert.equal(term, "", "the server-backed read never receives a query");
      opened++;
      if (onProgress) onProgress({ completed: entries.length,
        total: entries.length, batch: 1 });
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest,
        entries, totalMatches: entries.length,
        plaintextSentToServer: false, independentlySignedCatalog: true,
        authorizesMutation: false };
    },
  };
  function input(raw, term = "") {
    return { indexedDBImpl: database, client, baseline, grant, ownerRevision: 7,
      ownerEpoch: 2, ownerDigest: crypto.randomBytes(32).toString("base64url"),
      metadataRaw: raw, term, assertLive() { if (denied) throw Error("SESSION_DENIED"); } };
  }
  return { input: (raw, term) => ({ ...input(raw, term), ownerDigest }), baseline,
    get remoteReads() { return remoteReads; }, get opened() { return opened; },
    revoke() { denied = true; }, scope };
}

test("an authenticated empty catalog accepts only its zero sequence and zero digest", async () => {
  for (const database of [indexedDBMemory(), null]) {
    const f = fixture(database, []);
    f.baseline.head = { sequence: 0, digest: Buffer.alloc(32).toString("base64url") };
    const result = await search.search(f.input(crypto.randomBytes(32), ""));
    assert.equal(result.totalMatches, 0);
    assert.deepEqual(result.entries, []);
    assert.equal(f.opened, 1);
  }

  const invalid = fixture(null, []);
  invalid.baseline.head = { sequence: 0,
    digest: crypto.randomBytes(32).toString("base64url") };
  await assert.rejects(search.search(invalid.input(crypto.randomBytes(32), "")),
    /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(invalid.opened, 0, "an invalid empty-head digest is rejected before catalog I/O");
});

test("local protected index persists encrypted names; reload uses verified CAS and no plaintext outbound", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const first = await search.search(f.input(key, "RELATÓRIO [2026]"));
  assert.equal(first.totalMatches, 1);
  assert.equal(first.entries[0].name.normalize("NFC"), "Relatório [2026].txt");
  assert.equal(f.opened, 1);
  assert.equal(database.rows.size, 1);
  assert.doesNotMatch(JSON.stringify([...database.rows.values()]),
    /secret-private-name|Retato|relat[oó]rio/i);
  const second = await search.search(f.input(key, "secret-"));
  assert.equal(second.entries[0].name, "secret-private-name.txt");
  assert.equal(f.opened, 1, "same authenticated head must reuse encrypted cache");
  const whitespace = await search.search(f.input(key, " RELATÓRIO [2026]"));
  assert.equal(whitespace.totalMatches, 0, "query whitespace remains literal");
  assert.equal(f.remoteReads, 6,
    "each invocation verifies signed catalog and rechecks the CAS before release");
  const all = await search.search(f.input(key, ""));
  assert.equal(all.entries.length, 2);
  assert.ok(all.entries.every((entry) => !entry.logicalTrashCandidate),
    "trash tombstones must never enter the protected filename index");
  f.revoke();
  await assert.rejects(search.search(f.input(key, "secret")), /ZK_LOCAL_SEARCH_DENIED/);
});

test("advanced search study documents v1 literal NFC substring matching", async () => {
  const filename = "prefix Re\u0301sume\u0301 [2026].txt";
  const f = fixture(indexedDBMemory(), [filename]);
  const result = await search.search(f.input(crypto.randomBytes(32), "RÉSUMÉ"));
  assert.equal(result.totalMatches, 1);
  assert.equal(result.entries[0].name, filename,
    "a normalized query inside the filename must match as a substring");

  const study = fs.readFileSync(path.join(__dirname,
    "../docs/architecture/protected-search-advanced-modes-study.md"), "utf8");
  assert.match(study, /case-insensitive literal substring match/i);
  assert.match(study, /not whole-filename equality/i);
});

test("a cancelled rebuild keeps the prior complete generation and publishes no partial names", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const first = await search.search(f.input(key, "secret"));
  const prior = structuredClone([...database.rows.entries()]);
  f.baseline.head = { sequence: f.baseline.head.sequence + 1,
    digest: crypto.randomBytes(32).toString("base64url") };
  const cancelled = f.input(key, "secret");
  cancelled.onProgress = () => { throw Error("CANCELLED"); };
  await assert.rejects(search.search(cancelled), /ZK_LOCAL_SEARCH_DENIED/);
  assert.deepEqual([...database.rows.entries()], prior,
    "an interrupted build must not replace or partially mutate the prior encrypted snapshot");
  await assert.rejects(first.readPage(0), /ZK_LOCAL_SEARCH_DENIED/,
    "a result page tied to an older signed catalog head must fail closed");
});

test("protected filename snapshots are device-bound and clear invalidates open result pages", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const first = await search.search(f.input(key, "secret"));
  const otherDevice = f.input(key, "secret");
  otherDevice.grant = { ...otherDevice.grant, device_id: "authorized-device-two" };
  const otherGrantDigest = crypto.createHash("sha256")
    .update(JSON.stringify(otherDevice.grant)).digest("base64url");
  const originalClient = otherDevice.client;
  otherDevice.client = {
    async verifyPrivateListingHead(...args) {
      return { ...await originalClient.verifyPrivateListingHead(...args),
        deviceId: otherDevice.grant.device_id, grantDigest: otherGrantDigest };
    },
    async readPrivateListing(...args) {
      return { ...await originalClient.readPrivateListing(...args),
        deviceId: otherDevice.grant.device_id, grantDigest: otherGrantDigest };
    },
  };
  const second = await search.search(otherDevice);
  assert.equal(second.entries[0].name, "secret-private-name.txt");
  assert.equal(f.opened, 2, "another authorized device must build its own index generation");
  assert.equal(database.rows.size, 2, "device-local indexes use distinct storage keys");

  await search.clear(otherDevice);
  await assert.rejects(second.readPage(0), /ZK_LOCAL_SEARCH_DENIED/,
    "clearing the active device index invalidates previously rendered pages");
  assert.equal(first.entries[0].name, "secret-private-name.txt",
    "clearing one device must not delete another device's encrypted index");
});

test("a caller cannot bind verified names to a different device grant", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const wrongDevice = f.input(crypto.randomBytes(32), "secret");
  wrongDevice.grant = { ...wrongDevice.grant, device_id: "forged-device" };
  await assert.rejects(search.search(wrongDevice), /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(database.rows.size, 0, "mismatched trusted device identity must publish no index");
});

test("P2: cached AES-GCM results remain hidden if signed CAS advances during decryption", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const created = await search.search(f.input(key, "secret"));
  assert.equal(created.totalMatches, 1, "real AES-GCM creates an authenticated cache");
  assert.equal(f.opened, 1);

  const input = f.input(key, "secret");
  const originalVerify = input.client.verifyPrivateListingHead.bind(input.client);
  let signedReads = 0;
  input.client.verifyPrivateListingHead = async (...args) => {
    const signed = await originalVerify(...args);
    signedReads++;
    if (signedReads === 1) return signed;
    // Another valid owner mutation arrives after the initial signed CAS
    // recheck while the cached ciphertext is being decrypted locally.
    return { ...signed, head: {
      ...signed.head, sequence: signed.head.sequence + 1,
      digest: crypto.randomBytes(32).toString("base64url"),
    } };
  };

  await assert.rejects(search.search(input), /ZK_LOCAL_SEARCH_DENIED/,
    "a changed independently signed CAS may not release cached private names");
  assert.equal(signedReads, 2, "the post-AEAD independent signed read is mandatory");
  assert.equal(f.opened, 1, "the attack exercises cached data, not a new full listing");
});

test("full 4096-row signed catalog is indexed, returns a bounded 100-hit UI page", async () => {
  const database = indexedDBMemory();
  const f = fixture(database, Array.from({ length: 4096 },
    (_, i) => "report-" + "a".repeat(209) + i.toString(16).padStart(4, "0")));
  const key = crypto.randomBytes(32);
  const first = await search.search(f.input(key, "REPORT-"));
  assert.equal(first.totalMatches, 4096);
  assert.equal(first.entries.length, 100);
  assert.equal(f.opened, 1);
  const stored = [...database.rows.values()][0];
  assert.ok(Buffer.from(stored.ciphertext, "base64url").length <= 4 * 1024 * 1024 + 16,
    "the largest accepted signed catalog stays within the serialized index cap");
  assert.doesNotMatch(JSON.stringify(stored), /report-a+/i,
    "no protected filename appears in the persisted record context");
  const again = await search.search(f.input(key, "report-"));
  assert.equal(again.totalMatches, 4096);
  assert.equal(f.opened, 1, "persistent cache covers maximum signed catalog size");
});

test("one row above the catalog cap and an index above 4 MiB publish nothing", async () => {
  const database = indexedDBMemory();
  const overRows = fixture(database, Array.from({ length: 4097 }, (_, i) => "r" + i));
  await assert.rejects(search.search(overRows.input(crypto.randomBytes(32), "r")),
    /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(overRows.opened, 0, "an oversized catalog is rejected before the signed read");
  // Control characters expand to six JSON bytes each, so valid names exceed the byte cap.
  const overBytes = fixture(database, Array.from({ length: 4096 }, () => "\u0001".repeat(220)));
  await assert.rejects(search.search(overBytes.input(crypto.randomBytes(32), "")),
    /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(database.rows.size, 0, "no partial or oversized index is persisted");
});

test("signed 4096-revision history pages locally without retaining the metadata key", async () => {
  const database = indexedDBMemory();
  const names = Array.from({ length: 4096 }, (_, i) => "history-" + String(i).padStart(4, "0"));
  const f = fixture(database, names);
  const key = crypto.randomBytes(32);
  const first = await search.search(f.input(key, ""));
  assert.equal(first.totalMatches, 4096);
  assert.equal(first.entries.length, 100, "unfiltered listing must also be bounded");
  assert.equal(first.entries[0].name, "history-0000");
  assert.equal(first.hasNext, true);
  assert.equal(first.offset, 0);
  key.fill(0); // The workspace zeroizes the local key immediately after its action.

  const readsBeforePage = f.remoteReads;
  const second = await first.readPage(100);
  assert.equal(f.remoteReads, readsBeforePage + 2,
    "each page checks signed CAS before and after verifying the persisted generation");
  assert.equal(second.entries.length, 100);
  assert.equal(second.entries[0].name, "history-0100");
  assert.equal(second.offset, 100);
  assert.equal(second.totalMatches, 4096);
  assert.equal(f.opened, 1, "page requests must not re-import the CEK or re-fetch plaintext");

  const last = await first.readPage(4000);
  assert.equal(last.entries.length, 96);
  assert.equal(last.entries.at(-1).name, "history-4095");
  assert.equal(last.hasNext, false);
  assert.equal(f.opened, 1);
  await assert.rejects(first.readPage(-100), /ZK_LOCAL_SEARCH_DENIED/);
  await assert.rejects(first.readPage(4096), /ZK_LOCAL_SEARCH_DENIED/);
  await assert.rejects(first.readPage(12), /ZK_LOCAL_SEARCH_DENIED/);
  f.baseline.head.digest = crypto.randomBytes(32).toString("base64url");
  await assert.rejects(first.readPage(200), /ZK_LOCAL_SEARCH_DENIED/,
    "a changed signed head invalidates every old in-memory page");
  f.revoke();
  await assert.rejects(first.readPage(200), /ZK_LOCAL_SEARCH_DENIED/,
    "a revoked session must never reveal another cached page");
});

test("rejected old page cannot clear a newer authenticated search, but current page denial clears", async () => {
  // Minimal browser DOM with real parentage, so replaceChildren() detaches old controls.
  const doc = {};
  const makeNode = (tag) => ({
    tag, ownerDocument: doc, parent: null, children: [], dataset: {},
    listeners: {}, textContent: "", value: "",
    addEventListener(type, callback) { this.listeners[type] = callback; },
    click() { return this.listeners.click?.(); },
    append(...children) {
      for (const child of children) { child.parent = this; this.children.push(child); }
    },
    replaceChildren(...children) {
      for (const child of this.children) child.parent = null;
      this.children = [];
      for (const child of children) {
        if (child.tag === "fragment") {
          this.append(...child.children);
          child.children = [];
        } else this.append(child);
      }
    },
    contains(target) {
      for (let current = target; current; current = current.parent)
        if (current === this) return true;
      return false;
    },
    focus() {},
  });
  doc.createDocumentFragment = () => makeNode("fragment");
  doc.createElement = (tag) => makeNode(tag);
  const container = makeNode("section");
  const selected = makeNode("input");
  const revision = makeNode("input");
  const find = (node, predicate) => {
    if (predicate(node)) return node;
    for (const child of node.children) {
      const match = find(child, predicate);
      if (match) return match;
    }
    return null;
  };
  const row = (name) => ({ name, objectId: "AAAAAAAAAAAAAAAAAAAAAA", revision: 1,
    logicalTrashCandidate: false });
  const page = (readPage, onDenied) => ({ offset: 0, totalMatches: 101,
    pageSize: 100, readPage, onDenied });
  let rejectOld, deniedOld = 0, summary = "old-query";
  search.renderVerifiedResults(container, [row("old-query")], selected, () => true,
    revision, page(() => new Promise((_, reject) => { rejectOld = reject; }),
      () => { deniedOld++; summary = "old-denied"; }));
  const oldNext = find(container, (node) => node.dataset.zk1Page === "next");
  assert.ok(oldNext);
  const pendingOld = oldNext.click();
  assert.equal(typeof rejectOld, "function");
  search.renderVerifiedResults(container, [row("new-authorized-result")], selected,
    () => true, revision);
  summary = "new-query";
  rejectOld(Error("STALE_SIGNED_CAS"));
  await pendingOld;
  assert.ok(find(container, (node) => node.textContent.includes("new-authorized-result")),
    "old async failure must preserve newer verified result nodes");
  assert.equal(deniedOld, 0, "stale callback must not issue denial for newer query");
  assert.equal(summary, "new-query", "stale callback must not overwrite newer summary");

  let rejectCurrent, deniedCurrent = 0;
  search.renderVerifiedResults(container, [row("current-revoked")], selected,
    () => true, revision, page(() => new Promise((_, reject) => {
      rejectCurrent = reject;
    }), () => { deniedCurrent++; }));
  const currentNext = find(container, (node) => node.dataset.zk1Page === "next");
  const pendingCurrent = currentNext.click();
  rejectCurrent(Error("GRANT_REVOKED"));
  await pendingCurrent;
  assert.equal(container.children.length, 0,
    "rejected current generation must still clear sensitive results");
  assert.equal(deniedCurrent, 1, "current revocation must call denial handler");
});

test("explicit local invalidation deletes only the scoped encrypted index", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const input = f.input(key, "private");
  const cacheKey = JSON.stringify([input.grant.account_id, input.grant.compartment_id,
    input.grant.keyring_id, input.grant.device_id]);
  await search.search(input);
  assert.equal(database.rows.size, 1);
  await search.clear({ grant: input.grant, indexedDBImpl: database, assertLive() {} });
  assert.equal(database.rows.get(cacheKey).format,
    "rootark-zk1-protected-local-search/clear/v1");
  assert.equal(database.rows.get(cacheKey).ciphertext, undefined,
    "clear replaces private ciphertext with an opaque generation tombstone");
  await search.search(input);
  assert.equal(f.opened, 2, "mutation must not retain the old index");
  assert.equal(database.rows.get(cacheKey).format, "rootark-zk1-protected-local-search/v2");
  const offline = await search.search({ ...input, indexedDBImpl: null });
  assert.equal(offline.persistedIndex, false);
  assert.equal(offline.totalMatches, 1);
});

test("clear from another browser realm prevents a pending index from publishing", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const input = f.input(key, "secret");
  const cacheKey = JSON.stringify([input.grant.account_id, input.grant.compartment_id,
    input.grant.keyring_id, input.grant.device_id]);
  let continueRead;
  let markReadStarted;
  const readStarted = new Promise((resolve) => { markReadStarted = resolve; });
  const readGate = new Promise((resolve) => { continueRead = resolve; });
  const originalRead = input.client.readPrivateListing.bind(input.client);
  input.client.readPrivateListing = async (...args) => {
    const opened = await originalRead(...args);
    markReadStarted();
    await readGate;
    return opened;
  };
  const pending = search.search(input);
  await readStarted;

  const filename = require.resolve("../public/client/rootark-zk1-protected-local-search");
  const cached = require.cache[filename];
  delete require.cache[filename];
  const otherRealm = require(filename);
  delete require.cache[filename];
  require.cache[filename] = cached;
  await otherRealm.clear({ grant: input.grant, indexedDBImpl: database, assertLive() {} });
  continueRead();

  await assert.rejects(pending, /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(database.rows.get(cacheKey).format,
    "rootark-zk1-protected-local-search/clear/v1");
  assert.equal(database.rows.get(cacheKey).ciphertext, undefined,
    "the interrupted realm cannot republish names after another realm clears them");
});

test("a denied IndexedDB write returns authenticated ephemeral matches without weakening revocation", async () => {
  const database = indexedDBMemory();
  database.denyWrites();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const result = await search.search(f.input(key, "secret"));
  assert.equal(result.totalMatches, 1);
  assert.equal(result.entries[0].name, "secret-private-name.txt");
  assert.equal(result.persistedIndex, false);
  assert.equal(database.rows.size, 0);
  assert.equal(f.opened, 1);
  const repeated = await search.search(f.input(key, "secret"));
  assert.equal(repeated.totalMatches, 1);
  assert.equal(repeated.persistedIndex, false);
  assert.equal(f.opened, 2);
  f.revoke();
  await assert.rejects(search.search(f.input(key, "secret")), /ZK_LOCAL_SEARCH_DENIED/);
});

test("a failed index encryption wipes the transient plaintext catalog", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  let rawBytes, sawPrivateName = false;
  const subtle = new Proxy(crypto.webcrypto.subtle, {
    get(target, property) {
      if (property === "encrypt") return async (_algorithm, _key, plaintext) => {
        rawBytes = plaintext;
        sawPrivateName = new TextDecoder().decode(plaintext)
          .includes("secret-private-name.txt");
        throw Error("FORCED_INDEX_ENCRYPT_FAILURE");
      };
      const value = Reflect.get(target, property, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const context = { crypto: { subtle,
    getRandomValues: (bytes) => crypto.webcrypto.getRandomValues(bytes) },
  TextEncoder, TextDecoder, Uint8Array, btoa, atob };
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-protected-local-search.js"), "utf8"), context);

  await assert.rejects(context.RootarkZk1ProtectedLocalSearch.search(
    f.input(crypto.randomBytes(32), "secret")), /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(sawPrivateName, true, "fixture proves the buffer held a real private name");
  assert.equal(f.opened, 1, "the signed catalog was opened before encryption failed");
  assert.equal(database.rows.size, 0, "no failed index may be persisted");
  assert.ok(rawBytes instanceof Uint8Array && rawBytes.every((byte) => byte === 0),
    "failure must zero the exact plaintext bytes passed to WebCrypto");
});

test("P2: signed cache verification cannot replace the original guard after revocation", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const raw = crypto.randomBytes(32);
  const positive = await search.search(f.input(raw, "secret-private-name"));
  assert.equal(positive.totalMatches, 1, "real AES-GCM must create a readable encrypted cache");
  assert.equal(database.rows.size, 1);

  const input = f.input(raw, "secret-private-name");
  const originalVerify = input.client.verifyPrivateListingHead;
  const originalGuard = input.assertLive;
  let signedChecks = 0;
  const bypass = () => {};
  input.client = { ...input.client, async verifyPrivateListingHead(...args) {
    const signed = await originalVerify(...args);
    signedChecks++;
    // The genuine signed read was completed while the session was live;
    // revocation then races the awaited callback's return to the searcher.
    f.revoke();
    input.assertLive = bypass;
    return signed;
  } };
  await assert.rejects(search.search(input), /ZK_LOCAL_SEARCH_DENIED/,
    "a replaced caller-owned guard must not release cached private filenames");
  assert.equal(signedChecks, 1, "fresh signed head validation really completed");
  assert.equal(input.assertLive, bypass, "the malicious callback replacement occurred");
  assert.notEqual(originalGuard, bypass);
  assert.throws(originalGuard, /SESSION_DENIED/,
    "the originally authenticated session guard detects the actual revocation");
  assert.equal(f.opened, 1, "attack targeted existing encrypted cache, not a new listing");
});

test("P2: IndexedDB callbacks cannot substitute an unsigned reader before first index build", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const raw = crypto.randomBytes(32);
  const input = f.input(raw, "forged-audit-name");
  const trustedReader = input.client.readPrivateListing;
  const signed = await trustedReader(input.baseline, null, "");
  assert.equal(signed.entries.some((entry) => entry.name === "forged-audit-name"), false);
  const injectedUnsigned = { ...signed, entries: signed.entries.map((entry, index) =>
    index === 0 ? { ...entry, name: "forged-audit-name" } : entry) };
  const open = database.open.bind(database);
  let replaced = false, unsignedReads = 0;
  database.open = () => {
    replaced = true;
    input.client.readPrivateListing = async () => {
      unsignedReads++;
      return injectedUnsigned;
    };
    return open();
  };
  const result = await search.search(input);
  assert.equal(replaced, true, "the reader replacement occurred while opening IndexedDB");
  assert.equal(unsignedReads, 0, "the forged reader must never replace the captured signed reader");
  assert.equal(result.totalMatches, 0, "unsigned names must never enter search results");
  assert.equal(f.opened, 2, "the original independently checked reader actually ran");
});

test("wrong key, tampered ciphertext, epoch change and stale CAS cannot reveal cached names", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  await search.search(f.input(key, ""));
  await assert.rejects(search.search(f.input(crypto.randomBytes(32), "secret")),
    /ZK_LOCAL_SEARCH_DENIED/);
  const [id, old] = [...database.rows][0];
  database.rows.set(id, { ...old,
    ciphertext: (old.ciphertext[0] === "A" ? "B" : "A") + old.ciphertext.slice(1) });
  await assert.rejects(search.search(f.input(key, "secret")),
    /ZK_LOCAL_SEARCH_DENIED/);
  database.rows.set(id, old);
  const rotated = f.input(key, "secret");
  rotated.ownerEpoch = 3;
  await assert.rejects(search.search(rotated), /ZK_LOCAL_SEARCH_DENIED/);
  f.baseline.head.digest = crypto.randomBytes(32).toString("base64url");
  const changed = await search.search(f.input(key, "secret"));
  assert.equal(changed.entries.length, 1);
  assert.equal(f.opened, 2, "new authenticated head must rebuild from current verified catalog");
});

test("search cap, scope fence and malformed full listing fail closed", async () => {
  const database = indexedDBMemory();
  const f = fixture(database);
  const key = crypto.randomBytes(32);
  const forbidden = f.input(key, "x".repeat(121));
  await assert.rejects(search.search(forbidden), /ZK_LOCAL_SEARCH_DENIED/);
  const bad = f.input(key, "secret");
  bad.grant = { ...bad.grant, revoked_at_epoch: 2 };
  await assert.rejects(search.search(bad), /ZK_LOCAL_SEARCH_DENIED/);
  const wrongOwner = f.input(key, "secret");
  wrongOwner.grant = { ...wrongOwner.grant,
    manifest_digest: crypto.randomBytes(32).toString("base64url") };
  await assert.rejects(search.search(wrongOwner), /ZK_LOCAL_SEARCH_DENIED/,
    "a forged owner head must not select cached corpus");
  const first = await search.search(f.input(key, "secret"));
  assert.equal(first.totalMatches, 1);
  const mixed = f.input(key, "secret");
  mixed.grant = { ...mixed.grant, compartment_id: crypto.randomBytes(16).toString("base64url") };
  await assert.rejects(search.search(mixed), /ZK_LOCAL_SEARCH_DENIED/,
    "a client for one account must not populate another account's cache");
  assert.equal(f.opened, 2);
});

test("filename query limit counts UTF-16 code units", async () => {
  const f = fixture(null);
  const key = crypto.randomBytes(32);
  await search.search(f.input(key, "😀".repeat(60)));
  await assert.rejects(search.search(f.input(key, "😀".repeat(61))),
    /ZK_LOCAL_SEARCH_DENIED/);
  assert.equal(f.opened, 1, "the 122-unit query must fail before reading the signed source");
});

test("multi-revision signed catalog indexes only latest revision per object and never resurrects trashed names", async () => {
  const database = indexedDBMemory();
  const scope = {
    account_id: crypto.randomBytes(16).toString("base64url"),
    compartment_id: Buffer.from("fixture-compartment").toString("base64url"),
    keyring_id: crypto.randomBytes(16).toString("base64url"),
  };
  const ownerDigest = crypto.randomBytes(32).toString("base64url");
  const grant = { ...scope, device_id: "device-current", revoked_at_epoch: null,
    manifest_revision: 7, manifest_digest: ownerDigest, current_epoch: 2 };
  const grantDigest = crypto.createHash("sha256").update(JSON.stringify(grant)).digest("base64url");
  const trashedId = crypto.randomBytes(16).toString("base64url");
  const renamedId = crypto.randomBytes(16).toString("base64url");
  const rawEntries = [
    { objectId: trashedId, revision: 1, epoch: 2, name: "deleted-report.txt", logicalTrashCandidate: false },
    { objectId: renamedId, revision: 1, epoch: 2, name: "old-draft.txt", logicalTrashCandidate: false },
    { objectId: trashedId, revision: 2, epoch: 2, name: null, logicalTrashCandidate: true },
    { objectId: renamedId, revision: 2, epoch: 2, name: "current-report.txt", logicalTrashCandidate: false },
  ];
  // Mirror COS #257's latestByObject deduplication from readPrivateListing:
  const latestMap = new Map();
  for (const row of rawEntries) {
    const prev = latestMap.get(row.objectId);
    if (!prev || row.revision > prev.revision) {
      latestMap.delete(row.objectId);
      latestMap.set(row.objectId, row);
    }
  }
  const latest = [...latestMap.values()];
  const baseline = {
    head: { sequence: 14, digest: crypto.randomBytes(32).toString("base64url") },
    entries: rawEntries.map(({ objectId, revision, epoch }) => ({ objectId, revision, epoch })),
  };
  let opened = 0;
  const client = {
    async verifyPrivateListingHead() {
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest };
    },
    async readPrivateListing(_prev, _key, term) {
      assert.equal(term, "");
      opened++;
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest,
        entries: latest, totalMatches: latest.length,
        plaintextSentToServer: false, independentlySignedCatalog: true, authorizesMutation: false };
    },
  };
  const key = crypto.randomBytes(32);
  const baseInput = { indexedDBImpl: database, client, baseline, grant,
    ownerRevision: 7, ownerEpoch: 2, ownerDigest, metadataRaw: key, assertLive() {} };

  const currentMatch = await search.search({ ...baseInput, term: "current-report" });
  assert.equal(currentMatch.totalMatches, 1);
  assert.equal(currentMatch.entries[0].objectId, renamedId);
  assert.equal(currentMatch.entries[0].revision, 2);

  // Cached reuse must succeed on multi-revision catalogs and exclude superseded/trashed names:
  const cachedResurrect = await search.search({ ...baseInput, term: "deleted-report" });
  assert.equal(cachedResurrect.reusedIndex, true);
  assert.equal(cachedResurrect.totalMatches, 0);
  const cachedOldName = await search.search({ ...baseInput, term: "old-draft" });
  assert.equal(cachedOldName.reusedIndex, true);
  assert.equal(cachedOldName.totalMatches, 0);
  const unfiltered = await search.search({ ...baseInput, term: "" });
  assert.equal(unfiltered.totalMatches, 1);
  assert.equal(unfiltered.entries.length, 1,
    "an empty search still omits the current logical-trash tombstone");
  assert.equal(opened, 1);

  // Adversarial: forged opening returning superseded revision 1 instead of revision 2 must deny.
  database.rows.clear();
  const forgedClient = {
    async verifyPrivateListingHead() {
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest };
    },
    async readPrivateListing() {
      return { head: baseline.head, scope, deviceId: grant.device_id, grantDigest,
        entries: [rawEntries[0], rawEntries[3]], totalMatches: 2,
        plaintextSentToServer: false, independentlySignedCatalog: true, authorizesMutation: false };
    },
  };
  await assert.rejects(search.search({ ...baseInput, client: forgedClient, term: "deleted" }),
    /ZK_LOCAL_SEARCH_DENIED/);
});
