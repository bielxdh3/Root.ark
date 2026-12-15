"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const vm = require("node:vm");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const os = require("node:os");
const http = require("node:http");
const { execFile } = require("node:child_process");
const { promisify } = require("node:util");
const { sealZk1CatalogMetadataV1 } = require("../src/crypto/rootark-zk1-opaque-catalog-client-v1");
const realCatalog = require("../public/client/rootark-zk1-browser-opaque-catalog-commit");
const sourceFile = path.join(__dirname,
  "../public/client/rootark-zk1-opaque-device-delta-sync.js");
const probeFile = path.join(__dirname, "support/issue-65-opaque-delta-browser-probe.js");
const restoreProbeFile = path.join(__dirname, "support/issue-65-opaque-restore-probe.js");

test("fresh protected catalog listing clears stale UI before asynchronous trust or key loading", () => {
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-authenticated-workspace.js"), "utf8");
  const start = source.indexOf("async function perform(action)");
  const end = source.indexOf("function showEntry()", start);
  assert.ok(start >= 0 && end > start, "authenticated workspace action handler must exist");
  const perform = source.slice(start, end);
  const clearBranch = perform.indexOf('if (action === "catalog-delta-list") {');
  const listReset = perform.indexOf('field("catalog-delta-private-list")?.replaceChildren()', clearBranch);
  const summaryReset = perform.indexOf('summary.textContent = ""', clearBranch);
  const scriptLoad = perform.indexOf("await ensureScripts()", clearBranch);
  const capabilityLoad = perform.indexOf('await api.get("/zk-1/v1/workspace-capability")', clearBranch);
  const grantLoad = perform.indexOf("await grantAndOwner()", clearBranch);
  assert.ok(clearBranch >= 0 && listReset > clearBranch && summaryReset > clearBranch,
    "a new catalog listing must synchronously clear the prior list and summary");
  for (const reset of [listReset, summaryReset]) {
    assert.ok(reset < scriptLoad && reset < capabilityLoad && reset < grantLoad,
      "stale local results must be cleared before any asynchronous prerequisite can fail");
  }
});

test("protected filename search exposes live progress and a native cancel button", () => {
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-authenticated-workspace.js"), "utf8");
  assert.match(source, /data-zk1-action="catalog-delta-list-cancel" disabled>Cancelar busca de nomes/);
  assert.match(source, /data-zk1-field="catalog-search-progress" role="status" aria-live="polite"/);
  assert.match(source, /onProgress: \(\{ completed, total, batch \}\)/);
  const cancel = source.indexOf('if (action === "catalog-delta-text-cancel" || action === "catalog-delta-list-cancel")');
  const busyGuard = source.indexOf("if (busy) return;", cancel);
  assert.ok(cancel >= 0 && busyGuard > cancel,
    "the filename cancel action must remain reachable while the shared operation gate is busy");
});

test("independently authorized opaque delta client boots without generic sync-v2", () => {
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-opaque-device-delta-sync.js"), "utf8");
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: Object.freeze({ createClient() {} }),
    RootarkZk1ProtectedHttpClient: Object.freeze({}),
    RootarkZk1CiphertextRoot: Object.freeze({}) };
  context.globalThis = context;
  vm.runInNewContext(source, context);
  assert.equal(typeof context.RootarkZk1OpaqueDeviceDeltaSync.createClient, "function");
  assert.doesNotMatch(source, /sync-client\/|rootark-sync-v2|rootark-sync-adapter/);
});

test("local filename filter caps display, counts all matches, and rejects a corrupt row after the cap", async () => {
  // Controlled signed-reader contract for the display cap. Real signatures and
  // AES-GCM decryption are exercised by browser-opaque-catalog-commit.test.js.
  const rows = Array.from({ length: 129 }, (_, index) => ({
    object_id: Buffer.alloc(16, index).toString("base64url"),
    revision: 1, epoch: 1, ciphertext_digest: new Uint8Array(32).fill(8),
    metadata_ciphertext: new Uint8Array(284).fill(9),
  }));
  let snapshot;
  let decrypted = 0;
  let rejectLast = false;
  let cancelled = false;
  const catalog = {
    createClient: () => ({ readAll: async () => snapshot }),
    openMetadata: async ({ objectId }) => {
      decrypted++;
      if (rejectLast && objectId === rows[128].object_id) throw Error("BAD_METADATA");
      if (objectId === rows[0].object_id) return "report-relato\u0301rio [2026].txt";
      return `report-${objectId}.txt`;
    },
  };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    isCancelled: () => cancelled,
    snapshotJson: JSON.stringify({ head: { sequence: 1, digest: Array(32).fill(7) },
      rows: rows.map((row) => ({ ...row,
        ciphertext_digest: [...row.ciphertext_digest],
        metadata_ciphertext: [...row.metadata_ciphertext] })) }),
    RootarkZk1BrowserOpaqueCatalogCommit: catalog,
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  snapshot = vm.runInContext(`(() => {
    const value = JSON.parse(snapshotJson);
    return { head: { sequence: value.head.sequence,
      digest: new Uint8Array(value.head.digest) },
      rows: value.rows.map((row) => ({ ...row,
        ciphertext_digest: new Uint8Array(row.ciphertext_digest),
        metadata_ciphertext: new Uint8Array(row.metadata_ciphertext) })) };
  })()`, context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  const client = vm.runInContext(`RootarkZk1OpaqueDeviceDeltaSync.createClient({
    authority: { signedDeviceGrant: { device_id: "fixture-device" }, pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => "fixture-csrf", isSessionCurrent: () => true },
    assertLive() { if (isCancelled()) throw Error("CANCELLED"); },
  })`, context);
  const baseline = await client.readCurrent();
  const key = await crypto.webcrypto.subtle.importKey("raw", crypto.randomBytes(32),
    "AES-GCM", false, ["decrypt"]);
  const result = await client.readPrivateListing(baseline, key, "REPORT-");
  assert.equal(result.totalMatches, 129);
  assert.equal(result.entries.length, 100);
  assert.equal(decrypted, 129, "the display cap must never skip verification of the remaining rows");
  const progress = [];
  const unfiltered = await client.readPrivateListing(baseline, key, "", (value) => {
    progress.push([value.completed, value.total, value.batch]);
  });
  assert.equal(unfiltered.totalMatches, 129,
    "unfiltered workspace listing must count all current signed object heads");
  assert.equal(unfiltered.entries.length, 129,
    "100-hit limit applies to search results, never to unfiltered workspace listing");
  assert.equal(unfiltered.entries[128].objectId, rows[128].object_id,
    "the 129th current object must remain visible for browsing");
  assert.deepEqual(progress, Array.from({ length: 17 }, (_, index) => {
    const completed = (index + 1) * 8;
    return [completed <= 128 ? completed : 129, 129, completed <= 128 ? 1 : 2];
  }).filter((entry, index, all) => index === 0 || entry[0] !== all[index - 1][0]),
  "batch limits of 128 and progress windows of eight revisions are enforced");
  assert.equal(decrypted, 258,
    "all signed rows are decrypted before display for both query modes");
  const normalized = await client.readPrivateListing(baseline, key, "RELATÓRIO [2026]");
  assert.equal(normalized.totalMatches, 1,
    "casefold and NFC normalization must preserve literal special characters");
  assert.equal(normalized.entries[0].objectId, rows[0].object_id);
  const beforeCancel = decrypted;
  await assert.rejects(client.readPrivateListing(baseline, key, "", (value) => {
    if (value.completed === 8) cancelled = true;
  }), /ZK_OPAQUE_DELTA_SYNC_DENIED/);
  assert.equal(decrypted - beforeCancel, 8,
    "cancel after a progress window prevents any later source revision from opening");
  cancelled = false;
  rejectLast = true;
  await assert.rejects(client.readPrivateListing(baseline, key, "REPORT-"),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "a corrupt row past the cap must fail the whole listing");
});

test("cached local search requires fresh signed catalog and never decrypts on a matching head", async () => {
  const head = { sequence: 3, digest: new Uint8Array(32).fill(4) };
  let requested = 0, opened = 0;
  const rows = [{ object_id: "opaque-current", revision: 1, epoch: 2,
    ciphertext_digest: new Uint8Array(32).fill(9),
    metadata_ciphertext: new Uint8Array(284).fill(8) }];
  const snapshot = { head, rows };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: {
      createClient: () => ({ readAll: async () => { requested++; return snapshot; } }),
      openMetadata: async () => { opened++; return "private.txt"; },
    },
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  const client = vm.runInContext(`RootarkZk1OpaqueDeviceDeltaSync.createClient({
    authority: { signedDeviceGrant: { account_id: "a", compartment_id: "c", keyring_id: "k",
      device_id: "fixture-device" },
      pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => "csrf", isSessionCurrent: () => true },
    assertLive() {},
  })`, context);
  const baseline = await client.readCurrent();
  const verified = await client.verifyPrivateListingHead(baseline);
  assert.equal(verified.head.sequence, 3);
  assert.equal(verified.scope.compartment_id, "c");
  assert.equal(requested, 2);
  assert.equal(opened, 0, "ciphertext stays sealed when the local index is valid");
  snapshot.head = { ...head, sequence: 4 };
  await assert.rejects(client.verifyPrivateListingHead(baseline), /ZK_OPAQUE_DELTA_SYNC_DENIED/);
  snapshot.head = head;
  snapshot.rows = [{ ...rows[0], revision: 2 }];
  await assert.rejects(client.verifyPrivateListingHead(baseline), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
    "a same-head but altered signed row must not release cached plaintext");
});

test("selected protected object GET is exact, ciphertext-only and fenced before and after transport", async () => {
  const objectId = Buffer.alloc(16, 3).toString("base64url");
  const ciphertext = Buffer.alloc(64, 11);
  const digest = crypto.createHash("sha256").update(ciphertext).digest();
  const row = { object_id: objectId, revision: 2, epoch: 4,
    ciphertext_digest: digest, metadata_ciphertext: new Uint8Array(284).fill(3) };
  const base = { head: { sequence: 2, digest: new Uint8Array(32).fill(7) },
    rows: [row] };
  let current = base, reads = 0, gets = 0, onGet = null;
  const writer = {
    async readAll() { reads++; return current; },
    async readVerifiedCiphertext(snapshot, id, revision) {
      gets++;
      assert.equal(snapshot, base, "use the internally verified signed snapshot");
      assert.equal(id, objectId);
      assert.equal(revision, 2);
      onGet?.();
      return { objectId: id, revision, epoch: row.epoch,
        ciphertextDigestBase64: Buffer.from(digest).toString("base64url"),
        ciphertextBase64: ciphertext.toString("base64url") };
    },
  };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: { createClient: () => writer },
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  let active = true;
  const client = vm.runInContext(`RootarkZk1OpaqueDeviceDeltaSync.createClient({
    authority: { signedDeviceGrant: { account_id: "a", compartment_id: "b",
        keyring_id: "c" }, pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => "valid-csrf",
      isSessionCurrent: () => true },
    assertLive: () => { if (!globalTestActive) throw Error("STALE"); },
  })`, Object.assign(context, { globalTestActive: true }));
  const baseline = await client.readCurrent();
  assert.equal(typeof client.readSelectedCiphertext, "function");
  const output = await client.readSelectedCiphertext(baseline, objectId, 2);
  assert.equal(output.ciphertextBase64, ciphertext.toString("base64url"));
  assert.equal(output.ciphertextDigestBase64, digest.toString("base64url"));
  assert.equal(output.plaintextAvailable, false);
  assert.equal(output.verifiedCiphertext, true);
  assert.equal(JSON.stringify(output).includes("metadata"), false);
  assert.equal(gets, 1);
  assert.ok(reads >= 3, "signed catalog must be re-read around GET");
  await assert.rejects(client.readSelectedCiphertext(baseline,
    Buffer.alloc(16, 9).toString("base64url"), 2), /ZK_OPAQUE_DELTA_SYNC_DENIED/);
  await assert.rejects(client.readSelectedCiphertext(baseline, objectId, 1),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/);
  assert.equal(gets, 1, "non-matching object or revision never reaches GET");
  onGet = () => { current = { ...base, head: { ...base.head, sequence: 3 } }; };
  await assert.rejects(client.readSelectedCiphertext(baseline, objectId, 2),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "head advancing during GET blocks content release");
  current = base; onGet = null;
  context.globalTestActive = false;
  await assert.rejects(client.readSelectedCiphertext(baseline, objectId, 2),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "logout must block every release");
});

test("P2 review: signed historical names cannot resurrect a trashed object's search hit", async () => {
  const row = (object_id, revision) => ({ object_id, revision, epoch: 1,
    ciphertext_digest: new Uint8Array(32).fill(8),
    metadata_ciphertext: new Uint8Array(284).fill(9) });
  const rows = [row('deleted-object', 1), row('live-object', 1), row('deleted-object', 2)];
  const snapshot = { head: { sequence: 3, digest: new Uint8Array(32).fill(7) }, rows };
  const seen = [];
  const catalog = { createClient: () => ({ readAll: async () => snapshot }),
    openMetadata: async ({ objectId, revision }) => {
      seen.push(`${objectId}:${revision}`);
      return objectId === 'deleted-object'
        ? revision === 1 ? 'deleted-report.txt' : '\uE000rootark-zk1-logical-trash/v1'
        : 'unrelated-current.txt';
    } };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: catalog,
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, 'utf8'), context);
  const client = vm.runInContext(`RootarkZk1OpaqueDeviceDeltaSync.createClient({
    authority: { signedDeviceGrant: { device_id: "fixture-device" }, pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => 'fixture-csrf', isSessionCurrent: () => true },
    assertLive() {},
  })`, context);
  const baseline = await client.readCurrent();
  const key = await crypto.webcrypto.subtle.importKey('raw', crypto.randomBytes(32),
    'AES-GCM', false, ['decrypt']);
  const match = await client.readPrivateListing(baseline, key, 'report');
  assert.equal(match.totalMatches, 0,
    'an earlier append-only name must not resurrect a newer signed trash tombstone');
  assert.equal(match.entries.length, 0);
  const full = await client.readPrivateListing(baseline, key, '');
  assert.equal(full.totalMatches, 2, 'display and total count must use current object heads, not history rows');
  assert.equal(full.entries.find(x => x.objectId === 'deleted-object')?.logicalTrashCandidate, true);
  assert.equal(full.entries.find(x => x.objectId === 'deleted-object')?.name, null);
  assert.equal(seen.length, 6,
    'all three immutable signed rows are still decrypted and checked on each read');
});

test("P2: independent CAS changing during real filename AEAD denies all local search results", async () => {
  const scopeBytes = { account_id: crypto.randomBytes(16),
    compartment_id: crypto.randomBytes(16), keyring_id: crypto.randomBytes(16) };
  const scope = Object.fromEntries(Object.entries(scopeBytes)
    .map(([key, value]) => [key, value.toString("base64url")]));
  const objectId = crypto.randomBytes(16).toString("base64url");
  const rawKey = crypto.randomBytes(32);
  const sealedName = await sealZk1CatalogMetadataV1({ scope: scopeBytes,
    objectId, revision: 1, epoch: 1, metadataKey: rawKey,
    name: "private-authenticated-current.txt" });
  const row = { object_id: objectId, revision: 1, epoch: 1,
    ciphertext_digest: new Uint8Array(32).fill(8),
    metadata_ciphertext: Uint8Array.from(sealedName) };
  const old = { head: { sequence: 5, digest: new Uint8Array(32).fill(7) }, rows: [row] };
  // A real CAS successor appends an immutable catalog row: the old row and its
  // already-authenticated plaintext are no longer a complete current listing.
  const advanced = { head: { sequence: 6, digest: new Uint8Array(32).fill(9) },
    rows: [row, { ...row, object_id: crypto.randomBytes(16).toString("base64url") }] };
  let active = old, advanceDuringAead = false, reads = 0, realOpens = 0;
  const catalog = {
    createClient: () => ({ readAll: async () => { reads++; return active; } }),
    openMetadata: async (input) => {
      // The signed-reader provider is simulated; metadata opening is genuine
      // AES-256-GCM over the 284-byte filename envelope and exact scope AAD.
      const name = await realCatalog.openMetadata({
        scope: Object.fromEntries(Object.entries(input.scope)),
        objectId: input.objectId, revision: input.revision, epoch: input.epoch,
        metadataKey: input.metadataKey,
        ciphertext: Uint8Array.from(input.ciphertext),
      });
      realOpens++;
      if (advanceDuringAead) active = advanced;
      return name;
    },
  };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: catalog,
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  const client = vm.runInContext(`RootarkZk1OpaqueDeviceDeltaSync.createClient({
    authority: { signedDeviceGrant: ${JSON.stringify({ ...scope, device_id: "fixture-device" })},
      pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => "fixture-csrf", isSessionCurrent: () => true },
    assertLive() {},
  })`, context);
  const baseline = await client.readCurrent();
  const key = await crypto.webcrypto.subtle.importKey("raw", rawKey,
    "AES-GCM", false, ["decrypt"]);
  const positive = await client.readPrivateListing(baseline, key, "authenticated");
  assert.equal(positive.totalMatches, 1,
    "the same real signed-metadata AEAD must yield a valid local match before rotation");
  assert.equal(positive.entries[0].name, "private-authenticated-current.txt");
  assert.equal(realOpens, 1);

  const before = reads;
  advanceDuringAead = true;
  await assert.rejects(client.readPrivateListing(baseline, key, "authenticated"),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/,
    "private names must not be released after CAS changes during an awaited AEAD open");
  assert.equal(realOpens, 2, "the second genuine AES-GCM open must complete before CAS changes");
  assert.equal(active, advanced, "the independent catalog head really advanced");
  assert.equal(reads, before + 2,
    "the final signed CAS readback must be performed after filename AEAD");
});

test("P2 RED: caller cannot replace the original session guard during genuine private-name AES-GCM", async () => {
  const scopeBytes = { account_id: crypto.randomBytes(16),
    compartment_id: crypto.randomBytes(16), keyring_id: crypto.randomBytes(16) };
  const scope = Object.fromEntries(Object.entries(scopeBytes)
    .map(([key, value]) => [key, value.toString("base64url")]));
  const objectId = crypto.randomBytes(16).toString("base64url");
  const rawKey = crypto.randomBytes(32);
  const sealedName = await sealZk1CatalogMetadataV1({
    scope: scopeBytes, objectId, revision: 1, epoch: 1,
    metadataKey: rawKey, name: "private-revoked-filename.txt",
  });
  const row = { object_id: objectId, revision: 1, epoch: 1,
    ciphertext_digest: crypto.randomBytes(32),
    metadata_ciphertext: Uint8Array.from(sealedName) };
  const snapshot = { head: { sequence: 9, digest: crypto.randomBytes(32) },
    rows: [row] };
  const signer = crypto.generateKeyPairSync("ed25519");
  const serial = () => Buffer.from(JSON.stringify({
    head: { sequence: snapshot.head.sequence,
      digest: Buffer.from(snapshot.head.digest).toString("base64url") },
    entries: snapshot.rows.map(x => [x.object_id, x.revision, x.epoch,
      Buffer.from(x.metadata_ciphertext).toString("base64url")]),
  }));
  const proof = crypto.sign(null, serial(), signer.privateKey);
  let signedReads = 0, opened = 0;
  let fixtureInput;
  const catalog = {
    createClient: () => ({ async readAll() {
      signedReads++;
      assert.ok(crypto.verify(null, serial(), signer.publicKey, proof),
        "a real Ed25519-signed catalog snapshot is checked on each read");
      return snapshot;
    } }),
    async openMetadata(input) {
      const name = await realCatalog.openMetadata({
        scope: Object.fromEntries(Object.entries(input.scope)),
        objectId: input.objectId, revision: input.revision,
        epoch: input.epoch, metadataKey: input.metadataKey,
        ciphertext: Uint8Array.from(input.ciphertext),
      });
      opened++;
      if (opened === 2) {
        // Revocation is reported by the ORIGINAL session generation guard.
        // Replacing its caller-owned method is not an authority update.
        context.sessionActive = false;
        fixtureInput.assertLive = () => true;
      }
      return name;
    },
  };
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    sessionActive: true,
    RootarkZk1BrowserOpaqueCatalogCommit: catalog,
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} },
    RootarkZk1FileContent: {} };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  fixtureInput = vm.runInContext(`({
    authority: { signedDeviceGrant: ${JSON.stringify({ ...scope, device_id: "fixture-device" })},
      pinnedOwnerHead: { digest: new Uint8Array(32) },
      signerGrants: [], csrfToken: () => "fixture-csrf",
      isSessionCurrent: () => true },
    assertLive() { if (!sessionActive) throw Error("REVOKED_SESSION"); }
  })`, context);
  const client = context.RootarkZk1OpaqueDeviceDeltaSync.createClient(fixtureInput);
  const baseline = await client.readCurrent();
  const key = await crypto.webcrypto.subtle.importKey("raw", rawKey,
    "AES-GCM", false, ["decrypt"]);
  const positive = await client.readPrivateListing(baseline, key, "private");
  assert.equal(positive.entries[0].name, "private-revoked-filename.txt",
    "positive control must decrypt genuine AES-GCM filename before revocation");
  await assert.rejects(client.readPrivateListing(baseline, key, "private"),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/,
    "a replaced guard cannot expose the private filename after revocation");
  assert.equal(opened, 2, "the attack must occur after the second genuine AES-GCM open");
  assert.equal(context.sessionActive, false);
  assert.ok(signedReads >= 4 && signedReads <= 5,
    "the baseline and both genuine signed checks of the positive listing must execute");
});

test("normal workspace routes historical restore through all three existing authorization gates", () => {
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-authenticated-workspace.js"), "utf8");
  const allowlist = source.match(/if \(!\[([\s\S]*?)\]\.includes\(action\)\) return;/)?.[1];
  const deltaGate = source.match(/if \(\[([\s\S]*?)\]\.includes\(action\)\) \{\s*if \(available\.opaqueCatalogV1/)?.[1];
  const historyGate = source.match(/if \(\["catalog-delta-trash", "catalog-delta-trash-inspect",([\s\S]*?)\]\.includes\(action\)\) \{/)?.[1];
  for (const [gate, value] of Object.entries({ allowlist, deltaGate, historyGate })) {
    assert.ok(value?.includes('"catalog-delta-restore"'),
      `historical restore must not bypass or be excluded by ${gate}`);
  }
  assert.match(source, /if \(action === "catalog-delta-restore"\) \{[\s\S]*?held\.client\.restoreVersion\(/);
});

test("Node22/24 browser VM rejects replay/logout after opaque delta with no plaintext metadata", async () => {
  const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob,
    RootarkZk1BrowserOpaqueCatalogCommit: { createClient() {} },
    RootarkZk1ProtectedHttpClient: { signProtectedContentOperation() {} },
    RootarkZk1CiphertextRoot: { computeCiphertextRoot() {} } };
  context.globalThis = context;
  vm.createContext(context);
  vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
  vm.runInContext(fs.readFileSync(probeFile, "utf8"), context);
  assert.equal(await context.runOpaqueDeltaBrowserProbe(), "PASS");
});

for (const caseName of ["valid", "rekeyValid"]) {
  test(`authorized ${caseName} historical restore re-encrypts through signed browser PUT/GET and rejects replay`,
    { timeout: 30_000 }, async (t) => {
      const scopeBytes = { account_id: crypto.randomBytes(16),
        compartment_id: crypto.randomBytes(16), keyring_id: crypto.randomBytes(16) };
      const scope = Object.fromEntries(Object.entries(scopeBytes)
        .map(([name, value]) => [name, value.toString("base64url")]));
      const objectId = crypto.randomBytes(16).toString("base64url");
      const metadataKey = crypto.randomBytes(32);
      const tombstoneKey = caseName === "rekeyValid" ? crypto.randomBytes(32) : metadataKey;
      const name = "restored-private-name.txt";
      const sourceMetadataCiphertext = await sealZk1CatalogMetadataV1({
        scope: scopeBytes, objectId, revision: 1, epoch: 1, metadataKey, name,
      });
      const tombstoneMetadataCiphertext = await sealZk1CatalogMetadataV1({
        scope: scopeBytes, objectId, revision: 2,
        epoch: caseName === "rekeyValid" ? 2 : 1,
        metadataKey: tombstoneKey, name: "\uE000rootark-zk1-logical-trash/v1",
      });
      const stored = new Map();
      const server = http.createServer(async (req, res) => {
        try {
          const parts = [];
          for await (const part of req) parts.push(part);
          const input = JSON.parse(Buffer.concat(parts).toString("utf8"));
          const key = `${input.objectId}:${input.revision}`;
          let reply;
          if (req.method !== "POST") throw Error("INVALID_METHOD");
          if (req.url === "/fixture" || req.url === "/protected-put") {
            if (stored.has(key)) throw Error("DUPLICATE_VERSION");
            stored.set(key, input.ciphertextBase64);
            reply = { accepted: true };
          } else if (req.url === "/protected-get") {
            if (!stored.has(key)) throw Error("MISSING_CIPHERTEXT");
            reply = { ciphertextBase64: stored.get(key) };
          } else throw Error("INVALID_ROUTE");
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify(reply));
        } catch (_) {
          res.writeHead(409, { "content-type": "application/json" });
          res.end('{"error":"denied"}');
        }
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      t.after(() => new Promise((resolve) => server.close(resolve)));
      const context = { crypto: crypto.webcrypto, TextEncoder, TextDecoder, btoa, atob, fetch };
      context.globalThis = context;
      vm.createContext(context);
      for (const script of ["rootark-zk1-file-content",
        "rootark-zk1-ciphertext-chunk-root", "rootark-zk1-browser-opaque-catalog-commit"]) {
        vm.runInContext(fs.readFileSync(path.join(__dirname,
          `../public/client/${script}.js`), "utf8"), context);
      }
      context.installOpaqueRestoreClient = async () => {
        vm.runInContext(fs.readFileSync(sourceFile, "utf8"), context);
      };
      vm.runInContext(fs.readFileSync(restoreProbeFile, "utf8"), context);
      const result = await context.runOpaqueRestoreProbe({ caseName, scope, objectId,
        sourceMetadata: { ...scope, object_id: objectId,
          version_id: crypto.randomBytes(16).toString("base64url"),
          parent_version_id: null, epoch: 1, kind: "file" },
        metadataKeyBase64: metadataKey.toString("base64url"),
        tombstoneMetadataKeyBase64: tombstoneKey.toString("base64url"),
        cekBase64: crypto.randomBytes(32).toString("base64url"),
        sourceMetadataCiphertextBase64: sourceMetadataCiphertext.toString("base64url"),
        tombstoneMetadataCiphertextBase64: tombstoneMetadataCiphertext.toString("base64url"),
        origin: `http://127.0.0.1:${server.address().port}` });
      assert.equal(result.result, "PASS");
      assert.equal(result.puts, 1);
      assert.equal(result.gets, caseName === "rekeyValid" ? 3 : 2);
      assert.equal(stored.size, 3, "historical source, signed tombstone, and one new ciphertext version");
    });
}

test("real Edge runs opaque delta browser contract under restrictive CSP", {
  timeout: 40_000,
}, async (t) => {
  const edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  if (process.platform !== "win32" || !fs.existsSync(edge)) {
    t.skip("Edge Windows unavailable");
    return;
  }
  const scope = { account_id: crypto.randomBytes(16),
    compartment_id: crypto.randomBytes(16), keyring_id: crypto.randomBytes(16) };
  const metadataKey = crypto.randomBytes(32);
  const objectId = crypto.randomBytes(16).toString("base64url");
  const name = "edge-local-only-filename.txt";
  const sealed = await sealZk1CatalogMetadataV1({ scope, objectId,
    revision: 1, epoch: 1, metadataKey, name });
  const trashMetadata = await sealZk1CatalogMetadataV1({ scope, objectId,
    revision: 2, epoch: 1, metadataKey,
    name: "\uE000rootark-zk1-logical-trash/v1" });
  const fixture = { scope: Object.fromEntries(Object.entries(scope)
    .map(([key, value]) => [key, value.toString("base64url")])),
  objectId, name, ciphertextBase64: sealed.toString("base64url"),
  trashMetadataBase64: trashMetadata.toString("base64url"),
  metadataKeyBase64: metadataKey.toString("base64url") };
  const startup = "window.__deltaCryptoFixture=" + JSON.stringify(fixture) + ";"
    + "window.RootarkZk1ProtectedHttpClient={signProtectedContentOperation(){}};"
    + "window.RootarkZk1CiphertextRoot={computeCiphertextRoot(){}};";
  const html = "<!doctype html><meta charset='utf-8'>"
    + "<output id='probe-result'>PENDING</output>"
    + "<script src='/bootstrap.js'></script>"
    + "<script src='/writer.js'></script><script src='/writer-bridge.js'></script>"
    + "<script src='/client.js'></script><script src='/probe.js'></script>";
  const server = http.createServer((request, response) => {
    response.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'");
    const content = request.url === "/" ? html : request.url === "/bootstrap.js" ? startup
      : request.url === "/writer-bridge.js"
        ? "window.RootarkZk1BrowserOpaqueCatalogCommit={"
          + "openMetadata:window.RootarkZk1BrowserOpaqueCatalogCommit.openMetadata,"
          + "createClient(){}};"
      : request.url === "/writer.js" ? fs.readFileSync(path.join(__dirname,
        "../public/client/rootark-zk1-browser-opaque-catalog-commit.js"), "utf8")
      : request.url === "/client.js" ? fs.readFileSync(sourceFile, "utf8")
        : request.url === "/probe.js" ? fs.readFileSync(probeFile, "utf8") : null;
    response.writeHead(content === null ? 404 : 200, {
      "Content-Type": request.url === "/" ? "text/html; charset=utf-8"
        : "text/javascript; charset=utf-8",
    });
    response.end(content ?? "");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-zk-delta-edge-"));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const url = "http://127.0.0.1:" + server.address().port + "/";
  const options = ["--headless=new", "--disable-gpu", "--no-first-run",
    "--no-default-browser-check", "--disable-extensions", "--virtual-time-budget=10000",
    "--user-data-dir=" + path.join(dir, "edge-profile"), "--dump-dom", url];
  const result = await promisify(execFile)(edge, options, {
    timeout: 35_000, windowsHide: true, maxBuffer: 1024 * 1024,
  });
  assert.match(result.stdout, /EDGE_OPAQUE_DELTA_PASS/);
  assert.doesNotMatch(result.stdout, /EDGE_OPAQUE_DELTA_FAIL/);
});

test("real Edge CSP exposes normal authenticated manual delta import, but no unconsented sync", {
  timeout: 40_000,
}, async (t) => {
  const edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  if (process.platform !== "win32" || !fs.existsSync(edge)) {
    t.skip("Edge Windows unavailable"); return;
  }
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-authenticated-workspace.js"), "utf8");
  const dependencies = source.match(/const dependencyNames = \[([\s\S]*?)\];/)[1]
    .match(/"rootark-[^"]+"/g).map((name) => JSON.parse(name));
  const allowed = new Set(["rootark-zk1-authenticated-workspace", ...dependencies]);
  const root = path.join(__dirname, "../public/client");
  const html = "<!doctype html><meta charset='utf-8'>"
    + "<section class='protected-client-panel'><p id='protectedClientStatus'></p></section>"
    + "<output id='edge-delta-ui-result'>PENDING</output>"
    + "<script defer src='/bootstrap.js'></script>"
    + "<script defer src='/client/rootark-zk1-authenticated-workspace.js'></script>"
    + "<script defer src='/ui-probe.js'></script>";
  const bootstrap = "window.RootarkApi={get:async()=>({enabled:true,"
    + "securityVersion:2,signedHistoryRequired:true,opaqueCatalogV1:true})};";
  const probe = `window.addEventListener("load", async()=>{
    const out=document.getElementById("edge-delta-ui-result");
    const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
    try{
      window.dispatchEvent(new Event("rootark:workspace-rendered"));
      let opener=null;
      for(let i=0;i<80;i++){
        opener=document.getElementById("zk1-workspace-open");
        if(opener)break;
        await sleep(30);
      }
      if(!opener)throw Error("CAPABILITY_GATE_MISSING");
      opener.click();
      let dlg;
      for(let i=0;i<80;i++){
        dlg=document.querySelector("dialog.zk1-workspace-dialog");
        if(dlg?.open)break;
        await sleep(30);
      }
      if(!dlg?.open)throw Error("NOT_AUTHENTICATED_ENTRY");
      const names=["catalog-delta-anchor","catalog-delta-list","catalog-delta-pull",
        "catalog-delta-import","catalog-delta-publish"];
      for(const name of names){
        if(!dlg.querySelector('[data-zk1-action="'+name+'"]'))
          throw Error("MISSING_ACTION_"+name);
      }
      const localQuery=dlg.querySelector('[data-zk1-field="catalog-delta-query"]');
      if(!localQuery||localQuery.type!=="search"||localQuery.maxLength!==120)
        throw Error("MISSING_BOUNDED_LOCAL_FILENAME_QUERY");
      localQuery.value="secret-local-only-term";
      if(!dlg.querySelector('[data-zk1-field="catalog-restore-epoch-opt-in"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-rekey-grant"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-current-cek"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-current-metadata"]'))
        throw Error("MISSING_CURRENT_OWNER_REKEY_PROOF");
      const consent=dlg.querySelector('[data-zk1-field="catalog-delta-opt-in"]');
      if(!consent || consent.checked)throw Error("SILENT_AUTO_SYNC");
      dlg.querySelector('[data-zk1-action="catalog-delta-import"]').click();
      for(let i=0;i<100;i++){
        if(dlg.querySelector('[data-zk1-field="status"]').textContent
          .includes("Operação recusada"))break;
        await sleep(30);
      }
      if(!dlg.querySelector('[data-zk1-field="status"]').textContent
        .includes("Operação recusada"))throw Error("UNCONSENTED_IMPORT_NOT_DENIED");
      const restore=dlg.querySelector('[data-zk1-action="catalog-delta-restore"]');
      if(!restore)throw Error("HISTORICAL_RESTORE_ACTION_MISSING");
      for(let i=0;i<100&&restore.disabled;i++)await sleep(30);
      if(restore.disabled)throw Error("HISTORICAL_RESTORE_STILL_BUSY");
      const restoreStatus=dlg.querySelector('[data-zk1-field="status"]');
      restoreStatus.textContent="RESTORE_NOT_DISPATCHED";
      restore.click();
      if(restoreStatus.textContent==="RESTORE_NOT_DISPATCHED")
        throw Error("HISTORICAL_RESTORE_SILENT_NOOP");
      for(let i=0;i<100;i++){
        if(restoreStatus.textContent.includes("Operação recusada"))break;
        await sleep(30);
      }
      if(!restoreStatus.textContent.includes("Operação recusada"))
        throw Error("UNAUTHORIZED_RESTORE_NOT_DENIED");
      out.textContent="EDGE_DELTA_UI_PASS";
    }catch(error){out.textContent="EDGE_DELTA_UI_FAIL:"+error.message;}
  });`;
  let protectedRequests = 0;
  const server = http.createServer((request, response) => {
    response.setHeader("Content-Security-Policy",
      "default-src 'none'; script-src 'self'; connect-src 'self'");
    if (/\/zk-1\/v1\/(catalog|content)\//.test(request.url)) protectedRequests++;
    const name = /^\/client\/([a-z0-9-]+)\.js$/.exec(request.url)?.[1];
    const content = request.url === "/" ? html
      : request.url === "/bootstrap.js" ? bootstrap
        : request.url === "/ui-probe.js" ? probe
          : name && allowed.has(name)
            ? fs.readFileSync(path.join(root, name + ".js"), "utf8") : null;
    response.writeHead(content === null ? 404 : 200, {
      "Content-Type": request.url === "/" ? "text/html; charset=utf-8"
        : "text/javascript; charset=utf-8",
    });
    response.end(content ?? "");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "zk-delta-normal-edge-"));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(folder, { recursive: true, force: true, maxRetries: 5 });
  });
  const result = await promisify(execFile)(edge, ["--headless=new", "--disable-gpu",
    "--no-first-run", "--disable-extensions", "--no-default-browser-check",
    "--virtual-time-budget=15000", "--user-data-dir=" + path.join(folder, "edge"),
    "--dump-dom", "http://127.0.0.1:" + server.address().port + "/"], {
    timeout: 35000, windowsHide: true, maxBuffer: 4 * 1024 * 1024,
  });
  assert.match(result.stdout, /EDGE_DELTA_UI_PASS/);
  assert.doesNotMatch(result.stdout, /EDGE_DELTA_UI_FAIL/);
  assert.equal(protectedRequests, 0,
    "opening the authenticated opt-in interface must never auto-sync or issue PUT/GET");
});

test("real Edge renders synthetic protected filename progress/cancel DOM flow", {
  timeout: 40_000,
}, async (t) => {
  const edge = "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe";
  if (process.platform !== "win32" || !fs.existsSync(edge)) {
    t.skip("Edge Windows unavailable"); return;
  }
  const source = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-authenticated-workspace.js"), "utf8");
  const dependencies = source.match(/const dependencyNames = \[([\s\S]*?)\];/)[1]
    .match(/"rootark-[^"]+"/g).map((name) => JSON.parse(name));
  const allowed = new Set(["rootark-zk1-authenticated-workspace", ...dependencies]);
  const root = path.join(__dirname, "../public/client");
  const progressCallbacks = [...source.matchAll(/onProgress:\s*(\(\{ completed, total, batch \}\) => \{[\s\S]*?\n[ \t]{16}\})\s*,/g)];
  assert.equal(progressCallbacks.length, 1, "expected one live filename progress callback");
  const testMarker = "    let privateDer;";
  assert.equal(source.split(testMarker).length, 2, "expected one UI operation fixture marker");
  const fixtureBranch = [
    "    if (action === \"catalog-delta-list\" && window.__rootarkUiEvidence?.enabled === true) {",
    "      const operationEpoch = sessionEpoch;",
    "      const initialCsrf = currentCsrf();",
    "      const assertLive = () => {",
    "        if (sessionEpoch !== operationEpoch || textBatch?.cancelled || dialog?.open !== true",
    "          || currentCsrf() !== initialCsrf) fail();",
    "      };",
    "      const searchGeneration = protectedLocalSearchGeneration;",
    "      const term = protectedLocalSearchTerm;",
    "      const assertSearchLive = () => {",
    "        assertLive();",
    "        if (searchGeneration !== protectedLocalSearchGeneration",
    "          || field(\"catalog-delta-query\")?.value !== term) {",
    "          const error = new Error(\"SEARCH_SUPERSEDED\");",
    "          error.code = \"SEARCH_SUPERSEDED\";",
    "          throw error;",
    "        }",
    "      };",
    "      window.__rootarkUiEvidence.installProgress(action, " + progressCallbacks[0][1] + ");",
    "      return;",
    "    }",
  ].join("\n");
  const instrumentedSource = source.replace(testMarker, fixtureBranch + "\n" + testMarker);
  const html = "<!doctype html><meta charset='utf-8'>"
    + "<meta name='viewport' content='width=device-width, initial-scale=1'>"
    + "<link rel='stylesheet' href='/styles/app.css'>"
    + "<link rel='stylesheet' href='/styles/zk1-workspace-content.css'>"
    + "<section class='protected-client-panel'><p id='protectedClientStatus'></p></section>"
    + "<output id='edge-delta-ui-result'>PENDING</output>"
    + "<script defer src='/bootstrap.js'></script>"
    + "<script defer src='/client/rootark-zk1-authenticated-workspace.js'></script>"
    + "<script defer src='/ui-probe.js'></script>";
  const hostHtml = "<!doctype html><meta charset='utf-8'>"
    + "<meta name='viewport' content='width=device-width, initial-scale=1'>"
    + "<link rel='stylesheet' href='/styles/edge-frame.css'>"
    + "<output id='edge-frame-result'>PENDING</output>"
    + "<iframe id='edge-ui-frame' scrolling='no'></iframe>"
    + "<script defer src='/frame-host.js'></script>";
  const hostCss = "html,body{margin:0;padding:0}iframe{display:block;border:0}";
  const frameHost = [
    "(() => {",
    "  const query = new URLSearchParams(location.search);",
    "  const width = Number(query.get('width'));",
    "  const height = Number(query.get('height'));",
    "  const output = document.getElementById('edge-frame-result');",
    "  const frame = document.getElementById('edge-ui-frame');",
    "  if (!Number.isInteger(width) || !Number.isInteger(height) || width < 1 || height < 1) {",
    "    output.textContent = 'EDGE_DELTA_UI_FAIL:INVALID_FRAME_SIZE';",
    "    return;",
    "  }",
    "  let received = false;",
    "  const timer = setTimeout(() => {",
    "    if (received) return;",
    "    output.textContent = 'EDGE_DELTA_UI_FAIL:FRAME_RESULT_TIMEOUT width=' + width",
    "      + ' height=' + height + ' frame=' + frame.clientWidth + 'x' + frame.clientHeight",
    "      + ' ready=' + (frame.contentDocument?.readyState || 'none');",
    "  }, 14000);",
    "  window.addEventListener('message', (event) => {",
    "    if (received || event.origin !== location.origin || event.source !== frame.contentWindow) return;",
    "    const data = event.data;",
    "    if (!data || data.kind !== 'rootark-edge-ui-result' || typeof data.result !== 'string') return;",
    "    received = true;",
    "    clearTimeout(timer);",
    "    const frameWidth = frame.clientWidth;",
    "    const frameHeight = frame.clientHeight;",
    "    const contentWidth = frame.contentWindow.innerWidth;",
    "    const contentHeight = frame.contentWindow.innerHeight;",
    "    const visualWidth = frame.contentWindow.visualViewport?.width;",
    "    const visualHeight = frame.contentWindow.visualViewport?.height;",
    "    if (frameWidth !== width || frameHeight !== height",
    "      || contentWidth !== width || contentHeight !== height",
    "      || visualWidth !== width || visualHeight !== height",
    "      || data.contentViewport?.innerWidth !== width",
    "      || data.contentViewport?.innerHeight !== height",
    "      || data.contentViewport?.visualWidth !== width",
    "      || data.contentViewport?.visualHeight !== height) {",
    "      output.textContent = 'EDGE_DELTA_UI_FAIL:FRAME_CONTENT_VIEWPORT_MISMATCH expected='",
    "        + width + 'x' + height + ' frame=' + frameWidth + 'x' + frameHeight",
    "        + ' inner=' + contentWidth + 'x' + contentHeight",
    "        + ' visual=' + visualWidth + 'x' + visualHeight",
    "        + ' reported=' + JSON.stringify(data.contentViewport);",
    "      return;",
    "    }",
    "    if (data.result === 'EDGE_DELTA_UI_PASS:' + width) {",
    "      output.textContent = 'EDGE_DELTA_UI_PASS:' + width",
    "        + ':frame=' + frameWidth + 'x' + frameHeight",
    "        + ':inner=' + contentWidth + 'x' + contentHeight",
    "        + ':visual=' + visualWidth + 'x' + visualHeight;",
    "      return;",
    "    }",
    "    output.textContent = data.result;",
    "  });",
    "  frame.width = width;",
    "  frame.height = height;",
    "  frame.src = '/workspace?width=' + width + '&height=' + height;",
    "})();",
  ].join('\n');
  const bootstrap = "document.cookie='rootark_csrf=fixture-csrf; path=/';"
    + "window.RootarkApi={get:async()=>({enabled:true,"
    + "securityVersion:2,signedHistoryRequired:true,opaqueCatalogV1:true})};"
    + "let resolveProgressReady;window.__rootarkUiEvidence={enabled:true,progress:null,"
    + "installAttempts:0,action:null,emitCount:0,progressReady:new Promise(resolve=>{"
    + "resolveProgressReady=resolve;}),installProgress(action,progress){"
    + "if(this.installAttempts!==0||typeof progress!=='function')"
    + "throw Error('FIXTURE_PROGRESS_INSTALL_INVALID');this.installAttempts++;"
    + "this.action=action;this.progress=progress;resolveProgressReady({action,progress});},"
    + "emitProgress(payload){"
    + "if(typeof this.progress!=='function')throw Error('FIXTURE_PROGRESS_NOT_READY');"
    + "this.emitCount++;return this.progress(payload);}};";
  const probe = `window.addEventListener("load", async()=>{
    const out=document.getElementById("edge-delta-ui-result");
    const waitForCondition=(description,read,timeoutMs)=>new Promise((resolve,reject)=>{
      let finished=false,observer,timer;
      const finish=(error,value)=>{
        if(finished)return;
        finished=true;
        clearTimeout(timer);
        observer.disconnect();
        error?reject(error):resolve(value);
      };
      const check=()=>{
        try{const value=read();if(value)finish(null,value);}
        catch(error){finish(error);}
      };
      observer=new MutationObserver(check);
      observer.observe(document.documentElement,{attributes:true,characterData:true,
        childList:true,subtree:true});
      timer=setTimeout(()=>finish(Error("FIXTURE_WAIT_TIMEOUT:"+description+":"+JSON.stringify({
        width:innerWidth,height:innerHeight,output:out.textContent.slice(0,120),
        status:document.querySelector('[data-zk1-field="status"]')?.textContent.slice(0,120)||""
      }))),timeoutMs);
      check();
    });
    const waitForProgress=(search,cancel,statusField)=>new Promise((resolve,reject)=>{
      const evidence=window.__rootarkUiEvidence;
      const timer=setTimeout(()=>reject(Error("FIXTURE_PROGRESS_NOT_READY:"+JSON.stringify({
        action:evidence.action,installAttempts:evidence.installAttempts,
        callbackInstalled:typeof evidence.progress==="function",
        searchDisabled:search.disabled,cancelDisabled:cancel.disabled,
        status:statusField.textContent.slice(0,120),
        contentViewport:{innerWidth,innerHeight,visualWidth:visualViewport?.width,
          visualHeight:visualViewport?.height}
      }))),2400);
      evidence.progressReady.then((installed)=>{clearTimeout(timer);resolve(installed);},
        (error)=>{clearTimeout(timer);reject(error);});
    });
    const report=result=>{
      out.textContent=result;
      parent.postMessage({kind:"rootark-edge-ui-result",result,
        contentViewport:{innerWidth,innerHeight,visualWidth:visualViewport?.width,
          visualHeight:visualViewport?.height}},location.origin);
    };
    try{
      window.dispatchEvent(new Event("rootark:workspace-rendered"));
      const opener=await waitForCondition("CAPABILITY_GATE_MISSING",
        ()=>document.getElementById("zk1-workspace-open"),2400);
      opener.click();
      const dlg=await waitForCondition("NOT_AUTHENTICATED_ENTRY",()=>{
        const candidate=document.querySelector("dialog.zk1-workspace-dialog");
        return candidate?.open?candidate:null;
      },2400);
      const expectedWidth=Number(new URLSearchParams(location.search).get("width"));
      const expectedHeight=Number(new URLSearchParams(location.search).get("height"));
      const measuredViewport={innerWidth,innerHeight,visualWidth:visualViewport?.width,
        visualHeight:visualViewport?.height};
      if(measuredViewport.innerWidth!==expectedWidth
        ||measuredViewport.innerHeight!==expectedHeight
        ||measuredViewport.visualWidth!==expectedWidth
        ||measuredViewport.visualHeight!==expectedHeight)
        throw Error("CONTENT_VIEWPORT_MISMATCH_"+JSON.stringify(measuredViewport));
      const names=["catalog-delta-anchor","catalog-delta-list","catalog-delta-pull",
        "catalog-delta-import","catalog-delta-publish"];
      for(const name of names){
        if(!dlg.querySelector('[data-zk1-action="'+name+'"]'))
          throw Error("MISSING_ACTION_"+name);
      }
      const localQuery=dlg.querySelector('[data-zk1-field="catalog-delta-query"]');
      if(!localQuery||localQuery.type!=="search"||localQuery.maxLength!==120)
        throw Error("MISSING_BOUNDED_LOCAL_FILENAME_QUERY");
      localQuery.value="secret-local-only-term";
      if(!dlg.querySelector('[data-zk1-field="catalog-restore-epoch-opt-in"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-rekey-grant"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-current-cek"]')
        || !dlg.querySelector('[data-zk1-field="catalog-restore-current-metadata"]'))
        throw Error("MISSING_CURRENT_OWNER_REKEY_PROOF");
      const consent=dlg.querySelector('[data-zk1-field="catalog-delta-opt-in"]');
      if(!consent || consent.checked)throw Error("SILENT_AUTO_SYNC");
      dlg.querySelector('[data-zk1-action="catalog-delta-import"]').click();
      const statusField=dlg.querySelector('[data-zk1-field="status"]');
      await waitForCondition("UNCONSENTED_IMPORT_NOT_DENIED",
        ()=>statusField.textContent.includes("Operação recusada"),3000);
      const restore=dlg.querySelector('[data-zk1-action="catalog-delta-restore"]');
      if(!restore)throw Error("HISTORICAL_RESTORE_ACTION_MISSING");
      await waitForCondition("HISTORICAL_RESTORE_STILL_BUSY",
        ()=>restore.disabled?null:restore,3000);
      const restoreStatus=dlg.querySelector('[data-zk1-field="status"]');
      restoreStatus.textContent="RESTORE_NOT_DISPATCHED";
      restore.click();
      if(restoreStatus.textContent==="RESTORE_NOT_DISPATCHED")
        throw Error("HISTORICAL_RESTORE_SILENT_NOOP");
      await waitForCondition("UNAUTHORIZED_RESTORE_NOT_DENIED",
        ()=>restoreStatus.textContent.includes("Operação recusada"),3000);
      const search=dlg.querySelector('[data-zk1-action="catalog-delta-list"]');
      const cancel=dlg.querySelector('[data-zk1-action="catalog-delta-list-cancel"]');
      const progress=dlg.querySelector('[data-zk1-field="catalog-search-progress"]');
      if(search.tagName!=="BUTTON"||search.tabIndex<0||cancel.tagName!=="BUTTON"
        ||cancel.tabIndex<0||cancel.disabled!==true||progress.getAttribute("role")!=="status"
        ||progress.getAttribute("aria-live")!=="polite"
        ||progress.getAttribute("aria-atomic")!=="true")
        throw Error("PROTECTED_SEARCH_DOM_CONTRACT_MISSING");
      search.focus();
      if(document.activeElement!==search)throw Error("SEARCH_BUTTON_NOT_FOCUSABLE");
      search.click();
      if(search.disabled!==true||cancel.disabled!==false)
        throw Error("PROGRESS_CANCEL_CONTROLS_NOT_TOGGLED");
      const installed=await waitForProgress(search,cancel,statusField);
      if(installed.action!=="catalog-delta-list"
        ||installed.progress!==window.__rootarkUiEvidence.progress
        ||window.__rootarkUiEvidence.installAttempts!==1)
        throw Error("FIXTURE_PROGRESS_PATH_MISMATCH:"+JSON.stringify({
          action:installed.action,installAttempts:window.__rootarkUiEvidence.installAttempts
        }));
      window.__rootarkUiEvidence.emitProgress({completed:8,total:16,batch:1});
      if(window.__rootarkUiEvidence.emitCount!==1
        ||!progress.textContent.includes("8 de 16 revis"))
        throw Error("LIVE_PROGRESS_NOT_RENDERED");
      cancel.focus();
      if(document.activeElement!==cancel)throw Error("CANCEL_BUTTON_NOT_FOCUSABLE");
      const rects=[cancel,progress].map(el=>el.getBoundingClientRect());
      if(rects.some(r=>r.left<0||r.right>innerWidth)||rects[0].bottom>rects[1].top)
        throw Error("PROGRESS_CONTROLS_LAYOUT_INVALID_"+innerWidth);
      cancel.click();
      if(!progress.textContent.includes("Cancelando; nenhuma correspond"))
        throw Error("CANCEL_STATE_NOT_RENDERED");
      let lateProgressRejected=false;
      try{window.__rootarkUiEvidence.emitProgress({completed:16,total:16,batch:2});}
      catch(_){lateProgressRejected=true;}
      if(!lateProgressRejected||window.__rootarkUiEvidence.emitCount!==2)
        throw Error("CANCELLED_SEARCH_ACCEPTED_LATE_PROGRESS");
      report("EDGE_DELTA_UI_PASS:"+innerWidth);
    }catch(error){report("EDGE_DELTA_UI_FAIL:"+error.message);}
  });`;
  let protectedRequests = 0;
  const server = http.createServer((request, response) => {
    response.setHeader("Content-Security-Policy",
      "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-src 'self'");
    const pathname = new URL(request.url, "http://127.0.0.1").pathname;
    if (pathname.startsWith("/zk-1/v1/")) protectedRequests++;
    const name = /^\/client\/([a-z0-9-]+)\.js$/.exec(pathname)?.[1];
    const content = pathname === "/styles/app.css"
      ? fs.readFileSync(path.join(__dirname, "../public/styles/app.css"), "utf8")
      : pathname === "/styles/zk1-workspace-content.css"
        ? fs.readFileSync(path.join(__dirname, "../public/styles/zk1-workspace-content.css"), "utf8")
        : pathname === "/styles/edge-frame.css" ? hostCss
        : pathname === "/host" ? hostHtml
          : pathname === "/workspace" ? html
      : pathname === "/frame-host.js" ? frameHost
        : pathname === "/bootstrap.js" ? bootstrap
        : pathname === "/ui-probe.js" ? probe
          : name && allowed.has(name)
            ? name === "rootark-zk1-authenticated-workspace"
              ? instrumentedSource
              : fs.readFileSync(path.join(root, name + ".js"), "utf8") : null;
    response.writeHead(content === null ? 404 : 200, {
      "Content-Type": pathname === "/host" || pathname === "/workspace"
        ? "text/html; charset=utf-8"
        : pathname.startsWith("/styles/") ? "text/css; charset=utf-8"
          : "text/javascript; charset=utf-8",
    });
    response.end(content ?? "");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), "zk-delta-normal-edge-"));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(folder, { recursive: true, force: true, maxRetries: 5 });
  });
  for (const [width, height] of [[1280, 900], [390, 844], [320, 800]]) {
    const result = await promisify(execFile)(edge, ["--headless=new", "--disable-gpu",
      "--no-first-run", "--disable-extensions", "--no-default-browser-check",
      "--window-size=" + width + "," + height, "--virtual-time-budget=15000",
      "--user-data-dir=" + path.join(folder, "edge-" + width), "--dump-dom",
      "http://127.0.0.1:" + server.address().port + "/host?width=" + width
        + "&height=" + height], {
      timeout: 35000, windowsHide: true, maxBuffer: 4 * 1024 * 1024,
    });
    assert.match(result.stdout, new RegExp("EDGE_DELTA_UI_PASS:" + width
      + ":frame=" + width + "x" + height + ":inner=" + width + "x" + height
      + ":visual=" + width + "x" + height));
    assert.doesNotMatch(result.stdout, /EDGE_DELTA_UI_FAIL/);
  }
  assert.equal(protectedRequests, 0,
    "the synthetic UI fixture must not issue protected API requests");
});
