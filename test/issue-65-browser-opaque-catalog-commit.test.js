"use strict";

const { createPrivateAuthorityFixture } =
  require("./support/issue-65-private-authority-fixture");

const test = require("node:test");
const assert = require("node:assert/strict");
const nodeCrypto = require("node:crypto");
const crypto = nodeCrypto.webcrypto;
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const express = require("express");
const z = require("../src/crypto/rootark-zk-1");
const v2 = require("../src/crypto/rootark-zk-recovery-manifest-v2");
const history = require("../src/crypto/rootark-zk-recovery-history-v2");
const fixture = require("./support/issue-65-recovery-v2-fixtures");
const { Zk1ProtectedObjectStore, contentAuthorizationMessageV1 } =
  require("../src/services/zk1ProtectedObjectStore");
const { Zk1OpaqueCatalog, catalogCasDomain } = require("../src/services/zk1OpaqueCatalog");
const { registerZk1ProtectedObjectRoutes } = require("../src/routes/zk1ProtectedObjectRoutes");
const catalogBrowser = require("../public/client/rootark-zk1-browser-opaque-catalog-commit");
const opaqueSync = require("../public/client/rootark-zk1-opaque-device-delta-sync");
const fileContent = require("../public/client/rootark-zk1-file-content");
const selectedLocalPreview = require("../public/client/rootark-zk1-selected-local-preview");
const protectedTextBatch = require("../public/client/rootark-zk1-protected-text-batch");
const { openZk1CatalogMetadataV1 } = require("../src/crypto/rootark-zk1-opaque-catalog-client-v1");

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const digest = (bytes) => nodeCrypto.createHash("sha256").update(bytes).digest();
const rawPub = (key) => Buffer.from(key.export({ type: "spki", format: "der" })).subarray(-32);
const WITNESS = Buffer.from("Root.ark/zk-1/recovery-witness-head/v1\0");
const GRANT = Buffer.from("Root.ark/zk-1/browser-owner-device-grant/v1\0");
const SNAPSHOT = Buffer.from("Root.ark/zk-1/opaque-catalog-snapshot-fetch/v1\0");
const GRANT_FIELDS = ["schema", "account_id", "compartment_id", "keyring_id", "device_id",
  "authorization_key_id", "authorization_public_key", "manifest_revision", "manifest_digest",
  "current_epoch", "enrolled_epoch", "revoked_at_epoch"];
const asKey = (key, mode) => crypto.subtle.importKey(mode === "private" ? "pkcs8" : "raw",
  mode === "private" ? key.export({ type: "pkcs8", format: "der" }) : rawPub(key),
  "Ed25519", mode !== "private", [mode === "private" ? "sign" : "verify"]);

test("opaque catalog UMD boots without CommonJS or Node globals", () => {
  const context = { crypto, TextEncoder, TextDecoder, URL, Uint8Array, ArrayBuffer,
    btoa, atob, WeakMap, WeakSet };
  context.globalThis = context;
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../public/client/rootark-zk1-browser-opaque-catalog-commit.js"),
    "utf8"), context, { timeout: 1000 });
  assert.equal(typeof context.RootarkZk1BrowserOpaqueCatalogCommit.createClient, "function");
  assert.equal(typeof context.RootarkZk1BrowserOpaqueCatalogCommit.indexedDbJournalStore, "function");
});

test("browser UMD: two-device signed commit, exact GET, additive delta, ACK loss, rollback, replay, revocation and session fences", async (t) => {
  const dir = createPrivateAuthorityFixture("zk1-browser-catalog-commit-");
  const state = await fixture.createInitialState(2);
  const scope = state.scope;
  let manifest = state.headManifest;
  let time = 1100;
  const ownerKeys = nodeCrypto.generateKeyPairSync("ed25519");
  const witnessKeys = nodeCrypto.generateKeyPairSync("ed25519");
  const authorityKeys = nodeCrypto.generateKeyPairSync("ed25519");
  const witnessId = nodeCrypto.randomBytes(16);
  let ownerHistory = await history.verifyRecoveryHistoryPublicV2({
    expectedScope: scope, baseManifest: state.baseManifest,
    baseReceipt: state.baseReceipt, pinnedWitness: state.pinnedWitness,
    transitions: state.transitions, packageEnvelopes: state.packageEnvelopes, now: time,
  });
  const witnessStatement = async (nonce) => {
    const stmt = { type: "rootark-recovery-witness-head/v1", witness_key_id: witnessId,
      ...scope, current_revision: Number(manifest.revision),
      current_manifest_digest: await v2.recoveryManifestDigestV2(manifest),
      witness_sequence: Number(manifest.revision), nonce: Buffer.from(nonce),
      observed_at: time, status: "committed", pending_reservation_id: null };
    return z.encodeDeterministic({ ...stmt, signature: nodeCrypto.sign(null,
      Buffer.concat([WITNESS, Buffer.from(await z.encodeDeterministic(stmt))]),
      witnessKeys.privateKey) });
  };
  const witnessProvider = { freshHead: async ({ nonce }) => witnessStatement(nonce),
    async beginIoAdmission() { return { admissionId: nodeCrypto.randomBytes(16), proceed: true }; },
    async finishIoAdmission() {} };
  const store = new Zk1ProtectedObjectStore(path.join(dir, "content.sqlite"), {
    bootstrapNew: true, witnessProvider, admissionRequired: true,
    witnessPinned: { keyId: witnessId, publicKey: witnessKeys.publicKey },
    trustedScope: scope, minimumHead: { revision: 1, witnessSequence: 1,
      digest: await v2.recoveryManifestDigestV2(state.baseManifest) },
    signedHistoryRequired: true,
    signedHistoryGenesisDigest: await v2.recoveryManifestDigestV2(state.baseManifest),
    verifiedHistoryProvider: async () => ownerHistory,
    manifestProvider: async () => z.encodeDeterministic(manifest),
    nowSeconds: () => time,
  });
  let sequence = 0;
  let currentDigest = Buffer.alloc(32);
  const historicalSnapshots = new Map();
  const signedCas = async (nonce) => {
    const stmt = { type: "rootark-zk1-opaque-catalog-cas/v1", ...scope,
      sequence, digest: Buffer.from(currentDigest), nonce: Buffer.from(nonce),
      observed_at: time };
    return z.encodeDeterministic({ ...stmt, signature: nodeCrypto.sign(null,
      Buffer.concat([catalogCasDomain, Buffer.from(await z.encodeDeterministic(stmt))]),
      authorityKeys.privateKey) });
  };
  const authority = { publicKey: authorityKeys.publicKey,
    readHead: async ({ nonce }) => signedCas(nonce),
    async compareAndSwap({ expectedSequence, expectedDigest, nextSequence, nextDigest, nonce,
      headBytes, headSignature, pageBodies }) {
      if (expectedSequence !== sequence || !Buffer.from(expectedDigest).equals(currentDigest)
        || nextSequence !== sequence + 1) throw Error("CAS conflict");
      sequence = nextSequence;
      currentDigest = Buffer.from(nextDigest);
      historicalSnapshots.set(nextSequence, { digest: Buffer.from(nextDigest),
        header: Buffer.from(headBytes), header_signature: Buffer.from(headSignature),
        page_bodies: pageBodies.map((raw) => Buffer.from(raw)) });
      return signedCas(nonce);
    } };
  const signedSnapshot = async ({ nonce, sequence: requested }) => {
    const stored = historicalSnapshots.get(requested);
    if (!stored) throw Error("missing authoritative historical snapshot");
    const body = { type: "rootark-zk1-opaque-catalog-snapshot-fetch/v1", ...scope,
      sequence: requested, digest: stored.digest, head_sequence: sequence,
      head_digest: Buffer.from(currentDigest), nonce: Buffer.from(nonce),
      observed_at: time, header: stored.header,
      header_signature: stored.header_signature, page_bodies: stored.page_bodies };
    return z.encodeDeterministic({ ...body, signature: nodeCrypto.sign(null,
      Buffer.concat([SNAPSHOT, Buffer.from(await z.encodeDeterministic(body))]),
      authorityKeys.privateKey) });
  };
  const app = express();
  const catalog = new Zk1OpaqueCatalog({ store, authority });
  registerZk1ProtectedObjectRoutes({ app, store, opaqueCatalog: catalog,
    authenticate: (req, res, next) => {
      if (req.get("x-session") !== "authenticated") return res.sendStatus(401);
      req.user = { username: "owner" }; next();
    }, requirePermission: () => (_req, _res, next) => next(),
    resolveTrustedScope: () => scope });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    store.close();
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });
  const origin = `http://127.0.0.1:${server.address().port}/`;
  const grant = async (device) => {
    const data = { schema: "rootark-zk1-browser-owner-device-grant/v1",
      ...Object.fromEntries(Object.entries(scope).map(([key, value]) => [key, b64(value)])),
      device_id: device.device_id, authorization_key_id: b64(device.authorization_key_id),
      authorization_public_key: b64(device.authorization_public_key),
      manifest_revision: Number(manifest.revision),
      manifest_digest: b64(await v2.recoveryManifestDigestV2(manifest)),
      current_epoch: Number(manifest.current_epoch), enrolled_epoch: Number(device.enrolled_epoch),
      revoked_at_epoch: device.revoked_at_epoch };
    return { ...data, signature: b64(nodeCrypto.sign(null, Buffer.concat([GRANT,
      Buffer.from(JSON.stringify(Object.fromEntries(GRANT_FIELDS.map((f) => [f, data[f]]))))]),
    ownerKeys.privateKey)) };
  };
  const ownerHash = digest(rawPub(ownerKeys.publicKey));
  let active = true, csrf = "known-csrf-token", loseAck = false,
    losePutAck = false, csrfRequests = 0, commits = 0, putRequests = 0,
    journalWrites = 0;
  const journalStore = {
    async write(key, value) {
      journalWrites++;
      const pathname = path.join(dir, "intent-" + key + ".json");
      const fd = fs.openSync(pathname, "wx", 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify(value));
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
    },
    async read(key) {
      const pathname = path.join(dir, "intent-" + key + ".json");
      return JSON.parse(fs.readFileSync(pathname, "utf8"));
    },
    async remove(key) { fs.unlinkSync(path.join(dir, "intent-" + key + ".json")); },
  };
  const fetchImpl = async (url, init) => {
    if (init.headers["x-csrf-token"] !== csrf || !active) {
      return { status: 403, headers: { get: () => "application/json" }, text: async () => "{}" };
    }
    csrfRequests++;
    const response = await fetch(url, { ...init, headers: { ...init.headers,
      "x-session": "authenticated" } });
    if (url.endsWith("/content/put")) {
      putRequests++;
      if (losePutAck) { losePutAck = false; await response.arrayBuffer();
        throw Error("PUT ACK lost after committed write"); }
    }
    if (url.endsWith("/catalog/commit")) {
      commits++;
      if (loseAck) { loseAck = false; throw Error("ACK lost after write"); }
    }
    return response;
  };
  async function clientOptions(i, controls = {}) {
    const device = manifest.devices[i];
    const privateKey = state.actors.get(Buffer.from(device.authorization_key_id).toString("hex"));
    const pinnedOwnerHead = { revision: Number(manifest.revision),
      digest: await v2.recoveryManifestDigestV2(manifest), epoch: Number(manifest.current_epoch) };
    return { origin, fetchImpl, ownerPublicKey: await asKey(ownerKeys.publicKey, "public"),
      pinnedOwnerKeyHash: ownerHash, pinnedOwnerHead, signedDeviceGrant: await grant(device),
      devicePublicKey: await asKey(nodeCrypto.createPublicKey(privateKey), "public"),
      devicePrivateKey: await asKey(privateKey, "private"),
      signerGrants: await Promise.all(manifest.devices.filter((d) => d.revoked_at_epoch === null).map(grant)),
      ownerWitnessPublicKey: await asKey(witnessKeys.publicKey, "public"),
      ownerWitnessKeyId: witnessId, ownerWitnessProbe: async ({ nonce }) => witnessStatement(nonce),
      catalogAuthorityPublicKey: await asKey(authorityKeys.publicKey, "public"),
      catalogProbe: async ({ nonce }) => signedCas(nonce),
      catalogSnapshotProbe: signedSnapshot,
      minimumCatalogHead: { sequence: 0, digest: Buffer.alloc(32) },
      csrfToken: () => csrf, isSessionCurrent: () => active,
      assertCurrent: async () => { if (!active) throw Error("session closed"); },
      nowSeconds: () => time, journalStore, ...controls };
  }
  const client = async (i, controls = {}) => catalogBrowser.createClient(
    await clientOptions(i, controls));
  const syncClient = async (i, controls = {}) => opaqueSync.createClient({
    authority: await clientOptions(i, controls),
    assertLive: () => { if (!active || csrf !== "known-csrf-token")
      throw Error("SESSION_INACTIVE"); },
  });
  const put = async (i, objectId, ciphertext, predecessor = null) => {
    const device = manifest.devices[i];
    const key = state.actors.get(Buffer.from(device.authorization_key_id).toString("hex"));
    const authorization = { ...scope, device_id: device.device_id, operation: "put",
      object_id: objectId, expected_object_revision: predecessor,
      manifest_revision: Number(manifest.revision),
      manifest_digest: await v2.recoveryManifestDigestV2(manifest),
      epoch: Number(manifest.current_epoch), nonce: nodeCrypto.randomBytes(32),
      issued_at: time, expires_at: time + 30, ciphertext_digest: digest(ciphertext) };
    const signature = nodeCrypto.sign(null, await contentAuthorizationMessageV1(authorization), key);
    const auth = Object.fromEntries(Object.entries(authorization).map(([field, value]) =>
      [["account_id", "compartment_id", "keyring_id", "manifest_digest", "nonce",
        "ciphertext_digest"].includes(field) ? field : field,
      Buffer.isBuffer(value) ? b64(value) : value]));
    const response = await fetch(origin + "zk-1/v1/content/put", { method: "POST",
      headers: { "x-session": "authenticated", "content-type": "application/json" },
      body: JSON.stringify({ authorization: auth, signatureBase64: b64(signature),
        ciphertextBase64: b64(ciphertext) }) });
    assert.equal(response.status, predecessor === null ? 201 : 200, await response.text());
  };
  const objectId = b64(nodeCrypto.randomBytes(16));
  const offlineCek = nodeCrypto.randomBytes(32);
  const offlineMetadata = {
    ...Object.fromEntries(Object.entries(scope).map(([key, value]) => [key, b64(value)])),
    object_id: objectId, version_id: b64(nodeCrypto.randomBytes(16)),
    parent_version_id: null, epoch: 1, kind: "file",
  };
  const firstCipher = Buffer.from(await fileContent.encryptFile({
    cek: await fileContent.importFileCek(offlineCek),
    metadata: offlineMetadata, name: "local.txt", mediaType: "text/plain",
    data: new TextEncoder().encode("conteúdo assinado local"),
  }));
  const metadataKey = nodeCrypto.randomBytes(32);
  const cryptoMeta = await crypto.subtle.importKey("raw", metadataKey, "AES-GCM", false,
    ["encrypt", "decrypt"]);
  const first = await client(0);
  const rowInput = { objectId, revision: 1, epoch: 1, ciphertext: firstCipher,
    name: "sensitive/private/account.txt", metadataKey: cryptoMeta };
  const firstIntent = await first.prepareIntent([{ objectId, revision: 1, epoch: 1,
    ciphertext: firstCipher }]);
  const storedIntent = await journalStore.read(firstIntent);
  assert.equal(JSON.stringify(storedIntent).includes(rowInput.name), false,
    "persisted journal cannot contain a name");
  assert.equal(JSON.stringify(storedIntent).includes(b64(firstCipher)), false,
    "persisted journal cannot contain ciphertext or key material");
  await put(0, objectId, firstCipher);
  loseAck = true;
  const created = await first.commit([rowInput], firstIntent);
  assert.equal(created.sequence, 1);
  assert.equal(created.verifiedSignedReadback, true);
  assert.equal(commits, 1, "ACK uncertainty must not retry POST");
  await assert.rejects(first.commit([rowInput]), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  await assert.rejects(journalStore.read(firstIntent), /ENOENT/);
  const second = await client(1);
  const receiver = await syncClient(1);
  const receiverBefore = await receiver.readCurrent();
  const tamperedReceiver = await syncClient(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    if (!url.endsWith("/content/read") || response.status !== 200) return response;
    const wire = await response.json();
    wire.ciphertextBase64 = b64(nodeCrypto.randomBytes(90));
    return new Response(JSON.stringify(wire), { status: 200,
      headers: { "content-type": "application/json" } });
  } });
  const tamperedBefore = await tamperedReceiver.readCurrent();
  const disconnectedReceiver = await syncClient(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    if (url.endsWith("/content/read")) active = false;
    return response;
  } });
  const disconnectedBefore = await disconnectedReceiver.readCurrent();
  assert.equal(receiverBefore.head.sequence, 1);
  assert.equal(receiverBefore.entries.length, 1);
  assert.equal(Object.keys(receiverBefore.entries[0]).includes("name"), false);
  const listingKey = await crypto.subtle.importKey("raw", metadataKey,
    "AES-GCM", false, ["decrypt"]);
  const incorrectListingKey = await crypto.subtle.importKey("raw",
    nodeCrypto.randomBytes(32), "AES-GCM", false, ["decrypt"]);
  await assert.rejects(receiver.readPrivateListing(receiverBefore, incorrectListingKey),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "wrong owner metadata key fails closed");
  const beforePrivateListPuts = putRequests, beforePrivateListCommits = commits;
  const filenameProgress = [];
  const privateListing = await receiver.readPrivateListing(receiverBefore, listingKey, "",
    ({ completed, total, batch }) => filenameProgress.push([completed, total, batch]));
  assert.deepEqual(filenameProgress, [[1, 1, 1]],
    "the actual owner-signed source reports a final short progress window");
  assert.deepEqual(privateListing.entries.map((entry) =>
    [entry.objectId, entry.revision, entry.name]),
  [[objectId, 1, "sensitive/private/account.txt"]]);
  assert.equal(privateListing.head.sequence, 1);
  assert.equal(privateListing.plaintextSentToServer, false);
  assert.equal(putRequests, beforePrivateListPuts);
  assert.equal(commits, beforePrivateListCommits);
  assert.equal(JSON.stringify(receiverBefore).includes("sensitive/private/account.txt"),
    false, "signed opaque snapshot still exposes no filename");
  const matching = await receiver.readPrivateListing(receiverBefore, listingKey, "PRIVATE/ACCOUNT");
  assert.deepEqual(matching.entries.map((entry) => entry.name), ["sensitive/private/account.txt"],
    "manual search must match signed and locally decrypted filenames only");
  assert.equal(matching.totalMatches, 1);
  const padded = await receiver.readPrivateListing(receiverBefore, listingKey, " PRIVATE/ACCOUNT ");
  assert.equal(padded.totalMatches, 0, "query whitespace remains part of the literal term");
  const beforeSelectedGetRequests = csrfRequests;
  const selectedCiphertext = await receiver.readSelectedCiphertext(
    receiverBefore, matching.entries[0].objectId, matching.entries[0].revision);
  assert.deepEqual(Buffer.from(selectedCiphertext.ciphertextBase64, "base64url"), firstCipher,
    "UI selection must invoke the actual recipient device's signed GET and exact digest");
  assert.equal(selectedCiphertext.verifiedCiphertext, true);
  assert.equal(selectedCiphertext.plaintextAvailable, false);
  assert.equal(selectedCiphertext.authorizesMutation, false);
  assert.ok(csrfRequests > beforeSelectedGetRequests, "selection GET must reach authenticated HTTP");
  const getOnlyCount = csrfRequests;
  const currentHead = (await clientOptions(1)).pinnedOwnerHead;
  const openedSelected = await selectedLocalPreview.open({
    selected: receiverBefore.entries[0], checked: selectedCiphertext,
    metadata: offlineMetadata, rawCek: offlineCek,
    cekSha256Pin: b64(digest(offlineCek)),
    grant: await grant(manifest.devices[1]),
    ownerHead: { revision: currentHead.revision, epoch: currentHead.epoch,
      digest: b64(currentHead.digest) },
    baseline: receiverBefore, assertLive: () => active && csrf === "known-csrf-token",
  });
  assert.equal(openedSelected.text, "conteúdo assinado local");
  assert.equal(openedSelected.plaintextSentToServer, false);
  assert.equal(csrfRequests, getOnlyCount, "CEK and plaintext must never cross signed HTTP");
  const batchResult = await protectedTextBatch.search({
    query: "ASSINADO",
    items: [{ selected: receiverBefore.entries[0], metadata: offlineMetadata,
      rawCek: offlineCek, cekSha256Pin: b64(digest(offlineCek)) }],
    grant: await grant(manifest.devices[1]),
    ownerHead: { revision: currentHead.revision, epoch: currentHead.epoch,
      digest: b64(currentHead.digest) },
    baseline: receiverBefore,
    assertLive: () => active && csrf === "known-csrf-token",
    getChecked: (id, revision) =>
      receiver.readSelectedCiphertext(receiverBefore, id, revision),
  });
  assert.equal(batchResult.totalSearched, 1);
  assert.equal(batchResult.totalMatches, 1);
  assert.match(batchResult.matches[0].excerpt, /conteúdo assinado local/);
  assert.equal(batchResult.plaintextSentToServer, false);
  assert.ok(csrfRequests > getOnlyCount,
    "local content batch must reissue actual signed GET, never replay old ciphertext proof");
  assert.equal(putRequests, beforePrivateListPuts,
    "local content batch is strictly read-only");
  await assert.rejects(receiver.readSelectedCiphertext(receiverBefore, objectId, 2),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "uncommitted revision cannot be selected for read");
  await assert.rejects(receiver.readSelectedCiphertext(receiverBefore,
    b64(nodeCrypto.randomBytes(16)), 1), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "other objects outside the exact signed catalog must not cause a GET");
  const missing = await receiver.readPrivateListing(receiverBefore, listingKey, "not-in-this-vault");
  assert.deepEqual(missing.entries, [], "manual search must exclude unrelated names");
  assert.equal(missing.totalMatches, 0);
  const searchRequests = [];
  const privacyReader = await syncClient(1, { fetchImpl: async (url, init) => {
    searchRequests.push(String(url) + String(init?.body || ""));
    return fetchImpl(url, init);
  } });
  const privacyBefore = await privacyReader.readCurrent();
  await privacyReader.readPrivateListing(privacyBefore, listingKey, "not-in-this-vault");
  assert.ok(searchRequests.length > 0, "search must still re-read its signed catalog");
  assert.ok(searchRequests.every((wire) => !wire.includes("not-in-this-vault")),
    "the private query must never appear in authenticated catalog HTTP requests");
  await assert.rejects(receiver.readPrivateListing(receiverBefore, incorrectListingKey,
    "not-in-this-vault"), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "nonmatching filter must still decrypt every signed row and reject wrong keys");
  await assert.rejects(receiver.readPrivateListing(receiverBefore, listingKey,
    "x".repeat(121)), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "browser search must reject unbounded terms");
  const listed = await second.readAll();
  assert.equal(listed.head.sequence, 1);
  assert.equal(listed.rows.length, 1);
  assert.deepEqual(Buffer.from(listed.rows[0].ciphertext_digest), digest(firstCipher));
  let producedBytes = 0, oversizeCancelled = false;
  const unboundedServer = await client(1, { fetchImpl: async (url, init) => {
    if (!url.endsWith("/catalog/read")) return fetchImpl(url, init);
    return new Response(new ReadableStream({
      pull(controller) {
        producedBytes += 8192;
        controller.enqueue(new Uint8Array(8192).fill(65));
      },
      cancel() { oversizeCancelled = true; },
    }), { status: 200, headers: { "content-type": "application/json" } });
  } });
  await assert.rejects(unboundedServer.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "infinite HTTP body must stop at the byte bound without response.text()");
  assert.equal(oversizeCancelled, true, "overflow cancels the stream");
  assert.ok(producedBytes <= 6 * 8192, "server cannot force unbounded buffering");
  let hangingCancelled = false;
  const hangingServer = await client(1, { fetchImpl: async (url, init) => {
    if (!url.endsWith("/catalog/read")) return fetchImpl(url, init);
    return new Response(new ReadableStream({
      start(controller) { controller.enqueue(new Uint8Array(7).fill(65)); },
      cancel() { hangingCancelled = true; },
    }), { status: 200, headers: { "content-type": "application/json" } });
  } });
  const deadlineStart = Date.now();
  await assert.rejects(hangingServer.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "a body that never closes must hit the absolute 15s HTTP deadline");
  assert.ok(Date.now() - deadlineStart >= 14000 && Date.now() - deadlineStart < 22000);
  assert.equal(hangingCancelled, true, "deadline cancels a stalled body");
  const independentGet = await second.readVerifiedCiphertext(listed, objectId, 1);
  assert.deepEqual(Buffer.from(independentGet.ciphertextBase64, "base64url"), firstCipher,
    "second device must independently sign a historically bound exact GET");
  const corruptedRead = await client(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    if (!url.endsWith("/content/read")) return response;
    const json = await response.json();
    json.ciphertextBase64 = b64(nodeCrypto.randomBytes(firstCipher.length));
    return new Response(JSON.stringify(json), { status: 200,
      headers: { "content-type": "application/json" } });
  } });
  await assert.rejects(corruptedRead.readVerifiedCiphertext(listed, objectId, 1),
    /ZK_BROWSER_CATALOG_UNVERIFIED/, "forged GET bytes rejected");
  const forgedSelectedClient = await syncClient(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    if (!url.endsWith("/content/read")) return response;
    const message = await response.json();
    message.ciphertextBase64 = b64(nodeCrypto.randomBytes(firstCipher.length));
    return new Response(JSON.stringify(message), { status: 200,
      headers: { "content-type": "application/json" } });
  } });
  const forgedSelectedBaseline = await forgedSelectedClient.readCurrent();
  await assert.rejects(forgedSelectedClient.readSelectedCiphertext(
    forgedSelectedBaseline, objectId, 1), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "tampered signed HTTP ciphertext must never be downloaded from search");
  assert.equal(await openZk1CatalogMetadataV1({ scope, objectId, revision: 1, epoch: 1,
    metadataKey, ciphertext: listed.rows[0].metadata_ciphertext }), rowInput.name);
  const secondCipher = nodeCrypto.randomBytes(90);
  const producer = await syncClient(0);
  const producerBefore = await producer.readCurrent();
  for (const invalidName of ["é".repeat(111), "a".repeat(221), "bad\u0000name"]) {
    const beforeWrites = journalWrites, beforePuts = putRequests, beforeCommits = commits;
    await assert.rejects(producer.commitVersion({ previous: producerBefore,
      objectId, expectedRevision: 1, revision: 2, epoch: 1,
      ciphertext: secondCipher, name: invalidName, metadataKey: cryptoMeta }),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/,
    "invalid UTF-8 metadata must be rejected before signed intent and PUT");
    assert.equal(journalWrites, beforeWrites, "no durable intent for invalid filename");
    assert.equal(putRequests, beforePuts, "no ciphertext PUT for invalid filename");
    assert.equal(commits, beforeCommits, "no catalog CAS for invalid filename");
  }
  const boundaryName = "é".repeat(110);
  assert.equal(Buffer.byteLength(boundaryName, "utf8"), 220);
  const beforeDeltaPut = putRequests, beforeDeltaCommit = commits;
  losePutAck = true;
  loseAck = true;
  const secondCommit = await producer.commitVersion({ previous: producerBefore,
    objectId, expectedRevision: 1, revision: 2, epoch: 1,
    ciphertext: secondCipher, name: boundaryName,
    metadataKey: cryptoMeta });
  assert.equal(putRequests, beforeDeltaPut + 1,
    "one signed PUT despite lost HTTP ACK");
  assert.equal(commits, beforeDeltaCommit + 1,
    "one signed catalog CAS despite lost HTTP ACK");
  assert.equal(secondCommit.journalClearedAfterSignedProof, true);
  assert.equal(secondCommit.plaintextMetadataExposed, false);
  const secondSignedPage = await second.readAll();
  assert.equal(secondSignedPage.head.sequence, 2,
    "a freshly signed successor CAS advances a live reader's monotonic floor");
  assert.equal(await catalogBrowser.openMetadata({
    scope: await grant(manifest.devices[0]), objectId, revision: 2, epoch: 1,
    metadataKey: cryptoMeta, ciphertext: secondSignedPage.rows[1].metadata_ciphertext,
  }), boundaryName, "220-byte UTF-8 boundary must commit and decrypt correctly");
  assert.equal(secondCommit.sequence, 2);
  await assert.rejects(tamperedReceiver.pullDelta(tamperedBefore),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "forged encrypted bytes cannot become verified delta");
  await assert.rejects(disconnectedReceiver.pullDelta(disconnectedBefore),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "logout during signed ciphertext GET aborts delta");
  active = true;
  const delta = await receiver.pullDelta(receiverBefore);
  assert.equal(delta.fromSequence, 1);
  assert.equal(delta.toSequence, 2);
  assert.equal(delta.additions.length, 1);
  assert.equal(delta.additions[0].revision, 2);
  assert.equal(Buffer.from(delta.additions[0].metadataCiphertextBase64, "base64url").length,
    284, "transfer only encrypted filename metadata");
  assert.deepEqual(Buffer.from(delta.additions[0].ciphertextBase64, "base64url"),
    secondCipher, "second device GET is authenticated and digest-bound");
  assert.equal(JSON.stringify(delta).includes("sensitive/private"), false,
    "delta must not disclose plaintext filename");
  await assert.rejects(receiver.readPrivateListing(receiverBefore, listingKey),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "stale CAS cannot expose an earlier private listing after a signed successor");
  await assert.rejects(receiver.pullDelta(receiverBefore), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
    "consumed predecessor cannot replay/fork a signed successor");
  const conflictDevice = await syncClient(1);
  const conflictHead = await conflictDevice.readCurrent();
  const beforeConflictPuts = putRequests, beforeConflictCommits = commits;
  await assert.rejects(conflictDevice.commitVersion({ previous: conflictHead,
    objectId, expectedRevision: 1, revision: 2, epoch: 1,
    ciphertext: secondCipher, name: "stale-and-conflicting.txt",
    metadataKey: cryptoMeta }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "stale object revision fails before any side effect");
  assert.equal(putRequests, beforeConflictPuts);
  assert.equal(commits, beforeConflictCommits);
  const verifySecondDevice = await client(0);
  const versions = await verifySecondDevice.readAll();
  assert.equal(versions.rows.length, 2);
  assert.deepEqual(versions.rows.map((r) => r.revision), [1, 2]);
  await assert.rejects(second.readVerifiedCiphertext(listed, objectId, 1),
    /ZK_BROWSER_CATALOG_UNVERIFIED/, "old snapshot cannot authorize GET after CAS advance");
  assert.equal(JSON.stringify(versions).includes("sensitive"), false);
  assert.ok(csrfRequests >= 5);
  await assert.rejects(producer.commitVersion({ previous: producerBefore,
    objectId, expectedRevision: 1, revision: 2, epoch: 1,
    ciphertext: secondCipher, name: "private", metadataKey: cryptoMeta }),
  /ZK_OPAQUE_DELTA_SYNC_DENIED/, "never retry an already committed mutation");
  // Signed CAS rollback: the exact signed floor from a prior read must fence it.
  sequence = 1;
  currentDigest = Buffer.from(created.digest, "base64url");
  await assert.rejects(verifySecondDevice.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  sequence = 2;
  currentDigest = Buffer.from(secondCommit.digest, "base64url");
  // Cryptographically valid CAS fork with same sequence but different digest.
  currentDigest = nodeCrypto.randomBytes(32);
  await assert.rejects(verifySecondDevice.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  currentDigest = Buffer.from(secondCommit.digest, "base64url");
  active = false;
  await assert.rejects(second.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  active = true;
  csrf = "";
  await assert.rejects(second.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  csrf = "known-csrf-token";
  const midflight = await client(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    active = false; // Logout races the network response.
    return response;
  } });
  await assert.rejects(midflight.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/);
  active = true;
  // Full protected E2E: append a device-signed encrypted tombstone under the
  // current owner/witness/CAS, never removing either historical revision.
  const privateWire = [];
  const tombstoneWriter = await syncClient(0, { fetchImpl: async (url, options) => {
    if (url.endsWith("/content/put") || url.endsWith("/catalog/commit")) {
      privateWire.push(String(options.body));
    }
    return fetchImpl(url, options);
  } });
  const trashBase = await tombstoneWriter.readCurrent();
  const tombstoneReader = await syncClient(1);
  const readerBase = await tombstoneReader.readCurrent();
  assert.equal(trashBase.head.sequence, 2);
  const unprivilegedMarker = await syncClient(1);
  const markerHead = await unprivilegedMarker.readCurrent();
  const markerPutCount = putRequests;
  await assert.rejects(unprivilegedMarker.commitVersion({
    previous: markerHead, objectId, expectedRevision: 2, revision: 3, epoch: 1,
    ciphertext: nodeCrypto.randomBytes(64),
    name: "\uE000rootark-zk1-logical-trash/v1", metadataKey: cryptoMeta,
  }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "generic signed version PUT may never forge a reserved tombstone marker");
  assert.equal(putRequests, markerPutCount);
  const stalePublisher = await syncClient(1);
  const stalePublisherBase = await stalePublisher.readCurrent();
  const initialPutCount = putRequests, initialCommitCount = commits;
  losePutAck = true; loseAck = true;
  const trashed = await tombstoneWriter.trashVersion({ previous: trashBase,
    objectId, expectedRevision: 2,
    metadataKey: await crypto.subtle.importKey("raw", metadataKey,
      "AES-GCM", false, ["encrypt", "decrypt"]) });
  assert.equal(trashed.state, "trashed");
  assert.equal(trashed.revision, 3);
  assert.equal(trashed.journalClearedAfterSignedProof, true);
  assert.equal(putRequests, initialPutCount + 1);
  assert.equal(commits, initialCommitCount + 1);
  assert.equal(privateWire.length, 2);
  assert.doesNotMatch(privateWire.join(" "), /sensitive\/private|opaque-logical-trash|trash\/v1/,
    "server sees only encrypted payload and metadata, never filenames or lifecycle");
  const historyReader = await client(1);
  const catalogAfterTrash = await historyReader.readAll();
  assert.deepEqual(catalogAfterTrash.rows.map((row) => row.revision), [1, 2, 3],
    "append-only signed CAS retains every protected historical revision");
  assert.deepEqual(Buffer.from((await historyReader.readVerifiedCiphertext(
    catalogAfterTrash, objectId, 1)).ciphertextBase64, "base64url"), firstCipher);
  assert.deepEqual(Buffer.from((await historyReader.readVerifiedCiphertext(
    catalogAfterTrash, objectId, 2)).ciphertextBase64, "base64url"), secondCipher);
  const freshTrashReader = await syncClient(1);
  const latestTrash = await freshTrashReader.readCurrent();
  const ownerMetadataKey = await crypto.subtle.importKey("raw", metadataKey,
    "AES-GCM", false, ["encrypt", "decrypt"]);
  const signedTombstone = await freshTrashReader.readTrash({
    previous: latestTrash, objectId, metadataKey: ownerMetadataKey });
  assert.equal(signedTombstone.signedByAuthorizedDevice, true);
  assert.equal(signedTombstone.retainedHistoricalVersions, 2);
  const forgedGetReader = await syncClient(1, { fetchImpl: async (url, options) => {
    const response = await fetchImpl(url, options);
    if (!url.endsWith("/content/read") || response.status !== 200) return response;
    const wire = await response.json();
    wire.ciphertextBase64 = b64(nodeCrypto.randomBytes(110));
    return new Response(JSON.stringify(wire), { status: 200,
      headers: { "content-type": "application/json" } });
  } });
  const forgedGetHead = await forgedGetReader.readCurrent();
  await assert.rejects(forgedGetReader.readTrash({ previous: forgedGetHead,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "forged protected GET cannot turn opaque encrypted metadata into a valid trash");
  const forkReader = await syncClient(1);
  const forkBaseline = await forkReader.readCurrent();
  const realHeadDigest = Buffer.from(currentDigest);
  currentDigest = nodeCrypto.randomBytes(32);
  await assert.rejects(forkReader.readTrash({ previous: forkBaseline,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "same-sequence CAS fork must fail before archived tombstone inspection");
  currentDigest = realHeadDigest;
  const listingAfterTrash = await freshTrashReader.readPrivateListing(
    latestTrash, ownerMetadataKey);
  assert.equal(listingAfterTrash.totalMatches, 1,
    "one object with three signed revisions remains one current listing entry");
  assert.equal(listingAfterTrash.entries.length, 1,
    "older version names are verified but not displayed as separate live files");
  assert.equal(listingAfterTrash.entries[0].name, null);
  assert.equal(listingAfterTrash.entries[0].logicalTrashCandidate, true);
  const searchedAfterTrash = await freshTrashReader.readPrivateListing(
    latestTrash, ownerMetadataKey, "Lixeira lógica");
  assert.equal(searchedAfterTrash.totalMatches, 0,
    "tombstone status labels must never be searchable filenames");
  assert.deepEqual(searchedAfterTrash.entries, []);
  const badTombstoneReader = await syncClient(1);
  const badBase = await badTombstoneReader.readCurrent();
  await assert.rejects(badTombstoneReader.readTrash({ previous: badBase, objectId,
    metadataKey: await crypto.subtle.importKey("raw", nodeCrypto.randomBytes(32),
      "AES-GCM", false, ["encrypt", "decrypt"]) }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "wrong owner-held key refuses the entire tombstone");
  await assert.rejects(tombstoneWriter.trashVersion({ previous: trashBase,
    objectId, expectedRevision: 2, metadataKey: ownerMetadataKey }),
  /ZK_OPAQUE_DELTA_SYNC_DENIED/, "same anchor cannot reissue a signed trash");
  const competingTrash = await syncClient(1);
  const competingTrashBase = await competingTrash.readCurrent();
  await assert.rejects(competingTrash.trashVersion({ previous: competingTrashBase,
    objectId, expectedRevision: 3, metadataKey: ownerMetadataKey }),
  /ZK_OPAQUE_DELTA_SYNC_DENIED/, "newest signed tombstone cannot be trashed twice");
  await assert.rejects(tombstoneReader.readTrash({ previous: readerBase,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "stale signed CAS must not accept a future tombstone");
  const resurrection = await syncClient(1);
  const resurrectionHead = await resurrection.readCurrent();
  const putsBeforeResurrection = putRequests, commitsBeforeResurrection = commits;
  await assert.rejects(resurrection.commitVersion({ previous: resurrectionHead,
    objectId, expectedRevision: 3, revision: 4, epoch: 1,
    ciphertext: nodeCrypto.randomBytes(90), name: "resurrected-without-approval.txt",
    metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "latest authenticated tombstone must forbid ordinary version publishing");
  assert.equal(putRequests, putsBeforeResurrection, "refuse resurrection before PUT");
  assert.equal(commits, commitsBeforeResurrection, "refuse resurrection before CAS");
  await assert.rejects(stalePublisher.commitVersion({ previous: stalePublisherBase,
    objectId, expectedRevision: 2, revision: 3, epoch: 1,
    ciphertext: nodeCrypto.randomBytes(90), name: "stale-untrash.txt",
    metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "a prior device's stale catalog snapshot cannot override logical trash");
  assert.equal(putRequests, putsBeforeResurrection);
  assert.equal(commits, commitsBeforeResurrection);
  const unrelated = await syncClient(1);
  const unrelatedBase = await unrelated.readCurrent();
  const unrelatedId = b64(nodeCrypto.randomBytes(16));
  const unrelatedResult = await unrelated.commitVersion({ previous: unrelatedBase,
    objectId: unrelatedId, expectedRevision: null, revision: 1, epoch: 1,
    ciphertext: nodeCrypto.randomBytes(80), name: "unrelated-after-trash.txt",
    metadataKey: cryptoMeta });
  assert.equal(unrelatedResult.sequence, 4);
  const historicReader = await syncClient(1);
  const historicHead = await historicReader.readCurrent();
  assert.equal((await historicReader.readTrash({ previous: historicHead,
    objectId, metadataKey: ownerMetadataKey })).state, "trashed",
  "historical signed tombstone remains verifiable after an unrelated signed CAS append");
  const forgedGrant = await grant(manifest.devices[0]);
  forgedGrant.signature = b64(nodeCrypto.randomBytes(64));
  const selfAttestedReader = await syncClient(1, { signerGrants: [
    await grant(manifest.devices[1]), forgedGrant] });
  const selfAttestedHead = await selfAttestedReader.readCurrent();
  await assert.rejects(selfAttestedReader.readTrash({ previous: selfAttestedHead,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "tombstone signing key must be owner-signed, never self-attested");
  const signedRevokedGrant = await grant(manifest.devices[0]);
  signedRevokedGrant.revoked_at_epoch = 1;
  const revokeFields = Object.fromEntries(GRANT_FIELDS.map((key) =>
    [key, signedRevokedGrant[key]]));
  signedRevokedGrant.signature = b64(nodeCrypto.sign(null, Buffer.concat([
    GRANT, Buffer.from(JSON.stringify(revokeFields))]), ownerKeys.privateKey));
  const revokedSignerReader = await syncClient(1, { signerGrants: [
    await grant(manifest.devices[1]), signedRevokedGrant] });
  const revokedSignerHead = await revokedSignerReader.readCurrent();
  await assert.rejects(revokedSignerReader.readTrash({ previous: revokedSignerHead,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "even owner-signed revoked grant cannot authenticate historical tombstone");
  await assert.rejects(syncClient(1, { signerGrants: [
    await grant(manifest.devices[0]), await grant(manifest.devices[0]),
    await grant(manifest.devices[1])] }), /ZK_BROWSER_CATALOG_UNVERIFIED/,
  "duplicate signer device IDs cannot select an arbitrary key");
  const corruptSnapshot = await syncClient(1, { catalogSnapshotProbe: async (args) => {
    const unsigned = await z.decodeDeterministic(await signedSnapshot(args));
    unsigned.head_digest = nodeCrypto.randomBytes(32);
    return z.encodeDeterministic(unsigned);
  } });
  const corruptHead = await corruptSnapshot.readCurrent();
  await assert.rejects(corruptSnapshot.readTrash({ previous: corruptHead,
    objectId, metadataKey: ownerMetadataKey }), /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "CAS head fork inside signed historical snapshot must never be accepted");
  // A declared but missing independent snapshot authority is not a fallback.
  await assert.rejects(syncClient(1, { catalogSnapshotProbe: undefined }),
    /ZK_BROWSER_CATALOG_UNVERIFIED/);
  let raceArmed = false, raceProbes = 0, didAdvanceCas = false, racedOwnPuts = 0;
  const racingTrashWriter = await syncClient(0, {
    catalogProbe: async ({ nonce }) => {
      // Two complete signed reads precede prepareIntent (two CAS probes each).
      // Advance CAS at the FIRST probe within prepareIntent's independent read.
      if (raceArmed && ++raceProbes === 5) {
        const peer = await syncClient(1);
        const peerHead = await peer.readCurrent();
        await peer.commitVersion({ previous: peerHead, objectId: b64(nodeCrypto.randomBytes(16)),
          expectedRevision: null, revision: 1, epoch: 1,
          ciphertext: nodeCrypto.randomBytes(80), name: "cas-racer.txt", metadataKey: cryptoMeta });
        didAdvanceCas = true;
      }
      return signedCas(nonce);
    },
    fetchImpl: async (url, init) => {
      if (url.endsWith("/content/put")) racedOwnPuts++;
      return fetchImpl(url, init);
    },
  });
  const preRace = await racingTrashWriter.readCurrent();
  raceArmed = true;
  await assert.rejects(racingTrashWriter.trashVersion({ previous: preRace,
    objectId: unrelatedId, expectedRevision: 1, metadataKey: ownerMetadataKey }),
  /ZK_OPAQUE_DELTA_SYNC_DENIED/,
  "CAS advancement after tombstone statement but before journal must deny publication");
  assert.equal(didAdvanceCas, true, "adversarial CAS advance must actually occur");
  assert.equal(racedOwnPuts, 0, "stale tombstone must be fenced before its signed PUT");
  let expiredInsideWriter = false, finalCasPosts = 0, finalFenceCalls = 0;
  const planned = await client(1, { fetchImpl: async (url, init) => {
    const response = await fetchImpl(url, init);
    // Simulate the owner rekey grant expiring inside the actual writer's
    // awaited signed GET/readback, after the external ciphertext PUT.
    if (url.endsWith("/content/read") && response.status === 200)
      expiredInsideWriter = true;
    if (url.endsWith("/catalog/commit")) finalCasPosts++;
    return response;
  } });
  const revision3 = nodeCrypto.randomBytes(90);
  const plannedIntent = await planned.prepareIntent([{ objectId, revision: 4,
    epoch: 1, ciphertext: revision3 }]);
  await put(1, objectId, revision3, 3);
  await assert.rejects(planned.commit([{ objectId, revision: 4, epoch: 1,
    ciphertext: revision3, name: "restore-expiration-canary.txt",
    metadataKey: cryptoMeta }], plannedIntent, {
    retainPendingIntent: true,
    beforeCasAdmission: () => {
      finalFenceCalls++;
      return !expiredInsideWriter;
    },
  }), /ZK_BROWSER_CATALOG_UNVERIFIED/,
  "an expired rekey grant after signed GET must never reach the actual CAS POST");
  assert.equal(expiredInsideWriter, true,
    "adversarial grant expiry must occur AFTER real signed HTTP readback");
  assert.equal(finalFenceCalls, 1, "actual writer must call fence just before CAS");
  assert.equal(finalCasPosts, 0, "expired rekey must not send catalog/CAS commit");
  assert.equal(sequence, 5, "expired grant must not advance independent CAS");
  assert.ok(await journalStore.read(plannedIntent),
    "lost CAS admission must preserve the immutable signed intent");
  const unlistedId = b64(nodeCrypto.randomBytes(16));
  await put(1, unlistedId, nodeCrypto.randomBytes(72));
  const competing = await client(1);
  await assert.rejects(competing.commit([{ ...rowInput, revision: 4,
    ciphertext: revision3 }], plannedIntent), /ZK_BROWSER_CATALOG_UNVERIFIED/,
  "an additional PUT after the pre-write journal cannot be silently omitted");
  assert.equal(sequence, 5, "CAS must not advance when server inventory contains an unlisted write");
  const beforeRevocationRows = (await (await client(1)).readAll()).rows.length;
  const priorA = await grant(manifest.devices[0]);
  const priorB = await grant(manifest.devices[1]);
  await fixture.appendDeviceRevocation(state, "trusted-0");
  manifest = state.headManifest;
  ownerHistory = await history.verifyRecoveryHistoryPublicV2({
    expectedScope: scope, baseManifest: state.baseManifest,
    baseReceipt: state.baseReceipt, pinnedWitness: state.pinnedWitness,
    transitions: state.transitions, packageEnvelopes: state.packageEnvelopes, now: time,
  });
  await assert.rejects(second.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "owner witness must reject stale grants after revocation");
  await assert.rejects(freshTrashReader.readTrash({
    previous: latestTrash, objectId, metadataKey: ownerMetadataKey }),
  /ZK_OPAQUE_DELTA_SYNC_DENIED/, "revoked owner grant cannot inspect historical tombstone");
  await assert.rejects(producer.pullDelta(producerBefore),
    /ZK_OPAQUE_DELTA_SYNC_DENIED/, "revoked source device cannot accept a later delta");

  // The CAS still points at the catalog signed by device A in epoch 1. A is
  // revoked at epoch 2; the surviving B must authenticate that immutable head
  // with historical owner authority while signing fresh reads in epoch 2.
  const ownerEpochHeads = [];
  let previousEpochDigest = null;
  const pastManifests = [state.baseManifest,
    ...(await Promise.all(state.transitions.map((raw) => z.decodeDeterministic(raw))))];
  for (const historic of pastManifests) {
    const data = { schema: "rootark-zk1-browser-owner-epoch-head/v1",
      ...Object.fromEntries(Object.entries(scope).map(([key, value]) => [key, b64(value)])),
      revision: historic.revision,
      manifestDigest: b64(await v2.recoveryManifestDigestV2(historic)),
      epoch: historic.current_epoch, previousDigest: previousEpochDigest };
    const canonical = Buffer.from(JSON.stringify(data));
    const signature = nodeCrypto.sign(null, Buffer.concat([
      Buffer.from("Root.ark/zk-1/browser-owner-epoch-head/v1\0"), canonical]), ownerKeys.privateKey);
    ownerEpochHeads.push({ ...data, signature: b64(signature) });
    previousEpochDigest = b64(digest(Buffer.concat([
      Buffer.from("Root.ark/zk-1/browser-owner-epoch-head-hash/v1\0"), canonical, signature])));
  }
  const historicalOwnerEpochHistory = { heads: ownerEpochHeads, grants: [priorA, priorB] };
  const survivor = await client(1, { historicalOwnerEpochHistory });
  const afterRevocation = await survivor.readAll();
  assert.equal(afterRevocation.head.sequence, sequence);
  assert.equal(afterRevocation.rows.length, beforeRevocationRows,
    "survivor must retain the former A-authenticated catalog without rewriting it");
  const originalA = await survivor.readSignedHistoricalHead(afterRevocation, 1, {
    objectId, revision: 1, epoch: 1,
    ciphertextDigest: digest(firstCipher),
    metadataCiphertext: afterRevocation.rows.find((row) =>
      row.object_id === objectId && row.revision === 1).metadata_ciphertext,
  });
  assert.equal(originalA.exactHistoricalAuthorityVerified, true,
    "revoked A's old signature remains valid historical evidence, never fresh IO authority");
  const newObjectId = b64(nodeCrypto.randomBytes(16));
  const newlyEncrypted = nodeCrypto.randomBytes(65);
  const nextIntent = await survivor.prepareIntent([{
    objectId: newObjectId, revision: 1, epoch: 2, ciphertext: newlyEncrypted,
  }], afterRevocation.head);
  assert.equal(typeof nextIntent, "string",
    "a freshly authorized survivor must be able to prepare an additive write");
  assert.ok(await journalStore.read(nextIntent));
  const originalSequence = sequence;

  const revokedReader = await client(0, { historicalOwnerEpochHistory });
  await assert.rejects(revokedReader.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "revoked A must never obtain fresh epoch-2 catalog authorization");
  const missingHistory = await client(1);
  await assert.rejects(missingHistory.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "an old head without independent owner-rooted historical proof fails closed");
  const poisonedGrant = await client(1, { historicalOwnerEpochHistory: {
    heads: ownerEpochHeads, grants: [priorA,
      { ...priorB, signature: b64(nodeCrypto.randomBytes(64)) }],
  } });
  await assert.rejects(poisonedGrant.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "owner-signed history cannot be forged by replacing its signer grant");
  const poisonedHead = await client(1, { historicalOwnerEpochHistory: {
    heads: ownerEpochHeads.map((item, index) => index === 1
      ? { ...item, manifestDigest: b64(nodeCrypto.randomBytes(32)) } : item), grants: [priorA, priorB],
  } });
  await assert.rejects(poisonedHead.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "the owner-pinned manifest chain must reject a changed historical digest");
  const rollbackFloor = await client(1, { historicalOwnerEpochHistory,
    minimumCatalogHead: { sequence: sequence + 1, digest: nodeCrypto.randomBytes(32) },
  });
  await assert.rejects(rollbackFloor.readAll(), /ZK_BROWSER_CATALOG_UNVERIFIED/,
    "historical signer provenance must never weaken the independent CAS rollback floor");
  assert.equal(sequence, originalSequence,
    "invalid historic authority must not change the independent CAS head");
});
