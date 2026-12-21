"use strict";

const { createPrivateAuthorityFixture } =
  require("./support/issue-65-private-authority-fixture");

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { createRequire } = require("node:module");
const express = require("express");
const z = require("../src/crypto/rootark-zk-1");
const v2 = require("../src/crypto/rootark-zk-recovery-manifest-v2");
const fixtures = require("./support/issue-65-recovery-v2-fixtures");
const file = require("../public/client/rootark-zk1-file-content");
const chunks = require("../public/client/rootark-zk1-ciphertext-chunk-root");
const browser = require("../public/client/rootark-zk1-protected-http-client");
const ownerHistory = require("../public/client/rootark-zk1-owner-signed-checkpoint");
const ownerRoot = require("../public/client/rootark-zk1-owner-ciphertext-root-checkpoint");
const portableRecovery = require("../public/client/rootark-zk1-portable-file-recovery");
const persistedRecovery = require("../public/client/rootark-zk1-persisted-portable-chunk-recovery");
const persistedBrowser = require("../public/client/rootark-zk1-persisted-browser-recovery");
const reconciliation = require("../public/client/rootark-zk1-uncertain-put-reconciliation");
const { Zk1ProtectedObjectStore, contentAuthorizationMessageV1 } =
  require("../src/services/zk1ProtectedObjectStore");
const { registerZk1ProtectedObjectRoutes } =
  require("../src/routes/zk1ProtectedObjectRoutes");

const HEAD_DOMAIN = Buffer.from("Root.ark/zk-1/recovery-witness-head/v1\0", "ascii");
const randomId = () => crypto.randomBytes(16).toString("base64url");
const base64 = (bytes) => Buffer.from(bytes).toString("base64url");

test("protected browser signer rejects oversized byte inputs before allocating clones", async () => {
  const pair = crypto.generateKeyPairSync("ed25519");
  const signerKey = await crypto.webcrypto.subtle.importKey("pkcs8",
    pair.privateKey.export({ type: "pkcs8", format: "der" }),
    "Ed25519", false, ["sign"]);
  const scope = { account_id: randomId(), compartment_id: base64(Buffer.from("lab")),
    keyring_id: randomId() };
  const input = { signerKey, scope, deviceId: "trusted", operation: "put",
    objectId: randomId(), expectedObjectRevision: null, manifestRevision: 1,
    manifestDigest: crypto.randomBytes(32), epoch: 1, nowSeconds: 1400,
    ciphertext: crypto.randomBytes(16) };
  for (const [field, size, arrayBuffer] of [
    ["manifestDigest", 33, false],
    ["ciphertext", 4 * 1024 * 1024 + 1, false],
    ["ciphertext", 4 * 1024 * 1024 + 1, true],
  ]) {
    const backing = new ArrayBuffer(size);
    let sliceCalls = 0;
    backing.slice = () => { sliceCalls++; throw Error("oversized clone attempted"); };
    await assert.rejects(browser.signProtectedContentOperation({
      ...input, [field]: arrayBuffer ? backing : new Uint8Array(backing),
    }), /ZK_BROWSER_CONTENT_UNAVAILABLE/);
    assert.equal(sliceCalls, 0, `${field} oversized ${arrayBuffer ? "ArrayBuffer" : "view"} must never be cloned`);
  }
  const digest = new ArrayBuffer(33);
  let digestCloneCalls = 0;
  digest.slice = () => { digestCloneCalls++; throw Error("oversized digest clone attempted"); };
  await assert.rejects(browser.signProtectedContentOperation({
    ...input, operation: "get", ciphertext: null, expectedObjectRevision: 1,
    expectedCiphertextDigest: digest,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/);
  assert.equal(digestCloneCalls, 0);
});

test("browser UMD executes without Node require and refuses a cross-origin signed transfer", async () => {
  const origin = "https://rootark.example";
  const context = vm.createContext({ crypto: crypto.webcrypto, TextEncoder, TextDecoder,
    URL, btoa, atob, Uint8Array, ArrayBuffer, location: { origin },
    RootarkZk1CiphertextDownloadIntegrity: require("../public/client/rootark-zk1-ciphertext-download-integrity"),
  });
  const script = fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-protected-http-client.js"), "utf8");
  vm.runInContext(script, context);
  vm.runInContext(fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-ciphertext-chunk-root.js"), "utf8"), context);
  vm.runInContext(fs.readFileSync(path.join(__dirname,
    "../public/client/rootark-zk1-uncertain-put-reconciliation.js"), "utf8"), context);
  assert.equal(typeof context.RootarkZk1ProtectedHttpClient.signProtectedContentOperation,
    "function", "plain browser build must export a live WebCrypto API without CommonJS");
  assert.equal(typeof context.RootarkZk1ProtectedHttpClient.postProtectedCiphertextBackupRead,
    "function", "plain browser build must expose ciphertext-only backup read");
  assert.equal(typeof context.RootarkZk1UncertainPutReconciliation.reconcileUncertainProtectedPut,
    "function", "uncertain PUT verifier must load in a plain browser without require");
  const pkcs8 = crypto.generateKeyPairSync("ed25519").privateKey
    .export({ format: "der", type: "pkcs8" });
  context.signer = await crypto.webcrypto.subtle.importKey("pkcs8", pkcs8,
    "Ed25519", false, ["sign"]);
  context.metadata = {
    account_id: randomId(), compartment_id: base64(Buffer.from("browser-demo")),
    keyring_id: randomId(),
  };
  context.objectId = randomId();
  context.manifest = crypto.randomBytes(32);
  await vm.runInContext(`(async () => {
    const input = {
      signerKey: signer, scope: { ...metadata },
      deviceId: "device-1", operation: "get", objectId,
      expectedObjectRevision: null, manifestRevision: 1,
      manifestDigest: manifest, epoch: 1, nowSeconds: 1400,
      ciphertext: null,
    };
    const signed = await RootarkZk1ProtectedHttpClient.signProtectedContentOperation(input);
    let calls = 0;
    try {
      await RootarkZk1ProtectedHttpClient.postProtectedCiphertextRead({
        origin: "https://foreign.example/", request: signed,
        fetchImpl: () => { calls++; throw Error("SHOULD_NOT_FETCH"); },
        expectedObjectRevision: 1, expectedRoot: new Uint8Array(32),
        cek: null, metadata: {},
      });
      throw Error("ACCEPTED_CROSS_ORIGIN");
    } catch (error) {
      if (error.message !== "ZK_BROWSER_CONTENT_UNAVAILABLE") throw error;
    }
    if (calls !== 0) throw Error("CROSS_ORIGIN_REQUEST_SENT");
  })()`, context);
});

async function runProtectedHttpFixture(t, { lateClockOnly = false,
  lateOnlineClockOnly = false,
  objectId = lateClockOnly ? "MmtTHFd3cekJnZqf_Q6eMQ" : randomId() } = {}) {
  const dir = createPrivateAuthorityFixture("rootark-browser-protected-http-");
  const state = await fixtures.createInitialState(2);
  const scope = state.scope;
  const scopeWire = Object.fromEntries(Object.entries(scope).map(([key, value]) => [key, base64(value)]));
  const witnessKeys = crypto.generateKeyPairSync("ed25519");
  const witnessKeyId = crypto.randomBytes(16);
  let gateOpen = true;
  let storeNowSeconds = 1400;
  let signedHead = state.headManifest;
  let admissions = 0;
  let emittedBody = "";
  const manifestDigest = () => v2.recoveryManifestDigestV2(signedHead);
  const witnessProvider = {
    async freshHead({ nonce }) {
      const body = {
        type: "rootark-recovery-witness-head/v1", witness_key_id: witnessKeyId,
        ...scope, current_revision: signedHead.revision,
        current_manifest_digest: await manifestDigest(),
        witness_sequence: signedHead.revision, nonce, observed_at: storeNowSeconds,
        status: gateOpen ? "committed" : "pending",
        pending_reservation_id: gateOpen ? null : crypto.randomBytes(16),
      };
      const signature = crypto.sign(null, Buffer.concat([
        HEAD_DOMAIN, Buffer.from(await z.encodeDeterministic(body)),
      ]), witnessKeys.privateKey);
      return z.encodeDeterministic({ ...body, signature });
    },
    async beginIoAdmission({ revision, digest }) {
      if (!gateOpen || revision !== signedHead.revision
        || !Buffer.from(digest).equals(Buffer.from(await manifestDigest()))) {
        throw new Error("NO_ACTIVE_WITNESS_ADMISSION");
      }
      ++admissions;
      return { admissionId: crypto.randomBytes(16), proceed: true };
    },
    async finishIoAdmission() { return { status: "completed" }; },
  };
  const storeFilename = path.join(dir, "content.sqlite");
  const storeConfig = {
    trustedScope: scope, witnessPinned: {
      keyId: witnessKeyId, publicKey: witnessKeys.publicKey,
    }, minimumHead: { revision: 1,
      witnessSequence: 1, digest: await v2.recoveryManifestDigestV2(state.baseManifest) },
    manifestProvider: () => z.encodeDeterministic(signedHead),
    witnessProvider, bootstrapNew: true, admissionRequired: true,
    nowSeconds: () => storeNowSeconds,
  };
  let store = new Zk1ProtectedObjectStore(storeFilename, storeConfig);
  const liveStore = {
    put: (...args) => store.put(...args),
    get: (...args) => store.get(...args),
    runWithAdmission: (...args) => store.runWithAdmission(...args),
  };
  const app = express();
  const authenticate = (req, res, next) => {
    if (req.get("x-fixture-session") !== "owner") return res.sendStatus(401);
    req.user = { username: "owner" }; next();
  };
  registerZk1ProtectedObjectRoutes({ app, store: liveStore, authenticate,
    requirePermission: () => (_req, _res, next) => next(),
    resolveTrustedScope: () => scope });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  const origin = `http://127.0.0.1:${server.address().port}`;
  let allPutRequests = 0;
  const sessionFetch = (url, options) => {
    if (url.endsWith("/zk-1/v1/content/put") && options?.method === "POST") {
      allPutRequests++;
    }
    emittedBody = String(options.body);
    return fetch(url, { ...options, headers: {
      ...options.headers, "x-fixture-session": "owner",
    } });
  };
  const device = signedHead.devices[0];
  const privateKey = state.actors.get(Buffer.from(device.authorization_key_id).toString("hex"));
  const webKey = await crypto.webcrypto.subtle.importKey("pkcs8",
    privateKey.export({ format: "der", type: "pkcs8" }),
    "Ed25519", false, ["sign"]);
  const parameters = { signerKey: webKey, scope: scopeWire,
    deviceId: device.device_id,
    manifestRevision: signedHead.revision, manifestDigest: await manifestDigest(),
    epoch: signedHead.current_epoch, nowSeconds: 1400 };
  const metadata = { ...scopeWire,
    // The fixed fixture uses "cek" as ordinary identifier text, not key material.
    object_id: objectId,
    version_id: randomId(), parent_version_id: null,
    epoch: signedHead.current_epoch, kind: "file" };
  const cek = await file.generateFileCek();
  // This deliberately exceeds an 8 KiB JSON response to catch accidental
  // use of the small CBOR-signature bound for legitimate ciphertext downloads.
  const plaintext = Buffer.concat([Buffer.from("only browser decrypts: segredo local 2026"),
    crypto.randomBytes(80 * 1024)]);
  const encrypted = await file.encryptFile({ cek, metadata,
    name: "hidden-file.txt", mediaType: "text/plain", data: plaintext });
  const signedPut = await browser.signProtectedContentOperation({
    ...parameters, operation: "put", objectId: metadata.object_id,
    expectedObjectRevision: null, ciphertext: encrypted,
  });
  const serverFormat = Object.fromEntries(Object.entries(signedPut.authorization)
    .map(([name, value]) => [name,
      ["account_id", "compartment_id", "keyring_id", "manifest_digest", "nonce",
        "ciphertext_digest"].includes(name) && value !== null
        ? Buffer.from(value, "base64url") : value]));
  assert.equal(crypto.verify(null, await contentAuthorizationMessageV1(serverFormat),
    crypto.createPublicKey(privateKey),
    Buffer.from(signedPut.signatureBase64, "base64url")), true,
  "browser canonical CBOR must exactly match backend RFC8949 message");
  assert.equal((await browser.postProtectedCiphertextPut({
    origin, request: signedPut, fetchImpl: sessionFetch,
  })).revision, 1);
  assert.equal(emittedBody.includes("segredo local"), false);
  assert.equal(emittedBody.includes("hidden-file.txt"), false);
  assert.equal(admissions, 1, "browser route must pass live witness admission");
  await assert.rejects(browser.postProtectedCiphertextPut({
    origin, request: signedPut, fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "identical signed nonce never replays");
  await assert.rejects(browser.postProtectedCiphertextPut({
    origin: "http://example.com/", request: signedPut,
    fetchImpl: () => { throw new Error("unexpected cross-origin network call"); },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "insecure cross-origin HTTP must be rejected without a network call");

  // A signed PUT binds its predecessor revision. A stale or fabricated HTTP
  // success ACK cannot advance (or roll back) the client's revision tracking.
  // Exercise the real authenticated route before modifying only the ACK.
  const ackId = randomId();
  for (const [previousRevision, forgedRevision] of [
    [null, 2], [1, 1], [2, 4], [3, Number.MAX_SAFE_INTEGER], [4, 0],
  ]) {
    const signedAckPut = await browser.signProtectedContentOperation({
      ...parameters, operation: "put", objectId: ackId,
      expectedObjectRevision: previousRevision, ciphertext: crypto.randomBytes(128),
    });
    await assert.rejects(browser.postProtectedCiphertextPut({
      origin, request: signedAckPut, fetchImpl: async (url, options) => {
        const genuine = await sessionFetch(url, options);
        assert.equal(genuine.status, previousRevision === null ? 201 : 200);
        const responseBody = await genuine.json();
        assert.equal(responseBody.revision, (previousRevision ?? 0) + 1);
        responseBody.revision = forgedRevision;
        return new Response(JSON.stringify(responseBody), { status: genuine.status,
          headers: { "content-type": "application/json" } });
      },
    }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
    `a signed PUT with predecessor ${previousRevision} must reject forged revision ${forgedRevision}`);
    assert.equal(store.db.prepare("SELECT revision FROM zk_content_object WHERE id=?")
      .get(ackId).revision, (previousRevision ?? 0) + 1);
  }
  const overflowPut = await browser.signProtectedContentOperation({
    ...parameters, operation: "put", objectId: ackId,
    expectedObjectRevision: Number.MAX_SAFE_INTEGER, ciphertext: crypto.randomBytes(128),
  });
  let overflowNetworkCalls = 0;
  await assert.rejects(browser.postProtectedCiphertextPut({
    origin, request: overflowPut, fetchImpl: () => {
      overflowNetworkCalls++;
      throw new Error("unexpected network request for impossible revision");
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/);
  assert.equal(overflowNetworkCalls, 0,
    "a signed maximum-safe predecessor cannot overflow into an unverifiable HTTP ACK");

  const expected = chunks.createCiphertextRootBuilder(1);
  await expected.append(encrypted);
  const expectedRoot = await expected.finish();
  const historicalDigest = crypto.createHash("sha256").update(encrypted).digest();
  const ownerPublic = await crypto.webcrypto.subtle.importKey("spki",
    crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }),
    "Ed25519", false, ["verify"]);
  const ownerPin = { scope: scopeWire, deviceId: device.device_id,
    signerKeyId: Buffer.from(device.authorization_key_id),
    publicKey: ownerPublic };
  const historyWire = await ownerHistory.signOwnerCheckpoint({
    scope: scopeWire, signerKey: webKey, signerPublicKey: ownerPublic,
    signerKeyId: ownerPin.signerKeyId, deviceId: device.device_id,
    revision: parameters.manifestRevision,
    manifestDigest: parameters.manifestDigest, issuedAt: 1400, previous: null,
  });
  const ownerRootInput = { scope: scopeWire, signerKey: webKey,
    signerKeyId: ownerPin.signerKeyId, deviceId: device.device_id,
    manifestRevision: parameters.manifestRevision,
    manifestDigest: parameters.manifestDigest, manifestEpoch: parameters.epoch,
    objectId: metadata.object_id, objectRevision: 1,
    ciphertextEpoch: metadata.epoch, ciphertextRoot: expectedRoot, issuedAt: 1400 };
  const rootWire = await ownerRoot.signOwnerCiphertextRootCheckpoint(ownerRootInput);
  const rootExpected = { manifestRevision: parameters.manifestRevision,
    manifestDigest: parameters.manifestDigest, manifestEpoch: parameters.epoch,
    objectId: metadata.object_id, objectRevision: 1,
    ciphertextEpoch: metadata.epoch, ciphertextRoot: expectedRoot };
  const proofInput = { checkpoint: rootWire, ownerHistoryCheckpoint: historyWire,
    previousHistoryProof: null, pinnedOwner: ownerPin, expected: rootExpected };
  const rootProof = await ownerRoot.verifyOwnerCiphertextRootCheckpoint(proofInput);
  assert.equal(rootProof.trustedOwnerSignatureVerified, true);
  assert.equal(rootProof.liveDeviceRevocationVerified, false,
    "signed owner root provenance alone does not claim live device revocation proof");
  const foreignOwner = crypto.generateKeyPairSync("ed25519");
  const foreignSigner = await crypto.webcrypto.subtle.importKey("pkcs8",
    foreignOwner.privateKey.export({ format: "der", type: "pkcs8" }),
    "Ed25519", false, ["sign"]);
  await assert.rejects(ownerRoot.verifyOwnerCiphertextRootCheckpoint({
    ...proofInput, checkpoint: await ownerRoot.signOwnerCiphertextRootCheckpoint({
      ...ownerRootInput, signerKey: foreignSigner }),
  }), /ZK_OWNER_CIPHERTEXT_ROOT_UNVERIFIED/,
  "a forged owner root with a valid attacker's Ed25519 signature must fail");
  await assert.rejects(ownerRoot.verifyOwnerCiphertextRootCheckpoint({
    ...proofInput, expected: { ...rootExpected, manifestEpoch: rootExpected.manifestEpoch + 1 },
  }), /ZK_OWNER_CIPHERTEXT_ROOT_UNVERIFIED/,
  "an earlier owner epoch cannot be silently relabeled as the current epoch");
  await assert.rejects(ownerRoot.verifyOwnerCiphertextRootCheckpoint({
    ...proofInput, expected: { ...rootExpected, objectId: randomId() },
  }), /ZK_OWNER_CIPHERTEXT_ROOT_UNVERIFIED/, "a signed root cannot replay across objects");
  let backupWire = "";
  const backupRequest = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
    ciphertext: null,
  });
  const backup = await browser.postProtectedCiphertextBackupRead({
    origin, request: backupRequest, expectedObjectRevision: 1,
    expectedEpoch: metadata.epoch, expectedRoot,
    fetchImpl: (url, options) => {
      backupWire = options.body;
      return sessionFetch(url, options);
    },
  });
  assert.deepEqual(Buffer.from(backup.ciphertextBase64, "base64url"), Buffer.from(encrypted),
    "the actual HTTP backup path must return only the original sealed object");
  assert.equal(Object.isFrozen(backup), true,
    "backup result must be immutable after its integrity check");
  assert.equal(backup.objectId, metadata.object_id);
  assert.equal(backup.revision, 1);
  assert.equal(backup.epoch, metadata.epoch);
  assert.equal(backup.integrityMatchesPinnedRoot, true);
  assert.equal(backup.trustedRootProvenanceVerified, false);
  assert.equal(backup.authorizesRestore, false);
  assert.equal(backup.authorizesRecovery, false);
  assert.equal(backup.durableBackupProven, false);
  assert.equal(JSON.stringify(backup).includes("segredo local"), false);
  assert.equal(JSON.stringify(backup).includes("hidden-file.txt"), false);
  assert.equal(backupWire.includes("segredo local"), false);
  assert.equal(backupWire.includes("hidden-file.txt"), false);
  const backupPayload = JSON.parse(backupWire);
  assert.deepEqual(Object.keys(backupPayload).sort(), ["authorization", "signatureBase64"]);
  assert.deepEqual(Object.keys(backupPayload.authorization).sort(), [
    "account_id", "compartment_id", "keyring_id", "device_id", "operation", "object_id",
    "expected_object_revision", "manifest_revision", "manifest_digest", "epoch", "nonce",
    "issued_at", "expires_at", "ciphertext_digest",
  ].sort());
  assert.equal(backupPayload.authorization.object_id, metadata.object_id);
  if (lateClockOnly) {
    assert.ok(metadata.object_id.includes("cek"),
      "the fixed late-clock ID includes the sequence as ordinary identifier text");
  }
  assert.equal(Object.hasOwn(backupPayload.authorization, "cek"), false);
  const ownerBacked = await browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest, ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, ownerRootProof: rootProof, fetchImpl: sessionFetch,
  });
  assert.equal(ownerBacked.trustedRootProvenanceVerified, true,
    "real signed HTTP ciphertext backup read accepts the verified owner root");
  assert.deepEqual(Buffer.from(ownerBacked.ciphertextBase64, "base64url"), Buffer.from(encrypted));
  assert.equal(ownerBacked.authorizesRecovery, false);
  assert.equal(ownerBacked.durableBackupProven, false);
  const liveBrowserContext = vm.createContext({
    crypto: crypto.webcrypto, TextEncoder, TextDecoder, Uint8Array, ArrayBuffer,
    URL, btoa, atob, AbortController, setTimeout, clearTimeout, location: { origin },
    RootarkZk1CiphertextDownloadIntegrity:
      require("../public/client/rootark-zk1-ciphertext-download-integrity"),
  });
  for (const name of ["rootark-zk1-owner-signed-checkpoint.js",
    "rootark-zk1-owner-ciphertext-root-checkpoint.js",
    "rootark-zk1-protected-http-client.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../public/client", name), "utf8"),
      liveBrowserContext);
  }
  liveBrowserContext.external = { ownerPin, historyWire, rootWire,
    rootExpected, webKey, parameters, objectId: metadata.object_id,
    historicalDigest, root: expectedRoot, readFetch: sessionFetch, origin };
  const umdBackup = await vm.runInContext(`(async () => {
    const trustedOwner = { ...external.ownerPin,
      scope: { ...external.ownerPin.scope } };
    const proof = await RootarkZk1OwnerCiphertextRootCheckpoint
      .verifyOwnerCiphertextRootCheckpoint({
        checkpoint: { ...external.rootWire },
        ownerHistoryCheckpoint: { ...external.historyWire },
        previousHistoryProof: null, pinnedOwner: trustedOwner,
        expected: { ...external.rootExpected },
      });
    const signed = await RootarkZk1ProtectedHttpClient.signProtectedContentOperation({
      ...external.parameters, scope: { ...external.parameters.scope },
      operation: "get", objectId: external.objectId,
      expectedObjectRevision: 1, expectedCiphertextDigest: external.historicalDigest,
      ciphertext: null,
    });
    return RootarkZk1ProtectedHttpClient.postProtectedCiphertextBackupRead({
      origin: external.origin, request: signed, expectedObjectRevision: 1,
      expectedEpoch: external.parameters.epoch,
      expectedRoot: external.root, ownerRootProof: proof, fetchImpl: external.readFetch,
    });
  })()`, liveBrowserContext);
  assert.equal(umdBackup.trustedRootProvenanceVerified, true,
    "plain browser UMD with independent owner checkpoint must work against real signed HTTP route");
  assert.deepEqual(Buffer.from(umdBackup.ciphertextBase64, "base64url"), Buffer.from(encrypted));
  // The workspace's opt-in persisted recovery is exercised against the SAME
  // real authenticated Express/SQLite route, with an independently owner-
  // signed two-chunk checkpoint and actual persisted local chunk rows.
  const persistedMeta = { ...scopeWire, object_id: randomId(),
    version_id: randomId(), parent_version_id: null,
    epoch: parameters.epoch, kind: "file" };
  const heldSecret = portableRecovery.generateRecoverySecret();
  const persistedPlaintext = Buffer.from("only user-held secret opens two persisted encrypted chunks");
  const persistedBundle = await portableRecovery.sealForUserHeldSecret({
    recoverySecret: heldSecret, metadata: persistedMeta,
    name: "persisted.txt", mediaType: "text/plain", data: persistedPlaintext,
  });
  const persistedBytes = Buffer.from(persistedBundle.ciphertextBase64, "base64url");
  const localPieces = [persistedBytes.subarray(0, 37), persistedBytes.subarray(37)];
  const sourceRoot = await chunks.computeCiphertextRoot(localPieces);
  assert.notDeepEqual(Buffer.from(sourceRoot),
    Buffer.from(persistedBundle.ciphertextRoot, "base64url"));
  store.db.exec("CREATE TABLE IF NOT EXISTS bridge_test_chunks (idx INTEGER PRIMARY KEY, data BLOB NOT NULL)");
  const storeChunk = store.db.prepare("INSERT INTO bridge_test_chunks VALUES (?, ?)");
  localPieces.forEach((part, i) => storeChunk.run(i, part));
  const readPersistedChunk = async ({ index }) =>
    store.db.prepare("SELECT data FROM bridge_test_chunks WHERE idx=?").get(index)?.data;
  const pinnedOwnerPublic = await crypto.webcrypto.subtle.importKey("spki",
    crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }),
    "Ed25519", true, ["verify"]);
  const spkiFingerprint = crypto.createHash("sha256")
    .update(crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" })).digest();
  const ownerRawFingerprint = crypto.createHash("sha256")
    .update(crypto.createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32)).digest();
  const storedHead = { revision: parameters.manifestRevision,
    digest: Buffer.from(parameters.manifestDigest), epoch: parameters.epoch };
  const storedInventory = await persistedRecovery.createSignedPersistedPortableChunkInventory({
    bundle: persistedBundle, ownerSigningKey: webKey,
    ownerPublicKey: pinnedOwnerPublic, independentOwnerSpkiSha256: spkiFingerprint,
    ownerHead: storedHead, chunks: localPieces, assertLive: () => undefined,
  });
  const pinnedNativeCheckpoint = await ownerRoot.signOwnerCiphertextRootCheckpoint({
    ...ownerRootInput, objectId: persistedMeta.object_id, ciphertextRoot: sourceRoot,
  });
  const grantFields = ["schema", "account_id", "compartment_id", "keyring_id",
    "device_id", "authorization_key_id", "authorization_public_key",
    "manifest_revision", "manifest_digest", "current_epoch", "enrolled_epoch", "revoked_at_epoch"];
  const storedGrant = {
    schema: "rootark-zk1-browser-owner-device-grant/v1", ...scopeWire,
    device_id: device.device_id,
    authorization_key_id: base64(device.authorization_key_id),
    authorization_public_key: base64(crypto.createPublicKey(privateKey)
      .export({ format: "der", type: "spki" }).subarray(-32)),
    manifest_revision: storedHead.revision, manifest_digest: base64(storedHead.digest),
    current_epoch: storedHead.epoch, enrolled_epoch: storedHead.epoch,
    revoked_at_epoch: null,
  };
  storedGrant.signature = base64(crypto.sign(null, Buffer.concat([
    Buffer.from("Root.ark/zk-1/browser-owner-device-grant/v1\0"),
    Buffer.from(JSON.stringify(Object.fromEntries(grantFields.map((k) => [k, storedGrant[k]]))))]),
  privateKey));
  const putPersisted = await browser.signProtectedContentOperation({
    ...parameters, operation: "put", objectId: persistedMeta.object_id,
    expectedObjectRevision: null, ciphertext: persistedBytes,
  });
  assert.equal((await browser.postProtectedCiphertextPut({
    origin, request: putPersisted, fetchImpl: sessionFetch })).revision, 1);
  const trustedBridgeInput = {
    ownerPublicKey: pinnedOwnerPublic, pinnedOwnerKeyHash: ownerRawFingerprint,
    independentOwnerSpkiSha256: spkiFingerprint, pinnedCurrentHead: storedHead,
    signedDeviceGrant: storedGrant, ownerHistoryCheckpoint: historyWire,
    previousOwnerHistoryProof: null, devicePublicKey: pinnedOwnerPublic,
    devicePrivateKey: webKey, origin, fetchImpl: sessionFetch,
    nowSeconds: 1400, bundle: persistedBundle, signedInventory: storedInventory,
    expectedMetadata: persistedMeta,
    independentlyPinnedCiphertextRoot: Buffer.from(persistedBundle.ciphertextRoot, "base64url"),
    independentlyPinnedSourceChunkRoot: Buffer.from(sourceRoot),
    ownerSignerKeyId: Buffer.from(ownerPin.signerKeyId),
    ownerDeviceId: device.device_id,
    ownerRootCheckpoint: pinnedNativeCheckpoint, recoverySecret: heldSecret,
    readChunk: readPersistedChunk, assertLive: () => undefined,
  };
  if (lateOnlineClockOnly) {
    // The original owner history, grant, portable root and actual protected
    // Express/SQLite GET remain real. Only advance the fixture's platform and
    // server clocks during the real WebCrypto ciphertext digest. This is the
    // online path used by both the portable UI and restoreOnNewDevice.
    const signedPortableRoot = await ownerRoot.signOwnerCiphertextRootCheckpoint({
      ...ownerRootInput, objectId: persistedMeta.object_id,
      ciphertextRoot: Buffer.from(persistedBundle.ciphertextRoot, "base64url"),
    });
    const fieldNames = ["ownerPublicKey", "pinnedOwnerKeyHash",
      "independentOwnerSpkiSha256", "pinnedCurrentHead", "signedDeviceGrant",
      "devicePublicKey", "devicePrivateKey", "ownerHistoryCheckpoint",
      "recoverySecret", "bundle", "expectedMetadata",
      "independentlyPinnedCiphertextRoot", "origin", "fetchImpl", "nowSeconds"];
    let observedAuthorization;
    const recoveryInput = Object.fromEntries(fieldNames.map((name) =>
      [name, trustedBridgeInput[name]]));
    recoveryInput.ownerSignerKeyId = base64(ownerPin.signerKeyId);
    recoveryInput.ownerDeviceId = device.device_id;
    recoveryInput.ownerRootCheckpoint = signedPortableRoot;
    recoveryInput.previousOwnerHistoryProof = null;
    recoveryInput.fetchImpl = (url, options) => {
      if (url.endsWith("/zk-1/v1/content/read")) {
        observedAuthorization = JSON.parse(options.body).authorization;
      }
      return sessionFetch(url, options);
    };
    let advancedDuringDigest = false;
    const observedCrypto = { subtle: {
      digest: async (...args) => {
        const digest = await crypto.webcrypto.subtle.digest(...args);
        if (!advancedDuringDigest && args[0] === "SHA-256"
          && args[1]?.byteLength === persistedBytes.length) {
          advancedDuringDigest = true;
          storeNowSeconds = 1450;
        }
        return digest;
      },
    } };
    const recoveryFile = path.join(__dirname,
      "../public/client/rootark-zk1-browser-recovery-http.js");
    const recoverySource = fs.readFileSync(recoveryFile, "utf8");
    const recoveryLoader = vm.compileFunction(recoverySource,
      ["module", "require", "Date"], { filename: recoveryFile });
    const productionRequire = createRequire(recoveryFile);
    const loadRecoveryWithClock = (platformDate) => {
      const loaded = { exports: {} };
      recoveryLoader(loaded, (specifier) => specifier === "node:crypto"
        ? { webcrypto: observedCrypto } : productionRequire(specifier), platformDate);
      return loaded.exports;
    };
    const onlineRecovery = loadRecoveryWithClock({
      now: () => storeNowSeconds * 1000,
    });
    let opened, rejection;
    try {
      opened = await onlineRecovery.recoverFromOwnerSignedProtectedGet(recoveryInput);
    } catch (error) { rejection = error; }
    try {
      assert.equal(advancedDuringDigest, true, "real ciphertext digest must trigger 50s delay");
      assert.equal(observedAuthorization?.issued_at, 1450,
        "the real protected GET must sign at 1450, not reuse 1400/expiry 1445");
      assert.equal(rejection, undefined,
        "the protected server must admit the newly signed owner-root GET");
      assert.deepEqual(Buffer.from(opened.data), persistedPlaintext);
      assert.equal(opened.ownerSignedHistoricalRootVerified, true);
      assert.equal(opened.authorizesProductionRestore, false);
      // The supplied signing time can already be stale at invocation, even
      // without any new await. Never let it suppress the current platform time.
      observedAuthorization = undefined;
      const staleStart = await onlineRecovery.recoverFromOwnerSignedProtectedGet(recoveryInput);
      try {
        assert.equal(observedAuthorization?.issued_at, 1450);
        assert.deepEqual(Buffer.from(staleStart.data), persistedPlaintext);
      } finally { staleStart.data.fill(0); }
      // Clock rollback or an unsafe timestamp MUST stop before network; the
      // protected server is not a substitute for a local fail-closed clock.
      for (const platformDate of [
        { now: (() => { let calls = 0;
          return () => ++calls === 1 ? 1_450_000 : 1_449_000; })() },
        { now: () => Number.MAX_SAFE_INTEGER + 1 },
      ]) {
        let outbound = 0;
        await assert.rejects(loadRecoveryWithClock(platformDate)
          .recoverFromOwnerSignedProtectedGet({
            ...recoveryInput,
            fetchImpl: () => { outbound++; throw Error("FORBIDDEN_GET"); },
          }), /ZK_BROWSER_RECOVERY_HTTP_DENIED/);
        assert.equal(outbound, 0, "invalid platform clock must fail before protected GET");
      }
    } finally {
      opened?.data?.fill(0);
      heldSecret.fill(0);
    }
    return;
  }
  const bridgedResult = await persistedBrowser.recoverFromPinnedPersistedHttpGet(trustedBridgeInput);
  assert.deepEqual(Buffer.from(bridgedResult.data), persistedPlaintext);
  assert.equal(bridgedResult.protectedHttpReadbackVerified, true);
  assert.equal(bridgedResult.ownerRootSignatureVerified, true);
  assert.equal(bridgedResult.sourceChunkRootVerifiedAgainstIndependentPin, true);
  assert.equal(bridgedResult.independentRemoteDurabilityProven, false);
  assert.equal(bridgedResult.authorizesProductionRestore, false);
  bridgedResult.data.fill(0);
  // The final GET is a fresh authorization decision: local SQLite chunk
  // reads may finish after the first signed GET's 45-second expiration.
  // Keep the real protected HTTP server and owner/floor signatures active.
  if (lateClockOnly) {
    const originalDateNow = Date.now;
    const startedMs = originalDateNow();
    try {
    const recover = process.env.ROOTARK_PERSISTED_BROWSER_RECOVERY_IMPL
      ? require(process.env.ROOTARK_PERSISTED_BROWSER_RECOVERY_IMPL)
      : persistedBrowser;
    Date.now = () => startedMs + (storeNowSeconds - 1400) * 1000;
    let advanced = false;
    const lateReadback = await recover.recoverFromPinnedPersistedHttpGet({
      ...trustedBridgeInput,
      readChunk: async (request) => {
        const chunk = await readPersistedChunk(request);
        if (!advanced) {
          advanced = true;
          storeNowSeconds = 1450;
        }
        return chunk;
      },
    });
    assert.equal(advanced, true);
    assert.deepEqual(Buffer.from(lateReadback.data), persistedPlaintext,
      "a fresh real Ed25519 GET after slow local chunks must authorize recovery");
    lateReadback.data.fill(0);
    } finally {
      Date.now = originalDateNow;
      storeNowSeconds = 1400;
    }
    return;
  }
  let forgedOutbound = 0;
  await assert.rejects(persistedBrowser.recoverFromPinnedPersistedHttpGet({
    ...trustedBridgeInput, independentlyPinnedSourceChunkRoot:
      Buffer.from(persistedBundle.ciphertextRoot, "base64url"),
    fetchImpl: () => { forgedOutbound++; throw new Error("unexpected GET"); },
  }), /ZK_PERSISTED_BROWSER_RECOVERY_DENIED/);
  assert.equal(forgedOutbound, 0, "forged source root must fail before HTTP");
  await assert.rejects(persistedBrowser.recoverFromPinnedPersistedHttpGet({
    ...trustedBridgeInput, independentOwnerSpkiSha256: crypto.randomBytes(32),
    fetchImpl: () => { forgedOutbound++; throw new Error("unexpected GET"); },
  }), /ZK_PERSISTED_BROWSER_RECOVERY_DENIED/);
  assert.equal(forgedOutbound, 0, "server cannot invent owner trust pins");
  let localLive = true;
  await assert.rejects(persistedBrowser.recoverFromPinnedPersistedHttpGet({
    ...trustedBridgeInput,
    readChunk: async ({ index }) => {
      const value = await readPersistedChunk({ index });
      if (index === 1) localLive = false;
      return value;
    },
    assertLive: () => localLive ? undefined : false,
  }), /ZK_PERSISTED_BROWSER_RECOVERY_DENIED/,
  "revocation during persisted SQLite chunk reads must prevent plaintext release");
  // The local assertLive guard cannot learn about external witness revocation:
  // the server's gate must be freshly rechecked AFTER slow persisted reads.
  try {
    await assert.rejects(persistedBrowser.recoverFromPinnedPersistedHttpGet({
      ...trustedBridgeInput,
      readChunk: async ({ index }) => {
        const part = await readPersistedChunk({ index });
        if (index === 1) gateOpen = false;
        return part;
      },
    }), /ZK_PERSISTED_BROWSER_RECOVERY_DENIED/,
    "remote witness revocation after first GET must deny plaintext at final release");
  } finally { gateOpen = true; }
  const deleteNativeChunk = store.db.prepare("DELETE FROM bridge_test_chunks WHERE idx=1");
  deleteNativeChunk.run();
  await assert.rejects(persistedBrowser.recoverFromPinnedPersistedHttpGet(trustedBridgeInput),
    /ZK_PERSISTED_BROWSER_RECOVERY_DENIED/,
    "a real HTTP GET must not let missing local persisted chunks fall back to the full bundle");
  const umdContext = vm.createContext({ crypto: crypto.webcrypto,
    TextEncoder, TextDecoder, Uint8Array, ArrayBuffer, atob, btoa,
    RootarkZk1NormalBrowserContent: require("../public/client/rootark-zk1-normal-browser-content"),
    RootarkZk1NormalBrowserTrustFloor: require("../public/client/rootark-zk1-normal-browser-trust-floor"),
    RootarkZk1OwnerCiphertextRootCheckpoint: ownerRoot,
    RootarkZk1ProtectedHttpClient: browser,
    RootarkZk1PortableFileRecovery: portableRecovery,
    RootarkZk1CiphertextRoot: chunks,
  });
  for (const file of ["rootark-zk1-persisted-portable-chunk-recovery.js",
    "rootark-zk1-persisted-browser-recovery.js"]) {
    vm.runInContext(fs.readFileSync(path.join(__dirname, "../public/client", file), "utf8"),
      umdContext);
  }
  assert.equal(typeof umdContext.RootarkZk1PersistedBrowserRecovery
    .recoverFromPinnedPersistedHttpGet, "function");
  heldSecret.fill(0);
  let ownerProofRejectedBeforeFetch = 0;
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: randomId(),
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest, ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, ownerRootProof: rootProof, fetchImpl: () => {
      ownerProofRejectedBeforeFetch++; throw Error("should not perform forged root HTTP GET");
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "cross-object replay must fail before HTTP");
  assert.equal(ownerProofRejectedBeforeFetch, 0);
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, epoch: parameters.epoch + 1,
      operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest, ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch + 1,
    expectedRoot, ownerRootProof: rootProof, fetchImpl: () => {
      ownerProofRejectedBeforeFetch++; throw Error("should not perform stale epoch HTTP GET");
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "a stale owner epoch must fail before HTTP");
  assert.equal(ownerProofRejectedBeforeFetch, 0);
  let noFetchCount = 0;
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, fetchImpl: () => { noFetchCount++; throw Error("UNEXPECTED"); },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "backup must refuse unpinned latest GET before sending a network request");
  assert.equal(noFetchCount, 0);
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, cek, fetchImpl: () => { noFetchCount++; throw Error("UNEXPECTED"); },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "backup must refuse accidental passage of sensitive CEKs");
  assert.equal(noFetchCount, 0);
  const backupTampered = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
    ciphertext: null,
  });
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: backupTampered, expectedObjectRevision: 1,
    expectedEpoch: metadata.epoch, expectedRoot, fetchImpl: async (url, options) => {
      const res = await sessionFetch(url, options);
      const altered = await res.json();
      altered.revision = 0;
      return new Response(JSON.stringify(altered), { status: 200,
        headers: { "content-type": "application/json" } });
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "a malicious backup response may not roll the archived revision back");
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, fetchImpl: async (url, options) => {
      const res = await sessionFetch(url, options);
      const altered = await res.json();
      altered.ciphertextBase64 = base64(crypto.randomBytes(132));
      return new Response(JSON.stringify(altered), { status: 200,
        headers: { "content-type": "application/json" } });
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "a malicious backup response may not substitute bytes despite a valid signed GET");
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch + 1,
    expectedRoot, fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "a backup cannot relabel an archived version as a different epoch");
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot: crypto.randomBytes(32), fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "a backup with an independently mismatched root is unusable");
  const signedGet = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: null, ciphertext: null,
  });
  const opened = await browser.postProtectedCiphertextRead({
    origin, request: signedGet, fetchImpl: sessionFetch,
    expectedObjectRevision: 1, expectedRoot, cek, metadata,
  });
  assert.equal(opened.name, "hidden-file.txt");
  assert.deepEqual(Buffer.from(opened.data), plaintext);
  opened.data.fill(0);
  assert.equal(opened.authorizesRelease, false,
    "browser verifier cannot override independently required server admission");
  const corruptResponse = async (url, options) => {
    const received = await sessionFetch(url, options);
    const decoded = await received.json();
    decoded.ciphertextBase64 = base64(crypto.randomBytes(150));
    return new Response(JSON.stringify(decoded), { status: 200,
      headers: { "content-type": "application/json" } });
  };
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: corruptResponse, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "even authenticated HTTP's ciphertext must match the independently pinned root");
  const rollbackResponse = async (url, options) => {
    const received = await sessionFetch(url, options);
    const decoded = await received.json();
    decoded.revision = 0;
    return new Response(JSON.stringify(decoded), { status: 200,
      headers: { "content-type": "application/json" } });
  };
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: rollbackResponse, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "response revision rollback is rejected before ciphertext decryption");
  const mutating = { ...parameters, scope: { ...scopeWire },
    operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: null, ciphertext: null,
    manifestDigest: Buffer.from(parameters.manifestDigest) };
  const duringSign = browser.signProtectedContentOperation(mutating);
  mutating.objectId = randomId();
  mutating.scope.account_id = randomId();
  mutating.manifestDigest.fill(0);
  const snapshotted = await duringSign;
  assert.equal(snapshotted.authorization.object_id, metadata.object_id);
  assert.equal(snapshotted.authorization.account_id, scopeWire.account_id);
  assert.equal(snapshotted.authorization.manifest_digest, base64(parameters.manifestDigest));
  assert.equal((await browser.postProtectedCiphertextRead({
    origin, request: snapshotted, fetchImpl: sessionFetch,
    expectedObjectRevision: 1, expectedRoot, cek, metadata,
  })).name, "hidden-file.txt", "form mutation during WebCrypto may not retarget a signed GET");
  const wrongRoot = crypto.randomBytes(32);
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot: wrongRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "wrong independently supplied root denies before decrypt");

  const secondMetadata = { ...metadata, version_id: randomId(),
    parent_version_id: metadata.version_id };
  const secondCek = await file.generateFileCek();
  const secondPlaintext = crypto.randomBytes(340);
  const secondCiphertext = await file.encryptFile({
    cek: secondCek, metadata: secondMetadata, name: "updated-hidden-file.txt",
    mediaType: "text/plain", data: secondPlaintext,
  });
  assert.equal((await browser.postProtectedCiphertextPut({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "put", objectId: metadata.object_id,
      expectedObjectRevision: 1, ciphertext: secondCiphertext,
    }), fetchImpl: sessionFetch,
  })).revision, 2);
  const historicalGet = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, expectedCiphertextDigest:
      crypto.createHash("sha256").update(encrypted).digest(), ciphertext: null,
  });
  const historicalServerFormat = Object.fromEntries(Object.entries(historicalGet.authorization)
    .map(([name, value]) => [name,
      ["account_id", "compartment_id", "keyring_id", "manifest_digest", "nonce",
        "ciphertext_digest"].includes(name) && value !== null
        ? Buffer.from(value, "base64url") : value]));
  assert.equal(crypto.verify(null, await contentAuthorizationMessageV1(historicalServerFormat),
    crypto.createPublicKey(privateKey),
    Buffer.from(historicalGet.signatureBase64, "base64url")), true,
  "new signed historical GET must use the existing canonical CBOR domain with revision and digest");
  const oldOpened = await browser.postProtectedCiphertextRead({
    origin, request: historicalGet, fetchImpl: async (url, options) => {
      const response = await sessionFetch(url, options);
      assert.equal(response.status, 200, "historical signed HTTP GET must pass backend admission");
      const actual = await response.clone().json();
      assert.equal(actual.id, metadata.object_id);
      assert.equal(actual.revision, 1);
      assert.equal(actual.epoch, metadata.epoch);
      assert.equal(crypto.createHash("sha256").update(Buffer.from(actual.ciphertextBase64, "base64url"))
        .digest("base64url"), historicalGet.authorization.ciphertext_digest,
      "historical HTTP ciphertext SHA must match the signed expected digest");
      const assertBuilder = chunks.createCiphertextRootBuilder(1);
      await assertBuilder.append(Buffer.from(actual.ciphertextBase64, "base64url"));
      assert.deepEqual(Buffer.from(await assertBuilder.finish()), Buffer.from(expectedRoot),
        "historical HTTP ciphertext root must equal independently held root");
      return response;
    },
    expectedObjectRevision: 1, expectedRoot, cek, metadata,
  });
  assert.deepEqual(Buffer.from(oldOpened.data), plaintext,
    "immutable version 1 remains available after signed overwrite with version 2");
  oldOpened.data.fill(0);
  const archived = await browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, fetchImpl: sessionFetch,
  });
  assert.deepEqual(Buffer.from(archived.ciphertextBase64, "base64url"), Buffer.from(encrypted),
    "historical backup must preserve version 1 despite latest being version 2");
  const simultaneous = await Promise.all(Array.from({ length: 6 }, async () => {
    const signed = await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest:
        crypto.createHash("sha256").update(encrypted).digest(), ciphertext: null,
    });
    return browser.postProtectedCiphertextRead({
      origin, request: signed, fetchImpl: sessionFetch,
      expectedObjectRevision: 1, expectedRoot, cek, metadata,
    });
  }));
  for (const openedCopy of simultaneous) {
    assert.deepEqual(Buffer.from(openedCopy.data), plaintext,
      "parallel authenticated HTTP readers cannot substitute the current ciphertext");
    openedCopy.data.fill(0);
  }
  const secondBuilder = chunks.createCiphertextRootBuilder(1);
  await secondBuilder.append(secondCiphertext);
  const secondRoot = await secondBuilder.finish();
  const newer = await browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 2, expectedCiphertextDigest:
        crypto.createHash("sha256").update(secondCiphertext).digest(), ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 2,
    expectedRoot: secondRoot, cek: secondCek, metadata: secondMetadata,
  });
  assert.deepEqual(Buffer.from(newer.data), secondPlaintext);
  newer.data.fill(0);
  const thirdMetadata = { ...metadata, version_id: randomId(),
    parent_version_id: secondMetadata.version_id };
  const thirdCek = await file.generateFileCek();
  const thirdPlaintext = crypto.randomBytes(570);
  const thirdCiphertext = await file.encryptFile({
    cek: thirdCek, metadata: thirdMetadata, name: "uncertain-file.txt",
    mediaType: "application/octet-stream", data: thirdPlaintext,
  });
  const thirdRootBuilder = chunks.createCiphertextRootBuilder(1);
  await thirdRootBuilder.append(thirdCiphertext);
  const thirdRoot = await thirdRootBuilder.finish();
  const thirdPlaintextSha = crypto.createHash("sha256").update(thirdPlaintext).digest();
  const uncertainPut = await browser.signProtectedContentOperation({
    ...parameters, operation: "put", objectId: metadata.object_id,
    expectedObjectRevision: 2, ciphertext: thirdCiphertext,
  });
  let sentPut = 0;
  await assert.rejects(browser.postProtectedCiphertextPut({
    origin, request: uncertainPut, fetchImpl: async (url, options) => {
      const response = await sessionFetch(url, options);
      sentPut++;
      assert.equal(response.status, 200);
      throw new Error("connection lost after server committed, before client read ACK");
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/);
  assert.equal(sentPut, 1);
  assert.equal(store.db.prepare("SELECT revision FROM zk_content_object WHERE id=?")
    .get(metadata.object_id).revision, 3);
  const putCountBeforeReconciliation = allPutRequests;
  const snapshot = Buffer.from(thirdCiphertext);
  const inputs = {
    origin, fetchImpl: sessionFetch, signer: { ...parameters },
    objectId: metadata.object_id, previousRevision: 2,
    ciphertext: Buffer.from(thirdCiphertext), expectedRoot: Buffer.from(thirdRoot),
    expectedPlaintextSha256: Buffer.from(thirdPlaintextSha),
    cek: thirdCek, metadata: { ...thirdMetadata },
  };
  for (const [field, size] of [
    ["ciphertext", 4 * 1024 * 1024 + 1],
    ["expectedRoot", 33],
    ["expectedPlaintextSha256", 33],
  ]) {
    const oversized = new Uint8Array(size);
    const buffer = oversized.buffer;
    const originalSlice = buffer.slice.bind(buffer);
    let cloneCalls = 0;
    buffer.slice = (...arguments_) => {
      cloneCalls++;
      return originalSlice(...arguments_);
    };
    await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
      ...inputs, [field]: oversized,
    }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/);
    assert.equal(cloneCalls, 0,
      field + " must be rejected by byteLength BEFORE cloning or allocating an oversized buffer");
  }
  const oversizedArrayBuffer = new ArrayBuffer(33);
  const savedSlice = oversizedArrayBuffer.slice.bind(oversizedArrayBuffer);
  let arrayBufferCloneCalls = 0;
  oversizedArrayBuffer.slice = (...args) => {
    arrayBufferCloneCalls++;
    return savedSlice(...args);
  };
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, expectedRoot: oversizedArrayBuffer,
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/);
  assert.equal(arrayBufferCloneCalls, 0,
    "raw ArrayBuffer inputs must also reject before allocation");
  const uncertain = await reconciliation.reconcileUncertainProtectedPut(inputs);
  assert.equal(uncertain.objectId, metadata.object_id);
  assert.equal(uncertain.revision, 3);
  assert.equal(uncertain.clientReadbackVerified, true);
  assert.equal(uncertain.authorizesCutover, false);
  assert.equal(uncertain.independentDurableCommitProven, false);
  assert.equal(sentPut, 1, "reconciliation must never resend uncertain PUT");
  assert.equal(allPutRequests, putCountBeforeReconciliation,
    "all actual authenticated PUT HTTP calls are counted, not just the lost-ACK wrapper");
  assert.deepEqual(Buffer.from(thirdCiphertext), snapshot, "helper never destroys caller ciphertext");
  const mutableInputs = {
    ...inputs, signer: { ...inputs.signer, scope: { ...scopeWire },
      manifestDigest: Buffer.from(parameters.manifestDigest) },
    metadata: { ...thirdMetadata }, ciphertext: Buffer.from(thirdCiphertext),
    expectedRoot: Buffer.from(thirdRoot),
    expectedPlaintextSha256: Buffer.from(thirdPlaintextSha),
  };
  const whileSigning = reconciliation.reconcileUncertainProtectedPut(mutableInputs);
  mutableInputs.objectId = randomId();
  mutableInputs.metadata.object_id = randomId();
  mutableInputs.metadata.version_id = randomId();
  mutableInputs.signer.scope.keyring_id = randomId();
  mutableInputs.signer.manifestDigest.fill(0);
  mutableInputs.ciphertext.fill(0);
  mutableInputs.expectedRoot.fill(0);
  mutableInputs.expectedPlaintextSha256.fill(0);
  assert.equal((await whileSigning).clientReadbackVerified, true,
    "all signed identity, content, root and digest inputs must be snapshotted before first await");
  assert.equal(sentPut, 1, "a successful reconciliation never writes another PUT");
  assert.equal(allPutRequests, putCountBeforeReconciliation,
    "parallel or delayed reconciliation GET must not issue any HTTP PUT");
  // Reopen the durable backend while retaining the SAME Express route and
  // authenticated network boundary. A lost ACK cannot be treated as failure
  // to persist, and an old PUT nonce cannot become valid after restart.
  store.close();
  store = new Zk1ProtectedObjectStore(storeFilename, {
    ...storeConfig, bootstrapNew: false,
  });
  assert.equal(store.db.prepare("SELECT revision FROM zk_content_object WHERE id=?")
    .get(metadata.object_id).revision, 3);
  assert.equal((await reconciliation.reconcileUncertainProtectedPut(inputs))
    .clientReadbackVerified, true,
  "reconciliation must survive physical SQLite close/open with no synthetic rewrite");
  await assert.rejects(browser.postProtectedCiphertextPut({
    origin, request: uncertainPut, fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "lost-ACK PUT nonce remains tombstoned after physical SQLite restart");
  assert.equal(allPutRequests, putCountBeforeReconciliation + 1,
    "only the explicit adversarial replay attempt increments PUT calls");
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, previousRevision: 3,
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/,
  "unsigned future version is not fabricated after lost ACK");
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, expectedPlaintextSha256: crypto.randomBytes(32),
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/,
  "a ciphertext correct under AEAD with incorrect user plaintext digest still denies");
  let tamperedFetchCalls = 0;
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, expectedRoot: crypto.randomBytes(32),
    fetchImpl: async () => { tamperedFetchCalls++; throw Error("unexpected network"); },
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/);
  assert.equal(tamperedFetchCalls, 0, "local root mismatch must reject before GET");
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, fetchImpl: async (url, options) => {
      const response = await sessionFetch(url, options);
      const forged = await response.json();
      forged.ciphertextBase64 = base64(crypto.randomBytes(190));
      return new Response(JSON.stringify(forged), { status: 200,
        headers: { "content-type": "application/json" } });
    },
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/,
  "a compromised protected HTTP readback cannot turn a lost ACK into false verification");
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: historicalGet, fetchImpl: sessionFetch,
    expectedObjectRevision: 1, expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "signed historical GET nonce cannot replay");
  const wrongHistoricalDigest = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, expectedCiphertextDigest:
      crypto.createHash("sha256").update(secondCiphertext).digest(),
    ciphertext: null,
  });
  const deniedHistoricResponse = await sessionFetch(origin + "/zk-1/v1/content/read", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify(wrongHistoricalDigest),
  });
  assert.equal(deniedHistoricResponse.status, 409,
    "signed mismatched ciphertext digest must be rejected by SQLite before network egress");
  const historicWrongRevision = await browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 3, expectedCiphertextDigest:
      crypto.createHash("sha256").update(encrypted).digest(), ciphertext: null,
  });
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: historicWrongRevision, fetchImpl: sessionFetch,
    expectedObjectRevision: 3, expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "no history fallback may serve the latest revision when signed revision is missing");
  const mutableHistoricalDigest = crypto.createHash("sha256").update(encrypted).digest();
  const signedPending = browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, expectedCiphertextDigest: mutableHistoricalDigest,
    ciphertext: null,
  });
  mutableHistoricalDigest.fill(0);
  const immutableSignedGet = await signedPending;
  assert.equal(immutableSignedGet.authorization.ciphertext_digest,
    crypto.createHash("sha256").update(encrypted).digest("base64url"),
  "historiographically signed digest is a snapshot, not mutable caller memory");
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: immutableSignedGet, fetchImpl: sessionFetch,
    expectedObjectRevision: 2, expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "the read API must reject a different revision before sending signed HTTP operation");
  assert.equal((await browser.postProtectedCiphertextRead({
    origin, request: immutableSignedGet, fetchImpl: sessionFetch,
    expectedObjectRevision: 1, expectedRoot, cek, metadata,
  })).name, "hidden-file.txt");
  await assert.rejects(browser.signProtectedContentOperation({
    ...parameters, operation: "get", objectId: metadata.object_id,
    expectedObjectRevision: 1, ciphertext: null,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "historical GET requires a matching signed digest");

  const forgedKey = crypto.generateKeyPairSync("ed25519");
  const forged = await crypto.webcrypto.subtle.importKey("pkcs8",
    forgedKey.privateKey.export({ format: "der", type: "pkcs8" }),
    "Ed25519", false, ["sign"]);
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, signerKey: forged, operation: "get",
      objectId: metadata.object_id, expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "valid Ed25519 on untrusted device key denies");
  gateOpen = false;
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "pending witness must forbid sealed backup egress");
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest:
        crypto.createHash("sha256").update(encrypted).digest(), ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "a pending witness forbids historical ciphertext GET even with valid signer and digest");
  gateOpen = true;
  await fixtures.appendDeviceRevocation(state, device.device_id);
  signedHead = state.headManifest;
  const freshManifestDigest = await manifestDigest();
  let revokedEpochFetches = 0;
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, manifestRevision: signedHead.revision,
      manifestDigest: freshManifestDigest, epoch: signedHead.current_epoch,
      operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, ownerRootProof: rootProof, fetchImpl: () => {
      revokedEpochFetches++; throw Error("stale revoked-owner checkpoint reached HTTP");
    },
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "after signed keyring revocation, the old owner-root provenance cannot bind a newer manifest head");
  assert.equal(revokedEpochFetches, 0, "revoked owner-root epoch is refused locally");
  await assert.rejects(browser.postProtectedCiphertextBackupRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, manifestRevision: signedHead.revision,
      manifestDigest: await manifestDigest(), epoch: signedHead.current_epoch,
      operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest: historicalDigest,
      ciphertext: null,
    }), expectedObjectRevision: 1, expectedEpoch: metadata.epoch,
    expectedRoot, fetchImpl: sessionFetch,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "device revocation must forbid ciphertext backup of its retained versions");
  await assert.rejects(reconciliation.reconcileUncertainProtectedPut({
    ...inputs, signer: { ...parameters, manifestRevision: signedHead.revision,
      manifestDigest: await manifestDigest(), epoch: signedHead.current_epoch },
  }), /ZK_UNCERTAIN_PUT_NOT_RECONCILED/,
  "revoked signer cannot reconcile old ciphertext merely because bytes remain in SQLite");
  const otherDevice = signedHead.devices.find((item) =>
    item.device_id !== device.device_id && item.revoked_at_epoch === null);
  assert.ok(otherDevice, "new signed manifest retains a separately trusted active device");
  const otherPrivate = state.actors.get(Buffer.from(otherDevice.authorization_key_id).toString("hex"));
  const otherWebKey = await crypto.webcrypto.subtle.importKey("pkcs8",
    otherPrivate.export({ format: "der", type: "pkcs8" }),
    "Ed25519", false, ["sign"]);
  const currentEpochParameters = {
    ...parameters, signerKey: otherWebKey, deviceId: otherDevice.device_id,
    manifestRevision: signedHead.revision,
    manifestDigest: await manifestDigest(), epoch: signedHead.current_epoch,
  };
  const olderEpochRead = await browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...currentEpochParameters, operation: "get",
      objectId: metadata.object_id, expectedObjectRevision: 1,
      expectedCiphertextDigest: crypto.createHash("sha256").update(encrypted).digest(),
      ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  });
  assert.deepEqual(Buffer.from(olderEpochRead.data), plaintext,
    "newly active current-epoch signer can access retained old-epoch ciphertext with its separately held old CEK");
  olderEpochRead.data.fill(0);
  assert.notEqual(signedHead.current_epoch, metadata.epoch,
    "test must prove real keyring epoch transition, not a same-epoch fixture");
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, manifestRevision: signedHead.revision,
      manifestDigest: await manifestDigest(), epoch: signedHead.current_epoch,
      operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: 1, expectedCiphertextDigest:
        crypto.createHash("sha256").update(encrypted).digest(), ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "signed revoked device cannot open archived old ciphertext under current live head");
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, manifestRevision: signedHead.revision,
      manifestDigest: await manifestDigest(), epoch: signedHead.current_epoch,
      operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/,
  "an actual signed manifest revocation invalidates the formerly active device even with its key");
  gateOpen = false;
  await assert.rejects(browser.postProtectedCiphertextRead({
    origin, request: await browser.signProtectedContentOperation({
      ...parameters, operation: "get", objectId: metadata.object_id,
      expectedObjectRevision: null, ciphertext: null,
    }), fetchImpl: sessionFetch, expectedObjectRevision: 1,
    expectedRoot, cek, metadata,
  }), /ZK_BROWSER_CONTENT_UNAVAILABLE/, "pending witness never releases ciphertext");
  assert.ok(admissions >= 3);
}

test("browser WebCrypto Ed25519 canonical-CBOR signed encrypted HTTP PUT/GET obey server admission and verified ciphertext root",
  async (t) => runProtectedHttpFixture(t, { objectId: "MmtTHFd3cekJnZqf_Q6eMQ" }));
test("persisted encrypted recovery re-signs final GET after 50 seconds of local chunk reads",
  async (t) => runProtectedHttpFixture(t, { lateClockOnly: true }));
test("owner-signed online recovery refreshes GET clock after 50 seconds of real hashing",
  async (t) => runProtectedHttpFixture(t, { lateOnlineClockOnly: true }));
