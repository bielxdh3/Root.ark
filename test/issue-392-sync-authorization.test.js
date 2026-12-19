"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const Module = require("node:module");
const test = require("node:test");
const protocol = require("../sync-client/rootark-sync-protocol");
const zk = require("../src/crypto/rootark-zk-1");
const { createAuthorizationProof, verifyAuthorizationProof, verifyHistoricalAuthorizationProof } =
  require("../sync-client/rootark-sync-authorization");

function authorizationFixture() {
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" })
    .toString("base64url");
  const operation = protocol.createOperation({
    operation: "create", objectId: "issue-392-expiry-object",
    fileId: "issue-392-expiry-file", versionId: "issue-392-expiry-version",
    operationId: "issue-392-expiry-operation", deviceId: "issue-392-device",
    compartmentId: "private", keyEpoch: "epoch-1",
    revision: { counter: 1, deviceId: "issue-392-device" },
    metadata: { path: "fixture.txt" }, plaintext: Buffer.from("synthetic bytes"),
    fileKey: crypto.randomBytes(32),
  });
  return { signer, publicKey, operation, policy: {
    username: "fixture-user",
    trustedDevicePublicKeys: { "issue-392-device": publicKey },
    revokedDeviceIds: [],
  } };
}

async function createAuthorizationProofWithClock(operation, options, now) {
  const authorizationPath = require.resolve("../sync-client/rootark-sync-authorization");
  const nativePath = require.resolve("../src/crypto/rootark-zk10-native-intrinsics-v1");
  const native = require(nativePath);
  const cachedAuthorizationModule = require.cache[authorizationPath];
  const originalLoad = Module._load;
  delete require.cache[authorizationPath];
  Module._load = function (request, parent, isMain) {
    if (request === "../src/crypto/rootark-zk10-native-intrinsics-v1"
      && parent?.filename === authorizationPath) {
      return { ...native, dateNow: () => now };
    }
    return originalLoad.call(this, request, parent, isMain);
  };
  try {
    return await require(authorizationPath).createAuthorizationProof(operation, options);
  } finally {
    Module._load = originalLoad;
    delete require.cache[authorizationPath];
    require.cache[authorizationPath] = cachedAuthorizationModule;
  }
}

test("issue 392 keeps new sync authorizations within a short lifetime", async () => {
  const { signer, publicKey, operation } = authorizationFixture();
  await assert.rejects(createAuthorizationProof(operation, {
    username: "fixture-user", publicKey, privateKey: signer.privateKey,
    expiresAt: Date.now() + 10 * 60 * 1000,
  }), (error) => error?.code === "authorization_expiry_too_long");
});

test("issue 392 default sync authorization tolerates a client clock ahead of the server", async () => {
  const { signer, publicKey, operation, policy } = authorizationFixture();
  const proof = await createAuthorizationProofWithClock(operation, {
    username: "fixture-user", publicKey, privateKey: signer.privateKey,
  }, Date.now() + 60_000);
  await assert.doesNotReject(verifyAuthorizationProof(proof, operation, policy));
});

test("issue 392 verifier rejects a valid signature with an overlong lifetime", async () => {
  const { signer, publicKey, operation, policy } = authorizationFixture();
  const proof = await createAuthorizationProof(operation, {
    username: "fixture-user", publicKey, privateKey: signer.privateKey,
    expiresAt: Date.now() + 60_000,
  });
  proof.expiresAt = Date.now() + 10 * 60 * 1000;
  const { signature: _signature, ...unsigned } = proof;
  const encoded = await zk.encodeDeterministic(unsigned);
  const signedBytes = Buffer.concat([
    Buffer.from(zk.ASCII.AUTHORIZATION, "ascii"), Buffer.from([0]), Buffer.from(encoded),
  ]);
  proof.signature = crypto.sign(null, signedBytes, signer.privateKey).toString("base64url");

  await assert.rejects(verifyAuthorizationProof(proof, operation, policy),
    (error) => error?.code === "authorization_expiry_too_long");
  await assert.doesNotReject(verifyHistoricalAuthorizationProof(proof, operation, policy));
});
