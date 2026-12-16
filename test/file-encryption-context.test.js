"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { buildFileEncryptionAad, decryptBuffer, encryptBuffer } = require("../src/services/fileEncryption");

test("new file encryption binds ciphertext to its stable file identity and owner", () => {
  const plaintext = Buffer.from("encrypted test fixture");
  const key = Buffer.alloc(32, 0x41);
  const context = { fileEncryptionContextId: "AAECAwQFBgcICQoLDA0ODw", uploadedBy: "alice" };
  const sealed = encryptBuffer(plaintext, key, buildFileEncryptionAad(context));

  assert.deepEqual(decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad(context)), plaintext);
  assert.throws(() => decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad({ ...context, fileEncryptionContextId: "AQECAwQFBgcICQoLDA0ODw" })));
  assert.throws(() => decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad({ ...context, uploadedBy: "bob" })));
});

test("file encryption context remains stable across file rename and move metadata changes", () => {
  const key = Buffer.alloc(32, 0x43);
  const context = { fileEncryptionContextId: "AAECAwQFBgcICQoLDA0ODw", uploadedBy: "alice" };
  const moved = { ...context, folderId: "folder-b", fileName: "renamed.txt" };
  const aad = buildFileEncryptionAad(context);
  assert.deepEqual(buildFileEncryptionAad(moved), aad);
  const sealed = encryptBuffer(Buffer.from("move-safe fixture"), key, aad);
  assert.equal(decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad(moved)).toString(), "move-safe fixture");
});

test("legacy ciphertext remains decryptable without additional data", () => {
  const plaintext = Buffer.from("legacy fixture");
  const key = Buffer.alloc(32, 0x42);
  const sealed = encryptBuffer(plaintext, key);
  assert.deepEqual(decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag), plaintext);
});
