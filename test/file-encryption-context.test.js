"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const { buildFileEncryptionAad, decryptBuffer, encryptBuffer } = require("../src/services/fileEncryption");

test("new file encryption binds ciphertext to its folder, name, and owner", () => {
  const plaintext = Buffer.from("encrypted test fixture");
  const key = Buffer.alloc(32, 0x41);
  const context = { folderId: "folder-a", fileName: "report.txt", uploadedBy: "alice" };
  const sealed = encryptBuffer(plaintext, key, buildFileEncryptionAad(context));

  assert.deepEqual(decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad(context)), plaintext);
  assert.throws(() => decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad({ ...context, fileName: "other.txt" })));
  assert.throws(() => decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag,
    buildFileEncryptionAad({ ...context, uploadedBy: "bob" })));
});

test("legacy ciphertext remains decryptable without additional data", () => {
  const plaintext = Buffer.from("legacy fixture");
  const key = Buffer.alloc(32, 0x42);
  const sealed = encryptBuffer(plaintext, key);
  assert.deepEqual(decryptBuffer(sealed.encrypted, key, sealed.iv, sealed.authTag), plaintext);
});
