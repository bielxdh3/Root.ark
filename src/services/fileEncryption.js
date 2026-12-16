"use strict";

const crypto = require("node:crypto");

function buildFileEncryptionAad(metadata) {
  const owner = metadata?.accessControl?.owner || metadata?.uploadedBy;
  if (typeof metadata?.folderId !== "string" || !metadata.folderId
    || typeof metadata?.fileName !== "string" || !metadata.fileName
    || typeof owner !== "string" || !owner) {
    throw new Error("Invalid encrypted file context");
  }
  return Buffer.from(JSON.stringify([
    "Root.ark/file-encryption",
    2,
    metadata.folderId,
    metadata.fileName,
    owner,
  ]), "utf8");
}

function encryptBuffer(buffer, key, aad = undefined) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  if (aad !== undefined) cipher.setAAD(Buffer.from(aad));
  const encrypted = Buffer.concat([cipher.update(buffer), cipher.final()]);
  return { encrypted, iv, authTag: cipher.getAuthTag() };
}

function decryptBuffer(buffer, key, iv, authTag, aad = undefined) {
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(iv, "hex"));
  if (aad !== undefined) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(authTag, "hex"));
  return Buffer.concat([decipher.update(buffer), decipher.final()]);
}

module.exports = { buildFileEncryptionAad, decryptBuffer, encryptBuffer };
