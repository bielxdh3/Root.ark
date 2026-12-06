"use strict";

const crypto = require("node:crypto");

const CAPABILITY_TOKEN_PATTERN = /^C[a-f0-9]{47}$/;
const CAPABILITY_STORAGE_KEY_PATTERN = /^C[a-f0-9]{64}$/;
const LEGACY_TOKEN_PATTERN = /^[a-f0-9]{48}$/i;
const STORAGE_DOMAIN = "rootark:share-capability:v1\0";

function capabilityStorageKey(token) {
  if (CAPABILITY_STORAGE_KEY_PATTERN.test(token || "")) return token;
  if (!CAPABILITY_TOKEN_PATTERN.test(token || "")) return null;
  return `C${crypto.createHash("sha256").update(STORAGE_DOMAIN).update(token).digest("hex")}`;
}

function publicLinkStorageKey(token) {
  if (CAPABILITY_STORAGE_KEY_PATTERN.test(token || "")) return token;
  if (CAPABILITY_TOKEN_PATTERN.test(token || "")) return capabilityStorageKey(token);
  if (LEGACY_TOKEN_PATTERN.test(token || "")) return token;
  return null;
}

function isStoredCapabilityToken(token) {
  return CAPABILITY_TOKEN_PATTERN.test(token || "") || CAPABILITY_STORAGE_KEY_PATTERN.test(token || "");
}

module.exports = {
  CAPABILITY_STORAGE_KEY_PATTERN,
  CAPABILITY_TOKEN_PATTERN,
  capabilityStorageKey,
  isStoredCapabilityToken,
  publicLinkStorageKey,
};
