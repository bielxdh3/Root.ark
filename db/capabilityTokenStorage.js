"use strict";

const crypto = require("node:crypto");

const CAPABILITY_TOKEN_PATTERN = /^C[a-f0-9]{47}$/;
const CAPABILITY_STORAGE_KEY_PATTERN = /^C[a-f0-9]{64}$/;
const LEGACY_TOKEN_PATTERN = /^[a-f0-9]{48}$/i;
const LEGACY_STORAGE_KEY_PATTERN = /^L[a-f0-9]{64}$/;
const STORAGE_DOMAIN = "rootark:share-capability:v1\0";
const LEGACY_STORAGE_DOMAIN = "rootark:legacy-public-share:v1\0";

function capabilityStorageKey(token) {
  if (CAPABILITY_STORAGE_KEY_PATTERN.test(token || "")) return token;
  if (!CAPABILITY_TOKEN_PATTERN.test(token || "")) return null;
  return `C${crypto.createHash("sha256").update(STORAGE_DOMAIN).update(token).digest("hex")}`;
}

function legacyPublicLinkStorageKey(token) {
  if (LEGACY_STORAGE_KEY_PATTERN.test(token || "")) return token;
  if (!LEGACY_TOKEN_PATTERN.test(token || "") || CAPABILITY_TOKEN_PATTERN.test(token || "")) return null;
  return `L${crypto.createHash("sha256").update(LEGACY_STORAGE_DOMAIN).update(token).digest("hex")}`;
}

function publicLinkStorageKey(token) {
  if (CAPABILITY_STORAGE_KEY_PATTERN.test(token || "")) return token;
  if (CAPABILITY_TOKEN_PATTERN.test(token || "")) return capabilityStorageKey(token);
  return legacyPublicLinkStorageKey(token);
}

function publicLinkEntryStorageKey(token) {
  return legacyPublicLinkStorageKey(token) || token;
}

function migratePublicLinkEntries(entries) {
  if (!entries || typeof entries !== "object" || Array.isArray(entries)) return { entries, migrated: false };
  const migratedEntries = { ...entries };
  let migrated = false;

  for (const [token, link] of Object.entries(entries)) {
    const storageKey = legacyPublicLinkStorageKey(token);
    if (!storageKey || storageKey === token) continue;
    if (Object.hasOwn(migratedEntries, storageKey)) {
      throw new Error("Public link token storage migration conflict");
    }
    const migratedLink = link && typeof link === "object" && !Array.isArray(link)
      ? { ...link, managementId: crypto.createHash("sha256").update(token, "utf8").digest("hex") }
      : link;
    migratedEntries[storageKey] = migratedLink;
    delete migratedEntries[token];
    migrated = true;
  }

  return { entries: migratedEntries, migrated };
}

function isStoredCapabilityToken(token) {
  return CAPABILITY_TOKEN_PATTERN.test(token || "") || CAPABILITY_STORAGE_KEY_PATTERN.test(token || "");
}

module.exports = {
  CAPABILITY_STORAGE_KEY_PATTERN,
  CAPABILITY_TOKEN_PATTERN,
  LEGACY_STORAGE_KEY_PATTERN,
  LEGACY_TOKEN_PATTERN,
  capabilityStorageKey,
  isStoredCapabilityToken,
  legacyPublicLinkStorageKey,
  migratePublicLinkEntries,
  publicLinkEntryStorageKey,
  publicLinkStorageKey,
};
