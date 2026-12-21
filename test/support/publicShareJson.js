"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const { publicLinkStorageKey } = require("../../db/capabilityTokenStorage");

function publicShareTokenDigest(token) {
  return crypto.createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

function publicShareJsonKey(tokenOrKey) {
  const value = String(tokenOrKey || "");
  const unmarked = value.startsWith("$") ? value.slice(1) : value;
  if (/^C[a-f0-9]{47}$/.test(unmarked)) return publicLinkStorageKey(unmarked);
  if (/^[a-f0-9]{48}$/i.test(unmarked)) return publicLinkStorageKey(unmarked) || publicShareTokenDigest(unmarked);
  if (/^(?:L|C)?[a-f0-9]{64}$/.test(unmarked)) return unmarked;
  return null;
}

function publicShareEntryKey(entries, token) {
  if (!entries || typeof entries !== "object") return null;
  const jsonKey = publicShareJsonKey(token);
  if (!jsonKey) return null;
  const markedKey = `$${token}`;
  if (Object.hasOwn(entries, markedKey)) return markedKey;
  if (Object.hasOwn(entries, token)) return token;
  const storageKey = publicLinkStorageKey(token);
  if (storageKey && Object.hasOwn(entries, storageKey)) return storageKey;
  const legacyDigest = /^[a-f0-9]{48}$/i.test(token || "") ? publicShareTokenDigest(token) : null;
  if (legacyDigest && Object.hasOwn(entries, legacyDigest)) return legacyDigest;
  return Object.hasOwn(entries, jsonKey) ? jsonKey : null;
}

function readPublicShareLink(filePath, token) {
  const entries = JSON.parse(fs.readFileSync(filePath, "utf8"));
  const key = publicShareEntryKey(entries, token);
  return key ? entries[key] : null;
}

module.exports = {
  publicShareEntryKey,
  publicShareJsonKey,
  publicShareTokenDigest,
  readPublicShareLink,
};
