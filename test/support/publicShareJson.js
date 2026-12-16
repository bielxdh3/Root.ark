"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const { publicLinkStorageKey } = require("../../db/capabilityTokenStorage");

function publicShareTokenDigest(token) {
  return crypto.createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

function publicShareJsonKey(tokenOrKey) {
  const value = String(tokenOrKey || "");
  if (/^[a-f0-9]{48}$/i.test(value)) return publicShareTokenDigest(value);
  if (/^C[a-f0-9]{47}$/.test(value)) return publicLinkStorageKey(value);
  if (/^[a-f0-9]{64}$/.test(value) || /^C[a-f0-9]{64}$/.test(value)) return value;
  return null;
}

function publicShareEntryKey(entries, token) {
  if (!entries || typeof entries !== "object") return null;
  if (Object.hasOwn(entries, token)) return token;
  const key = publicShareJsonKey(token);
  return key && Object.hasOwn(entries, key) ? key : null;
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
