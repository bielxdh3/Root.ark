"use strict";

const crypto = require("node:crypto");

const KEY_SEPARATION_SALT = Buffer.from("Root.ark/key-separation/v1", "utf8");
const SHARE_PASSWORD_SESSION_INFO = Buffer.from("Root.ark/share-password-session-hmac/v1", "utf8");

function getSharePasswordSessionMac(jwtSecret, token, passwordHash, expiresAtMs) {
  const key = Buffer.from(crypto.hkdfSync(
    "sha256",
    Buffer.from(String(jwtSecret), "utf8"),
    KEY_SEPARATION_SALT,
    SHARE_PASSWORD_SESSION_INFO,
    32,
  ));
  try {
    return crypto.createHmac("sha256", key)
      .update("rootark:share-password-session:v1\0", "utf8")
      .update(String(token), "utf8")
      .update("\0", "utf8")
      .update(String(passwordHash), "utf8")
      .update("\0", "utf8")
      .update(String(expiresAtMs), "utf8")
      .digest();
  } finally {
    key.fill(0);
  }
}

function getLegacySharePasswordSessionMac(jwtSecret, token, passwordHash, expiresAtMs) {
  return crypto.createHmac("sha256", String(jwtSecret))
    .update("rootark:share-password-session:v1\0", "utf8")
    .update(String(token), "utf8")
    .update("\0", "utf8")
    .update(String(passwordHash), "utf8")
    .update("\0", "utf8")
    .update(String(expiresAtMs), "utf8")
    .digest();
}

module.exports = { getLegacySharePasswordSessionMac, getSharePasswordSessionMac };
