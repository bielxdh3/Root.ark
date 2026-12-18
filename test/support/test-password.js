"use strict";

const crypto = require("node:crypto");

function randomTestPassword(length = 32) {
  if (!Number.isInteger(length) || length < 8 || length > 128) {
    throw new RangeError("test password length must be an integer between 8 and 128");
  }
  const byteCount = Math.ceil((length * 3) / 4) + 1;
  return crypto.randomBytes(byteCount).toString("base64url").slice(0, length);
}

module.exports = { randomTestPassword };
