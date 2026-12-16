"use strict";

const DEFAULT_PORT = 3000;
const MIN_PORT = 1;
const MAX_PORT = 65535;

function parsePort(value) {
  if (value === undefined || value === "") return DEFAULT_PORT;

  const text = typeof value === "number" ? String(value) : value;
  if (typeof text !== "string" || !/^\d+$/.test(text)) {
    throw Object.assign(new Error("PORT must be an integer between 1 and 65535"), { code: "ERR_INVALID_PORT" });
  }

  const port = Number(text);
  if (!Number.isSafeInteger(port) || port < MIN_PORT || port > MAX_PORT) {
    throw Object.assign(new Error("PORT must be an integer between 1 and 65535"), { code: "ERR_INVALID_PORT" });
  }
  return port;
}

module.exports = { parsePort };
