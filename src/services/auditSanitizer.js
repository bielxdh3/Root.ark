"use strict";

const SENSITIVE_KEY = /password|passwd|token|secret|authorization|cookie|credential|api_?key|private_?key|recovery_?codes?|^otp$/i;

function scrubText(value) {
  return value
    .replace(/[\r\n\t]/g, " ")
    .replace(/\bBearer\s+[^\s,;]+/gi, "Bearer [REDACTED]")
    .replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, "[REDACTED]");
}

function sanitizeAuditValue(value, maxLength = 500) {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") return scrubText(value).slice(0, maxLength);
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) return value.slice(0, 50).map((item) => sanitizeAuditValue(item, maxLength));
  if (typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([key]) => !SENSITIVE_KEY.test(key))
        .map(([key, item]) => [sanitizeAuditValue(key, 100), sanitizeAuditValue(item, maxLength)])
    );
  }
  return String(value).slice(0, maxLength);
}

module.exports = { sanitizeAuditValue };
