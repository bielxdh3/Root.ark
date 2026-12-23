"use strict";

const SENSITIVE_KEY = /password|passwd|token|secret|authorization|cookie|credential|api_?key|private_?key|recovery_?codes?|^otp$/i;

function scrubText(value) {
  return value
    .replace(/[\r\n\t]/g, " ")
    .replace(/\bBearer\s+[^\s,;]+/gi, "Bearer [REDACTED]")
    // One pass per token-like run: a pattern anchored on "eyJ" rescans the run from every occurrence.
    .replace(/[A-Za-z0-9_.-]+/g, (run) => {
      const start = run.indexOf("eyJ");
      return start >= 0 && run.slice(start).split(".").length > 2 ? `${run.slice(0, start)}[REDACTED]` : run;
    });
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
