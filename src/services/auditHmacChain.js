"use strict";

const crypto = require("node:crypto");

const GENESIS_HASH = "0".repeat(64);
const TEST_ONLY_KEY = Buffer.from("rootark-test-only-audit-hmac-key-32-bytes");
const HASH_PATTERN = /^[a-f0-9]{64}$/;

function getAuditHmacKey(env = process.env) {
  const configured = env.AUDIT_HMAC_KEY;
  if (configured === undefined && env.NODE_ENV !== "production"
    && (env.NODE_ENV === "test" || env.NODE_TEST_CONTEXT)) return TEST_ONLY_KEY;
  if (typeof configured !== "string" || Buffer.byteLength(configured, "utf8") < 32
    || /^REPLACE_ME(?:_|$)/i.test(configured.trim())) {
    throw Object.assign(new Error("AUDIT_HMAC_KEY must contain at least 32 bytes"), {
      code: "AUDIT_HMAC_KEY_INVALID",
    });
  }
  return Buffer.from(configured, "utf8");
}

function stableAuditValue(value) {
  if (Array.isArray(value)) return value.map(stableAuditValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stableAuditValue(value[key])]));
  }
  return value;
}

function calculateHmac(value, key = getAuditHmacKey()) {
  return crypto.createHmac("sha256", key)
    .update(JSON.stringify(stableAuditValue(value)), "utf8")
    .digest("hex");
}

function signAuditEvent(event, seq, prevHash, key = getAuditHmacKey()) {
  if (!event || typeof event !== "object" || Array.isArray(event)
    || !Number.isSafeInteger(seq) || seq < 1 || !HASH_PATTERN.test(prevHash || "")) {
    throw new TypeError("Valid audit event sequence and previous hash required");
  }
  const payload = { ...event, seq, prevHash };
  delete payload.hmac;
  return { ...payload, hmac: calculateHmac(payload, key) };
}

function verifyAuditEvent(event, key = getAuditHmacKey()) {
  if (!event || typeof event !== "object" || Array.isArray(event)
    || !Number.isSafeInteger(event.seq) || event.seq < 1
    || !HASH_PATTERN.test(event.prevHash || "") || !HASH_PATTERN.test(event.hmac || "")) {
    throw new Error("Audit integrity verification failed");
  }
  const { hmac, ...payload } = event;
  const expected = Buffer.from(calculateHmac(payload, key), "hex");
  const actual = Buffer.from(hmac, "hex");
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    throw new Error("Audit integrity verification failed");
  }
}

function verifyAuditChain(events, key = getAuditHmacKey()) {
  if (!Array.isArray(events)) throw new TypeError("Audit events must be an array");
  const ordered = events.slice().sort((left, right) => left.seq - right.seq);
  let previousHash = GENESIS_HASH;
  const ids = new Set();
  for (const [index, event] of ordered.entries()) {
    verifyAuditEvent(event, key);
    if (typeof event.id !== "string" || !event.id || ids.has(event.id)
      || event.seq !== index + 1 || event.prevHash !== previousHash) {
      throw new Error("Audit integrity verification failed");
    }
    ids.add(event.id);
    previousHash = event.hmac;
  }
  const head = ordered.at(-1);
  return head
    ? { seq: head.seq, headHash: head.hmac, headId: head.id }
    : { seq: 0, headHash: GENESIS_HASH, headId: null };
}

function signAuditChainState(state, key = getAuditHmacKey()) {
  const payload = {
    seq: state.seq,
    headHash: state.headHash,
    headId: state.headId || null,
  };
  return { ...payload, stateHmac: calculateHmac(payload, key) };
}

function signAuditChainEnrollment(key = getAuditHmacKey()) {
  return calculateHmac({ id: 1, initialized: 1 }, key);
}

function verifyAuditChainEnrollment(enrollment, key = getAuditHmacKey()) {
  if (!enrollment || enrollment.id !== 1 || enrollment.initialized !== 1
    || !HASH_PATTERN.test(enrollment.enrollmentHmac || "")) {
    throw new Error("Audit integrity enrollment verification failed");
  }
  const expected = Buffer.from(signAuditChainEnrollment(key), "hex");
  const actual = Buffer.from(enrollment.enrollmentHmac, "hex");
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    throw new Error("Audit integrity enrollment verification failed");
  }
}

function verifyAuditChainState(state, key = getAuditHmacKey()) {
  if (!state || !Number.isSafeInteger(state.seq) || state.seq < 0
    || !HASH_PATTERN.test(state.headHash || "")
    || (state.seq === 0 ? state.headId !== null : typeof state.headId !== "string" || !state.headId)
    || !HASH_PATTERN.test(state.stateHmac || "")) {
    throw new Error("Audit integrity verification failed");
  }
  const expected = Buffer.from(signAuditChainState(state, key).stateHmac, "hex");
  const actual = Buffer.from(state.stateHmac, "hex");
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) {
    throw new Error("Audit integrity verification failed");
  }
}

module.exports = {
  GENESIS_HASH,
  getAuditHmacKey,
  signAuditChainEnrollment,
  signAuditChainState,
  signAuditEvent,
  verifyAuditChain,
  verifyAuditChainEnrollment,
  verifyAuditChainState,
  verifyAuditEvent,
};
