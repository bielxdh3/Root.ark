"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");
const {
  getLoginRejection,
  getLoginSecurityState,
  reserveLoginAttempt,
} = require("../src/services/loginProtection");

test("default per-account login protection enforces its failure threshold", () => {
  const names = [
    "LOGIN_BLOCK_THRESHOLD",
    "LOGIN_BLOCK_DURATION",
    "LOGIN_DELAY_BASE",
    "LOGIN_RATE_LIMIT_MAX",
    "LOGIN_RATE_LIMIT_WINDOW",
  ];
  const previous = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  delete process.env.LOGIN_BLOCK_THRESHOLD;
  process.env.LOGIN_BLOCK_DURATION = "900";
  process.env.LOGIN_DELAY_BASE = "0";
  process.env.LOGIN_RATE_LIMIT_MAX = "100";
  process.env.LOGIN_RATE_LIMIT_WINDOW = "60";

  try {
    const username = `policy-${process.pid}-${Date.now()}`;
    for (let index = 0; index < 5; index += 1) {
      const request = { ip: `198.51.100.${index + 1}` };
      const state = getLoginSecurityState(request, username, (req) => ({ ip: req.ip }));
      assert.equal(getLoginRejection(state), null);
      reserveLoginAttempt(state).failure();
    }

    const nextRequest = { ip: "198.51.100.6" };
    const nextState = getLoginSecurityState(nextRequest, username, (req) => ({ ip: req.ip }));
    assert.equal(getLoginRejection(nextState)?.reason, "blocked");
  } finally {
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name];
      else process.env[name] = previous[name];
    }
  }
});

test("account lock state remains effective after an expired block", () => {
  const names = [
    "LOGIN_BLOCK_THRESHOLD",
    "LOGIN_BLOCK_DURATION",
    "LOGIN_DELAY_BASE",
    "LOGIN_RATE_LIMIT_MAX",
    "LOGIN_RATE_LIMIT_WINDOW",
  ];
  const previous = Object.fromEntries(names.map((name) => [name, process.env[name]]));
  const originalNow = Date.now;
  let now = 1_000_000;
  Date.now = () => now;
  delete process.env.LOGIN_BLOCK_THRESHOLD;
  process.env.LOGIN_BLOCK_DURATION = "900";
  process.env.LOGIN_DELAY_BASE = "0";
  process.env.LOGIN_RATE_LIMIT_MAX = "100";
  process.env.LOGIN_RATE_LIMIT_WINDOW = "60";

  try {
    const username = `lock-${process.pid}-${originalNow()}`;
    const actor = (req) => ({ ip: req.ip });
    for (let index = 0; index < 5; index += 1) {
      const state = getLoginSecurityState({ ip: `198.51.100.${index + 1}` }, username, actor);
      reserveLoginAttempt(state).failure();
    }

    now += 900_001;
    const retryState = getLoginSecurityState({ ip: "198.51.100.6" }, username, actor);
    assert.equal(getLoginRejection(retryState), null);
    reserveLoginAttempt(retryState).failure();

    const blockedAgain = getLoginSecurityState({ ip: "198.51.100.7" }, username, actor);
    assert.equal(getLoginRejection(blockedAgain)?.reason, "blocked");
  } finally {
    Date.now = originalNow;
    for (const name of names) {
      if (previous[name] === undefined) delete process.env[name];
      else process.env[name] = previous[name];
    }
  }
});
