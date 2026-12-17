"use strict";

const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const test = require("node:test");
const { refreshRealtimeUser, registerRealtimePongHandler } = require("../src/services/realtimeSessions");

test("issue 392 F030 revalidates an idle WebSocket session on heartbeat pong", () => {
  const socket = new EventEmitter();
  const currentUser = { username: "fixture-user", sessionVersion: 1 };
  const closed = [];
  socket.user = { username: "fixture-user", sessionVersion: 0, expiresAt: 2_000 };
  socket.close = (code, reason) => closed.push({ code, reason });
  socket.isAlive = false;
  socket.lastActivityAt = 0;

  registerRealtimePongHandler(socket,
    (candidate) => refreshRealtimeUser(candidate, () => currentUser, () => 1_000),
    () => 1_000);
  socket.emit("pong");

  assert.equal(socket.isAlive, true);
  assert.equal(socket.lastActivityAt, 1_000);
  assert.deepEqual(closed, [{ code: 1008, reason: "Sessao revogada" }]);
});

test("issue 392 heartbeat closes the session when current-user state cannot be read", () => {
  const socket = new EventEmitter();
  const closed = [];
  socket.user = { username: "fixture-user", sessionVersion: 0, expiresAt: 2_000 };
  socket.close = (code, reason) => closed.push({ code, reason });

  registerRealtimePongHandler(socket,
    (candidate) => refreshRealtimeUser(candidate, () => { throw new Error("fixture read failure"); }, () => 1_000),
    () => 1_000);

  assert.doesNotThrow(() => socket.emit("pong"));
  assert.deepEqual(closed, [{ code: 1011, reason: "Falha ao validar sessao" }]);
});

test("issue 392 realtime session refresh rejects an expired heartbeat", () => {
  const closed = [];
  const socket = {
    user: { username: "fixture-user", sessionVersion: 0, expiresAt: 1_000 },
    close: (code, reason) => closed.push({ code, reason }),
  };

  assert.equal(refreshRealtimeUser(socket, () => ({ sessionVersion: 0 }), () => 1_000), false);
  assert.deepEqual(closed, [{ code: 1008, reason: "Sessao expirada" }]);
});
