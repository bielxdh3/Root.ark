"use strict";

function refreshRealtimeUser(socket, loadCurrentUser, now = Date.now) {
  if (!Number.isFinite(socket.user?.expiresAt) || now() >= socket.user.expiresAt) {
    socket.close(1008, "Sessao expirada");
    return false;
  }
  let user;
  try {
    user = loadCurrentUser(socket.user?.username);
  } catch {
    socket.close(1011, "Falha ao validar sessao");
    return false;
  }
  if (user && !user.disabled && (user.sessionVersion || 0) === socket.user?.sessionVersion) return true;
  socket.close(1008, "Sessao revogada");
  return false;
}

function registerRealtimePongHandler(socket, refreshUser, now = Date.now) {
  socket.on("pong", () => {
    if (!socket.awaitingRealtimePong) return;
    socket.awaitingRealtimePong = false;
    socket.isAlive = true;
    socket.lastActivityAt = now();
    refreshUser(socket);
  });
}

module.exports = { refreshRealtimeUser, registerRealtimePongHandler };
