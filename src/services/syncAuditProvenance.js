"use strict";

function syncAuditSessionVersion(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
}

function syncAuditActor(user) {
  const actor = { username: user?.username, role: user?.role };
  const sessionVersion = syncAuditSessionVersion(user?.sessionVersion);
  if (sessionVersion !== undefined) actor.sessionVersion = sessionVersion;
  return actor;
}

function syncAuditDetails(details, user) {
  const sessionVersion = syncAuditSessionVersion(user?.sessionVersion);
  return sessionVersion === undefined ? details : { ...details, sessionVersion };
}

module.exports = { syncAuditActor, syncAuditDetails, syncAuditSessionVersion };
