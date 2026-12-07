function isTrashOwner(user, item) {
  // Session-version changes conservatively revoke self-service access to earlier trash.
  const generation = item.metadata?.deleterSessionVersion;
  return typeof user?.username === "string" && user.username.length > 0
    && user.username === item.deletedBy
    && Number.isSafeInteger(generation) && generation >= 0
    && user.sessionVersion === generation;
}

module.exports = { isTrashOwner };
