"use strict";

const { isDeepStrictEqual } = require("node:util");

function selectUsersForMigration(localUsers, users) {
  const fallbackUsers = Array.isArray(users) ? users : [];
  if (Array.isArray(localUsers) && localUsers.length > 0) {
    if (fallbackUsers.length > 0 && !isDeepStrictEqual(localUsers, fallbackUsers)) {
      throw new Error("Conflicting users.local.json and users.json; refusing user migration");
    }
    return localUsers;
  }
  return fallbackUsers;
}

module.exports = { selectUsersForMigration };
