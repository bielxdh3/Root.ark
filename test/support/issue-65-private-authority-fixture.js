"use strict";

// Disposable CAS/witness startup fixtures hold private Ed25519 and TLS keys.
// Windows shared TEMP can grant unrelated SIDs Modify or key-read access;
// create the fixture under an independently protected owner-only DACL.
const { createTestTempDirectory } = require("./test-temp-directory");

function createPrivateAuthorityFixture(prefix) {
  if (typeof prefix !== "string" || !/^[a-zA-Z0-9-]{1,65}$/.test(prefix)) {
    throw Error("INVALID_AUTHORITY_TEST_FIXTURE");
  }
  return createTestTempDirectory(prefix);
}

module.exports = { createPrivateAuthorityFixture };
