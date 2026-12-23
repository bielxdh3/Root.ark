"use strict";

// For server fixtures that assert on the contents of data/backups.
const manualBackupEnv = (env) => ({ ...env, BACKUP_AUTO_ENABLED: "false" });

module.exports = { manualBackupEnv };
