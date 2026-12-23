const { getDb } = require("../db");
const {
  loadKeyedObjectFromTable,
  runWrite,
  saveKeyedObjectToTable,
  parseRowObject,
  jsonStringify,
} = require("./repositoryUtils");

function loadEncryptedFiles({ strict = false } = {}) {
  return loadKeyedObjectFromTable({
    selectSql: "SELECT folder_id, file_name, metadata_json FROM encrypted_files",
    mapRow: (row) => parseRowObject(row.metadata_json, { strict }),
  });
}

function saveEncryptedFiles(entries = {}) {
  const db = getDb();
  runWrite(db, () => {
    const affectedFolders = new Set(
      db.prepare("SELECT DISTINCT folder_id FROM encrypted_files").all().map((row) => row.folder_id),
    );

    saveKeyedObjectToTable(entries, {
      deleteSql: "DELETE FROM encrypted_files",
      insertSql: `
        INSERT INTO encrypted_files (folder_id, file_name, encryption_level, metadata_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(folder_id, file_name) DO UPDATE SET
          encryption_level = excluded.encryption_level,
          metadata_json = excluded.metadata_json,
          updated_at = excluded.updated_at
      `,
      toParams: ({ entry, folderId, fileName, now }) => [
        folderId,
        fileName,
        entry?.encryptionLevel || "server-key",
        jsonStringify(entry),
        entry?.uploadedAt || entry?.createdAt || now,
        entry?.updatedAt || now,
      ],
    });

    for (const row of db.prepare("SELECT DISTINCT folder_id FROM encrypted_files").all()) {
      affectedFolders.add(row.folder_id);
    }

    // The derived filename index may hold names that are newly protected or stale.
    const clearFolderIndex = db.prepare("DELETE FROM file_search_index WHERE folder_id = ?");
    for (const folderId of affectedFolders) clearFolderIndex.run(folderId);
  });
}

module.exports = { loadEncryptedFiles, saveEncryptedFiles };
