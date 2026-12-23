const { loadKeyedObjectFromTable, saveKeyedObjectToTable, parseRowObject, jsonStringify } = require("./repositoryUtils");

function loadFilePermissions({ strict = false } = {}) {
  return loadKeyedObjectFromTable({
    selectSql: "SELECT folder_id, file_name, allowed_users_json FROM file_permissions",
    mapRow: (row) => parseRowObject(row.allowed_users_json, { strict }),
  });
}

function saveFilePermissions(entries = {}) {
  saveKeyedObjectToTable(entries, {
    deleteSql: "DELETE FROM file_permissions",
    insertSql: `
      INSERT INTO file_permissions (folder_id, file_name, allowed_users_json, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(folder_id, file_name) DO UPDATE SET
        allowed_users_json = excluded.allowed_users_json,
        updated_at = excluded.updated_at
    `,
    toParams: ({ entry, folderId, fileName, now }) => [
      folderId,
      fileName,
      jsonStringify(entry),
      entry?.createdAt || entry?.created_at || now,
      entry?.updatedAt || entry?.updated_at || now,
    ],
  });
}

module.exports = { loadFilePermissions, saveFilePermissions };
