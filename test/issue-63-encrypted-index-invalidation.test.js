const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const directory = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-issue-63-index-"));
process.env.DB_ENABLED = "true";
process.env.DATABASE_URL = path.join(directory, "rootark.sqlite");

const { closeDb, getDb } = require("../db");
const encryptedFilesRepository = require("../repositories/encryptedFilesRepository");
const fileSearchIndexRepository = require("../repositories/fileSearchIndexRepository");

const db = getDb();
db.exec(`
  CREATE TABLE folders (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_by TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    allowed_users_json TEXT NOT NULL DEFAULT '[]',
    is_root INTEGER NOT NULL DEFAULT 0,
    deleted_at TEXT
  );
  CREATE TABLE encrypted_files (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_id TEXT NOT NULL,
    file_name TEXT NOT NULL,
    encryption_level TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(folder_id, file_name)
  );
  CREATE VIRTUAL TABLE file_search_index USING fts5(
    folder_id UNINDEXED,
    file_name,
    tokenize='trigram case_sensitive 0'
  );
`);

function indexedNames(folderId) {
  return db.prepare("SELECT file_name FROM file_search_index WHERE folder_id = ? ORDER BY file_name")
    .all(folderId).map((row) => row.file_name);
}

test.after(() => {
  closeDb();
  fs.rmSync(directory, { recursive: true, force: true });
});

test("saving encrypted-file metadata invalidates indexed names in replaced folders", () => {
  encryptedFilesRepository.saveEncryptedFiles({
    "vault/old-name.txt": { encryptionLevel: "client-key" },
  });
  fileSearchIndexRepository.upsert("vault", "old-name.txt");
  fileSearchIndexRepository.upsert("vault", "new-name.txt");
  fileSearchIndexRepository.upsert("public", "public-report.txt");

  encryptedFilesRepository.saveEncryptedFiles({
    "vault/new-name.txt": { encryptionLevel: "client-key" },
  });

  assert.deepEqual(indexedNames("vault"), []);
  assert.deepEqual(indexedNames("public"), ["public-report.txt"]);
  assert.deepEqual(
    db.prepare("SELECT file_name FROM encrypted_files WHERE folder_id = 'vault'").all().map((row) => row.file_name),
    ["new-name.txt"],
  );
});

test("a failed index invalidation rolls back the encrypted-file metadata replacement", () => {
  encryptedFilesRepository.saveEncryptedFiles({
    "vault/old-name.txt": { encryptionLevel: "client-key" },
  });
  db.exec("DROP TABLE file_search_index");

  assert.throws(() => encryptedFilesRepository.saveEncryptedFiles({
    "vault/new-name.txt": { encryptionLevel: "client-key" },
  }), /file_search_index/);

  assert.deepEqual(
    db.prepare("SELECT file_name FROM encrypted_files WHERE folder_id = 'vault'").all().map((row) => row.file_name),
    ["old-name.txt"],
  );
  db.exec(`CREATE VIRTUAL TABLE file_search_index USING fts5(
    folder_id UNINDEXED,
    file_name,
    tokenize='trigram case_sensitive 0'
  )`);
});
