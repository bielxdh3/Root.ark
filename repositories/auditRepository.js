const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const { getDb, getDatabasePath, isDbEnabled, isStrictSyncModeObserved } = require("../db");
const { ensureAndVerifyWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");
const { assertNoLocalStrictSyncWriter, isStrictSyncAccountFenceConfigured } =
  require("../src/services/syncSqliteAccountWriteFence");
const { assertPrivateSqliteDirectory } = require("../src/services/zk1PrivateSqlitePath");
const { resolveRuntimePath } = require("../src/runtime-paths");
const { renameSyncWithWindowsEpermRetry } = require("../src/fs-atomic-rename");
const { findArchivedRestoreAuditMatches } = require("./jsonAuditArchiveScanner");
const jsonArchiveStore = require("./jsonAuditArchiveStore");
const { jsonStringify, safeJsonParse } = require("./repositoryUtils");
const { withJsonAuditLock } = require("./jsonAuditLock");
const {
  GENESIS_HASH,
  getAuditHmacKey,
  signAuditChainEnrollment,
  signAuditChainState,
  signAuditEvent,
  verifyAuditChain,
  verifyAuditChainEnrollment,
  verifyAuditChainState,
  verifyAuditEvent,
} = require("../src/services/auditHmacChain");
const MAX_DEFERRED_AUDITS = 4096;
// The archival record is deliberately retained, but its capacity is finite.
// Never silently evict audit evidence to recover space: reject archiving and
// require operator intervention before any configured hard limit is exceeded.
const MAX_ARCHIVED_AUDITS = 100000;
const MAX_ARCHIVED_BYTES = 512 * 1024 * 1024;
const preparedJournals = new Set();
const MIGRATED_JSON_ARCHIVE = "legacy_json_audit_archive";

function hasMigratedJsonArchive(db) {
  const table = db.prepare("SELECT type FROM sqlite_master WHERE name=?").get(MIGRATED_JSON_ARCHIVE);
  if (!table) return false;
  if (table.type !== "table") throw Error("Invalid migrated JSON audit authority type");
  const columns = db.pragma(`table_info(${MIGRATED_JSON_ARCHIVE})`);
  if (columns.length !== 2 || columns[0].name !== "id" || columns[0].type.toUpperCase() !== "TEXT"
    || columns[0].pk !== 1 || columns[0].notnull !== 1
    || columns[1].name !== "event" || columns[1].type.toUpperCase() !== "TEXT"
    || columns[1].notnull !== 1) {
    throw Error("Invalid migrated JSON audit authority schema");
  }
  return true;
}

function migratedJsonArchiveEvent(db, id) {
  if (!hasMigratedJsonArchive(db)) return null;
  const row = db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`).get(id);
  if (!row) return null;
  const event = JSON.parse(row.event);
  if (!event || event.id !== id || typeof event.eventType !== "string") {
    throw Error("Invalid migrated JSON audit evidence");
  }
  return event;
}

function forEachMigratedJsonArchivedAudit(callback, db = getDb()) {
  if (!hasMigratedJsonArchive(db)) return;
  for (const { id, event } of db.prepare(`SELECT id,event FROM ${MIGRATED_JSON_ARCHIVE} ORDER BY rowid`).iterate()) {
    const log = JSON.parse(event);
    if (!log || log.id !== id || typeof log.eventType !== "string") {
      throw Error("Invalid migrated JSON audit evidence");
    }
    callback(log);
  }
}

function assertNoStrictAuditRestore() {
  // A durable whole-restore coordinator is written before the pre-restore
  // backup. Refuse any NEW audit mutation until the restart/rollback barrier
  // clears, including other Node processes sharing this runtime. Reads remain
  // possible so the restore can preserve the full acknowledged evidence set.
  const coordinator = resolveRuntimePath("data", ".rootark-restore-coordinator.json");
  let status;
  try { status = fs.lstatSync(coordinator); }
  catch (error) {
    if (error?.code === "ENOENT") return;
    throw Object.assign(new Error("Strict audit restore barrier unavailable", { cause: error }), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
  if (status) {
    throw Object.assign(new Error("Strict audit writes blocked during whole restore"), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
}

function auditJournalPath() {
  return path.join(`${getDatabasePath()}.audit-private`, "pending.sqlite");
}

function preparePendingAuditJournal() {
  const filename = auditJournalPath();
  // This check MUST precede preparedJournals caching, mkdir and Windows ACL
  // creator. The strict marker is read from the main SQLite on bootstrap;
  // its presence makes a missing sidecar a potential irreversible audit loss,
  // never an invitation to construct a fresh empty authority.
  if (isStrictSyncModeObserved()
    && (!fs.existsSync(path.dirname(filename)) || !fs.existsSync(filename))) {
    throw Object.assign(new Error("Previously enrolled strict audit journal missing"), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
  if (preparedJournals.has(filename)) return filename;
  const dir = path.dirname(filename);
  // Initial setup runs at strict Sync route registration, BEFORE requests.
  // Never create sensitive audit content in an untrusted inherited-ACL file.
  if (process.platform === "win32") {
    // Keep creation and full tree verification in one bounded PowerShell run.
    // A split invocation can spend its entire startup budget loading the ACL
    // verifier before creating the private sidecar tree has even begun.
    ensureAndVerifyWindowsChunkUploadRoot(dir);
  } else {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const info = fs.lstatSync(dir);
    if (!info.isDirectory() || info.isSymbolicLink()
      || (info.mode & 0o077) !== 0
      || (typeof process.getuid === "function" && info.uid !== process.getuid())) {
      throw new Error("Private audit journal directory is not owner-only");
    }
    assertPrivateSqliteDirectory(filename);
  }
  preparedJournals.add(filename);
  return filename;
}

function assertSafePendingFiles(filename) {
  for (const candidate of [filename, `${filename}-wal`, `${filename}-shm`]) {
    const info = fs.lstatSync(candidate, { throwIfNoEntry: false });
    if (!info) continue;
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) {
      throw new Error("Unsafe pending audit database / WAL / SHM inode");
    }
    if (process.platform !== "win32") {
      if ((typeof process.getuid === "function" && info.uid !== process.getuid())
        || (info.mode & 0o077) !== 0) {
        throw new Error("Unsafe pending audit file owner or mode");
      }
    }
  }
}

function sidecarUnavailable(error) {
  if (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") return error;
  return Object.assign(new Error("Durable strict audit journal unavailable or corrupt", { cause: error }), {
    code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
  });
}

function assertAuditTableSchema(db, name) {
  const type = db.prepare("SELECT type FROM sqlite_master WHERE name = ?").get(name);
  if (type?.type !== "table") throw new Error("Invalid durable audit table type");
  const columns = db.pragma(`table_info(${name})`);
  if (columns.length !== 2
    || columns[0].name !== "id" || columns[0].type.toUpperCase() !== "TEXT"
    || columns[0].notnull !== 1 || columns[0].pk !== 1
    || columns[1].name !== "event" || columns[1].type.toUpperCase() !== "TEXT"
    || columns[1].notnull !== 1 || columns[1].pk !== 0) {
    throw new Error("Invalid durable audit table schema");
  }
}

// Separate, FULL-durable SQLite sidecar: when strict Sync holds the MAIN SQLite
// writer reservation across fsync, audit events still need a crash-safe home.
// The sidecar never bypasses the main account authorization transaction.
let activePendingAuditDb = null;

function withPendingAuditDb(callback) {
  // Reuse a reserved read's connection so verification sees one sidecar snapshot.
  if (activePendingAuditDb) return callback(activePendingAuditDb);
  let db;
  try {
    const filename = preparePendingAuditJournal();
    assertSafePendingFiles(filename);
    const strict = isStrictSyncModeObserved();
    if (strict && !fs.existsSync(filename)) {
      throw Object.assign(new Error("Previously enrolled strict audit journal missing"), {
        code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
      });
    }
    db = new Database(filename, { timeout: 100, fileMustExist: strict });
    // Sidecar is a separate SQLite file, NOT the locked account authority.
    // A small bounded writer wait serializes peers without a five-second
    // event-loop stall. Exhaustion is explicit fail-closed, never lost log.
    db.pragma("busy_timeout = 100");
    if (strict) {
      // A WAL read may overlap another process's BEGIN IMMEDIATE. Setting
      // journal_mode=WAL again can require a writer lock and turn a harmless
      // read into SQLITE_BUSY before main audit commit. Never mutate an
      // enrolled journal's mode: verify and reject a downgrade instead.
      if (String(db.pragma("journal_mode", { simple: true })).toLowerCase() !== "wal") {
        throw new Error("Durable strict audit journal is not WAL");
      }
    } else {
      db.pragma("journal_mode = WAL");
    }
    db.pragma("synchronous = FULL");
    if (db.pragma("synchronous", { simple: true }) !== 2) throw new Error("Pending audit journal must be durable");
    // On POSIX, SQLite uses the process umask and may otherwise expose new
    // database/WAL files to other users. Restrict the sidecar and companions.
    if (process.platform !== "win32") {
      for (const candidate of [filename, `${filename}-wal`, `${filename}-shm`]) {
        if (fs.existsSync(candidate)) fs.chmodSync(candidate, 0o600);
      }
    }
    // Only initial, unmarked enrollment may initialize schema. Once the main
    // SQLite has durably enrolled strict mode, missing/malformed tables are
    // evidence of loss or tampering, NEVER grounds for recreating empty logs.
    if (!strict) {
      db.exec("CREATE TABLE IF NOT EXISTS pending_audit (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL)");
      db.exec("CREATE TABLE IF NOT EXISTS archived_audit (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL)");
    }
    assertAuditTableSchema(db, "pending_audit");
    assertAuditTableSchema(db, "archived_audit");
    return callback(db);
  } catch (error) {
    // A strict sidecar SQL error, malformed schema, WAL contention, integrity
    // error or unreadable path MUST propagate as 503; returning a fabricated
    // empty audit list would hide an already acknowledged security event.
    if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
    throw error;
  } finally {
    if (db) {
      try { db.close(); } catch (error) {
        if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
        throw error;
      }
    }
  }
}

function ensurePendingAuditDatabase() {
  // Called BEFORE durable strict marker enrollment. Once enrolled, missing
  // journal is tamper/corruption, not permission to create a fresh empty one.
  withPendingAuditDb(() => {});
}

function archiveAuditLogs(logs, { appendOnly = false } = {}) {
  if (!Array.isArray(logs) || !logs.length) return;
  try {
    const primary = getDb();
    if (appendOnly) {
      // Commit pending events before sidecar cleanup can outlive an archive rollback.
      ensureAuditHmacChainForAppend(primary);
      const found = getAuditChainEventsById(primary, logs.map(({ id }) => id));
      const needsAppend = logs.filter(({ id }) => !found.has(id) || found.get(id).source === "pending");
      if (needsAppend.length) appendAuditLogs(needsAppend);
    }
    primary.transaction(() => {
      assertNoStrictAuditRestore();
      let known;
      if (appendOnly) {
        ensureAuditHmacChainForAppend(primary);
        known = new Map([...getAuditChainEventsById(primary, logs.map(({ id }) => id))]
          .map(([id, entry]) => [id, entry.log]));
      } else {
        ensureAuditHmacChain(primary);
        known = new Map(collectAuditChainEntries(primary).map(({ log }) => [log.id, log]));
        const missing = [];
        for (const log of logs) {
          const existing = known.get(log?.id);
          if (existing) {
            if (!sameAuditEvidence(existing, log)) {
              throw Error("Strict audit collision has divergent evidence");
            }
          } else missing.push(log);
        }
        if (missing.length) {
          saveAuditLogs({ logs: missing });
          ensureAuditHmacChain(primary);
          known = new Map(collectAuditChainEntries(primary).map(({ log }) => [log.id, log]));
        }
      }
      const toArchive = [];
      for (const candidate of logs) {
        const log = known.get(candidate.id);
        if (!log) throw new Error("Audit integrity event missing before archive");
        if (appendOnly) verifyAuditEvent(log, getAuditHmacKey());
        if (!sameAuditEvidence(log, candidate)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        const migrated = migratedJsonArchiveEvent(primary, log?.id);
        if (migrated) {
          if (!sameAuditEvidence(migrated, log)) {
            throw Error("Migrated JSON audit identity collision");
          }
        } else toArchive.push(log);
      }
      if (!toArchive.length) return;
      // Reserve the primary writer before consulting the sidecar so audit
      // retention and snapshot saves observe one serialized archive state.
      const projection = mainAuditProjectionForRestore(primary);
      const existing = primary.prepare(`SELECT ${projection} FROM audit_logs WHERE id=?`);
      for (const log of toArchive) {
        const prior = migratedJsonArchiveEvent(primary, log?.id);
        if (prior && !sameAuditEvidence(prior, log)) {
          throw Error("Migrated JSON audit identity collision");
        }
        const main = existing.get(log?.id);
        if (main && !sameAuditEvidence(rowToLog(main), log, true)) {
          throw Error("Audit archive collision has divergent evidence");
        }
      }
      withPendingAuditDb((db) => {
        const insert = db.prepare("INSERT INTO archived_audit(id,event) VALUES (?,?) ON CONFLICT(id) DO NOTHING");
        const clear = db.prepare("DELETE FROM pending_audit WHERE id=?");
        db.transaction(() => {
          assertNoStrictAuditRestore();
          const size = db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(LENGTH(CAST(event AS BLOB))),0) AS bytes FROM archived_audit").get();
          let count = size.n;
          let bytes = size.bytes;
          const exists = db.prepare("SELECT event FROM archived_audit WHERE id=?");
          const pending = db.prepare("SELECT event FROM pending_audit WHERE id=?");
          for (const log of toArchive) {
            if (typeof log?.id !== "string" || !log.id || log.id.length > 128) {
              throw new TypeError("Invalid archived audit ID");
            }
            const serialized = JSON.stringify(log);
            if (Buffer.byteLength(serialized) > 64 * 1024) throw new Error("Archived audit too large");
            const archivedEvent = exists.get(log.id);
            const pendingEvent = pending.get(log.id);
            if ((archivedEvent && !sameAuditEvidence(JSON.parse(archivedEvent.event), log))
              || (pendingEvent && !sameAuditEvidence(JSON.parse(pendingEvent.event), log))) {
              throw Error("Strict audit collision has divergent evidence");
            }
            if (!archivedEvent) {
              if (++count > MAX_ARCHIVED_AUDITS || (bytes += Buffer.byteLength(serialized)) > MAX_ARCHIVED_BYTES) {
                throw Object.assign(new Error("Durable audit archive capacity reached: operator action required"), {
                  code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
                });
              }
            }
            insert.run(log.id, serialized);
            clear.run(log.id);
          }
        })();
      });
      pruneArchivedAuditRows(toArchive);
    }).immediate();
  } catch (error) {
    if (["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"].includes(error?.code)) {
      throw Object.assign(new Error("Durable audit archive busy", { cause: error }), {
        code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
      });
    }
    if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
    throw error;
  }
}

function pruneArchivedAuditRows(logs) {
  // Archived payload first becomes durable in the FULL sidecar. Physical
  // deletion from the active main database is a non-destructive optimization,
  // retried by later audit writes; a busy main writer does not roll back an
  // already acknowledged archive.
  const ids = [...new Set(logs.map(({ id }) => id))];
  if (!ids.length) return;
  try {
    assertNoLocalStrictSyncWriter();
    const main = getDb();
    main.transaction(() => {
      assertNoStrictAuditRestore();
      const projection = mainAuditProjectionForRestore(main);
      const findMain = main.prepare(`SELECT ${projection} FROM audit_logs WHERE id=?`);
      for (const log of logs) {
        const existing = findMain.get(log.id);
        if (existing && !sameAuditEvidence(rowToLog(existing), log, true)) {
          throw Error("Audit archive collision has divergent evidence");
        }
      }
      const remove = main.prepare("DELETE FROM audit_logs WHERE id=?");
      for (const id of ids) remove.run(id);
    })();
  } catch (error) {
    if (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE"
      || ["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"].includes(error?.code)) {
      console.warn("Archived audit cleanup deferred while main SQLite writer is busy");
      return;
    }
    throw error;
  }
}

function loadArchivedAuditLogs() {
  if (!fs.existsSync(auditJournalPath())) {
    if (isStrictSyncModeObserved()) throw Object.assign(
      new Error("Enrolled strict audit archive unavailable"), { code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE" });
    return { logs: [] };
  }
  return { logs: withPendingAuditDb((db) =>
    db.prepare("SELECT id,event FROM archived_audit ORDER BY rowid").all().map(({ id, event }) => {
      const entry = JSON.parse(event);
      if (entry.id !== id) throw new Error("Archive audit ID mismatch");
      return entry;
    })) };
}

function archivedAuditIds(candidates) {
  if (!fs.existsSync(auditJournalPath())) {
    if (isStrictSyncModeObserved()) throw Object.assign(
      new Error("Strict audit sidecar missing"), { code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE" });
    return new Set();
  }
  return new Set(withPendingAuditDb((db) => {
    if (!candidates) return db.prepare("SELECT id FROM archived_audit").all().map(({ id }) => id);
    const selected = [];
    const find = db.prepare("SELECT id FROM archived_audit WHERE id=?");
    for (const id of new Set(candidates)) {
      if (typeof id === "string" && find.get(id)) selected.push(id);
    }
    return selected;
  }));
}

function pendingAudits() {
  // Reads must include the durable sidecar across restarts, before the next
  // normal audit triggers consolidation. Do not fabricate a journal on read.
  if (!fs.existsSync(auditJournalPath())) {
    if (isStrictSyncModeObserved()) throw Object.assign(
      new Error("Strict pending audit journal missing"), { code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE" });
    return [];
  }
  try {
    return withPendingAuditDb((db) => db.prepare("SELECT id, event FROM pending_audit ORDER BY rowid").all()
      .map(({ id, event }) => {
        const log = JSON.parse(event);
        if (!log || log.id !== id || typeof log.eventType !== "string") {
          throw new Error("Pending audit journal entry failed integrity validation");
        }
        return log;
      }));
  } catch (error) {
    throw Object.assign(new Error("Durable pending audit journal unreadable", { cause: error }), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
}

function deferAuditLog(log) {
  if (!log?.id || typeof log.id !== "string" || log.id.length > 128) throw new TypeError("valid audit id required");
  const serialized = JSON.stringify(log);
  if (Buffer.byteLength(serialized) > 64 * 1024) {
    throw Object.assign(new Error("Pending audit entry too large"), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
  const legacy = migratedJsonArchiveEvent(getDb(), log.id);
  if (legacy) {
    if (!sameAuditEvidence(legacy, log)) throw Error("Migrated JSON audit identity collision");
    return;
  }
  // Commit+fsync completes before auditLog reports success. No in-memory
  // queue, no timer-dependent guarantee and no swallowed errors.
  try {
    assertNoStrictAuditRestore();
    withPendingAuditDb((db) => {
      db.transaction(() => {
        assertNoStrictAuditRestore();
        const exists = db.prepare("SELECT event FROM pending_audit WHERE id=?").get(log.id);
        if (exists && !sameAuditEvidence(JSON.parse(exists.event), log)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        if (!exists && db.prepare("SELECT COUNT(*) AS n FROM pending_audit").get().n >= MAX_DEFERRED_AUDITS) {
          throw Object.assign(new Error("Durable pending audit capacity exhausted"), {
            code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
          });
        }
        db.prepare("INSERT INTO pending_audit (id,event) VALUES (?,?) ON CONFLICT(id) DO NOTHING")
          .run(log.id, serialized);
      })();
    });
  } catch (error) {
    if (["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT", "SQLITE_IOERR_LOCK"].includes(error?.code)) {
      const message = error?.code === "SQLITE_IOERR_LOCK"
        ? "Durable pending audit journal lock unavailable"
        : "Durable pending audit journal busy";
      throw Object.assign(new Error(message, { cause: error }), {
        code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
      });
    }
    throw error;
  }
}

// JSON deployments have no SQLite sidecar. After rollback, preserve the
// restored JSON audit authority and append the coordinator's deterministic
// terminal outcome atomically while ordinary restore writes remain fenced.
function persistJsonTerminalRestoreAuditUnlocked(log, coordinatorPath, coordinatorBytes) {
  const mainPath = resolveRuntimePath("data", "audit-logs.json");
  const archivePath = resolveRuntimePath("data", "audit-logs-archive.json");
  const read = (filename) => {
    // Re-open through a verified descriptor, never through a pathname that
    // can be replaced after the initial check. An absent historical JSON
    // audit archive is valid; an unsafe existing inode must fail closed.
    let bytes;
    try { bytes = readPinnedRestoreAuditFile(filename, MAX_ARCHIVED_BYTES); }
    catch (error) {
      if (error?.code === "ENOENT") return { logs: [] };
      throw error;
    }
    const parsed = JSON.parse(bytes.toString("utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || !Array.isArray(parsed.logs)) {
      throw new Error("Invalid JSON restore audit history");
    }
    return parsed;
  };
  const main = read(mainPath);
  // The legacy JSON archive has no size cap and may legitimately exceed the
  // SQLite sidecar's 512 MiB budget. Scan its full validated JSON structure
  // using a pinned descriptor without reading or copying the whole file.
  let archiveMatches;
  try {
    archiveMatches = withPinnedRestoreAuditFile(archivePath, Infinity, (fd) => {
      const { matches, bytesRead } = findArchivedRestoreAuditMatches(fd, log.id);
      return { value: matches, bytesRead };
    });
  } catch (error) {
    if (error?.code !== "ENOENT") throw error;
    archiveMatches = [];
  }
  const previous = [...main.logs.filter((entry) => entry?.id === log.id), ...archiveMatches];
  // After a JSON backup is restored, its archive can already contain records
  // from the private delta. Treat identical copies as one acknowledged event;
  // a divergent delta is a security-relevant collision.
  const deltaMatches = jsonArchiveStore.findDeltaAuditMatches(log.id);
  if (deltaMatches.length && !(previous.length === 1 && sameAuditEvidence(previous[0], deltaMatches[0]))) {
    previous.push(...deltaMatches);
  }
  if (previous.length > 1 || (previous.length === 1 && !sameAuditEvidence(previous[0], log))) {
    throw new Error("JSON restore audit identity collision");
  }
  const latest = readPinnedRestoreAuditFile(coordinatorPath);
  if (!latest.equals(coordinatorBytes)) {
    throw new Error("JSON restore audit coordinator changed during persistence");
  }
  const syncParent = () => {
    if (process.platform === "win32") return;
    const directory = fs.openSync(path.dirname(mainPath), "r");
    try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
  };
  if (previous.length === 1) {
    // If the previous attempt committed the rename but its directory fsync
    // failed, retry durability before allowing coordinator removal.
    syncParent();
    return log.id;
  }
  const temporary = `${mainPath}.${crypto.randomUUID()}.tmp`;
  let published = false;
  try {
    const fd = fs.openSync(temporary, "wx", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify({ ...main, logs: [...main.logs, log] }, null, 2)}\n`);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    // Do not remove or truncate the original audit history on rename failure.
    renameSyncWithWindowsEpermRetry(temporary, mainPath);
    published = true;
    syncParent();
  } finally {
    if (!published) fs.rmSync(temporary, { force: true });
  }
  return log.id;
}

function persistJsonTerminalRestoreAudit(log, coordinatorPath, coordinatorBytes) {
  // Ordinary JSON audit writers and the coordinator's terminal rename share
  // this exclusive OS-backed lease. Only the trusted outcome bypasses the
  // coordinator marker; it must still verify the pinned marker bytes.
  return withJsonAuditLock(
    () => persistJsonTerminalRestoreAuditUnlocked(log, coordinatorPath, coordinatorBytes),
    { allowCoordinator: true }
  );
}

// The whole-restore coordinator is the only authority that may produce its
// terminal audit event while ordinary audit writers are fenced. A successful
// restore has committed its data; rollback has restored its pre-images.
// Persist the deterministic event in FULL/WAL SQLite or restored JSON audit
// history before the coordinator is removed.
function withPinnedRestoreAuditFile(filename, maxBytes, read) {
  // Open FIRST; all security checks apply to the open descriptor instead of
  // checking a pathname and then opening it in a separate resolution. POSIX
  // O_NOFOLLOW refuses symlinks; Windows verifies the descriptor's file ID
  // against the still-present, non-symlinked directory entry.
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  try {
    const opened = fs.fstatSync(fd);
    let entry;
    try { entry = fs.lstatSync(filename); }
    catch (error) {
      // A file removed AFTER successful open is not an absent legacy audit
      // file: it is a failed inode-consistency check, not an empty history.
      throw new Error("Strict restore audit file disappeared after open", { cause: error });
    }
    if (!opened.isFile() || opened.nlink !== 1 || opened.size < 1
      || opened.size > maxBytes || !entry.isFile() || entry.isSymbolicLink()
      || entry.nlink !== 1 || entry.size !== opened.size
      || entry.dev !== opened.dev || entry.ino !== opened.ino) {
      throw new Error("Strict restore audit coordinator changed during open");
    }
    const { value, bytesRead } = read(fd);
    const after = fs.fstatSync(fd);
    let latest;
    try { latest = fs.lstatSync(filename); }
    catch (error) { throw new Error("Strict restore audit file disappeared during read", { cause: error }); }
    if (bytesRead !== opened.size || after.size !== opened.size
      || after.mtimeMs !== opened.mtimeMs || !latest.isFile() || latest.isSymbolicLink()
      || latest.nlink !== 1 || latest.size !== opened.size
      || latest.dev !== opened.dev || latest.ino !== opened.ino) {
      throw new Error("Strict restore audit coordinator changed during read");
    }
    return value;
  } finally { fs.closeSync(fd); }
}

function readPinnedRestoreAuditFile(filename, maxBytes = 256 * 1024) {
  return withPinnedRestoreAuditFile(filename, maxBytes, (fd) => {
    const bytes = fs.readFileSync(fd);
    return { value: bytes, bytesRead: bytes.length };
  });
}

function readJsonAuditHistory(filename) {
  let bytes;
  try { bytes = readPinnedRestoreAuditFile(filename, MAX_ARCHIVED_BYTES); }
  catch (error) {
    if (error.code === "ENOENT") return { logs: [] };
    throw error;
  }
  const entries = JSON.parse(bytes.toString("utf8"));
  if (!entries || typeof entries !== "object" || Array.isArray(entries)
    || !Array.isArray(entries.logs)) throw new Error("Invalid JSON audit history");
  return entries;
}

function persistJsonAuditFile(entries, filename) {
  // The read before the write rejects a malformed or replaced legacy audit
  // inode; an atomic rename never exposes a truncated acknowledged history.
  readJsonAuditHistory(filename);
  const temporary = `${filename}.${crypto.randomUUID()}.tmp`;
  let published = false;
  try {
    const fd = fs.openSync(temporary, "wx", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(entries, null, 2)}\n`);
      fs.fsyncSync(fd);
    } finally { fs.closeSync(fd); }
    renameSyncWithWindowsEpermRetry(temporary, filename);
    published = true;
    if (process.platform !== "win32") {
      const parent = fs.openSync(path.dirname(filename), "r");
      try { fs.fsyncSync(parent); } finally { fs.closeSync(parent); }
    }
  } finally {
    if (!published) fs.rmSync(temporary, { force: true });
  }
}

// Caller holds the JSON audit lock across archive and main-history updates.
// Append while preserving the complete, potentially multi-gigabyte archive:
// validate every JSON token and every candidate ID from a pinned descriptor,
// then copy the original bytes around the array's closing bracket into a
// fsynced replacement. A crash or failed rename leaves the old archive intact.
function appendJsonArchiveLogs(logs) {
  assertNoStrictAuditRestore();
  return jsonArchiveStore.appendJsonArchiveLogs(logs);
}

function persistTerminalRestoreAudit(coordinator) {
  const filename = resolveRuntimePath("data", ".rootark-restore-coordinator.json");
  const original = readPinnedRestoreAuditFile(filename);
  const current = JSON.parse(original.toString("utf8"));
  const phase = current.phase;
  if (!coordinator || current.transactionId !== coordinator.transactionId
    || current.phase !== coordinator.phase || current.backupId !== coordinator.backupId
    || !["restart_required", "rollback_complete", "cancelled"].includes(phase)
    || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(current.transactionId || "")
    || typeof current.backupId !== "string" || !current.backupId || current.backupId.length > 128
    || !current.restoreAudit || typeof current.restoreAudit !== "object"
    || typeof current.restoreAudit.requestedAt !== "string"
    || !Number.isFinite(Date.parse(current.restoreAudit.requestedAt))) {
    throw new Error("Invalid strict restore audit coordinator state");
  }
  const actor = current.restoreAudit.actor;
  if (!actor || typeof actor.username !== "string" || !actor.username || actor.username.length > 128
    || !["string", "object"].includes(typeof actor.role)
    || typeof actor.ip !== "object" && typeof actor.ip !== "string"
    || typeof actor.userAgent !== "object" && typeof actor.userAgent !== "string") {
    throw new Error("Invalid strict restore audit actor");
  }
  const completed = phase === "restart_required";
  const log = {
    id: `restore-outcome-${current.transactionId}`,
    timestamp: completed ? current.completedAt : current.restoreAudit.requestedAt,
    eventType: completed ? "backup.restore.completed" : "backup.restore.failed",
    severity: completed ? "critical" : "error",
    actor,
    target: { type: "backup", id: current.backupId },
    action: "restore",
    result: completed ? "success" : "failure",
    details: completed
      ? { preRestoreBackupId: current.preRestoreBackupId, restartRecommended: true }
      : { error: "restore_not_committed", phase },
  };
  if (!Number.isFinite(Date.parse(log.timestamp || ""))) throw new Error("Invalid strict restore audit timestamp");
  const serialized = JSON.stringify(log);
  if (Buffer.byteLength(serialized) > 64 * 1024) throw new Error("Strict restore audit entry too large");
  if (!isDbEnabled()) {
    return persistJsonTerminalRestoreAudit(log, filename, original);
  }
  const mainDb = getDb();
  const mainProjection = mainAuditProjectionForRestore(mainDb);
  if (auditHmacChainTables(mainDb)) ensureAuditHmacChain(mainDb);
  // Verify the authoritative main table before accepting an ID into the
  // sidecar. Pre-v12 primaries have no chain to verify; their durable restore
  // outcome stays in the FULL sidecar until startup applies migration 12.
  const main = mainDb.prepare(`SELECT ${mainProjection} FROM audit_logs WHERE id=?`).get(log.id);
  if (main && !sameAuditEvidence(rowToLog(main), log, true)) {
    throw new Error("Strict restore audit identity collision");
  }
  return withPendingAuditDb((db) => db.transaction(() => {
    // The same exact coordinator bytes must still be present at commit time:
    // neither a forged actor nor a different restore transaction can race in.
    const latest = readPinnedRestoreAuditFile(filename);
    if (!latest.equals(original)) {
      throw new Error("Strict restore audit coordinator changed during persistence");
    }
    const pending = db.prepare("SELECT event FROM pending_audit WHERE id=?").get(log.id);
    const archived = db.prepare("SELECT event FROM archived_audit WHERE id=?").get(log.id);
    for (const prior of [pending, archived]) {
      if (prior && !sameAuditEvidence(JSON.parse(prior.event), log)) {
        throw new Error("Strict restore audit identity collision");
      }
    }
    if (pending || archived || main) return log.id;
    if (db.prepare("SELECT COUNT(*) AS count FROM pending_audit").get().count >= MAX_DEFERRED_AUDITS) {
      throw new Error("Strict restore outcome journal capacity exhausted");
    }
    db.prepare("INSERT INTO pending_audit (id,event) VALUES (?,?)").run(log.id, serialized);
    return log.id;
  })());
}

function deferIfStrictSyncWriter(log) {
  try {
    assertNoLocalStrictSyncWriter();
    return false;
  } catch (error) {
    if (error?.code !== "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") throw error;
    deferAuditLog(log);
    return true;
  }
}

function rowToLog(row) {
  const details = safeJsonParse(row.details_json, {});
  return {
    id: row.id,
    timestamp: row.timestamp,
    eventType: row.event_type,
    severity: row.severity,
    actor: {
      username: row.actor_username || "system",
      role: details.actorRole || null,
      ip: row.actor_ip || null,
      userAgent: details.userAgent || null,
    },
    target: row.target_type || row.target_id
      ? {
          type: row.target_type || null,
          id: row.target_id || null,
          metadata: details.targetMetadata || undefined,
        }
      : null,
    action: row.action,
    result: row.result,
    details: details.details || details,
    ...(Number.isSafeInteger(row.seq) ? { seq: row.seq } : {}),
    ...(typeof row.prev_hash === "string" ? { prevHash: row.prev_hash } : {}),
    ...(typeof row.hmac === "string" ? { hmac: row.hmac } : {}),
  };
}

function logToRow(log) {
  const details = {
    details: log.details || {},
    actorRole: log.actor?.role || null,
    userAgent: log.actor?.userAgent || null,
    targetMetadata: log.target?.metadata || null,
  };
  return {
    id: log.id,
    eventType: log.eventType || log.event_type || "system.unknown",
    severity: log.severity || "info",
    actorUsername: log.actor?.username || log.actor_username || "system",
    actorIp: log.actor?.ip || log.actor_ip || null,
    targetType: log.target?.type || log.target_type || null,
    targetId: log.target?.id || log.target_id || null,
    action: log.action || "",
    result: log.result || "success",
    timestamp: log.timestamp || new Date().toISOString(),
    detailsJson: jsonStringify(details),
    seq: Number.isSafeInteger(log.seq) ? log.seq : null,
    prevHash: typeof log.prevHash === "string" ? log.prevHash : null,
    hmac: typeof log.hmac === "string" ? log.hmac : null,
  };
}

// Match the canonical representation of an event stored in the legacy
// structured main table; raw sidecar JSON retains its complete evidence.
function normalizeMainAuditLog(log) {
  const value = logToRow(log);
  return rowToLog({
    id: value.id,
    event_type: value.eventType,
    severity: value.severity,
    actor_username: value.actorUsername,
    actor_ip: value.actorIp,
    target_type: value.targetType,
    target_id: value.targetId,
    action: value.action,
    result: value.result,
    timestamp: value.timestamp,
    details_json: value.detailsJson,
    seq: value.seq,
    prev_hash: value.prevHash,
    hmac: value.hmac,
  });
}

function stableAuditValue(value) {
  if (Array.isArray(value)) return value.map(stableAuditValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stableAuditValue(value[key])]));
  }
  return value;
}

function withoutAuditChainMetadata(value) {
  const { seq, prevHash, prev_hash: prevHashColumn, hmac, ...event } = value || {};
  return event;
}

function sameAuditEvidence(left, right, structuredMain = false) {
  let a = structuredMain ? normalizeMainAuditLog(left) : left;
  let b = structuredMain ? normalizeMainAuditLog(right) : right;
  const compareChain = typeof a?.hmac === "string" && typeof b?.hmac === "string";
  if (!compareChain && (typeof a?.hmac === "string" || typeof b?.hmac === "string")) {
    a = normalizeMainAuditLog(a);
    b = normalizeMainAuditLog(b);
  }
  return JSON.stringify(stableAuditValue(compareChain ? a : withoutAuditChainMetadata(a)))
    === JSON.stringify(stableAuditValue(compareChain ? b : withoutAuditChainMetadata(b)));
}

function sameAuditPayload(left, right) {
  const a = normalizeMainAuditLog(left);
  const b = normalizeMainAuditLog(right);
  return JSON.stringify(stableAuditValue(withoutAuditChainMetadata(a)))
    === JSON.stringify(stableAuditValue(withoutAuditChainMetadata(b)));
}

function readAuditChainState(db) {
  const row = db.prepare(`SELECT seq, head_hash, head_id, state_hmac
    FROM audit_chain_state WHERE id=1`).get();
  return row && {
    seq: row.seq,
    headHash: row.head_hash,
    headId: row.head_id,
    stateHmac: row.state_hmac,
  };
}

function readAuditChainEnrollment(db) {
  const row = db.prepare(`SELECT id, initialized, enrollment_hmac
    FROM audit_chain_enrollment WHERE id=1`).get();
  return row && {
    id: row.id,
    initialized: row.initialized,
    enrollmentHmac: row.enrollment_hmac,
  };
}

function auditHmacChainTables(db) {
  const objects = db.prepare(`SELECT name,type FROM sqlite_master
    WHERE name IN ('audit_chain_state','audit_chain_enrollment')`).all();
  if (objects.length === 0) return false;
  if (objects.length !== 2 || objects.some(({ type }) => type !== "table")) {
    throw new Error("Audit integrity chain schema is incomplete");
  }
  return true;
}

function mainAuditProjectionForRestore(db) {
  const required = [
    "id", "event_type", "severity", "actor_username", "actor_ip", "target_type",
    "target_id", "action", "result", "timestamp", "details_json",
  ];
  const chain = ["seq", "prev_hash", "hmac"];
  const auditTable = db.prepare("SELECT type FROM sqlite_master WHERE name='audit_logs'").get();
  if (auditTable?.type !== "table") throw Error("SQLite audit database has an invalid audit schema");
  const columns = new Set(db.prepare("PRAGMA table_info(audit_logs)").all().map(({ name }) => name));
  if (required.some((column) => !columns.has(column))) {
    throw Error("SQLite audit database has an invalid audit schema");
  }
  const chainColumns = chain.filter((column) => columns.has(column)).length;
  if (chainColumns !== 0 && chainColumns !== chain.length) {
    throw Error("SQLite audit database has an incomplete audit chain schema");
  }
  const hasChainTables = auditHmacChainTables(db);
  const migrationsTable = db.prepare("SELECT type FROM sqlite_master WHERE name='schema_migrations'").get();
  if (migrationsTable && migrationsTable.type !== "table") {
    throw Error("SQLite audit database has an invalid migration schema");
  }
  const schemaVersion = migrationsTable
    ? db.prepare("SELECT MAX(version) AS version FROM schema_migrations").get()?.version
    : null;
  const strictMarker = db.prepare("SELECT type FROM sqlite_master WHERE name='rootark_strict_sync_audit_mode'").get();
  if (strictMarker && strictMarker.type !== "table") {
    throw Error("SQLite audit database has an invalid strict audit marker");
  }
  if (chainColumns === 0 && hasChainTables) {
    throw Error("SQLite audit database has an incomplete audit chain schema");
  }
  if (chainColumns === 0 && Number.isSafeInteger(schemaVersion) && schemaVersion >= 12) {
    throw Error("Audit integrity chain schema is missing after migration 12");
  }
  if (chainColumns === 0 && strictMarker
    && (!Number.isSafeInteger(schemaVersion) || schemaVersion < 1 || schemaVersion >= 12)) {
    throw Error("Strict SQLite restore is missing its audit chain schema");
  }
  if (chainColumns === chain.length && !hasChainTables) {
    throw Error("SQLite audit database has an incomplete audit chain schema");
  }
  // Migration 12 adds these fields; valid older backups project them as NULL.
  return [...required, ...chain.map((column) => columns.has(column) ? column : "NULL AS " + column)].join(", ");
}

function writeAuditChainState(db, state, key) {
  const signed = signAuditChainState(state, key);
  db.prepare(`INSERT INTO audit_chain_state (id, seq, head_hash, head_id, state_hmac)
    VALUES (1, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET seq=excluded.seq, head_hash=excluded.head_hash,
      head_id=excluded.head_id, state_hmac=excluded.state_hmac`)
    .run(signed.seq, signed.headHash, signed.headId, signed.stateHmac);
  return signed;
}

function collectAuditChainEntries(db, {
  allowDifferentChain = false, archivedLogs, pendingLogs, excludeIds = new Set(),
} = {}) {
  const entries = new Map();
  const add = (log, source) => {
    if (!log || typeof log.id !== "string" || !log.id || typeof log.eventType !== "string") {
      throw new Error("Audit integrity history contains an invalid event");
    }
    const previous = entries.get(log.id);
    if (!previous) {
      entries.set(log.id, { log, source });
      return;
    }
    if (!allowDifferentChain
      && (typeof previous.log.hmac === "string") !== (typeof log.hmac === "string")) {
      throw new Error("Audit integrity history contains an unchained duplicate event");
    }
    const same = allowDifferentChain
      ? sameAuditPayload(previous.log, log)
      : sameAuditEvidence(previous.log, log);
    if (!same) throw new Error("Audit integrity history contains divergent duplicate evidence");
    if (typeof previous.log.hmac !== "string" && typeof log.hmac === "string") {
      entries.set(log.id, { log, source });
    }
  };

  const rows = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
    target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
    FROM audit_logs`).all();
  for (const row of rows) if (!excludeIds.has(row.id)) add(rowToLog(row), "main");
  forEachMigratedJsonArchivedAudit((log) => {
    if (!excludeIds.has(log.id)) add(log, "migrated");
  }, db);
  for (const log of (archivedLogs === undefined ? loadArchivedAuditLogs().logs : archivedLogs)) {
    if (!excludeIds.has(log.id)) add(log, "archived");
  }
  const pending = pendingLogs === undefined ? pendingAudits() : pendingLogs;
  for (const log of pending) {
    if (!excludeIds.has(log.id) && (allowDifferentChain || typeof log.hmac === "string")) add(log, "pending");
  }
  return [...entries.values()];
}

function getAuditChainEventsById(db, ids) {
  const uniqueIds = [...new Set(ids)].filter((id) => typeof id === "string" && id);
  const events = new Map();
  const add = (id, log, source) => {
    if (!log || log.id !== id || typeof log.eventType !== "string") {
      throw new Error("Audit integrity history contains an invalid event");
    }
    const previous = events.get(id);
    if (!previous) {
      events.set(id, { log, source });
      return;
    }
    const left = previous.source === "main" ? normalizeMainAuditLog(previous.log) : previous.log;
    const right = source === "main" ? normalizeMainAuditLog(log) : log;
    if (!sameAuditEvidence(left, right)) {
      throw new Error("Audit integrity history contains divergent duplicate evidence");
    }
    if (typeof previous.log.hmac !== "string" && typeof log.hmac === "string") {
      events.set(id, { log, source });
    }
  };

  const findMain = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
    target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
    FROM audit_logs WHERE id=?`);
  const migrated = hasMigratedJsonArchive(db)
    ? db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`)
    : null;
  for (const id of uniqueIds) {
    const main = findMain.get(id);
    if (main) add(id, rowToLog(main), "main");
    const legacy = migrated?.get(id);
    if (legacy) {
      const log = JSON.parse(legacy.event);
      if (!log || log.id !== id || typeof log.eventType !== "string") {
        throw new Error("Invalid migrated JSON audit evidence");
      }
      add(id, log, "migrated");
    }
  }

  const filename = auditJournalPath();
  if (uniqueIds.length && fs.existsSync(filename)) {
    withPendingAuditDb((sidecar) => {
      const findArchived = sidecar.prepare("SELECT event FROM archived_audit WHERE id=?");
      const findPending = sidecar.prepare("SELECT event FROM pending_audit WHERE id=?");
      for (const id of uniqueIds) {
        for (const [query, source] of [[findArchived, "archived"], [findPending, "pending"]]) {
          const row = query.get(id);
          if (!row) continue;
          const log = JSON.parse(row.event);
          if (!log || log.id !== id || typeof log.eventType !== "string") {
            throw new Error("Invalid durable audit journal evidence");
          }
          add(id, log, source);
        }
      }
    });
  } else if (uniqueIds.length && isStrictSyncModeObserved()) {
    pendingAudits();
  }
  return events;
}

function verifyAuditHmacChainHead(db, key = getAuditHmacKey()) {
  try {
    if (isStrictSyncModeObserved() && !fs.existsSync(auditJournalPath())) {
      throw Object.assign(new Error("Strict audit sidecar missing"), {
        code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
      });
    }
    const state = readAuditChainState(db);
    if (!state) throw new Error("Audit integrity chain state missing");
    verifyAuditChainEnrollment(readAuditChainEnrollment(db), key);
    verifyAuditChainState(state, key);
    if (state.seq === 0) {
      if (state.headHash !== GENESIS_HASH || state.headId !== null) {
        throw new Error("Audit integrity chain genesis state is invalid");
      }
      return state;
    }
    const head = getAuditChainEventsById(db, [state.headId]).get(state.headId)?.log;
    if (!head) throw new Error("Audit integrity chain head event is missing");
    verifyAuditEvent(head, key);
    if (head.seq !== state.seq || head.hmac !== state.headHash || head.id !== state.headId) {
      throw new Error("Audit integrity chain state does not match its authenticated head");
    }
    return state;
  } catch (error) {
    if (error?.code === "AUDIT_INTEGRITY_FAILED" || error?.code === "AUDIT_HMAC_KEY_INVALID") throw error;
    throw Object.assign(new Error("Audit integrity verification failed", { cause: error }), {
      code: "AUDIT_INTEGRITY_FAILED",
    });
  }
}

function ensureAuditHmacChainForAppend(db) {
  const key = getAuditHmacKey();
  try {
    if (!readAuditChainState(db)) {
      if (db.inTransaction) return initializeAuditHmacChain(db, key);
      return db.transaction(() => initializeAuditHmacChain(db, key)).immediate();
    }
    return verifyAuditHmacChainHead(db, key);
  } catch (error) {
    if (error?.code === "AUDIT_INTEGRITY_FAILED" || error?.code === "AUDIT_HMAC_KEY_INVALID") throw error;
    throw Object.assign(new Error("Audit integrity verification failed", { cause: error }), {
      code: "AUDIT_INTEGRITY_FAILED",
    });
  }
}

function verifyAuditHmacChainSnapshot(db, key = getAuditHmacKey(), historyOptions = {}) {
  try {
    const state = readAuditChainState(db);
    if (!state) throw new Error("Audit integrity chain state missing");
    verifyAuditChainEnrollment(readAuditChainEnrollment(db), key);
    verifyAuditChainState(state, key);
    const history = collectAuditChainEntries(db, historyOptions);
    const head = verifyAuditChain(history.map(({ log }) => log), key);
    if (head.seq !== state.seq || head.headHash !== state.headHash || head.headId !== state.headId) {
      throw new Error("Audit integrity chain state does not match the persisted event history");
    }
    return { state, head, history };
  } catch (error) {
    if (error?.code === "AUDIT_INTEGRITY_FAILED") throw error;
    throw Object.assign(new Error("Audit integrity verification failed", { cause: error }), {
      code: "AUDIT_INTEGRITY_FAILED",
    });
  }
}

function verifyAuditHmacChain(db, key = getAuditHmacKey()) {
  return verifyAuditHmacChainSnapshot(db, key).state;
}

function verifyAuditHmacChainForRestore(db, archivedLogs = [], pendingLogs = []) {
  if (!auditHmacChainTables(db)) return null;
  const state = readAuditChainState(db);
  const strictMarker = db.prepare(`SELECT type FROM sqlite_master
    WHERE name='rootark_strict_sync_audit_mode'`).get();
  if (!state && !strictMarker) {
    const enrollment = readAuditChainEnrollment(db);
    // Migration 12 installs an uninitialized schema before the first audit append.
    if (enrollment?.id === 1 && enrollment.initialized === 0 && enrollment.enrollmentHmac === null) return null;
  }
  return verifyAuditHmacChainSnapshot(db, getAuditHmacKey(), { archivedLogs, pendingLogs }).state;
}

function initializeAuditHmacChain(db, key) {
  const enrollment = readAuditChainEnrollment(db);
  if (!enrollment) throw new Error("Audit integrity enrollment marker missing");
  const existingState = readAuditChainState(db);
  if (existingState) return verifyAuditHmacChain(db, key);
  if (enrollment.initialized !== 0 || enrollment.enrollmentHmac !== null) {
    throw new Error("Audit integrity chain state missing after enrollment");
  }

  const history = collectAuditChainEntries(db, { allowDifferentChain: true });
  history.sort((left, right) => String(left.log.timestamp || "").localeCompare(String(right.log.timestamp || ""))
    || left.log.id.localeCompare(right.log.id));

  let state = { seq: 0, headHash: GENESIS_HASH, headId: null };
  const signedById = new Map();
  for (const { log, source } of history) {
    // Main rows and deferred events use the main table's canonical shape.
    // Retained JSON and sidecar archives keep their original sparse payload.
    const event = source === "main" || source === "pending"
      ? normalizeMainAuditLog(withoutAuditChainMetadata(log))
      : withoutAuditChainMetadata(log);
    const signed = signAuditEvent(event, state.seq + 1, state.headHash, key);
    signedById.set(signed.id, signed);
    state = { seq: signed.seq, headHash: signed.hmac, headId: signed.id };
  }

  const updateMain = db.prepare("UPDATE audit_logs SET seq=?, prev_hash=?, hmac=? WHERE id=?");
  const mainIds = new Set(db.prepare("SELECT id FROM audit_logs").all().map(({ id }) => id));
  for (const id of mainIds) {
    const signed = signedById.get(id);
    if (signed) updateMain.run(signed.seq, signed.prevHash, signed.hmac, id);
  }

  if (hasMigratedJsonArchive(db)) {
    const update = db.prepare(`UPDATE ${MIGRATED_JSON_ARCHIVE} SET event=? WHERE id=?`);
    for (const { id } of db.prepare(`SELECT id FROM ${MIGRATED_JSON_ARCHIVE}`).all()) {
      const signed = signedById.get(id);
      if (signed) update.run(JSON.stringify(signed), id);
    }
  }

  if (fs.existsSync(auditJournalPath())) {
    withPendingAuditDb((sidecar) => {
      const update = sidecar.prepare("UPDATE archived_audit SET event=? WHERE id=?");
      const updatePending = sidecar.prepare("UPDATE pending_audit SET event=? WHERE id=?");
      sidecar.transaction(() => {
        for (const { id } of sidecar.prepare("SELECT id FROM archived_audit").all()) {
          const signed = signedById.get(id);
          if (signed) update.run(JSON.stringify(signed), id);
        }
        for (const { id } of sidecar.prepare("SELECT id FROM pending_audit").all()) {
          const signed = signedById.get(id);
          if (signed) updatePending.run(JSON.stringify(signed), id);
        }
      })();
    });
  }

  writeAuditChainState(db, state, key);
  const updated = db.prepare(`UPDATE audit_chain_enrollment
    SET initialized=1, enrollment_hmac=? WHERE id=1 AND initialized=0`).run(signAuditChainEnrollment(key));
  if (updated.changes !== 1) throw new Error("Audit integrity enrollment marker changed during initialization");
  return verifyAuditHmacChain(db, key);
}

function ensureAuditHmacChain(db) {
  const key = getAuditHmacKey();
  try {
    if (db.inTransaction) return initializeAuditHmacChain(db, key);
    if (readAuditChainState(db)) return verifyAuditHmacChain(db, key);
    return db.transaction(() => initializeAuditHmacChain(db, key)).immediate();
  } catch (error) {
    if (error?.code === "AUDIT_INTEGRITY_FAILED" || error?.code === "AUDIT_HMAC_KEY_INVALID") throw error;
    throw Object.assign(new Error("Audit integrity initialization failed", { cause: error }), {
      code: "AUDIT_INTEGRITY_FAILED",
    });
  }
}

function validateAuditHmacChainAtStartup() {
  if (!isDbEnabled()) return null;
  return ensureAuditHmacChain(getDb());
}

function reconcileAuditHmacChainState(db, archivedLogs, pendingLogs, { allowVerifiedExtension = false } = {}) {
  const key = getAuditHmacKey();
  let history;
  let head;
  if (allowVerifiedExtension) {
    const state = readAuditChainState(db);
    verifyAuditChainEnrollment(readAuditChainEnrollment(db), key);
    verifyAuditChainState(state, key);
    history = collectAuditChainEntries(db, { archivedLogs, pendingLogs });
    const sourceHistory = history.filter(({ log }) => log.seq <= state.seq);
    const sourceHead = verifyAuditChain(sourceHistory.map(({ log }) => log), key);
    if (sourceHead.seq !== state.seq || sourceHead.headHash !== state.headHash || sourceHead.headId !== state.headId) {
      throw Object.assign(new Error("Audit integrity verification failed"), { code: "AUDIT_INTEGRITY_FAILED" });
    }
    head = verifyAuditChain(history.map(({ log }) => log), key);
  } else {
    const verified = verifyAuditHmacChainSnapshot(db, key, { archivedLogs, pendingLogs });
    history = verified.history;
    head = verified.head;
  }
  const update = () => writeAuditChainState(db, head, key);
  if (db.inTransaction) return update();
  return db.transaction(update).immediate();
}

function signAuditRestoreEvidence(records) {
  if (!Array.isArray(records)) throw new TypeError("Audit restore evidence must be an array");
  if (records.length === 0) return records;
  const db = getDb();
  // Older auditless restore fixtures and pre-migration backups may have no
  // chain schema yet. Preserve their evidence until startup migrations can
  // enroll and sign it. A partial schema remains corruption and fails closed.
  if (!auditHmacChainTables(db)) {
    const strictMarker = db.prepare(`SELECT type FROM sqlite_master
      WHERE name='rootark_strict_sync_audit_mode'`).get();
    if (strictMarker) throw new Error("Strict SQLite restore is missing its audit chain schema");
    return records;
  }
  ensureAuditHmacChain(db);
  const key = getAuditHmacKey();
  const known = new Map(collectAuditChainEntries(db).map(({ log }) => [log.id, log]));
  const state = readAuditChainState(db);
  return records.map((record) => {
    const { log } = record;
    const existing = known.get(log?.id);
    if (existing) {
      if (!sameAuditEvidence(existing, log)) {
        throw new Error("Strict audit collision has divergent evidence");
      }
      return { ...record, log: existing };
    }
    const signed = signAuditEvent(normalizeMainAuditLog(withoutAuditChainMetadata(log)),
      state.seq + 1, state.headHash, key);
    state.seq = signed.seq;
    state.headHash = signed.hmac;
    state.headId = signed.id;
    known.set(signed.id, signed);
    return { ...record, log: signed };
  });
}

function appendMigratedJsonArchiveEventsToChain(db, importedLogs) {
  if (!Array.isArray(importedLogs) || !importedLogs.length) return;
  if (!readAuditChainState(db)) {
    ensureAuditHmacChain(db);
    return;
  }

  const key = getAuditHmacKey();
  verifyAuditChainEnrollment(readAuditChainEnrollment(db), key);
  const state = readAuditChainState(db);
  verifyAuditChainState(state, key);
  const target = new Set(importedLogs.map(({ id }) => id));
  const mainLookup = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
    target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
    FROM audit_logs WHERE id=?`);
  const archived = loadArchivedAuditLogs().logs;
  const archivedById = new Map(archived.map((log) => [log.id, log]));
  const pendingById = new Map(pendingAudits().filter((log) => typeof log.hmac === "string")
    .map((log) => [log.id, log]));
  const update = db.prepare(`UPDATE ${MIGRATED_JSON_ARCHIVE} SET event=? WHERE id=?`);

  for (const log of importedLogs) {
    const main = mainLookup.get(log.id);
    const mainLog = main && rowToLog(main);
    const archivedLog = archivedById.get(log.id);
    const existing = typeof mainLog?.hmac === "string" ? mainLog
      : typeof archivedLog?.hmac === "string" ? archivedLog : pendingById.get(log.id) || null;
    if (!existing) continue;
    if (!sameAuditPayload(existing, log)) throw new Error("Migrated JSON audit identity collision");
    update.run(JSON.stringify(existing), log.id);
    target.delete(log.id);
  }

  const history = collectAuditChainEntries(db, { excludeIds: target });
  const currentHead = verifyAuditChain(history.map(({ log }) => log), key);
  if (currentHead.seq !== state.seq || currentHead.headHash !== state.headHash || currentHead.headId !== state.headId) {
    throw new Error("Audit integrity chain state does not match before JSON archive migration");
  }

  const chain = { seq: state.seq, headHash: state.headHash, headId: state.headId };
  const pending = importedLogs.filter(({ id }) => target.has(id))
    .sort((left, right) => String(left.timestamp || "").localeCompare(String(right.timestamp || ""))
      || left.id.localeCompare(right.id));
  for (const log of pending) {
    const signed = signAuditEvent(log, chain.seq + 1, chain.headHash, key);
    update.run(JSON.stringify(signed), log.id);
    chain.seq = signed.seq;
    chain.headHash = signed.hmac;
    chain.headId = signed.id;
  }
  writeAuditChainState(db, chain, key);
  verifyAuditHmacChain(db, key);
}

function hasMainAuditTableForRestore(db) {
  const auditTable = db.prepare("SELECT type FROM sqlite_master WHERE name='audit_logs'").get();
  const strictMarker = db.prepare("SELECT type FROM sqlite_master WHERE name='rootark_strict_sync_audit_mode'").get();
  if (auditTable && auditTable.type !== "table") throw Error("Unexpected SQLite audit authority type during restore");
  if (!auditTable && strictMarker) throw Error("Strict SQLite restore is missing its audit authority");
  return Boolean(auditTable);
}

function loadAllAuditEvidenceForRestore() {
  // Unlike loadAuditLogs(), do NOT suppress pending/main rows that share an
  // archived ID. A divergent hidden row must abort restore, not be discarded.
  const db = getDb();
  const hasPrimary = hasMainAuditTableForRestore(db);
  if (hasPrimary) ensureAuditHmacChain(db);
  const primary = hasPrimary ? db.prepare(`
    SELECT id, event_type, severity, actor_username, actor_ip, target_type,
      target_id, action, result, timestamp, details_json, seq, prev_hash, hmac FROM audit_logs
  `).all().map((row) => ({ source: "main", log: rowToLog(row) })) : [];
  const pending = pendingAudits().map((log) => ({ source: "pending", log }));
  const archived = loadArchivedAuditLogs().logs.map((log) => ({ source: "archived", log }));
  return [...primary, ...pending, ...archived];
}

function loadAuditLogs(options = {}) {
  try {
    const db = getDb();
    const read = () => {
      if (options.forAppend === true) ensureAuditHmacChainForAppend(db);
      else ensureAuditHmacChain(db);
      const rows = db.prepare(`
      SELECT id, event_type, severity, actor_username, actor_ip, target_type, target_id,
        action, result, timestamp, details_json, seq, prev_hash, hmac
      FROM audit_logs
      ORDER BY timestamp ASC
    `).all();
      const logs = rows.map(rowToLog);
      const seen = new Map(logs.map((log) => [log.id, { log, main: true }]));
      for (const log of pendingAudits()) {
        const older = seen.get(log.id);
        if (older && !sameAuditEvidence(older.log, log, older.main)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        if (!older) { seen.set(log.id, { log, main: false }); logs.push(log); }
      }
      const archived = archivedAuditIds(logs.map(({ id }) => id));
      if (hasMigratedJsonArchive(db)) {
        const find = db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`);
        for (const { log, main } of seen.values()) {
          const legacy = find.get(log.id);
          if (!legacy) continue;
          const entry = JSON.parse(legacy.event);
          if (entry?.id !== log.id || !sameAuditEvidence(log, entry, main)) {
            throw Error("Migrated JSON audit identity collision");
          }
          archived.add(log.id);
        }
      }
      if (archived.size) withPendingAuditDb((sidecar) => {
        const find = sidecar.prepare("SELECT event FROM archived_audit WHERE id=?");
        for (const id of archived) {
          const row = find.get(id);
          const prior = seen.get(id);
          if (row && prior && !sameAuditEvidence(prior.log, JSON.parse(row.event), prior.main)) {
            throw Error("Strict audit collision has divergent evidence");
          }
        }
      });
      const activeLogs = logs.filter(({ id }) => !archived.has(id));
      activeLogs.sort((a, b) => String(a.timestamp || "").localeCompare(String(b.timestamp || "")));
      return { logs: activeLogs };
    };

    // Match the main-then-sidecar reservation order used by append and retention.
    return db.transaction(() => withPendingAuditDb((sidecar) => {
      const previous = activePendingAuditDb;
      activePendingAuditDb = sidecar;
      try {
        return sidecar.transaction(read).immediate();
      } finally {
        activePendingAuditDb = previous;
      }
    })).immediate();
  } catch (error) {
    if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
    throw error;
  }
}

function saveAuditLogsImpl(entries = {}) {
  assertNoStrictAuditRestore();
  assertNoLocalStrictSyncWriter();
  const db = getDb();
  const logs = Array.isArray(entries?.logs) ? entries.logs : [];
  const protectedAudit = isStrictSyncModeObserved();
  if (protectedAudit && !fs.existsSync(auditJournalPath())) {
    throw Object.assign(new Error("Enrolled strict audit journal missing"), {
      code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
    });
  }
  if (logs.length === 0 && canDeferEmptyAuditChainInitialization(db)) return;
  ensureAuditHmacChain(db);
  db.transaction(() => {
    assertNoStrictAuditRestore();
    // Reserve the primary writer before consulting the sidecar. Otherwise an
    // overlapping archive can prune after this snapshot check and be reinserted.
    // Probe only IDs relevant to the current main table/snapshot. Avoid
    // scanning 100k archive tombstones and issuing 100k DELETEs per request.
    const candidates = [...db.prepare("SELECT id FROM audit_logs").all().map(({ id }) => id),
      ...logs.map(({ id }) => id)];
    const archived = archivedAuditIds(candidates);
    const key = getAuditHmacKey();
    verifyAuditHmacChain(db, key);
    const knownEntries = new Map(collectAuditChainEntries(db).map((entry) => [entry.log.id, entry]));
    const chain = readAuditChainState(db);
    // Physical retention: every archive ID is already durably held on the
    // separate FULL journal, so the primary table need not grow forever.
    const archivedEvents = archived.size
      ? new Map(withPendingAuditDb((sidecar) => {
        const get = sidecar.prepare("SELECT event FROM archived_audit WHERE id=?");
        return [...archived].map((id) => [id, get.get(id)?.event]);
      }))
      : new Map();
    if (archived.size) {
      const find = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
        target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
        FROM audit_logs WHERE id=?`);
      for (const id of archived) {
        const active = find.get(id);
        if (active && (!archivedEvents.get(id)
          || !sameAuditEvidence(rowToLog(active), JSON.parse(archivedEvents.get(id)), true))) {
          throw Error("Strict audit collision has divergent evidence");
        }
      }
      const remove = db.prepare("DELETE FROM audit_logs WHERE id=?");
      for (const id of archived) remove.run(id);
    }
    // Audit is monotonic: callers often supply whole-table snapshots read
    // BEFORE another process committed a newer event. Blind DELETE+replace
    // makes a late stale snapshot irreversibly erase that event after its
    // sidecar has been acknowledged and cleared. Idempotent UPSERT retains
    // concurrently committed IDs even when absent from the passed snapshot.
    const insert = db.prepare(`
      INSERT INTO audit_logs (id, event_type, severity, actor_username, actor_ip, target_type, target_id,
        action, result, timestamp, details_json, seq, prev_hash, hmac)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(id) DO NOTHING
    `);

    const migrated = hasMigratedJsonArchive(db)
      ? db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`)
      : null;

    const incoming = new Map();
    for (const log of logs) {
      if (!log || typeof log.id !== "string" || !log.id) {
        throw new Error("Invalid audit event identity");
      }
      const previous = knownEntries.get(log?.id);
      if (previous) {
        if (!sameAuditEvidence(previous.log, log)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        if (previous.source === "pending") incoming.set(log.id, previous.log);
        continue;
      }
      const duplicate = incoming.get(log.id);
      if (duplicate) {
        if (!sameAuditPayload(duplicate, log)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        continue;
      }
      const legacy = migrated?.get(log.id);
      if (legacy) {
        const previous = JSON.parse(legacy.event);
        if (previous?.id !== log.id || !sameAuditEvidence(previous, log)) {
          throw Error("Migrated JSON audit identity collision");
        }
        continue;
      }
      if (archived.has(log.id)) {
        const archivedEvent = archivedEvents.get(log.id);
        if (!archivedEvent || !sameAuditEvidence(JSON.parse(archivedEvent), log)) {
          throw Error("Strict audit collision has divergent evidence");
        }
        continue;
      }
      incoming.set(log.id, log);
    }

    const newLogs = [...incoming.values()];
    newLogs.sort((left, right) => {
      const leftSigned = typeof left.hmac === "string";
      const rightSigned = typeof right.hmac === "string";
      if (leftSigned !== rightSigned) return leftSigned ? -1 : 1;
      if (leftSigned) return left.seq - right.seq;
      return String(left.timestamp || "").localeCompare(String(right.timestamp || ""))
        || String(left.id).localeCompare(String(right.id));
    });
    for (const log of newLogs) {
      let signed;
      if (typeof log.hmac === "string") {
        verifyAuditEvent(log, key);
        signed = log;
      } else {
        signed = signAuditEvent(normalizeMainAuditLog(withoutAuditChainMetadata(log)),
          chain.seq + 1, chain.headHash, key);
        chain.seq = signed.seq;
        chain.headHash = signed.hmac;
        chain.headId = signed.id;
      }
      const row = logToRow(signed);
      insert.run(
        row.id,
        row.eventType,
        row.severity,
        row.actorUsername,
        row.actorIp,
        row.targetType,
        row.targetId,
        row.action,
        row.result,
        row.timestamp,
        row.detailsJson,
        row.seq,
        row.prevHash,
        row.hmac
      );
    }
    writeAuditChainState(db, chain, key);
  }).immediate();
  // A crash after main commit but before sidecar removal is safe: load
  // deduplicates by id, and the next successful save can retry deletion.
  if (fs.existsSync(auditJournalPath())) {
    const committedIds = new Set(logs.map(({ id }) => id));
    try {
      // Reserve the primary writer BEFORE the sidecar writer. This is the
      // order used by the whole-restore drain and prevents a restore from
      // replacing the migrated archive after we prove a pending duplicate but
      // before its FULL-durable sidecar removal. The primary archive is never
      // modified by this cleanup; a crash before sidecar COMMIT simply retries.
      db.transaction(() => {
        assertNoStrictAuditRestore();
        const migrated = hasMigratedJsonArchive(db)
          ? db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`)
          : null;
        withPendingAuditDb((pending) => {
          const remove = pending.prepare("DELETE FROM pending_audit WHERE id=?");
          pending.transaction(() => {
            assertNoStrictAuditRestore();
            const getMain = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
              target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
              FROM audit_logs WHERE id=?`);
            const getArchived = pending.prepare("SELECT event FROM archived_audit WHERE id=?");
            const getPending = pending.prepare("SELECT event FROM pending_audit WHERE id=?");
            // Snapshot only IDs (<=4096), never up to 256 MiB of event bodies.
            // Fetch a payload lazily by indexed ID only if the candidate was
            // committed or has matching migrated-archive authority. Do not
            // iterate a live SELECT while deleting from that same table.
            for (const { id } of pending.prepare("SELECT id FROM pending_audit").all()) {
              const migratedRow = migrated?.get(id);
              if (!migratedRow && !committedIds.has(id)) continue;
              const pendingLog = JSON.parse(getPending.get(id).event);
              const mainRow = getMain.get(id);
              const archivedRow = getArchived.get(id);
              if (migratedRow) {
                const legacy = JSON.parse(migratedRow.event);
                if (legacy?.id !== id || pendingLog?.id !== id
                  || typeof legacy.eventType !== "string"
                  || !sameAuditEvidence(legacy, pendingLog)) {
                  throw Error("Migrated JSON audit identity collision during pending cleanup");
                }
              }
              if ((mainRow && !sameAuditEvidence(rowToLog(mainRow), pendingLog, true))
                || (archivedRow && !sameAuditEvidence(JSON.parse(archivedRow.event), pendingLog))) {
                throw Error("Strict audit collision has divergent evidence");
              }
              if (mainRow || archivedRow || migratedRow) remove.run(id);
            }
            assertNoStrictAuditRestore();
          })();
        });
      }).immediate();
    } catch (error) {
      const sqliteBusy = (value) => ["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"].includes(value);
      if (sqliteBusy(error?.code)
        || (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE" && sqliteBusy(error?.cause?.code))) {
        // Main audit event is already committed and durable. Cleanup is
        // idempotent: ONLY transient SQLite writer contention is deferrable.
        // A malformed schema or integrity error must never be suppressed.
        console.warn("Deferred non-destructive audit journal cleanup after SQLite contention");
      } else {
        throw error;
      }
    }
  }
}

function cleanupPendingAuditLogs(db, ids) {
  const candidates = [...ids];
  if (!candidates.length || !fs.existsSync(auditJournalPath())) return;
  try {
    db.transaction(() => {
      assertNoStrictAuditRestore();
      const migrated = hasMigratedJsonArchive(db)
        ? db.prepare(`SELECT event FROM ${MIGRATED_JSON_ARCHIVE} WHERE id=?`)
        : null;
      const getMain = db.prepare(`SELECT id, event_type, severity, actor_username, actor_ip,
        target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac
        FROM audit_logs WHERE id=?`);
      withPendingAuditDb((sidecar) => {
        const getPending = sidecar.prepare("SELECT event FROM pending_audit WHERE id=?");
        const getArchived = sidecar.prepare("SELECT event FROM archived_audit WHERE id=?");
        const remove = sidecar.prepare("DELETE FROM pending_audit WHERE id=?");
        sidecar.transaction(() => {
          assertNoStrictAuditRestore();
          for (const id of candidates) {
            const pending = getPending.get(id);
            if (!pending) continue;
            const pendingLog = JSON.parse(pending.event);
            const main = getMain.get(id);
            const archived = getArchived.get(id);
            const legacy = migrated?.get(id);
            if (legacy) {
              const event = JSON.parse(legacy.event);
              if (event?.id !== id || pendingLog?.id !== id
                || !sameAuditEvidence(event, pendingLog)) {
                throw Error("Migrated JSON audit identity collision during pending cleanup");
              }
            }
            if ((main && !sameAuditEvidence(rowToLog(main), pendingLog, true))
              || (archived && !sameAuditEvidence(JSON.parse(archived.event), pendingLog))) {
              throw Error("Strict audit collision has divergent evidence");
            }
            if (main || archived || legacy) remove.run(id);
          }
          assertNoStrictAuditRestore();
        })();
      });
    }).immediate();
  } catch (error) {
    const sqliteBusy = (value) => ["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"].includes(value);
    if (sqliteBusy(error?.code)
      || (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE" && sqliteBusy(error?.cause?.code))) {
      console.warn("Deferred non-destructive audit journal cleanup after SQLite contention");
      return;
    }
    throw error;
  }
}

function appendAuditLogs(logs = []) {
  if (!Array.isArray(logs)) throw new TypeError("Audit events must be an array");
  if (!logs.length) return [];
  try {
    assertNoStrictAuditRestore();
    assertNoLocalStrictSyncWriter();
    const db = getDb();
    ensureAuditHmacChainForAppend(db);
    const pending = pendingAudits();
    // Signed pending entries can be produced by restore reconciliation. Keep
    // that rare recovery path on the full verifier while ordinary deferred
    // request events use the bounded append path below.
    if (pending.some((log) => typeof log.hmac === "string")) {
      saveAuditLogs({ logs: [...pending, ...logs] });
      return logs.map(({ id }) => id);
    }

    const candidates = new Map();
    for (const log of [...pending, ...logs]) {
      if (!log || typeof log.id !== "string" || !log.id) {
        throw new Error("Invalid audit event identity");
      }
      const previous = candidates.get(log.id);
      if (previous) {
        if (!sameAuditPayload(previous, log)
          || (typeof previous.hmac === "string" && typeof log.hmac === "string"
            && !sameAuditEvidence(previous, log))) {
          throw Error("Strict audit collision has divergent evidence");
        }
        if (typeof previous.hmac !== "string" && typeof log.hmac === "string") {
          candidates.set(log.id, log);
        }
      } else {
        candidates.set(log.id, log);
      }
    }

    const ordered = [...candidates.values()].sort((left, right) => {
      const leftSigned = typeof left.hmac === "string";
      const rightSigned = typeof right.hmac === "string";
      if (leftSigned !== rightSigned) return leftSigned ? -1 : 1;
      if (leftSigned) return left.seq - right.seq;
      return String(left.timestamp || "").localeCompare(String(right.timestamp || ""))
        || String(left.id).localeCompare(String(right.id));
    });
    const settled = new Set();
    let appended = 0;
    db.transaction(() => {
      assertNoStrictAuditRestore();
      const key = getAuditHmacKey();
      let chain = ensureAuditHmacChainForAppend(db);
      const known = getAuditChainEventsById(db, ordered.map(({ id }) => id));
      const insert = db.prepare(`INSERT INTO audit_logs (id, event_type, severity, actor_username, actor_ip,
        target_type, target_id, action, result, timestamp, details_json, seq, prev_hash, hmac)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO NOTHING`);

      for (const candidate of ordered) {
        const previous = known.get(candidate.id);
        if (previous && previous.source !== "pending") {
          if (!sameAuditEvidence(previous.log, candidate, previous.source === "main")) {
            throw Error("Strict audit collision has divergent evidence");
          }
          if (typeof previous.log.hmac !== "string") {
            throw Object.assign(new Error("Audit integrity event is missing its HMAC"), {
              code: "AUDIT_INTEGRITY_FAILED",
            });
          }
          verifyAuditEvent(previous.log, key);
          settled.add(candidate.id);
          continue;
        }

        let event = candidate;
        if (previous?.source === "pending") {
          if (!sameAuditPayload(previous.log, candidate)) {
            throw Error("Strict audit collision has divergent evidence");
          }
          event = previous.log;
        }
        const signed = typeof event.hmac === "string"
          ? event
          : signAuditEvent(normalizeMainAuditLog(withoutAuditChainMetadata(event)),
            chain.seq + 1, chain.headHash, key);
        if (typeof event.hmac === "string") {
          verifyAuditEvent(signed, key);
          if (signed.seq !== chain.seq + 1 || signed.prevHash !== chain.headHash) {
            throw Object.assign(new Error("Pending audit event is outside the authenticated append point"), {
              code: "AUDIT_INTEGRITY_FAILED",
            });
          }
        }
        const row = logToRow(signed);
        const result = insert.run(row.id, row.eventType, row.severity, row.actorUsername, row.actorIp,
          row.targetType, row.targetId, row.action, row.result, row.timestamp, row.detailsJson,
          row.seq, row.prevHash, row.hmac);
        if (result.changes !== 1) {
          throw Error("Audit event changed while committing its authenticated append");
        }
        chain = { seq: signed.seq, headHash: signed.hmac, headId: signed.id };
        known.set(signed.id, { log: signed, source: "main" });
        settled.add(signed.id);
        appended += 1;
      }
      if (appended) writeAuditChainState(db, chain, key);
    }).immediate();

    cleanupPendingAuditLogs(db, settled);
    return [...settled];
  } catch (error) {
    if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
    throw error;
  }
}

function canDeferEmptyAuditChainInitialization(db) {
  let hasChainSchema;
  try { hasChainSchema = auditHmacChainTables(db); }
  catch (_) { return false; }
  if (!hasChainSchema || readAuditChainState(db)) return false;
  const enrollment = readAuditChainEnrollment(db);
  if (!enrollment || enrollment.initialized !== 0 || enrollment.enrollmentHmac !== null) return false;
  const auditTable = db.prepare("SELECT type FROM sqlite_master WHERE name='audit_logs'").get();
  if (auditTable?.type !== "table") return false;
  if (db.prepare("SELECT 1 FROM audit_logs LIMIT 1").get()) return false;
  if (hasMigratedJsonArchive(db)
    && db.prepare(`SELECT 1 FROM ${MIGRATED_JSON_ARCHIVE} LIMIT 1`).get()) return false;
  // This is an empty snapshot and no migrated duplicate can be retired. Let
  // a later read or non-empty save perform bounded chain initialization.
  return true;
}

function saveAuditLogs(entries = {}) {
  try {
    return saveAuditLogsImpl(entries);
  } catch (error) {
    if (isStrictSyncModeObserved()) throw sidecarUnavailable(error);
    throw error;
  }
}

module.exports = { loadAuditLogs, saveAuditLogs, appendAuditLogs, deferAuditLog, deferIfStrictSyncWriter,
  preparePendingAuditJournal, ensurePendingAuditDatabase, archiveAuditLogs, loadArchivedAuditLogs,
  normalizeMainAuditLog, hasMainAuditTableForRestore, mainAuditProjectionForRestore,
  loadAllAuditEvidenceForRestore, persistTerminalRestoreAudit,
  appendJsonArchiveLogs, writeJsonArchiveBackupSnapshot: jsonArchiveStore.writeJsonArchiveBackupSnapshot,
  rowToLog, withJsonAuditLock, readJsonAuditHistory, persistJsonAuditFile, MAX_DEFERRED_AUDITS,
  hasMigratedJsonArchive, forEachMigratedJsonArchivedAudit, migratedJsonArchiveEvent,
  reconcileAuditHmacChainState, verifyAuditHmacChainForRestore, signAuditRestoreEvidence,
  appendMigratedJsonArchiveEventsToChain,
  sameAuditEvidence, validateAuditHmacChainAtStartup };
