const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { isDeepStrictEqual } = require("node:util");
const { execFileSync } = require("node:child_process");
const Database = require("better-sqlite3");
const { resolveRuntimePath } = require("../src/runtime-paths");
const trashRepository = require("../repositories/trashRepository");
const { assertZk10LegacyBackupNotStrict } = require("../src/services/zk10LegacyBackupDeny");

const TRASH_STORAGE_DIR = resolveRuntimePath("data", "trash");
const REMOTE_LOCK_DIR = resolveRuntimePath("data", "trash-remote-locks");
const REMOTE_LOCK_COORDINATION_FILE = path.join(REMOTE_LOCK_DIR, ".coordination.sqlite");
const DEFAULT_MAX_REMOTE_ATTEMPTS = 25;
const MAX_REMOTE_BACKOFF_MS = 60 * 60 * 1000;

function getClock(clock) {
  if (typeof clock === "function") return clock;
  if (clock && typeof clock.now === "function") return () => clock.now();
  return () => Date.now();
}

function nowIso(clock) {
  return new Date(getClock(clock)()).toISOString();
}

function remoteState(item) {
  const state = item?.metadata?.remoteDeletion;
  if (!state) return null;
  if (state.state === "failed") return { ...state, state: "retry_wait" };
  return state;
}

function remoteIdentity(item, provider) {
  const folderId = item.originalFolderId || "root";
  if (item.itemType === "folder") {
    return {
      provider,
      kind: "prefix",
      prefixes: [`uploads/${folderId}`, `temp/${folderId}`],
    };
  }
  const objects = [item.originalFileName].filter(Boolean);
  for (const version of item.restoreMetadata?.versions?.versions || []) {
    if (version.storedAs && !objects.includes(version.storedAs)) objects.push(version.storedAs);
  }
  return { provider, kind: "object", folderId, area: "uploads", objects };
}

function failureCategory(error) {
  const code = String(error?.code || "");
  if (["not_found", "NoSuchKey", "notFound"].includes(code) || error?.missing === true) return "missing_object";
  if (["partial_delete", "partial_failure"].includes(code)) return "partial_failure";
  if (["configuration", "invalid_path", "invalid_prefix", "unsupported_provider"].includes(code)) return code;
  return "provider_error";
}

function backoffMs(attempts) {
  return Math.min(MAX_REMOTE_BACKOFF_MS, 1000 * (2 ** Math.max(0, attempts - 1)));
}

function transition(state, next, at, details = {}) {
  return {
    ...state,
    ...details,
    state: next,
    transitions: [...(Array.isArray(state.transitions) ? state.transitions : []), { state: next, at }],
  };
}

function lockFile(operationId) {
  return path.join(REMOTE_LOCK_DIR, `${safeName(operationId)}.lock`);
}

function isAlreadyPrivateOwnedPosixDirectory(directoryPath, owner) {
  const directory = fs.lstatSync(directoryPath, { bigint: true });
  if (!directory.isDirectory() || directory.isSymbolicLink() || directory.uid !== owner) {
    throw new Error("Remote deletion claim directory is unsafe");
  }
  // Existing owner-only write/search (0300) directories are legitimate and
  // require no migration; opening those with O_RDONLY would fail EACCES.
  return (directory.mode & 0o077n) === 0n;
}

function ensurePrivateOwnedPosixDirectory(directoryPath, parentPath) {
  // Never try to repair a child underneath a replaceable parent. Historical
  // installs often have both data/ and its lock directory at umask-0002 0775.
  const parent = fs.lstatSync(parentPath, { bigint: true });
  const owner = BigInt(process.getuid());
  if (!parent.isDirectory() || parent.isSymbolicLink() ||
      parent.uid !== owner || (parent.mode & 0o022n) !== 0n) {
    throw new Error("Remote deletion claim directory is unsafe");
  }
  try { fs.mkdirSync(directoryPath, { mode: 0o700 }); }
  catch (error) { if (error.code !== "EEXIST") throw error; }
  if (isAlreadyPrivateOwnedPosixDirectory(directoryPath, owner)) return;
  if (!fs.constants.O_NOFOLLOW || !fs.constants.O_DIRECTORY) {
    throw new Error("Remote deletion claim directory cannot be pinned");
  }

  // Pin the directory before inspecting the pathname. O_NOFOLLOW rejects a
  // substituted symlink at the kernel boundary rather than trusting lstat.
  const fd = fs.openSync(directoryPath,
    fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_DIRECTORY);
  try {
    const opened = fs.fstatSync(fd, { bigint: true });
    const named = fs.lstatSync(directoryPath, { bigint: true });
    if (!opened.isDirectory() || opened.isSymbolicLink() ||
        named.isSymbolicLink() || opened.uid !== owner ||
        opened.dev !== named.dev || opened.ino !== named.ino) {
      throw new Error("Remote deletion claim directory changed during migration");
    }
    if ((opened.mode & 0o077n) === 0n) return;
    fs.fchmodSync(fd, 0o700);
    const after = fs.fstatSync(fd, { bigint: true });
    const afterName = fs.lstatSync(directoryPath, { bigint: true });
    if (!after.isDirectory() || after.dev !== opened.dev ||
        after.ino !== opened.ino || after.dev !== afterName.dev ||
        after.ino !== afterName.ino || afterName.isSymbolicLink() ||
        (after.mode & 0o077n) !== 0n) {
      throw new Error("Remote deletion claim directory migration failed");
    }
  } finally {
    fs.closeSync(fd);
  }
}

function ensurePrivateRemoteClaimDirectory() {
  if (process.platform === "win32") {
    // A junction at data/ can redirect SQLite's main DB and WAL/SHM as well
    // as lock files. A pathname lstat alone is insufficient on Windows:
    // another SID with DELETE_CHILD/Modify may replace the ancestor after
    // inspection. Pin this authority to native owner-only ACL checks, and
    // create missing levels with a protected DACL at CreateDirectoryW time.
    const { ensureWindowsChunkUploadRoot } = require("./chunkUploadWindowsAcl");
    const { assertPrivateSqliteAuthorityDirectory } =
      require("../src/services/zk1PrivateSqlitePath");
    const dataDir = path.dirname(REMOTE_LOCK_DIR);
    const runtimeRoot = path.dirname(dataDir);
    const runtime = fs.lstatSync(runtimeRoot, { bigint: true });
    if (!runtime.isDirectory() || runtime.isSymbolicLink()) {
      throw new Error("Remote deletion claim directory is unsafe");
    }
    for (const directory of [dataDir, REMOTE_LOCK_DIR]) {
      try {
        const stat = fs.lstatSync(directory);
        if (!stat.isDirectory() || stat.isSymbolicLink()) {
          throw new Error("Remote deletion claim directory is unsafe");
        }
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
        // Native creation checks the full parent ACL before writing and
        // never adopts an untrusted replacement as a private authority.
        ensureWindowsChunkUploadRoot(directory);
      }
    }
    const data = fs.lstatSync(dataDir, { bigint: true });
    if (!data.isDirectory() || data.isSymbolicLink()) {
      throw new Error("Remote deletion claim directory is unsafe");
    }
    const directory = fs.lstatSync(REMOTE_LOCK_DIR, { bigint: true });
    const finalData = fs.lstatSync(dataDir, { bigint: true });
    if (!directory.isDirectory() || directory.isSymbolicLink()
        || !finalData.isDirectory() || finalData.isSymbolicLink()
        || finalData.dev !== data.dev || finalData.ino !== data.ino) {
      throw new Error("Remote deletion claim directory is unsafe");
    }
    // A fresh native ACL/ancestry verification is required on EVERY claim,
    // including with an existing coordinator DB, and before SQLite opens its
    // path-based database/WAL/SHM handles or any O_EXCL claim lock.
    try {
      assertPrivateSqliteAuthorityDirectory(REMOTE_LOCK_COORDINATION_FILE);
    } catch (strictError) {
      // Older versions used fs.mkdirSync(mode:0700), which leaves an NTFS
      // directory with an inherited (unprotected) DACL. Migrate ONLY when
      // native full-tree checks confirm owner/SYSTEM/Admin-only ACEs, real
      // paths and trusted ancestors. Never seal an untrusted Users:Modify
      // DACL or change permissions before these checks.
      const { verifyWindowsLocalWebDavTree, getWindowsChunkAclDescriptor } =
        require("./chunkUploadWindowsAcl");
      try {
        verifyWindowsLocalWebDavTree(REMOTE_LOCK_DIR);
        // Do not mutate a path whose ACL is already protected: its failed
        // strict admission has a different cause and must remain fail-closed.
        if (/D:P/.test(getWindowsChunkAclDescriptor(REMOTE_LOCK_DIR))) {
          throw strictError;
        }
        execFileSync("C:\\Windows\\System32\\icacls.exe",
          [REMOTE_LOCK_DIR, "/inheritance:d"], {
            stdio: "ignore", windowsHide: true, timeout: 12000,
          });
        // Fail closed if conversion, DACL, ancestor or a descendant changed.
        assertPrivateSqliteAuthorityDirectory(REMOTE_LOCK_COORDINATION_FILE);
      } catch (error) {
        throw new Error("Remote deletion claim directory needs a protected owner-only Windows ACL", {
          cause: error,
        });
      }
    }
    return;
  }
  const dataDir = path.dirname(REMOTE_LOCK_DIR);
  const runtimeRoot = path.dirname(dataDir);
  ensurePrivateOwnedPosixDirectory(dataDir, runtimeRoot);
  ensurePrivateOwnedPosixDirectory(REMOTE_LOCK_DIR, dataDir);
}

function withRemoteClaimCoordination(operation) {
  // A filesystem lease alone cannot safely reclaim an expired path: two
  // processes can both stat the old lock and erase a newer owner's claim.
  // SQLite's BEGIN IMMEDIATE serializes claim, stale recovery and release.
  ensurePrivateRemoteClaimDirectory();
  try {
    const file = fs.lstatSync(REMOTE_LOCK_COORDINATION_FILE);
    if (!file.isFile() || file.isSymbolicLink()) throw new Error("Remote deletion claim coordinator is unsafe");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const db = new Database(REMOTE_LOCK_COORDINATION_FILE);
  try {
    db.pragma("busy_timeout = 2000");
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = operation();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      try { db.exec("ROLLBACK"); } catch {}
      throw error;
    }
  } finally {
    try { if (db.inTransaction) db.exec("ROLLBACK"); } catch {}
    db.close();
  }
}

function releaseRemoteClaimUnlocked(claim) {
  if (!claim?.path) return;
  try {
    const current = fs.readFileSync(claim.path, "utf8");
    if (current === claim.token) fs.rmSync(claim.path, { force: true });
  } catch {
    // A missing lock is already released; never mask the operation result.
  }
}

function releaseRemoteClaim(claim) {
  if (!claim?.path) return;
  try { withRemoteClaimCoordination(() => releaseRemoteClaimUnlocked(claim)); }
  catch { /* Preserve the operation result; an unreleased lock is fail-closed. */ }
}

function claimRemoteDeletion({ item, clock, leaseMs = 60 * 1000, workerId = crypto.randomUUID() }) {
  const current = trashRepository.getTrashItem(item.id) || item;
  const previous = remoteState(current);
  if (!previous || !["pending", "retry_wait"].includes(previous.state)) return null;
  const now = getClock(clock)();
  const nextAt = new Date(previous.nextAttemptAt || 0).getTime();
  if (Number.isFinite(nextAt) && nextAt > now) return null;
  const operationId = previous.operationId || crypto.randomUUID();
  const token = `${workerId}:${crypto.randomUUID()}`;
  const target = lockFile(operationId);
  const at = new Date(now).toISOString();
  const saveClaim = () => {
    const fresh = trashRepository.getTrashItem(item.id);
    const update = (entry) => {
      const state = remoteState(entry);
      return { ...entry, metadata: { ...entry.metadata, remoteDeletion: transition(state,
        state.state, at, { operationId, leaseToken: token,
          leaseUntil: new Date(now + leaseMs).toISOString(), workerId }) } };
    };
    const saved = fresh
      ? trashRepository.saveRemoteDeletionIfExpectedLease(item.id,
        previous.leaseToken ?? null, operationId, update)
      : trashRepository.saveTrashItem(update(current));
    return saved?.metadata?.remoteDeletion?.leaseToken === token ? { item: saved, token, path: target } : null;
  };
  if (!trashRepository.usesSqliteTrashStore()) {
    // Legacy JSON read/compare/write is protected by the SAME coordination
    // mutex as lease-file reclaim. This path never acquires the application DB.
    return withRemoteClaimCoordination(() => {
      if (!reserveRemoteClaimPath(target, token, now, leaseMs)) return null;
      try {
        const claimed = saveClaim();
        if (!claimed) releaseRemoteClaimUnlocked({ path: target, token });
        return claimed;
      } catch (error) {
        releaseRemoteClaimUnlocked({ path: target, token });
        throw error;
      }
    });
  }
  // SQLite's claim-row CAS is atomic, but it is never nested under the
  // independent claim-coordination DB transaction (no lock inversion).
  if (!withRemoteClaimCoordination(() => reserveRemoteClaimPath(target, token, now, leaseMs))) return null;
  try {
    const claimed = saveClaim();
    if (!claimed) releaseRemoteClaim({ path: target, token });
    return claimed;
  } catch (error) {
    releaseRemoteClaim({ path: target, token });
    throw error;
  }
}

function createRemoteClaimExclusive(target, token) {
  // An exclusive create remains atomic even after a competing stale-lock
  // reclamation. Never reuse a pathname check as authority to overwrite it.
  const fd = fs.openSync(target, "wx", 0o600);
  try {
    fs.writeFileSync(fd, token, "utf8");
  } finally {
    // A failed token write must not strand a live writable descriptor.
    fs.closeSync(fd);
  }
}

function reserveRemoteClaimPath(target, token, now, leaseMs) {
  try {
    createRemoteClaimExclusive(target, token);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    try {
      const lockState = fs.lstatSync(target);
      if (!lockState.isFile() || lockState.isSymbolicLink()) return null;
      if (lockState.mtimeMs + leaseMs <= now) fs.rmSync(target, { force: true });
    } catch {
      return false;
    }
    try {
      createRemoteClaimExclusive(target, token);
    } catch {
      return false;
    }
  }
  return true;
}

function ensureTrashStorage() {
  fs.mkdirSync(TRASH_STORAGE_DIR, { recursive: true });
}

function safeName(name) {
  return path.basename(String(name || ""));
}

function lstatIfPresentSync(target, options) {
  try { return fs.lstatSync(target, options); }
  catch (error) {
    if (error && error.code === "ENOENT") return null;
    throw error;
  }
}

// Resolve Windows aliases by the actual filesystem entry, not JS Unicode case
// folding: an NTFS directory may be case-sensitive or have distinct hardlinks.
function resolvePhysicalFileName(directory, name) {
  const requested = safeName(name);
  if (process.platform !== "win32") return requested;
  let names;
  try { names = fs.readdirSync(directory); }
  catch (error) {
    if (error.code === "ENOENT") return requested;
    throw error;
  }
  if (names.includes(requested)) return requested;
  let identity;
  try { identity = fs.lstatSync(path.join(directory, requested), { bigint: true }); }
  catch (error) {
    if (error.code === "ENOENT") return requested;
    throw error;
  }
  if (identity.ino === 0n) throw new Error("Identidade fisica indisponivel");
  const matches = names.filter((entry) => {
    const actual = lstatIfPresentSync(path.join(directory, entry), { bigint: true });
    return actual !== null && actual.dev === identity.dev && actual.ino === identity.ino;
  });
  if (matches.length !== 1) throw new Error("Nome fisico ambiguo para exclusao");
  return matches[0];
}

function ensureInside(base, target) {
  const resolvedBase = path.resolve(base);
  const resolvedTarget = path.resolve(target);
  if (resolvedTarget !== resolvedBase && !resolvedTarget.startsWith(resolvedBase + path.sep)) {
    throw new Error("Caminho inseguro bloqueado");
  }
  return resolvedTarget;
}

function directorySize(dir) {
  if (!fs.existsSync(dir)) return 0;
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const filePath = path.join(dir, entry.name);
    if (entry.isDirectory()) total += directorySize(filePath);
    else if (entry.isFile()) total += fs.statSync(filePath).size;
  }
  return total;
}

function getAvailableRestoreName(destinationDir, originalName, occupied = new Set()) {
  const parsed = path.parse(safeName(originalName));
  let candidate = safeName(originalName);
  let index = 1;
  while (occupied.has(candidate) || fs.existsSync(path.join(destinationDir, candidate))) {
    candidate = `${parsed.name} (restored${index > 1 ? ` ${index}` : ""})${parsed.ext}`;
    index += 1;
  }
  return candidate;
}

function movePath(source, destination) {
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.renameSync(source, destination);
}

function removeEmptyTrashDirectory(directory) {
  try { fs.rmdirSync(directory); }
  catch (error) {
    if (error.code !== "ENOENT" && error.code !== "ENOTEMPTY") throw error;
  }
}

function captureTrashMoveIdentity(target, expectedKind) {
  const stat = lstatIfPresentSync(target, { bigint: true });
  if (!stat) return null;
  const kind = stat.isSymbolicLink() ? "symlink"
    : stat.isFile() ? "file"
      : stat.isDirectory() ? "directory" : "other";
  if ((expectedKind === "file" && !["file", "symlink"].includes(kind))
    || (expectedKind === "directory" && kind !== "directory")
    || stat.ino === 0n) {
    throw new Error("Trash move source identity is unavailable or ambiguous");
  }
  return { kind, dev: stat.dev.toString(), ino: stat.ino.toString() };
}

function matchesTrashMoveIdentity(stat, identity) {
  if (!stat || !identity || typeof identity !== "object") return false;
  const kind = stat.isSymbolicLink() ? "symlink"
    : stat.isFile() ? "file"
      : stat.isDirectory() ? "directory" : "other";
  return kind === identity.kind
    && stat.dev.toString() === identity.dev
    && stat.ino.toString() === identity.ino;
}

function sameTrashMoveRecord(left, right) {
  return Boolean(left && right && left.id === right.id
    && left.itemType === right.itemType
    && left.originalFolderId === right.originalFolderId
    && left.originalFileName === right.originalFileName
    && left.trashPath === right.trashPath);
}

function requireSafeFolderId(folderId) {
  if (typeof folderId !== "string" || !folderId || safeName(folderId) !== folderId
    || folderId === "." || folderId === ".." || folderId.includes("/") || folderId.includes("\\")) {
    throw new Error("Trash move recovery has an unsafe folder identity");
  }
  return folderId;
}

function pendingTrashPath(item, expectedRelativePath) {
  if (typeof item.id !== "string" || !item.id || safeName(item.id) !== item.id
    || item.id === "." || item.id === ".." || item.id.includes("/") || item.id.includes("\\")
    || item.trashPath !== expectedRelativePath) {
    throw new Error("Trash move recovery has an unsafe trash path");
  }
  return ensureInside(TRASH_STORAGE_DIR, path.join(TRASH_STORAGE_DIR, ...expectedRelativePath.split("/")));
}

function updateTrashMoveJournal(item, updates, description) {
  const current = trashRepository.getTrashItem(item.id);
  if (!current || current.status !== "move_pending" || !sameTrashMoveRecord(current, item)) {
    throw new Error("Trash move journal changed during recovery");
  }
  const journal = current.metadata?.trashMove || {};
  if (Object.entries(updates).every(([key, value]) => journal[key] === value)) return current;
  const next = {
    ...current,
    metadata: {
      ...current.metadata,
      trashMove: { ...journal, ...updates },
    },
  };
  try { return trashRepository.saveTrashItem(next); }
  catch (saveError) {
    let persisted;
    try { persisted = trashRepository.getTrashItem(item.id); }
    catch (readError) {
      throw new AggregateError([saveError, readError], `${description} could not be confirmed`);
    }
    if (persisted?.status === "move_pending" && sameTrashMoveRecord(persisted, item)
      && Object.entries(updates).every(([key, value]) => persisted.metadata?.trashMove?.[key] === value)) return persisted;
    throw new AggregateError([saveError], `${description} was not persisted`);
  }
}

function markTrashMoveRecoveryStarted(item) {
  return updateTrashMoveJournal(item, { recoveryStarted: true }, "Trash move recovery checkpoint");
}

function markTrashMoveMutationStarted(item) {
  return updateTrashMoveJournal(item, { mutationStarted: true }, "Trash move mutation checkpoint");
}

function markTrashMoveCapabilityRevocationStarted(item) {
  return updateTrashMoveJournal(item, { capabilityRevocationStarted: true },
    "Trash capability revocation checkpoint");
}

function removePendingTrashMove(item) {
  try {
    if (trashRepository.deleteTrashItemIfStatus(item.id, "move_pending")) return;
  } catch (deleteError) {
    let persisted;
    try { persisted = trashRepository.getTrashItem(item.id); }
    catch (readError) {
      throw new AggregateError([deleteError, readError], "Trash move journal removal could not be confirmed");
    }
    if (!persisted) return;
    throw deleteError;
  }
  if (!trashRepository.getTrashItem(item.id)) return;
  throw new Error("Trash move journal changed before recovery completed");
}

function fileMetadataEntries(loaders, folderId, fileName) {
  const key = `${folderId}/${fileName}`;
  return [
    ["permissions", key, loaders.loadFilePermissions, loaders.saveFilePermissions],
    ["expiration", key, loaders.loadFileExpirations, loaders.saveFileExpirations],
    ["versions", key, loaders.loadFileVersions, loaders.saveFileVersions],
    ["encryption", key, loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
  ];
}

function validateFileMetadataForRecovery(loaders, folderId, fileName, snapshot) {
  const pending = [];
  for (const [name, key, load, save] of fileMetadataEntries(loaders, folderId, fileName)) {
    const entries = load();
    const expected = snapshot?.[name] ?? null;
    const exists = Object.prototype.hasOwnProperty.call(entries, key) && entries[key] != null;
    if (exists && (expected === null || !isDeepStrictEqual(entries[key], expected))) {
      throw new Error("Trash move recovery found conflicting file metadata");
    }
    if (!exists && expected !== null) pending.push({ key, value: expected, entries, save });
  }
  return pending;
}

function applyFileMetadataRecovery(pending) {
  for (const { key, value, entries, save } of pending) {
    entries[key] = value;
    save(entries);
  }
}

function revokeFileLinksForRecovery(loaders, folderId, fileName, capabilityAliases = []) {
  const revokedNames = new Set([fileName, ...capabilityAliases]);
  const links = loaders.loadPublicLinks();
  for (const [token, link] of Object.entries(links)) {
    if ((link.folderId || "root") === folderId && revokedNames.has(link.fileName)) delete links[token];
  }
  loaders.savePublicLinks(links, {
    capabilityRevocation: { folderId, fileName, aliases: capabilityAliases },
  });
}

function validateFolderMetadataForRecovery(loaders, folderId, snapshot) {
  const pending = [];
  for (const [name, load, save] of [
    ["filePermissions", loaders.loadFilePermissions, loaders.saveFilePermissions],
    ["fileExpirations", loaders.loadFileExpirations, loaders.saveFileExpirations],
    ["fileVersions", loaders.loadFileVersions, loaders.saveFileVersions],
    ["encryptedFiles", loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
  ]) {
    const entries = load();
    const expected = snapshot?.[name] || {};
    for (const key of Object.keys(expected)) {
      if (!key.startsWith(`${folderId}/`)) {
        throw new Error("Trash move recovery journal contains metadata for another folder");
      }
    }
    for (const [key, value] of Object.entries(entries)) {
      if (key.startsWith(`${folderId}/`)
        && (!Object.prototype.hasOwnProperty.call(expected, key) || !isDeepStrictEqual(value, expected[key]))) {
        throw new Error("Trash move recovery found conflicting folder metadata");
      }
    }
    const missing = Object.entries(expected).filter(([key]) => !Object.prototype.hasOwnProperty.call(entries, key));
    if (missing.length) pending.push({ entries, save, missing });
  }
  return pending;
}

function applyFolderMetadataRecovery(pending) {
  for (const { entries, save, missing } of pending) {
    for (const [key, value] of missing) entries[key] = value;
    save(entries);
  }
}

function reconcileFileTrashMove(item, loaders) {
  const folderId = requireSafeFolderId(item.originalFolderId);
  const fileName = item.originalFileName;
  if (typeof fileName !== "string" || !fileName || safeName(fileName) !== fileName
    || fileName === "." || fileName === "..") {
    throw new Error("Trash move recovery has an unsafe file identity");
  }
  const journal = item.metadata?.trashMove;
  if (journal?.version !== 1 || journal.kind !== "file" || !journal.identity
    || !item.restoreMetadata || typeof item.restoreMetadata !== "object") {
    throw new Error("Trash move recovery journal is incomplete");
  }
  const expectedRelative = path.posix.join("files", item.id, fileName);
  const staged = pendingTrashPath(item, expectedRelative);
  const folder = loaders.loadFolders().find((entry) => entry.id === folderId);
  if (!folder) {
    throw new Error("Trash move recovery cannot prove the original folder path");
  }
  const uploadDir = typeof folder.uploadDir === "string" ? folder.uploadDir
    : resolveRuntimePath("uploads", folderId === "root" ? "" : folderId);
  const source = ensureInside(resolveRuntimePath("uploads"), path.join(uploadDir, fileName));
  const sourceStat = lstatIfPresentSync(source, { bigint: true });
  const stagedStat = lstatIfPresentSync(staged, { bigint: true });
  const sourceMatches = matchesTrashMoveIdentity(sourceStat, journal.identity);
  const stagedMatches = matchesTrashMoveIdentity(stagedStat, journal.identity);
  if (sourceStat && stagedStat) throw new Error("Trash move recovery is ambiguous: both file paths exist");
  if (sourceStat && !sourceMatches) throw new Error("Trash move recovery is ambiguous: original file identity changed");
  if (stagedStat && !stagedMatches) throw new Error("Trash move recovery is ambiguous: staged file identity changed");
  if (!sourceStat && !stagedStat) throw new Error("Trash move recovery is ambiguous: original file is missing");

  if (sourceStat && !stagedStat && journal.recoveryStarted !== true
    && journal.capabilityRevocationStarted !== true) {
    removeEmptyTrashDirectory(path.dirname(staged));
    removePendingTrashMove(item);
    return;
  }

  const metadataRecovery = validateFileMetadataForRecovery(
    loaders, folderId, fileName, item.restoreMetadata
  );
  const recovered = markTrashMoveRecoveryStarted(item);
  applyFileMetadataRecovery(metadataRecovery);
  if (journal.capabilityRevocationStarted === true) {
    revokeFileLinksForRecovery(loaders, folderId, fileName, journal.capabilityAliases || []);
  }
  if (stagedStat) {
    if (lstatIfPresentSync(source)) throw new Error("Trash move recovery destination changed before restore");
    movePath(staged, source);
  }
  const carried = carriedVersionsDir(item);
  if (carried) fs.rmSync(carried, { recursive: true, force: true });
  removeEmptyTrashDirectory(path.dirname(staged));
  removePendingTrashMove(recovered);
}

function inspectFolderMovePath(source, staged, expected) {
  if (!expected || typeof expected.existed !== "boolean") {
    throw new Error("Trash move recovery journal has invalid folder path evidence");
  }
  const sourceStat = lstatIfPresentSync(source, { bigint: true });
  const stagedStat = lstatIfPresentSync(staged, { bigint: true });
  if (!expected.existed) {
    if (sourceStat || stagedStat) throw new Error("Trash move recovery is ambiguous: unexpected folder directory exists");
    return { state: "absent", sourceStat, stagedStat };
  }
  if (sourceStat && stagedStat) throw new Error("Trash move recovery is ambiguous: both folder paths exist");
  if (sourceStat && matchesTrashMoveIdentity(sourceStat, expected.identity)) {
    return { state: "source", sourceStat, stagedStat };
  }
  if (stagedStat && matchesTrashMoveIdentity(stagedStat, expected.identity)) {
    return { state: "staged", sourceStat, stagedStat };
  }
  throw new Error("Trash move recovery is ambiguous: folder directory identity is missing or changed");
}

function reconcileFolderTrashMove(item, loaders) {
  const folderId = requireSafeFolderId(item.originalFolderId);
  const journal = item.metadata?.trashMove;
  if (journal?.version !== 1 || journal.kind !== "folder"
    || !journal.directories || !item.restoreMetadata?.folder) {
    throw new Error("Trash move recovery journal is incomplete");
  }
  if (item.restoreMetadata.folder.id !== folderId
    || (journal.originalFolderWasPublished === true && journal.originalFolderRecord?.id !== folderId)) {
    throw new Error("Trash move recovery journal has a mismatched folder identity");
  }
  const expectedRelative = path.posix.join("folders", item.id);
  const stagedRoot = pendingTrashPath(item, expectedRelative);
  const uploadsRoot = resolveRuntimePath("uploads");
  const tempRoot = resolveRuntimePath("temp");
  const uploadDir = ensureInside(uploadsRoot, path.join(uploadsRoot, folderId));
  const tempDir = ensureInside(tempRoot, path.join(tempRoot, folderId));
  const uploadState = inspectFolderMovePath(uploadDir, path.join(stagedRoot, "uploads"), journal.directories.uploads);
  const tempState = inspectFolderMovePath(tempDir, path.join(stagedRoot, "temp"), journal.directories.temp);
  const currentFolder = loaders.loadFolders().find((entry) => entry.id === folderId);
  const originalFolderRecord = journal.originalFolderRecord;
  if (journal.originalFolderWasPublished === true && !originalFolderRecord) {
    throw new Error("Trash move recovery journal has no original folder record");
  }
  if (currentFolder && journal.originalFolderWasPublished === true
    && !isDeepStrictEqual(currentFolder, originalFolderRecord)) {
    throw new Error("Trash move recovery found a conflicting folder record");
  }
  if (journal.originalFolderWasPublished !== true && currentFolder) {
    throw new Error("Trash move recovery found an unexpected folder record");
  }
  const metadataRecovery = validateFolderMetadataForRecovery(loaders, folderId, item.restoreMetadata);
  const requiresRecovery = journal.recoveryStarted === true || journal.mutationStarted === true
    || uploadState.state === "staged" || tempState.state === "staged";
  if (!requiresRecovery) {
    removeEmptyTrashDirectory(stagedRoot);
    removePendingTrashMove(item);
    return;
  }

  const recovered = markTrashMoveRecoveryStarted(item);
  applyFolderMetadataRecovery(metadataRecovery);
  if (journal.mutationStarted === true) {
    const links = loaders.loadPublicLinks();
    for (const [token, link] of Object.entries(links)) {
      if ((link.folderId || "root") === folderId) delete links[token];
    }
    loaders.savePublicLinks(links, { capabilityRevocation: { folderId } });
  }
  if (uploadState.state === "staged") {
    if (lstatIfPresentSync(uploadDir)) throw new Error("Trash move recovery upload destination changed before restore");
    movePath(path.join(stagedRoot, "uploads"), uploadDir);
  }
  if (tempState.state === "staged") {
    if (lstatIfPresentSync(tempDir)) throw new Error("Trash move recovery temp destination changed before restore");
    movePath(path.join(stagedRoot, "temp"), tempDir);
  }
  if (!currentFolder && journal.originalFolderWasPublished === true) {
    const folders = loaders.loadFolders();
    if (folders.some((entry) => entry.id === folderId)) {
      throw new Error("Trash move recovery folder record changed before publication");
    }
    loaders.saveFolders([...folders, originalFolderRecord]);
  }
  removeEmptyTrashDirectory(stagedRoot);
  removePendingTrashMove(recovered);
}

function reconcilePendingTrashItem(item, loaders) {
  if (item.status !== "move_pending") return;
  if (item.itemType === "file") return reconcileFileTrashMove(item, loaders);
  if (item.itemType === "folder") return reconcileFolderTrashMove(item, loaders);
  throw new Error("Trash move recovery journal has an unknown item type");
}

function reconcilePendingTrashMoves(loaders) {
  if (!loaders || typeof loaders.loadFolders !== "function") {
    throw new TypeError("Trash move recovery loaders are required");
  }
  const pending = trashRepository.listTrashItems({ status: "move_pending" });
  for (const item of pending) reconcilePendingTrashItem(item, loaders);
  return pending.length;
}

function buildFileRestoreRollbackMetadata(context) {
  const { folder, fileName, loaders } = context;
  const key = `${folder.id}/${fileName}`;
  return {
    permissions: loaders.loadFilePermissions()[key] || null,
    expiration: loaders.loadFileExpirations()[key] || null,
    versions: loaders.loadFileVersions()[key] || null,
    encryption: loaders.loadEncryptedFiles()[key] || null,
  };
}

function buildFileMetadata(context) {
  const { folder, fileName, loaders } = context;
  return {
    ...buildFileRestoreRollbackMetadata(context),
    publicLinks: Object.fromEntries(
      Object.entries(loaders.loadPublicLinks()).filter(([, link]) => (
        (link.folderId || "root") === folder.id && link.fileName === fileName
      ))
    ),
  };
}

function removeFileMetadata(context, capabilityAliases = []) {
  const { folder, fileName, loaders } = context;
  const key = `${folder.id}/${fileName}`;
  for (const [load, save] of [
    [loaders.loadFilePermissions, loaders.saveFilePermissions],
    [loaders.loadFileExpirations, loaders.saveFileExpirations],
    [loaders.loadFileVersions, loaders.saveFileVersions],
    [loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
  ]) {
    const entries = load();
    if (entries[key]) {
      delete entries[key];
      save(entries);
    }
  }

  const publicLinks = loaders.loadPublicLinks();
  const revokedNames = new Set([fileName, ...capabilityAliases]);
  for (const [token, link] of Object.entries(publicLinks)) {
    if ((link.folderId || "root") === folder.id && revokedNames.has(link.fileName)) {
      delete publicLinks[token];
    }
  }
  // The absence of a C-token from a legacy snapshot cannot revoke it: a
  // concurrent exchange may have minted it after the read. Explicit trash
  // revocation must name the resource, even when the snapshot was empty.
  loaders.savePublicLinks(publicLinks, {
    capabilityRevocation: { folderId: folder.id, fileName, aliases: capabilityAliases },
  });
}

function removeFolderMetadata({ folderId, loaders }) {
  for (const [load, save] of [
    [loaders.loadFilePermissions, loaders.saveFilePermissions],
    [loaders.loadFileExpirations, loaders.saveFileExpirations],
    [loaders.loadFileVersions, loaders.saveFileVersions],
    [loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
  ]) {
    const entries = load();
    let changed = false;
    for (const key of Object.keys(entries)) {
      if (key.startsWith(`${folderId}/`)) {
        delete entries[key];
        changed = true;
      }
    }
    if (changed) save(entries);
  }
}

function removeUnpublishedFolderRestore({ folderId }) {
  if (typeof folderId !== "string" || !folderId || folderId !== safeName(folderId)
    || folderId === "." || folderId === ".." || folderId === "root") {
    throw new Error("Folder restore destination ownership is uncertain");
  }
  for (const area of ["uploads", "temp"]) {
    const areaRoot = resolveRuntimePath(area);
    const destination = ensureInside(areaRoot, resolveRuntimePath(area, folderId));
    if (destination === path.resolve(areaRoot)) {
      throw new Error("Folder restore destination ownership is uncertain");
    }
    const rootStat = lstatIfPresentSync(areaRoot);
    if (rootStat && (!rootStat.isDirectory() || rootStat.isSymbolicLink())) {
      throw new Error("Folder restore destination root is unsafe");
    }
    const destinationStat = lstatIfPresentSync(destination);
    if (!destinationStat) continue;
    if (!destinationStat.isDirectory() || destinationStat.isSymbolicLink()) {
      throw new Error("Folder restore destination ownership is uncertain");
    }
    fs.rmSync(destination, { recursive: true });
    if (lstatIfPresentSync(destination)) {
      throw new Error("Folder restore destination cleanup was incomplete");
    }
  }
}

function restoreFileMetadata(context, metadata, restoredName) {
  const { folder, loaders } = context;
  const key = `${folder.id}/${restoredName}`;
  if (metadata.permissions) {
    const entries = loaders.loadFilePermissions();
    entries[key] = { ...metadata.permissions, fileName: restoredName, folderId: folder.id };
    loaders.saveFilePermissions(entries);
  }
  if (metadata.expiration) {
    const entries = loaders.loadFileExpirations();
    entries[key] = { ...metadata.expiration, fileName: restoredName, folderId: folder.id };
    loaders.saveFileExpirations(entries);
  }
  if (metadata.versions) {
    const entries = loaders.loadFileVersions();
    entries[key] = { ...metadata.versions, fileName: restoredName, folderId: folder.id };
    loaders.saveFileVersions(entries);
  }
  if (metadata.encryption) {
    const entries = loaders.loadEncryptedFiles();
    entries[key] = { ...metadata.encryption, fileName: restoredName, folderId: folder.id };
    loaders.saveEncryptedFiles(entries);
  }
}

function restoreFileMetadataSnapshot(context, metadata, restoredName, changedMetadata) {
  const { folder, loaders } = context;
  const key = `${folder.id}/${restoredName}`;
  for (const [name, load, save] of [
    ["permissions", loaders.loadFilePermissions, loaders.saveFilePermissions],
    ["expiration", loaders.loadFileExpirations, loaders.saveFileExpirations],
    ["versions", loaders.loadFileVersions, loaders.saveFileVersions],
    ["encryption", loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
  ]) {
    if (!changedMetadata[name]) continue;
    const entries = load();
    if (metadata[name]) entries[key] = metadata[name];
    else delete entries[key];
    save(entries);
  }
}

function saveTrashMoveIntentOrConfirm(item) {
  try { return trashRepository.saveTrashItem(item); }
  catch (saveError) {
    let persisted;
    try { persisted = trashRepository.getTrashItem(item.id); }
    catch (readError) {
      throw new AggregateError([saveError, readError], "Trash move intent state could not be checked");
    }
    if (persisted?.status === "move_pending" && sameTrashMoveRecord(persisted, item)
      && saveError.trashRegistryDirectorySyncFailed !== true) return persisted;
    throw saveError;
  }
}

function saveTrashItemOrRollback(item, loaders, pendingItem) {
  try {
    return trashRepository.saveTrashItem(item);
  } catch (saveError) {
    let persisted;
    try {
      persisted = trashRepository.getTrashItem(item.id);
    } catch (readError) {
      throw new AggregateError([saveError, readError],
        "Trash registry save failed and the record state could not be checked");
    }
    if (persisted) {
      if (persisted.id === item.id && persisted.status === item.status
        && persisted.itemType === item.itemType && persisted.trashPath === item.trashPath
        && persisted.originalFolderId === item.originalFolderId
        && persisted.originalFileName === item.originalFileName) return persisted;
      if (persisted.status !== "move_pending" || !sameTrashMoveRecord(persisted, pendingItem)) {
        throw new AggregateError([saveError], "Trash registry save failed with an inconsistent record");
      }
    } else {
      try { persisted = saveTrashMoveIntentOrConfirm(pendingItem); }
      catch (intentError) {
        throw new AggregateError([saveError, intentError], "Trash registry save failed and its move intent could not be restored");
      }
    }
    try {
      reconcilePendingTrashItem(persisted, loaders);
    } catch (rollbackError) {
      throw new AggregateError([saveError, rollbackError],
        "Trash registry save and rollback failed");
    }
    throw saveError;
  }
}

function moveFileToTrash({ folder, fileName, deletedBy, deleterSessionVersion, loaders, expectedCanonicalName = null }) {
  ensureTrashStorage();
  const cleanName = resolvePhysicalFileName(folder.uploadDir, fileName);
  if (expectedCanonicalName !== null && cleanName !== expectedCanonicalName) {
    throw new Error("Arquivo mudou de identidade antes da exclusao");
  }
  const sourcePath = ensureInside(folder.uploadDir, path.join(folder.uploadDir, cleanName));
  const missingSource = () => {
    const error = new Error("Arquivo nao encontrado");
    error.code = "TRASH_SOURCE_MISSING";
    return error;
  };
  if (!fs.existsSync(sourcePath)) throw missingSource();
  const id = crypto.randomUUID();
  const trashRelative = path.posix.join("files", id, cleanName);
  const trashPath = path.join(TRASH_STORAGE_DIR, "files", id, cleanName);
  const metadata = buildFileMetadata({ folder, fileName: cleanName, loaders });
  let size;
  try { size = fs.statSync(sourcePath).size; }
  catch (error) {
    if (error.code === "ENOENT") throw missingSource();
    throw error;
  }
  // The old database may contain valid grants under a filename alias. Prove
  // each alias resolves to THIS live NTFS entry before moving the source; after
  // rename there is no pathname evidence left to classify Unicode spellings.
  const capabilityAliases = [];
  if (process.platform === "win32") {
    // Enumerate once. Each legacy grant is checked against the requested
    // pathname using OS file identity, not a per-grant full directory scan.
    const physicalNames = fs.readdirSync(folder.uploadDir);
    const exactNames = new Set(physicalNames);
    const sourceIdentity = lstatIfPresentSync(sourcePath, { bigint: true });
    if (!sourceIdentity) throw missingSource();
    if (sourceIdentity.ino === 0n) throw new Error("Identidade fisica indisponivel");
    const aliases = new Set();
    for (const link of Object.values(loaders.loadPublicLinks())) {
      if ((link.folderId || "root") !== folder.id
        || typeof link.fileName !== "string" || link.fileName === cleanName
        || safeName(link.fileName) !== link.fileName
        || exactNames.has(link.fileName) || aliases.has(link.fileName)) continue;
      let candidate;
      try { candidate = fs.lstatSync(path.join(folder.uploadDir, link.fileName), { bigint: true }); }
      catch (error) {
        if (error.code === "ENOENT") continue;
        throw error;
      }
      if (candidate.dev === sourceIdentity.dev && candidate.ino === sourceIdentity.ino) {
        aliases.add(link.fileName);
      }
    }
    if (aliases.size) {
      // Multiple real directory entries may be hardlinks to the same inode.
      // A non-exact alias cannot safely select one of them for revocation.
      const identityEntries = physicalNames.filter((name) => {
        const entry = lstatIfPresentSync(path.join(folder.uploadDir, name), { bigint: true });
        return entry !== null && entry.dev === sourceIdentity.dev && entry.ino === sourceIdentity.ino;
      });
      if (identityEntries.length !== 1 || identityEntries[0] !== cleanName) {
        throw new Error("Nome fisico ambiguo para exclusao");
      }
      capabilityAliases.push(...aliases);
    }
  }
  const identity = captureTrashMoveIdentity(sourcePath, "file");
  if (!identity) throw missingSource();
  const trashItem = {
    id,
    itemType: "file",
    originalFolderId: folder.id,
    originalFolderName: folder.name,
    originalFileName: cleanName,
    storedFileName: cleanName,
    originalPath: `${folder.id}/${cleanName}`,
    trashPath: trashRelative,
    deletedBy,
    deletedAt: new Date().toISOString(),
    sizeBytes: size,
    metadata: { folderName: folder.name, deleterSessionVersion },
    restoreMetadata: metadata,
    status: "trashed",
  };
  const pendingItem = {
    ...trashItem,
    status: "move_pending",
    metadata: {
      ...trashItem.metadata,
      trashMove: {
        version: 1,
        kind: "file",
        identity,
        capabilityAliases,
      },
    },
  };
  // Names nobody else claims leave the folder once the item is safely recorded.
  const releasable = unclaimedNames(trashItem, loaders, plainVersionNames(trashItem), isSameStoredObject, { moving: true });
  const persistedIntent = saveTrashMoveIntentOrConfirm(pendingItem);
  try { movePath(sourcePath, trashPath); }
  catch (error) {
    const sourceAfterFailure = lstatIfPresentSync(sourcePath);
    const stagedAfterFailure = lstatIfPresentSync(trashPath);
    if (error.code === "ENOENT" && !sourceAfterFailure && !stagedAfterFailure) {
      removeEmptyTrashDirectory(path.dirname(trashPath));
      removePendingTrashMove(persistedIntent);
      throw missingSource();
    }
    try { reconcilePendingTrashItem(persistedIntent, loaders); }
    catch (recoveryError) {
      throw new AggregateError([error, recoveryError], "File trash move and recovery failed");
    }
    if (error.code === "ENOENT") throw missingSource();
    throw error;
  }
  const mutationIntent = markTrashMoveCapabilityRevocationStarted(persistedIntent);
  removeFileMetadata({ folder, fileName: cleanName, loaders }, capabilityAliases);
  let carried;
  try { carried = new Set(carryVersionFiles(trashItem, [folder.uploadDir])); }
  catch (error) {
    reconcilePendingTrashItem(mutationIntent, loaders);
    throw error;
  }
  const saved = saveTrashItemOrRollback(trashItem, loaders, mutationIntent);
  for (const name of releasable) {
    if (!carried.has(name)) continue;
    // A leftover copy is harmless; the item already holds its own.
    try { fs.rmSync(path.join(folder.uploadDir, name), { force: true }); }
    catch (error) { console.error("[trash] version cleanup failed:", error.code || "operational_failure"); }
  }
  return saved;
}

function moveFolderToTrash({ folder, deletedBy, deleterSessionVersion, loaders }) {
  ensureTrashStorage();
  if (!folder || folder.isRoot || folder.id === "root") throw new Error("A pasta padrao nao pode ir para lixeira");
  const folderId = requireSafeFolderId(folder.id);
  const id = crypto.randomUUID();
  const uploadDir = ensureInside(resolveRuntimePath("uploads"), folder.uploadDir);
  const tempDir = ensureInside(resolveRuntimePath("temp"), folder.tempDir);
  const trashFolderDir = path.join(TRASH_STORAGE_DIR, "folders", id);
  const trashUploads = path.join(trashFolderDir, "uploads");
  const trashTemp = path.join(trashFolderDir, "temp");
  const size = directorySize(uploadDir);
  const foldersBefore = loaders.loadFolders();
  const folderIndex = foldersBefore.findIndex((item) => item.id === folder.id);
  const originalFolder = foldersBefore[folderIndex] || folder;
  const directories = {
    uploads: captureTrashMoveIdentity(uploadDir, "directory"),
    temp: captureTrashMoveIdentity(tempDir, "directory"),
  };
  const folderMetadata = {
    folder,
    filePermissions: Object.fromEntries(Object.entries(loaders.loadFilePermissions()).filter(([key]) => key.startsWith(`${folder.id}/`))),
    fileExpirations: Object.fromEntries(Object.entries(loaders.loadFileExpirations()).filter(([key]) => key.startsWith(`${folder.id}/`))),
    fileVersions: Object.fromEntries(Object.entries(loaders.loadFileVersions()).filter(([key]) => key.startsWith(`${folder.id}/`))),
    encryptedFiles: Object.fromEntries(Object.entries(loaders.loadEncryptedFiles()).filter(([key]) => key.startsWith(`${folder.id}/`))),
  };
  const trashItem = {
    id,
    itemType: "folder",
    originalFolderId: folderId,
    originalFolderName: folder.name,
    originalFileName: folder.name,
    storedFileName: folderId,
    originalPath: folderId,
    trashPath: path.posix.join("folders", id),
    deletedBy,
    deletedAt: new Date().toISOString(),
    sizeBytes: size,
    metadata: { folderName: folder.name, deleterSessionVersion },
    restoreMetadata: folderMetadata,
    status: "trashed",
  };
  const pendingItem = {
    ...trashItem,
    status: "move_pending",
    metadata: {
      ...trashItem.metadata,
      trashMove: {
        version: 1,
        kind: "folder",
        directories: {
          uploads: { existed: Boolean(directories.uploads), identity: directories.uploads },
          temp: { existed: Boolean(directories.temp), identity: directories.temp },
        },
        originalFolderWasPublished: folderIndex >= 0,
        originalFolderRecord: folderIndex >= 0 ? originalFolder : null,
      },
    },
  };
  const persistedIntent = saveTrashMoveIntentOrConfirm(pendingItem);
  try {
    for (const [source, destination, expected] of [
      [uploadDir, trashUploads, directories.uploads],
      [tempDir, trashTemp, directories.temp],
    ]) {
      if (!expected) continue;
      if (!matchesTrashMoveIdentity(lstatIfPresentSync(source, { bigint: true }), expected)
        || lstatIfPresentSync(destination)) {
        throw new Error("Original folder paths changed before trash move");
      }
      movePath(source, destination);
    }
  } catch (moveError) {
    try { reconcilePendingTrashItem(persistedIntent, loaders); }
    catch (rollbackError) {
      throw new AggregateError([moveError, rollbackError], "Folder trash move and recovery failed");
    }
    throw moveError;
  }
  const mutationIntent = markTrashMoveMutationStarted(persistedIntent);
  loaders.saveFolders(loaders.loadFolders().filter((item) => item.id !== folder.id));
  const publicLinks = loaders.loadPublicLinks();
  for (const [token, link] of Object.entries(publicLinks)) {
    if ((link.folderId || "root") === folder.id) {
      delete publicLinks[token];
    }
  }
  loaders.savePublicLinks(publicLinks, {
    capabilityRevocation: { folderId: folder.id },
  });
  removeFolderMetadata({ folderId, loaders });
  return saveTrashItemOrRollback(trashItem, loaders, mutationIntent);
}

function getTrashAbsolutePath(item) {
  return ensureInside(TRASH_STORAGE_DIR, path.join(TRASH_STORAGE_DIR, String(item.trashPath || "")));
}

// Provider keys a restore must not take: everything listed there except this
// file's own leftovers that no live file has claimed since.
function occupiedRemoteNames(item, folder, loaders, remoteNames) {
  if (!remoteNames) return new Set();
  const own = new Set(folder.id === item.originalFolderId ? [item.originalFileName, ...plainVersionNames(item)] : []);
  const prefix = `${folder.id}/`;
  const live = new Set(Object.keys(loaders.loadFilePermissions())
    .filter((key) => key.startsWith(prefix)).map((key) => key.slice(prefix.length)));
  // Earlier releases left a trashed file's history in the catalog.
  const staleKey = own.size && !hasLiveReplacement(item, loaders) ? `${prefix}${item.originalFileName}` : null;
  for (const [key, history] of Object.entries(loaders.loadFileVersions())) {
    if (!key.startsWith(prefix) || key === staleKey) continue;
    for (const name of [key.slice(prefix.length), ...historyNames(history)]) live.add(name);
  }
  return new Set([...remoteNames].filter((name) => !own.has(name) || live.has(name)));
}

// publish(folderId, names) must durably queue the provider copies of a file that
// is restored, and return { rollback }. remoteNames lists the destination
// folder at the provider.
function restoreFile({ item, folder, restoredBy, loaders, publish = null, remoteNames = null }) {
  if (item.metadata?.permanentDeletion?.state === "pending") {
    throw new Error("File permanent deletion is pending");
  }
  cancelRemoteDeletion(item, "restored");
  const sourcePath = getTrashAbsolutePath(item);
  const destinationDir = folder.uploadDir;
  const occupied = occupiedRemoteNames(item, folder, loaders, remoteNames);
  const restoredName = getAvailableRestoreName(destinationDir, item.originalFileName, occupied);
  const context = { folder, loaders };
  const previousMetadata = buildFileRestoreRollbackMetadata({ folder, fileName: restoredName, loaders });
  const created = [];
  let metadata = item.restoreMetadata || {};
  const previousItem = { status: item.status, restoredBy: item.restoredBy, restoredAt: item.restoredAt, metadata: item.metadata };
  const destination = path.join(destinationDir, restoredName);
  let moved = false;
  let publication = null;
  let saved;
  try {
    const foreign = foreignVersionNames(item, loaders);
    metadata = { ...metadata, versions: placeRestoredVersions(item, folder, restoredName, created, occupied, foreign) };
    restoreFileMetadata(context, metadata, restoredName);
    movePath(sourcePath, destination);
    moved = true;
    // Even in place: the provider keys may have been reused and deleted since.
    if (publish) {
      publication = publish(folder.id, [...new Set([restoredName,
        ...(metadata.versions?.versions || []).map((version) => version.storedAs)])]
        .filter((name) => isRegularFile(path.join(destinationDir, name))));
    }
    item.status = "restored";
    item.restoredBy = restoredBy;
    item.restoredAt = new Date().toISOString();
    item.metadata = { ...item.metadata, restoredName };
    saved = trashRepository.saveTrashItem(item);
  } catch (restoreError) {
    Object.assign(item, previousItem);
    try {
      publication?.rollback();
      if (moved) movePath(destination, sourcePath);
      for (const file of created) fs.rmSync(file, { force: true });
      restoreFileMetadataSnapshot(context, previousMetadata, restoredName, metadata);
    } catch (rollbackError) {
      throw new AggregateError([restoreError, rollbackError],
        "File restore and metadata rollback failed");
    }
    throw restoreError;
  }
  // The restore is already saved: a leftover private copy must not fail it.
  const carried = carriedVersionsDir(item);
  try {
    if (carried) fs.rmSync(carried, { recursive: true, force: true });
  } catch (error) {
    console.error("Trash version cleanup failed:", error.code || "UNKNOWN");
  }
  return saved;
}

function listOtherTrashRestoreDestinationIds(itemId) {
  return new Set(trashRepository.listTrashItems({ status: "trashed" })
    .filter((candidate) => candidate.id !== itemId && candidate.itemType === "folder")
    .map((candidate) => candidate.metadata?.restoredFolderId)
    .filter((folderId) => typeof folderId === "string" && folderId));
}

function restoreFolder({ item, restoredBy, loaders, getDefaultFolder }) {
  if (item.metadata?.permanentDeletion?.state === "pending") {
    throw new Error("Folder permanent deletion is pending");
  }
  const reservedFolderIds = listOtherTrashRestoreDestinationIds(item.id);
  if (item.metadata?.restoredFolderId && reservedFolderIds.has(item.metadata.restoredFolderId)) {
    throw new Error("Folder restore destination is claimed by another trashed folder");
  }
  // Folder ids become path segments below; a tampered record must not escape them.
  for (const id of [(item.restoreMetadata?.folder || { id: item.originalFolderId }).id, item.metadata?.restoredFolderId]) {
    if (id !== undefined && (typeof id !== "string" || !id || id === "." || id === ".." || /[\\/\0]/.test(id))) {
      throw new Error("Invalid trashed folder id");
    }
  }
  cancelRemoteDeletion(item, "restored");
  const trashPath = getTrashAbsolutePath(item);
  const metadata = item.restoreMetadata || {};
  const folder = metadata.folder || {
    id: item.originalFolderId,
    name: item.originalFolderName,
    createdBy: restoredBy,
    createdAt: new Date().toISOString(),
    allowedUsers: [],
    isRoot: false,
  };
  const folders = loaders.loadFolders();
  let restoredFolderId = item.metadata?.restoredFolderId;
  let restoreDestinationOwner = item.metadata?.restoreDestinationOwner;
  let destinationReservedNow = false;
  const destinationIsUsed = (id) => folders.some((entry) => entry.id === id)
    || reservedFolderIds.has(id)
    || lstatIfPresentSync(resolveRuntimePath("uploads", id)) !== null
    || lstatIfPresentSync(resolveRuntimePath("temp", id)) !== null;
  if (!restoredFolderId) {
    let restoredAt = Date.now();
    if (destinationIsUsed(folder.id)) {
      do {
        restoredFolderId = `${folder.id}-restored-${restoredAt}`;
        restoredAt += 1;
      } while (destinationIsUsed(restoredFolderId));
    } else {
      restoredFolderId = folder.id;
    }
    restoreDestinationOwner = { folderId: restoredFolderId, itemId: item.id };
    destinationReservedNow = true;
  }
  if (restoreDestinationOwner && (restoreDestinationOwner.folderId !== restoredFolderId
    || (restoreDestinationOwner.itemId && restoreDestinationOwner.itemId !== item.id))) {
    throw new Error("Folder restore destination ownership is uncertain");
  }
  const restoredFolder = restoredFolderId === folder.id
    ? folder
    : { ...folder, id: restoredFolderId, name: `${folder.name} restored` };
  const folderAlreadyPublished = folders.some((entry) => entry.id === restoredFolder.id);

  if (item.metadata?.restoredFolderId !== restoredFolderId || destinationReservedNow) {
    item.metadata = {
      ...item.metadata,
      restoredFolderId,
      ...(destinationReservedNow ? { restoreDestinationOwner } : {}),
    };
    trashRepository.saveTrashItem(item);
  }

  const uploadSource = path.join(trashPath, "uploads");
  const tempSource = path.join(trashPath, "temp");
  const uploadDestination = resolveRuntimePath("uploads", restoredFolder.id === "root" ? "" : restoredFolder.id);
  const tempDestination = resolveRuntimePath("temp", restoredFolder.id === "root" ? "" : restoredFolder.id);
  if (!folderAlreadyPublished) {
    if (fs.existsSync(uploadSource)) movePath(uploadSource, uploadDestination);
    if (fs.existsSync(tempSource)) movePath(tempSource, tempDestination);

    for (const [keyName, load, save] of [
      ["filePermissions", loaders.loadFilePermissions, loaders.saveFilePermissions],
      ["fileExpirations", loaders.loadFileExpirations, loaders.saveFileExpirations],
      ["fileVersions", loaders.loadFileVersions, loaders.saveFileVersions],
      ["encryptedFiles", loaders.loadEncryptedFiles, loaders.saveEncryptedFiles],
    ]) {
      const entries = load();
      for (const [key, value] of Object.entries(metadata[keyName] || {})) {
        const newKey = key.replace(`${folder.id}/`, `${restoredFolder.id}/`);
        entries[newKey] = { ...value, folderId: restoredFolder.id };
      }
      save(entries);
    }
  }

  if (!folderAlreadyPublished) {
    loaders.saveFolders([...folders, restoredFolder]);
  }
  fs.rmSync(trashPath, { recursive: true, force: true });
  item.status = "restored";
  item.restoredBy = restoredBy;
  item.restoredAt = new Date().toISOString();
  item.metadata = { ...item.metadata, restoredFolderId: restoredFolder.id };
  return trashRepository.saveTrashItem(item);
}

function persistPermanentDeletionIntent(item) {
  const existing = item.metadata?.permanentDeletion;
  const operationId = existing?.state === "pending" && typeof existing.operationId === "string"
    && existing.operationId
    ? existing.operationId
    : crypto.randomUUID();
  item.metadata = {
    ...item.metadata,
    permanentDeletion: { state: "pending", operationId },
  };
  trashRepository.saveTrashItem(item);
  const persisted = trashRepository.getTrashItem(item.id);
  if (!persisted || persisted.status !== "trashed"
    || persisted.metadata?.permanentDeletion?.state !== "pending"
    || persisted.metadata?.permanentDeletion?.operationId !== operationId) {
    throw new Error("Permanent deletion intent could not be confirmed");
  }
  Object.assign(item, persisted);
}

function historyNames(history) {
  if (history === null || history === undefined) return [];
  const versions = history.versions ?? [];
  if (typeof history !== "object" || !Array.isArray(versions)) throw new Error("Version history has an invalid shape");
  return versions.map((version) => version?.storedAs);
}

function snapshotMap(value) {
  if (value === null || value === undefined) return {};
  if (typeof value !== "object" || Array.isArray(value)) throw new Error("Trash ownership snapshot has an invalid shape");
  return value;
}

// Every source that can claim an uploads object of the purged item's folder.
// It fails closed: any read error propagates and aborts the purge for a later retry.
function claimedNames(item, loaders, { moving = false, restoring = false } = {}) {
  const folderId = item.originalFolderId || "root";
  const prefix = `${folderId}/`;
  const claimed = [];
  const claimKey = (key) => { if (key.startsWith(prefix)) claimed.push(key.slice(prefix.length)); };
  const isFile = item.itemType !== "folder";
  const replaced = isFile && !moving && hasLiveReplacement(item, loaders);
  // 1. A new live file under the same name.
  if (replaced) claimed.push(item.originalFileName);
  // 2. Live file permissions.
  Object.keys(loaders.loadFilePermissions({ strict: true })).forEach(claimKey);
  // 3. Live version histories. The purged file's own history stays behind in the
  // catalog and only counts once a new file has taken its place.
  const staleKey = !isFile || replaced ? null : `${prefix}${item.originalFileName}`;
  for (const [key, history] of Object.entries(loaders.loadFileVersions({ strict: true }))) {
    if (key.startsWith(prefix) && key !== staleKey) claimed.push(...historyNames(history));
  }
  for (const other of trashRepository.listTrashItems({ status: "*", strict: true })) {
    if (other.id === item.id || !["trashed", "move_pending"].includes(other.status)
      || (other.originalFolderId || "root") !== folderId) continue;
    const snapshot = snapshotMap(other.restoreMetadata);
    if (other.itemType === "folder") {
      // 4. A trashed folder: the files and histories it would restore.
      const permissions = snapshotMap(snapshot.filePermissions);
      Object.keys(permissions).forEach(claimKey);
      for (const [key, history] of Object.entries(snapshotMap(snapshot.fileVersions))) {
        // A restore does not count its own leftover history as someone else's.
        if (restoring && key === `${prefix}${item.originalFileName}` && !permissions[key]) continue;
        claimKey(key);
        claimed.push(...historyNames(history));
      }
    } else {
      // 5. Another trashed file: its current object and its versions.
      claimed.push(other.originalFileName, ...historyNames(snapshot.versions));
    }
  }
  return claimed.filter((name) => typeof name === "string" && name).map(safeName);
}

// Provider keys a folder purge has to leave in place.
function claimedFolderNames(item, loaders) {
  return new Set(claimedNames(item, loaders));
}

// Two spellings are one object only where the storage itself says so.
function isSameStoredObject(directory, left, right) {
  if (left === right) return true;
  if (left.toLowerCase() !== right.toLowerCase()) return false;
  const [a, b] = [left, right].map((name) => lstatIfPresentSync(path.join(directory, name), { bigint: true }));
  return Boolean(a && b) && a.dev === b.dev && a.ino === b.ino;
}

// Names come from stored metadata: only plain names that nobody else claims.
function unclaimedNames(item, loaders, candidates, isSame, options) {
  const names = candidates.filter((name) => typeof name === "string" && name && name !== "." && name !== ".."
    && !/[\\/]/.test(name));
  if (!names.length) return [];
  const folderId = item.originalFolderId || "root";
  const directory = resolveRuntimePath("uploads", folderId === "root" ? "" : folderId);
  const claimed = claimedNames(item, loaders, options);
  return names.filter((name) => !claimed.some((owner) => isSame(directory, name, owner)));
}

function storedVersionNames(item) {
  return (item.restoreMetadata?.versions?.versions || [])
    .map((version) => version.storedAs)
    .filter((name) => name !== item.originalFileName);
}

function ownedVersionNames(item, loaders) {
  return unclaimedNames(item, loaders, storedVersionNames(item), isSameStoredObject);
}

// The provider objects a purge may delete: the current file and its versions.
function ownedCloudNames(item, loaders) {
  return unclaimedNames(item, loaders, [item.originalFileName, ...storedVersionNames(item)],
    (_directory, name, owner) => name === owner);
}

// Matches the exact directory entry: a differently cased file has its own
// catalog key, so it does not adopt this file's history.
function hasLiveReplacement(item, loaders) {
  const folderId = item.originalFolderId || "root";
  const name = safeName(item.originalFileName);
  if (loaders.loadFilePermissions({ strict: true })[`${folderId}/${name}`]) return true;
  try { return fs.readdirSync(resolveRuntimePath("uploads", folderId === "root" ? "" : folderId)).includes(name); }
  catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

function removeStaleVersionHistory(item, loaders) {
  if (!item.restoreMetadata?.versions?.versions?.length || typeof loaders.loadFileVersions !== "function"
    || hasLiveReplacement(item, loaders)) return;
  const key = `${item.originalFolderId || "root"}/${item.originalFileName}`;
  const entries = loaders.loadFileVersions({ strict: true });
  if (!entries[key]) return;
  delete entries[key];
  loaders.saveFileVersions(entries);
}

// Versions travel with a trashed file, so nothing that later happens to its
// folder can take them away.
function carriedVersionsDir(item) {
  if (typeof item.id !== "string" || !item.id || item.id === "." || item.id === ".." || /[\\/]/.test(item.id)) return null;
  return path.join(TRASH_STORAGE_DIR, "file-versions", item.id);
}

function plainVersionNames(item) {
  return storedVersionNames(item).filter((name) => typeof name === "string" && name && name !== "." && name !== ".."
    && !/[\\/]/.test(name));
}

function isRegularFile(file) {
  return Boolean(lstatIfPresentSync(file)?.isFile());
}

// An item trashed in the earlier format left its versions under shared names.
// Returns those whose bytes may since have become someone else's: a name claimed
// now, or cited by anything trashed after this item, even if purged since.
function foreignVersionNames(item, loaders) {
  const names = plainVersionNames(item);
  const foreign = new Set();
  if (!names.length) return foreign;
  const records = trashRepository.listTrashItems({ status: "*", strict: true }).filter((other) => other.id !== item.id);
  const originalId = item.originalFolderId || "root";
  const folderIds = new Set([originalId, ...records
    .filter((other) => other.itemType === "folder" && other.originalFolderId === originalId)
    .map((other) => other.metadata?.restoredFolderId).filter(Boolean)]);
  for (const folderId of folderIds) {
    const prefix = `${folderId}/`;
    const owners = claimedNames({ ...item, originalFolderId: folderId }, loaders, { restoring: true });
    for (const other of records) {
      if ((other.originalFolderId || "root") !== folderId || !(Date.parse(other.deletedAt) > Date.parse(item.deletedAt))) continue;
      const snapshot = snapshotMap(other.restoreMetadata);
      if (other.itemType === "folder") {
        owners.push(...Object.keys(snapshotMap(snapshot.filePermissions))
          .filter((key) => key.startsWith(prefix)).map((key) => key.slice(prefix.length)));
      } else owners.push(other.originalFileName, ...historyNames(snapshot.versions));
    }
    const directory = resolveRuntimePath("uploads", folderId === "root" ? "" : safeName(folderId));
    for (const name of names) {
      if (owners.some((owner) => typeof owner === "string" && isSameStoredObject(directory, name, owner))) foreign.add(name);
    }
  }
  return foreign;
}

// Copies into the item whatever it does not hold yet, from the first source that has it.
function carryVersionFiles(item, sources, foreign = new Set()) {
  const directory = carriedVersionsDir(item);
  const carried = [];
  if (!directory) return carried;
  for (const name of plainVersionNames(item)) {
    const target = path.join(directory, name);
    if (!isRegularFile(target)) {
      if (foreign.has(name)) continue;
      const source = sources.map((base) => path.join(base, name)).find(isRegularFile);
      if (!source) continue;
      fs.mkdirSync(directory, { recursive: true });
      fs.copyFileSync(source, `${target}.partial`);
      fs.renameSync(`${target}.partial`, target);
    }
    carried.push(name);
  }
  return carried;
}

// Where the versions of an item trashed in the earlier format may be now.
function versionSources(item) {
  const folderId = item.originalFolderId || "root";
  const uploads = (id) => resolveRuntimePath("uploads", id === "root" ? "" : safeName(id));
  const sources = [uploads(folderId)];
  for (const other of trashRepository.listTrashItems({ status: "*", strict: true })) {
    if (other.itemType !== "folder" || other.originalFolderId !== folderId) continue;
    if (other.id === safeName(other.id)) sources.push(path.join(TRASH_STORAGE_DIR, "folders", other.id, "uploads"));
    if (other.metadata?.restoredFolderId) sources.push(uploads(other.metadata.restoredFolderId));
  }
  return sources;
}

// Before a folder's bytes go, every trashed file from it takes its versions along.
function adoptTrashedVersions(folderItem, loaders) {
  for (const other of trashRepository.listTrashItems({ status: "*", strict: true })) {
    if (other.itemType !== "file" || !["trashed", "move_pending"].includes(other.status)
      || other.originalFolderId !== folderItem.originalFolderId) continue;
    carryVersionFiles(other, versionSources(other), foreignVersionNames(other, loaders));
  }
}

// Cloud mode: fetch versions that are not on this disk before the file moves.
async function hydrateTrashedVersions(item, loaders, { list, download }) {
  const directory = carriedVersionsDir(item);
  if (item.itemType !== "file" || !directory) return;
  const foreign = foreignVersionNames(item, loaders);
  const held = new Set(carryVersionFiles(item, versionSources(item), foreign));
  const missing = plainVersionNames(item).filter((name) => !held.has(name) && !foreign.has(name));
  if (!missing.length) return;
  const folderId = item.originalFolderId || "root";
  const available = new Set((await list(folderId)).map((file) => file.name));
  for (const name of missing) {
    if (available.has(name)) await download(folderId, name, path.join(directory, name));
  }
}

// Cloud mode: a version only the provider holds must be on this disk before the
// move frees its key for a new file of the same name.
async function hydrateVersionsBeforeTrash({ folder, fileName, loaders, list, download }) {
  const versions = loaders.loadFileVersions()[`${folder.id}/${fileName}`];
  const missing = plainVersionNames({ originalFileName: fileName, restoreMetadata: { versions } })
    .filter((name) => !isRegularFile(path.join(folder.uploadDir, name)));
  if (!missing.length) return;
  const available = new Set((await list(folder.id)).map((file) => file.name));
  for (const name of missing) {
    if (!available.has(name)) continue;
    const target = path.join(folder.uploadDir, name);
    await download(folder.id, name, target);
    if (!isRegularFile(target)) {
      throw Object.assign(new Error("A stored version of this file is unavailable"), { code: "TRASH_VERSION_UNAVAILABLE" });
    }
  }
}

// A version name, including the suffix a conflicting restore gives it.
function isVersionName(name) {
  return /\.v\d+(?: \(restored \d+\))*$/i.test(name);
}

// A trashed file's version names stay reserved: a copy left at the provider or
// on disk is not an ordinary file.
function holdsStoredVersion(folderId, fileName) {
  return trashRepository.listTrashItems({ status: "*" }).some((item) => item.itemType === "file"
    && (item.originalFolderId || "root") === folderId && item.originalFileName !== fileName
    && [item.restoreMetadata?.versions?.versions].flat().some((version) => version?.storedAs === fileName));
}

// Places the versions next to the restored file, under names nobody else is
// using there, and returns the history that points at them.
function placeRestoredVersions(item, folder, restoredName, created, occupied, foreign) {
  const history = item.restoreMetadata?.versions;
  if (!history?.versions?.length) return history;
  const carried = carriedVersionsDir(item);
  const shared = versionSources(item);
  const sameFolder = folder.id === item.originalFolderId;
  const taken = new Set([restoredName]);
  const versions = history.versions.map((version) => {
    const stored = version.storedAs;
    if (stored === item.originalFileName) return { ...version, storedAs: restoredName };
    const unavailable = () => Object.assign(new Error("A stored version of this file is unavailable"), { code: "TRASH_VERSION_UNAVAILABLE" });
    if (typeof stored !== "string" || !stored || stored !== safeName(stored)) throw unavailable();
    // The item's own copy is trusted; a shared name only while it is still this file's.
    const sources = [...(carried ? [carried] : []), ...(foreign.has(stored) ? [] : shared)];
    const source = sources.map((base) => path.join(base, stored)).find(isRegularFile);
    const reused = sameFolder && foreign.has(stored);
    const wanted = restoredName === item.originalFileName ? stored : `${restoredName}.v${version.version}`;
    const destination = path.join(folder.uploadDir, wanted);
    if (source && path.resolve(source) === path.resolve(destination)) {
      taken.add(wanted);
      return { ...version, storedAs: wanted };
    }
    // A new reference is never written without its bytes. In its own folder the
    // entry keeps the key it already had, unless that name now holds something.
    if (!source && sameFolder && !reused && !taken.has(stored) && !occupied.has(stored) && !fs.existsSync(path.join(folder.uploadDir, stored))) return version;
    if (!source) throw unavailable();
    let name = wanted;
    for (let index = 1; taken.has(name) || occupied.has(name) || (sameFolder && foreign.has(name)) || fs.existsSync(path.join(folder.uploadDir, name)); index += 1) {
      name = `${wanted} (restored ${index})`;
    }
    taken.add(name);
    const target = path.join(folder.uploadDir, name);
    fs.mkdirSync(folder.uploadDir, { recursive: true });
    fs.copyFileSync(source, target, fs.constants.COPYFILE_EXCL);
    created.push(target);
    return { ...version, storedAs: name };
  });
  return { ...history, versions };
}

function permanentlyDelete({ item, deletedBy, loaders, remoteDeletion = null }) {
  const target = getTrashAbsolutePath(item);
  let folders = null;
  let originalFolderIsPresent = false;
  if (item.itemType === "folder") {
    adoptTrashedVersions(item, loaders);
    folders = typeof loaders.loadFolders === "function" ? loaders.loadFolders() : null;
    originalFolderIsPresent = (folders || []).some((entry) => entry.id === item.originalFolderId)
      || ["uploads", "temp"].some((area) => {
        const areaRoot = resolveRuntimePath(area);
        const destination = ensureInside(areaRoot, resolveRuntimePath(area, item.originalFolderId));
        return destination === path.resolve(areaRoot) || lstatIfPresentSync(destination) !== null;
      });
    const restoredFolderId = item.metadata?.restoredFolderId;
    const restoreDestinationOwner = item.metadata?.restoreDestinationOwner;
    if ((restoredFolderId || restoreDestinationOwner) && !folders) {
      throw new Error("Folder restore publication state is uncertain");
    }
    const restoredFolderIsPublished = restoredFolderId
      && folders.some((entry) => entry.id === restoredFolderId);
    if (restoredFolderId && !restoredFolderIsPublished
      && (!restoreDestinationOwner || restoreDestinationOwner.folderId !== restoredFolderId
        || (restoreDestinationOwner.itemId && restoreDestinationOwner.itemId !== item.id))) {
      throw new Error("Folder restore destination ownership is uncertain");
    }
    if (restoreDestinationOwner && !restoredFolderId) {
      throw new Error("Folder restore destination ownership is uncertain");
    }
    if (restoredFolderId && !restoredFolderIsPublished
      && listOtherTrashRestoreDestinationIds(item.id).has(restoredFolderId)) {
      throw new Error("Folder restore destination is claimed by another trashed folder");
    }
    if (item.status === "trashed") persistPermanentDeletionIntent(item);
    if (restoredFolderId && !restoredFolderIsPublished) {
      removeUnpublishedFolderRestore({ folderId: restoredFolderId });
      removeFolderMetadata({ folderId: restoredFolderId, loaders });
    }
  }
  const versionNames = item.itemType === "file" ? ownedVersionNames(item, loaders) : [];
  // Recorded before any byte is removed: a later failure leaves an item that
  // cannot be restored and whose purge can simply run again.
  if (item.itemType === "file" && item.status === "trashed") persistPermanentDeletionIntent(item);
  fs.rmSync(target, { recursive: true, force: true });
  if (item.itemType === "file") {
    const uploadDir = resolveRuntimePath("uploads", item.originalFolderId === "root" ? "" : item.originalFolderId);
    for (const name of versionNames) fs.rmSync(path.join(uploadDir, name), { force: true });
    removeStaleVersionHistory(item, loaders);
    const carried = carriedVersionsDir(item);
    if (carried) fs.rmSync(carried, { recursive: true, force: true });
  } else if (item.itemType === "folder") {
    if (!originalFolderIsPresent) {
      removeFolderMetadata({ folderId: item.originalFolderId, loaders });
    }
    const metadata = { ...item.metadata };
    delete metadata.permanentDeletion;
    if (remoteDeletion) metadata.remoteDeletion = remoteDeletion;
    const completed = {
      ...item,
      metadata,
      status: remoteDeletion ? "remote_delete_pending" : "permanently_deleted",
      permanentlyDeletedBy: deletedBy,
      permanentlyDeletedAt: new Date().toISOString(),
    };
    const saved = trashRepository.saveTrashItem(completed);
    Object.assign(item, saved || completed);
    return saved || completed;
  }
  const metadata = { ...item.metadata };
  delete metadata.permanentDeletion;
  item.metadata = remoteDeletion ? { ...metadata, remoteDeletion } : metadata;
  item.status = remoteDeletion ? "remote_delete_pending" : "permanently_deleted";
  item.permanentlyDeletedBy = deletedBy;
  item.permanentlyDeletedAt = new Date().toISOString();
  return trashRepository.saveTrashItem(item);
}

function queueRemoteDeletion({ item, deletedBy, loaders, provider = "unknown", clock, maxAttempts, operationId }) {
  if (item.status !== "trashed") return item;
  const existing = remoteState(item);
  if (existing) return item;
  maxAttempts = Math.max(1, Math.min(100, Number(maxAttempts) || DEFAULT_MAX_REMOTE_ATTEMPTS));
  const queuedAt = nowIso(clock);
  operationId = operationId || crypto.randomUUID();
  return permanentlyDelete({
    item,
    deletedBy,
    loaders,
    remoteDeletion: {
      operationId,
      provider,
      identity: remoteIdentity(item, provider),
      state: "pending",
      attempts: 0,
      maxAttempts,
      queuedAt,
      lastAttemptAt: null,
      nextAttemptAt: queuedAt,
      completedAt: null,
      failureCategory: null,
      cancellationReason: null,
      leaseToken: null,
      leaseUntil: null,
      transitions: [{ state: "pending", at: queuedAt }],
    },
  });
}

function saveClaimedRemoteTransition(item, token, update) {
  const operationId = remoteState(item)?.operationId;
  if (!operationId) return trashRepository.getTrashItem(item.id) || item;
  const save = () => trashRepository.saveRemoteDeletionIfLeaseOwner(
    item.id, token, operationId, update) || item;
  // JSON's synchronous read/compare/write must share the lease coordination
  // mutex with JSON claim/reclaim. SQLite mode instead uses an atomic guarded
  // UPDATE in the main database, with no coordinator lock held.
  return trashRepository.usesSqliteTrashStore() ? save() : withRemoteClaimCoordination(save);
}

function completeRemoteDeletion(item, { clock, claimToken } = {}) {
  if (claimToken) {
    return saveClaimedRemoteTransition(item, claimToken, (fresh) => {
      const previous = remoteState(fresh);
      const completedAt = nowIso(clock);
      return {
        ...fresh, status: "permanently_deleted",
        metadata: { ...fresh.metadata, remoteDeletion: transition(previous, "completed", completedAt, {
          completedAt, lastAttemptAt: previous.lastAttemptAt || completedAt,
          nextAttemptAt: null, failureCategory: null, leaseToken: null, leaseUntil: null,
        }) },
      };
    });
  }
  const previous = remoteState(item);
  if (item.status !== "remote_delete_pending" || !previous || ["completed", "cancelled", "terminal_failure"].includes(previous.state)) return item;
  if (claimToken && previous.leaseToken !== claimToken) return item;
  const completedAt = nowIso(clock);
  const completed = transition(previous, "completed", completedAt, {
    completedAt,
    lastAttemptAt: previous.lastAttemptAt || completedAt,
    nextAttemptAt: null,
    failureCategory: null,
    leaseToken: null,
    leaseUntil: null,
  });
  item.status = "permanently_deleted";
  item.metadata = { ...item.metadata, remoteDeletion: completed };
  return trashRepository.saveTrashItem(item);
}

function failRemoteDeletion(item, error, { clock, claimToken } = {}) {
  if (claimToken) {
    return saveClaimedRemoteTransition(item, claimToken, (fresh) => {
      const previous = remoteState(fresh);
      const attempts = Math.min(Number(previous.maxAttempts) || DEFAULT_MAX_REMOTE_ATTEMPTS,
        (Number(previous.attempts) || 0) + 1);
      const failedAt = nowIso(clock);
      const terminal = attempts >= (Number(previous.maxAttempts) || DEFAULT_MAX_REMOTE_ATTEMPTS);
      const nextAttemptAt = terminal ? null : new Date(getClock(clock)() + backoffMs(attempts)).toISOString();
      return {
        ...fresh, metadata: { ...fresh.metadata, remoteDeletion: transition(previous,
          terminal ? "terminal_failure" : "retry_wait", failedAt, {
            attempts, lastAttemptAt: failedAt, nextAttemptAt,
            failureCategory: failureCategory(error), leaseToken: null, leaseUntil: null,
          }) },
      };
    });
  }
  const previous = remoteState(item);
  if (item.status !== "remote_delete_pending" || !previous || ["completed", "cancelled", "terminal_failure"].includes(previous.state)) return item;
  if (claimToken && previous.leaseToken !== claimToken) return item;
  const attempts = Math.min(Number(previous.maxAttempts) || DEFAULT_MAX_REMOTE_ATTEMPTS, (Number(previous.attempts) || 0) + 1);
  const failedAt = nowIso(clock);
  const terminal = attempts >= (Number(previous.maxAttempts) || DEFAULT_MAX_REMOTE_ATTEMPTS);
  const nextState = terminal ? "terminal_failure" : "retry_wait";
  const nextAttemptAt = terminal ? null : new Date(getClock(clock)() + backoffMs(attempts)).toISOString();
  item.metadata = { ...item.metadata, remoteDeletion: transition(previous, nextState, failedAt, {
    attempts,
    lastAttemptAt: failedAt,
    nextAttemptAt,
    failureCategory: failureCategory(error),
    leaseToken: null,
    leaseUntil: null,
  }) };
  return trashRepository.saveTrashItem(item);
}

function cancelRemoteDeletion(item, reason = "cancelled", { clock, status } = {}) {
  const previous = remoteState(item);
  if (!previous || ["completed", "cancelled"].includes(previous.state)) return item;
  if (item.status === "remote_delete_pending" && previous.operationId
      && ["pending", "retry_wait"].includes(previous.state)) {
    const save = () => {
      const persisted = trashRepository.saveRemoteDeletionIfExpectedLease(
        item.id, previous.leaseToken ?? null, previous.operationId, (fresh) => {
          const currentState = remoteState(fresh);
          const at = nowIso(clock);
          return {
            ...fresh, status: status || fresh.status,
            metadata: { ...fresh.metadata, remoteDeletion: transition(currentState,
              "cancelled", at, {
                cancellationReason: String(reason).slice(0, 120),
                nextAttemptAt: null, leaseToken: null, leaseUntil: null,
              }) },
          };
        });
      if (persisted) Object.assign(item, persisted);
      return persisted || item;
    };
    return trashRepository.usesSqliteTrashStore() ? save() : withRemoteClaimCoordination(save);
  }
  const at = nowIso(clock);
  if (status) item.status = status;
  item.metadata = { ...item.metadata, remoteDeletion: transition(previous, "cancelled", at, {
    cancellationReason: String(reason).slice(0, 120),
    nextAttemptAt: null,
    leaseToken: null,
    leaseUntil: null,
  }) };
  return trashRepository.saveTrashItem(item);
}

async function processRemoteDeletion({ item, provider, clock, leaseMs, workerId, runFileLifecycleMutation, runFolderLifecycleMutation, isReplacementActive } = {}) {
  // This is the shared physical-delete dispatcher for scheduled cleanup,
  // authenticated trash routes and restart retry. No per-owner off-host
  // authority can be inferred from the locally persisted trash record.
  assertZk10LegacyBackupNotStrict();
  if (typeof provider !== "function") throw new TypeError("Remote deletion provider is required");
  const processLocked = async () => {
    assertZk10LegacyBackupNotStrict();
    const latest = trashRepository.getTrashItem(item.id) || item;
    const latestState = remoteState(latest);
    if (latest.status === "remote_delete_pending" && latestState?.state === "cancelled") {
      // Repair records written by older two-save cancellation logic. A cancelled
      // deletion must not remain visible as retryable work after a restart. A
      // replacement has superseded the trash record; a restore cancellation
      // remains available in trash if its separate restore operation stopped.
      latest.status = latestState.cancellationReason === "replacement_active" ? "permanently_deleted" : "trashed";
      return trashRepository.saveTrashItem(latest);
    }
    if (latest.status !== "remote_delete_pending" || !latestState) return latest;
    if (latest.itemType !== item.itemType || latest.originalFolderId !== item.originalFolderId || latest.originalFileName !== item.originalFileName) return latest;
    if (typeof isReplacementActive === "function" && await isReplacementActive(latest)) {
      return cancelRemoteDeletion(latest, "replacement_active", { clock, status: "permanently_deleted" });
    }
    // Replacement checks can await filesystem/provider state; a strict
    // cutover after that await must not begin claiming or deleting the job.
    assertZk10LegacyBackupNotStrict();

    const claim = claimRemoteDeletion({ item: latest, clock, leaseMs, workerId });
    if (!claim) return trashRepository.getTrashItem(item.id) || latest;
    try {
      const current = trashRepository.getTrashItem(item.id) || claim.item;
      const state = remoteState(current);
      if (current.status !== "remote_delete_pending" || !state || state.state === "cancelled") return current;
      assertZk10LegacyBackupNotStrict();
      await provider(current);
      // Provider remove operations are idempotent; false means the object was already absent.
      return completeRemoteDeletion(current, { clock, claimToken: claim.token });
    } catch (error) {
      // Local STRICT denial is not a failed provider DELETE. Preserve the
      // retryable pending record and propagate the precise fail-closed code;
      // finally still releases the physical claim lock.
      if (error.code === "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE") throw error;
      const current = trashRepository.getTrashItem(item.id) || claim.item;
      if (failureCategory(error) === "missing_object") return completeRemoteDeletion(current, { clock, claimToken: claim.token });
      return failRemoteDeletion(current, error, { clock, claimToken: claim.token });
    } finally {
      releaseRemoteClaim(claim);
    }
  };

  if (item.itemType === "file" && typeof runFileLifecycleMutation === "function") {
    return runFileLifecycleMutation(item.originalFolderId, item.originalFileName, processLocked);
  }
  if (item.itemType === "folder" && typeof runFolderLifecycleMutation === "function") {
    return runFolderLifecycleMutation(item.originalFolderId, processLocked);
  }
  return processLocked();
}

function summary() {
  const items = trashRepository.listTrashItems();
  return {
    count: items.length,
    sizeBytes: items.reduce((sum, item) => sum + (Number(item.sizeBytes) || 0), 0),
    files: items.filter((item) => item.itemType === "file").length,
    folders: items.filter((item) => item.itemType === "folder").length,
  };
}

module.exports = {
  resolvePhysicalFileName,
  moveFileToTrash,
  moveFolderToTrash,
  reconcilePendingTrashMoves,
  claimedFolderNames,
  holdsStoredVersion,
  isVersionName,
  hydrateTrashedVersions,
  hydrateVersionsBeforeTrash,
  ownedCloudNames,
  ownedVersionNames,
  permanentlyDelete,
  queueRemoteDeletion,
  completeRemoteDeletion,
  failRemoteDeletion,
  cancelRemoteDeletion,
  processRemoteDeletion,
  claimRemoteDeletion,
  restoreFile,
  restoreFolder,
  summary,
};
