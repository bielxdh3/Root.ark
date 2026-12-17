const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { Readable } = require("stream");
const Database = require("better-sqlite3");
const { ZipArchive } = require("archiver");
const backupRepository = require("../repositories/backupRepository");
const { getDatabasePath, getDb, isDbEnabled } = require("../db");
const { resolveRuntimePath } = require("../src/runtime-paths");
const { attestCiphertextOnlyFile } = require("../src/services/deploymentResilience");
const { getUploadQuarantineDir, isSensitiveQuarantineItem, quarantineDirContainsUploads, readQuarantineMetadata, validateQuarantinePayloads } = require("../src/quarantine-paths");
const restoreProviderOrphans = require("./restoreProviderOrphans");
const { renameSyncWithWindowsEpermRetry } = require("../src/fs-atomic-rename");
const { assertZk10LegacyBackupNotStrict, isZk10LegacyBackupStrict } = require("../src/services/zk10LegacyBackupDeny");
const strictAudit = require("./strictAuditSnapshot");
const jsonAuditArchiveStore = require("../repositories/jsonAuditArchiveStore");

const BACKUPS_DIR = resolveRuntimePath("data", "backups");
const MAX_BACKUP_MANIFEST_BYTES = 4 * 1024 * 1024;
const SQLITE_BACKUP_STAGE_PREFIX = ".sqlite-backup-";
const MAX_ORPHAN_SQLITE_BACKUP_STAGES = 128;
const SQLITE_BACKUP_STAGE_FILES = new Set(["rootark.sqlite", "rootark.sqlite-wal", "rootark.sqlite-shm", strictAudit.SNAPSHOT_NAME]);
const BACKUP_METADATA_LOCK_NAME = path.basename(backupRepository.MUTATION_LOCK_FILE).toLowerCase();
const BACKUP_METADATA_LOCK_CLAIM_PREFIX = `${BACKUP_METADATA_LOCK_NAME}.claim-`;
const BACKUP_METADATA_COORDINATION_DB_PREFIX = path.basename(backupRepository.MUTATION_COORDINATION_DB_FILE).toLowerCase();
const JSON_AUDIT_COORDINATION_DB_PREFIX = path.basename(path.dirname(require("../repositories/jsonAuditLock").JSON_AUDIT_COORDINATION_FILE)).toLowerCase();
const LOCK_FILE = path.join(BACKUPS_DIR, ".backup.lock");
const LOCK_TAKEOVER_DIR = `${LOCK_FILE}.takeover`;
const LOCK_TAKEOVER_META = path.join(LOCK_TAKEOVER_DIR, "authority.json");
const LOCK_TAKEOVER_EVIDENCE = path.join(LOCK_TAKEOVER_DIR, "evidence");
const RETENTION_TRANSACTIONS_DIR = path.join(BACKUPS_DIR, ".retention-transactions");
const OPERATION_LOCK_FORMAT_VERSION = 1;
const MAX_LOCK_TTL_MS = 24 * 60 * 60 * 1000;
const PROCESS_INSTANCE_ID_SYMBOL = Symbol.for("rootark.backup.process-instance-id");
if (!globalThis[PROCESS_INSTANCE_ID_SYMBOL]) {
  Object.defineProperty(globalThis, PROCESS_INSTANCE_ID_SYMBOL, { value: crypto.randomUUID() });
}
const CURRENT_PROCESS_INSTANCE_ID = globalThis[PROCESS_INSTANCE_ID_SYMBOL];
let operationLock = null;
let cloudStorage = null;

function boundedLockDuration(name, fallback) {
  const value = Number(process.env[name]);
  if (!Number.isFinite(value)) return fallback;
  return Math.max(1000, Math.min(MAX_LOCK_TTL_MS, value));
}

function processStartIdentity(pid, expectedPidNamespaceId) {
  if (process.platform !== "linux" || typeof expectedPidNamespaceId !== "string" || !expectedPidNamespaceId) return null;
  try {
    const selfStat = fs.readFileSync("/proc/self/stat", "utf8");
    const selfPidDelimiter = selfStat.indexOf(" (");
    const selfPid = Number(selfStat.slice(0, selfPidDelimiter));
    if (selfPidDelimiter < 1 || selfPid !== process.pid) return null;
    if (fs.readlinkSync(`/proc/${pid}/ns/pid`) !== expectedPidNamespaceId) return null;
    const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
    const namespacePids = /^NSpid:\s*([0-9]+(?:\s+[0-9]+)*)\s*$/m.exec(status)?.[1];
    if (!namespacePids || Number(namespacePids.trim().split(/\s+/).at(-1)) !== pid) return null;
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    const pidDelimiter = stat.indexOf(" (");
    if (pidDelimiter < 1 || Number(stat.slice(0, pidDelimiter)) !== pid) return null;
    return stat.slice(stat.lastIndexOf(")") + 1).trim().split(/\s+/)[19] || null;
  } catch {
    return null;
  }
}

function processBootIdentity() {
  if (process.platform !== "linux") return null;
  try { return fs.readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim() || null; } catch { return null; }
}

function processPidNamespaceIdentity() {
  if (process.platform !== "linux") return null;
  try { return fs.readlinkSync("/proc/self/ns/pid") || null; } catch { return null; }
}

const CURRENT_PROCESS_PID_NAMESPACE_ID = processPidNamespaceIdentity();
const CURRENT_PROCESS_IDENTITY = Object.freeze({
  hostId: os.hostname() || null,
  bootId: processBootIdentity(),
  pidNamespaceId: CURRENT_PROCESS_PID_NAMESPACE_ID,
  processStartIdentity: processStartIdentity(process.pid, CURRENT_PROCESS_PID_NAMESPACE_ID),
});

function setCloudStorage(storage) {
  cloudStorage = storage || null;
}
const RETENTION_TOMBSTONE_SUFFIX = ".retention-tombstone";

function envBool(name, fallback) {
  const value = process.env[name];
  if (value === undefined) return fallback;
  return String(value).toLowerCase() === "true";
}

function envNumber(name, fallback) {
  const value = Number(process.env[name]);
  return Number.isFinite(value) ? value : fallback;
}

function timestampForName() {
  const date = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}-${pad(date.getHours())}-${pad(date.getMinutes())}-${pad(date.getSeconds())}-${String(date.getMilliseconds()).padStart(3, "0")}-${crypto.randomUUID().slice(0, 8)}`;
}

function normalizeEntryPath(value) {
  return String(value || "").replace(/\\/g, "/").replace(/^\/+/, "");
}

function collisionKey(value) {
  return normalizeEntryPath(value).toLowerCase();
}

function isSensitivePath(relativePath) {
  const normalized = normalizeEntryPath(relativePath);
  const lowerPath = normalized.toLowerCase();
  const segments = lowerPath.split("/").filter(Boolean);
  if (!normalized) return true;
  if (lowerPath.startsWith(".git/") || lowerPath === ".git") return true;
  if (lowerPath.startsWith("node_modules/") || lowerPath === "node_modules") return true;
  if (lowerPath.startsWith("data/backups/") || lowerPath === "data/backups") return true;
  if (lowerPath === `data/${BACKUP_METADATA_LOCK_NAME}` || lowerPath.startsWith(`data/${BACKUP_METADATA_LOCK_CLAIM_PREFIX}`)) return true;
  if (lowerPath.startsWith(`data/${BACKUP_METADATA_COORDINATION_DB_PREFIX}`)) return true;
  if (lowerPath.startsWith(`data/${JSON_AUDIT_COORDINATION_DB_PREFIX}`)) return true;
  if (lowerPath.startsWith("data/.rootark-json-audit-enrollment.json")) return true;
  if (lowerPath.startsWith("data/.rootark-cloud-")) return true;
  if (lowerPath.startsWith("temp/.chunks/") || lowerPath.startsWith("temp/.incoming/")) return true;
  if (lowerPath.startsWith("data/.rootark-active-requests/")) return true;
  if (lowerPath.startsWith("data/.rootark-restore-restart-acks/")) return true;
  if (segments.some((segment) => segment === ".env" || segment.startsWith(".env.") || segment.endsWith(".env"))) return true;
  if (segments.some((segment) => segment.includes("credentials") || segment.includes("service-account"))) return true;
  if (segments.some((segment) => segment.endsWith(".key") || segment.endsWith(".pem") || segment.endsWith(".p12"))) return true;
  if (segments.some((segment) => segment.startsWith(".rootark-cloud-cache-"))) return true;
  if (segments.some((segment) => segment === ".rootark-quarantine-restore-journal.json" || segment.startsWith(".rootark-quarantine-restore-metadata-"))) return true;
  if (segments.some((segment) => segment === ".rootark-restore-provider-orphans.json")) return true;
  if (segments.some((segment) => segment === ".rootark-restore-provider-orphans-state.json")) return true;
  if (segments.some((segment) => segment.startsWith(".rootark-restore-coordinator.json"))) return true;
  return false;
}

function isPathWithin(basePath, targetPath) {
  const base = path.resolve(basePath);
  const target = path.resolve(targetPath);
  const comparableBase = process.platform === "win32" ? base.toLowerCase() : base;
  const comparableTarget = process.platform === "win32" ? target.toLowerCase() : target;
  const relative = path.relative(comparableBase, comparableTarget);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function pathIdentityKey(value) {
  const resolved = path.resolve(value);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function assertSyncHistoryArchiveCoverage() {
  // The signed SyncObjectStore history is backed up by one canonical file.
  // Reject external, ambiguous, or case-aliased names rather than certify a
  // complete ZIP which silently omitted its historical revisions.
  const configured = process.env.SYNC_OBJECTS_FILE || "./data/sync-objects.json";
  const canonicalName = "sync-objects.json";
  const invalid = () => {
    throw Object.assign(new Error("Signed sync history must use the physical canonical data/sync-objects.json filename"), {
      code: "SYNC_HISTORY_NOT_ARCHIVED",
    });
  };
  if (pathIdentityKey(configured) !== pathIdentityKey(resolveRuntimePath("data", canonicalName))
    || path.basename(path.resolve(configured)) !== canonicalName) invalid();
  const dataDir = resolveRuntimePath("data");
  let root;
  try { root = fs.lstatSync(dataDir); }
  catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
  if (!root.isDirectory() || root.isSymbolicLink()) invalid();
  const physical = fs.readdirSync(dataDir)
    .filter((name) => name.toLowerCase() === canonicalName);
  if (physical.length > 1 || physical.some((name) => name !== canonicalName)) invalid();
  if (!physical.length) return false;
  const history = fs.lstatSync(path.join(dataDir, canonicalName));
  if (!history.isFile() || history.isSymbolicLink() || history.nlink !== 1) invalid();
  return true;
}

function fileIdentity(stat) {
  return stat?.isFile?.() && stat.ino ? `${stat.dev}:${stat.ino}` : null;
}

function getQuarantineExclusionState() {
  const directory = getUploadQuarantineDir();
  if (quarantineDirContainsUploads(resolveRuntimePath("uploads"), directory)) {
    throw new Error("Backup is not supported when the quarantine directory equals or contains uploads");
  }
  const metadata = readQuarantineMetadata(resolveRuntimePath("data", "quarantine.json"));
  const payloads = metadata ? validateQuarantinePayloads(metadata.items, directory) : [];
  const pathIdentities = new Set();
  const fileIdentities = new Set();
  for (const payload of payloads) {
    pathIdentities.add(pathIdentityKey(payload.absolutePath));
    try { pathIdentities.add(pathIdentityKey(fs.realpathSync(payload.absolutePath))); } catch {}
    const identity = fileIdentity(fs.lstatSync(payload.absolutePath, { bigint: true }));
    if (identity) fileIdentities.add(identity);
  }
  let directoryReal = null;
  try { directoryReal = fs.realpathSync(directory); } catch {}
  const isPayloadPath = (candidatePath, stat) => {
    const identity = fileIdentity(stat);
    if (identity && fileIdentities.has(identity)) return true;
    if (pathIdentities.has(pathIdentityKey(candidatePath))) return true;
    try { return pathIdentities.has(pathIdentityKey(fs.realpathSync(candidatePath))); } catch { return false; }
  };
  const isExcludedPath = (candidatePath, stat) => {
    const absolute = path.resolve(candidatePath);
    if (isPathWithin(directory, absolute)) return true;
    if (directoryReal) {
      try {
        if (isPathWithin(directoryReal, fs.realpathSync(absolute))) return true;
      } catch {}
    }
    return isPayloadPath(absolute, stat);
  };
  return { directory, metadata, payloads, fileIdentities, isPayloadPath, isExcludedPath };
}

function sameFileIdentity(left, right) {
  return left.dev === right.dev && left.ino === right.ino && left.ino !== 0n;
}

function sameFileSnapshot(left, right) {
  return sameFileIdentity(left, right) && left.size === right.size && left.mode === right.mode
    && left.mtimeNs === right.mtimeNs && left.ctimeNs === right.ctimeNs && left.birthtimeNs === right.birthtimeNs;
}

function samePath(left, right) {
  const a = path.normalize(left);
  const b = path.normalize(right);
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function archiveRootInfo(rootPath, { allowRootSymlink = false } = {}) {
  const absolutePath = path.resolve(rootPath);
  const pathStat = fs.lstatSync(absolutePath, { bigint: true });
  const rootSymlink = pathStat.isSymbolicLink();
  if (rootSymlink && !allowRootSymlink) throw new Error("Backup source root cannot be a symbolic link");
  if (!rootSymlink && !pathStat.isDirectory()) throw new Error("Backup source root is not a directory");
  const realPath = fs.realpathSync.native(absolutePath);
  const realStat = fs.statSync(realPath, { bigint: true });
  if (!realStat.isDirectory() || realStat.ino === 0n) throw new Error("Backup source root has no stable directory identity");
  return { absolutePath, realPath, pathStat, realStat, rootSymlink };
}

function assertArchiveRootUnchanged(root) {
  const currentPathStat = fs.lstatSync(root.absolutePath, { bigint: true });
  if (currentPathStat.isSymbolicLink() !== root.rootSymlink || !sameFileIdentity(root.pathStat, currentPathStat)) {
    throw new Error("Backup source root changed during archive creation");
  }
  const realPath = fs.realpathSync.native(root.absolutePath);
  if (!samePath(realPath, root.realPath)) throw new Error("Backup source root changed during archive creation");
  const realStat = fs.statSync(realPath, { bigint: true });
  if (!realStat.isDirectory() || !sameFileIdentity(root.realStat, realStat)) {
    throw new Error("Backup source root changed during archive creation");
  }
}

function assertArchiveSourcePath(root, absolutePath) {
  if (!isPathWithin(root.absolutePath, absolutePath) || path.resolve(root.absolutePath) === path.resolve(absolutePath)) {
    throw new Error("Backup source escaped its collected root");
  }
  const segments = path.relative(root.absolutePath, absolutePath).split(path.sep).filter(Boolean);
  let current = root.absolutePath;
  for (let index = 0; index < segments.length; index += 1) {
    current = path.join(current, segments[index]);
    const stat = fs.lstatSync(current, { bigint: true });
    if (stat.isSymbolicLink()) throw new Error("Backup source cannot be a symbolic link");
    if (index < segments.length - 1 && !stat.isDirectory()) throw new Error("Backup source parent is not a directory");
    if (index === segments.length - 1 && !stat.isFile()) throw new Error("Backup source is not a regular file");
  }
  return fs.lstatSync(absolutePath, { bigint: true });
}

function archiveSourceMetadata(file) {
  const absolutePath = path.resolve(file.absolutePath);
  let root = file.archiveRoot;
  let sourceStat = file.sourceStat;
  if (!root && !sourceStat) {
    sourceStat = fs.lstatSync(absolutePath, { bigint: true });
    if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) throw new Error("Backup source is not a regular file");
    root = archiveRootInfo(path.dirname(absolutePath));
  }
  if (!root || !sourceStat) throw new Error("Backup source verification metadata is missing");
  return { ...file, absolutePath, archiveRoot: root, sourceStat };
}

function createVerifiedArchiveStream(file) {
  let source;
  const stream = Readable.from((async function* readVerifiedArchiveSource() {
    const { absolutePath, archiveRoot: root, sourceStat } = file;
    const sourceSize = Number(sourceStat.size);
    const expectedSize = file.size === undefined ? sourceSize : file.size;
    if (!Number.isSafeInteger(sourceSize) || sourceSize < 0 || !Number.isSafeInteger(expectedSize)
      || expectedSize !== sourceSize) {
      throw new Error("Backup source size metadata is invalid");
    }
    assertArchiveRootUnchanged(root);
    const pathStat = assertArchiveSourcePath(root, absolutePath);
    if (!sameFileSnapshot(sourceStat, pathStat) || pathStat.nlink !== 1n) {
      throw new Error("Backup source changed or is aliased during archive creation");
    }

    let fd;
    try {
      fd = fs.openSync(absolutePath, fs.constants.O_RDONLY
        | (fs.constants.O_NOFOLLOW || 0)
        | (fs.constants.O_NONBLOCK || 0));
      const openedStat = fs.fstatSync(fd, { bigint: true });
      if (!openedStat.isFile() || openedStat.nlink !== 1n || !sameFileSnapshot(sourceStat, openedStat)) {
        throw new Error("Backup source changed or is aliased during archive creation");
      }
      assertArchiveRootUnchanged(root);
      const finalPathStat = assertArchiveSourcePath(root, absolutePath);
      const realPath = fs.realpathSync.native(absolutePath);
      if (!isPathWithin(root.realPath, realPath) || !sameFileSnapshot(openedStat, finalPathStat)) {
        throw new Error("Backup source escaped its collected root");
      }
      source = fs.createReadStream(null, { fd, autoClose: false });
      let bytesRead = 0;
      for await (const chunk of source) {
        if (chunk.length > expectedSize - bytesRead) throw new Error("Backup source size changed during archive creation");
        bytesRead += chunk.length;
        yield chunk;
      }
      if (bytesRead !== expectedSize) throw new Error("Backup source size changed during archive creation");

      const streamedStat = fs.fstatSync(fd, { bigint: true });
      assertArchiveRootUnchanged(root);
      const streamedPathStat = assertArchiveSourcePath(root, absolutePath);
      const streamedRealPath = fs.realpathSync.native(absolutePath);
      // Stat snapshots detect normal app writes and path replacements; external writers that can rewrite bytes while restoring all compared metadata are outside this guarantee.
      if (!streamedStat.isFile() || streamedStat.nlink !== 1n || streamedPathStat.nlink !== 1n
        || !sameFileSnapshot(sourceStat, streamedStat) || !sameFileSnapshot(streamedStat, streamedPathStat)
        || !isPathWithin(root.realPath, streamedRealPath)) {
        throw new Error("Backup source changed during archive creation");
      }
    } finally {
      if (source && !source.readableEnded && !source.destroyed) source.destroy();
      if (fd !== undefined) fs.closeSync(fd);
    }
  })());
  stream.abortSource = () => {
    if (source && !source.destroyed) source.destroy();
    if (!stream.destroyed) stream.destroy();
  };
  return stream;
}

function collectFilesRecursive(rootPath, entryPrefix, options = {}) {
  const rootAbsolute = path.resolve(rootPath);
  // An absent optional root is different from an existing dangling symlink.
  // A configured archive source may NOT be marked complete after silently
  // omitting a symlinked/junction root or an unsupported source entry.
  let rootStat;
  try { rootStat = fs.lstatSync(rootAbsolute, { bigint: true }); }
  catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error("Backup source root is not a real directory");
  }
  const archiveRoot = archiveRootInfo(rootAbsolute);
  const excludedPaths = (options.excludePaths || []).filter(Boolean).map((excludedPath) => {
    const absolute = path.resolve(excludedPath);
    return { absolute, real: fs.existsSync(absolute) ? fs.realpathSync(absolute) : null };
  });
  const isExcluded = (candidatePath, stat) => {
    const absolute = path.resolve(candidatePath);
    if (excludedPaths.some((excluded) => isPathWithin(excluded.absolute, absolute))) return true;
    if (excludedPaths.some((excluded) => excluded.real && (() => {
      try { return isPathWithin(excluded.real, fs.realpathSync(absolute)); } catch { return false; }
    })())) return true;
    const identity = fileIdentity(stat);
    if (identity && options.excludeFileIdentities?.has(identity)) return true;
    return Boolean(options.excludePredicate?.(absolute, stat));
  };
  if (isExcluded(rootAbsolute, rootStat)) return [];
  const files = [];
  const stack = [{ absolutePath: rootAbsolute, entryPath: entryPrefix }];
  while (stack.length) {
    const current = stack.pop();
    const stat = fs.lstatSync(current.absolutePath, { bigint: true });
    if (isExcluded(current.absolutePath, stat)) continue;
    // Explicit security-policy exclusions above are intentional. Every
    // remaining unsafe inode is evidence of INCOMPLETE archive coverage, not
    // a file that may be quietly absent from included_files and a success ZIP.
    if (stat.isSymbolicLink()) {
      throw new Error("Backup source contains a symbolic link or junction");
    }
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(current.absolutePath)) {
        if (options.excludeNamePrefixes?.some((prefix) => name.startsWith(prefix))) continue;
        const absolutePath = path.join(current.absolutePath, name);
        if (isExcluded(absolutePath)) continue;
        const entryPath = normalizeEntryPath(path.posix.join(current.entryPath, name));
        if (isSensitivePath(entryPath)) continue;
        stack.push({ absolutePath, entryPath });
      }
      continue;
    }
    if (!stat.isFile()) {
      throw new Error("Backup source contains an unsupported filesystem entry");
    }
    const identity = fileIdentity(stat);
    if (options.maxBytes && stat.size > options.maxBytes) continue;
    files.push({ absolutePath: current.absolutePath, entryPath: normalizeEntryPath(current.entryPath), size: Number(stat.size), archiveRoot, sourceStat: stat });
  }
  return files;
}

async function collectBackupFiles(options = {}) {
  assertZk10LegacyBackupNotStrict();
  if (options.persistenceMode && options.persistenceMode !== (isDbEnabled() ? "sqlite" : "json")) {
    throw new Error("Persistence mode changed while collecting backup files");
  }
  const files = [];
  const suppressionSnapshot = options.suppressionSnapshot || restoreProviderOrphans.createSnapshot();
  const dataDir = resolveRuntimePath("data");
  let dataRootInfo = null;
  try {
    const dataStat = fs.lstatSync(dataDir, { bigint: true });
    if (dataStat.isSymbolicLink()) throw new Error("Backup data directory cannot be a symbolic link");
    dataRootInfo = archiveRootInfo(dataDir);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const includeUploads = envBool("BACKUP_INCLUDE_UPLOADS", true);
  const includeTemp = envBool("BACKUP_INCLUDE_TEMP", false);
  const includePending = envBool("BACKUP_INCLUDE_PENDING", false);
  const quarantineExclusions = getQuarantineExclusionState();
  const { directory: quarantineDir, metadata: quarantineMetadata, payloads: quarantinePayloads } = quarantineExclusions;
  const quarantineRootInfo = quarantinePayloads.length ? archiveRootInfo(quarantineDir, { allowRootSymlink: true }) : null;

  for (const name of fs.existsSync(dataDir) ? fs.readdirSync(dataDir) : []) {
    if (name.toLowerCase() === "quarantine.json") continue;
    const absolutePath = path.join(dataDir, name);
    const entryPath = normalizeEntryPath(path.posix.join("data", name));
    if (isSensitivePath(entryPath)) continue;
    if (!(name.endsWith(".json") || name === "README.md")) continue;
    const stat = fs.lstatSync(absolutePath, { bigint: true });
    if (quarantineExclusions.isPayloadPath(absolutePath, stat)) continue;
    // An eligible data entry cannot silently disappear from a successful ZIP.
    if (stat.isSymbolicLink()) throw new Error("Backup data source contains a symbolic link or junction");
    if (!stat.isFile()) throw new Error("Backup data source is not a regular file");
    files.push({ absolutePath, entryPath, size: Number(stat.size), archiveRoot: dataRootInfo, sourceStat: stat });
  }
  if (options.jsonArchiveSnapshotPath) {
    // The runtime keeps an immutable legacy JSON archive plus a FULL/WAL
    // append delta. Backups still carry the single canonical JSON member
    // expected by older backups and the restore allowlist.
    const entryPath = "data/audit-logs-archive.json";
    const sourceStat = fs.lstatSync(options.jsonArchiveSnapshotPath, { bigint: true });
    if (!sourceStat.isFile() || sourceStat.isSymbolicLink() || sourceStat.nlink !== 1n) {
      throw new Error("JSON audit archive backup snapshot is unsafe");
    }
    const previous = files.findIndex((file) => file.entryPath === entryPath);
    if (previous >= 0) files.splice(previous, 1);
    files.push({ absolutePath: options.jsonArchiveSnapshotPath, entryPath,
      size: Number(sourceStat.size), archiveRoot: archiveRootInfo(path.dirname(options.jsonArchiveSnapshotPath)), sourceStat });
  }
  if (options.jsonMainSnapshotCaptured) {
    const entryPath = "data/audit-logs.json";
    const previous = files.findIndex((file) => file.entryPath === entryPath);
    if (previous >= 0) files.splice(previous, 1);
    if (options.jsonMainSnapshotPath) {
      const sourceStat = fs.lstatSync(options.jsonMainSnapshotPath, { bigint: true });
      if (!sourceStat.isFile() || sourceStat.isSymbolicLink() || sourceStat.nlink !== 1n) {
        throw new Error("JSON main audit backup snapshot is unsafe");
      }
      files.push({ absolutePath: options.jsonMainSnapshotPath, entryPath,
        size: Number(sourceStat.size), archiveRoot: archiveRootInfo(path.dirname(options.jsonMainSnapshotPath)), sourceStat });
    }
  }

  if (quarantineMetadata) {
    const safeItems = quarantineMetadata.items.filter((item) => {
      const storedPath = path.posix.join("data", "quarantine", item.storedQuarantineFilename);
      return !isSensitivePath(storedPath) && !isSensitiveQuarantineItem(item);
    });
    const safeNames = new Set(safeItems.map((item) => item.storedQuarantineFilename));
    const metadataContents = Buffer.from(JSON.stringify({ ...quarantineMetadata, items: safeItems }));
    files.push({ contents: metadataContents, entryPath: "data/quarantine.json", size: metadataContents.length });
    files.push(...quarantinePayloads.filter((payload) => safeNames.has(payload.filename)).map((payload) => {
      const sourceStat = fs.lstatSync(payload.absolutePath, { bigint: true });
      if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) throw new Error("Quarantine payload is not a regular file");
      return {
        absolutePath: payload.absolutePath,
        entryPath: normalizeEntryPath(path.posix.join("data", "quarantine", payload.filename)),
        size: Number(sourceStat.size),
        archiveRoot: quarantineRootInfo,
        sourceStat,
      };
    }));
  }

  if (isDbEnabled()) {
    const snapshotPath = options.sqliteSnapshotPath;
    if (!snapshotPath || !fs.existsSync(snapshotPath)) throw new Error("SQLite database snapshot is required for backup");
    const sourceStat = fs.lstatSync(snapshotPath, { bigint: true });
    if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) throw new Error("SQLite backup snapshot is not a regular file");
    files.push({ absolutePath: snapshotPath, entryPath: "data/rootark.sqlite", size: Number(sourceStat.size), archiveRoot: dataRootInfo, sourceStat });
    if (options.auditSnapshotPath) {
      const auditStat = fs.lstatSync(options.auditSnapshotPath, { bigint: true });
      if (!auditStat.isFile() || auditStat.isSymbolicLink() || auditStat.nlink !== 1n) throw Error("Strict audit snapshot is unsafe");
      files.push({ absolutePath: options.auditSnapshotPath, entryPath: strictAudit.ARCHIVE_ENTRY,
        size: Number(auditStat.size), archiveRoot: dataRootInfo, sourceStat: auditStat });
    } else if (options.strictAudit) throw Error("Strict audit snapshot is missing");
  } else if (options.sqliteSnapshotPath) {
    throw new Error("SQLite database snapshot cannot be included in a JSON backup");
  }

  if (includeUploads) {
    files.push(...collectFilesRecursive(resolveRuntimePath("uploads"), "uploads", { excludePredicate: quarantineExclusions.isExcludedPath, excludeNamePrefixes: [".rootark-cloud-cache-"] }));
  }

  if (includeTemp || includePending) {
    files.push(...collectFilesRecursive(resolveRuntimePath("temp"), "temp", { excludePredicate: quarantineExclusions.isExcludedPath, excludeNamePrefixes: [".rootark-cloud-cache-"] }));
  }

  const unsuppressedFiles = files.filter((file) => {
    const parts = file.entryPath.split("/");
    const area = parts.shift();
    if (!["uploads", "temp"].includes(area)) return true;
    const name = parts.pop();
    const folderId = parts.pop() || "root";
    return parts.length > 0 || !restoreProviderOrphans.isSuppressed(folderId, name, area, suppressionSnapshot);
  });

  const syncFile = unsuppressedFiles.find((file) => file.entryPath === "data/sync-objects.json");
  if (assertSyncHistoryArchiveCoverage() && !syncFile) {
    throw Object.assign(new Error("Signed sync object history was omitted from backup inventory"), {
      code: "SYNC_HISTORY_NOT_ARCHIVED",
    });
  }
  if (syncFile) attestCiphertextOnlyFile(syncFile.absolutePath);

  // ZIP restore rejects case-folded destination collisions on every platform.
  // Check locally collected entries even when cloud inventory is disabled;
  // otherwise POSIX case-distinct files can create a success ZIP that cannot
  // be restored as a complete, unambiguous selection.
  const collisions = new Map();
  for (const file of unsuppressedFiles) {
    const key = collisionKey(file.entryPath);
    if (collisions.has(key) && collisions.get(key) !== file.entryPath) throw new Error("Backup entry collision");
    collisions.set(key, file.entryPath);
  }

  if (!cloudStorage?.enabled()) return unsuppressedFiles.sort((a, b) => a.entryPath.localeCompare(b.entryPath));

  const stageDir = options.stageDir;
  if (!stageDir) throw new Error("Cloud backup staging is required");
  const known = new Map();
  for (const file of unsuppressedFiles) {
    known.set(file.entryPath, file);
  }
  const areas = [...(includeUploads ? ["uploads"] : []), ...(includeTemp || includePending ? ["temp"] : [])];
  const remoteIdentities = new Set();
  let stageRootInfo = null;
  if (typeof cloudStorage.inventory !== "function") throw new Error("Authoritative cloud inventory is required");
  const remotes = await cloudStorage.inventory({ backupComplete: true });
  // The archive has one destination per logical path, not per provider ID.
  // Reject duplicates from any adapter BEFORE staging a single cloud object,
  // even if its own inventory implementation missed two physical Drive IDs.
  const remotePaths = new Set();
  for (const remote of remotes) {
    if (!areas.includes(remote.area)) continue;
    const folderId = String(remote.folderId || "");
    const name = String(remote.name || "");
    const entryPath = normalizeEntryPath(path.posix.join(remote.area, folderId === "root" ? "" : folderId, name));
    const key = collisionKey(entryPath);
    if (remotePaths.has(key)) throw new Error("Cloud backup inventory contains a duplicate logical path");
    remotePaths.add(key);
  }
  for (const remote of remotes) {
    if (!areas.includes(remote.area)) continue;
    const folderId = String(remote.folderId || "");
    const name = String(remote.name || "");
    const identity = `${remote.provider || "cloud"}:${remote.providerIdentity || remote.id || remote.key || `${remote.area}/${folderId}/${name}`}`;
    if (remoteIdentities.has(identity)) throw new Error("Cloud backup inventory contains a duplicate provider identity");
    remoteIdentities.add(identity);
    if (!folderId || folderId === "." || folderId === ".." || /[\\\\/]/.test(folderId)) throw new Error("Cloud backup inventory contains an unsafe folder");
    if (!name || name !== path.basename(name) || /[\\/]/.test(name) || isSensitivePath(`${remote.area}/${folderId}/${name}`)) throw new Error("Cloud backup inventory contains an unsafe path");
    if (name === "." || name === "..") throw new Error("Cloud backup inventory contains an unsafe path");
    if (process.platform === "win32" && name.includes(":")) throw new Error("Cloud backup inventory contains an unsafe path");
    const entryPath = normalizeEntryPath(path.posix.join(remote.area, folderId === "root" ? "" : folderId, name));
    if (restoreProviderOrphans.isSuppressed(folderId, name, remote.area, suppressionSnapshot)) continue;
    const key = collisionKey(entryPath);
    if (collisions.has(key) && collisions.get(key) !== entryPath) throw new Error("Backup entry collision");
    collisions.set(key, entryPath);
    const staged = path.resolve(stageDir, entryPath);
    if (!staged.startsWith(`${path.resolve(stageDir)}${path.sep}`)) throw new Error("Cloud backup staging escaped its boundary");
    fs.mkdirSync(path.dirname(staged), { recursive: true });
    // Bind the ZIP download to the same provider object representation that
    // was enumerated. Drive pins its physical ID; S3 uses conditional ETag
    // plus the listed byte count because ListObjectsV2 has no version ID.
    let backupInventoryPin;
    if (remote.provider === "gdrive") {
      const physicalId = remote.providerIdentity || remote.id;
      if (typeof physicalId !== "string" || !/^[A-Za-z0-9_-]{1,256}$/.test(physicalId)
        || (remote.id != null && remote.id !== physicalId)) {
        throw new Error("Cloud backup Drive inventory identity is invalid");
      }
      backupInventoryPin = { providerFileId: physicalId };
    } else if (remote.provider === "s3"
      && (remote.providerEtag !== undefined || remote.providerSize !== undefined)) {
      backupInventoryPin = { etag: remote.providerEtag, size: remote.providerSize };
    }
    if (!await cloudStorage.download(folderId, name, staged, remote.area,
      undefined, undefined, backupInventoryPin)) {
      throw new Error("Cloud backup object is unavailable");
    }
    const local = known.get(entryPath);
    if (local) {
      if (await calculateBackupEntryHash(local) !== await calculateFileHash(staged)) throw new Error("Cloud and local backup objects differ");
      fs.rmSync(staged, { force: true });
    } else {
      const sourceStat = fs.lstatSync(staged, { bigint: true });
      if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) throw new Error("Cloud backup staging file is not a regular file");
      stageRootInfo ||= archiveRootInfo(stageDir);
      known.set(entryPath, { absolutePath: staged, entryPath, size: Number(sourceStat.size), cloudOnly: true, archiveRoot: stageRootInfo, sourceStat });
    }
  }
  // A partial selection cannot certify a whole-upload restore baseline.
  // Excluding local uploads must exclude provider uploads as well.
  options.cloudComplete = includeUploads;
  return [...known.values()].sort((a, b) => a.entryPath.localeCompare(b.entryPath));
}

async function createSqliteSnapshot(persistenceMode = isDbEnabled() ? "sqlite" : "json") {
  if (persistenceMode !== (isDbEnabled() ? "sqlite" : "json")) {
    throw new Error("Persistence mode changed while creating backup");
  }
  if (persistenceMode === "json") return null;
  if (!fs.existsSync(getDatabasePath())) throw new Error("SQLite database is missing; backup cannot be created");
  const stageDir = resolveRuntimePath("data", `.sqlite-backup-${crypto.randomUUID()}`);
  const snapshotPath = path.join(stageDir, "rootark.sqlite");
  fs.mkdirSync(stageDir, { recursive: true });
  try {
    const result = await strictAudit.createCoordinatedSnapshots(getDb(), getDatabasePath(), stageDir);
    return { stageDir, ...result };
  } catch (error) {
    try { fs.rmSync(stageDir, { recursive: true, force: true }); } catch {}
    throw error;
  }
}

function calculateFileHash(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    const input = fs.createReadStream(filePath);
    input.on("data", (chunk) => hash.update(chunk));
    input.on("error", reject);
    input.on("end", () => resolve(hash.digest("hex")));
  });
}

function calculateBackupEntryHash(file) {
  if (Buffer.isBuffer(file.contents)) {
    return Promise.resolve(crypto.createHash("sha256").update(file.contents).digest("hex"));
  }
  return calculateFileHash(file.absolutePath);
}

function runtimeRootIdentity() {
  try { return fs.realpathSync(resolveRuntimePath(".")); } catch { return path.resolve(resolveRuntimePath(".")); }
}

function sameRuntimeRoot(left, right) {
  const a = path.normalize(String(left || ""));
  const b = path.normalize(String(right || ""));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function lockOwnerInstanceId() {
  return String(process.env.ROOTARK_INSTANCE_ID || process.env.HOSTNAME || process.env.COMPUTERNAME || os.hostname() || "default").trim();
}

function ownerIsLive(record) {
  if (!Number.isInteger(record?.pid) || record.pid <= 0) return true;
  const hasVersionedOwner = record.formatVersion === OPERATION_LOCK_FORMAT_VERSION || record.version === OPERATION_LOCK_FORMAT_VERSION;
  if (hasVersionedOwner && (!record.instanceId || record.instanceId !== lockOwnerInstanceId())) return true;
  const owner = record.ownerIdentity;
  const requiredIdentity = ["hostId", "bootId", "pidNamespaceId"];
  if (!owner || requiredIdentity.some((key) => typeof owner[key] !== "string" || !owner[key]) ||
      requiredIdentity.some((key) => typeof CURRENT_PROCESS_IDENTITY[key] !== "string" || !CURRENT_PROCESS_IDENTITY[key])) return true;
  if (owner.hostId !== CURRENT_PROCESS_IDENTITY.hostId || owner.bootId !== CURRENT_PROCESS_IDENTITY.bootId || owner.pidNamespaceId !== CURRENT_PROCESS_IDENTITY.pidNamespaceId) return true;
  try {
    process.kill(record.pid, 0);
  } catch (error) {
    return error.code === "ESRCH" ? false : true;
  }
  const currentStartIdentity = processStartIdentity(record.pid, CURRENT_PROCESS_IDENTITY.pidNamespaceId);
  if (typeof owner.processStartIdentity !== "string" || !owner.processStartIdentity || !currentStartIdentity) return true;
  return owner.processStartIdentity === currentStartIdentity;
}

function validLockRecord(record) {
  if (!record || typeof record !== "object") return false;
  if (!Number.isInteger(record.pid) || record.pid <= 0) return false;
  if (record.processInstanceId !== undefined && (typeof record.processInstanceId !== "string" || !record.processInstanceId)) return false;
  if (record.formatVersion === OPERATION_LOCK_FORMAT_VERSION) {
    return typeof record.token === "string" && Boolean(record.token) && typeof record.operation === "string" && Boolean(record.operation) && typeof record.startedAt === "string" && Number.isFinite(Date.parse(record.startedAt)) && typeof record.runtimeRoot === "string" && Boolean(record.runtimeRoot);
  }
  return true;
}

function lockError(code, message) {
  const error = new Error(message);
  error.code = code;
  return error;
}

function readLockState() {
  let snapshot;
  try { snapshot = readFileSnapshot(LOCK_FILE, "utf8"); } catch (error) {
    if (error.code === "ENOENT") return { kind: "missing" };
    throw error;
  }
  const { stat, contents } = snapshot;
  if (!snapshot.stable) return { kind: "malformed", mtimeMs: Number(stat.mtimeMs), contents, stat };
  let record;
  try { record = JSON.parse(contents); } catch { return { kind: "malformed", mtimeMs: Number(stat.mtimeMs), contents, stat }; }
  if (!validLockRecord(record)) return { kind: "malformed", mtimeMs: Number(stat.mtimeMs), contents, stat };
  if (record.runtimeRoot && !sameRuntimeRoot(record.runtimeRoot, runtimeRootIdentity())) return { kind: "mismatch", record };
  const createdAtMs = Date.parse(record.startedAt || "");
  const ageMs = Math.max(Date.now() - Number(stat.mtimeMs), Number.isFinite(createdAtMs) ? Date.now() - createdAtMs : 0);
  const live = ownerIsLive(record);
  const staleMs = boundedLockDuration("BACKUP_LOCK_STALE_MS", 6 * 60 * 60 * 1000);
  return { kind: "valid", record, contents, stat, mtimeMs: Number(stat.mtimeMs), ageMs, live, stale: !live && (record.formatVersion === OPERATION_LOCK_FORMAT_VERSION || ageMs >= staleMs) };
}

function statIdentity(stat) {
  return stat ? {
    dev: typeof stat.dev === "bigint" ? stat.dev.toString() : stat.dev,
    ino: typeof stat.ino === "bigint" ? stat.ino.toString() : stat.ino,
    size: typeof stat.size === "bigint" ? Number(stat.size) : stat.size,
    mtimeMs: typeof stat.mtimeMs === "bigint" ? Number(stat.mtimeMs) : stat.mtimeMs,
    ctimeMs: typeof stat.ctimeMs === "bigint" ? Number(stat.ctimeMs) : stat.ctimeMs,
    birthtimeMs: typeof stat.birthtimeMs === "bigint" ? Number(stat.birthtimeMs) : stat.birthtimeMs,
  } : null;
}

function exactFileId(value) {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string" && /^(0|[1-9]\d*)$/.test(value)) return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  return null;
}

function sameFileIdentity(left, right) {
  if (!left || !right) return false;
  const leftDev = exactFileId(left.dev);
  const leftIno = exactFileId(left.ino);
  return leftDev !== null && leftIno !== null && leftDev === exactFileId(right.dev) && leftIno === exactFileId(right.ino)
    && (left.birthtimeMs === right.birthtimeMs || left.ctimeMs === right.ctimeMs);
}

function sameStatIdentity(left, right) {
  if (!left || !right) return false;
  return exactFileId(left.dev) !== null && exactFileId(left.ino) !== null
    && exactFileId(left.dev) === exactFileId(right.dev) && exactFileId(left.ino) === exactFileId(right.ino)
    && ["size", "mtimeMs", "ctimeMs", "birthtimeMs"].every((key) => left[key] === right[key]);
}

function sameRenamedFileIdentity(left, right) {
  if (!left || !right) return false;
  return exactFileId(left.dev) !== null && exactFileId(left.ino) !== null
    && exactFileId(left.dev) === exactFileId(right.dev) && exactFileId(left.ino) === exactFileId(right.ino)
    && ["size", "mtimeMs", "birthtimeMs"].every((key) => left[key] === right[key]);
}

function readFileSnapshot(filePath, encoding) {
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const openedStat = fs.fstatSync(fd, { bigint: true });
    if (!openedStat.isFile()) return { stat: openedStat, contents: "", stable: false };
    let pathStat;
    try { pathStat = fs.lstatSync(filePath, { bigint: true }); } catch { return { stat: openedStat, contents: "", stable: false }; }
    if (!pathStat.isFile() || pathStat.isSymbolicLink() || !sameFileIdentity(pathStat, openedStat)) return { stat: openedStat, contents: "", stable: false };
    let contents;
    try { contents = fs.readFileSync(fd, encoding); } catch { return { stat: openedStat, contents: "", stable: false }; }
    const finalStat = fs.fstatSync(fd, { bigint: true });
    let finalPathStat;
    try { finalPathStat = fs.lstatSync(filePath, { bigint: true }); } catch { return { stat: finalStat, contents, stable: false }; }
    const pathStillMatches = finalPathStat.isFile() && !finalPathStat.isSymbolicLink() && sameFileIdentity(finalStat, finalPathStat);
    return { stat: finalStat, contents, stable: pathStillMatches && sameStatIdentity(statIdentity(openedStat), statIdentity(finalStat)) };
  } finally {
    if (fd !== undefined) { try { fs.closeSync(fd); } catch {} }
  }
}

function lockObservation(state) {
  return { contents: state.contents, stat: state.stat };
}

function sameLockObservation(observed, current) {
  return Boolean(observed && current?.contents !== undefined && observed.contents === current.contents && sameStatIdentity(statIdentity(observed.stat), statIdentity(current.stat)));
}

function takeoverObservation(observed) {
  return {
    sha256: crypto.createHash("sha256").update(observed.contents).digest("hex"),
    size: Buffer.byteLength(observed.contents),
    stat: statIdentity(observed.stat),
  };
}

function authorityPathIsSafe(target) {
  return path.dirname(path.resolve(target)) === path.resolve(BACKUPS_DIR) && path.basename(target) === path.basename(LOCK_TAKEOVER_DIR);
}

function validTakeoverToken(token) {
  return typeof token === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(token);
}

function validTakeoverAuthority(record) {
  return record && record.version === OPERATION_LOCK_FORMAT_VERSION && validTakeoverToken(record.token) && Number.isInteger(record.pid) && record.pid > 0 && (record.processInstanceId === undefined || (typeof record.processInstanceId === "string" && Boolean(record.processInstanceId))) && typeof record.instanceId === "string" && Boolean(record.instanceId) && typeof record.claimedAt === "string" && Number.isFinite(Date.parse(record.claimedAt)) && typeof record.runtimeRoot === "string" && sameRuntimeRoot(record.runtimeRoot, runtimeRootIdentity()) && record.lockPath === LOCK_FILE && record.evidencePath === LOCK_TAKEOVER_EVIDENCE && record.observed && typeof record.observed.sha256 === "string" && Number.isInteger(record.observed.size) && record.observed.stat;
}

function readTakeoverAuthority() {
  let stat;
  try {
    const link = fs.lstatSync(LOCK_TAKEOVER_DIR, { bigint: true });
    if (!link.isDirectory() || link.isSymbolicLink() || !authorityPathIsSafe(LOCK_TAKEOVER_DIR)) return { kind: "ambiguous" };
    stat = link;
  } catch (error) {
    if (error.code === "ENOENT") return { kind: "missing" };
    throw error;
  }
  let snapshot;
  try { snapshot = readFileSnapshot(LOCK_TAKEOVER_META, "utf8"); } catch { return { kind: "malformed", mtimeMs: Number(stat.mtimeMs) }; }
  if (!snapshot.stable) return { kind: "ambiguous" };
  let currentDirectory;
  try { currentDirectory = fs.lstatSync(LOCK_TAKEOVER_DIR, { bigint: true }); } catch { return { kind: "ambiguous" }; }
  if (!currentDirectory.isDirectory() || currentDirectory.isSymbolicLink() || !sameFileIdentity(stat, currentDirectory)) return { kind: "ambiguous" };
  let record;
  try { record = JSON.parse(snapshot.contents); } catch { return { kind: "malformed", mtimeMs: Number(stat.mtimeMs) }; }
  if (!validTakeoverAuthority(record)) return { kind: "mismatch", record };
  const ageMs = Math.max(Date.now() - Number(stat.mtimeMs), Date.now() - Date.parse(record.claimedAt));
  return { kind: "valid", record, live: ownerIsLive(record), stale: ageMs > MAX_LOCK_TTL_MS };
}

function evidenceMatchesAuthority(record, evidencePath = LOCK_TAKEOVER_EVIDENCE) {
  let snapshot;
  try {
    snapshot = readFileSnapshot(evidencePath);
  } catch (error) {
    return evidencePath === LOCK_TAKEOVER_EVIDENCE && error.code === "ENOENT";
  }
  if (!snapshot.stable) return false;
  const { stat, contents: bytes } = snapshot;
  return crypto.createHash("sha256").update(bytes).digest("hex") === record.observed.sha256 && bytes.length === record.observed.size && sameRenamedFileIdentity(statIdentity(stat), record.observed.stat);
}

function removeTakeoverAuthority(token) {
  const state = readTakeoverAuthority();
  if (state.kind === "missing") return;
  if (state.kind !== "valid" || state.record.token !== token) throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
  const authorityName = path.basename(LOCK_TAKEOVER_META);
  const evidenceName = path.basename(LOCK_TAKEOVER_EVIDENCE);
  const cleanupPrefix = `.evidence-cleanup-${token}-`;
  const entries = fs.readdirSync(LOCK_TAKEOVER_DIR);
  const cleanupEntries = entries.filter((entry) => entry.startsWith(cleanupPrefix));
  if (cleanupEntries.length > 1 || entries.some((entry) => entry !== authorityName && entry !== evidenceName && !cleanupEntries.includes(entry))) {
    throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
  }
  let cleanupPath;
  if (cleanupEntries.length) {
    if (entries.includes(evidenceName)) throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
    cleanupPath = path.join(LOCK_TAKEOVER_DIR, cleanupEntries[0]);
    if (!evidenceMatchesAuthority(state.record, cleanupPath)) throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
    fs.rmSync(cleanupPath, { force: false });
  } else if (entries.includes(evidenceName)) {
    cleanupPath = path.join(LOCK_TAKEOVER_DIR, `${cleanupPrefix}${crypto.randomUUID()}`);
    try { fs.renameSync(LOCK_TAKEOVER_EVIDENCE, cleanupPath); } catch (error) { if (error.code !== "ENOENT") throw error; cleanupPath = undefined; }
    if (cleanupPath) {
      if (!evidenceMatchesAuthority(state.record, cleanupPath)) throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
      fs.rmSync(cleanupPath, { force: false });
    }
  }
  if (fs.readdirSync(LOCK_TAKEOVER_DIR).some((entry) => entry !== authorityName)) throw lockError("BACKUP_LOCKED", "Evidence de takeover de lock ambigua");
  try { fs.rmSync(LOCK_TAKEOVER_META, { force: false }); } catch (error) { if (error.code !== "ENOENT") throw error; }
  try { fs.rmdirSync(LOCK_TAKEOVER_DIR); } catch (error) { if (error.code !== "ENOENT") throw error; }
}

function recoverTakeoverAuthority() {
  const state = readTakeoverAuthority();
  if (state.kind === "missing") return;
  if (state.kind === "valid" && state.live) throw lockError("BACKUP_LOCKED", "Reivindicacao de takeover de lock de backup em andamento");
  if (state.kind === "malformed") throw lockError("BACKUP_LOCKED", "Autoridade de takeover de lock invalida");
  if (state.kind !== "valid") throw lockError("BACKUP_LOCKED", "Autoridade de takeover de lock ambigua");
  removeTakeoverAuthority(state.record.token);
}

function acquireTakeoverAuthority(observed, operation) {
  recoverTakeoverAuthority();
  const token = crypto.randomUUID();
  const authority = {
    version: OPERATION_LOCK_FORMAT_VERSION,
    token,
    operation,
    pid: process.pid,
    processInstanceId: CURRENT_PROCESS_INSTANCE_ID,
    instanceId: lockOwnerInstanceId(),
    ownerIdentity: CURRENT_PROCESS_IDENTITY,
    claimedAt: new Date().toISOString(),
    runtimeRoot: runtimeRootIdentity(),
    lockPath: LOCK_FILE,
    evidencePath: LOCK_TAKEOVER_EVIDENCE,
    observed: takeoverObservation(observed),
  };
  try { fs.mkdirSync(LOCK_TAKEOVER_DIR, { recursive: false, mode: 0o700 }); } catch (error) {
    if (error.code !== "EEXIST") throw error;
    recoverTakeoverAuthority();
    fs.mkdirSync(LOCK_TAKEOVER_DIR, { recursive: false, mode: 0o700 });
  }
  try {
    writeDurableFile(LOCK_TAKEOVER_META, JSON.stringify(authority));
    const current = readLockState();
    if (!sameLockObservation(observed, current)) {
      removeTakeoverAuthority(token);
      return null;
    }
    fs.renameSync(LOCK_FILE, LOCK_TAKEOVER_EVIDENCE);
    const evidence = fs.readFileSync(LOCK_TAKEOVER_EVIDENCE);
    if (crypto.createHash("sha256").update(evidence).digest("hex") !== authority.observed.sha256 || evidence.length !== authority.observed.size) throw new Error("Backup lock evidence changed during takeover");
    return { authorityToken: token, evidencePath: LOCK_TAKEOVER_EVIDENCE };
  } catch (error) {
    try { removeTakeoverAuthority(token); } catch {}
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

function writeDurableFile(filePath, contents) {
  const temporary = `${filePath}.${crypto.randomUUID()}.tmp`;
  let fd;
  try {
    fd = fs.openSync(temporary, "wx");
    const bytes = Buffer.from(contents);
    let offset = 0;
    while (offset < bytes.length) {
      const written = fs.writeSync(fd, bytes, offset, bytes.length - offset);
      if (!written) throw new Error("Durable file write made no progress");
      offset += written;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    renameSyncWithWindowsEpermRetry(temporary, filePath);
    syncDirectory(path.dirname(filePath));
  } catch (error) {
    try { if (fd !== undefined) fs.closeSync(fd); } catch {}
    try { fs.rmSync(temporary, { force: true }); } catch {}
    throw error;
  }
}

function syncDirectory(directory) {
  // Windows Node does not expose a supported parent-directory fsync path; directory-entry power-loss durability remains platform-dependent there.
  if (process.platform === "win32") return;
  const fd = fs.openSync(directory, "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function renameDurably(source, destination) {
  fs.renameSync(source, destination);
  syncDirectory(path.dirname(destination));
}

function removeDurably(target, options = { force: false }) {
  fs.rmSync(target, options);
  syncDirectory(path.dirname(target));
}

function lockRecord(operation, token, claimToken = null) {
  return {
    formatVersion: OPERATION_LOCK_FORMAT_VERSION,
    token,
    operation,
    pid: process.pid,
    processInstanceId: CURRENT_PROCESS_INSTANCE_ID,
    instanceId: lockOwnerInstanceId(),
    ownerIdentity: CURRENT_PROCESS_IDENTITY,
    startedAt: new Date().toISOString(),
    runtimeRoot: runtimeRootIdentity(),
    takeoverClaimToken: claimToken,
  };
}

function failClosedLockDescriptor(fd) {
  if (fd === undefined) return;
  try {
    fs.ftruncateSync(fd, 0);
    const expiredAt = new Date(0);
    fs.futimesSync(fd, expiredAt, expiredAt);
    fs.fsyncSync(fd);
  } catch {}
}

function writeLock(operation, token = crypto.randomUUID(), claimToken = null) {
  const record = lockRecord(operation, token, claimToken);
  let fd;
  try {
    fd = fs.openSync(LOCK_FILE, "wx");
    const contents = Buffer.from(JSON.stringify(record));
    let offset = 0;
    while (offset < contents.length) {
      const written = fs.writeSync(fd, contents, offset, contents.length - offset);
      if (!written) throw new Error("Backup lock write made no progress");
      offset += written;
    }
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    return token;
  } catch (error) {
    failClosedLockDescriptor(fd);
    try { if (fd !== undefined) fs.closeSync(fd); } catch {}
    // Keep partial records fail-closed; ambiguous ownership requires operator recovery.
    throw error;
  }
}

function claimStaleLock(observed, operation) {
  const authority = acquireTakeoverAuthority(observed, operation);
  if (!authority) return null;
  const token = authority.authorityToken;
  try {
    writeLock(operation, token, token);
    const current = readLockState();
    if (current.kind !== "valid" || current.record.token !== token) throw lockError("BACKUP_LOCKED", "Lock de backup nao confirmou a posse");
    removeTakeoverAuthority(token);
    return token;
  } catch (error) {
    try { removeTakeoverAuthority(token); } catch {}
    throw error;
  }
}

function acquireLock(operation) {
  fs.mkdirSync(BACKUPS_DIR, { recursive: true });
  if (operationLock) throw lockError("BACKUP_LOCKED", `Operacao de ${operationLock.operation} em andamento`);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    recoverTakeoverAuthority();
    const state = readLockState();
    if (state.kind === "mismatch") throw lockError("BACKUP_LOCKED", "Lock de backup pertence a outra raiz de runtime");
    if (state.kind === "valid" && !state.stale) throw lockError("BACKUP_LOCKED", "Outra operacao de backup/restauracao esta em andamento");
    if (state.kind === "malformed") throw lockError("BACKUP_LOCKED", "Lock de backup invalido");

    if (state.kind === "missing") {
      try {
        const token = writeLock(operation);
        operationLock = { operation, token };
        return createLockRelease(operation, token);
      } catch (error) {
        if (error.code === "EEXIST") continue;
        throw lockError("BACKUP_LOCK_WRITE_FAILED", "Falha ao gravar lock de backup");
      }
    }

    const observed = lockObservation(state);
    let claim;
    try { claim = claimStaleLock(observed, operation); } catch (error) {
      if (error.code === "ENOENT") continue;
      throw lockError("BACKUP_LOCKED", "Nao foi possivel reivindicar o lock de backup");
    }
    if (!claim) continue;
    operationLock = { operation, token: claim };
    return createLockRelease(operation, claim);
  }
  throw lockError("BACKUP_LOCKED", "Aquisicao concorrente do lock de backup nao foi resolvida");
}

function createLockRelease(operation, token) {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    if (operationLock?.token === token) operationLock = null;
    try {
      const current = JSON.parse(fs.readFileSync(LOCK_FILE, "utf8"));
      if (current.token === token) fs.rmSync(LOCK_FILE, { force: false });
    } catch {
      // The lock is already gone or malformed; never delete another operation's lock.
    }
  };
}

async function createZipArchive(archivePath, manifest, files) {
  assertZk10LegacyBackupNotStrict();
  const serializedManifest = JSON.stringify(manifest, null, 2);
  const manifestTooLarge = Buffer.byteLength(serializedManifest, "utf8") > MAX_BACKUP_MANIFEST_BYTES;
  const closeTimeoutMs = Math.max(50, Math.min(5000, envNumber("BACKUP_OUTPUT_CLOSE_TIMEOUT_MS", 1000)));
  const cleanupRetries = 2;
  const cleanupDelayMs = 25;
  await new Promise((resolve, reject) => {
    let settled = false;
    let owned = false;
    let outputClosed = false;
    let finalized = false;
    let archive;
    let output;
    let fd;
    const sourceStreams = new Set();

    const closeOutput = () => {
      if (!output || outputClosed || output.destroyed) return;
      try { output.destroy(); } catch {}
    };

    const waitForOutputClose = () => {
      if (!output || outputClosed || output.closed) return Promise.resolve();
      return new Promise((done) => {
        let timer;
        const finishWait = () => {
          if (timer) clearTimeout(timer);
          output.removeListener("close", finishWait);
          done();
        };
        timer = setTimeout(finishWait, closeTimeoutMs);
        output.once("close", finishWait);
      });
    };

    const removeOwnedArchive = async () => {
      if (!owned) return;
      let lastError;
      for (let attempt = 0; attempt <= cleanupRetries; attempt += 1) {
        try {
          fs.rmSync(archivePath, { force: false });
          return;
        } catch (error) {
          if (error.code === "ENOENT") return;
          lastError = error;
          if (attempt < cleanupRetries) await new Promise((done) => setTimeout(done, cleanupDelayMs));
        }
      }
      throw lastError;
    };

    const stopArchive = () => {
      try {
        if (archive && typeof archive.abort === "function") archive.abort();
        else if (archive && typeof archive.destroy === "function") archive.destroy();
      } catch {}
      for (const sourceStream of sourceStreams) {
        try {
          if (typeof sourceStream.abortSource === "function") sourceStream.abortSource();
          else sourceStream.destroy();
        } catch {}
      }
      closeOutput();
    };

    const finish = async (error) => {
      if (settled) return;
      if (error) {
        settled = true;
        stopArchive();
        await waitForOutputClose();
        try { await removeOwnedArchive(); } catch (cleanupError) { error.cleanupError = cleanupError; }
        reject(error);
        return;
      }
      if (!finalized || !outputClosed) return;
      settled = true;
      resolve();
    };

    const onArchiveError = (error) => { void finish(error); };
    const onOutputError = (error) => { void finish(error); };

    try {
      fd = fs.openSync(archivePath, "wx");
      owned = true;
      if (manifestTooLarge) {
        throw Object.assign(new Error("Backup manifest exceeds the supported size"), {
          code: "BACKUP_MANIFEST_TOO_LARGE",
        });
      }
      output = fs.createWriteStream(archivePath, { fd, autoClose: true });
      archive = new ZipArchive({ zlib: { level: 9 } });
      output.on("close", () => { outputClosed = true; void finish(); });
      output.on("error", onOutputError);
      archive.on("error", onArchiveError);
      archive.pipe(output);
      archive.append(serializedManifest, { name: "backup-manifest.json" });
      for (const file of files) {
        if (Buffer.isBuffer(file.contents)) archive.append(file.contents, { name: file.entryPath });
        else {
          const source = archiveSourceMetadata(file);
          const sourceStream = createVerifiedArchiveStream(source);
          sourceStreams.add(sourceStream);
          sourceStream.once("end", () => sourceStreams.delete(sourceStream));
          sourceStream.once("close", () => sourceStreams.delete(sourceStream));
          sourceStream.on("error", onArchiveError);
          archive.append(sourceStream, {
            name: file.entryPath,
            date: source.sourceStat.mtime,
            mode: Number(source.sourceStat.mode),
          });
        }
      }
      Promise.resolve(archive.finalize()).then(() => { finalized = true; void finish(); }, onArchiveError);
    } catch (error) {
      if (fd !== undefined && !output) { try { fs.closeSync(fd); } catch {} }
      void finish(error);
    }
  });
}

function getArchivePath(filename) {
  const safeName = path.basename(filename || "");
  if (!/^rootark-(backup|pre-restore)-\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}(?:-\d{3}-[a-f0-9]{8})?\.zip$/.test(safeName)) {
    return null;
  }
  const archivePath = path.resolve(BACKUPS_DIR, safeName);
  const root = path.resolve(BACKUPS_DIR);
  return archivePath === root || archivePath.startsWith(`${root}${path.sep}`) ? archivePath : null;
}

function retentionTombstone(archivePath) {
  const root = path.resolve(BACKUPS_DIR);
  const target = path.resolve(`${archivePath}${RETENTION_TOMBSTONE_SUFFIX}`);
  if (!target.startsWith(`${root}${path.sep}`)) throw new Error("Retention tombstone escaped backup root");
  return target;
}

function retentionTombstoneMetadata(tombstone) {
  const root = path.resolve(BACKUPS_DIR);
  const metadata = path.resolve(`${tombstone}.json`);
  if (!metadata.startsWith(`${root}${path.sep}`)) throw new Error("Retention metadata escaped backup root");
  return metadata;
}

function writeRetentionMetadata(tombstone, backup) {
  const metadataPath = retentionTombstoneMetadata(tombstone);
  const temporary = `${metadataPath}.${crypto.randomUUID()}.tmp`;
  const value = JSON.stringify({ backupId: backup.id, filename: backup.filename, checksum: backup.checksum || null });
  try {
    fs.writeFileSync(temporary, value, { encoding: "utf8", flag: "wx" });
    fs.renameSync(temporary, metadataPath);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
  return metadataPath;
}

function retentionTransactionPath(transactionId) {
  const directory = path.resolve(RETENTION_TRANSACTIONS_DIR, `tx-${transactionId}`);
  const root = path.resolve(RETENTION_TRANSACTIONS_DIR);
  if (!directory.startsWith(`${root}${path.sep}`)) throw new Error("Retention transaction escaped backup root");
  return path.join(directory, "transaction.json");
}

function validRetentionTransaction(transaction) {
  if (!transaction || transaction.version !== 1 || typeof transaction.transactionId !== "string" || !transaction.transactionId || !["prepared", "archive_moved", "history_removed", "cleanup_committed"].includes(transaction.phase)) return false;
  if (typeof transaction.backupId !== "string" || !transaction.backupId || typeof transaction.filename !== "string" || !getArchivePath(transaction.filename)) return false;
  if (typeof transaction.checksum !== "string" || !/^[a-f0-9]{64}$/i.test(transaction.checksum)) return false;
  return transaction.archivePath === getArchivePath(transaction.filename) && transaction.tombstonePath === retentionTombstone(transaction.archivePath);
}

function persistRetentionTransaction(transaction) {
  const transactionPath = retentionTransactionPath(transaction.transactionId);
  const transactionDirectory = path.dirname(transactionPath);
  for (const [directory, parent] of [[RETENTION_TRANSACTIONS_DIR, BACKUPS_DIR], [transactionDirectory, RETENTION_TRANSACTIONS_DIR]]) {
    try {
      fs.mkdirSync(directory);
      syncDirectory(parent);
    } catch (error) {
      if (error.code !== "EEXIST" || !fs.statSync(directory).isDirectory()) throw error;
    }
  }
  writeDurableFile(transactionPath, JSON.stringify(transaction));
  return transactionPath;
}

function listRetentionTransactions() {
  if (!fs.existsSync(RETENTION_TRANSACTIONS_DIR)) return [];
  const records = [];
  for (const name of fs.readdirSync(RETENTION_TRANSACTIONS_DIR)) {
    const directory = path.join(RETENTION_TRANSACTIONS_DIR, name);
    if (!name.startsWith("tx-") || !fs.statSync(directory).isDirectory()) throw new Error("Malformed retention transaction directory");
    const transactionPath = path.join(directory, "transaction.json");
    if (!fs.existsSync(transactionPath)) {
      if (fs.readdirSync(directory).length === 0) { removeDurably(directory, { recursive: true, force: false }); continue; }
      throw new Error("Retention transaction metadata is missing");
    }
    let transaction;
    try { transaction = JSON.parse(fs.readFileSync(transactionPath, "utf8")); } catch { throw new Error("Malformed retention transaction metadata"); }
    if (!validRetentionTransaction(transaction)) throw new Error("Invalid retention transaction identity");
    records.push({ transaction, transactionPath, directory });
  }
  const claims = new Set();
  for (const { transaction } of records) {
    for (const claim of [String(transaction.backupId), `filename:${transaction.filename}`]) {
      if (claims.has(claim)) throw new Error("Multiple retention transactions claim one backup");
      claims.add(claim);
    }
  }
  return records;
}

function removeRetentionTransaction(record) {
  removeDurably(record.transactionPath, { force: false });
  removeDurably(record.directory, { recursive: true, force: false });
}

function sameArchiveBytes(left, right) {
  return fs.existsSync(left) && fs.existsSync(right) && fs.readFileSync(left).equals(fs.readFileSync(right));
}

function retentionHistoryMatches(transaction) {
  return backupRepository.listBackups().filter((backup) => backup.id === transaction.backupId || backup.filename === transaction.filename);
}

function recoverRetentionTransactions() {
  for (const record of listRetentionTransactions()) {
    const transaction = record.transaction;
    const original = transaction.archivePath;
    const tombstone = transaction.tombstonePath;
    const originalExists = fs.existsSync(original);
    const tombstoneExists = fs.existsSync(tombstone);
    if ((originalExists && !awaitableChecksum(original, transaction.checksum)) || (tombstoneExists && !awaitableChecksum(tombstone, transaction.checksum))) throw new Error("Retention archive checksum mismatch");
    const history = retentionHistoryMatches(transaction);
    if (history.length > 1) throw new Error("Ambiguous retention transaction history");
    if (originalExists && tombstoneExists && !sameArchiveBytes(original, tombstone)) throw new Error("Conflicting retention archive bytes");

    if (transaction.phase === "prepared" || transaction.phase === "archive_moved") {
      if (history.length === 1) {
        if (originalExists && tombstoneExists) removeDurably(tombstone, { force: false });
        else if (!originalExists && tombstoneExists) renameDurably(tombstone, original);
        else if (!originalExists) throw new Error("Retention history points to a missing archive");
        if (awaitableChecksum(original, transaction.checksum) === false) throw new Error("Retention archive checksum mismatch");
        removeRetentionTransaction(record);
        continue;
      }
      if (transaction.phase === "prepared") throw new Error("Prepared retention transaction lost repository history");
      if (originalExists && tombstoneExists) { removeDurably(original, { force: false }); removeDurably(tombstone, { force: false }); }
      else if (tombstoneExists) removeDurably(tombstone, { force: false });
      else if (originalExists) throw new Error("Retention cleanup found an unowned archive");
      removeRetentionTransaction(record);
      continue;
    }

    if (history.length > 0) throw new Error("Retention history survived repository-delete phase");
    if (originalExists && tombstoneExists) { removeDurably(original, { force: false }); removeDurably(tombstone, { force: false }); }
    else if (tombstoneExists) removeDurably(tombstone, { force: false });
    else if (originalExists) throw new Error("Retention cleanup found an unowned archive");
    removeRetentionTransaction(record);
  }
}

function awaitableChecksum(filePath, expected) {
  if (!fs.existsSync(filePath)) return false;
  const hash = crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
  return hash === expected;
}

function recoverLegacyRetentionTombstones() {
  if (!fs.existsSync(BACKUPS_DIR)) return;
  const names = fs.readdirSync(BACKUPS_DIR);
  const tombstoneNames = names.filter((name) => name.endsWith(RETENTION_TOMBSTONE_SUFFIX));
  for (const name of names.filter((value) => value.endsWith(`${RETENTION_TOMBSTONE_SUFFIX}.json`))) {
    const tombstone = name.slice(0, -5);
    if (!tombstoneNames.includes(tombstone)) throw new Error("Retention metadata without tombstone");
  }
  const claims = new Map();
  const records = [];
  for (const name of tombstoneNames) {
    const original = getArchivePath(name.slice(0, -RETENTION_TOMBSTONE_SUFFIX.length));
    const tombstone = path.resolve(BACKUPS_DIR, name);
    if (!original || !tombstone.startsWith(`${path.resolve(BACKUPS_DIR)}${path.sep}`)) throw new Error("Invalid retention tombstone path");
    const metadataPath = retentionTombstoneMetadata(tombstone);
    let metadata;
    try { metadata = JSON.parse(fs.readFileSync(metadataPath, "utf8")); } catch { throw new Error("Malformed retention tombstone metadata"); }
    if (metadata.filename !== path.basename(original) || !metadata.backupId) throw new Error("Retention tombstone identity mismatch");
    for (const claim of [String(metadata.backupId), `filename:${metadata.filename}`]) {
      if (claims.has(claim)) throw new Error("Multiple retention tombstones claim one backup");
      claims.set(claim, name);
    }
    records.push({ original, tombstone, metadata, metadataPath });
  }
  const history = backupRepository.listBackups();
  for (const { original, tombstone, metadata, metadataPath } of records) {
    const matches = history.filter((backup) => backup.id === metadata.backupId || backup.filename === metadata.filename);
    if (matches.length > 1) throw new Error("Ambiguous retention tombstone history");
    if (fs.existsSync(original)) {
      if (matches.length === 0 || (matches[0].checksum && matches[0].checksum !== metadata.checksum) || (metadata.checksum && matches[0].checksum !== metadata.checksum)) throw new Error("Conflicting retention archive evidence");
      if (sameArchiveBytes(original, tombstone)) { removeDurably(tombstone, { force: false }); removeDurably(metadataPath, { force: false }); }
      else throw new Error("Conflicting retention archive bytes");
    } else if (matches.length === 1) {
      if (metadata.checksum !== null && metadata.checksum !== undefined && matches[0].checksum !== metadata.checksum) throw new Error("Retention checksum mismatch");
      if (matches[0].checksum && !metadata.checksum) throw new Error("Retention checksum evidence missing");
      renameDurably(tombstone, original);
      removeDurably(metadataPath, { force: false });
    } else {
      removeDurably(tombstone, { force: false });
      removeDurably(metadataPath, { force: false });
    }
  }
}

function recoverRetentionTombstones() {
  // Exported for direct callers: may delete archived private bytes or history.
  assertZk10LegacyBackupNotStrict();
  recoverRetentionTransactions();
  recoverLegacyRetentionTombstones();
}

function cleanupOrphanCloudBackupStages() {
  const stageRoot = path.join(BACKUPS_DIR, ".cloud-stage");
  let rootStat;
  try { rootStat = fs.lstatSync(stageRoot); }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw new Error("Backup cloud staging directory is unsafe");
  const backupsReal = fs.realpathSync(BACKUPS_DIR);
  const stageRootReal = fs.realpathSync(stageRoot);
  if (!isPathWithin(backupsReal, stageRootReal) || stageRootReal === backupsReal) throw new Error("Backup cloud staging directory escaped its boundary");

  for (const name of fs.readdirSync(stageRoot)) {
    if (!/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(name)) {
      throw new Error("Backup cloud staging contains an unrecognized entry");
    }
    const stagePath = path.resolve(stageRoot, name);
    if (path.dirname(stagePath) !== path.resolve(stageRoot)) throw new Error("Backup cloud staging entry escaped its boundary");
    const stageStat = fs.lstatSync(stagePath);
    if (stageStat.isSymbolicLink() || !stageStat.isDirectory()) throw new Error("Backup cloud staging entry is unsafe");
    const stageReal = fs.realpathSync(stagePath);
    if (!isPathWithin(stageRootReal, stageReal) || stageReal === stageRootReal) throw new Error("Backup cloud staging entry escaped its boundary");
    removeDurably(stagePath, { recursive: true, force: false });
  }

  fs.rmdirSync(stageRoot);
  syncDirectory(BACKUPS_DIR);
  return true;
}

function cleanupOrphanSqliteBackupStages() {
  const dataDir = resolveRuntimePath("data");
  let names;
  try { names = fs.readdirSync(dataDir); }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
  const stageNames = names.filter((name) => name.startsWith(SQLITE_BACKUP_STAGE_PREFIX));
  if (stageNames.length > MAX_ORPHAN_SQLITE_BACKUP_STAGES) throw new Error("Too many SQLite backup staging directories require recovery");
  if (!stageNames.length) return false;

  const dataReal = fs.realpathSync(dataDir);
  for (const name of stageNames) {
    if (!/^\.sqlite-backup-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(name)) {
      throw new Error("SQLite backup staging contains an unrecognized entry");
    }
    const stagePath = path.resolve(dataDir, name);
    if (path.dirname(stagePath) !== path.resolve(dataDir)) throw new Error("SQLite backup staging entry escaped its boundary");
    const stageStat = fs.lstatSync(stagePath);
    if (stageStat.isSymbolicLink() || !stageStat.isDirectory()) throw new Error("SQLite backup staging directory is unsafe");
    const stageReal = fs.realpathSync(stagePath);
    if (!isPathWithin(dataReal, stageReal) || stageReal === dataReal) throw new Error("SQLite backup staging directory escaped its boundary");
    for (const entry of fs.readdirSync(stagePath)) {
      if (!SQLITE_BACKUP_STAGE_FILES.has(entry)) throw new Error("SQLite backup staging contains an unrecognized file");
      const entryStat = fs.lstatSync(path.join(stagePath, entry));
      if (entryStat.isSymbolicLink() || !entryStat.isFile()) throw new Error("SQLite backup staging contains an unsafe file");
    }
    removeDurably(stagePath, { recursive: true, force: false });
  }
  return true;
}

async function recoverRetentionAtStartup() {
  // Legacy retained ciphertext/SQLite stages are not globally owner-authorized
  // for deletion. Preserve them under strict cutover, without blocking boot.
  if (isZk10LegacyBackupStrict()) return;
  const release = acquireLock("backup-history-recovery");
  let inventoryLease = null;
  try {
    if (typeof cloudStorage?.resolveInventoryContext === "function") await cloudStorage.resolveInventoryContext();
    inventoryLease = await restoreProviderOrphans.acquireInventoryLock();
    // The strict state may have changed while inventory operations awaited.
    if (isZk10LegacyBackupStrict()) return;
    recoverRetentionTombstones();
    cleanupOrphanCloudBackupStages();
    cleanupOrphanSqliteBackupStages();
  } finally {
    inventoryLease?.release();
    release();
  }
}

async function cleanupRetention(options = {}) {
  // This exported service entrypoint may run outside the guarded scheduler.
  // Retention removes historical ZIP bytes and their durable references.
  assertZk10LegacyBackupNotStrict();
  const release = options.lockHeld ? null : acquireLock("backup");
  let inventoryLease = null;
  try {
  if (typeof cloudStorage?.resolveInventoryContext === "function") await cloudStorage.resolveInventoryContext();
  inventoryLease = await restoreProviderOrphans.acquireInventoryLock();
  assertZk10LegacyBackupNotStrict();
  const count = Math.max(0, Math.floor(envNumber("BACKUP_RETENTION_COUNT", 10)));
  const days = Math.max(0, Math.floor(envNumber("BACKUP_RETENTION_DAYS", 30)));
  const cutoff = days ? Date.now() - days * 24 * 60 * 60 * 1000 : null;
  recoverRetentionTombstones();
  const inventory = restoreProviderOrphans.getInventoryStatus(cloudStorage);
  const unresolvedBaselineId = inventory.state === "unknown" ? inventory.backupId : null;
  const backups = backupRepository.listBackups()
    .filter((item) => item.status === "success" && item.type !== "pre-restore" && item.id !== unresolvedBaselineId)
    .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt) || String(b.id).localeCompare(String(a.id)));

  const toDelete = backups.filter((item, index) => (count > 0 && index >= count) || (cutoff && new Date(item.createdAt).getTime() < cutoff));
  for (const backup of toDelete) {
    assertZk10LegacyBackupNotStrict();
    const archivePath = getArchivePath(backup.filename);
    if (!archivePath || !fs.existsSync(archivePath)) continue;
    const transactionId = crypto.randomUUID();
    const tombstone = retentionTombstone(archivePath);
    const checksum = await calculateFileHash(archivePath);
    // Do not write even a prepared durable deletion journal after a late
    // STRICT flip during the asynchronous archive hash.
    assertZk10LegacyBackupNotStrict();
    const transaction = { version: 1, transactionId, phase: "prepared", backupId: String(backup.id), filename: path.basename(archivePath), archivePath, tombstonePath: tombstone, checksum, createdAt: new Date().toISOString() };
    const record = { transaction, transactionPath: persistRetentionTransaction(transaction), directory: path.dirname(retentionTransactionPath(transactionId)) };
    try {
      assertZk10LegacyBackupNotStrict();
      renameDurably(archivePath, tombstone);
      transaction.phase = "archive_moved";
      persistRetentionTransaction(transaction);
      inventoryLease.renew();
      assertZk10LegacyBackupNotStrict();
      backupRepository.deleteBackup(backup.id, { mutationLease: inventoryLease });
      transaction.phase = "history_removed";
      persistRetentionTransaction(transaction);
      removeDurably(tombstone, { force: false });
      transaction.phase = "cleanup_committed";
      persistRetentionTransaction(transaction);
      removeRetentionTransaction(record);
    } catch (error) {
      if (fs.existsSync(tombstone) && !fs.existsSync(archivePath) && backupRepository.getBackup(backup.id)) {
        try { renameDurably(tombstone, archivePath); transaction.phase = "prepared"; persistRetentionTransaction(transaction); removeRetentionTransaction(record); } catch (rollbackError) { error.rollbackError = rollbackError; }
      }
      throw error;
    }
  }
  } finally {
    inventoryLease?.release();
    if (release) release();
  }
}

async function createBackup(options = {}) {
  // A global archive mixes all accounts and cannot prove per-object ownership.
  // Abort before snapshots, directory creation, locks or cloud download.
  assertZk10LegacyBackupNotStrict();
  if (!envBool("BACKUP_ENABLED", true)) {
    throw new Error("Backups desativados por BACKUP_ENABLED=false");
  }

  const id = options.backupId == null ? crypto.randomUUID() : String(options.backupId);
  if (!/^[a-f0-9-]{36}$/i.test(id)) {
    throw Object.assign(new Error("Backup ID is invalid"), { code: "BACKUP_ID_INVALID" });
  }
  const release = options.lockHeld ? null : acquireLock("backup");
  const startedAt = Date.now();
  const createdAt = new Date().toISOString();
  const backupType = options.type || "manual";
  const filenameBase = `rootark-${backupType === "pre-restore" ? "pre-restore" : "backup"}-${timestampForName()}`;
  const maxArchiveAttempts = Math.max(1, Math.min(20, Math.floor(envNumber("BACKUP_ARCHIVE_COLLISION_RETRIES", 5))));
  let filename = `${filenameBase}.zip`;
  let archivePath = path.join(BACKUPS_DIR, filename);
  let archiveCreated = false;
  const stageDir = path.join(BACKUPS_DIR, ".cloud-stage", id);
  const baseEntry = {
    id,
    filename,
    type: backupType,
    status: "failed",
    createdBy: options.createdBy || null,
    createdAt,
    finishedAt: null,
    sizeBytes: 0,
    checksum: null,
    errorMessage: null,
    metadata: { notes: options.notes || "" },
  };
  let sqliteSnapshot = null;
  let saved = null;
  let successEntry = null;
  let outcomeError = null;

  try {
    assertSyncHistoryArchiveCoverage();
    if (options.backupId != null && backupRepository.getBackup(id)) {
      throw Object.assign(new Error("Backup ID already exists"), { code: "BACKUP_ID_COLLISION" });
    }
    const persistenceMode = isDbEnabled() ? "sqlite" : "json";
    sqliteSnapshot = await createSqliteSnapshot(persistenceMode);
    const jsonAuditSnapshots = persistenceMode === "json"
      ? await jsonAuditArchiveStore.writeJsonArchiveBackupSnapshot(
        path.join(stageDir, "audit-archive-snapshot.json"),
        path.join(stageDir, "audit-main-snapshot.json"))
      : null;
    const collectionOptions = { stageDir, sqliteSnapshotPath: sqliteSnapshot?.snapshotPath,
      auditSnapshotPath: sqliteSnapshot?.auditSnapshotPath, strictAudit: sqliteSnapshot?.strict,
      jsonArchiveSnapshotPath: jsonAuditSnapshots?.archiveSnapshotPath,
      jsonMainSnapshotPath: jsonAuditSnapshots?.mainSnapshotPath,
      jsonMainSnapshotCaptured: persistenceMode === "json",
      persistenceMode, suppressionSnapshot: restoreProviderOrphans.createSnapshot() };
    const files = await collectBackupFiles(collectionOptions);
    const totalSize = files.reduce((sum, file) => sum + file.size, 0);
    const manifest = {
      backup_id: id,
      created_at: createdAt,
      type: backupType,
      persistence_mode: persistenceMode,
      ...(persistenceMode === "sqlite" ? { strict_audit_sidecar: sqliteSnapshot?.strict === true,
        ...(sqliteSnapshot?.auditSnapshotPath ? { strict_audit_sha256: sqliteSnapshot.auditSha256 } : {}) } : {}),
      created_by: options.createdBy || null,
      total_size: totalSize,
      included_files: files.map((file) => ({ path: file.entryPath, size: file.size })),
      archive_sha256: null,
      app_version: process.env.npm_package_version || "1.0.0",
      ...(files.some((file) => file.entryPath === "data/quarantine.json") ? { quarantine_format_version: 1 } : {}),
      status: "success",
      error_message: null,
      duration_ms: null,
      notes: options.notes || "",
      cloud_complete: Boolean(collectionOptions.cloudComplete),
    };

    let created = false;
    for (let attempt = 0; attempt < maxArchiveAttempts; attempt += 1) {
      filename = attempt === 0 ? `${filenameBase}.zip` : `${filenameBase}-${String(attempt).padStart(3, "0")}.zip`;
      archivePath = path.join(BACKUPS_DIR, filename);
      try {
        await createZipArchive(archivePath, manifest, files);
        created = true;
        archiveCreated = true;
        break;
      } catch (error) {
        if (error.code !== "EEXIST" || attempt === maxArchiveAttempts - 1) {
          if (error.code === "EEXIST") error.code = "BACKUP_ARCHIVE_COLLISION_LIMIT";
          throw error;
        }
      }
    }
    if (!created) throw new Error("Backup archive was not created");
    baseEntry.filename = filename;
    const checksum = await calculateFileHash(archivePath);
    const finishedAt = new Date().toISOString();
    const durationMs = Date.now() - startedAt;
    const sizeBytes = fs.statSync(archivePath).size;

    const releaseSuppressionSnapshot = await restoreProviderOrphans.lockSnapshot(collectionOptions.suppressionSnapshot);
    try {
      successEntry = {
        ...baseEntry,
        status: "success",
        finishedAt,
        sizeBytes,
        checksum,
        metadata: {
          ...baseEntry.metadata,
          manifest: { ...manifest, duration_ms: durationMs },
          includedFiles: files.length,
          cloudComplete: Boolean(collectionOptions.cloudComplete),
        },
      };
      saved = backupRepository.saveBackup(successEntry, { mutationLease: releaseSuppressionSnapshot.mutationLease });
    } finally { releaseSuppressionSnapshot(); }

    // A pre-restore backup runs while its selected archive is held for extraction.
    if (backupType !== "pre-restore") await cleanupRetention({ lockHeld: true });
    return saved;
  } catch (error) {
    outcomeError = error;
    if (error.code === "BACKUP_ID_COLLISION") throw error;
    if (successEntry && (saved?.status === "success" || error.historyRenameVisible)) {
      // Once a success row is visible, compensating cleanup could leave it
      // pointing at a missing archive if later persistence also fails.
      const historyDurable = saved?.status === "success";
      error.backup = saved || successEntry;
      error.backupHistoryState = historyDurable ? "durable" : "visible-durability-uncertain";
      error.backupOperationState = historyDurable ? "created-post-processing-failed" : "created-history-durability-uncertain";
      error.message = historyDurable
        ? `Backup was created, but post-create processing failed: ${error.message}`
        : `Backup history is visible, but its directory durability could not be confirmed: ${error.message}`;
      throw error;
    }
    let cleanupError = null;
    if (archiveCreated) {
      try { fs.rmSync(archivePath, { force: false }); } catch (cleanupFailure) { cleanupError = cleanupFailure; }
    }
    let failed;
    try {
      failed = backupRepository.saveBackup({
        ...baseEntry,
        finishedAt: new Date().toISOString(),
        errorMessage: error.message,
        metadata: { ...baseEntry.metadata, durationMs: Date.now() - startedAt },
      });
    } catch (historyError) {
      historyError.archiveCleanupError = cleanupError;
      throw historyError;
    }
    if (cleanupError) error.archiveCleanupError = cleanupError;
    throw Object.assign(error, { backup: failed });
  } finally {
    const cleanupFailureCodes = [];
    let postCreateCleanupError = null;
    try { fs.rmSync(stageDir, { recursive: true, force: true }); }
    catch { cleanupFailureCodes.push("BACKUP_STAGE_CLEANUP_FAILED"); }
    try { fs.rmdirSync(path.dirname(stageDir)); } catch {}
    if (sqliteSnapshot?.stageDir) {
      try { fs.rmSync(sqliteSnapshot.stageDir, { recursive: true, force: true }); }
      catch {
        const evidence = { code: "SQLITE_STAGE_CLEANUP_FAILED", message: "SQLite staging cleanup failed" };
        cleanupFailureCodes.push(evidence.code);
        if (outcomeError) outcomeError.sqliteStageCleanupFailure = evidence;
        if (saved?.status === "success") {
          saved.metadata = { ...saved.metadata, sqliteStageCleanup: evidence };
          try { backupRepository.saveBackup(saved); }
          catch (persistError) {
            cleanupFailureCodes.push(persistError.code || "BACKUP_HISTORY_CLEANUP_STATE_FAILED");
            if (outcomeError) outcomeError.sqliteStageCleanupPersistenceFailure = { code: persistError.code || null };
          }
        }
        console.error(`[backup] ${evidence.code}`);
      }
    }
    if (cleanupFailureCodes.length) {
      const uniqueCleanupFailureCodes = [...new Set(cleanupFailureCodes)];
      if (outcomeError) outcomeError.postCreateCleanupFailureCodes = uniqueCleanupFailureCodes;
      else if (saved?.status === "success") {
        postCreateCleanupError = Object.assign(new Error("Backup was created, but post-create staging cleanup failed"), {
          code: "BACKUP_STAGE_CLEANUP_FAILED",
          backup: saved,
          backupHistoryState: "durable",
          backupOperationState: "created-post-processing-failed",
          cleanupFailureCodes: uniqueCleanupFailureCodes,
        });
      }
      console.error("[backup] BACKUP_STAGE_CLEANUP_FAILED");
    }
    release?.();
    if (postCreateCleanupError) throw postCreateCleanupError;
  }
}

function listBackups() {
  return backupRepository.listBackups().map((backup) => ({
    ...backup,
    exists: Boolean(getArchivePath(backup.filename) && fs.existsSync(getArchivePath(backup.filename))),
  }));
}

function getBackupOrThrow(id) {
  // Includes direct service callers, not only HTTP GET/HEAD downloads.
  assertZk10LegacyBackupNotStrict();
  if (!/^[a-f0-9-]{36}$/i.test(String(id || ""))) {
    throw Object.assign(new Error("Backup invalido"), { code: "BACKUP_ID_INVALID" });
  }
  const backup = backupRepository.getBackup(id);
  if (!backup) throw Object.assign(new Error("Backup nao encontrado"), { code: "BACKUP_NOT_FOUND" });
  const archivePath = getArchivePath(backup.filename);
  if (!archivePath || !fs.existsSync(archivePath)) {
    throw Object.assign(new Error("Arquivo de backup nao encontrado"), { code: "BACKUP_ARCHIVE_NOT_FOUND" });
  }
  return { backup, archivePath };
}

function compensateFailedBackupDeletion(backup, mutationLease, originalError) {
  try {
    if (!backupRepository.getBackup(backup.id)) {
      mutationLease?.renew?.();
      backupRepository.saveBackup(backup, { mutationLease });
    }
  } catch (compensationError) {
    originalError.historyRecoveryRequired = true;
    originalError.historyCompensationError = {
      code: compensationError.code || null,
      message: "Backup history could not be restored after deletion failed",
    };
  }
}

async function deleteBackupTransaction(backup, archivePath, mutationLease) {
  assertZk10LegacyBackupNotStrict();
  const transactionId = crypto.randomUUID();
  const tombstone = retentionTombstone(archivePath);
  const checksum = await calculateFileHash(archivePath);
  assertZk10LegacyBackupNotStrict();
  const transaction = {
    version: 1,
    transactionId,
    phase: "prepared",
    backupId: String(backup.id),
    filename: path.basename(archivePath),
    archivePath,
    tombstonePath: tombstone,
    checksum,
    createdAt: new Date().toISOString(),
  };
  const record = {
    transaction,
    transactionPath: persistRetentionTransaction(transaction),
    directory: path.dirname(retentionTransactionPath(transactionId)),
  };
  let removedBackup = null;
  try {
    assertZk10LegacyBackupNotStrict();
    renameDurably(archivePath, tombstone);
    transaction.phase = "archive_moved";
    persistRetentionTransaction(transaction);
    mutationLease?.renew?.();
    removedBackup = backupRepository.deleteBackup(backup.id, { mutationLease }) || backup;
    transaction.phase = "history_removed";
    persistRetentionTransaction(transaction);
    removeDurably(tombstone, { force: false });
    removeRetentionTransaction(record);
  } catch (error) {
    if (fs.existsSync(tombstone)) {
      compensateFailedBackupDeletion(removedBackup || backup, mutationLease, error);
      if (backupRepository.getBackup(backup.id)) {
        try {
          if (!fs.existsSync(archivePath)) renameDurably(tombstone, archivePath);
          transaction.phase = "prepared";
          persistRetentionTransaction(transaction);
          removeRetentionTransaction(record);
        } catch (rollbackError) {
          error.rollbackError = rollbackError;
        }
      }
    }
    throw error;
  }
}

async function deleteBackup(id, options = {}) {
  assertZk10LegacyBackupNotStrict();
  const release = options.lockHeld ? null : acquireLock("delete");
  let inventoryLease = null;
  try {
    if (typeof cloudStorage?.resolveInventoryContext === "function") await cloudStorage.resolveInventoryContext();
    inventoryLease = await restoreProviderOrphans.acquireInventoryLock();
    const inventory = restoreProviderOrphans.getInventoryStatus(cloudStorage);
    if (inventory.state === "unknown" && inventory.backupId === String(id)) {
      throw Object.assign(new Error("Backup is the unresolved provider inventory baseline and cannot be deleted"), {
        code: "BACKUP_PROVIDER_BASELINE_UNRESOLVED",
      });
    }
    const { backup, archivePath } = getBackupOrThrow(id);
    await deleteBackupTransaction(backup, archivePath, inventoryLease);
    return backup;
  } finally {
    inventoryLease?.release();
    release?.();
  }
}

function latestStatus() {
  return backupRepository.latestStatus();
}

module.exports = {
  assertSyncHistoryArchiveCoverage,
  BACKUPS_DIR,
  MAX_BACKUP_MANIFEST_BYTES,
  LOCK_FILE,
  LOCK_TAKEOVER_DIR,
  RETENTION_TRANSACTIONS_DIR,
  acquireLock,
  calculateFileHash,
  cleanupRetention,
  createBackup,
  createZipArchive,
  deleteBackup,
  getQuarantineExclusionState,
  getArchivePath,
  getBackupOrThrow,
  isBackupExcludedPath: isSensitivePath,
  latestStatus,
  listBackups,
  setCloudStorage,
  recoverRetentionTombstones,
  recoverRetentionAtStartup,
};
