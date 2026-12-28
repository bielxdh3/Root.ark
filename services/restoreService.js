const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Transform } = require("node:stream");
const { pipeline } = require("node:stream/promises");
const Database = require("better-sqlite3");
const unzipper = require("unzipper");
const { closeDb, getDatabasePath, isDbEnabled } = require("../db");
const { resolveRuntimePath } = require("../src/runtime-paths");
const backupRepository = require("../repositories/backupRepository");
const backupService = require("./backupService");
const restorePreimage = require("./restorePreimage");
const restoreProviderOrphans = require("./restoreProviderOrphans");
const { renameSyncWithWindowsEpermRetry } = require("../src/fs-atomic-rename");
const strictAudit = require("./strictAuditSnapshot");
const auditRepository = require("../repositories/auditRepository");
const jsonAuditArchiveStore = require("../repositories/jsonAuditArchiveStore");
const { JSON_AUDIT_COORDINATION_FILE } = require("../repositories/jsonAuditLock");
const { attestCiphertextOnlyArchive } = require("../src/services/deploymentResilience");
const { assertZk10LegacyBackupNotStrict, isZk10LegacyBackupStrict } = require("../src/services/zk10LegacyBackupDeny");
const { getUploadQuarantineDir, isSensitiveQuarantineItem, quarantineDirContainsUploads, readQuarantineMetadata, readQuarantineRegularFile, validateQuarantinePayloads } = require("../src/quarantine-paths");

const RESTORE_TMP_DIR = path.join(backupService.BACKUPS_DIR, ".restore-tmp");
const RESTORE_SYNC_LOCK_DIR = resolveRuntimePath("data", "restore-sync-locks");
const WHOLE_RESTORE_COORDINATOR_PATH = resolveRuntimePath("data", ".rootark-restore-coordinator.json");
const WHOLE_RESTORE_ACK_ROOT = resolveRuntimePath("data", ".rootark-restore-restart-acks");
const BACKUP_METADATA_LOCK_NAME = path.basename(backupRepository.MUTATION_LOCK_FILE).toLowerCase();
const BACKUP_METADATA_LOCK_CLAIM_PREFIX = `${BACKUP_METADATA_LOCK_NAME}.claim-`;
const BACKUP_METADATA_COORDINATION_DB_PREFIX = path.basename(backupRepository.MUTATION_COORDINATION_DB_FILE).toLowerCase();
const JSON_AUDIT_COORDINATION_DB_PREFIX = path.basename(path.dirname(JSON_AUDIT_COORDINATION_FILE)).toLowerCase();
const RESTORABLE_ROOTS = new Set(["data", "uploads"]);
const { revokeIssuedSessions } = require("../src/services/sessionCutoff");
const MAX_BACKUP_MANIFEST_BYTES = backupService.MAX_BACKUP_MANIFEST_BYTES;
const MAX_LEGACY_BACKUP_MANIFEST_BYTES = 64 * 1024 * 1024;
const RESTORABLE_JSON_STATE_FILES = new Set([
  "users.json", "users.local.json", "user-generations.local.json", "user-account-starts.local.json", "pending-uploads.json",
  "public-links.json", "actions-history.json", "folders.json", "file-permissions.json",
  "file-expirations.json", "file-versions.json", "encrypted-files.json", "analytics.json",
  "audit-logs.json", "audit-logs-archive.json", "groups.json", "account-shares.json", "sync-objects.json",
]);
const LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION = 3;
const WHOLE_RESTORE_COORDINATOR_VERSION = 4;
const MAX_RESTORE_SYNC_RETRY_DELAY_MS = 60 * 60 * 1000;
const PROVIDER_CONTEXT_BINDING = Symbol("restore-provider-context-binding");
const S_IFMT = 0xf000;
const S_IFLNK = 0xa000;
let cloudStorage = null;
function setCloudStorage(storage) {
  cloudStorage = storage || null;
}

function writeWholeRestoreCoordinator(coordinator) {
  if (!isDbEnabled()) {
    return auditRepository.withJsonAuditLock(
      () => writeWholeRestoreCoordinatorUnlocked(coordinator), { allowCoordinator: true }
    );
  }
  return writeWholeRestoreCoordinatorUnlocked(coordinator);
}

function writeWholeRestoreCoordinatorUnlocked(coordinator) {
  const directory = path.dirname(WHOLE_RESTORE_COORDINATOR_PATH);
  fs.mkdirSync(directory, { recursive: true });
  let previousBytes = null;
  try { previousBytes = fs.readFileSync(WHOLE_RESTORE_COORDINATOR_PATH); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  const persisted = {
    ...coordinator,
    directorySync: process.platform === "win32" ? "unsupported" : "fsync",
  };
  const temporary = `${WHOLE_RESTORE_COORDINATOR_PATH}.${crypto.randomUUID()}.tmp`;
  let renamed = false;
  try {
    const fd = fs.openSync(temporary, "wx", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(persisted, null, 2)}\n`);
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    renameSyncWithWindowsEpermRetry(temporary, WHOLE_RESTORE_COORDINATOR_PATH);
    renamed = true;
    fsyncCoordinatorDirectory(directory);
  } catch (error) {
    if (!renamed) {
      try { fs.rmSync(temporary, { force: true }); }
      catch (cleanupError) {
        throw new AggregateError([error, cleanupError], `Whole-restore coordinator publication failed: ${error.message}; temporary cleanup failed: ${cleanupError.message}`);
      }
      throw error;
    }
    if (!previousBytes) {
      error.coordinatorBarrierMustRemain = true;
      throw error;
    }

    const rollbackTemporary = `${WHOLE_RESTORE_COORDINATOR_PATH}.${crypto.randomUUID()}.tmp`;
    let rollbackRenamed = false;
    try {
      const rollbackFd = fs.openSync(rollbackTemporary, "wx", 0o600);
      try {
        fs.writeFileSync(rollbackFd, previousBytes);
        fs.fsyncSync(rollbackFd);
      } finally {
        fs.closeSync(rollbackFd);
      }
      renameSyncWithWindowsEpermRetry(rollbackTemporary, WHOLE_RESTORE_COORDINATOR_PATH);
      rollbackRenamed = true;
      fsyncCoordinatorDirectory(directory);
    } catch (rollbackError) {
      const errors = [error, rollbackError];
      let cleanupError = null;
      if (!rollbackRenamed) {
        try { fs.rmSync(rollbackTemporary, { force: true }); }
        catch (failure) { cleanupError = failure; errors.push(failure); }
      }
      const cleanupMessage = cleanupError ? `; rollback temporary cleanup failed: ${cleanupError.message}` : "";
      const combinedError = new AggregateError(errors, `Whole-restore coordinator directory sync failed: ${error.message}; restoring prior coordinator failed: ${rollbackError.message}${cleanupMessage}`);
      combinedError.coordinatorBarrierMustRemain = true;
      throw combinedError;
    }
    throw error;
  }
  return persisted;
}

function hasWholeRestorePreimages(version) {
  return [LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION, WHOLE_RESTORE_COORDINATOR_VERSION].includes(version);
}

function configuredRestartInstanceCount() {
  const raw = String(process.env.ROOTARK_RESTORE_INSTANCE_COUNT || "1").trim();
  if (!/^[1-9]\d{0,2}$/.test(raw)) throw new Error("ROOTARK_RESTORE_INSTANCE_COUNT must be an integer from 1 to 128");
  const count = Number(raw);
  if (count > 128) throw new Error("ROOTARK_RESTORE_INSTANCE_COUNT must be an integer from 1 to 128");
  return count;
}

function restoreInstanceId(requiredInstances, explicitInstanceId) {
  const configured = explicitInstanceId == null
    ? process.env.ROOTARK_INSTANCE_ID || (requiredInstances === 1 ? process.env.HOSTNAME || "default" : "")
    : explicitInstanceId;
  const instanceId = String(configured || "").trim();
  if (!instanceId || instanceId.length > 256 || /[\u0000-\u001f\u007f]/.test(instanceId)) {
    throw new Error(requiredInstances > 1
      ? "ROOTARK_INSTANCE_ID must be configured uniquely for every restore instance"
      : "ROOTARK_INSTANCE_ID is invalid");
  }
  return instanceId;
}

function restoreAuditContext(options) {
  const input = options.auditActor || {};
  const clean = (value, max) => typeof value === "string"
    ? value.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max) : null;
  return {
    requestedAt: new Date().toISOString(),
    actor: {
      username: clean(options.username, 120) || clean(input.username, 120) || "system",
      role: clean(input.role, 80),
      ip: clean(input.ip, 120),
      userAgent: clean(input.userAgent, 300),
    },
  };
}

function persistWholeRestoreTerminalAudit(coordinator) {
  if (!coordinator?.restoreAudit) return false;
  if (isDbEnabled()) {
    // The post-restore SQLite barrier also applies before strict enrollment.
    // A private FULL sidecar may be populated without loosening main writes.
    const mainPath = getDatabasePath();
    if (!fs.existsSync(mainPath)) return false;
    // Legacy SQLite fixtures may predate audit_logs; they must still recover.
    // Never fabricate a table inside the restore barrier. Strict enrollment
    // with a missing table instead fails closed.
    const probe = new Database(mainPath, { readonly: true, fileMustExist: true });
    try {
      const auditTable = probe.prepare("SELECT type FROM sqlite_master WHERE name='audit_logs'").get();
      const strictMarker = probe.prepare("SELECT type FROM sqlite_master WHERE name='rootark_strict_sync_audit_mode'").get();
      if (auditTable?.type !== undefined && auditTable.type !== "table") {
        throw Error("Unexpected SQLite audit authority type during restore");
      }
      if (!auditTable) {
        if (strictMarker) throw Error("Strict SQLite restore is missing its audit authority");
        return false;
      }
    } finally { probe.close(); }
  }
  // Persist the deterministic outcome to SQLite's FULL sidecar or the JSON
  // audit history before allowing coordinator cleanup.
  return auditRepository.persistTerminalRestoreAudit(coordinator) !== false;
}

function requiresProviderOrphanPolicyAtStartup(startupState) {
  if (!startupState?.restartRequired) return false;
  const coordinator = startupState.coordinator || {};
  return coordinator.providerPolicyRequired !== false;
}

function assertWholeRestorePersistenceMode(coordinator) {
  const persistenceMode = coordinator.persistenceMode;
  if (persistenceMode !== "json" && persistenceMode !== "sqlite") {
    throw new Error("Whole-restore persistence mode is missing or invalid; startup blocked for manual recovery");
  }
  if (persistenceMode !== (isDbEnabled() ? "sqlite" : "json")) {
    throw new Error("Whole-restore persistence mode does not match active runtime; startup blocked for manual recovery");
  }
}

function persistWholeRestoreCoordinator({ backupId, requiredRestartInstances, preRestoreBackupId = null, providerReconciliation = [], providerPolicyRequired = false, phase = "preparing", restoreAudit = null }) {
  return writeWholeRestoreCoordinator({
    version: WHOLE_RESTORE_COORDINATOR_VERSION,
    transactionId: crypto.randomUUID(),
    phase,
    backupId: String(backupId),
    requiredRestartInstances,
    preRestoreBackupId: preRestoreBackupId == null ? null : String(preRestoreBackupId),
    providerReconciliation,
    providerPolicyRequired: Boolean(providerPolicyRequired),
    ...(restoreAudit ? { restoreAudit } : {}),
    startedAt: new Date().toISOString(),
  });
}

function updateWholeRestoreCoordinator(coordinator, patch) {
  return writeWholeRestoreCoordinator({ ...coordinator, ...patch, updatedAt: new Date().toISOString() });
}

function readWholeRestoreCoordinator() {
  if (!pathExists(WHOLE_RESTORE_COORDINATOR_PATH)) return null;
  try {
    return JSON.parse(fs.readFileSync(WHOLE_RESTORE_COORDINATOR_PATH, "utf8"));
  } catch {
    throw new Error("Whole-restore coordinator is invalid; startup blocked for manual recovery");
  }
}

function wholeRestorePreimageRoot(transactionId) {
  if (!/^[a-f0-9-]{36}$/i.test(String(transactionId || ""))) throw new Error("Whole-restore pre-image transaction ID is invalid");
  return resolveRuntimePath("data", "backups", ".restore-preimages", transactionId);
}

function cleanupWholeRestorePreimages(transactionId) {
  const preimageRoot = wholeRestorePreimageRoot(transactionId);
  try { restorePreimage.ensureSafeDirectory(path.dirname(preimageRoot)); }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
  const stat = (() => { try { return fs.lstatSync(preimageRoot); } catch (error) { if (error.code === "ENOENT") return null; throw error; } })();
  if (!stat) return false;
  if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error("Whole-restore pre-image directory is unsafe");
  fs.rmSync(preimageRoot, { recursive: true, force: false });
  fsyncDirectory(path.dirname(preimageRoot));
  return true;
}

function restoreExtractionPaths(backupId, { createRoot = false } = {}) {
  const id = String(backupId || "");
  if (!/^[a-f0-9-]{36}$/i.test(id) || /[\\/]/.test(id)) throw new Error("Restore staging directory ID is invalid");
  const restoreRoot = restorePreimage.ensureSafeDirectory(RESTORE_TMP_DIR, { create: createRoot });
  const restoreDir = path.resolve(restoreRoot, id);
  if (path.dirname(restoreDir) !== restoreRoot) throw new Error("Restore staging directory escaped its root");
  let stageStat = null;
  try { stageStat = fs.lstatSync(restoreDir); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  if (stageStat && (stageStat.isSymbolicLink() || !stageStat.isDirectory())) throw new Error("Restore staging directory is unsafe");
  return { id, restoreRoot, restoreDir, stageStat };
}

function cleanupRestoreExtraction(backupId) {
  let paths;
  try { paths = restoreExtractionPaths(backupId); }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
  const { restoreRoot, restoreDir, stageStat } = paths;
  if (stageStat) {
    fs.rmSync(restoreDir, { recursive: true, force: true });
    fsyncDirectory(restoreRoot);
  }
  try {
    fs.rmdirSync(restoreRoot);
    fsyncDirectory(path.dirname(restoreRoot));
  } catch (error) {
    if (!["ENOENT", "ENOTEMPTY", "EEXIST"].includes(error.code)) throw error;
  }
  return Boolean(stageStat);
}

function restorableDataNames(extractedRoot) {
  const extractedData = path.join(extractedRoot, "data");
  const names = new Set(["backup-history.json"]);
  if (!fs.existsSync(extractedData)) return [...names].sort();
  for (const name of fs.readdirSync(extractedData)) {
    const foldedName = name.toLowerCase();
    if (foldedName === "backups" || foldedName === "quarantine.json" || foldedName === ".rootark-quarantine-restore-journal.json" || foldedName.startsWith(".rootark-quarantine-restore-metadata-") || foldedName.startsWith(".rootark-restore-coordinator.json") || foldedName === BACKUP_METADATA_LOCK_NAME || foldedName.startsWith(BACKUP_METADATA_LOCK_CLAIM_PREFIX) || foldedName.startsWith(BACKUP_METADATA_COORDINATION_DB_PREFIX) || foldedName.startsWith(JSON_AUDIT_COORDINATION_DB_PREFIX) || foldedName === path.basename(restoreProviderOrphans.POLICY_PATH) || foldedName === path.basename(restoreProviderOrphans.STATE_PATH) || foldedName === "server-master.key" || foldedName === "session-cutoff.json" || foldedName.endsWith(".key") || foldedName.startsWith("rootark.sqlite")) continue;
    if (path.basename(name) !== name || name === "." || name === "..") throw new Error("Restore archive contains an unsafe data filename");
    const source = path.join(extractedData, name);
    const stat = fs.lstatSync(source);
    if (stat.isSymbolicLink()) throw new Error("Restore archive data file is a symbolic link");
    if (stat.isFile()) names.add(name);
  }
  return [...names].sort();
}

function obsoleteJsonStateNames(extractedRoot) {
  const extractedData = path.join(extractedRoot, "data");
  const dataRoot = resolveRuntimePath("data");
  if (!fs.existsSync(dataRoot)) return [];
  return [...RESTORABLE_JSON_STATE_FILES].filter((name) => {
    if (fs.existsSync(path.join(extractedData, name))) return false;
    const destination = path.join(dataRoot, name);
    let stat;
    try { stat = fs.lstatSync(destination); }
    catch (error) { if (error.code === "ENOENT") return false; throw error; }
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
      throw new Error("Restore cannot remove an unsafe application JSON state file");
    }
    return true;
  }).sort();
}

function jsonStateFileIdentity(pathname) {
  const stat = fs.lstatSync(pathname, { bigint: true });
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1n) {
    throw new Error("Restore JSON state changed after pre-image: unsafe file");
  }
  return [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].map(String).join(":");
}

function verifyObsoleteJsonState(extractedRoot, staged) {
  const stagedByName = new Map(staged.map((entry) => [entry.name, entry]));
  for (const name of obsoleteJsonStateNames(extractedRoot)) {
    if (!stagedByName.has(name)) throw new Error("Restore JSON state was not staged in durable pre-images");
  }
  for (const entry of staged) verifyStagedObsoleteJson(entry);
}

function verifyStagedObsoleteJson(entry) {
  const pathname = resolveRuntimePath("data", entry.name);
  try {
    if (jsonStateFileIdentity(pathname) !== entry.identity || restorePreimage.hashFile(pathname) !== entry.sha256) {
      throw new Error("Restore JSON state changed after pre-image");
    }
  } catch (error) {
    if (error.code === "ENOENT") throw new Error("Restore JSON state changed after pre-image: file missing", { cause: error });
    throw error;
  }
}

function wholePreimagePlan(extractedRoot, quarantinePlan) {
  const domains = [];
  if (quarantinePlan) domains.push("quarantine-files", "quarantine-tree");
  domains.push("data-files");
  if (pathExists(path.join(extractedRoot, "uploads"))) domains.push("uploads-tree");
  if (isDbEnabled()) domains.push("audit-sidecar-files", "database-files");
  return { domains, dataFiles: [...new Set([...restorableDataNames(extractedRoot), ...obsoleteJsonStateNames(extractedRoot), path.basename(restoreProviderOrphans.POLICY_PATH), path.basename(restoreProviderOrphans.STATE_PATH)])].sort() };
}

function syncPreimageDirectories(root) {
  if (process.platform === "win32") return;
  const directories = [root];
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    const child = path.join(root, entry.name);
    if (entry.isDirectory() && !entry.isSymbolicLink()) directories.push(...syncPreimageDirectories(child));
  }
  for (const directory of directories.reverse()) {
    const fd = fs.openSync(directory, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  }
  return directories;
}

function syncPreimageParentDirectory(root) {
  if (process.platform === "win32") return false;
  const fd = fs.openSync(path.dirname(root), "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  return true;
}

function createWholeRestorePreimages(coordinator, extractedRoot, quarantinePlan, onDomainComplete) {
  const plan = wholePreimagePlan(extractedRoot, quarantinePlan);
  const preimageRoot = wholeRestorePreimageRoot(coordinator.transactionId);
  restorePreimage.ensureSafeDirectory(path.dirname(preimageRoot), { create: true });
  fs.mkdirSync(preimageRoot, { mode: 0o700 });
  syncPreimageParentDirectory(preimageRoot);
  const dataRoot = resolveRuntimePath("data");
  const archivedDataNames = new Set(restorableDataNames(extractedRoot));
  const obsoleteNames = plan.dataFiles.filter((name) => RESTORABLE_JSON_STATE_FILES.has(name) && !archivedDataNames.has(name));
  const obsoleteIdentities = new Map(obsoleteNames.map((name) => [name, jsonStateFileIdentity(path.join(dataRoot, name))]));
  const domains = [];
  const stagePath = (name) => path.join(preimageRoot, name);
  if (plan.domains.includes("quarantine-files")) {
    domains.push({
      name: "quarantine-files",
      kind: "files",
      root: path.resolve(dataRoot),
      files: restorePreimage.snapshotFileSet([resolveRuntimePath("data", "quarantine.json")], stagePath("quarantine-files")),
    });
    onDomainComplete("quarantine-files");
    const quarantineRoot = validateQuarantineDestination(getUploadQuarantineDir());
    domains.push({
      name: "quarantine-tree",
      kind: "tree",
      root: quarantineRoot,
      snapshot: restorePreimage.snapshotTree(quarantineRoot, stagePath("quarantine-tree")),
    });
    onDomainComplete("quarantine-tree");
  }

  domains.push({
    name: "data-files",
    kind: "files",
    root: path.resolve(dataRoot),
    files: restorePreimage.snapshotFileSet(plan.dataFiles.map((name) => path.join(dataRoot, name)), stagePath("data-files")),
  });
  onDomainComplete("data-files");
  const dataPreimages = domains.find((domain) => domain.name === "data-files").files;
  const obsoleteJsonPreimages = obsoleteNames.map((name) => {
    const entry = dataPreimages[plan.dataFiles.indexOf(name)];
    if (!entry.existed || jsonStateFileIdentity(path.join(dataRoot, name)) !== obsoleteIdentities.get(name)) {
      throw new Error("Restore JSON state changed after pre-image");
    }
    return { name, identity: obsoleteIdentities.get(name), sha256: entry.sha256 };
  });

  if (plan.domains.includes("uploads-tree")) {
    const uploadsRoot = path.resolve(resolveRuntimePath("uploads"));
    domains.push({ name: "uploads-tree", kind: "tree", root: uploadsRoot, snapshot: restorePreimage.snapshotTree(uploadsRoot, stagePath("uploads-tree")) });
    onDomainComplete("uploads-tree");
  }

  if (plan.domains.includes("audit-sidecar-files")) {
    const destination = strictAudit.journalPath(getDatabasePath());
    domains.push({
      name: "audit-sidecar-files",
      kind: "files",
      root: path.dirname(destination),
      files: restorePreimage.snapshotFileSet(SQLITE_SUFFIXES.map((suffix) => `${destination}${suffix}`), stagePath("audit-sidecar-files")),
    });
    onDomainComplete("audit-sidecar-files");
  }
  if (plan.domains.includes("database-files")) {
    closeDb();
    const databasePath = path.resolve(getDatabasePath());
    domains.push({
      name: "database-files",
      kind: "files",
      root: path.dirname(databasePath),
      files: restorePreimage.snapshotFileSet(SQLITE_SUFFIXES.map((suffix) => `${databasePath}${suffix}`), stagePath("database-files")),
    });
    onDomainComplete("database-files");
  }

  syncPreimageDirectories(preimageRoot);
  const manifest = { version: restorePreimage.FORMAT_VERSION, transactionId: coordinator.transactionId, plan, domains };
  const manifestHash = restorePreimage.writeManifest(path.join(preimageRoot, "manifest.json"), manifest);
  syncPreimageDirectories(preimageRoot);
  syncPreimageParentDirectory(preimageRoot);
  return { preimagePlan: plan, preimageHash: manifestHash, obsoleteJsonPreimages };
}

function validateWholeRestorePreimages(coordinator, manifest) {
  const preimageRoot = wholeRestorePreimageRoot(coordinator.transactionId);
  const legacyManifest = coordinator.version === LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION
    && manifest?.version === restorePreimage.LEGACY_FORMAT_VERSION;
  const currentManifest = coordinator.version === WHOLE_RESTORE_COORDINATOR_VERSION
    && manifest?.version === restorePreimage.FORMAT_VERSION;
  if (!manifest || (!legacyManifest && !currentManifest) || manifest.transactionId !== coordinator.transactionId
    || !Array.isArray(manifest.domains) || !manifest.plan || !Array.isArray(manifest.plan.domains) || !Array.isArray(manifest.plan.dataFiles)
    || JSON.stringify(manifest.plan) !== JSON.stringify(coordinator.preimagePlan)
    || [...manifest.plan.domains].sort().join("\n") !== [...new Set(manifest.plan.domains)].sort().join("\n")) {
    throw new Error("Whole-restore pre-image plan is invalid");
  }
  const expected = new Set(manifest.plan.domains);
  if (manifest.plan.dataFiles.some((name) => typeof name !== "string" || !name || name === "." || name === ".."
    || path.basename(name) !== name || name.includes("/") || name.includes("\\") || name.includes(":"))
    || new Set(manifest.plan.dataFiles).size !== manifest.plan.dataFiles.length
    || !manifest.plan.dataFiles.includes("backup-history.json")) throw new Error("Whole-restore data pre-image plan is invalid");
  if (manifest.domains.length !== expected.size || manifest.domains.some((domain) => !expected.delete(domain.name)) || expected.size) {
    throw new Error("Whole-restore pre-image domains are incomplete");
  }
  if (manifest.domains.map((domain) => domain.name).join("\n") !== manifest.plan.domains.join("\n")) throw new Error("Whole-restore pre-image order is invalid");
  const dataRoot = path.resolve(resolveRuntimePath("data"));
  const quarantineRoot = path.resolve(validateQuarantineDestination(getUploadQuarantineDir()));
  const uploadsRoot = path.resolve(resolveRuntimePath("uploads"));
  const databasePath = path.resolve(getDatabasePath());
  const auditPath = strictAudit.journalPath(databasePath);
  for (const domain of manifest.domains) {
    const snapshotRoot = path.join(preimageRoot, domain.name);
    if (domain.name === "data-files" || domain.name === "quarantine-files") {
      if (domain.kind !== "files" || path.resolve(domain.root) !== dataRoot || !Array.isArray(domain.files)) throw new Error("Whole-restore data pre-image is invalid");
      const expectedNames = domain.name === "data-files" ? coordinator.preimagePlan.dataFiles : ["quarantine.json"];
      if (domain.files.length !== expectedNames.length) throw new Error("Whole-restore file pre-image is incomplete");
      for (let index = 0; index < expectedNames.length; index += 1) {
        const entry = domain.files[index];
        const expectedPath = path.resolve(dataRoot, expectedNames[index]);
        if (typeof entry.existed !== "boolean" || entry.destination !== expectedPath || path.basename(entry.destination) !== expectedNames[index]) throw new Error("Whole-restore file pre-image target is invalid");
        if (entry.existed) {
          if (entry.stagedName !== String(index) || !/^[a-f0-9]{64}$/.test(entry.sha256 || "") || !Number.isSafeInteger(entry.size) || entry.size < 0) throw new Error("Whole-restore file pre-image metadata is invalid");
          if (restorePreimage.hashFile(path.join(snapshotRoot, entry.stagedName)) !== entry.sha256) throw new Error("Whole-restore file pre-image failed integrity verification");
        } else if (entry.stagedName !== undefined) throw new Error("Whole-restore absent pre-image has unexpected staged data");
      }
    } else if (domain.name === "database-files") {
      if (!isDbEnabled() || domain.kind !== "files" || path.resolve(domain.root) !== path.dirname(databasePath) || !Array.isArray(domain.files)
        || domain.files.length !== SQLITE_SUFFIXES.length) throw new Error("Whole-restore database pre-image is invalid");
      for (let index = 0; index < SQLITE_SUFFIXES.length; index += 1) {
        const entry = domain.files[index];
        if (typeof entry.existed !== "boolean" || entry.destination !== `${databasePath}${SQLITE_SUFFIXES[index]}`) throw new Error("Whole-restore database pre-image target is invalid");
        if (entry.existed && (entry.stagedName !== String(index) || !/^[a-f0-9]{64}$/.test(entry.sha256 || "") || restorePreimage.hashFile(path.join(snapshotRoot, entry.stagedName)) !== entry.sha256)) throw new Error("Whole-restore database pre-image failed integrity verification");
      }
    } else if (domain.name === "audit-sidecar-files") {
      if (!isDbEnabled() || domain.kind !== "files" || path.resolve(domain.root) !== path.dirname(auditPath)
        || !Array.isArray(domain.files) || domain.files.length !== SQLITE_SUFFIXES.length) {
        throw Error("Whole-restore strict audit pre-image is invalid");
      }
      for (let index = 0; index < SQLITE_SUFFIXES.length; index += 1) {
        const entry = domain.files[index];
        if (typeof entry.existed !== "boolean" || entry.destination !== `${auditPath}${SQLITE_SUFFIXES[index]}`) {
          throw Error("Whole-restore strict audit pre-image target is invalid");
        }
        if (entry.existed && (entry.stagedName !== String(index) || !/^[a-f0-9]{64}$/.test(entry.sha256 || "")
          || restorePreimage.hashFile(path.join(snapshotRoot, entry.stagedName)) !== entry.sha256)) {
          throw Error("Whole-restore strict audit pre-image failed integrity verification");
        }
      }
    } else if (domain.name === "uploads-tree" || domain.name === "quarantine-tree") {
      const target = domain.name === "uploads-tree" ? uploadsRoot : quarantineRoot;
      const rootModeMatchesFormat = legacyManifest
        ? domain.snapshot?.rootMode === undefined
        : (domain.snapshot?.existed
          ? Number.isSafeInteger(domain.snapshot.rootMode) && domain.snapshot.rootMode >= 0 && domain.snapshot.rootMode <= 0o777
          : domain.snapshot?.rootMode === null);
      if (domain.kind !== "tree" || path.resolve(domain.root) !== target || !domain.snapshot || typeof domain.snapshot.existed !== "boolean" || !Array.isArray(domain.snapshot.entries)
        || !rootModeMatchesFormat) throw new Error("Whole-restore directory pre-image is invalid");
      if (domain.snapshot.existed) restorePreimage.verifyTree(snapshotRoot, domain.snapshot.entries);
      else if (domain.snapshot.entries.length) throw new Error("Whole-restore absent directory pre-image has entries");
    } else throw new Error("Whole-restore pre-image has an unknown domain");
  }
  return manifest;
}

function recoverWholeRestorePreimages(coordinator, options = {}) {
  const release = options.lockHeld ? null : backupService.acquireLock("restore-recovery");
  let manifest = null;
  const completed = [];
  try {
    const current = readWholeRestoreCoordinator();
    if (!current || current.transactionId !== coordinator.transactionId || !hasWholeRestorePreimages(current.version)
      || !["prepared", "rolling_back", "manual_recovery"].includes(current.phase)) throw new Error("Whole-restore coordinator changed during recovery");
    const preimageRoot = wholeRestorePreimageRoot(current.transactionId);
    manifest = restorePreimage.readManifest(path.join(preimageRoot, "manifest.json"), current.preimageHash, current.transactionId);
    validateWholeRestorePreimages(current, manifest);
    closeDb();
    if (isDbEnabled()) {
      const databasePath = getDatabasePath();
      if (pathExists(path.dirname(databasePath))) recoverDatabaseRollback(databasePath, { lockHeld: true });
    }
    const quarantinePreimage = manifest.domains.find((domain) => domain.name === "quarantine-tree");
    const priorPayloadHashes = buildQuarantinePreimagePayloadHashes(quarantinePreimage?.snapshot?.entries || []);
    recoverQuarantineRestore({ lockHeld: true, priorPayloadHashes });
    let recovering = updateWholeRestoreCoordinator(current, { phase: "rolling_back", rollbackProgress: [] });
    for (const domain of [...manifest.domains].reverse()) {
      recovering = updateWholeRestoreCoordinator(recovering, { rollbackDomain: domain.name });
      const snapshotRoot = path.join(preimageRoot, domain.name);
      if (domain.kind === "tree") restorePreimage.restoreTree(domain.root, snapshotRoot, domain.snapshot, current.transactionId, { legacyManifest: manifest.version === restorePreimage.LEGACY_FORMAT_VERSION });
      else restorePreimage.restoreFileSet(domain.files, snapshotRoot, current.transactionId);
      completed.push(domain.name);
      recovering = updateWholeRestoreCoordinator(recovering, { rollbackProgress: completed });
      options.failureInjector?.(`restore.rollback.${domain.name}.completed`, { completed: [...completed] });
    }
    recovering = updateWholeRestoreCoordinator(recovering, {
      phase: "rollback_complete",
      rollbackCompletedAt: new Date().toISOString(),
      rollbackProgress: completed,
    });
    completeWholeRestoreCoordinator(recovering);
    const legacyRootModeUnverifiable = manifest.version === restorePreimage.LEGACY_FORMAT_VERSION
      && manifest.domains.some((domain) => domain.kind === "tree" && domain.snapshot.existed);
    return { recovered: true, transactionId: current.transactionId, legacyRootModeUnverifiable };
  } catch (error) {
    const current = readWholeRestoreCoordinator();
    const allDomainsRestored = Array.isArray(manifest?.domains)
      && manifest.domains.every((domain) => completed.includes(domain.name));
    if (current?.transactionId === coordinator.transactionId && current.phase !== "rollback_complete" && !allDomainsRestored) {
      try { updateWholeRestoreCoordinator(current, { phase: "manual_recovery", recoveryErrorCode: String(error.code || "recovery_failed").slice(0, 80) }); } catch {}
    }
    throw new Error("Whole-restore rollback failed; startup remains blocked for manual recovery", { cause: error });
  } finally { release?.(); }
}

function assertNoPendingWholeRestore(options = {}) {
  const coordinator = readWholeRestoreCoordinator();
  if (!coordinator) return { recovered: false, reason: "no_pending_restore" };
  if (![2, LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION, WHOLE_RESTORE_COORDINATOR_VERSION].includes(coordinator.version)
    || !["preparing", "prepared", "cancelled", "rolling_back", "rollback_complete", "manual_recovery", "restart_required"].includes(coordinator.phase)
    || !coordinator.backupId
    || !/^[a-f0-9-]{36}$/i.test(String(coordinator.transactionId || ""))
    || !Number.isInteger(coordinator.requiredRestartInstances)
    || coordinator.requiredRestartInstances < 1
    || coordinator.requiredRestartInstances > 128) {
    throw new Error("Whole-restore coordinator is ambiguous; startup blocked for manual recovery");
  }
  if (coordinator.phase === "restart_required" && coordinator.preRestoreBackupId) {
    assertWholeRestorePersistenceMode(coordinator);
    return { recovered: false, restartRequired: true, coordinator };
  }
  if (coordinator.phase === "cancelled") {
    const release = backupService.acquireLock("restore-cancellation-cleanup");
    try {
      const current = readWholeRestoreCoordinator();
      if (!current || current.transactionId !== coordinator.transactionId || current.phase !== "cancelled") {
        throw new Error("Whole-restore cancellation changed during startup");
      }
      completeWholeRestoreCoordinator(current);
      return { recovered: true, reason: "cancelled_restore_cleanup", transactionId: current.transactionId };
    } finally { release(); }
  }
  if (hasWholeRestorePreimages(coordinator.version) && coordinator.phase === "preparing") {
    const release = backupService.acquireLock("restore-preparation-recovery");
    try {
      const current = readWholeRestoreCoordinator();
      if (!current || current.transactionId !== coordinator.transactionId || current.phase !== "preparing") throw new Error("Whole-restore preparation changed during startup");
      cleanupWholeRestorePreimages(current.transactionId);
      const cancelled = updateWholeRestoreCoordinator(current, { phase: "cancelled" });
      completeWholeRestoreCoordinator(cancelled);
      return { recovered: true, reason: "incomplete_preimage_preparation" };
    } finally { release(); }
  }
  if (hasWholeRestorePreimages(coordinator.version) && ["prepared", "rolling_back", "manual_recovery"].includes(coordinator.phase)) {
    return recoverWholeRestorePreimages(coordinator, options);
  }
  if (hasWholeRestorePreimages(coordinator.version) && coordinator.phase === "rollback_complete") {
    const release = backupService.acquireLock("restore-rollback-cleanup");
    try {
      const current = readWholeRestoreCoordinator();
      if (!current || current.transactionId !== coordinator.transactionId || current.phase !== "rollback_complete") {
        throw new Error("Whole-restore rollback cleanup changed during startup");
      }
      completeWholeRestoreCoordinator(current);
      return { recovered: true, reason: "completed_rollback_cleanup", transactionId: current.transactionId };
    } finally { release(); }
  }
  if (coordinator.phase === "manual_recovery") throw new Error("Whole-restore rollback failed; startup blocked for manual recovery");
  throw new Error("Whole-restore recovery is pending; startup blocked for manual recovery");
}

function completeWholeRestoreCoordinator(expectedCoordinator = null) {
  const current = readWholeRestoreCoordinator();
  if (!current) return false;
  if (expectedCoordinator && current.transactionId !== expectedCoordinator.transactionId) return false;
  if (!/^[a-f0-9-]{36}$/i.test(String(current.transactionId || ""))) {
    throw new Error("Whole-restore coordinator is ambiguous; startup blocked for manual recovery");
  }
  // The coordinator remains durable until the final audit is in the FULL
  // sidecar. On rollback this runs after the original SQLite pre-images are
  // restored; on restart_required it confirms the committed outcome. A crash
  // during cleanup retries the same deterministic event without duplication.
  persistWholeRestoreTerminalAudit(current);
  cleanupRestoreExtraction(current.backupId);
  const ackDirectory = path.join(WHOLE_RESTORE_ACK_ROOT, current.transactionId);
  fs.rmSync(ackDirectory, { recursive: true, force: true });
  if (hasWholeRestorePreimages(current.version)) {
    const removed = cleanupWholeRestorePreimages(current.transactionId);
    if (current.phase === "rolling_back" && !removed) throw new Error("Whole-restore rollback pre-image disappeared before cleanup");
  }
  fs.rmSync(WHOLE_RESTORE_COORDINATOR_PATH, { force: true });
  fsyncCoordinatorDirectory(path.dirname(WHOLE_RESTORE_COORDINATOR_PATH));
  return true;
}

function prepareWholeRestoreStartup() {
  const coordinator = readWholeRestoreCoordinator();
  if (!coordinator) return false;
  if (![2, LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION, WHOLE_RESTORE_COORDINATOR_VERSION].includes(coordinator.version)
    || coordinator.phase !== "restart_required"
    || !coordinator.backupId
    || !coordinator.preRestoreBackupId
    || !/^[a-f0-9-]{36}$/i.test(String(coordinator.transactionId || ""))
    || !Number.isInteger(coordinator.requiredRestartInstances)
    || coordinator.requiredRestartInstances < 1
    || coordinator.requiredRestartInstances > 128) {
    throw new Error("Whole-restore recovery is pending; startup blocked for manual recovery");
  }
  assertWholeRestorePersistenceMode(coordinator);
  if (configuredRestartInstanceCount() !== coordinator.requiredRestartInstances) {
    throw new Error("ROOTARK_RESTORE_INSTANCE_COUNT does not match the pending restore coordinator instance count");
  }
  restoreInstanceId(coordinator.requiredRestartInstances);
  if (!coordinator.selectedBackup || coordinator.selectedBackup.id !== coordinator.backupId
    || !coordinator.preRestoreBackup || coordinator.preRestoreBackup.id !== coordinator.preRestoreBackupId) {
    throw new Error("Whole-restore recovery records are incomplete; startup blocked for manual recovery");
  }
  backupRepository.saveBackup(coordinator.selectedBackup);
  backupRepository.saveBackup(coordinator.preRestoreBackup);
  return coordinator;
}

function acknowledgeWholeRestoreInstance(explicitInstanceId, { deferCompletion = false } = {}) {
  const coordinator = readWholeRestoreCoordinator();
  if (!coordinator) return { acknowledgedInstances: 0, requiredInstances: 0, complete: true };
  if (![2, LEGACY_WHOLE_RESTORE_COORDINATOR_VERSION, WHOLE_RESTORE_COORDINATOR_VERSION].includes(coordinator.version) || coordinator.phase !== "restart_required") {
    throw new Error("Whole-restore recovery is pending; startup blocked for manual recovery");
  }
  assertWholeRestorePersistenceMode(coordinator);
  const requiredInstances = Number(coordinator.requiredRestartInstances);
  if (configuredRestartInstanceCount() !== requiredInstances) {
    throw new Error("ROOTARK_RESTORE_INSTANCE_COUNT does not match the pending restore coordinator instance count");
  }
  const instanceId = restoreInstanceId(requiredInstances, explicitInstanceId);
  const transactionId = String(coordinator.transactionId || "");
  if (!/^[a-f0-9-]{36}$/i.test(transactionId)) throw new Error("Whole-restore coordinator is ambiguous; startup blocked for manual recovery");
  const ackDirectory = path.join(WHOLE_RESTORE_ACK_ROOT, transactionId);
  fs.mkdirSync(ackDirectory, { recursive: true, mode: 0o700 });
  const instanceHash = crypto.createHash("sha256").update(instanceId).digest("hex");
  const ackPath = path.join(ackDirectory, `${instanceHash}.json`);
  const temporary = `${ackPath}.${crypto.randomUUID()}.tmp`;
  const fd = fs.openSync(temporary, "wx", 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify({ transactionId, instanceId, acknowledgedAt: new Date().toISOString() })}\n`);
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  try {
    renameSyncWithWindowsEpermRetry(temporary, ackPath);
    fsyncCoordinatorDirectory(ackDirectory);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }

  const acknowledgedIds = new Set();
  for (const name of fs.readdirSync(ackDirectory).filter((entry) => /^[a-f0-9]{64}\.json$/i.test(entry))) {
    try {
      const ack = JSON.parse(fs.readFileSync(path.join(ackDirectory, name), "utf8"));
      const hash = crypto.createHash("sha256").update(String(ack.instanceId || "")).digest("hex");
      if (ack.transactionId === transactionId && hash === name.slice(0, -5)) acknowledgedIds.add(hash);
    } catch {}
  }
  const acknowledgedInstances = acknowledgedIds.size;
  const complete = acknowledgedInstances >= requiredInstances;
  if (complete && !deferCompletion) completeWholeRestoreCoordinator(coordinator);
  const result = { acknowledgedInstances, requiredInstances, complete: complete && !isWholeRestoreBlocked() };
  if (deferCompletion) result.allAcknowledged = complete;
  return result;
}

function isWholeRestoreBlocked() {
  return pathExists(WHOLE_RESTORE_COORDINATOR_PATH);
}

function getWholeRestorePhase() {
  try {
    const phase = readWholeRestoreCoordinator()?.phase;
    return ["preparing", "prepared", "cancelled", "rolling_back", "rollback_complete", "manual_recovery", "restart_required"].includes(phase) ? phase : phase ? "manual_recovery" : null;
  } catch {
    return "manual_recovery";
  }
}

function syncNow(clock) {
  return new Date(typeof clock === "function" ? clock() : clock?.now ? clock.now() : Date.now()).toISOString();
}

function syncEntries(manifest, validatedArchivePayloads = null) {
  const archiveFiles = Array.isArray(manifest?.included_files)
    ? manifest.included_files
    : (Array.isArray(validatedArchivePayloads) ? validatedArchivePayloads : []);
  return archiveFiles
    .map((entry) => String(entry.path || "").replace(/\\/g, "/"))
    .filter((entryPath) => entryPath.startsWith("uploads/") && !backupService.isBackupExcludedPath(entryPath))
    .map((entryPath) => {
      const [area, ...parts] = entryPath.split("/");
      const name = parts.pop();
      const folderId = parts.join("/") || "root";
      if (!name || !folderId || folderId.includes("/") || folderId === "." || folderId === ".." || /(^|\/)(\.env|.*credentials.*|.*\.key)$/i.test(name)) return null;
      return { entryId: crypto.randomUUID(), path: entryPath, area, folderId, name, providerIdentity: null, providerFileId: null, state: "pending", attempts: 0, nextAttemptAt: null, failureCategory: null, leaseToken: null, leaseUntil: null };
    })
    .filter(Boolean);
}

function localUploadFiles() {
  const root = resolveRuntimePath("uploads");
  const quarantineExclusions = backupService.getQuarantineExclusionState();
  let rootStat;
  try { rootStat = fs.lstatSync(root); }
  catch (error) { if (error.code === "ENOENT") return []; throw error; }
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) throw new Error("Local upload tree is unsafe; cloud reconciliation remains blocked");
  const files = [];
  const visit = (directory) => {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const absolute = path.join(directory, entry.name);
      if (entry.isSymbolicLink()) throw new Error("Local upload tree contains a symlink; cloud reconciliation remains blocked");
      if (!entry.isDirectory() && !entry.isFile()) throw new Error("Local upload tree contains an unsupported filesystem entry; cloud reconciliation remains blocked");
      const stat = fs.lstatSync(absolute, { bigint: true });
      if (stat.isSymbolicLink()) throw new Error("Local upload tree contains a symlink; cloud reconciliation remains blocked");
      if (entry.isDirectory()) {
        const entryPath = `uploads/${path.relative(root, absolute).split(path.sep).join("/")}`;
        if (!backupService.isBackupExcludedPath(entryPath) && !quarantineExclusions.isExcludedPath(absolute, stat)) visit(absolute);
      } else if (entry.isFile()) {
        const entryPath = `uploads/${path.relative(root, absolute).split(path.sep).join("/")}`;
        if (!backupService.isBackupExcludedPath(entryPath) && !quarantineExclusions.isExcludedPath(absolute, stat)) {
          if (stat.nlink !== 1n) throw new Error("Local upload tree contains a hardlinked file; cloud reconciliation remains blocked");
          files.push(entryPath);
        }
      }
      else throw new Error("Local upload tree contains an unsupported filesystem entry; cloud reconciliation remains blocked");
    }
  };
  visit(root);
  return files.sort();
}

async function localReconciliationPlan(manifest) {
  if (manifest?.cloud_complete !== true) {
    throw new Error("The selected backup has no complete cloud upload baseline; configure ROOTARK_PROVIDER_INVENTORY_BASELINE_BACKUP_ID with a complete backup and restart reconciliation");
  }
  const files = localUploadFiles();
  const entries = syncEntries({ included_files: files.map((entryPath) => ({ path: entryPath })) });
  for (const entry of entries) {
    const sourcePath = resolveRuntimePath(entry.path);
    if (fs.lstatSync(sourcePath).isSymbolicLink()) throw new Error("Local upload source changed to an unsafe path; cloud reconciliation remains blocked");
    entry.sourceHash = await backupService.calculateFileHash(sourcePath);
  }
  const fingerprint = crypto.createHash("sha256").update(JSON.stringify(entries.map(({ path: entryPath, sourceHash }) => [entryPath, sourceHash]))).digest("hex");
  return { entries, fingerprint };
}

async function validatedProviderBaseline(backupId) {
  const { backup, archivePath } = backupService.getBackupOrThrow(backupId);
  const { manifest } = await validateBackupArchive(backup, archivePath);
  return { backup, archivePath, manifest };
}

function archivedProviderObjects(manifest, validatedArchivePayloads = null) {
  if (manifest?.cloud_complete !== true) return new Set();
  const archiveFiles = Array.isArray(manifest?.included_files)
    ? manifest.included_files
    : (Array.isArray(validatedArchivePayloads) ? validatedArchivePayloads : []);
  return new Set(archiveFiles
    .map((entry) => String(entry.path || "").replace(/\\/g, "/"))
    .filter((entryPath) => entryPath.startsWith("uploads/") && !backupService.isBackupExcludedPath(entryPath))
    .map((entryPath) => {
      const [area, ...parts] = entryPath.split("/");
      const name = parts.pop();
      const folderId = parts.join("/") || "root";
      return name && folderId && !folderId.includes("/") && folderId !== "." && folderId !== ".."
        ? `${area}\0${folderId}\0${name}`
        : null;
    })
    .filter(Boolean));
}

function restoreSyncEntryDueAt(entry, now) {
  if (entry.state === "completed") return null;
  const parseDeadline = (value) => {
    if (value == null || value === "") return null;
    const parsed = typeof value === "string" ? Date.parse(value) : NaN;
    if (!Number.isFinite(parsed)) {
      throw new Error("Persisted provider restore deadline is invalid; cloud access remains blocked");
    }
    if (parsed - now > MAX_RESTORE_SYNC_RETRY_DELAY_MS) {
      throw new Error("Persisted provider restore deadline exceeds the supported one-hour limit; cloud access remains blocked");
    }
    return parsed;
  };
  const leaseUntil = entry.leaseToken ? parseDeadline(entry.leaseUntil) : null;
  const nextAttemptAt = parseDeadline(entry.nextAttemptAt);
  if (entry.leaseToken && leaseUntil === null) {
    throw new Error("Persisted provider restore deadline is invalid; cloud access remains blocked");
  }
  const blockers = [entry.leaseToken ? leaseUntil : null, nextAttemptAt].filter(Number.isFinite);
  if (!blockers.length) return null;
  const dueAt = Math.max(...blockers);
  return dueAt > now ? dueAt : null;
}

function pendingRestoreUploadEntries({ excludeBackupIds = [], additionalSyncs = [] } = {}) {
  const excluded = new Set(excludeBackupIds.map((id) => String(id)));
  const entries = [];
  const appendSync = (sync) => {
    if (!sync || ["completed", "cancelled"].includes(sync.state)) return;
    for (const entry of sync.entries || []) {
      if (["completed", "cancelled"].includes(entry.state)) continue;
      entries.push({ area: entry.area, folderId: entry.folderId, name: entry.name });
    }
  };
  for (const backup of backupService.listBackups()) {
    if (excluded.has(String(backup.id))) continue;
    appendSync(backup.metadata?.restoreSync);
  }
  for (const sync of additionalSyncs) appendSync(sync);
  return restoreProviderOrphans.normalizeObjects(entries);
}

async function refreshPendingRestoreDownloadFences() {
  return restoreProviderOrphans.setPendingRestoreUploads(pendingRestoreUploadEntries());
}

async function reconcileUnknownProviderInventory({ baselineBackupId, clock, sleep } = {}) {
  // This startup path bypasses the public processRestoreSync wrapper. Under
  // strict mode, avoid ALL provider I/O. An idle, already-known inventory
  // should still let the app boot (legacy endpoints remain deny-only), but
  // unknown inventory or a pending restore queue must remain blocked.
  if (isZk10LegacyBackupStrict()) {
    const status = restoreProviderOrphans.getInventoryStatus();
    const pendingQueue = backupRepository.listBackups().some((backup) => {
      const sync = backup.metadata?.restoreSync;
      return sync && !["completed", "cancelled"].includes(sync.state)
        && (sync.entries || []).some((entry) => !["completed", "cancelled"].includes(entry.state));
    });
    if (status.state === "unknown" || pendingQueue) assertZk10LegacyBackupNotStrict();
    return { state: status.state, changed: false };
  }
  if (typeof cloudStorage?.resolveInventoryContext === "function") await cloudStorage.resolveInventoryContext();
  const previousStatus = restoreProviderOrphans.getInventoryStatus();
  let status = restoreProviderOrphans.getInventoryStatus(cloudStorage);
  const currentInventoryContext = cloudStorage.inventoryContext?.() || null;
  let legacyQueueBackupId = null;
  if (status.state !== "unknown" && typeof cloudStorage?.resolveInventoryContext === "function") {
    const legacyQueues = backupService.listBackups().filter((backup) => {
      const sync = backup.metadata?.restoreSync;
      return sync
        && sync.providerContext !== currentInventoryContext
        && !["completed", "cancelled"].includes(sync.state)
        && (sync.entries || []).some((entry) => !["completed", "cancelled"].includes(entry.state));
    });
    if (legacyQueues.length > 1) {
      throw Object.assign(new Error("Multiple pending restore queues lack a matching provider context; resolve them before cloud access"), {
        code: "LEGACY_RESTORE_SYNC_AMBIGUOUS",
      });
    }
    if (legacyQueues.length === 1) {
      legacyQueueBackupId = legacyQueues[0].id;
      status = { state: "unknown", backupId: legacyQueues[0].id, inventoryContext: currentInventoryContext };
    }
  }
  await refreshPendingRestoreDownloadFences();
  if (status.state !== "unknown") return { state: status.state, changed: false };
  const contextBoundCloudStorage = bindProviderContext(cloudStorage, currentInventoryContext);
  const markerNeedsUpdate = status.backupId && (previousStatus.state !== "unknown"
    || previousStatus.inventoryContext !== currentInventoryContext
    || previousStatus.contextConflict || status.contextConflict);
  if (!cloudStorage?.enabled?.()) {
    if (markerNeedsUpdate) {
      try {
        await restoreProviderOrphans.markInventoryUnknown(status.backupId, {
          inventoryContext: currentInventoryContext || (status.contextConflict ? undefined : status.inventoryContext),
          previousInventoryContext: status.previousInventoryContext || previousStatus.inventoryContext,
        }, { validateBaseline: () => backupService.getBackupOrThrow(status.backupId) });
      } catch (error) {
        if (!["Backup nao encontrado", "Arquivo de backup nao encontrado"].includes(error.message)) throw error;
      }
    }
    return { state: "unknown", providerDisabled: true, changed: false };
  }
  if (typeof cloudStorage.inventory !== "function") throw new Error("Cloud provider inventory is required before cloud access can resume");
  const explicitBaseline = String(baselineBackupId || process.env.ROOTARK_PROVIDER_INVENTORY_BASELINE_BACKUP_ID || "").trim();
  let missingSelectedBaseline = false;
  let incompleteSelectedBaseline = false;
  let selectedBaseline = null;
  if (status.backupId) {
    try {
      selectedBaseline = await validatedProviderBaseline(status.backupId);
      incompleteSelectedBaseline = selectedBaseline.manifest.cloud_complete !== true;
    }
    catch (error) {
      if (!["Backup nao encontrado", "Arquivo de backup nao encontrado"].includes(error.message)) throw error;
      missingSelectedBaseline = true;
    }
  }
  const replacementRequired = missingSelectedBaseline || incompleteSelectedBaseline || !status.backupId;
  if (replacementRequired && !explicitBaseline) {
    if (!status.backupId) throw new Error("An explicit backup baseline is required to reconcile legacy provider inventory");
    const reason = missingSelectedBaseline ? "missing" : incompleteSelectedBaseline ? "incomplete" : "not selected";
    throw new Error(`The selected provider inventory baseline is ${reason}; set ROOTARK_PROVIDER_INVENTORY_BASELINE_BACKUP_ID to a different complete backup`);
  }
  if (replacementRequired && status.backupId && explicitBaseline === status.backupId) {
    throw new Error("The selected provider inventory baseline is missing or incomplete; ROOTARK_PROVIDER_INVENTORY_BASELINE_BACKUP_ID must name a different complete backup");
  }
  if (status.backupId && explicitBaseline && status.backupId !== explicitBaseline) {
    if (!replacementRequired) throw new Error("Explicit provider inventory baseline conflicts with the durable restore selection");
  }
  const selectedBackupId = replacementRequired ? explicitBaseline : status.backupId;
  if (!selectedBackupId) throw new Error("An explicit backup baseline is required to reconcile legacy provider inventory");
  if (replacementRequired) {
    selectedBaseline = await validatedProviderBaseline(selectedBackupId);
    if (selectedBaseline.manifest.cloud_complete !== true) {
      throw new Error("The selected replacement provider inventory baseline is incomplete; configure ROOTARK_PROVIDER_INVENTORY_BASELINE_BACKUP_ID with a complete backup");
    }
    if (legacyQueueBackupId && legacyQueueBackupId !== selectedBackupId) {
      const replacement = backupRepository.getBackup(selectedBackupId) || selectedBaseline.backup;
      const existingSupersededId = replacement.metadata?.providerReconciliationSupersedesBackupId;
      if (existingSupersededId && existingSupersededId !== legacyQueueBackupId) {
        throw new Error("Replacement provider baseline already records a different superseded restore queue");
      }
      if (!existingSupersededId) {
        backupRepository.saveBackup({
          ...replacement,
          metadata: { ...replacement.metadata, providerReconciliationSupersedesBackupId: legacyQueueBackupId },
        });
      }
    }
    await restoreProviderOrphans.markInventoryUnknown(selectedBackupId, { inventoryContext: currentInventoryContext }, {
      validateBaseline: async () => {
        const current = await validatedProviderBaseline(selectedBackupId);
        if (current.manifest.cloud_complete !== true) {
          throw new Error("Restore provider inventory replacement baseline is incomplete");
        }
      },
    });
  } else if (markerNeedsUpdate) {
    await restoreProviderOrphans.markInventoryUnknown(status.backupId, {
      inventoryContext: currentInventoryContext || status.inventoryContext,
      previousInventoryContext: status.previousInventoryContext || previousStatus.inventoryContext,
    }, { validateBaseline: () => backupService.getBackupOrThrow(status.backupId) });
  }

  if (!selectedBaseline || selectedBaseline.backup.id !== selectedBackupId) {
    selectedBaseline = await validatedProviderBaseline(selectedBackupId);
  }
  const { backup, manifest } = selectedBaseline;
  const localPlan = await localReconciliationPlan(manifest);
  let selectedBackup = backupRepository.getBackup(selectedBackupId) || backup;
  const previousSync = selectedBackup.metadata?.restoreSync;
  const samePlan = previousSync?.providerContext === currentInventoryContext
    && previousSync?.localDeltaFingerprint === localPlan.fingerprint
    && JSON.stringify((previousSync.entries || []).map(({ path: entryPath, sourceHash }) => [entryPath, sourceHash]))
      === JSON.stringify(localPlan.entries.map(({ path: entryPath, sourceHash }) => [entryPath, sourceHash]));
  if (!samePlan || previousSync.state === "cancelled") {
    const now = Date.now();
    if ((previousSync?.entries || []).some((entry) => entry.leaseToken && Date.parse(entry.leaseUntil || "") > now)) {
      throw new Error("Provider restore sync lease is active during context change; cloud access remains blocked");
    }
    const restoreSync = createRestoreSync(manifest, clock, localPlan.entries);
    restoreSync.providerContext = currentInventoryContext;
    restoreSync.localDeltaFingerprint = localPlan.fingerprint;
    selectedBackup = backupRepository.saveBackup({
      ...selectedBackup,
      metadata: { ...selectedBackup.metadata, restoreSync },
    });
  }
  const supersededQueueBackupId = String(selectedBackup.metadata?.providerReconciliationSupersedesBackupId || "");
  if (supersededQueueBackupId) {
    if (!/^[a-f0-9-]{36}$/i.test(supersededQueueBackupId) || supersededQueueBackupId === selectedBackupId) {
      throw new Error("Replacement provider baseline has an invalid superseded restore queue reference");
    }
    const supersededBackup = backupRepository.getBackup(supersededQueueBackupId);
    const supersededSync = supersededBackup?.metadata?.restoreSync;
    if (supersededSync && !["completed", "cancelled"].includes(supersededSync.state)) {
      const now = Date.parse(syncNow(clock));
      const activeLease = (supersededSync.entries || []).some((entry) => {
        if (!entry.leaseToken) return false;
        const leaseUntil = Date.parse(entry.leaseUntil || "");
        return !Number.isFinite(leaseUntil) || leaseUntil > now;
      });
      if (activeLease) {
        throw Object.assign(new Error("Superseded restore queue still has an active provider lease; cloud reconciliation remains blocked"), {
          code: "LEGACY_RESTORE_SYNC_LEASE_ACTIVE",
        });
      }
      cancelRestoreSync(supersededQueueBackupId, "superseded-provider-context-change", { clock });
      const retired = backupRepository.getBackup(supersededQueueBackupId);
      if ((retired?.metadata?.restoreSync?.entries || []).some((entry) => !["completed", "cancelled"].includes(entry.state))) {
        throw new Error("Superseded restore queue could not be durably retired; cloud reconciliation remains blocked");
      }
    }
    const latestSelected = backupRepository.getBackup(selectedBackupId) || selectedBackup;
    const metadata = { ...latestSelected.metadata };
    delete metadata.providerReconciliationSupersedesBackupId;
    selectedBackup = backupRepository.saveBackup({ ...latestSelected, metadata });
  }
  const queuedSync = selectedBackup.metadata?.restoreSync;
  if ((queuedSync?.entries || []).some((entry) => entry.state === "completed")) {
    const at = syncNow();
    selectedBackup = backupRepository.saveBackup({
      ...selectedBackup,
      metadata: {
        ...selectedBackup.metadata,
        restoreSync: {
          ...queuedSync,
          state: "pending",
          completedAt: null,
          entries: queuedSync.entries.map((entry) => entry.state === "completed"
            ? { ...entry, state: "pending", nextAttemptAt: null, failureCategory: null, leaseToken: null, leaseUntil: null }
            : entry),
          transitions: [...(queuedSync.transitions || []), { state: "pending", at }],
        },
      },
    });
  }
  await refreshPendingRestoreDownloadFences();
  const wait = typeof sleep === "function"
    ? sleep
    : (milliseconds) => new Promise((resolve) => setTimeout(resolve, milliseconds));
  while (true) {
    const sync = selectedBackup.metadata?.restoreSync;
    const now = Date.parse(syncNow(clock));
    const entries = sync?.entries || [];
    const allCompleted = entries.length > 0 && entries.every((entry) => entry.state === "completed");
    const dueTimes = entries.map((entry) => restoreSyncEntryDueAt(entry, now));
    const hasEligibleEntry = entries.some((entry, index) => entry.state !== "completed" && dueTimes[index] === null);
    const dueAt = dueTimes.filter(Number.isFinite).sort((left, right) => left - right)[0] || null;
    if (!hasEligibleEntry && !allCompleted && dueAt !== null) {
      const waitMs = dueAt - now;
      await wait(waitMs);
      selectedBackup = backupRepository.getBackup(selectedBackupId) || selectedBackup;
      continue;
    }
    if (!hasEligibleEntry && !allCompleted) break;
    const revision = Number(sync?.revision) || 0;
    const priorAttempts = new Map(entries.map((entry) => [entry.entryId, Number(entry.attempts) || 0]));
    assertZk10LegacyBackupNotStrict();
    selectedBackup = await processRestoreSyncInternal(
      { backupId: selectedBackupId, clock, uploader: contextBoundCloudStorage },
      STARTUP_INVENTORY_RECONCILIATION,
    );
    const updatedSync = selectedBackup?.metadata?.restoreSync;
    if (updatedSync?.state === "completed") break;
    const attemptedFailure = (updatedSync?.entries || []).some((entry) => ["retry_wait", "terminal_failure"].includes(entry.state)
      && (Number(entry.attempts) || 0) > (priorAttempts.get(entry.entryId) || 0));
    if (attemptedFailure || (Number(updatedSync?.revision) || 0) <= revision) break;
  }
  const sync = selectedBackup?.metadata?.restoreSync;
  if (!sync || sync.state !== "completed" || (sync.entries || []).some((entry) => entry.state !== "completed")) {
    throw new Error(`Selected archive uploads are not fully reconciled (${sync?.state || "missing"}); cloud access remains blocked`);
  }
  const selectedUploads = new Set(sync.entries.map((entry) => restoreProviderOrphans.identityKey(entry.area, entry.folderId, entry.name)));
  assertZk10LegacyBackupNotStrict();
  const inventory = await contextBoundCloudStorage.inventory();
  assertZk10LegacyBackupNotStrict();
  if (!Array.isArray(inventory)) throw new Error("Cloud provider inventory is invalid; cloud access remains blocked");
  const normalizedInventory = restoreProviderOrphans.normalizeObjects(inventory
    .filter((entry) => ["uploads", "temp"].includes(entry.area))
    .map(({ area, folderId, name }) => ({ area, folderId, name })));
  restoreProviderOrphans.assertUnambiguousProviderInventory(normalizedInventory);
  const orphaned = normalizedInventory.filter((entry) => !selectedUploads.has(
    restoreProviderOrphans.identityKey(entry.area, entry.folderId, entry.name),
  ));
  await assertProviderContext(cloudStorage, currentInventoryContext);
  await restoreProviderOrphans.reconcileInventory(selectedBackupId, orphaned, currentInventoryContext,
    pendingRestoreUploadEntries());
  return { state: "reconciled", backupId: backup.id, suppressed: orphaned.length, changed: true };
}

function bindProviderContext(provider, expectedContext) {
  if (!provider || typeof provider !== "object" || typeof provider.resolveInventoryContext !== "function") return provider;
  if (provider[PROVIDER_CONTEXT_BINDING] !== undefined) {
    if (provider[PROVIDER_CONTEXT_BINDING] !== expectedContext) {
      throw new Error("Cloud provider identity changed during restore inventory reconciliation; cloud access remains blocked");
    }
    return provider;
  }
  const bound = Object.create(provider);
  Object.defineProperty(bound, PROVIDER_CONTEXT_BINDING, { value: expectedContext });
  for (const operation of ["inventory", "resolveUploadId", "upload"]) {
    if (typeof provider[operation] !== "function") continue;
    bound[operation] = async (...args) => {
      await assertProviderContext(provider, expectedContext);
      const result = await provider[operation](...args);
      await assertProviderContext(provider, expectedContext);
      return result;
    };
  }
  return bound;
}

async function assertProviderContext(provider, expectedContext) {
  if (typeof provider?.resolveInventoryContext !== "function") return;
  const currentContext = await provider.resolveInventoryContext();
  if (!expectedContext || currentContext !== expectedContext) {
    throw new Error("Cloud provider identity changed during restore inventory reconciliation; cloud access remains blocked");
  }
}

function createRestoreSync(manifest, clock, entriesOverride = null) {
  const queuedAt = syncNow(clock);
  const entries = entriesOverride || syncEntries(manifest);
  const state = entries.length ? "pending" : "completed";
  return {
    operationId: crypto.randomUUID(),
    revision: 0,
    state,
    queuedAt,
    lastAttemptAt: null,
    completedAt: state === "completed" ? queuedAt : null,
    failureCategory: null,
    entries,
    transitions: [{ state, at: queuedAt }],
  };
}

function syncTransition(sync, state, at, details = {}) {
  return { ...sync, ...details, state, transitions: [...(sync.transitions || []), { state, at }] };
}

function claimSyncEntry(backupId, entryId, { now, leaseMs = 60 * 1000, workerId = crypto.randomUUID(), providerIdentity } = {}) {
  const current = backupRepository.getBackup(backupId);
  const sync = current?.metadata?.restoreSync;
  const index = sync?.entries?.findIndex((entry) => entry.entryId === entryId);
  if (!current || !sync || index < 0) return null;
  const existing = sync.entries[index];
  const leaseUntil = new Date(existing.leaseUntil || 0).getTime();
  if (existing.state === "completed" || (existing.leaseToken && leaseUntil > now)) return null;
  const token = `${workerId}:${crypto.randomUUID()}`;
  try {
    const saved = backupRepository.mutateRestoreSyncEntry({
      backupId,
      operationId: sync.operationId,
      entryId,
      expectedState: ["pending", "retry_wait", "in_progress", "terminal_failure"],
      expectedLeaseToken: existing.leaseToken || null,
      expectedRevision: Number(sync.revision) || 0,
      mutate: (entry) => ({
        entry: {
          ...entry,
          state: "in_progress",
          attempts: (Number(entry.attempts) || 0) + 1,
          nextAttemptAt: null,
          leaseToken: token,
          leaseUntil: new Date(now + leaseMs).toISOString(),
          providerIdentity: providerIdentity || entry.providerIdentity || "cloud",
        },
        details: { lastAttemptAt: new Date(now).toISOString() },
        at: new Date(now).toISOString(),
      }),
    });
    const claimedEntry = saved.metadata.restoreSync.entries.find((entry) => entry.entryId === entryId);
    return { backup: saved, entry: claimedEntry, token };
  } catch (error) {
    if (["backup_revision_conflict", "backup_state_conflict", "backup_lease_conflict", "backup_mutation_conflict"].includes(error.code)) return null;
    throw error;
  }
}

function cancelRestoreSync(backupId, reason = "cancelled", { clock } = {}) {
  let backup = backupRepository.getBackup(backupId);
  const current = backup?.metadata?.restoreSync;
  if (!backup || !current || ["completed", "cancelled"].includes(current.state)) return backup;
  const at = syncNow(clock);
  for (const entry of current.entries || []) {
    if (entry.state === "cancelled" || entry.state === "completed") continue;
    try {
      backup = backupRepository.mutateRestoreSyncEntry({
        backupId,
        operationId: backup.metadata.restoreSync.operationId,
        entryId: entry.entryId,
        expectedState: entry.state,
        expectedLeaseToken: entry.leaseToken || null,
        expectedRevision: Number(backup.metadata.restoreSync.revision) || 0,
        mutate: (latestEntry) => ({
          entry: { ...latestEntry, state: "cancelled", leaseToken: null, leaseUntil: null, nextAttemptAt: null },
          details: { cancellationReason: String(reason).slice(0, 120) },
          at,
        }),
      });
    } catch (error) {
      if (!["backup_revision_conflict", "backup_state_conflict", "backup_lease_conflict", "backup_mutation_conflict"].includes(error.code)) throw error;
      backup = backupRepository.getBackup(backupId) || backup;
    }
  }
  return backupRepository.getBackup(backupId) || backup;
}

const STARTUP_INVENTORY_RECONCILIATION = Symbol("startup-inventory-reconciliation");

async function processRestoreSyncInternal({ backupId, clock, uploader, leaseMs = 60 * 1000, workerId, runFileLifecycleMutation } = {}, authority) {
  // Mandatory physical source-of-work boundary, including the privileged
  // STARTUP_INVENTORY_RECONCILIATION caller which intentionally does not use
  // the public processRestoreSync() method.
  assertZk10LegacyBackupNotStrict();
  const provider = uploader || cloudStorage;
  let latest = backupRepository.getBackup(backupId);
  if (!latest || !latest.metadata?.restoreSync || !provider?.enabled?.()) return latest;
  let expectedProviderContext = null;
  let operationProvider = provider;
  if (typeof provider.resolveInventoryContext === "function") {
    expectedProviderContext = await provider.resolveInventoryContext();
    const queuedProviderContext = latest.metadata.restoreSync.providerContext;
    if (typeof queuedProviderContext !== "string" || !queuedProviderContext) {
      throw Object.assign(new Error("Restore sync has no saved provider context; run restore again before cloud access"), {
        code: "PROVIDER_CONTEXT_MISSING",
      });
    }
    if (queuedProviderContext !== expectedProviderContext) {
      throw new Error("Restore sync provider context changed; cloud access remains blocked");
    }
    operationProvider = bindProviderContext(provider, expectedProviderContext);
  }
  assertZk10LegacyBackupNotStrict();
  if (restoreProviderOrphans.isInventoryUnknown(provider) && authority !== STARTUP_INVENTORY_RECONCILIATION) restoreProviderOrphans.assertProviderAvailable(provider);
  if (latest.metadata.restoreSync.entries?.length
    && latest.metadata.restoreSync.entries.every((entry) => entry.state === "completed")
    && latest.metadata.restoreSync.state !== "completed") {
    const entry = latest.metadata.restoreSync.entries[0];
    try {
      latest = backupRepository.mutateRestoreSyncEntry({
        backupId,
        operationId: latest.metadata.restoreSync.operationId,
        entryId: entry.entryId,
        expectedState: "completed",
        expectedLeaseToken: null,
        expectedRevision: Number(latest.metadata.restoreSync.revision) || 0,
        mutate: (latestEntry) => ({ entry: latestEntry, details: { failureCategory: null }, at: syncNow(clock) }),
      });
    } catch (error) {
      if (!["backup_revision_conflict", "backup_state_conflict", "backup_lease_conflict", "backup_mutation_conflict"].includes(error.code)) throw error;
      latest = backupRepository.getBackup(backupId) || latest;
    }
  }
  if (["completed", "cancelled"].includes(latest.metadata.restoreSync.state)) return latest;
  const now = typeof clock === "function" ? clock() : clock?.now ? clock.now() : Date.now();
  const providerIdentity = String(provider.provider || provider.name || "cloud").toLowerCase();
  for (const candidate of latest.metadata.restoreSync.entries || []) {
    assertZk10LegacyBackupNotStrict();
    if (candidate.state === "completed") continue;
    if (candidate.nextAttemptAt && new Date(candidate.nextAttemptAt).getTime() > now) continue;
    const lease = claimSyncEntry(backupId, candidate.entryId, { now, leaseMs, workerId, providerIdentity });
    if (!lease) continue;
    try {
      const reconcileObject = async () => {
        assertZk10LegacyBackupNotStrict();
        const localPath = resolveRuntimePath(lease.entry.path);
        const sourceStat = fs.lstatSync(localPath, { throwIfNoEntry: false });
        if (!sourceStat?.isFile() || sourceStat.isSymbolicLink()) {
          throw Object.assign(new Error("restore source unavailable"), { code: "source_unavailable" });
        }
        if (lease.entry.sourceHash && await backupService.calculateFileHash(localPath) !== lease.entry.sourceHash) {
          throw Object.assign(new Error("restore source changed during reconciliation"), { code: "source_unavailable" });
        }
          let entryForUpload = lease.entry;
          if (providerIdentity === "gdrive") {
            if (typeof provider.resolveUploadId !== "function") {
              throw Object.assign(new Error("Google Drive adapter cannot reserve an idempotent restore target"), { code: "configuration" });
            }
            let providerFileId = String(entryForUpload.providerFileId || "").trim();
            if (!providerFileId) {
              providerFileId = String(await operationProvider.resolveUploadId(entryForUpload.folderId, entryForUpload.name, entryForUpload.area) || "").trim();
              if (!providerFileId) throw Object.assign(new Error("Google Drive did not provide a stable restore target"), { code: "configuration" });
              const beforePin = backupRepository.getBackup(backupId);
              const currentEntry = beforePin?.metadata?.restoreSync?.entries?.find((value) => value.entryId === lease.entry.entryId);
              if (!currentEntry || currentEntry.leaseToken !== lease.token) return false;
              const pinned = backupRepository.mutateRestoreSyncEntry({
                backupId,
                operationId: beforePin.metadata.restoreSync.operationId,
                entryId: lease.entry.entryId,
                expectedState: "in_progress",
                expectedLeaseToken: lease.token,
                expectedRevision: Number(beforePin.metadata.restoreSync.revision) || 0,
                mutate: (latestEntry) => ({
                  entry: { ...latestEntry, providerFileId },
                  details: {},
                  at: syncNow(clock),
                }),
              });
              entryForUpload = pinned.metadata.restoreSync.entries.find((value) => value.entryId === lease.entry.entryId);
              if (!entryForUpload || entryForUpload.leaseToken !== lease.token || entryForUpload.providerFileId !== providerFileId) return false;
            }
          }
          // Never rely on a pre-await check: a background reconciliation can
          // change strict state while hashing or reserving a Drive file ID.
          assertZk10LegacyBackupNotStrict();
          const uploaded = await operationProvider.upload(localPath, entryForUpload.folderId, entryForUpload.name, entryForUpload.area,
            providerIdentity === "gdrive" ? { providerFileId: entryForUpload.providerFileId } : undefined);
          assertZk10LegacyBackupNotStrict();
          if (!uploaded) throw Object.assign(new Error("restore source unavailable"), { code: "source_unavailable" });
          if (lease.entry.sourceHash && await backupService.calculateFileHash(localPath) !== lease.entry.sourceHash) {
            throw Object.assign(new Error("restore source changed during upload"), { code: "source_unavailable" });
          }
          if (authority !== STARTUP_INVENTORY_RECONCILIATION) {
            await assertProviderContext(provider, expectedProviderContext);
            await restoreProviderOrphans.clear(entryForUpload.folderId, entryForUpload.name, entryForUpload.area, operationProvider);
          }
          await assertProviderContext(provider, expectedProviderContext);
          return true;
      };
      const runMutation = typeof runFileLifecycleMutation === "function"
        ? runFileLifecycleMutation
        : (_folderId, _fileName, work) => work();
      if (await runMutation(lease.entry.folderId, lease.entry.name, reconcileObject) === false) {
        latest = backupRepository.getBackup(backupId) || latest;
        continue;
      }
      const current = backupRepository.getBackup(backupId);
      const entry = current?.metadata?.restoreSync?.entries?.find((value) => value.entryId === lease.entry.entryId);
      if (!entry || entry.leaseToken !== lease.token) continue;
      const at = syncNow(clock);
      backupRepository.mutateRestoreSyncEntry({
        backupId,
        operationId: current.metadata.restoreSync.operationId,
        entryId: lease.entry.entryId,
        expectedState: "in_progress",
        expectedLeaseToken: lease.token,
        expectedRevision: Number(current.metadata.restoreSync.revision) || 0,
        mutate: (latestEntry) => ({ entry: { ...latestEntry, state: "completed", failureCategory: null, nextAttemptAt: null, leaseToken: null, leaseUntil: null }, details: { failureCategory: null }, at }),
      });
      await refreshPendingRestoreDownloadFences();
    } catch (error) {
      if (error.code?.startsWith("backup_")) throw error;
      const current = backupRepository.getBackup(backupId);
      const entry = current?.metadata?.restoreSync?.entries?.find((value) => value.entryId === lease.entry.entryId && value.leaseToken === lease.token);
      if (!entry) {
        if (error.code === "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE") throw error;
        continue;
      }
      const attempts = Math.max(1, Number(entry.attempts) || 1);
      const failureCategory = ["source_unavailable", "configuration"].includes(error.code) ? error.code : "provider_error";
      const at = syncNow(clock);
      const nextAttemptAt = new Date(Date.parse(at) + Math.min(MAX_RESTORE_SYNC_RETRY_DELAY_MS, 1000 * (2 ** (attempts - 1)))).toISOString();
      try {
        backupRepository.mutateRestoreSyncEntry({
          backupId,
          operationId: current.metadata.restoreSync.operationId,
          entryId: lease.entry.entryId,
          expectedState: "in_progress",
          expectedLeaseToken: lease.token,
          expectedRevision: Number(current.metadata.restoreSync.revision) || 0,
          mutate: (latestEntry) => ({ entry: { ...latestEntry, state: "retry_wait", failureCategory, nextAttemptAt, leaseToken: null, leaseUntil: null }, details: { failureCategory: null }, at }),
        });
      } catch (mutationError) {
        if (!["backup_revision_conflict", "backup_state_conflict", "backup_lease_conflict", "backup_mutation_conflict"].includes(mutationError.code)) throw mutationError;
      }
      // A strict fence is not a transient provider outage. After releasing
      // the durable lease into retry_wait, propagate denial to startup.
      if (error.code === "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE") throw error;
    }
    latest = backupRepository.getBackup(backupId) || latest;
  }
  return backupRepository.getBackup(backupId) || latest;
}

async function processRestoreSync(options = {}) {
  // Restarted cloud-reconciliation workers must not replay unverified backup
  // corpus into provider storage while strict cutover is requested.
  assertZk10LegacyBackupNotStrict();
  return processRestoreSyncInternal(options);
}

function isZipSymlink(entry) {
  if (entry.type === "SymbolicLink") return true;
  const madeByUnix = (Number(entry.versionMadeBy) >>> 8) === 3;
  const unixMode = Number(entry.externalFileAttributes) >>> 16;
  return madeByUnix && (unixMode & S_IFMT) === S_IFLNK;
}

const BACKUP_ARCHIVE_STORAGE_ERROR_CODES = new Set(["EACCES", "EBUSY", "EIO", "EMFILE", "ENFILE", "ENOENT", "ENOTDIR", "EPERM", "EROFS"]);

function invalidBackupArchive(message) {
  return Object.assign(new Error(message), { code: "BACKUP_ARCHIVE_INVALID" });
}

function isBackupArchiveStorageFailure(error) {
  const code = error?.code;
  return BACKUP_ARCHIVE_STORAGE_ERROR_CODES.has(code)
    || (typeof code === "string" && /^SQLITE_(?:IOERR|CANTOPEN|PERM|READONLY|FULL|BUSY|LOCKED)/.test(code));
}

function validateExtractedArchiveData(validate, message) {
  try { return validate(); }
  catch (error) {
    if (error?.code === "BACKUP_ARCHIVE_INVALID" || isBackupArchiveStorageFailure(error)) throw error;
    throw invalidBackupArchive(message);
  }
}

function assertSafeZipPath(entryPath) {
  const archivePath = String(entryPath || "").replace(/\\/g, "/");
  if (!archivePath || archivePath.startsWith("/") || /^[a-zA-Z]:/.test(archivePath) || archivePath.includes("\0")
    || (process.platform === "win32" && archivePath.includes(":"))) {
    throw invalidBackupArchive(`Caminho invalido no backup: ${entryPath}`);
  }
  const parts = archivePath.split("/");
  if (parts.includes("..")) throw invalidBackupArchive(`Path traversal bloqueado: ${entryPath}`);
  const normalized = path.posix.normalize(archivePath);
  if (parts[0] !== "backup-manifest.json" && !RESTORABLE_ROOTS.has(parts[0])) {
    throw invalidBackupArchive(`Entrada nao permitida no backup: ${entryPath}`);
  }
  const normalizedFolded = normalized.replace(/\/+$/, "").toLowerCase();
  if (normalizedFolded === "data/.rootark-quarantine-restore-journal.json"
    || normalizedFolded.startsWith("data/.rootark-quarantine-restore-metadata-")
    || normalizedFolded.startsWith("data/.rootark-restore-coordinator.json")
    || normalizedFolded === `data/${BACKUP_METADATA_LOCK_NAME}`
    || normalizedFolded.startsWith(`data/${BACKUP_METADATA_LOCK_CLAIM_PREFIX}`)
    || normalizedFolded.startsWith(`data/${BACKUP_METADATA_COORDINATION_DB_PREFIX}`)
    || normalizedFolded.startsWith(`data/${JSON_AUDIT_COORDINATION_DB_PREFIX}`)
    || normalizedFolded === `data/${path.basename(restoreProviderOrphans.POLICY_PATH)}`
    || normalizedFolded === `data/${path.basename(restoreProviderOrphans.STATE_PATH)}`
    || normalizedFolded.startsWith("data/.rootark-active-requests/")
    || normalizedFolded.startsWith("data/.rootark-restore-restart-acks/")
    || (normalizedFolded === "data/quarantine.json" && normalized !== "data/quarantine.json")) {
    throw invalidBackupArchive(`Entrada de controle bloqueada no backup: ${entryPath}`);
  }
  const sensitiveName = path.posix.basename(normalized).toLowerCase();
  // Backup creation never archives key material under data/, so restore must not plant it.
  if (normalized.includes("data/backups/") || sensitiveName === "server-master.key"
    || (normalizedFolded.startsWith("data/") && /\.(key|pem|p12)(\/|$)/.test(normalizedFolded))
    || sensitiveName === ".env" || sensitiveName.startsWith(".env.")) {
    throw invalidBackupArchive(`Entrada sensivel bloqueada no backup: ${entryPath}`);
  }
  return normalized;
}

async function readManifest(archivePath) {
  let zip;
  try { zip = await unzipper.Open.file(archivePath); }
  catch (error) {
    if (isBackupArchiveStorageFailure(error)) throw error;
    throw invalidBackupArchive("Backup ZIP invalido");
  }
  const manifestEntry = zip.files.find((entry) => entry.path === "backup-manifest.json");
  if (!manifestEntry) throw invalidBackupArchive("Manifest ausente no backup");
  let raw;
  try {
    const declaredSize = zipEntryUncompressedSize(manifestEntry);
    if (declaredSize > MAX_LEGACY_BACKUP_MANIFEST_BYTES) throw invalidBackupArchive("Backup manifest exceeds the supported size");
    const stream = manifestEntry.stream();
    const chunks = [];
    let bytesRead = 0;
    try {
      for await (const chunk of stream) {
        if (chunk.length > MAX_LEGACY_BACKUP_MANIFEST_BYTES - bytesRead || chunk.length > declaredSize - bytesRead) {
          throw invalidBackupArchive("Backup manifest exceeds its supported size");
        }
        chunks.push(chunk);
        bytesRead += chunk.length;
      }
    } finally {
      if (!stream.destroyed) stream.destroy();
    }
    if (bytesRead !== declaredSize) throw invalidBackupArchive("Backup manifest size does not match its ZIP entry");
    raw = Buffer.concat(chunks, bytesRead);
  }
  catch (error) {
    if (error?.code === "BACKUP_ARCHIVE_INVALID") throw error;
    if (isBackupArchiveStorageFailure(error)) throw error;
    throw invalidBackupArchive("Manifest ZIP invalido");
  }
  let manifest;
  try { manifest = JSON.parse(raw.toString("utf-8")); }
  catch { throw invalidBackupArchive("Manifest JSON invalido"); }
  return { zip, manifest };
}

function zipEntryUncompressedSize(entry) {
  const size = Number(entry.uncompressedSize);
  if (!Number.isSafeInteger(size) || size < 0) throw invalidBackupArchive("ZIP payload size is invalid for included_files reconciliation");
  return size;
}

async function verifyZipEntrySize(entry, expectedSize) {
  const stream = entry.stream();
  let bytesRead = 0;
  try {
    for await (const chunk of stream) {
      if (chunk.length > expectedSize - bytesRead) throw invalidBackupArchive("ZIP payload inflated size exceeds its declared size");
      bytesRead += chunk.length;
    }
  } catch (error) {
    if (error?.code === "BACKUP_ARCHIVE_INVALID" || isBackupArchiveStorageFailure(error)) throw error;
    throw invalidBackupArchive("ZIP payload cannot be read");
  } finally {
    if (!stream.destroyed) stream.destroy();
  }
  if (bytesRead !== expectedSize) throw invalidBackupArchive("ZIP payload inflated size does not match its declared size");
}

const MAX_RESTORE_ENTRIES = 1_000_000;

function availableRestoreBytes(directory) {
  const stats = fs.statfsSync(directory);
  return stats.bavail * stats.bsize;
}

// Declared sizes only: refuses an archive that cannot fit before inflating it (zip bomb).
function assertRestoreCapacity(sizes, availableBytes, maxEntries = MAX_RESTORE_ENTRIES) {
  if (sizes.length > maxEntries) throw invalidBackupArchive("Backup has too many entries");
  if (sizes.reduce((total, size) => total + size, 0) > availableBytes) {
    throw Object.assign(new Error("Backup exceeds the available restore capacity"), { code: "RESTORE_CAPACITY_EXCEEDED" });
  }
}

async function validateIncludedFiles(zip, manifest, availableBytes) {
  const hasIncludedFiles = Object.prototype.hasOwnProperty.call(manifest, "included_files");
  if (hasIncludedFiles && !Array.isArray(manifest.included_files)) throw invalidBackupArchive("Manifest included_files is invalid");

  const expected = new Map();
  for (const item of hasIncludedFiles ? manifest.included_files : []) {
    if (!item || typeof item.path !== "string" || !item.path || !Number.isSafeInteger(item.size) || item.size < 0) {
      throw invalidBackupArchive("Manifest included_files entry is invalid");
    }
    let safePath;
    try { safePath = assertSafeZipPath(item.path); }
    catch { throw invalidBackupArchive("Manifest included_files contains an invalid path"); }
    if (safePath !== item.path || safePath === "backup-manifest.json" || safePath.endsWith("/")) {
      throw invalidBackupArchive("Manifest included_files path is not canonical");
    }
    const key = safePath.toLowerCase();
    if (expected.has(key)) throw invalidBackupArchive("Manifest included_files contains a duplicate path");
    expected.set(key, { path: safePath, size: item.size });
  }

  const actual = new Map();
  const payloadEntries = [];
  for (const entry of zip.files) {
    if (entry.type === "Directory") continue;
    const safePath = assertSafeZipPath(entry.path);
    if (safePath === "backup-manifest.json") continue;
    const key = safePath.toLowerCase();
    const size = zipEntryUncompressedSize(entry);
    actual.set(key, { path: safePath, size });
    payloadEntries.push({ entry, key, size });
  }

  if (hasIncludedFiles) {
    if (expected.size !== actual.size) throw invalidBackupArchive("Manifest included_files does not match ZIP payload members");
    for (const [key, expectedEntry] of expected) {
      const actualEntry = actual.get(key);
      if (!actualEntry || actualEntry.path !== expectedEntry.path || actualEntry.size !== expectedEntry.size) {
        throw invalidBackupArchive("Manifest included_files does not match ZIP payload members or sizes");
      }
    }
  }

  // Only a restore passes a byte limit; reading the manifest must not depend on free space.
  assertRestoreCapacity(payloadEntries.map((item) => item.size), availableBytes);
  for (const { entry, key, size } of payloadEntries) {
    await verifyZipEntrySize(entry, expected.get(key)?.size ?? size);
  }
  return [...actual.values()];
}

function validatePersistenceMode(manifest, hasSqlitePrimary) {
  const activeMode = isDbEnabled() ? "sqlite" : "json";
  const hasDeclaredMode = Object.prototype.hasOwnProperty.call(manifest, "persistence_mode");
  let archiveMode;

  if (hasDeclaredMode) {
    archiveMode = manifest.persistence_mode;
    if (archiveMode !== "sqlite" && archiveMode !== "json") throw invalidBackupArchive("Backup persistence mode is invalid");
    if (archiveMode !== activeMode) throw invalidBackupArchive("Backup persistence mode does not match active runtime");
    if (archiveMode === "sqlite" && !hasSqlitePrimary) throw invalidBackupArchive("SQLite database payload is missing from backup");
    if (archiveMode === "json" && hasSqlitePrimary) throw invalidBackupArchive("JSON backup cannot contain a SQLite database payload");
    return archiveMode;
  }

  archiveMode = hasSqlitePrimary ? "sqlite" : "json";
  if (archiveMode !== activeMode) {
    if (archiveMode === "sqlite") throw invalidBackupArchive("Legacy JSON runtime cannot restore a SQLite database payload");
    throw invalidBackupArchive("Legacy SQLite backup is missing its database payload");
  }
  return archiveMode;
}

async function validateBackupArchive(backup, archivePath, { availableBytes = Infinity } = {}) {
  if (backup.checksum) {
    const checksum = await backupService.calculateFileHash(archivePath);
    if (checksum !== backup.checksum) {
      throw invalidBackupArchive("Checksum do backup nao confere");
    }
  }

  const { zip, manifest } = await readManifest(archivePath);
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) throw invalidBackupArchive("Manifest invalido");
  const destinations = new Set();
  let hasSqlitePrimary = false;
  let hasStrictAuditSidecar = false;
  for (const entry of zip.files) {
    if (isZipSymlink(entry)) throw invalidBackupArchive(`Symlink bloqueado no backup: ${entry.path}`);
    const safePath = assertSafeZipPath(entry.path);
    const destinationKey = safePath.replace(/\/+$/, "").toLowerCase();
    if (destinations.has(destinationKey)) throw invalidBackupArchive(`Entrada duplicada no backup: ${entry.path}`);
    destinations.add(destinationKey);
    const foldedPath = safePath.toLowerCase();
    if (foldedPath.startsWith("data/rootark.sqlite")) {
      if (safePath === strictAudit.ARCHIVE_ENTRY) {
        if (entry.type === "Directory") throw invalidBackupArchive("Strict audit snapshot must be a regular file");
        hasStrictAuditSidecar = true;
      } else if (safePath === "data/rootark.sqlite.audit-private/" && entry.type === "Directory") {
        // The only permitted directory under the protected SQLite namespace.
      } else if (safePath !== "data/rootark.sqlite") {
        throw invalidBackupArchive(`Non-canonical SQLite database or sidecar entry: ${entry.path}`);
      } else {
        if (entry.type === "Directory") throw invalidBackupArchive("SQLite database payload must be a regular file");
        hasSqlitePrimary = true;
      }
    }
  }
  const manifestBackupId = String(manifest.backup_id || "");
  const selectedBackupId = String(backup?.id || "");
  if (!manifestBackupId) throw invalidBackupArchive("Manifest invalido");
  if (!selectedBackupId || manifestBackupId.toLowerCase() !== selectedBackupId.toLowerCase()) {
    throw invalidBackupArchive("Manifest do backup nao corresponde ao backup selecionado");
  }
  const persistenceMode = validatePersistenceMode(manifest, hasSqlitePrimary);
  if (hasStrictAuditSidecar) {
    if (persistenceMode !== "sqlite" || !/^[a-f0-9]{64}$/.test(manifest.strict_audit_sha256 || "")) {
      throw invalidBackupArchive("Strict audit backup manifest is incomplete");
    }
  } else if (manifest.strict_audit_sidecar === true || Object.hasOwn(manifest, "strict_audit_sha256")) {
    throw invalidBackupArchive("Strict audit backup is missing its mandatory sidecar");
  }
  const archivePayloads = await validateIncludedFiles(zip, manifest, availableBytes);
  await attestCiphertextOnlyArchive(zip);
  return { zip, manifest, persistenceMode, archivePayloads };
}

async function extractArchive(zip, targetDir) {
  const paths = restoreExtractionPaths(path.basename(path.resolve(targetDir)), { createRoot: true });
  const { restoreDir: target, stageStat: targetStat } = paths;
  if (path.resolve(targetDir) !== target) throw new Error("Restore staging directory escaped its root");
  if (targetStat) fs.rmSync(target, { recursive: true, force: false });
  restorePreimage.ensureSafeDirectory(RESTORE_TMP_DIR);
  fs.mkdirSync(target, { mode: 0o700 });

  for (const entry of zip.files) {
    const safePath = assertSafeZipPath(entry.path);
    if (safePath === "backup-manifest.json") continue;
    if (entry.type === "Directory") continue;
    if (isZipSymlink(entry)) throw new Error(`Symlink bloqueado no backup: ${entry.path}`);

    const destination = path.resolve(target, safePath);
    const relative = path.relative(target, destination);
    if (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
      throw new Error(`Path traversal bloqueado: ${entry.path}`);
    }
    restorePreimage.ensureSafeDirectory(path.dirname(destination), { create: true });
    const expectedSize = zipEntryUncompressedSize(entry);
    let bytesWritten = 0;
    const sizeGuard = new Transform({
      transform(chunk, _encoding, callback) {
        if (chunk.length > expectedSize - bytesWritten) {
          callback(new Error("ZIP payload inflated size exceeds its declared size"));
          return;
        }
        bytesWritten += chunk.length;
        callback(null, chunk);
      },
    });
    try {
      await pipeline(entry.stream(), sizeGuard, fs.createWriteStream(destination, { flags: "wx", mode: 0o600 }));
      if (bytesWritten !== expectedSize) throw new Error("ZIP payload inflated size does not match its declared size");
    } catch (error) {
      try { fs.rmSync(destination, { force: true }); } catch {}
      throw error;
    }
  }
}

function isPathWithin(basePath, targetPath) {
  const base = path.resolve(basePath);
  const target = path.resolve(targetPath);
  const comparableBase = process.platform === "win32" ? base.toLowerCase() : base;
  const comparableTarget = process.platform === "win32" ? target.toLowerCase() : target;
  const relative = path.relative(comparableBase, comparableTarget);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

function canonicalPathWithMissingSuffix(value) {
  let current = path.resolve(value);
  const missing = [];
  while (true) {
    try {
      const realpath = fs.realpathSync.native || fs.realpathSync;
      return path.resolve(realpath(current), ...missing);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }

    try {
      fs.lstatSync(current);
      throw new Error("Cannot safely resolve quarantine path");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }

    const parent = path.dirname(current);
    if (parent === current) throw new Error("Cannot safely resolve quarantine path");
    missing.unshift(path.basename(current));
    current = parent;
  }
}

function pathVariants(value) {
  const resolved = path.resolve(value);
  const variants = new Map();
  const add = (candidate) => {
    const normalized = path.resolve(candidate);
    const key = process.platform === "win32" ? normalized.toLowerCase() : normalized;
    if (!variants.has(key)) variants.set(key, normalized);
  };
  add(resolved);
  try { add(fs.realpathSync.native ? fs.realpathSync.native(resolved) : fs.realpathSync(resolved)); } catch {}
  try { add(canonicalPathWithMissingSuffix(resolved)); } catch {}
  return [...variants.values()];
}

function isPathWithinAliases(basePath, targetPath) {
  return pathVariants(basePath).some((base) => pathVariants(targetPath).some((target) => isPathWithin(base, target)));
}

function nestedPathDepth(basePath, targetPath) {
  let depth = 0;
  for (const base of pathVariants(basePath)) {
    for (const target of pathVariants(targetPath)) {
      if (!isPathWithin(base, target) || isPathWithin(target, base)) continue;
      depth = Math.max(depth, path.relative(base, target).split(path.sep).filter(Boolean).length);
    }
  }
  return depth;
}

function assertSafeQuarantineRestoreLocation() {
  const uploads = resolveRuntimePath("uploads");
  const quarantine = getUploadQuarantineDir();
  if (quarantineDirContainsUploads(uploads, quarantine)) {
    throw new Error("Restore is not supported when the quarantine directory equals or contains uploads");
  }
  if (nestedPathDepth(uploads, quarantine) > 1) {
    throw new Error("Restore is not supported when the quarantine directory is nested below an uploads subdirectory; configure it outside uploads or as a direct child of uploads");
  }
}

function samePathComponent(left, right) {
  return process.platform === "win32" ? left.toLowerCase() === right.toLowerCase() : left === right;
}

function hasSymlinkInPath(pathname) {
  const absolute = path.resolve(pathname);
  const root = path.parse(absolute).root;
  let current = root;
  for (const component of absolute.slice(root.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, component);
    let stat;
    try { stat = fs.lstatSync(current); } catch (error) {
      if (error.code === "ENOENT") return false;
      throw error;
    }
    if (stat.isSymbolicLink()) return true;
  }
  return false;
}

function clearDirectoryPreservingQuarantine(destination, quarantinePath) {
  let rootStat;
  try { rootStat = fs.lstatSync(destination); } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) return;

  const resolveProtectedChild = () => {
    const matches = [];
    for (const destinationReal of pathVariants(destination)) {
      for (const quarantineReal of pathVariants(quarantinePath)) {
        if (!isPathWithin(destinationReal, quarantineReal) || isPathWithin(quarantineReal, destinationReal)) continue;
        const remaining = path.relative(destinationReal, quarantineReal).split(path.sep).filter(Boolean);
        if (remaining.length !== 1) {
          throw new Error("Restore is not supported when the quarantine directory is nested below an uploads subdirectory; configure it outside uploads or as a direct child of uploads");
        }
        matches.push({ destinationReal, component: remaining[0] });
      }
    }
    if (!matches.length) {
      throw new Error("Restore is not supported when the quarantine directory resolves outside uploads during restore");
    }
    const first = matches[0];
    if (matches.some((match) => !samePathComponent(match.component, first.component))) {
      throw new Error("Restore is not supported when the quarantine directory changes during restore");
    }
    return first;
  };
  const initial = resolveProtectedChild();
  const confirmProtectedChild = () => {
    const current = resolveProtectedChild();
    const sameDestination = isPathWithin(initial.destinationReal, current.destinationReal)
      && isPathWithin(current.destinationReal, initial.destinationReal);
    if (!sameDestination || !samePathComponent(current.component, initial.component)) {
      throw new Error("Restore is not supported when the quarantine directory changes during restore");
    }
  };

  const entries = fs.readdirSync(initial.destinationReal, { withFileTypes: true });
  confirmProtectedChild();
  for (const entry of entries) {
    confirmProtectedChild();
    if (samePathComponent(entry.name, initial.component)) continue;
    fs.rmSync(path.join(initial.destinationReal, entry.name), { recursive: true, force: true });
    confirmProtectedChild();
  }
}

function copyDirectoryContents(source, destination, protectedPath = null, onFile = null) {
  if (!fs.existsSync(source)) return;
  fs.mkdirSync(destination, { recursive: true });
  for (const entry of fs.readdirSync(source, { withFileTypes: true })) {
    const sourcePath = path.join(source, entry.name);
    const destinationPath = path.join(destination, entry.name);
    if (protectedPath && isPathWithinAliases(protectedPath, destinationPath)) continue;
    if (protectedPath && isPathWithinAliases(destinationPath, protectedPath)) {
      if (entry.isDirectory() && !hasSymlinkInPath(destinationPath)) {
        fs.mkdirSync(destinationPath, { recursive: true });
        copyDirectoryContents(sourcePath, destinationPath, protectedPath, onFile);
      }
      continue;
    }
    if (entry.isDirectory()) {
      fs.rmSync(destinationPath, { recursive: true, force: true });
      copyDirectoryContents(sourcePath, destinationPath, protectedPath, onFile);
    } else if (entry.isFile()) {
      fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
      onFile?.(sourcePath, destinationPath, "before-copy");
      fs.copyFileSync(sourcePath, destinationPath);
      onFile?.(sourcePath, destinationPath, "copied");
    }
  }
}

function restoreDataFiles(extractedRoot, obsoleteJsonPreimages, onFile = null) {
  const extractedData = path.join(extractedRoot, "data");
  if (!fs.existsSync(extractedData) && !obsoleteJsonPreimages.length) return;
  closeDb();
  fs.mkdirSync(resolveRuntimePath("data"), { recursive: true });
  for (const name of fs.existsSync(extractedData) ? fs.readdirSync(extractedData) : []) {
    const foldedName = name.toLowerCase();
    if (foldedName === "backups" || foldedName === "quarantine.json" || foldedName === ".rootark-quarantine-restore-journal.json" || foldedName.startsWith(".rootark-quarantine-restore-metadata-") || foldedName.startsWith(".rootark-restore-coordinator.json") || foldedName === BACKUP_METADATA_LOCK_NAME || foldedName.startsWith(BACKUP_METADATA_LOCK_CLAIM_PREFIX) || foldedName.startsWith(BACKUP_METADATA_COORDINATION_DB_PREFIX) || foldedName.startsWith(JSON_AUDIT_COORDINATION_DB_PREFIX) || foldedName === path.basename(restoreProviderOrphans.POLICY_PATH) || foldedName === path.basename(restoreProviderOrphans.STATE_PATH) || foldedName === "server-master.key" || foldedName === "session-cutoff.json" || foldedName.endsWith(".key") || foldedName.startsWith("rootark.sqlite")) continue;
    const sourcePath = path.join(extractedData, name);
    const destinationPath = resolveRuntimePath("data", name);
    if (fs.statSync(sourcePath).isFile()) {
      onFile?.(sourcePath, destinationPath, "before-copy");
      fs.copyFileSync(sourcePath, destinationPath);
      onFile?.(sourcePath, destinationPath, "copied");
    }
  }
  verifyObsoleteJsonState(extractedRoot, obsoleteJsonPreimages);
  for (const entry of obsoleteJsonPreimages) {
    verifyStagedObsoleteJson(entry);
    const { name } = entry;
    const destinationPath = resolveRuntimePath("data", name);
    fs.rmSync(destinationPath);
    fsyncDirectory(path.dirname(destinationPath));
    onFile?.(null, destinationPath, "obsolete-removed");
  }
}

function restoreUploads(extractedRoot, onFile = null) {
  const extractedUploads = path.join(extractedRoot, "uploads");
  if (!fs.existsSync(extractedUploads)) return;

  const destinationUploads = resolveRuntimePath("uploads");
  const quarantineDir = path.resolve(getUploadQuarantineDir());
  const uploadsContainQuarantine = isPathWithinAliases(destinationUploads, quarantineDir);
  const quarantineContainsUploads = isPathWithinAliases(quarantineDir, destinationUploads);
  if (uploadsContainQuarantine && !quarantineContainsUploads) {
    clearDirectoryPreservingQuarantine(destinationUploads, quarantineDir);
    onFile?.(null, destinationUploads, "cleared");
    const uploadsStat = (() => { try { return fs.lstatSync(destinationUploads); } catch { return null; } })();
    if (uploadsStat?.isSymbolicLink()) return;
    copyDirectoryContents(extractedUploads, destinationUploads, quarantineDir, onFile);
    return;
  }
  if (quarantineContainsUploads) return;

  fs.rmSync(destinationUploads, { recursive: true, force: true });
  onFile?.(null, destinationUploads, "cleared");
  copyDirectoryContents(extractedUploads, destinationUploads, null, onFile);
}

function restoreFailureHook(options = {}) {
  let stepNumber = 0;
  return (step, details = {}) => {
    if (typeof options.failureInjector !== "function") return;
    stepNumber += 1;
    options.failureInjector(step, { ...details, stepNumber });
  };
}

function validateQuarantineArchive(extractedRoot, manifest) {
  try {
    if (manifest?.quarantine_format_version !== undefined && manifest.quarantine_format_version !== 1) {
      throw invalidBackupArchive("Quarantine archive format is not supported");
    }
    const hasQuarantineFormat = manifest?.quarantine_format_version === 1;
    const metadataPath = path.join(extractedRoot, "data", "quarantine.json");
    const metadata = readQuarantineMetadata(metadataPath);
    if (!metadata) {
      if (hasQuarantineFormat) throw invalidBackupArchive("Quarantine metadata is missing");
      return false;
    }
    const payloadRoot = path.join(extractedRoot, "data", "quarantine");
    if (!hasQuarantineFormat && metadata.items.length > 0 && !pathExists(payloadRoot)) {
      throw invalidBackupArchive("Quarantine archive payloads are missing");
    }
    validateQuarantinePayloads(metadata.items, payloadRoot);
    return true;
  } catch (error) {
    if (error?.code === "BACKUP_ARCHIVE_INVALID" || isBackupArchiveStorageFailure(error)) throw error;
    if (error?.code === "QUARANTINE_METADATA_INVALID" || !error?.code) {
      throw invalidBackupArchive("Quarantine archive validation failed");
    }
    throw error;
  }
}

function pathExists(pathname) {
  try { fs.lstatSync(pathname); return true; }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
}

function sameRuntimeRoot(left, right) {
  const a = path.normalize(String(left || ""));
  const b = path.normalize(String(right || ""));
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function validateQuarantineDestination(destination) {
  const resolved = path.resolve(destination);
  const root = path.parse(resolved).root;
  if (resolved === root) throw new Error("Quarantine directory cannot be a filesystem root");
  if (pathExists(resolved)) {
    if (!fs.statSync(resolved).isDirectory()) throw new Error("Quarantine destination is not a directory");
    const actual = fs.realpathSync(resolved);
    if (actual === path.parse(actual).root) throw new Error("Quarantine directory cannot be a filesystem root");
  }
  return resolved;
}

function prepareQuarantineRestore(extractedRoot) {
  const metadataPath = path.join(extractedRoot, "data", "quarantine.json");
  const metadata = readQuarantineMetadata(metadataPath);
  if (!metadata) return null;

  const destination = validateQuarantineDestination(getUploadQuarantineDir());
  const metadataDestination = resolveRuntimePath("data", "quarantine.json");
  const dataStat = fs.lstatSync(path.dirname(metadataDestination));
  if (!dataStat.isDirectory() || dataStat.isSymbolicLink()) throw new Error("Quarantine metadata directory is unsafe");
  const archivedPayloads = validateQuarantinePayloads(metadata.items, path.join(extractedRoot, "data", "quarantine"));
  const currentMetadata = readQuarantineMetadata(metadataDestination);
  const currentPayloads = currentMetadata ? validateQuarantinePayloads(currentMetadata.items, destination) : [];
  const preservedSensitiveItems = (currentMetadata?.items || []).filter((item) => isSensitiveQuarantineItem(item));
  const preservedNames = new Set(preservedSensitiveItems.map((item) => item.storedQuarantineFilename.toLowerCase()));
  const preservedIds = new Set(preservedSensitiveItems.map((item) => item.id).filter(Boolean));
  const archivedItems = metadata.items.filter((item) => !isSensitiveQuarantineItem(item)
    && !preservedNames.has(item.storedQuarantineFilename.toLowerCase())
    && !(item.id && preservedIds.has(item.id)));
  const archivedNames = new Set(archivedItems.map((item) => item.storedQuarantineFilename.toLowerCase()));
  const extractedPayloads = archivedPayloads.filter((payload) => archivedNames.has(payload.filename.toLowerCase()));
  const restoredPayloads = [
    ...extractedPayloads,
    ...currentPayloads.filter((payload) => preservedNames.has(payload.filename.toLowerCase())),
  ];
  const currentFilenames = new Set(currentPayloads.map((payload) => payload.filename.toLowerCase()));
  for (const payload of restoredPayloads) {
    let targetExists = false;
    try { fs.lstatSync(path.join(destination, payload.filename)); targetExists = true; }
    catch (error) { if (error.code !== "ENOENT") throw error; }
    if (targetExists && !currentFilenames.has(payload.filename.toLowerCase())) {
      throw new Error("Quarantine payload destination already exists");
    }
  }

  return {
    destination,
    extractedPayloads,
    restoredPayloads,
    metadataContents: Buffer.from(JSON.stringify({ ...metadata, items: [...archivedItems, ...preservedSensitiveItems] })),
    metadataDestination,
    oldMetadataExists: Boolean(currentMetadata),
    currentPayloads,
  };
}

function quarantineJournalPath() {
  return resolveRuntimePath("data", ".rootark-quarantine-restore-journal.json");
}

function quarantineMetadataStagePath(transactionId, kind) {
  if (!/^[a-f0-9-]{36}$/i.test(transactionId || "") || !["old", "new"].includes(kind)) {
    throw new Error("Quarantine metadata staging path is invalid");
  }
  return resolveRuntimePath("data", `.rootark-quarantine-restore-metadata-${transactionId}-${kind}.tmp`);
}

function hasPendingQuarantineRestore() {
  return pathExists(quarantineJournalPath());
}

function quarantineStagePath(destination, transactionId) {
  const root = path.resolve(destination);
  const stage = path.resolve(root, `.rootark-quarantine-restore-${transactionId}`);
  if (!stage.startsWith(`${root}${path.sep}`)) throw new Error("Quarantine restore staging escaped its boundary");
  return stage;
}

function validQuarantineRestoreJournal(value, { caseInsensitive = process.platform === "win32" } = {}) {
  if (!value || value.version !== 1 || !/^[a-f0-9-]{36}$/i.test(value.transactionId || "")) return false;
  if (typeof value.destination !== "string" || !sameRuntimeRoot(value.destination, getUploadQuarantineDir())) return false;
  if (typeof value.oldMetadataExists !== "boolean" || !/^[a-f0-9]{64}$/.test(value.metadataHash || "")) return false;
  if (!Array.isArray(value.oldPayloads) || !Array.isArray(value.newPayloads)) return false;
  if (value.oldPayloadHashes !== undefined && (!Array.isArray(value.oldPayloadHashes)
    || value.oldPayloadHashes.length !== value.oldPayloads.length
    || value.oldPayloadHashes.some((hash) => !/^[a-f0-9]{64}$/.test(hash || "")))) return false;
  const oldNames = new Set();
  for (const filename of value.oldPayloads) {
    const key = quarantinePayloadFilenameKey(filename, caseInsensitive);
    if (!isSafeQuarantineFilename(filename) || oldNames.has(key)) return false;
    oldNames.add(key);
  }
  const newNames = new Set();
  for (const payload of value.newPayloads) {
    if (!payload || !isSafeQuarantineFilename(payload.filename) || !/^[a-f0-9]{64}$/.test(payload.sha256 || "")) return false;
    const key = quarantinePayloadFilenameKey(payload.filename, caseInsensitive);
    if (newNames.has(key)) return false;
    newNames.add(key);
  }
  return true;
}

function isSafeQuarantineFilename(filename) {
  return typeof filename === "string" && Boolean(filename) && filename !== "." && filename !== ".."
    && path.basename(filename) === filename && !/[\\/<>:"|?*\u0000-\u001f]/.test(filename) && !/[. ]$/.test(filename)
    && !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(filename);
}

function writeQuarantineJournal(journalPath, journal) {
  const temporary = `${journalPath}.${journal.transactionId}.tmp`;
  try {
    fs.writeFileSync(temporary, `${JSON.stringify(journal)}\n`, { encoding: "utf8", flag: "wx" });
    fsyncFile(temporary);
    renameSyncWithWindowsEpermRetry(temporary, journalPath);
    fsyncDirectory(path.dirname(journalPath));
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    throw error;
  }
}

function readQuarantineJournal(journalPath, options = {}) {
  let journal;
  let contents;
  try { contents = readQuarantineRegularFile(journalPath, "utf8"); }
  catch (error) {
    if (error.code === "ENOENT") return null;
    throw new Error("Quarantine restore journal is invalid");
  }
  try { journal = JSON.parse(contents); }
  catch { throw new Error("Quarantine restore journal is invalid"); }
  if (!validQuarantineRestoreJournal(journal, options)) throw new Error("Quarantine restore journal is invalid");
  return journal;
}

function quarantineJournalStage(journal) {
  const destination = validateQuarantineDestination(journal.destination);
  const stage = quarantineStagePath(destination, journal.transactionId);
  const stat = fs.lstatSync(stage);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error("Quarantine restore staging is invalid");
  return stage;
}

function expectedFileHash(pathname, expectedHash) {
  if (!pathExists(pathname)) return false;
  const stat = fs.lstatSync(pathname);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error("Quarantine restore found an unexpected file");
  return fileSha256(pathname) === expectedHash;
}

function assertQuarantineRestoreStagedFile(pathname) {
  let descriptor;
  try {
    descriptor = fs.openSync(pathname, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    const descriptorStat = fs.fstatSync(descriptor, { bigint: true });
    const pathStat = fs.lstatSync(pathname, { bigint: true });
    if (!descriptorStat.isFile() || !pathStat.isFile() || pathStat.isSymbolicLink()
      || descriptorStat.dev !== pathStat.dev || descriptorStat.ino !== pathStat.ino) {
      throw new Error("Quarantine staged payload is not a regular file");
    }
  } catch (error) {
    if (error.message === "Quarantine staged payload is not a regular file") throw error;
    throw new Error("Quarantine staged payload is not a regular file");
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

function quarantinePayloadFilenameKey(filename, caseInsensitive = process.platform === "win32") {
  return caseInsensitive ? filename.toLowerCase() : filename;
}

function buildQuarantinePreimagePayloadHashes(entries, { caseInsensitive = process.platform === "win32" } = {}) {
  const hashes = new Map();
  for (const entry of entries) {
    if (entry.type !== "file" || entry.path.includes("/") || !isSafeQuarantineFilename(entry.path)
      || !/^[a-f0-9]{64}$/.test(entry.sha256 || "")) continue;
    const key = quarantinePayloadFilenameKey(entry.path, caseInsensitive);
    if (hashes.has(key)) throw new Error("Quarantine pre-image contains ambiguous payload filenames");
    hashes.set(key, entry.sha256);
  }
  return hashes;
}

function rollbackQuarantineRestore(journal, stage, priorPayloadHashes = null) {
  const destination = journal.destination;
  for (let index = 0; index < journal.newPayloads.length; index += 1) {
    const payload = journal.newPayloads[index];
    const stagedNew = path.join(stage, `new-${index}`);
    if (pathExists(stagedNew)) continue;
    const target = path.join(destination, payload.filename);
    if (pathExists(target)) {
      const payloadKey = quarantinePayloadFilenameKey(payload.filename);
      const oldPayloadIndex = journal.oldPayloads.findIndex((filename) => quarantinePayloadFilenameKey(filename) === payloadKey);
      const expectedOldHash = oldPayloadIndex >= 0 ? priorQuarantinePayloadHash(journal, oldPayloadIndex, priorPayloadHashes) : null;
      if (expectedOldHash && expectedFileHash(target, expectedOldHash)) continue;
      if (!expectedFileHash(target, payload.sha256)) throw new Error("Quarantine rollback found a changed destination payload");
      fs.rmSync(target, { force: false });
    }
  }
  for (let index = journal.oldPayloads.length - 1; index >= 0; index -= 1) {
    const filename = journal.oldPayloads[index];
    const stagedOld = path.join(stage, `old-${index}`);
    const target = path.join(destination, filename);
    const expectedOldHash = priorQuarantinePayloadHash(journal, index, priorPayloadHashes);
    if (!pathExists(stagedOld)) {
      if (!expectedOldHash) throw new Error("Quarantine rollback could not verify prior payload");
      if (!expectedFileHash(target, expectedOldHash)) throw new Error("Quarantine rollback could not find prior payload");
      continue;
    }
    assertQuarantineRestoreStagedFile(stagedOld);
    if (expectedOldHash && !expectedFileHash(stagedOld, expectedOldHash)) throw new Error("Quarantine rollback found a changed staged payload");
    if (pathExists(target)) {
      const filenameKey = quarantinePayloadFilenameKey(filename);
      const newPayload = journal.newPayloads.find((payload) => quarantinePayloadFilenameKey(payload.filename) === filenameKey);
      if (!newPayload || !expectedFileHash(target, newPayload.sha256)) throw new Error("Quarantine rollback found a changed destination payload");
      fs.rmSync(target, { force: false });
    }
    fs.renameSync(stagedOld, target);
  }

  const metadataDestination = resolveRuntimePath("data", "quarantine.json");
  const stagedOldMetadata = quarantineMetadataStagePath(journal.transactionId, "old");
  const stagedNewMetadata = quarantineMetadataStagePath(journal.transactionId, "new");
  if (pathExists(stagedOldMetadata)) {
    if (pathExists(metadataDestination)) {
      if (!expectedFileHash(metadataDestination, journal.metadataHash)) throw new Error("Quarantine rollback found changed metadata");
      fs.rmSync(metadataDestination, { force: false });
    }
    fs.renameSync(stagedOldMetadata, metadataDestination);
  } else if (!journal.oldMetadataExists && pathExists(metadataDestination)) {
    if (!expectedFileHash(metadataDestination, journal.metadataHash)) throw new Error("Quarantine rollback found changed metadata");
    fs.rmSync(metadataDestination, { force: false });
  } else if (journal.oldMetadataExists && !pathExists(metadataDestination)) {
    throw new Error("Quarantine rollback could not find prior metadata");
  }
  if (pathExists(stagedNewMetadata)) fs.rmSync(stagedNewMetadata, { force: false });
  fsyncDirectory(destination);
  fsyncDirectory(path.dirname(metadataDestination));
}

function priorQuarantinePayloadHash(journal, index, priorPayloadHashes) {
  const recordedHash = journal.oldPayloadHashes?.[index];
  if (recordedHash) return recordedHash;
  const filename = journal.oldPayloads[index];
  const fallbackHash = priorPayloadHashes?.get(quarantinePayloadFilenameKey(filename));
  return /^[a-f0-9]{64}$/.test(fallbackHash || "") ? fallbackHash : null;
}

function cleanupOrphanQuarantineStages(destination) {
  if (!pathExists(destination)) return;
  for (const entry of fs.readdirSync(destination, { withFileTypes: true })) {
    if (!/^\.rootark-quarantine-restore-[a-f0-9-]{36}$/i.test(entry.name) || !entry.isDirectory() || entry.isSymbolicLink()) continue;
    fs.rmSync(path.join(destination, entry.name), { recursive: true, force: true });
  }
}

function cleanupQuarantineMetadataStages(transactionId) {
  fs.rmSync(quarantineMetadataStagePath(transactionId, "old"), { force: true });
  fs.rmSync(quarantineMetadataStagePath(transactionId, "new"), { force: true });
  fsyncDirectory(path.dirname(quarantineJournalPath()));
}

function cleanupOrphanQuarantineMetadataStages(dataDirectory) {
  if (!pathExists(dataDirectory)) return;
  for (const name of fs.readdirSync(dataDirectory)) {
    if (!/^\.rootark-quarantine-restore-metadata-[a-f0-9-]{36}-(?:old|new)\.tmp$/i.test(name)) continue;
    const stagedPath = path.join(dataDirectory, name);
    const stat = fs.lstatSync(stagedPath);
    if (stat.isFile() && !stat.isSymbolicLink()) fs.rmSync(stagedPath, { force: false });
  }
  fsyncDirectory(dataDirectory);
}

function recoverQuarantineRestore(options = {}) {
  if (!fs.existsSync(backupService.BACKUPS_DIR)) {
    if (hasPendingQuarantineRestore()) throw new Error("Quarantine recovery cannot acquire its backup lock");
    return false;
  }
  const release = options.lockHeld ? null : backupService.acquireLock("restore");
  try {
    const destination = validateQuarantineDestination(getUploadQuarantineDir());
    const journalPath = quarantineJournalPath();
    const journal = readQuarantineJournal(journalPath, options);
    if (!journal) {
      cleanupOrphanQuarantineStages(destination);
      cleanupOrphanQuarantineMetadataStages(path.dirname(journalPath));
      return false;
    }
    const stage = quarantineJournalStage(journal);
    const commitMarker = path.join(stage, "committed");
    if (pathExists(commitMarker)) {
      const marker = fs.readFileSync(commitMarker, "utf8");
      if (marker !== journal.transactionId) throw new Error("Quarantine restore commit marker is invalid");
      cleanupQuarantineMetadataStages(journal.transactionId);
      fs.rmSync(journalPath, { force: false });
      fsyncDirectory(path.dirname(journalPath));
      fs.rmSync(stage, { recursive: true, force: true });
      return true;
    }
    rollbackQuarantineRestore(journal, stage, options.priorPayloadHashes);
    cleanupQuarantineMetadataStages(journal.transactionId);
    fs.rmSync(journalPath, { force: false });
    fsyncDirectory(path.dirname(journalPath));
    fs.rmSync(stage, { recursive: true, force: true });
    return true;
  } finally { release?.(); }
}

function restoreQuarantine(plan, onProgress = null) {
  if (!plan) return;
  const destination = validateQuarantineDestination(plan.destination);
  fs.mkdirSync(destination, { recursive: true });
  validateQuarantineDestination(destination);
  const transactionId = crypto.randomUUID();
  const stagingDirectory = quarantineStagePath(destination, transactionId);
  const journalPath = quarantineJournalPath();
  const stagedOldMetadata = quarantineMetadataStagePath(transactionId, "old");
  const stagedNewMetadata = quarantineMetadataStagePath(transactionId, "new");
  const journal = {
    version: 1,
    transactionId,
    destination,
    oldMetadataExists: plan.oldMetadataExists,
    metadataHash: crypto.createHash("sha256").update(plan.metadataContents).digest("hex"),
    oldPayloads: plan.currentPayloads.map((payload) => payload.filename),
    oldPayloadHashes: plan.currentPayloads.map((payload) => fileSha256(payload.absolutePath)),
    newPayloads: plan.restoredPayloads.map((payload) => ({ filename: payload.filename, sha256: fileSha256(payload.absolutePath) })),
  };
  let journalWritten = false;
  try {
    if (pathExists(journalPath)) throw new Error("A quarantine restore recovery is pending");
    fs.mkdirSync(stagingDirectory);
    plan.restoredPayloads.forEach((payload, index) => {
      const stagedPath = path.join(stagingDirectory, `new-${index}`);
      fs.copyFileSync(payload.absolutePath, stagedPath, fs.constants.COPYFILE_EXCL);
      fsyncFile(stagedPath);
    });
    fsyncDirectory(stagingDirectory);
    fsyncDirectory(destination);
    writeQuarantineJournal(journalPath, journal);
    journalWritten = true;
    onProgress?.("restore.quarantine.journal.persisted", { transactionId });

    fs.writeFileSync(stagedNewMetadata, plan.metadataContents, { flag: "wx" });
    fsyncFile(stagedNewMetadata);
    fsyncDirectory(path.dirname(plan.metadataDestination));
    plan.currentPayloads.forEach((payload, index) => {
      const stagedOldPath = path.join(stagingDirectory, `old-${index}`);
      fsyncFile(payload.absolutePath);
      fs.renameSync(payload.absolutePath, stagedOldPath);
      if (!expectedFileHash(stagedOldPath, journal.oldPayloadHashes[index])) throw new Error("Quarantine payload changed during restore");
      onProgress?.("restore.quarantine.old-payload.moved", { filename: payload.filename, index });
    });
    fsyncDirectory(destination);
    fsyncDirectory(stagingDirectory);
    for (let index = 0; index < plan.restoredPayloads.length; index += 1) {
      const payload = plan.restoredPayloads[index];
      const targetPath = path.join(destination, payload.filename);
      fs.renameSync(path.join(stagingDirectory, `new-${index}`), targetPath);
      onProgress?.("restore.quarantine.new-payload.installed", { filename: payload.filename, index });
    }
    fsyncDirectory(destination);
    fsyncDirectory(stagingDirectory);
    if (plan.oldMetadataExists) {
      fsyncFile(plan.metadataDestination);
      fs.renameSync(plan.metadataDestination, stagedOldMetadata);
      fsyncDirectory(path.dirname(plan.metadataDestination));
      onProgress?.("restore.quarantine.old-metadata.moved", { transactionId });
    }
    fs.renameSync(stagedNewMetadata, plan.metadataDestination);
    fsyncDirectory(path.dirname(plan.metadataDestination));
    onProgress?.("restore.quarantine.metadata.installed", { transactionId });
    const markerTemporary = path.join(stagingDirectory, "committed.tmp");
    fs.writeFileSync(markerTemporary, transactionId, { flag: "wx" });
    fsyncFile(markerTemporary);
    fs.renameSync(markerTemporary, path.join(stagingDirectory, "committed"));
    fsyncDirectory(stagingDirectory);
    onProgress?.("restore.quarantine.committed-marker.persisted", { transactionId });
  } catch (error) {
    let publishedJournal = false;
    if (!journalWritten && pathExists(journalPath)) {
      try { publishedJournal = readQuarantineJournal(journalPath)?.transactionId === transactionId; }
      catch { publishedJournal = true; }
    }
    if (journalWritten) {
      try {
        const activeJournal = readQuarantineJournal(journalPath);
        if (activeJournal) {
          const stage = quarantineJournalStage(activeJournal);
          if (pathExists(path.join(stage, "committed"))) {
            const marker = fs.readFileSync(path.join(stage, "committed"), "utf8");
            if (marker !== activeJournal.transactionId) throw new Error("Quarantine restore commit marker is invalid");
            fs.rmSync(path.join(stage, "committed"), { force: false });
            fsyncDirectory(stage);
          }
          rollbackQuarantineRestore(activeJournal, stage);
          cleanupQuarantineMetadataStages(activeJournal.transactionId);
        }
        fs.rmSync(journalPath, { force: true });
        fsyncDirectory(path.dirname(journalPath));
        fs.rmSync(stagingDirectory, { recursive: true, force: true });
      } catch (recoveryError) {
        error.recoveryError = recoveryError;
      }
    } else if (!publishedJournal) {
      fs.rmSync(stagingDirectory, { recursive: true, force: true });
    }
    throw error;
  }
  try {
    cleanupQuarantineMetadataStages(transactionId);
    fs.rmSync(journalPath, { force: false });
    fsyncDirectory(path.dirname(journalPath));
    fs.rmSync(stagingDirectory, { recursive: true, force: true });
  } catch {
    console.error("[restore] QUARANTINE_RESTORE_CLEANUP_FAILED");
  }
}

function validateDatabase(pathname) {
  const database = new Database(pathname, { readonly: true, fileMustExist: true });
  try {
    if (database.pragma("integrity_check", { simple: true }) !== "ok") throw new Error("Integridade SQLite invalida");
    if (database.pragma("foreign_key_check", { simple: true }) !== undefined) throw new Error("Chaves estrangeiras SQLite invalidas");
  } finally {
    database.close();
  }
}

function validateStrictAuditRestoreArchive(extractedRoot, manifest) {
  if (!isDbEnabled()) return { source: null, strict: false, liveStrict: false };
  const primary = path.join(extractedRoot, "data", "rootark.sqlite");
  const archiveStrict = validateExtractedArchiveData(
    () => strictAudit.inspectPrimary(primary), "Strict audit primary is invalid"
  );
  const currentPrimary = getDatabasePath();
  const liveStrict = fs.existsSync(currentPrimary) && strictAudit.inspectPrimary(currentPrimary);
  if (liveStrict && !archiveStrict) {
    throw invalidBackupArchive("Restore would roll back the enrolled strict audit authority");
  }
  const source = path.join(extractedRoot, ...strictAudit.ARCHIVE_ENTRY.split("/"));
  const included = fs.existsSync(source);
  if (archiveStrict && !included) throw invalidBackupArchive("Strict audit archive requires its durable journal");
  if (manifest.strict_audit_sidecar === true && !archiveStrict) throw invalidBackupArchive("Strict audit archive marker mismatch");
  if (included) {
    if (!/^[a-f0-9]{64}$/.test(manifest.strict_audit_sha256 || "")
      || strictAudit.sha256(source) !== manifest.strict_audit_sha256) throw invalidBackupArchive("Strict audit archive digest mismatch");
    validateExtractedArchiveData(
      () => strictAudit.verifyAuditDatabase(source), "Strict audit sidecar is invalid"
    );
  }
  const restoredPrimary = new Database(primary, { readonly: true, fileMustExist: true });
  let restoredSidecar;
  try {
    if (included) restoredSidecar = new Database(source, { readonly: true, fileMustExist: true });
    const sidecarEvents = (table) => restoredSidecar
      ? (function* readSidecarEvents() {
        for (const { id, event } of restoredSidecar.prepare(`SELECT id,event FROM ${table} ORDER BY rowid`).iterate()) {
          const log = JSON.parse(event);
          if (log?.id !== id) throw Error("Strict audit sidecar identity mismatch");
          yield log;
        }
      })()
      : [];
    validateExtractedArchiveData(
      () => auditRepository.verifyAuditHmacChainForRestore(
        restoredPrimary, sidecarEvents("archived_audit"), sidecarEvents("pending_audit")),
      "Strict audit chain state is invalid"
    );
  } finally {
    try { restoredSidecar?.close(); }
    finally { restoredPrimary.close(); }
  }
  return { source: included ? source : null, primary, strict: archiveStrict, liveStrict };
}

function sameAuditEvidence(left, right, mainStructured = false) {
  return auditRepository.sameAuditEvidence(left, right, mainStructured);
}

function collectCurrentSqliteAuditEvidence() {
  // Both enrolled and older unmarked SQLite journals hold acknowledged
  // evidence. Include pending, active and historical records before restore.
  const records = new Map();
  let bytes = 0;
  for (const { log: entry, source } of auditRepository.loadAllAuditEvidenceForRestore()) {
    if (typeof entry?.id !== "string" || !entry.id || entry.id.length > 128
      || typeof entry.eventType !== "string") throw Error("Current strict audit evidence is invalid");
    const serializedBytes = Buffer.byteLength(JSON.stringify(entry));
    if (serializedBytes > 64 * 1024) throw Error("Current SQLite audit evidence exceeds entry capacity");
    const previous = records.get(entry.id);
    if (previous && !sameAuditEvidence(previous.log, entry, previous.source === "main" || source === "main")) {
      throw Error("Current strict audit collision has divergent evidence");
    }
    const hasChain = typeof entry.hmac === "string";
    const previousHasChain = typeof previous?.log?.hmac === "string";
    if (!previous || (!previousHasChain && hasChain)
      || (!previousHasChain && !hasChain && previous.source === "main" && source !== "main")) {
      if (previous) bytes -= Buffer.byteLength(JSON.stringify(previous.log));
      bytes += serializedBytes;
      if (bytes > strictAudit.MAX_ARCHIVED_BYTES) throw Error("Current SQLite audit evidence exceeds byte capacity");
      records.set(entry.id, { log: entry, source });
    }
  }
  if (records.size > strictAudit.MAX_AUDIT_RECORDS) throw Error("Current strict audit evidence exceeds retention capacity");
  return auditRepository.signAuditRestoreEvidence([...records.values()]);
}

function assertRestoredAuditCollisionFree(archive, currentEvidence) {
  const sidecar = archive.source
    ? new Database(archive.source, { readonly: true, fileMustExist: true })
    : null;
  const primary = new Database(archive.primary, { readonly: true, fileMustExist: true });
  try {
    const seen = new Map();
    const add = (log, source) => {
      if (typeof log?.id !== "string" || !log.id || log.id.length > 128 || typeof log.eventType !== "string") {
        throw Error("Strict audit restore evidence is invalid");
      }
      const old = seen.get(log.id);
      if (old && !sameAuditEvidence(log, old.log, source === "main" || old.source === "main")) {
        throw Error("Strict audit collision has divergent evidence");
      }
      if (!old || (old.source === "main" && source !== "main")) seen.set(log.id, { log, source });
    };
    // Compare ALL intersections in the selected archive, including IDs not
    // present in the current runtime. Archived-ID pruning must not conceal a
    // different pending or main event restored under the same identifier.
    if (sidecar) {
      for (const row of sidecar.prepare("SELECT id,event FROM pending_audit").iterate()) add(JSON.parse(row.event), "pending");
      for (const row of sidecar.prepare("SELECT id,event FROM archived_audit").iterate()) add(JSON.parse(row.event), "archived");
    }
    if (auditRepository.hasMainAuditTableForRestore(primary)) {
      const projection = auditRepository.mainAuditProjectionForRestore(primary);
      for (const row of primary.prepare("SELECT " + projection + " FROM audit_logs").iterate()) {
        add(auditRepository.rowToLog(row), "main");
      }
    }
    for (const { log, source } of currentEvidence) {
      add(log, source);
    }
  } finally { primary.close(); sidecar?.close(); }
}

// The legacy JSON archive imported into SQLite is deliberately independent of
// the capped strict audit sidecar. Merge its evidence into the extracted
// primary before replacing the live SQLite file, so restoring an older backup
// cannot erase previously acknowledged archived events. Stream rows under a
// single SQLite transaction; the complete archive may exceed 512 MiB.
function reconcileMigratedJsonAuditForRestore(archive, currentEvidence) {
  const live = new Database(getDatabasePath(), { readonly: true, fileMustExist: true });
  let restored;
  let journal;
  try {
    const liveHas = auditRepository.hasMigratedJsonArchive(live);
    restored = new Database(archive.primary, { fileMustExist: true });
    const restoredHas = auditRepository.hasMigratedJsonArchive(restored);
    const auditMarker = (db) => db.prepare("SELECT type FROM sqlite_master WHERE name='legacy_json_sqlite_audit_import'").get();
    if (Boolean(auditMarker(live)) !== liveHas) {
      throw Error("Live migrated JSON audit archive authority/marker mismatch");
    }
    if (!liveHas && !restoredHas && !auditMarker(restored)) return;
    // A pre-archive-migration SQLite backup has only the old v1 JSON import
    // marker. Adding a migrated archive table to it without the separate
    // enrollment marker would make every subsequent migrate() fail closed.
    // Refuse that backup before any local state is replaced. The caller can
    // select a post-migration backup with a complete authority+marker pair.
    const markerType = auditMarker(restored);
    if (!restoredHas || markerType?.type !== "table") {
      throw Error("Selected SQLite backup predates migrated JSON audit archive authority; refusing restore");
    }
    const auditMarkers = restored.prepare("SELECT id,version,source_sha256 FROM legacy_json_sqlite_audit_import").all();
    if (auditMarkers.length !== 1 || auditMarkers[0].id !== 1 || auditMarkers[0].version !== 1
      || !/^[a-f0-9]{64}$/.test(auditMarkers[0].source_sha256)) {
      throw Error("Invalid selected SQLite migrated JSON audit enrollment marker");
    }
    if (liveHas) {
      const liveMarkers = live.prepare("SELECT id,version,source_sha256 FROM legacy_json_sqlite_audit_import").all();
      if (auditMarker(live)?.type !== "table" || liveMarkers.length !== 1
        || liveMarkers[0].id !== 1 || liveMarkers[0].version !== 1
        || !/^[a-f0-9]{64}$/.test(liveMarkers[0].source_sha256)) {
        throw Error("Invalid live migrated JSON audit enrollment marker");
      }
    }
    journal = archive.source ? new Database(archive.source, { readonly: true, fileMustExist: true }) : null;

    const currentlyActive = new Map(currentEvidence.map(({ log, source }) => [log.id, { log, source }]));
    const selectedMain = auditRepository.hasMainAuditTableForRestore(restored)
      ? restored.prepare("SELECT " + auditRepository.mainAuditProjectionForRestore(restored) + " FROM audit_logs WHERE id=?")
      : null;
    const selectedPending = journal?.prepare("SELECT event FROM pending_audit WHERE id=?");
    const selectedArchived = journal?.prepare("SELECT event FROM archived_audit WHERE id=?");
    const liveLegacy = liveHas
      ? live.prepare("SELECT event FROM legacy_json_audit_archive WHERE id=?") : null;

    const verifyEvent = (log, id) => {
      if (!log || typeof id !== "string" || !id || Buffer.byteLength(id) > 512
        || log.id !== id || typeof log.eventType !== "string"
        || Buffer.byteLength(JSON.stringify(log)) > 64 * 1024) {
        throw Error("Invalid migrated JSON audit restore evidence");
      }
      return log;
    };
    const ensureSame = (left, right, main = false) => {
      if (!sameAuditEvidence(left, right, main)) {
        throw Error("Migrated JSON audit restore identity collision");
      }
    };
    const checkOtherEvidence = (event) => {
      const active = currentlyActive.get(event.id);
      if (active) ensureSame(active.log, event, active.source === "main");
      const main = selectedMain?.get(event.id);
      if (main) ensureSame(auditRepository.rowToLog(main), event, true);
      for (const find of [selectedPending, selectedArchived]) {
        const other = find?.get(event.id);
        if (other) ensureSame(JSON.parse(other.event), event);
      }
    };

    restored.transaction(() => {
      if (!restoredHas) {
        restored.exec("CREATE TABLE legacy_json_audit_archive (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL)");
      }
      const getSelected = restored.prepare("SELECT event FROM legacy_json_audit_archive WHERE id=?");
      const addSelected = restored.prepare("INSERT INTO legacy_json_audit_archive(id,event) VALUES (?,?)");
      // Check *all* archived IDs from the selected backup, even where the
      // current live archive has no match. They may collide with live or
      // selected primary/sidecar evidence.
      for (const { id, event } of restored.prepare("SELECT id,event FROM legacy_json_audit_archive").iterate()) {
        const record = verifyEvent(JSON.parse(event), id);
        checkOtherEvidence(record);
        const older = liveLegacy?.get(id);
        if (older) ensureSame(verifyEvent(JSON.parse(older.event), id), record);
      }
      if (liveHas) {
        for (const { id, event } of live.prepare("SELECT id,event FROM legacy_json_audit_archive").iterate()) {
          const record = verifyEvent(JSON.parse(event), id);
          checkOtherEvidence(record);
          const selected = getSelected.get(id);
          if (selected) ensureSame(verifyEvent(JSON.parse(selected.event), id), record);
          else addSelected.run(id, event);
        }
      }
    }).immediate();
    if (!archive.source && !currentEvidence.length) {
      const chainTables = restored.prepare(`SELECT name FROM sqlite_master
        WHERE type='table' AND name IN ('audit_chain_state','audit_chain_enrollment')`).all();
      if (chainTables.length === 2) {
        const enrollment = restored.prepare("SELECT initialized FROM audit_chain_enrollment WHERE id=1").get();
        const chainState = restored.prepare("SELECT id FROM audit_chain_state WHERE id=1").get();
        if (enrollment?.initialized === 1 && chainState) {
          auditRepository.reconcileAuditHmacChainState(restored, [], [], { allowVerifiedExtension: true });
        }
      }
    }
  } finally {
    journal?.close();
    restored?.close();
    live.close();
  }
}

function assertPrivateAuditStage(staged, descriptor) {
  const pinned = fs.fstatSync(descriptor, { bigint: true });
  const linked = fs.lstatSync(staged, { bigint: true });
  if (!pinned.isFile() || pinned.nlink !== 1n
    || !linked.isFile() || linked.isSymbolicLink() || linked.nlink !== 1n
    || pinned.dev !== linked.dev || pinned.ino !== linked.ino
    || (process.platform !== "win32" && (pinned.mode & 0o077n) !== 0n)) {
    throw Error("Private strict audit staging file changed or is aliased");
  }
}

function assertPinnedAuditStageDigest(staged, descriptor, expectedSha256) {
  assertPrivateAuditStage(staged, descriptor);
  const before = fs.fstatSync(descriptor, { bigint: true });
  const digest = crypto.createHash("sha256");
  const buffer = Buffer.allocUnsafe(64 * 1024);
  let offset = 0;
  let count;
  while ((count = fs.readSync(descriptor, buffer, 0, buffer.length, offset)) > 0) {
    digest.update(buffer.subarray(0, count));
    offset += count;
  }
  const after = fs.fstatSync(descriptor, { bigint: true });
  assertPrivateAuditStage(staged, descriptor);
  if (BigInt(offset) !== before.size || after.size !== before.size
    || after.mtimeNs !== before.mtimeNs || after.ctimeNs !== before.ctimeNs
    || after.dev !== before.dev || after.ino !== before.ino || after.nlink !== before.nlink
    || digest.digest("hex") !== expectedSha256) {
    throw Error("Private strict audit stage digest or identity changed after copy");
  }
}

function restoreStrictAuditSidecar(archive, currentEvidence, transactionId) {
  if (!archive.source && !currentEvidence.length) return false;
  const destination = strictAudit.journalPath(getDatabasePath());
  const directory = path.dirname(destination);
  if (process.platform === "win32") {
    const { ensureWindowsChunkUploadRoot, verifyWindowsChunkUploadTree } = require("./chunkUploadWindowsAcl");
    ensureWindowsChunkUploadRoot(directory);
    verifyWindowsChunkUploadTree(directory);
  } else {
    restorePreimage.ensureSafeDirectory(directory, { create: true });
    const info = fs.lstatSync(directory);
    if (info.isSymbolicLink() || !info.isDirectory() || (info.mode & 0o077) !== 0) {
      throw Error("Private strict audit directory is unsafe");
    }
  }
  const staged = `${destination}.restore-stage-${transactionId}`;
  let stageDescriptor;
  let createdStage = false;
  try {
    if (archive.source) {
      const expectedSha256 = strictAudit.sha256(archive.source);
      restorePreimage.copyVerifiedFile(archive.source, staged, expectedSha256);
      createdStage = true;
      stageDescriptor = fs.openSync(staged, fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0));
      // copyVerifiedFile closes its O_EXCL destination descriptor. Reopening
      // the path must re-attest the actual bytes on the new pinned descriptor:
      // another regular nlink=1 file could have replaced the verified copy.
      assertPinnedAuditStageDigest(staged, stageDescriptor, expectedSha256);
    } else {
      // Older backups may predate creation of the unmarked journal. Build a
      // private empty destination and carry all live evidence into it.
      stageDescriptor = fs.openSync(staged,
        fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR | (fs.constants.O_NOFOLLOW || 0), 0o600);
      createdStage = true;
    }
    assertPrivateAuditStage(staged, stageDescriptor);
    const db = new Database(staged, { fileMustExist: true });
    let primary;
    try {
      // SQLite reopens by pathname. Before its first SQL statement, verify
      // that the path still names the exact exclusive-created private inode.
      assertPrivateAuditStage(staged, stageDescriptor);
      primary = new Database(archive.primary, { fileMustExist: true });
      if (!archive.source) {
        db.pragma("journal_mode = WAL");
        db.pragma("synchronous = FULL");
        db.exec("CREATE TABLE pending_audit (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL);"
          + "CREATE TABLE archived_audit (id TEXT PRIMARY KEY NOT NULL, event TEXT NOT NULL)");
      }
      // A restore must never erase acknowledged records logged after the
      // selected backup. Carry forward them into the private archive.
      const archived = db.prepare("SELECT COUNT(*) AS count, COALESCE(SUM(LENGTH(CAST(event AS BLOB))),0) AS bytes FROM archived_audit").get();
      let count = archived.count;
      let bytes = archived.bytes;
      const exists = db.prepare("SELECT event FROM archived_audit WHERE id=?");
      const pending = db.prepare("SELECT event FROM pending_audit WHERE id=?");
      const main = auditRepository.hasMainAuditTableForRestore(primary)
        ? primary.prepare("SELECT " + auditRepository.mainAuditProjectionForRestore(primary) + " FROM audit_logs WHERE id=?")
        : null;
      const put = db.prepare("INSERT INTO archived_audit (id,event) VALUES (?,?) ON CONFLICT(id) DO NOTHING");
      const putPending = db.prepare("INSERT INTO pending_audit (id,event) VALUES (?,?) ON CONFLICT(id) DO NOTHING");
      const updatePending = db.prepare("UPDATE pending_audit SET event=? WHERE id=?");
      let pendingCount = db.prepare("SELECT COUNT(*) AS count FROM pending_audit").get().count;
      db.transaction(() => {
        for (const { log: entry, source } of currentEvidence) {
          const serialized = JSON.stringify(entry);
          const saved = exists.get(entry.id);
          const pendingRow = pending.get(entry.id);
          const mainRow = main?.get(entry.id);
          for (const match of [
            saved && { log: JSON.parse(saved.event), source: "archived" },
            pendingRow && { log: JSON.parse(pendingRow.event), source: "pending" },
            mainRow && { log: auditRepository.rowToLog(mainRow), source: "main" },
          ]) {
            if (match && !sameAuditEvidence(match.log, entry, match.source === "main" || source === "main")) {
              throw Error("Strict audit collision has divergent evidence");
            }
          }
          // Selected/current pending events keep their active visibility, but
          // are rewritten with the HMAC signed while preparing restore. New
          // pending events stay within the journal's existing capacity cap.
          if (saved || mainRow) continue;
          if (source === "main" && pendingRow) {
            updatePending.run(serialized, entry.id);
            continue;
          }
          if (source === "pending") {
            if (pendingRow) updatePending.run(serialized, entry.id);
            else {
              if (++pendingCount > auditRepository.MAX_DEFERRED_AUDITS) {
                throw Error("Restored pending audit journal capacity cannot preserve current evidence");
              }
              putPending.run(entry.id, serialized);
            }
            continue;
          }
          if (Buffer.byteLength(serialized) > 64 * 1024
            || ++count > strictAudit.MAX_AUDIT_RECORDS
            || (bytes += Buffer.byteLength(serialized)) > strictAudit.MAX_ARCHIVED_BYTES) {
            throw Error("Restored audit archive capacity cannot preserve current evidence");
          }
          put.run(entry.id, serialized);
        }
      })();
      const chainTables = primary.prepare(`SELECT name,type FROM sqlite_master
        WHERE name IN ('audit_chain_state','audit_chain_enrollment')`).all();
      if (chainTables.length > 0 && (chainTables.length !== 2
        || chainTables.some(({ type }) => type !== "table"))) {
        throw new Error("Restored primary has an incomplete audit integrity chain schema");
      }
      if (chainTables.length === 2) {
        const enrollment = primary.prepare(`SELECT initialized, enrollment_hmac
          FROM audit_chain_enrollment WHERE id=1`).get();
        const chainState = primary.prepare("SELECT id FROM audit_chain_state WHERE id=1").get();
        if (!enrollment || ![0, 1].includes(enrollment.initialized)
          || (enrollment.initialized === 1) !== Boolean(chainState)
          || (enrollment.initialized === 0 && enrollment.enrollment_hmac !== null)) {
          throw new Error("Restored primary has an invalid audit integrity enrollment state");
        }
        if (enrollment.initialized === 1) {
          const archivedLogs = db.prepare("SELECT id,event FROM archived_audit ORDER BY rowid").all()
            .map(({ id, event }) => {
              const log = JSON.parse(event);
              if (log?.id !== id) throw new Error("Restored audit archive identity mismatch");
              return log;
            });
          const pendingLogs = function* pendingAuditHistory() {
            for (const { id, event } of db.prepare("SELECT id,event FROM pending_audit ORDER BY rowid").iterate()) {
              const log = JSON.parse(event);
              if (log?.id !== id) throw new Error("Restored pending audit identity mismatch");
              yield log;
            }
          };
          // The chain state lives in the selected primary SQLite file. The
          // staged sidecar carries signed events that must be included in the
          // restored primary's verified head before either file is installed.
          auditRepository.reconcileAuditHmacChainState(primary, archivedLogs, pendingLogs(), {
            // The selected archive's exact state/history pair was verified
            // before pre-images; current evidence now extends that head.
            allowVerifiedExtension: true,
          });
        }
      }
    } finally {
      try { primary?.close(); }
      finally { db.close(); }
    }
    assertPrivateAuditStage(staged, stageDescriptor);
    strictAudit.verifyAuditDatabase(staged, { requireWal: true });
    assertPrivateAuditStage(staged, stageDescriptor);
    fs.fsyncSync(stageDescriptor);
    // Whole-restore pre-images were durably committed before this point. Any
    // crash in the WAL removal/replacement window invokes coordinator rollback
    // restoring ALL three former sidecar files along with the primary DB.
    for (const suffix of SQLITE_SUFFIXES.slice(1)) {
      const live = `${destination}${suffix}`;
      if (fs.existsSync(live)) fs.rmSync(live, { force: false });
    }
    if (fs.existsSync(destination)) fs.rmSync(destination, { force: false });
    assertPrivateAuditStage(staged, stageDescriptor);
    // Release the pinned handle before Windows renames the staged database.
    fs.closeSync(stageDescriptor);
    stageDescriptor = undefined;
    renameSyncWithWindowsEpermRetry(staged, destination);
    fsyncDirectory(directory);
    strictAudit.verifyAuditDatabase(destination, { requireWal: true });
    return true;
  } finally {
    if (stageDescriptor !== undefined) fs.closeSync(stageDescriptor);
    if (createdStage) fs.rmSync(staged, { force: true });
  }
}

const SQLITE_SUFFIXES = ["", "-wal", "-shm"];
const LEGACY_RESTORE_JOURNAL_VERSION = 1;
const RESTORE_JOURNAL_VERSION = 2;

function databaseJournalPath(destinationPath) {
  return `${destinationPath}.restore-journal.json`;
}

function artifactPath(prefix, suffix) {
  return `${prefix}${suffix}`;
}

function fileSha256(pathname) {
  if (!fs.existsSync(pathname)) return null;
  return restorePreimage.hashFile(pathname);
}

function legacyRollbackSha256(pathname) {
  try { return fileSha256(pathname); }
  catch { throw new Error("Legacy SQLite rollback candidate is unsafe or cannot be verified; manual recovery required"); }
}

function fsyncFile(pathname) {
  const fd = fs.openSync(pathname, "r");
  try {
    try { fs.fsyncSync(fd); } catch (error) {
      if (!(["EPERM", "ENOTSUP", "EINVAL"].includes(error.code) && process.platform === "win32")) throw error;
    }
  } finally { fs.closeSync(fd); }
}

function fsyncDirectory(dirname) {
  if (process.platform === "win32") return;
  const fd = fs.openSync(dirname, "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function fsyncCoordinatorDirectory(dirname) {
  if (process.platform === "win32") return false;
  const fd = fs.openSync(dirname, "r");
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  return true;
}

function writeRestoreJournal(journal) {
  const pathname = journal.journalPath;
  const temporary = `${pathname}.${crypto.randomUUID()}.tmp`;
  fs.mkdirSync(path.dirname(pathname), { recursive: true });
  try {
    fs.writeFileSync(temporary, `${JSON.stringify(journal, null, 2)}\n`, { flag: "wx" });
    fsyncFile(temporary);
    renameSyncWithWindowsEpermRetry(temporary, pathname);
    fsyncDirectory(path.dirname(pathname));
  } catch (error) {
    try { fs.rmSync(temporary, { force: true }); } catch {}
    throw error;
  }
}

function readRestoreJournal(destinationPath) {
  const pathname = databaseJournalPath(destinationPath);
  if (!fs.existsSync(pathname)) return null;
  let journal;
  try {
    journal = JSON.parse(fs.readFileSync(pathname, "utf8"));
  } catch (error) {
    throw new Error(`Journal SQLite invalido; recuperacao interrompida: ${error.message}`);
  }
  const expectedDestination = path.resolve(destinationPath);
  if (![LEGACY_RESTORE_JOURNAL_VERSION, RESTORE_JOURNAL_VERSION].includes(journal.version) ||
      journal.destination !== expectedDestination ||
      !/^[a-f0-9-]{36}$/i.test(String(journal.transactionId || "")) ||
      !journal.stagePrefix || !journal.rollbackPrefix ||
      journal.journalPath !== pathname ||
      path.resolve(journal.stagePrefix) !== `${expectedDestination}.restore-stage-${journal.transactionId}` ||
      path.resolve(journal.rollbackPrefix) !== `${expectedDestination}.restore-rollback-${journal.transactionId}` ||
      !Array.isArray(journal.completedOperations)) {
    throw new Error("Journal SQLite ambiguo; recuperacao interrompida");
  }
  return journal;
}

function failureHook(options = {}) {
  const requested = options.failAfter ?? options.failureAfter ?? options.failAt ?? process.env.ROOTARK_SQLITE_FAIL_AFTER;
  let count = 0;
  return (name, journal) => {
    count += 1;
    if (typeof options.failureInjector === "function") options.failureInjector(name, { ...journal, step: name, stepNumber: count });
    if (requested !== undefined && (String(requested) === name || Number(requested) === count)) {
      const error = new Error(`Falha injetada no passo SQLite: ${name}`);
      error.code = "SQLITE_RESTORE_INJECTED_FAILURE";
      error.step = name;
      throw error;
    }
  };
}

function journalHas(journal, operation) {
  return journal.completedOperations.includes(operation);
}

function updateJournal(journal, phase) {
  journal.phase = phase;
  journal.updatedAt = new Date().toISOString();
  writeRestoreJournal(journal);
}

function recordOperation(journal, operation) {
  if (!journalHas(journal, operation)) journal.completedOperations.push(operation);
  journal.updatedAt = new Date().toISOString();
  writeRestoreJournal(journal);
}

function validateJournalArtifacts(journal, { allowLegacyCommittedWithoutOriginalHash = false } = {}) {
  const expected = new Set(SQLITE_SUFFIXES);
  for (const suffix of Object.keys(journal.originalPresent || {})) {
    if (!expected.has(suffix)) throw new Error("Journal SQLite contem sidecar desconhecido");
  }
  for (const suffix of SQLITE_SUFFIXES) {
    if (typeof journal.originalPresent?.[suffix] !== "boolean" || typeof journal.stagedPresent?.[suffix] !== "boolean") {
      throw new Error("Journal SQLite incompleto; recuperacao interrompida");
    }
  }
  for (const suffix of SQLITE_SUFFIXES) {
    const originalSha256 = journal.originalSha256?.[suffix];
    const hasValidHash = /^[a-f0-9]{64}$/.test(originalSha256 || "");
    const absentOriginalHashIsValid = journal.version === LEGACY_RESTORE_JOURNAL_VERSION
      ? originalSha256 === undefined || originalSha256 === null
      : originalSha256 === null;
    if (journal.originalPresent[suffix] && !hasValidHash) {
      if (allowLegacyCommittedWithoutOriginalHash && journal.version === LEGACY_RESTORE_JOURNAL_VERSION
        && (originalSha256 === undefined || originalSha256 === null)) continue;
      if (journal.version === LEGACY_RESTORE_JOURNAL_VERSION && (originalSha256 === undefined || originalSha256 === null)) {
        throw new Error("Legacy SQLite original is ambiguous without its hash; manual recovery required");
      }
      throw new Error("Journal SQLite hash original invalido; recuperacao interrompida");
    }
    if (!journal.originalPresent[suffix] && !absentOriginalHashIsValid) throw new Error("Journal SQLite hash original invalido; recuperacao interrompida");
  }
}

function rollbackRestoreJournal(journal, options = {}) {
  validateJournalArtifacts(journal);
  const hook = failureHook(options);
  updateJournal(journal, "rolling_back");

  for (const suffix of SQLITE_SUFFIXES) {
    const destination = artifactPath(journal.destination, suffix);
    const rollback = artifactPath(journal.rollbackPrefix, suffix);
    const stage = artifactPath(journal.stagePrefix, suffix);
    const replacementMove = `replacement.move${suffix || ".primary"}`;
    const rollbackMove = `rollback.restore${suffix || ".primary"}`;

    if (journal.originalPresent[suffix]) {
      const originalSha256 = journal.originalSha256?.[suffix];
      if (fs.existsSync(rollback)) {
        if (fileSha256(rollback) !== originalSha256) throw new Error("Journal SQLite pre-image failed integrity verification");
        if (fs.existsSync(destination)) {
          fs.rmSync(destination, { force: true });
          recordOperation(journal, `rollback.remove-replacement${suffix || ".primary"}`);
          hook(`rollback.remove-replacement${suffix || ".primary"}`, journal);
        }
        fs.renameSync(rollback, destination);
        if (fileSha256(destination) !== originalSha256) throw new Error("Journal SQLite restored original failed integrity verification");
        recordOperation(journal, rollbackMove);
        hook(rollbackMove, journal);
      } else if (fs.existsSync(destination)) {
        if (fileSha256(destination) !== originalSha256) throw new Error("Journal SQLite destination does not match original hash");
      } else {
        throw new Error(`Journal SQLite perdeu o original ${suffix || "principal"}`);
      }
    } else if (fs.existsSync(destination) && (journalHas(journal, replacementMove) || journal.phase !== "staged")) {
      fs.rmSync(destination, { force: true });
      recordOperation(journal, `rollback.remove-new${suffix || ".primary"}`);
      hook(`rollback.remove-new${suffix || ".primary"}`, journal);
    }
    fs.rmSync(stage, { force: true });
  }

  updateJournal(journal, "rolled_back");
  fs.rmSync(journal.journalPath, { force: true });
  fsyncDirectory(path.dirname(journal.journalPath));
}

function recoverDatabaseRestore(destinationPath, options = {}) {
  const resolvedDestination = path.resolve(destinationPath);
  const journal = readRestoreJournal(resolvedDestination);
  if (!journal) return { recovered: false, reason: "no_journal" };

  if (!["staged", "validated", "originals_moving", "originals_preserved", "replacement_moving", "replacement_installed", "reopened_verified", "rolling_back", "rolled_back", "committed"].includes(journal.phase)) {
    throw new Error("Journal SQLite contem fase desconhecida; recuperacao interrompida");
  }

  if (journal.phase === "committed") {
    validateJournalArtifacts(journal, { allowLegacyCommittedWithoutOriginalHash: true });
    for (const suffix of SQLITE_SUFFIXES) {
      fs.rmSync(artifactPath(journal.stagePrefix, suffix), { force: true });
      fs.rmSync(artifactPath(journal.rollbackPrefix, suffix), { force: true });
    }
    fs.rmSync(journal.journalPath, { force: true });
    fsyncDirectory(path.dirname(journal.journalPath));
    return { recovered: true, phase: "committed" };
  }

  rollbackRestoreJournal(journal, options);
  return { recovered: true, phase: "rolled_back" };
}

function recoverDatabaseRollback(destinationPath, options = {}) {
  if (!options.lockHeld) {
    const release = backupService.acquireLock("sqlite-rollback-recovery");
    try {
      return recoverDatabaseRollback(destinationPath, { ...options, lockHeld: true });
    } finally {
      release();
    }
  }

  const resolvedDestination = path.resolve(destinationPath);
  const journalResult = recoverDatabaseRestore(resolvedDestination, options);
  if (journalResult.recovered) return journalResult;
  if (fs.existsSync(resolvedDestination)) return { recovered: false, reason: "destination_exists" };
  const prefix = `${path.basename(resolvedDestination)}.restore-rollback-`;
  const candidates = fs.readdirSync(path.dirname(resolvedDestination)).filter((name) => name.startsWith(prefix) && !name.endsWith("-wal") && !name.endsWith("-shm"));
  if (candidates.length > 1) throw new Error("Rollbacks SQLite ambiguos; recuperacao interrompida");
  if (!candidates.length) return { recovered: false, reason: "no_rollback" };
  const transactionId = candidates[0].slice(prefix.length);
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(transactionId)) {
    throw new Error("Legacy SQLite rollback candidate name is invalid; manual recovery required");
  }
  const rollbackPrefix = `${resolvedDestination}.restore-rollback-${transactionId}`;
  const stagePrefix = `${resolvedDestination}.restore-stage-${transactionId}`;
  if (path.resolve(path.dirname(resolvedDestination), candidates[0]) !== rollbackPrefix) {
    throw new Error("Legacy SQLite rollback candidate path is ambiguous; manual recovery required");
  }
  for (const suffix of SQLITE_SUFFIXES) {
    if (pathExists(artifactPath(stagePrefix, suffix))) {
      throw new Error("Legacy SQLite rollback candidate conflicts with staged data; manual recovery required");
    }
  }

  const originalPresent = {};
  const originalSha256 = {};
  const originalSources = {};
  for (const suffix of SQLITE_SUFFIXES) {
    const rollbackArtifact = artifactPath(rollbackPrefix, suffix);
    const destinationArtifact = artifactPath(resolvedDestination, suffix);
    const rollbackExists = pathExists(rollbackArtifact);
    const destinationExists = suffix !== "" && pathExists(destinationArtifact);
    if (suffix !== "" && (rollbackExists || destinationExists)) {
      throw new Error("Legacy SQLite rollback sidecar provenance cannot be established without a journal; manual recovery required");
    }
    if (rollbackExists && destinationExists) {
      throw new Error("Legacy SQLite rollback sidecar is ambiguous; manual recovery required");
    }
    const source = rollbackExists ? rollbackArtifact : null;
    originalSources[suffix] = source;
    originalPresent[suffix] = Boolean(source);
    originalSha256[suffix] = source ? legacyRollbackSha256(source) : null;
  }
  if (!originalPresent[""]) {
    throw new Error("Legacy SQLite rollback candidate is missing its primary database; manual recovery required");
  }

  const validationDirectory = fs.mkdtempSync(path.join(path.dirname(resolvedDestination), `.${path.basename(resolvedDestination)}.legacy-rollback-`));
  try {
    const validationPath = path.join(validationDirectory, path.basename(resolvedDestination));
    restorePreimage.copyVerifiedFile(originalSources[""], validationPath, originalSha256[""]);
    if (originalSources["-wal"]) {
      restorePreimage.copyVerifiedFile(originalSources["-wal"], `${validationPath}-wal`, originalSha256["-wal"]);
    }
    validateDatabase(validationPath);
  } catch (error) {
    throw new Error("Legacy SQLite rollback candidate is unsafe or failed integrity verification; manual recovery required", { cause: error });
  } finally {
    fs.rmSync(validationDirectory, { recursive: true, force: true });
  }

  for (const suffix of SQLITE_SUFFIXES) {
    const source = originalSources[suffix];
    if (source && legacyRollbackSha256(source) !== originalSha256[suffix]) {
      throw new Error("Legacy SQLite rollback candidate changed during validation; manual recovery required");
    }
  }

  const hook = failureHook(options);
  const journal = {
    version: RESTORE_JOURNAL_VERSION,
    transactionId,
    destination: resolvedDestination,
    journalPath: databaseJournalPath(resolvedDestination),
    stagePrefix,
    rollbackPrefix,
    phase: "originals_preserved",
    startedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    completedOperations: [],
    originalPresent,
    stagedPresent: Object.fromEntries(SQLITE_SUFFIXES.map((suffix) => [suffix, false])),
    originalSha256,
  };
  validateJournalArtifacts(journal);
  hook("legacy.rollback.before-journal", journal);
  if (pathExists(journal.journalPath) || pathExists(resolvedDestination)) {
    throw new Error("Legacy SQLite rollback state changed during validation; manual recovery required");
  }
  for (const suffix of SQLITE_SUFFIXES.slice(1)) {
    if (pathExists(artifactPath(rollbackPrefix, suffix)) || pathExists(artifactPath(resolvedDestination, suffix))) {
      throw new Error("Legacy SQLite rollback sidecar provenance changed during validation; manual recovery required");
    }
  }
  if (legacyRollbackSha256(rollbackPrefix) !== originalSha256[""]) {
    throw new Error("Legacy SQLite rollback candidate changed during validation; manual recovery required");
  }
  writeRestoreJournal(journal);
  hook("legacy.rollback.journal.persisted", journal);
  const recovered = recoverDatabaseRestore(resolvedDestination, options);
  return { ...recovered, phase: "legacy_rollback" };
}

function restoreDatabaseFiles(extractedRoot, options = {}) {
  if (!isDbEnabled()) return false;
  const sourcePath = path.join(extractedRoot, "data", "rootark.sqlite");
  if (!fs.existsSync(sourcePath)) return false;

  const destinationPath = getDatabasePath();
  closeDb();
  fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
  recoverDatabaseRollback(destinationPath, options);
  const token = crypto.randomUUID();
  const stagePath = `${destinationPath}.restore-stage-${token}`;
  const rollbackPath = `${destinationPath}.restore-rollback-${token}`;
  const journal = {
    version: RESTORE_JOURNAL_VERSION,
    transactionId: token,
    destination: path.resolve(destinationPath),
    journalPath: databaseJournalPath(destinationPath),
    stagePrefix: stagePath,
    rollbackPrefix: rollbackPath,
    phase: "staged",
    startedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    completedOperations: [],
    originalPresent: Object.fromEntries(SQLITE_SUFFIXES.map((suffix) => [suffix, fs.existsSync(artifactPath(destinationPath, suffix))])),
    stagedPresent: Object.fromEntries(SQLITE_SUFFIXES.map((suffix) => [suffix, fs.existsSync(artifactPath(sourcePath, suffix))])),
    originalSha256: Object.fromEntries(SQLITE_SUFFIXES.map((suffix) => [suffix, fileSha256(artifactPath(destinationPath, suffix))])),
  };
  validateJournalArtifacts(journal);
  writeRestoreJournal(journal);
  const hook = failureHook(options);

  try {
  for (const suffix of SQLITE_SUFFIXES) {
    const source = artifactPath(sourcePath, suffix);
    if (fs.existsSync(source)) {
      fs.copyFileSync(source, artifactPath(stagePath, suffix));
      fsyncFile(artifactPath(stagePath, suffix));
      recordOperation(journal, `stage.copy${suffix || ".primary"}`);
      hook(`stage.copy${suffix || ".primary"}`, journal);
    }
  }
    validateDatabase(stagePath);
    recordOperation(journal, "stage.validate");
    hook("stage.validate", journal);
    updateJournal(journal, "staged");

    updateJournal(journal, "originals_moving");
    for (const suffix of SQLITE_SUFFIXES) {
      const destination = artifactPath(destinationPath, suffix);
      if (fs.existsSync(destination)) {
        fs.renameSync(destination, artifactPath(rollbackPath, suffix));
        recordOperation(journal, `original.move${suffix || ".primary"}`);
        hook(`original.move${suffix || ".primary"}`, journal);
      }
    }
    updateJournal(journal, "originals_preserved");
    updateJournal(journal, "replacement_moving");
    for (const suffix of SQLITE_SUFFIXES) {
      const staged = artifactPath(stagePath, suffix);
      if (fs.existsSync(staged)) {
        fs.renameSync(staged, artifactPath(destinationPath, suffix));
        recordOperation(journal, `replacement.move${suffix || ".primary"}`);
        hook(`replacement.move${suffix || ".primary"}`, journal);
      }
    }
    updateJournal(journal, "replacement_installed");
    validateDatabase(destinationPath);
    recordOperation(journal, "replacement.reopen-validate");
    hook("replacement.reopen-validate", journal);
    updateJournal(journal, "reopened_verified");
    updateJournal(journal, "committed");
    for (const suffix of SQLITE_SUFFIXES) {
      fs.rmSync(artifactPath(rollbackPath, suffix), { force: true });
      fs.rmSync(artifactPath(stagePath, suffix), { force: true });
    }
    fs.rmSync(journal.journalPath, { force: true });
    fsyncDirectory(path.dirname(destinationPath));
  } catch (error) {
    if (!options.simulateCrash && !options.leaveJournalOnFailure) {
      try { recoverDatabaseRestore(destinationPath); } catch (recoveryError) { error.recoveryError = recoveryError; }
    }
    throw error;
  }
  return true;
}

async function restoreBackup(id, options = {}) {
  // Whole-account restore and its pre-restore ZIP cannot be attributed to a
  // single owner. Deny before entering a persistent whole-restore state.
  require("../src/services/zk10LegacyBackupDeny").assertZk10LegacyBackupNotStrict();
  if (String(options.confirmation || "") !== "RESTORE") {
    throw Object.assign(new Error("Confirmacao invalida. Digite RESTORE para restaurar."), {
      code: "RESTORE_CONFIRMATION_INVALID",
    });
  }

  const pending = assertNoPendingWholeRestore();
  if (pending.restartRequired) {
    throw Object.assign(new Error("Reinicie todas as instancias do servidor antes de iniciar outro restore"), {
      code: "RESTORE_RESTART_REQUIRED",
    });
  }
  let providerInventoryContext = null;
  if (cloudStorage?.enabled?.() && typeof cloudStorage.resolveInventoryContext === "function") {
    const resolvedContext = await cloudStorage.resolveInventoryContext();
    providerInventoryContext = typeof cloudStorage.inventoryContext === "function"
      ? cloudStorage.inventoryContext()
      : resolvedContext || null;
  }
  if (cloudStorage?.enabled?.() && restoreProviderOrphans.isInventoryUnknown(cloudStorage)) restoreProviderOrphans.assertProviderAvailable(cloudStorage);
  const requiredRestartInstances = configuredRestartInstanceCount();
  restoreInstanceId(requiredRestartInstances);

  assertSafeQuarantineRestoreLocation();
  const release = backupService.acquireLock("restore");
  let restoreDir = null;
  const injectFailure = restoreFailureHook(options);
  let coordinator = null;
  let preRestore = null;
  let mutationStarted = false;
  try {
    const { backup, archivePath } = backupService.getBackupOrThrow(id);
    if (backup.status && backup.status !== "success") {
      throw invalidBackupArchive("Backup nao concluido com sucesso nao pode ser restaurado");
    }
    const staging = restoreExtractionPaths(backup.id, { createRoot: true });
    restoreDir = staging.restoreDir;
    coordinator = persistWholeRestoreCoordinator({ backupId: backup.id, requiredRestartInstances,
      restoreAudit: restoreAuditContext(options) });
    await options.waitForRequestQuiescence?.();
    await options.revalidateAuthorization?.();
    let providerInventory = null;
    if (cloudStorage?.enabled()) {
      if (typeof cloudStorage.inventory !== "function") throw new Error("Cloud provider inventory is required before restore can protect unarchived objects");
      const contextBoundCloudStorage = bindProviderContext(cloudStorage, providerInventoryContext);
      providerInventory = await contextBoundCloudStorage.inventory();
      await assertProviderContext(cloudStorage, providerInventoryContext);
      coordinator = updateWholeRestoreCoordinator(coordinator, { providerPolicyRequired: true });
      restoreProviderOrphans.assertUnambiguousProviderInventory(providerInventory
        .filter((entry) => ["uploads", "temp"].includes(entry.area))
        .map(({ area, folderId, name }) => ({ area, folderId, name })));
    }
    const { zip, manifest, persistenceMode, archivePayloads } = await validateBackupArchive(backup, archivePath,
      { availableBytes: availableRestoreBytes(staging.restoreRoot) });
    await options.revalidateAuthorization?.();
    const preRestoreBackupId = crypto.randomUUID();
    coordinator = updateWholeRestoreCoordinator(coordinator, { preRestoreBackupId, persistenceMode });
    preRestore = await backupService.createBackup({
      lockHeld: true,
      backupId: preRestoreBackupId,
      type: "pre-restore",
      createdBy: options.username || null,
      notes: `Backup automatico antes de restaurar ${id}`,
    });
    coordinator = updateWholeRestoreCoordinator(coordinator, {
      preRestoreBackupId: preRestore.id,
      selectedBackup: backup,
      preRestoreBackup: preRestore,
    });
    // The pre-restore backup may have used the space measured before validation.
    assertRestoreCapacity(archivePayloads.map((item) => item.size), availableRestoreBytes(staging.restoreRoot));
    await extractArchive(zip, restoreDir);
    // Validate the restored primary's strict marker against the only allowed
    // audit sidecar member before preparing any destructive pre-image changes.
    const strictAuditArchive = validateStrictAuditRestoreArchive(restoreDir, manifest);
    // The private JSON archive delta is an acknowledged audit authority that
    // survives whole restore. Reject a divergent selected backup before any
    // local replacement, so restart cannot expose mismatched evidence.
    if (persistenceMode === "json") jsonAuditArchiveStore.assertJsonRestoreCompatible(restoreDir);
    // Drain every audit writer that started before the durable coordinator
    // gate, before reading current evidence or copying live SQLite pre-images.
    if (persistenceMode === "sqlite") await strictAudit.drainAuditWriters(getDatabasePath());
    const currentAuditEvidence = persistenceMode === "sqlite" ? collectCurrentSqliteAuditEvidence() : [];
    if (persistenceMode === "sqlite") {
      validateExtractedArchiveData(
        () => assertRestoredAuditCollisionFree(strictAuditArchive, currentAuditEvidence),
        "Strict audit restore archive is invalid"
      );
    }
    if (persistenceMode === "sqlite") reconcileMigratedJsonAuditForRestore(strictAuditArchive, currentAuditEvidence);
    const hasQuarantineState = validateQuarantineArchive(restoreDir, manifest);
    const quarantinePlan = hasQuarantineState ? prepareQuarantineRestore(restoreDir) : null;
    const preimagePlan = wholePreimagePlan(restoreDir, quarantinePlan);
    let providerOrphans = null;
    if (providerInventory !== null) {
      const archivedObjects = archivedProviderObjects(manifest, archivePayloads);
      providerOrphans = restoreProviderOrphans.normalizeObjects(providerInventory
        .filter((entry) => ["uploads", "temp"].includes(entry.area) && !archivedObjects.has(`${entry.area}\0${entry.folderId}\0${entry.name}`))
        .map(({ area, folderId, name }) => ({ area, folderId, name })));
    }
    const restoreUploadEntries = syncEntries(manifest, archivePayloads);
    const cloudSync = providerInventory !== null && restoreUploadEntries.length > 0
      ? createRestoreSync(manifest, undefined, restoreUploadEntries)
      : { state: "not_required" };
    if (providerInventoryContext) cloudSync.providerContext = providerInventoryContext;
    const providerReconciliation = cloudSync.state === "pending"
      ? { backupId: backup.id, sync: cloudSync }
      : [];
    const pendingRestoreUploads = pendingRestoreUploadEntries({
      excludeBackupIds: [backup.id],
      additionalSyncs: cloudSync.state === "pending" ? [cloudSync] : [],
    });
    coordinator = updateWholeRestoreCoordinator(coordinator, {
      preimagePlan,
      preimageProgress: [],
      providerReconciliation,
      selectedBackup: cloudSync.state === "pending"
        ? { ...backup, metadata: { ...backup.metadata, restoreSync: cloudSync } }
        : backup,
    });
    const { obsoleteJsonPreimages, ...preimage } = createWholeRestorePreimages(coordinator, restoreDir, quarantinePlan, (domain) => {
      coordinator = updateWholeRestoreCoordinator(coordinator, { preimageProgress: [...coordinator.preimageProgress, domain] });
      injectFailure(`restore.preimage.${domain}.verified`);
    });
    coordinator = updateWholeRestoreCoordinator(coordinator, { ...preimage, phase: "prepared" });
    injectFailure("restore.preimage.completed");
    injectFailure("restore.coordinator.persisted");
    if (providerInventory !== null) await assertProviderContext(cloudStorage, providerInventoryContext);
    injectFailure("restore.before-local-commit");
    await options.revalidateAuthorization?.();
    if (persistenceMode !== (isDbEnabled() ? "sqlite" : "json")) {
      throw new Error("Restore persistence mode changed before local commit");
    }
    verifyObsoleteJsonState(restoreDir, obsoleteJsonPreimages);
    if (persistenceMode === "json") {
      // The selected backup may predate live security events. Permanently
      // preserve all current active and legacy archived audit evidence in the
      // enrolled FULL/WAL delta before replacing either JSON file. This runs
      // after pre-images and authorization, under the durable coordinator.
      jsonAuditArchiveStore.carryForwardLiveJsonAuditForRestore(coordinator.transactionId, restoreDir, {
        beforeCommit: () => injectFailure("restore.audit.carry-forward.before-commit"),
      });
      injectFailure("restore.audit.carry-forward.persisted");
    }
    // Durable before the first mutation: restored sessionVersion values must never
    // become live while older tokens are still accepted.
    (options.revokeSessions || revokeIssuedSessions)();
    mutationStarted = true;
    restoreQuarantine(quarantinePlan, (step, details) => injectFailure(step, details));
    if (quarantinePlan) {
      coordinator = updateWholeRestoreCoordinator(coordinator, { lastCompletedStage: "quarantine" });
      injectFailure("restore.quarantine.committed");
    }
    const restoredDataNames = restorableDataNames(restoreDir)
      .filter((name) => pathExists(path.join(restoreDir, "data", name)));
    restoreDataFiles(restoreDir, obsoleteJsonPreimages, (sourcePath, destinationPath, phase) => {
      injectFailure(`restore.data.${phase}`, { sourcePath, destinationPath });
    });
    restorePreimage.syncFileSet(restoredDataNames.map((name) => resolveRuntimePath("data", name)));
    coordinator = updateWholeRestoreCoordinator(coordinator, { lastCompletedStage: "data" });
    restoreUploads(restoreDir, (sourcePath, destinationPath, phase) => {
      const step = phase === "cleared" ? "restore.uploads.cleared" : `restore.uploads.${phase}`;
      injectFailure(step, { sourcePath, destinationPath });
    });
    if (pathExists(path.join(restoreDir, "uploads"))) restorePreimage.syncTree(resolveRuntimePath("uploads"));
    coordinator = updateWholeRestoreCoordinator(coordinator, { lastCompletedStage: "uploads" });
    if (persistenceMode === "sqlite") {
      if (!isDbEnabled()) throw new Error("SQLite database restoration is unavailable in the active runtime");
      // Protected audit journal and main SQLite form one restore transaction:
      // both have pre-images under the durable whole-restore coordinator.
      // Re-open and recheck every stage before the primary database is moved.
      if (strictAuditArchive.source || currentAuditEvidence.length) {
        injectFailure("restore.audit.before-replacement");
        restoreStrictAuditSidecar(strictAuditArchive, currentAuditEvidence, coordinator.transactionId);
        coordinator = updateWholeRestoreCoordinator(coordinator, { lastCompletedStage: "audit-sidecar" });
        injectFailure("restore.audit.committed");
      } else if (strictAuditArchive.strict) {
        throw Error("Strict audit sidecar was lost before restore commit");
      }
      injectFailure("restore.sqlite.before-replacement");
      const restoredDatabase = restoreDatabaseFiles(restoreDir, {
        lockHeld: true,
        failureInjector(step, details) { injectFailure(`restore.sqlite.${step}`, details); },
      });
      if (!restoredDatabase) throw new Error("SQLite database was not restored; restore cannot advance");
      coordinator = updateWholeRestoreCoordinator(coordinator, { lastCompletedStage: "sqlite" });
      injectFailure("restore.sqlite.committed");
    } else if (isDbEnabled()) {
      throw new Error("Restore persistence mode changed before database replacement");
    }
    if (providerOrphans !== null) {
      injectFailure("restore.provider-orphans.before-persist");
      await restoreProviderOrphans.write(providerOrphans, providerInventoryContext
        ? { state: "reconciled", backupId: backup.id, inventoryContext: providerInventoryContext }
        : undefined, pendingRestoreUploads);
      injectFailure("restore.provider-orphans.persisted");
    } else {
      injectFailure("restore.provider-inventory-unknown.before-persist");
      await restoreProviderOrphans.markInventoryUnknown(backup.id, {}, {
        validateBaseline: () => {
          const archiveStat = fs.lstatSync(archivePath);
          if (!archiveStat.isFile() || archiveStat.isSymbolicLink()) throw new Error("Restore provider inventory baseline archive is unavailable");
        },
      });
      injectFailure("restore.provider-inventory-unknown.persisted");
    }
    const restoredBackup = coordinator.selectedBackup;
    backupRepository.saveBackup(restoredBackup);
    if (cloudSync.state === "pending") {
      injectFailure("restore.cloud-sync.persisted");
    }
    backupRepository.saveBackup(preRestore);
    injectFailure("restore.backup-history.reconciled");
    coordinator = updateWholeRestoreCoordinator(coordinator, {
      phase: "restart_required",
      completedAt: new Date().toISOString(),
      lastCompletedStage: "backup-history",
      selectedBackup: restoredBackup,
      preRestoreBackup: preRestore,
    });
    const restoreOutcomeRecorded = persistWholeRestoreTerminalAudit(coordinator);
    injectFailure("restore.commit-marker.persisted");
    return {
      backup: restoredBackup,
      manifest,
      preRestore,
      restartRecommended: true,
      restoreOutcomeRecorded,
      cloudSync,
    };
  } catch (error) {
    let coordinatorCleanupFailed = false;
    if (!mutationStarted && !error.coordinatorBarrierMustRemain && pathExists(WHOLE_RESTORE_COORDINATOR_PATH)) {
      try {
        const activeCoordinator = readWholeRestoreCoordinator();
        if (!activeCoordinator || (coordinator && activeCoordinator.transactionId !== coordinator.transactionId)) {
          throw new Error("Whole-restore coordinator changed before cancellation");
        }
        const cancelledCoordinator = updateWholeRestoreCoordinator(activeCoordinator, { phase: "cancelled" });
        completeWholeRestoreCoordinator(cancelledCoordinator);
        // The coordinator's terminal outcome has been handled durably in
        // JSON or the SQLite FULL/WAL sidecar. A legacy SQLite without an
        // audit table is explicitly not writable under the restore barrier.
        // Do not append a second independent random-ID HTTP failure event.
        error.restoreOutcomeRecorded = Boolean(cancelledCoordinator.restoreAudit);
      }
      catch (cleanupError) {
        error.coordinatorCleanupError = cleanupError;
        coordinatorCleanupFailed = true;
      }
    }
    if (!mutationStarted && error.code === "RESTORE_AUTHORIZATION_REVOKED" && preRestore && !coordinatorCleanupFailed) {
      try { await backupService.deleteBackup(preRestore.id, { lockHeld: true }); }
      catch (cleanupError) {
        error.authorizationCleanupPending = true;
        error.statusCode = 503;
        error.message = "Autorizacao revogada; a limpeza do backup temporario esta pendente";
        error.authorizationCleanupErrorCode = String(cleanupError.code || "BACKUP_CLEANUP_FAILED").slice(0, 80);
      }
    } else if (coordinatorCleanupFailed && error.code === "RESTORE_AUTHORIZATION_REVOKED") {
      error.statusCode = 503;
      error.message = "Autorizacao revogada; a recuperacao do restore esta pendente";
    }
    throw error;
  } finally {
    try {
      if (restoreDir) cleanupRestoreExtraction(path.basename(restoreDir));
    } finally {
      release();
    }
  }
}

async function getBackupManifest(id) {
  const { backup, archivePath } = backupService.getBackupOrThrow(id);
  const { manifest } = await validateBackupArchive(backup, archivePath);
  return manifest;
}

module.exports = {
  assertRestoreCapacity,
  cancelRestoreSync,
  createRestoreSync,
  getBackupManifest,
  reconcileUnknownProviderInventory,
  hasPendingQuarantineRestore,
  prepareQuarantineRestore,
  processRestoreSync,
  recoverQuarantineRestore,
  restoreBackup,
  setCloudStorage,
  validateBackupArchive,
  assertSafeZipPath,
  validateDatabase,
  recoverDatabaseRollback,
  recoverDatabaseRestore,
  assertNoPendingWholeRestore,
  prepareWholeRestoreStartup,
  acknowledgeWholeRestoreInstance,
  isWholeRestoreBlocked,
  requiresProviderOrphanPolicyAtStartup,
  getWholeRestorePhase,
  restoreDatabaseFiles,
  buildQuarantinePreimagePayloadHashes,
  databaseJournalPath,
  SQLITE_SUFFIXES,
};
