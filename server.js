const { loadEnvFile } = require("node:process");

try {
  loadEnvFile();
} catch (error) {
  if (error?.code !== "ENOENT") throw error;
}

const { parsePort } = require("./services/serverPort");
const PORT = parsePort(process.env.PORT);

// Refuse explicitly invalid rate-limit storage before importing the service
// dependency graph. Invalid configuration is a startup security boundary,
// not something that may wait on background initialization or external I/O.
const UPLOAD_CHUNK_RATE_LIMIT_STORE = process.env.UPLOAD_CHUNK_RATE_LIMIT_STORE === undefined
  ? "memory" : process.env.UPLOAD_CHUNK_RATE_LIMIT_STORE;
if (UPLOAD_CHUNK_RATE_LIMIT_STORE !== "memory" && UPLOAD_CHUNK_RATE_LIMIT_STORE !== "sqlite") {
  throw new Error("Invalid UPLOAD_CHUNK_RATE_LIMIT_STORE: expected memory or sqlite");
}

const ROOTARK_RESTORE_INSTANCE_COUNT = process.env.ROOTARK_RESTORE_INSTANCE_COUNT === undefined
  ? "1" : String(process.env.ROOTARK_RESTORE_INSTANCE_COUNT).trim();
if (ROOTARK_RESTORE_INSTANCE_COUNT !== "1") {
  throw new Error("Multiple server instances are unsupported while authentication state is process-local.");
}
const express = require("express");
const { shouldDeferZk1JsonParsing } = require("./src/middlewares/zk1DeferredJsonParsing");
const { refreshRealtimeUser: refreshRealtimeUserSession, registerRealtimePongHandler } = require("./src/services/realtimeSessions");
const { rateLimit, ipKeyGenerator } = require("express-rate-limit");
const UploadChunkSlidingWindowStore = require("./src/middlewares/uploadChunkSlidingWindowStore");
const SqliteSlidingWindowStore = require("./src/middlewares/sqliteSlidingWindowStore");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { pbkdf2Async } = require("./services/pbkdf2Async");
const { gunzipUpload } = require("./src/upload-gzip");
const { isReservedWindowsDeviceName } = require("./src/utils/windowsDeviceName");
const net = require("net");
const { pipeline } = require("stream/promises");
const { previewText } = require("./services/documentPreviewService");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const QRCode = require("qrcode");
const http = require("http");
const WebSocket = require("ws");
const cron = require("node-cron");
const { Transform } = require("node:stream");
const { scheduleAutomaticBackups } = require("./services/backupScheduler");
const { assertZk10LegacyBackupNotStrict, isZk10LegacyBackupStrict } = require("./src/services/zk10LegacyBackupDeny");
const { getServerMasterKey: readServerMasterKey } = require("./services/serverMasterKey");
const { buildFileEncryptionAad, decryptBuffer, encryptBuffer } = require("./src/services/fileEncryption");
const {
  getLegacySharePasswordSessionMac,
  getSharePasswordSessionMac: makeSharePasswordSessionMac,
} = require("./src/services/sharePasswordSessionMac");
const {
  assertSafeChunkUploadAncestors,
  createChunkUploadQuota,
  isValidQuotaAccountKey,
  parseChunkUploadQuotaConfig,
  quotaAccountKeyMayBelongToUsername,
} = require("./services/chunkUploadQuota");
const dbConfig = require("./db");
const { runMigrations } = require("./db/migrations");
const usersRepository = require("./repositories/usersRepository");
const foldersRepository = require("./repositories/foldersRepository");
const pendingUploadsRepository = require("./repositories/pendingUploadsRepository");
const publicLinksRepository = require("./repositories/publicLinksRepository");
const {
  migratePublicLinkEntries,
  publicLinkEntryStorageKey,
  publicLinkStorageKey,
} = require("./db/capabilityTokenStorage");
const filePermissionsRepository = require("./repositories/filePermissionsRepository");
const accountSharesRepository = require("./repositories/accountSharesRepository");
const fileExpirationsRepository = require("./repositories/fileExpirationsRepository");
const fileVersionsRepository = require("./repositories/fileVersionsRepository");
const encryptedFilesRepository = require("./repositories/encryptedFilesRepository");
const analyticsRepository = require("./repositories/analyticsRepository");
const auditRepository = require("./repositories/auditRepository");

function importAccountSharesOnStartup(dataDir, options) {
  return require("./db/migrate-json-to-sqlite").importAccountSharesOnStartup(dataDir, options);
}
const actionHistoryRepository = require("./repositories/actionHistoryRepository");
const backupService = require("./services/backupService");
const restoreService = require("./services/restoreService");
const restoreProviderOrphans = require("./services/restoreProviderOrphans");
const { getUploadQuarantineDir } = require("./src/quarantine-paths");
const { createRestoreRequestGate } = require("./services/restoreRequestGate");
const { shouldSkipApiRequestRateLimit } = require("./services/apiRequestGuards");
const { createJsonBodyParser } = require("./src/services/jsonBodyParser");
const {
  createHttpErrorHandler,
  createHttpNotFoundHandler,
  respondWithSafeError,
} = require("./src/services/httpErrorResponse");
const trashRepository = require("./repositories/trashRepository");
const fileSearchIndexRepository = require("./repositories/fileSearchIndexRepository");
const trashService = require("./services/trashService");
const { isTrashOwner } = require("./services/trashOwnerBinding");
const { assertStoreShape, ownsRetainedResource, ownsRetainedSyncContent } = require("./services/retainedOwnership");
const { createCloudStorage } = require("./services/cloudStorage");
const { createFileLifecycleLock } = require("./services/fileLifecycleLock");
const { cleanupOrphanPrivateShareSnapshots, cleanupReadHandle, openReadHandle,
  getPrivateShareSnapshotCleanupState, getPrivateShareSnapshotDirectory, readBoundedRegularFile,
  retryPendingPrivateShareSnapshotCleanup, safeSnapshotErrorCode, snapshotReadHandle } = require("./services/fileReadHandle");
const { createPrivateShareSnapshotBudget } = require("./services/privateShareSnapshotBudget");
const { createCloudTempMutationQueue } = require("./services/cloudTempMutationQueue");
const { resolveRuntimePath } = require("./src/runtime-paths");
const { renameSyncWithWindowsEpermRetry } = require("./src/fs-atomic-rename");
const registerAuthRoutes = require("./src/routes/auth");
const { outranksActor } = registerAuthRoutes;
const registerAnalyticsRoutes = require("./src/routes/analytics");
const registerAuditRoutes = require("./src/routes/audit");
const registerBackupRoutes = require("./src/routes/backups");
const { sanitizeAuditValue } = require("./src/services/auditSanitizer");
const registerTrashRoutes = require("./src/routes/trash");
const { registerSyncRoutes } = require("./src/routes/sync");
const { registerZk1ProtectedContentFromConfig } = require("./src/services/zk1ProtectedContentBootstrap");
const { registerGroupRoutes, revokeMembershipThenCommit } = require("./src/routes/groups");
const { createAuthenticate, createRealtimeAuthenticator, getClientIp, getExpectedOrigin, isAuthTokenExpired, parseCookies } = require("./src/middlewares/auth");
const { getTrustedClientIp, parseTrustedProxies } = require("./src/middlewares/trustedProxies");
const { createRealtimeUpgradeGuard } = require("./src/realtime/upgradeGuard");
const { createRequirePermission } = require("./src/middlewares/permissions");
const { parseIndependentCatalogConnectOrigins } = require("./src/zk1-catalog-connect-csp");
const { isTotpRequired, validateTotpPolicy } = require("./src/services/totpPolicy");
const { getDeploymentReadiness, isSessionCookieSecure, isShareCookieSecure, registerReadinessRoutes, sanitizeLogValue } = require("./src/services/deploymentResilience");
const { createWebDavCredentialCache } = require("./src/services/webdavCredentialCache");
const { runZk10LegacyWebDavOperation } = require("./src/services/zk10LegacyWebDavRouteGuard");
const { reserveLoginAttempt, getLoginRejection, getLoginSecurityState, registerFailedLoginAttempt, resetLoginUsernameState } = require("./src/services/loginProtection");

const app = express();
const server = http.createServer(app);
server.requestTimeout = 5 * 60 * 1000;
server.headersTimeout = 15 * 1000;
server.maxConnections = 1000;
const syncJsonParser = createJsonBodyParser({ limit: "9mb" });
// Preserve raw numeric text before JSON.parse rounds fractional quota tokens.
const capabilityQuotaLexemes = Symbol("capabilityQuotaLexemes");
function captureCapabilityQuotaLexemes(key, value, context) {
  if ((key === "maxViews" || key === "maxDownloads") && typeof context?.source === "string") {
    if (!Object.hasOwn(this, capabilityQuotaLexemes)) {
      Object.defineProperty(this, capabilityQuotaLexemes, { value: {} });
    }
    this[capabilityQuotaLexemes][key] = context.source;
  }
  return value;
}
const capabilityShareJsonParser = createJsonBodyParser({ reviver: captureCapabilityQuotaLexemes });
function parseBoundedNumber(name, fallback, minimum, maximum) {
  const value = Number(process.env[name]);
  return Number.isFinite(value) && Number.isInteger(value) && value >= minimum && value <= maximum ? value : fallback;
}

function parsePositiveIntegerEnv(name, fallback, maximum) {
  if (process.env[name] === undefined) return fallback;
  const value = Number(process.env[name]);
  if (!Number.isSafeInteger(value) || value <= 0 || value > maximum) {
    throw new Error(`${name} deve ser um inteiro positivo menor ou igual a ${maximum}.`);
  }
  return value;
}

const PRIVATE_SHARE_SNAPSHOT_MAX_CONCURRENT = parseBoundedNumber(
  "PRIVATE_SHARE_SNAPSHOT_MAX_CONCURRENT", 2, 1, 32,
);
const PRIVATE_SHARE_SNAPSHOT_MAX_BYTES = parseBoundedNumber(
  "PRIVATE_SHARE_SNAPSHOT_MAX_BYTES", 512 * 1024 * 1024, 1024 * 1024, 16 * 1024 * 1024 * 1024,
);
const privateShareSnapshotBudget = createPrivateShareSnapshotBudget({
  maxConcurrent: PRIVATE_SHARE_SNAPSHOT_MAX_CONCURRENT,
  maxBytes: PRIVATE_SHARE_SNAPSHOT_MAX_BYTES,
});

const REALTIME_MAX_PAYLOAD_BYTES = parseBoundedNumber("REALTIME_MAX_PAYLOAD_BYTES", 16 * 1024, 1024, 1024 * 1024);
const REALTIME_MAX_BUFFERED_BYTES = parseBoundedNumber("REALTIME_MAX_BUFFERED_BYTES", 64 * 1024, 1024, 16 * 1024 * 1024);
const REALTIME_MAX_MESSAGES_PER_WINDOW = parseBoundedNumber("REALTIME_MAX_MESSAGES_PER_WINDOW", 30, 1, 10_000);
const REALTIME_RATE_WINDOW_MS = parseBoundedNumber("REALTIME_RATE_WINDOW_MS", 10 * 1000, 1000, 10 * 60 * 1000);
const REALTIME_HEARTBEAT_MS = parseBoundedNumber("REALTIME_HEARTBEAT_MS", 30 * 1000, 1000, 10 * 60 * 1000);
const REALTIME_IDLE_TIMEOUT_MS = parseBoundedNumber("REALTIME_IDLE_TIMEOUT_MS", 2 * REALTIME_HEARTBEAT_MS, REALTIME_HEARTBEAT_MS, 60 * 60 * 1000);
const REALTIME_UPGRADE_MAX_PER_WINDOW = parseBoundedNumber("REALTIME_UPGRADE_MAX_PER_WINDOW", 120, 1, 100_000);
const REALTIME_UPGRADE_RATE_WINDOW_MS = parseBoundedNumber("REALTIME_UPGRADE_RATE_WINDOW_MS", 60_000, 1000, 10 * 60 * 1000);
const REALTIME_MAX_CONNECTIONS_PER_PEER = parseBoundedNumber("REALTIME_MAX_CONNECTIONS_PER_PEER", 10, 1, 10_000);
const requestedZk10RealtimeStrict = String(process.env.ROOTARK_ZK10_SYNC_CUTOVER_STRICT || "").trim();
const strictZk10RealtimeEgress = requestedZk10RealtimeStrict !== ""
  && requestedZk10RealtimeStrict !== "0" && requestedZk10RealtimeStrict !== "off";
const ROUTE_RATE_LIMIT_MAX = parsePositiveIntegerEnv("ROUTE_RATE_LIMIT_MAX", 60, 1_000_000);
const ROUTE_RATE_LIMIT_WINDOW_MS = parsePositiveIntegerEnv("ROUTE_RATE_LIMIT_WINDOW_MS", 15 * 60 * 1000, 2_147_483_647);
const realtimeUpgradeGuard = createRealtimeUpgradeGuard({
  getPeerKey: (req) => getTrustedClientIp(req, app.get("trust proxy fn")),
  authorize: (req) => {
    if (restoreService.isWholeRestoreBlocked()) return { statusCode: 503, message: "Restore recovery required" };
    if (req.headers.origin !== getExpectedOrigin(req, app.get("trust proxy fn"))) return { statusCode: 403, message: "Origin denied" };
    const user = authenticateRealtimeToken(parseCookies(req.headers.cookie).get("rootark_session"));
    return user ? { user } : { statusCode: 401, message: "WebSocket authentication required" };
  },
  maxAttempts: REALTIME_UPGRADE_MAX_PER_WINDOW,
  windowMs: REALTIME_UPGRADE_RATE_WINDOW_MS,
  maxConnections: REALTIME_MAX_CONNECTIONS_PER_PEER,
});
const wss = new WebSocket.Server({ server, path: "/ws", maxPayload: REALTIME_MAX_PAYLOAD_BYTES, perMessageDeflate: false, verifyClient: realtimeUpgradeGuard.verifyClient });
const realtimeHeartbeat = setInterval(() => {
  for (const socket of wss.clients) {
    if (socket.isAlive === false || Date.now() - socket.lastActivityAt > REALTIME_IDLE_TIMEOUT_MS) socket.terminate();
    else { socket.isAlive = false; socket.awaitingRealtimePong = true; socket.ping(); }
  }
}, REALTIME_HEARTBEAT_MS);
server.once("close", () => clearInterval(realtimeHeartbeat));
const JWT_SECRET = String(process.env.JWT_SECRET || "");
if (JWT_SECRET.length < 32 || JWT_SECRET === "rootark_secret_change_in_production") {
  throw new Error("JWT_SECRET deve ser definido explicitamente com pelo menos 32 caracteres seguros.");
}
validateTotpPolicy();
const TRUSTED_PROXIES = parseTrustedProxies(process.env.TRUSTED_PROXIES);
const SESSION_COOKIE_OPTIONS = { httpOnly: true, sameSite: "lax", secure: isSessionCookieSecure(process.env), path: "/" };
if (process.env.NODE_ENV === "production" && !SESSION_COOKIE_OPTIONS.secure) {
  throw new Error("Production session cookies must use the Secure attribute.");
}
const USERS_SEED_FILE = "./data/users.json";
const USERS_FILE = "./data/users.local.json";
const USER_GENERATIONS_FILE = "./data/user-generations.local.json";
const ACCOUNT_STARTS_FILE = "./data/user-account-starts.local.json";
const PENDING_UPLOADS_FILE = "./data/pending-uploads.json";
const PUBLIC_LINKS_FILE = "./data/public-links.json";
const ACTION_HISTORY_FILE = "./data/actions-history.json";
const FOLDERS_FILE = "./data/folders.json";
const FILE_PERMISSIONS_FILE = "./data/file-permissions.json";
const FILE_EXPIRATIONS_FILE = "./data/file-expirations.json";
const FILE_VERSIONS_FILE = "./data/file-versions.json";
const ENCRYPTED_FILES_FILE = "./data/encrypted-files.json";
const SERVER_MASTER_KEY_FILE = "./data/server-master.key";
const ANALYTICS_FILE = "./data/analytics.json";
const AUDIT_LOGS_FILE = "./data/audit-logs.json";
const AUDIT_ARCHIVE_FILE = "./data/audit-logs-archive.json";
const QUARANTINE_FILE = "./data/quarantine.json";
const GROUPS_FILE = "./data/groups.json";
const ACCOUNT_SHARES_FILE = "./data/account-shares.json";
const RESTORE_ACTIVE_REQUESTS_DIR = resolveRuntimePath("data", ".rootark-active-requests");
const CLOUD_STORAGE_PROVIDER = String(process.env.CLOUD_STORAGE_PROVIDER || "local").toLowerCase();
const CLOUD_STORAGE_PREFIX = String(process.env.CLOUD_STORAGE_PREFIX || "rootark").replace(/^\/+|\/+$/g, "") || "rootark";
const ROOT_FOLDER_ID = "root";
const MAX_FILE_NAME_LENGTH = 30;
const MAX_FILE_VERSIONS = 10;
const MAX_SHARE_EXPIRATION_MINUTES = 60 * 24 * 30;
const MAX_SHARE_VIEWS = 1000;
const MAX_SHARE_DOWNLOADS = 1000;
const SHARE_VIEW_SESSION_MS = 10 * 60 * 1000;
const SHARE_PASSWORD_SESSION_MS = 60 * 60 * 1000;
const MAX_TEMPORARY_EXPIRATION_MS = 1000 * 60 * 60 * 24 * 365;
const OPEN_FILE_TOKEN_TTL_MS = 10 * 60 * 1000;
const MAX_ACTION_HISTORY_ENTRIES = 500;
const ANALYTICS_RETENTION_MS = 1000 * 60 * 60 * 24 * 365;
const ANALYTICS_SUMMARY_CACHE_MS = 5 * 60 * 1000;
const MAX_AUDIT_LOGS = 10000;
const AUDIT_RETENTION_MS = 1000 * 60 * 60 * 24 * 365;
const MAX_TEXT_PREVIEW_BYTES = 1024 * 1024;
const CHUNK_UPLOAD_DIR = path.resolve("./temp/.chunks");
const CHUNK_UPLOAD_INCOMING_DIR = path.join(CHUNK_UPLOAD_DIR, "incoming");
const CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY = "__resumeBlocked";
const CHUNK_UPLOAD_EXPIRED_METADATA_KEY = "__expiredAt";
const CHUNK_UPLOAD_INCOMING_FILE_PATH = Symbol("rootarkChunkUploadIncomingFilePath");
const CHUNK_UPLOAD_QUOTA_OPERATION_ID = Symbol("rootarkChunkUploadQuotaOperationId");
const CHUNK_UPLOAD_LEGACY_SESSION_AUTHORIZED = Symbol("rootarkChunkUploadLegacySessionAuthorized");
const CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID = Symbol("rootarkChunkUploadQuotaAssemblyId");
const CHUNK_UPLOAD_QUOTA_BACKUP_ID = Symbol("rootarkChunkUploadQuotaBackupId");
const CHUNK_UPLOAD_QUOTA_BACKUP_PATH = Symbol("rootarkChunkUploadQuotaBackupPath");
const CHUNK_UPLOAD_UNATTRIBUTED_ACCOUNT_KEY = "__unattributed_session__";
const SIMPLE_UPLOAD_INCOMING_DIR = path.resolve("./temp/.incoming");
const UPLOAD_STAGING_PATH = Symbol("rootarkUploadStagingPath");
const MAX_UPLOAD_CHUNKS = 2000;
const UPLOAD_CHUNK_RATE_LIMIT_MAX = parseBoundedNumber("UPLOAD_CHUNK_RATE_LIMIT_MAX", MAX_UPLOAD_CHUNKS, 1, MAX_UPLOAD_CHUNKS * 10);
const UPLOAD_CHUNK_IP_RATE_LIMIT_MAX = parseBoundedNumber("UPLOAD_CHUNK_IP_RATE_LIMIT_MAX", MAX_UPLOAD_CHUNKS * 10, 1, MAX_UPLOAD_CHUNKS * 100);
const CHUNK_UPLOAD_SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const CHUNK_UPLOAD_EXPIRED_TOMBSTONE_TTL_MS = CHUNK_UPLOAD_SESSION_TTL_MS;
const CHUNK_ACTIVITY_RENAME_RETRY_DELAYS_MS = Object.freeze([10, 25, 50, 100]);
const CHUNK_UPLOAD_SESSION_SWEEP_INTERVAL_MS = parseBoundedNumber("CHUNK_UPLOAD_SESSION_SWEEP_INTERVAL_MS", 60 * 1000, 1000, 60 * 60 * 1000);
let chunkSessionExpirySweepRunning = false;
const CHUNK_PART_FILENAMES = Array.from({ length: MAX_UPLOAD_CHUNKS }, (_, index) => `${index}.part`);
const SINGLE_UPLOAD_MAX_BYTES = 8 * 1024 * 1024;
const CHUNK_UPLOAD_QUOTA_CONFIG = parseChunkUploadQuotaConfig(process.env);
let chunkUploadQuota = null;
let chunkUploadQuotaUnavailableReason = CHUNK_UPLOAD_QUOTA_CONFIG.enabled ? "ledger_unavailable" : CHUNK_UPLOAD_QUOTA_CONFIG.reason;
let chunkExpiryFallbackTreeValidated = false;
const UPLOAD_SCAN_ENABLED = parseEnvBoolean(process.env.UPLOAD_SCAN_ENABLED, true);
const UPLOAD_SCAN_PROVIDER = String(process.env.UPLOAD_SCAN_PROVIDER || "clamav").toLowerCase();
const CLAMAV_HOST = process.env.CLAMAV_HOST || "127.0.0.1";
const CLAMAV_PORT = Number(process.env.CLAMAV_PORT || 3310);
const UPLOAD_BLOCK_EXECUTABLES = parseEnvBoolean(process.env.UPLOAD_BLOCK_EXECUTABLES, true);
const UPLOAD_QUARANTINE_DIR = getUploadQuarantineDir();
const UPLOAD_FAIL_CLOSED = parseEnvBoolean(process.env.UPLOAD_FAIL_CLOSED, true);
const DEFAULT_UPLOAD_SUSPICIOUS_EXTENSIONS = [".exe", ".bat", ".cmd", ".scr", ".msi", ".ps1", ".vbs", ".jar", ".com"];
const UPLOAD_SUSPICIOUS_EXTENSIONS = new Set(
  String(process.env.UPLOAD_SUSPICIOUS_EXTENSIONS || DEFAULT_UPLOAD_SUSPICIOUS_EXTENSIONS.join(","))
    .split(",")
    .map((extension) => extension.trim().toLowerCase())
    .filter(Boolean)
);
const NODE_ENV = String(process.env.NODE_ENV || "").trim().toLowerCase();
const IS_PRODUCTION = NODE_ENV === "production";
const PUBLISHED_SAMPLE_PASSWORDS = ["admin123", "user123"];
const MINIMUM_ACCOUNT_PASSWORD_LENGTH = 16;
if (!new Set(["clamav", "disabled"]).has(UPLOAD_SCAN_PROVIDER)) {
  throw new Error("UPLOAD_SCAN_PROVIDER must be 'clamav' or the explicit development-only value 'disabled'");
}
if (IS_PRODUCTION && (!UPLOAD_SCAN_ENABLED || UPLOAD_SCAN_PROVIDER !== "clamav" || !UPLOAD_FAIL_CLOSED)) {
  throw new Error("Production requires enabled ClamAV upload scanning with fail-closed behavior");
}
if (IS_PRODUCTION && !UPLOAD_BLOCK_EXECUTABLES) {
  throw new Error("Production requires executable extension blocking");
}
if (IS_PRODUCTION && DEFAULT_UPLOAD_SUSPICIOUS_EXTENSIONS.some((extension) => !UPLOAD_SUSPICIOUS_EXTENSIONS.has(extension))) {
  throw new Error("Production requires the default suspicious-extension denylist");
}
if ((!UPLOAD_SCAN_ENABLED || UPLOAD_SCAN_PROVIDER === "disabled" || !UPLOAD_FAIL_CLOSED) && !["development", "test"].includes(NODE_ENV)) {
  throw new Error("Upload scan bypass requires NODE_ENV=development or test");
}
const WEBDAV_ENABLED = parseEnvBoolean(process.env.WEBDAV_ENABLED, false);
const WEBDAV_PATH = normalizeWebDavMountPath(process.env.WEBDAV_PATH || "/dav");
const WEBDAV_ALLOW_DELETE = parseEnvBoolean(process.env.WEBDAV_ALLOW_DELETE, false);
const WEBDAV_ALLOW_MOVE = parseEnvBoolean(process.env.WEBDAV_ALLOW_MOVE, false);
const WEBDAV_MOVE_JOURNAL_DIR = path.resolve("./temp/.incoming");
const WEBDAV_MOVE_MAX_JOURNAL_BYTES = 1024 * 1024;
const WEBDAV_MOVE_MAX_CLAIM_BYTES = 64 * 1024;
// A 16 MiB per-file ceiling leaves room for large metadata indexes while bounding recovery reads.
const WEBDAV_MOVE_MAX_METADATA_SNAPSHOT_BYTES = 16 * 1024 * 1024;
const WEBDAV_MOVE_METADATA_FILES = [PUBLIC_LINKS_FILE, FILE_PERMISSIONS_FILE, FILE_EXPIRATIONS_FILE, FILE_VERSIONS_FILE, ENCRYPTED_FILES_FILE];
const WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS = parseBoundedNumber("WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS", 60 * 1000, 1000, 60 * 60 * 1000);
const WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS = parseBoundedNumber("WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS", 5, 1, 100);
const WEBDAV_MOVE_RECONCILIATION_LEASE_MS = parseBoundedNumber("WEBDAV_MOVE_RECONCILIATION_LEASE_MS", 60 * 1000, 1000, 60 * 60 * 1000);
const WEBDAV_MOVE_RECONCILIATION_MAX_BACKOFF_MS = parseBoundedNumber("WEBDAV_MOVE_RECONCILIATION_MAX_BACKOFF_MS", 60 * 60 * 1000, 1000, 24 * 60 * 60 * 1000);
const WEBDAV_MOVE_PRESERVE_STATES = new Set([
  "claimed",
  "destination_upload_intent",
  "destination_upload_uncertain",
  "cloud_destination_upload_intent",
  "cloud_destination_upload_uncertain",
  "destination_uploaded",
  "source_delete_intent",
  "source_delete_uncertain",
  "cloud_source_delete_intent",
  "cloud_source_delete_uncertain",
  "retry_wait",
  "cloud_reconciliation_claimed",
  "cloud_destination_uploaded",
  "cloud_source_removal_pending",
  "uploaded",
  "delete-claimed",
  "delete-uncertain",
  "uncertain",
]);
let webDavReconciliationRunning = false;
let webDavReconciliationTimer = null;
const ENCRYPTION_ITERATIONS = 100000;
const openFileTokens = new Map();
let groupsStore = null;
let analyticsSummaryCache = null;
const cloudStorage = createCloudStorage({
  provider: CLOUD_STORAGE_PROVIDER,
  prefix: CLOUD_STORAGE_PREFIX,
  rootFolderId: ROOT_FOLDER_ID,
  s3: { bucket: process.env.AWS_S3_BUCKET, region: process.env.AWS_REGION, endpoint: process.env.AWS_ENDPOINT_URL, forcePathStyle: process.env.AWS_FORCE_PATH_STYLE === "true", principalId: process.env.AWS_S3_PRINCIPAL_ID },
  gdrive: { folderId: process.env.GOOGLE_DRIVE_FOLDER_ID, credentials: process.env.GOOGLE_SERVICE_ACCOUNT_JSON, credentialsPath: process.env.GOOGLE_APPLICATION_CREDENTIALS },
});
const guardedCloudStorage = restoreProviderOrphans.guardProvider(cloudStorage);
const cloudFileLifecycleLock = createFileLifecycleLock({
  directory: resolveRuntimePath("data", ".rootark-cloud-file-locks"),
});
const cloudTempMutationQueue = createCloudTempMutationQueue({
  directory: resolveRuntimePath("data", ".rootark-cloud-temp-mutations"),
  lifecycleLock: cloudFileLifecycleLock,
  localPathFor: (folderId, fileName) => path.join(getFolderStoragePath("./temp", folderId), fileName),
  upload: uploadFileToCloud,
  remove: deleteFileFromCloud,
  isSuppressed: restoreProviderOrphans.isSuppressed,
  isEnabled: isCloudStorageEnabled,
});
const cloudUploadMutationQueue = createCloudTempMutationQueue({
  area: "uploads",
  directory: resolveRuntimePath("data", ".rootark-cloud-upload-mutations"),
  lifecycleLock: cloudFileLifecycleLock,
  localPathFor: (folderId, fileName) => path.join(getFolderStoragePath("./uploads", folderId), fileName),
  upload: uploadFileToCloud,
  remove: deleteFileFromCloud,
  isEnabled: isCloudStorageEnabled,
});
backupService.setCloudStorage(guardedCloudStorage);
restoreService.setCloudStorage(cloudStorage);

function shouldUseDatabase() {
  return dbConfig.isDbEnabled();
}

function shouldReadJsonFallback() {
  return dbConfig.isJsonReadFallbackEnabled();
}

function shouldWriteLegacyJson() {
  return !shouldUseDatabase() || dbConfig.isLegacyJsonWriteEnabled();
}

function parseEnvBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === "") return fallback;
  return ["1", "true", "yes", "sim", "on"].includes(String(value).trim().toLowerCase());
}

function normalizeWebDavMountPath(value) {
  const normalized = `/${String(value || "/dav").trim().replace(/^\/+|\/+$/g, "")}`;
  return normalized === "/" ? "/dav" : normalized;
}

function isWebDavRequestPath(requestPath) {
  const cleanPath = String(requestPath || "");
  return cleanPath === WEBDAV_PATH || cleanPath.startsWith(`${WEBDAV_PATH}/`);
}

const ENCRYPTION_LEVELS = {
  none: { description: "Arquivo nao criptografado", icon: "open", requiresKey: false },
  "server-key": { description: "Criptografado com chave do servidor", icon: "server", requiresKey: false },
  "user-key": { description: "Criptografado com chave do usuario", icon: "private", requiresKey: false },
  password: { description: "Criptografado com senha", icon: "password", requiresKey: true },
  dual: { description: "Criptografia dupla", icon: "dual", requiresKey: true },
};

// Cloud provider operations live in services/cloudStorage. These thin adapters preserve route behavior.
function isCloudStorageEnabled() { return cloudStorage.enabled(); }
function getCloudStorageStatus() { return cloudStorage.status(); }
function getCloudKey(folderId = ROOT_FOLDER_ID, fileName = "", area = "uploads") { return cloudStorage.key(folderId, fileName, area); }
async function uploadFileToCloud(localPath, folderId, fileName, area = "uploads") {
  assertZk10LegacyBackupNotStrict();
  const result = await guardedCloudStorage.upload(localPath, folderId, fileName, area);
  if (result) await restoreProviderOrphans.clear(folderId, fileName, area, cloudStorage);
  return result;
}
async function downloadFileFromCloud(folderId, fileName, localPath, area = "uploads", canPublish) { return guardedCloudStorage.download(folderId, fileName, localPath, area, canPublish); }
async function deleteFileFromCloud(folderId, fileName, area = "uploads") {
  assertZk10LegacyBackupNotStrict();
  return guardedCloudStorage.remove(folderId, fileName, area);
}
async function deleteCloudPrefix(prefix) {
  assertZk10LegacyBackupNotStrict();
  return guardedCloudStorage.removePrefix(prefix);
}
async function listCloudFiles(folderId, area = "uploads") { return guardedCloudStorage.list(folderId, area); }

async function syncFolderCacheFromCloud(folderId, area = "uploads") {
  if (!isCloudStorageEnabled()) return;

  try {
    const files = await listCloudFiles(folderId, area);
    const baseDir = area === "temp" ? "./temp" : "./uploads";
    for (const file of files) {
      const fileName = path.basename(file.name || "");
      if (!fileName) continue;
      const localPath = path.join(getFolderStoragePath(baseDir, folderId), fileName);
      await ensureCloudFileCached(folderId, fileName, localPath, area);
    }
  } catch (error) {
    console.error("[cloud-storage] sync cache failed:", sanitizeLogValue(error.message));
  }
}

function syncCloudFireAndForget(operation, label) {
  if (!isCloudStorageEnabled()) return;
  const work = typeof operation === "function" ? operation : () => operation;
  restoreRequestGate.run(work).catch((error) => {
    console.error("[cloud-storage] operation failed:", sanitizeLogValue(error.message));
  });
}

let cloudUploadMutationDrainScheduled = false;
let cloudUploadMutationDrainRunning = false;
let cloudUploadMutationDrainRequested = false;

function requestCloudUploadMutationDrain(label) {
  // Replayed provider writes have no attached authenticated immutable owner.
  // Preserve queue records until an actual independently authorized handler exists.
  if (isZk10LegacyBackupStrict()) return;
  if (!isCloudStorageEnabled()) return;
  cloudUploadMutationDrainRequested = true;
  if (cloudUploadMutationDrainScheduled || cloudUploadMutationDrainRunning) return;

  cloudUploadMutationDrainScheduled = true;
  cloudFileLifecycleLock.runDetached(() => {
    setImmediate(() => {
      cloudUploadMutationDrainScheduled = false;
      if (cloudUploadMutationDrainRunning) return;
      cloudUploadMutationDrainRunning = true;
      void (async () => {
        try {
          do {
            cloudUploadMutationDrainRequested = false;
            await restoreRequestGate.run(() => cloudUploadMutationQueue.processAll());
          } while (cloudUploadMutationDrainRequested);
        } catch (error) {
          cloudUploadMutationDrainRequested = false;
          console.error(`[cloud-upload] ${label} pending:`, sanitizeLogValue(error.message));
        } finally {
          cloudUploadMutationDrainRunning = false;
          if (cloudUploadMutationDrainRequested) requestCloudUploadMutationDrain(label);
        }
      })();
    });
  });
}

function processCloudUploadMutationsLater() {
  requestCloudUploadMutationDrain("reconciliation");
}

function deleteCloudFileLater(folderId, fileName, area = "uploads") {
  if (area === "temp") {
    cloudTempMutationQueue.enqueue(folderId, path.basename(fileName), "absent").catch((error) => {
      console.error("[cloud-temp] reconciliation pending:", sanitizeLogValue(error.message));
    });
    return;
  }
  syncCloudFireAndForget(() => deleteFileFromCloud(folderId, fileName, area), `delete ${area}/${folderId}/${fileName}`);
}

async function deleteCloudTempFile(folderId, fileName) {
  if (!isCloudStorageEnabled()) return true;
  await cloudTempMutationQueue.enqueue(folderId, path.basename(fileName), "absent");
  return true;
}

async function deleteCloudFolder(folderId) {
  if (!isCloudStorageEnabled()) return;
  await Promise.all([
    deleteCloudPrefix(getCloudKey(folderId, "", "uploads")),
    deleteCloudPrefix(getCloudKey(folderId, "", "temp")),
  ]);
}

async function ensureCloudFileCached(folderId, fileName, localPath, area = "uploads", canPublish, logicalFileName = fileName) {
  try {
    return await cloudFileLifecycleLock.run(folderId, logicalFileName, async () => {
      if (!isFolderAvailable(folderId)) return false;
      if (area === "temp" && restoreProviderOrphans.isSuppressed(folderId, fileName, area)) return false;
      if (area === "uploads" && isFileExpired(folderId, logicalFileName)) return false;
      if (isExistingFile(localPath)) return true;
      if (!isCloudStorageEnabled()) return false;
      const publishAllowed = () => (
        (typeof canPublish !== "function" || canPublish()) &&
        isFolderAvailable(folderId) &&
        (area !== "temp" || !restoreProviderOrphans.isSuppressed(folderId, fileName, area)) &&
        (area !== "uploads" || !isFileExpired(folderId, logicalFileName)) &&
        (area !== "temp" || Boolean(getPendingUploadEntry(folderId, logicalFileName))) &&
        (typeof canPublish === "function" || area !== "uploads" || !isFileInTrash(folderId, logicalFileName))
      );
      return await downloadFileFromCloud(folderId, fileName, localPath, area, publishAllowed);
    });
  } catch (error) {
    console.error("[cloud-storage] restore cache failed:", sanitizeLogValue(error.message));
    return false;
  }
}

function handleCloudLifecycleMutation(operation, res, itemType, onTimeout) {
  return operation.catch((error) => {
    if (["FILE_LIFECYCLE_LOCK_TIMEOUT", "FILE_LIFECYCLE_LOCK_UNAVAILABLE"].includes(error?.code)) {
      onTimeout?.();
      if (!res || res.headersSent) throw error;
      return res.status(503).set("Retry-After", "5").json({ error: itemType + " temporariamente indisponivel" });
    }
    throw error;
  });
}

function runCloudFileLifecycleMutation(folderId, fileName, work, res) {
  return handleCloudLifecycleMutation(cloudFileLifecycleLock.run(folderId, fileName, work), res, "Arquivo");
}

function runCloudFolderLifecycleMutation(folderId, work, res, onTimeout) {
  return handleCloudLifecycleMutation(cloudFileLifecycleLock.runFolder(folderId, work), res, "Pasta", onTimeout);
}

function getChunkUploadSessionLockIdentity(sessionDir) {
  const resolved = path.resolve(sessionDir);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function runChunkUploadSessionLock(sessionDir, work) {
  const localIdentity = `chunk-upload:${getChunkUploadSessionLockIdentity(sessionDir)}`;
  const sessionKey = path.relative(CHUNK_UPLOAD_DIR, sessionDir).split(path.sep).join("/");
  return cloudFileLifecycleLock.runFolder(localIdentity, () => {
    if (!chunkUploadQuota) throw new Error("Chunk upload quota ledger is unavailable");
    return chunkUploadQuota.withSessionLock(sessionKey, work);
  });
}

function runChunkUploadCleanupSessionLock(sessionDir, work) {
  const localIdentity = `chunk-upload:${getChunkUploadSessionLockIdentity(sessionDir)}`;
  const sessionKey = path.relative(CHUNK_UPLOAD_DIR, sessionDir).split(path.sep).join("/");
  return cloudFileLifecycleLock.runFolder(localIdentity, () => {
    if (!chunkUploadQuota) return work();
    return chunkUploadQuota.withSessionLock(sessionKey, work);
  });
}

function withChunkUploadSessionLock(handler) {
  return (req, res, next) => {
    const folderId = req.uploadFolder?.id || ROOT_FOLDER_ID;
    const uploadId = String(req.body?.uploadId || "");
    const sessionDir = getChunkSessionDir(folderId, uploadId);
    if (!sessionDir) return handler(req, res, next);

    const operation = runChunkUploadSessionLock(sessionDir, () => handler(req, res, next));
    return handleCloudLifecycleMutation(operation, res, "Upload", () => removeAndReleaseChunkUploadIncoming(req));
  };
}

function processCloudTempMutationAfterLifecycle(folderId, fileName) {
  if (!isCloudStorageEnabled()) return;
  cloudFileLifecycleLock.runDetached(() => {
    setImmediate(() => {
      cloudTempMutationQueue.process(folderId, fileName).catch((error) => {
        console.error("[cloud-temp] reconciliation pending:", sanitizeLogValue(error.message));
      });
    });
  });
}

function runCloudMoveLifecycleMutation(fromFolderId, toFolderId, fileName, work, res) {
  return handleCloudLifecycleMutation(cloudFileLifecycleLock.runAcrossFolders([fromFolderId, toFolderId], fromFolderId, fileName, work), res, "Arquivo");
}

function refreshRealtimeUser(socket) {
  return refreshRealtimeUserSession(socket, loadCurrentUser);
}

function sendRealtime(socket, event, payload = {}) {
  if (socket.readyState !== WebSocket.OPEN || !refreshRealtimeUser(socket)) return;
  if (socket.bufferedAmount > REALTIME_MAX_BUFFERED_BYTES) return socket.close(1013, "Cliente lento");
  socket.send(JSON.stringify({ event, payload, timestamp: new Date().toISOString() }));
}

function broadcastRealtime(event, payload = {}) {
  // A globally delivered event reveals mutation presence, category and timing
  // even when object metadata is stripped. ZK10 strict mode has no verified
  // external owner/account identity or lease to authorize any recipient, so
  // suppress all application broadcasts until one is provisioned. Session
  // greetings and direct ping/pong remain available via sendRealtime().
  if (strictZk10RealtimeEgress) return;
  for (const socket of wss.clients) {
    sendRealtime(socket, event, payload);
  }
}

function broadcastDataChanged(source, _payload = {}) {
  // A /ws connection authenticates a *session*, not access to every folder,
  // filename, pending upload or protected account. The realtime fanout is
  // global; forward only the fixed invalidation category already consumed by
  // the workspace and management clients. Never relay per-object metadata
  // from WebDAV, trash, or future mutation call sites across ACL boundaries.
  // Individual data is fetched later through ordinary authenticated routes.
  broadcastRealtime("data:changed", { source });
}

function loadUsers({ failOnDatabaseError = false, allowJsonFallback = true } = {}) {
  if (shouldUseDatabase()) {
    const jsonFallbackEnabled = shouldReadJsonFallback();
    let users;
    try {
      users = usersRepository.loadUsers();
    } catch (error) {
      console.error("Falha ao ler usuarios do SQLite:", sanitizeLogValue(error.message));
      if (!jsonFallbackEnabled || !allowJsonFallback) {
        if (failOnDatabaseError) {
          throw Object.assign(new Error("Authorization store unavailable"), { code: "AUTHORIZATION_STORE_UNAVAILABLE" });
        }
        return [];
      }
    }

    if (users) {
      if (users.length || !jsonFallbackEnabled) return users;
      if (!allowJsonFallback) {
        if (failOnDatabaseError) {
          throw Object.assign(new Error("Authorization store unavailable"), { code: "AUTHORIZATION_STORE_UNAVAILABLE" });
        }
        return [];
      }
    }
  }
  return JSON.parse(fs.readFileSync(USERS_FILE, "utf-8"));
}

function loadUserGenerations() {
  // A history that cannot be inspected is not an empty one.
  if (isStoreMissing(USER_GENERATIONS_FILE, true)) return Object.create(null);

  let generations;
  try {
    generations = JSON.parse(fs.readFileSync(USER_GENERATIONS_FILE, "utf-8"));
  } catch {
    throw new Error("Historico de geracoes de usuario invalido");
  }

  if (!generations || typeof generations !== "object" || Array.isArray(generations) || Object.values(generations).some((version) => !Number.isSafeInteger(version) || version < 0)) {
    throw new Error("Historico de geracoes de usuario invalido");
  }
  return Object.assign(Object.create(null), generations);
}

function rememberUserGenerations(users) {
  const generations = new Map(Object.entries(loadUserGenerations()));
  for (const user of users) {
    const username = String(user?.username || "");
    const version = user?.sessionVersion || 0;
    if (username && Number.isSafeInteger(version) && version >= 0) {
      generations.set(username, Math.max(generations.get(username) ?? 0, version));
    }
  }
  fs.writeFileSync(USER_GENERATIONS_FILE, JSON.stringify(Object.fromEntries(generations), null, 2));
}

// JSON accounts keep surrounding spaces, but older histories recorded only the trimmed name.
function getRememberedUserGeneration(username) {
  const generations = loadUserGenerations();
  const found = [username, username.trim()].filter((name) => Object.hasOwn(generations, name));
  return found.length ? Math.max(...found.map((name) => generations[name])) : null;
}

function wasUsernameDeleted(username) {
  return (shouldUseDatabase() && usersRepository.wasDeleted(username))
    || getRememberedUserGeneration(username) !== null;
}

// When each name was last (re)created. A session version cannot identify an account:
// it also moves on logout, password, 2FA and permission changes.
function loadAccountStarts() {
  if (isStoreMissing(ACCOUNT_STARTS_FILE, true)) return Object.create(null);
  return Object.assign(Object.create(null), JSON.parse(fs.readFileSync(ACCOUNT_STARTS_FILE, "utf-8")));
}

function rememberAccountStart(username) {
  // A Map, never an object written through a request-controlled key.
  const starts = new Map(Object.entries(loadAccountStarts()));
  starts.set(username.trim(), new Date().toISOString());
  fs.writeFileSync(ACCOUNT_STARTS_FILE, JSON.stringify(Object.fromEntries(starts), null, 2));
}

function getCreatedUserSessionVersion(username) {
  if (shouldUseDatabase()) return 0;
  const generation = getRememberedUserGeneration(username);
  return generation === null ? 0 : generation + 1;
}

function saveUsers(users, options = {}) {
  const passwordHashesToValidate = trustedUserPasswordHashes === null
    ? users
    : users.filter((user) => trustedUserPasswordHashes.get(String(user?.username || "")) !== String(user?.password || ""));
  if (NODE_ENV !== "test" && hasPublishedSampleCredentials(passwordHashesToValidate)) {
    throw new Error("Published sample credentials are not allowed outside NODE_ENV=test.");
  }
  if (shouldUseDatabase()) usersRepository.saveUsers(users, options);
  if (shouldWriteLegacyJson()) {
    rememberUserGenerations(users);
    const temporaryFile = `${USERS_FILE}.tmp-${process.pid}-${crypto.randomBytes(8).toString("hex")}`;
    try {
      fs.writeFileSync(temporaryFile, JSON.stringify(users, null, 2), { mode: 0o600 });
      fs.renameSync(temporaryFile, USERS_FILE);
    } catch (error) {
      fs.rmSync(temporaryFile, { force: true });
      throw error;
    }
  }
  trustedUserPasswordHashes = snapshotUserPasswordHashes(users);
}

function commitSyncResumeProof(claim) {
  if (!shouldUseDatabase() || shouldWriteLegacyJson()) {
    throw new Error("Sync 2FA resume requires one authoritative SQLite account store");
  }
  return usersRepository.commitSyncResumeProof(claim);
}

function getBasePermissions() {
  return {
    upload: false,
    approve: false,
    delete: false,
    listFiles: true,
    listPending: false,
    manageUsers: false,
    createFolders: false,
    viewAnalytics: false,
    viewAuditLogs: false,
    manageBackups: false,
    manageTrash: false,
  };
}

function normalizeUserPermissions(user = {}) {
  const stored = user.permissions && typeof user.permissions === "object" ? user.permissions : {};
  const permissions = {
    ...getBasePermissions(),
    ...stored,
  };

  if (user.role === "admin") {
    return Object.fromEntries(Object.keys(permissions).map((key) => [key, true]));
  }

  // Checks are truthiness-based, so a stored "false" string must not grant access.
  return Object.fromEntries(Object.entries(permissions).map(([key, value]) => [key, value === true]));
}

const ACCOUNT_ROLES = new Set(["admin", "user"]);

function isValidRoleInput(role) {
  return role === undefined || role === null || role === "" || ACCOUNT_ROLES.has(role);
}

// Mutation input: undefined, or a plain object of known permission keys with boolean values.
function isValidPermissionsInput(permissions) {
  if (permissions === undefined || permissions === null) return true;
  if (typeof permissions !== "object" || Array.isArray(permissions)) return false;
  const known = getBasePermissions();
  return Object.entries(permissions).every(([key, value]) => Object.hasOwn(known, key) && typeof value === "boolean");
}

function developmentBootstrapDefaultsEnabled() {
  return ["development", "test"].includes(process.env.NODE_ENV) && process.env.ROOTARK_DEV_BOOTSTRAP_DEFAULTS === "true";
}

function hasPublishedSampleCredentials(users) {
  return users.some((user) => PUBLISHED_SAMPLE_PASSWORDS.some((password) => bcrypt.compareSync(password, String(user?.password || ""))));
}

function isPublishedSamplePassword(password) {
  return typeof password === "string" && PUBLISHED_SAMPLE_PASSWORDS.includes(password);
}

function hasMinimumAccountPasswordLength(password) {
  return typeof password === "string" && password.length >= MINIMUM_ACCOUNT_PASSWORD_LENGTH;
}

function getDefaultUsers() {
  if (!developmentBootstrapDefaultsEnabled()) {
    throw new Error("No users are configured. Provide an explicit user seed or enable local development bootstrap.");
  }

  let adminPassword = "admin123";
  let userPassword = "user123";
  if (NODE_ENV === "development") {
    adminPassword = process.env.ROOTARK_DEV_BOOTSTRAP_ADMIN_PASSWORD || "";
    userPassword = process.env.ROOTARK_DEV_BOOTSTRAP_USER_PASSWORD || "";
    if ([adminPassword, userPassword].some((password) => !hasMinimumAccountPasswordLength(password) || isPublishedSamplePassword(password)) || adminPassword === userPassword) {
      throw new Error("Development bootstrap requires distinct passwords of at least 16 characters that are not published samples.");
    }
  }

  return [
    {
      username: "admin",
      password: bcrypt.hashSync(adminPassword, 10),
      role: "admin",
      permissions: normalizeUserPermissions({ role: "admin" }),
    },
    {
      username: "user",
      password: bcrypt.hashSync(userPassword, 10),
      role: "user",
      permissions: {
        ...getBasePermissions(),
        upload: true,
      },
    },
  ];
}

let publishedSampleCredentialsPresent = false;
let trustedUserPasswordHashes = null;

function snapshotUserPasswordHashes(users) {
  return new Map(users.map((user) => [String(user?.username || ""), String(user?.password || "")]));
}

function loadSeedUsers() {
  if (!fs.existsSync(USERS_SEED_FILE)) return null;

  try {
    const users = JSON.parse(fs.readFileSync(USERS_SEED_FILE, "utf-8"));
    if (!Array.isArray(users) || !users.length) throw new Error("invalid seed");
    const usernames = new Set();
    for (const user of users) {
      if (!user || typeof user !== "object" || Array.isArray(user)) throw new Error("invalid seed user");
      const normalizedUsername = typeof user.username === "string" ? user.username.trim().toLowerCase() : "";
      if (!normalizedUsername || usernames.has(normalizedUsername)) {
        throw new Error("invalid seed user");
      }
      usernames.add(normalizedUsername);
      let rounds;
      try { rounds = bcrypt.getRounds(user.password); } catch { throw new Error("invalid password hash"); }
      if (!Number.isInteger(rounds) || rounds < 10) throw new Error("password hash is not sufficiently hardened");
    }
    return users;
  } catch {
    throw new Error("The configured user seed is invalid.");
  }
}

// existsSync() is also false when the file cannot be inspected; strict reads must fail instead.
function isStoreMissing(file, strict) {
  return strict ? !fs.statSync(file, { throwIfNoEntry: false }) : !fs.existsSync(file);
}

function loadPendingUploads({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const entries = pendingUploadsRepository.loadPendingUploads({ strict });
      if (Object.keys(entries).length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler uploads pendentes do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      if (!shouldReadJsonFallback()) return {};
    }
  }
  if (isStoreMissing(PENDING_UPLOADS_FILE, strict)) return {};
  const entries = JSON.parse(fs.readFileSync(PENDING_UPLOADS_FILE, "utf-8"));
  return strict ? assertStoreShape(entries) : entries;
}

function savePendingUploads(entries) {
  if (shouldUseDatabase()) pendingUploadsRepository.savePendingUploads(entries);
  if (shouldWriteLegacyJson()) fs.writeFileSync(PENDING_UPLOADS_FILE, JSON.stringify(entries, null, 2));
  broadcastDataChanged("pending");
}

function getDefaultQuarantine() {
  return { items: [] };
}

function loadQuarantine({ strict = false } = {}) {
  if (!fs.existsSync(QUARANTINE_FILE)) return getDefaultQuarantine();
  try {
    const entries = JSON.parse(fs.readFileSync(QUARANTINE_FILE, "utf-8"));
    if (strict && (!entries || Array.isArray(entries) || typeof entries !== "object" || !Array.isArray(entries.items))) {
      throw new Error("Quarantine store has an invalid shape");
    }
    const items = Array.isArray(entries?.items) ? entries.items : [];
    if (strict) assertStoreShape(items, { list: true });
    return { items };
  } catch (error) {
    if (strict) throw error;
    console.error("Falha ao ler quarentena:", sanitizeLogValue(error.message));
    return getDefaultQuarantine();
  }
}

function saveQuarantine(entries) {
  const normalized = { items: Array.isArray(entries?.items) ? entries.items : [] };
  fs.writeFileSync(QUARANTINE_FILE, JSON.stringify(normalized, null, 2));
  broadcastDataChanged("quarantine");
}

function getDefaultFolders() {
  return [
    {
      id: ROOT_FOLDER_ID,
      name: "Arquivos atuais",
      createdBy: "sistema",
      createdAt: new Date().toISOString(),
      allowedUsers: [],
      isRoot: true,
    },
  ];
}

function loadFolders({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const folders = foldersRepository.loadFolders();
      const jsonHasFolders = shouldReadJsonFallback() && !isStoreMissing(FOLDERS_FILE, strict);
      if (folders.length > 1 || !jsonHasFolders) return folders;
    } catch (error) {
      console.error("Falha ao ler pastas do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      if (dbConfig.isStrictSyncModeObserved() || error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") {
        throw Object.assign(new Error("Strict SQLite folders unavailable", { cause: error }), {
          code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
        });
      }
      if (!shouldReadJsonFallback()) return getDefaultFolders();
    }
  }
  if (isStoreMissing(FOLDERS_FILE, strict)) return getDefaultFolders();
  const folders = JSON.parse(fs.readFileSync(FOLDERS_FILE, "utf-8"));
  if (strict) return assertStoreShape(folders, { list: true });
  return Array.isArray(folders) ? folders : getDefaultFolders();
}

function saveFolders(folders) {
  if (shouldUseDatabase()) foldersRepository.saveFolders(folders);
  if (shouldWriteLegacyJson()) fs.writeFileSync(FOLDERS_FILE, JSON.stringify(folders, null, 2));
  broadcastDataChanged("folders");
}

function loadFilePermissions({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const entries = filePermissionsRepository.loadFilePermissions({ strict });
      if (Object.keys(entries).length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler permissoes do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      if (!shouldReadJsonFallback()) return {};
    }
  }
  try {
    if (isStoreMissing(FILE_PERMISSIONS_FILE, strict)) return {};
    const entries = JSON.parse(fs.readFileSync(FILE_PERMISSIONS_FILE, "utf-8"));
    if (strict) return assertStoreShape(entries);
    return entries && typeof entries === "object" && !Array.isArray(entries) ? entries : {};
  } catch (error) {
    console.error("Falha ao ler permissoes de arquivos:", sanitizeLogValue(error.message));
    if (strict) throw error;
    return {};
  }
}

function saveFilePermissions(entries) {
  if (shouldUseDatabase()) filePermissionsRepository.saveFilePermissions(entries);
  if (shouldWriteLegacyJson()) fs.writeFileSync(FILE_PERMISSIONS_FILE, JSON.stringify(entries, null, 2));
  broadcastDataChanged("permissions");
}

function loadFileExpirations() {
  if (shouldUseDatabase()) {
    try {
      const entries = fileExpirationsRepository.loadFileExpirations();
      if (Object.keys(entries).length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler expiracoes do SQLite:", sanitizeLogValue(error.message));
      if (!shouldReadJsonFallback()) return {};
    }
  }
  if (!fs.existsSync(FILE_EXPIRATIONS_FILE)) return {};

  try {
    const entries = JSON.parse(fs.readFileSync(FILE_EXPIRATIONS_FILE, "utf-8"));
    return entries && typeof entries === "object" && !Array.isArray(entries) ? entries : {};
  } catch (error) {
    console.error("Falha ao ler expiracoes de arquivos:", sanitizeLogValue(error.message));
    return {};
  }
}

function saveFileExpirations(entries) {
  if (shouldUseDatabase()) fileExpirationsRepository.saveFileExpirations(entries);
  if (shouldWriteLegacyJson()) fs.writeFileSync(FILE_EXPIRATIONS_FILE, JSON.stringify(entries, null, 2));
  broadcastDataChanged("expirations");
}

function loadFileVersions({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const entries = fileVersionsRepository.loadFileVersions({ strict });
      if (Object.keys(entries).length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler versoes do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      if (!shouldReadJsonFallback()) return {};
    }
  }
  try {
    if (isStoreMissing(FILE_VERSIONS_FILE, strict)) return {};
    const entries = JSON.parse(fs.readFileSync(FILE_VERSIONS_FILE, "utf-8"));
    if (strict) return assertStoreShape(entries);
    return entries && typeof entries === "object" && !Array.isArray(entries) ? entries : {};
  } catch (error) {
    console.error("Falha ao ler versoes de arquivos:", sanitizeLogValue(error.message));
    if (strict) throw error;
    return {};
  }
}

function saveFileVersions(entries, { tolerateLegacyJsonMirrorFailure = false } = {}) {
  if (shouldUseDatabase()) fileVersionsRepository.saveFileVersions(entries);
  if (shouldWriteLegacyJson()) {
    try {
      fs.writeFileSync(FILE_VERSIONS_FILE, JSON.stringify(entries, null, 2));
    } catch (error) {
      if (!shouldUseDatabase() || !tolerateLegacyJsonMirrorFailure) throw error;
      console.error("Falha ao atualizar espelho JSON das versoes:", sanitizeLogValue(error.message));
    }
  }
  broadcastDataChanged("versions");
}

function loadEncryptedFiles({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const entries = encryptedFilesRepository.loadEncryptedFiles({ strict });
      if (Object.keys(entries).length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler criptografia do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      if (!shouldReadJsonFallback()) return {};
    }
  }
  try {
    if (isStoreMissing(ENCRYPTED_FILES_FILE, strict)) return {};
    const entries = JSON.parse(fs.readFileSync(ENCRYPTED_FILES_FILE, "utf-8"));
    if (strict) return assertStoreShape(entries);
    return entries && typeof entries === "object" && !Array.isArray(entries) ? entries : {};
  } catch (error) {
    console.error("Falha ao ler metadados de criptografia:", sanitizeLogValue(error.message));
    if (strict) throw error;
    return {};
  }
}

function saveEncryptedFiles(entries) {
  if (shouldUseDatabase()) encryptedFilesRepository.saveEncryptedFiles(entries);
  if (shouldWriteLegacyJson()) fs.writeFileSync(ENCRYPTED_FILES_FILE, JSON.stringify(entries, null, 2));
  broadcastDataChanged("encryption");
}

function getDefaultAnalytics() {
  return {
    uploads: [],
    downloads: [],
    logins: [],
    deletions: [],
    approvals: [],
    rejections: [],
    restores: [],
    versionDeletions: [],
  };
}

function normalizeAnalytics(entries = {}) {
  const defaults = getDefaultAnalytics();
  return Object.fromEntries(
    Object.keys(defaults).map((key) => [key, Array.isArray(entries[key]) ? entries[key] : []])
  );
}

function loadAnalytics() {
  if (shouldUseDatabase()) {
    try {
      const entries = analyticsRepository.loadAnalytics();
      const hasEvents = Object.values(entries).some((items) => Array.isArray(items) && items.length);
      if (hasEvents || !shouldReadJsonFallback()) return normalizeAnalytics(entries);
    } catch (error) {
      console.error("Falha ao ler analytics do SQLite:", sanitizeLogValue(error.message));
      if (!shouldReadJsonFallback()) return getDefaultAnalytics();
    }
  }
  if (!fs.existsSync(ANALYTICS_FILE)) return getDefaultAnalytics();

  try {
    return normalizeAnalytics(JSON.parse(fs.readFileSync(ANALYTICS_FILE, "utf-8")));
  } catch (error) {
    console.error("Falha ao ler analytics:", sanitizeLogValue(error.message));
    return getDefaultAnalytics();
  }
}

function saveAnalytics(entries) {
  const normalized = normalizeAnalytics(entries);
  if (shouldUseDatabase()) analyticsRepository.saveAnalytics(normalized);
  if (shouldWriteLegacyJson()) fs.writeFileSync(ANALYTICS_FILE, JSON.stringify(normalized, null, 2));
  broadcastDataChanged("analytics");
}

function invalidateAnalyticsCache() {
  analyticsSummaryCache = null;
}

function cleanOldAnalytics(entries) {
  const cutoff = Date.now() - ANALYTICS_RETENTION_MS;
  let changed = false;
  const dateFields = {
    uploads: "uploadedAt",
    downloads: "downloadedAt",
    logins: "loginAt",
    deletions: "deletedAt",
    approvals: "approvedAt",
    rejections: "rejectedAt",
    restores: "restoredAt",
    versionDeletions: "deletedAt",
  };

  for (const [key, field] of Object.entries(dateFields)) {
    const current = entries[key] || [];
    const filtered = current.filter((item) => {
      const time = new Date(item?.[field]).getTime();
      return Number.isFinite(time) && time >= cutoff;
    });
    if (filtered.length !== current.length) {
      entries[key] = filtered;
      changed = true;
    }
  }

  return changed;
}

function logAnalyticsEvent(type, payload = {}) {
  try {
    const entries = loadAnalytics();
    const now = new Date().toISOString();

    if (type === "upload") {
      entries.uploads.push({
        filename: payload.filename,
        uploadedBy: payload.uploadedBy,
        uploadedAt: payload.uploadedAt || now,
        size: Number(payload.size) || 0,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
        approved: false,
      });
    } else if (type === "approval") {
      const target = [...entries.uploads].reverse().find((item) => (
        item.filename === payload.filename &&
        (item.folderId || ROOT_FOLDER_ID) === (payload.folderId || ROOT_FOLDER_ID) &&
        !item.approved
      ));
      if (target) {
        target.approved = true;
        target.approvedBy = payload.approvedBy;
        target.approvedAt = payload.approvedAt || now;
      }
      entries.approvals.push({
        filename: payload.filename,
        approvedBy: payload.approvedBy,
        approvedAt: payload.approvedAt || now,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    } else if (type === "rejection") {
      entries.rejections.push({
        filename: payload.filename,
        rejectedBy: payload.rejectedBy,
        rejectedAt: payload.rejectedAt || now,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    } else if (type === "download") {
      entries.downloads.push({
        filename: payload.filename,
        downloadedBy: payload.downloadedBy,
        downloadedAt: payload.downloadedAt || now,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    } else if (type === "login") {
      entries.logins.push({
        username: payload.username,
        loginAt: payload.loginAt || now,
        ip: payload.ip || "",
      });
    } else if (type === "deletion") {
      entries.deletions.push({
        filename: payload.filename,
        deletedBy: payload.deletedBy,
        deletedAt: payload.deletedAt || now,
        size: Number(payload.size) || 0,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    } else if (type === "restore") {
      entries.restores.push({
        filename: payload.filename,
        restoredBy: payload.restoredBy,
        restoredAt: payload.restoredAt || now,
        restoredVersion: payload.restoredVersion,
        newVersion: payload.newVersion,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    } else if (type === "versionDeletion") {
      entries.versionDeletions.push({
        filename: payload.filename,
        deletedBy: payload.deletedBy,
        deletedAt: payload.deletedAt || now,
        version: payload.version,
        folderId: payload.folderId || ROOT_FOLDER_ID,
        folderName: payload.folderName || "",
      });
    }

    cleanOldAnalytics(entries);
    saveAnalytics(entries);
    invalidateAnalyticsCache();
  } catch (error) {
    console.error("Falha ao registrar analytics:", sanitizeLogValue(error.message));
  }
}

function persistPublicLinksFile(filePath, entries) {
  const { entries: normalizedEntries } = migratePublicLinkEntries(entries);
  const serializedEntries = serializePublicLinks(normalizedEntries);
  const temporaryPath = `${filePath}.tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  const mode = fs.existsSync(filePath) ? fs.statSync(filePath).mode & 0o777 : 0o600;
  try {
    fs.writeFileSync(temporaryPath, JSON.stringify(serializedEntries, null, 2), { flag: "wx", mode });
    renameSyncWithWindowsEpermRetry(temporaryPath, filePath);
  } catch (error) {
    try { fs.rmSync(temporaryPath, { force: true }); } catch { /* Preserve the write failure. */ }
    throw error;
  }
  return normalizedEntries;
}

function loadPublicLinksFile(filePath) {
  const entries = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  const migration = migratePublicLinkEntries(entries);
  return migration.migrated ? persistPublicLinksFile(filePath, migration.entries) : entries;
}

function publicShareTokenDigest(token) {
  return crypto.createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

function publicShareManagementId(tokenOrDigest, link = null) {
  const value = String(tokenOrDigest || "").replace(/^\$/, "");
  // A capability manager ID is the verifier-key digest, never its bearer secret.
  if (/^C[a-f0-9]{47}$/.test(value)) return publicLinkStorageKey(value).slice(1);
  if (/^C[a-f0-9]{64}$/.test(value)) return value.slice(1);
  if (/^[a-f0-9]{48}$/i.test(value)) return publicShareTokenDigest(value);
  if (/^L[a-f0-9]{64}$/.test(value)) {
    return /^[a-f0-9]{64}$/.test(link?.managementId || "") ? link.managementId : value.slice(1);
  }
  return /^[a-f0-9]{64}$/.test(value) ? value : null;
}

function publicShareAuditId(tokenOrStorageKey) {
  const value = String(tokenOrStorageKey || "");
  if (/^C[a-f0-9]{47}$/.test(value)) return publicLinkStorageKey(value);
  if (/^C[a-f0-9]{64}$/.test(value)) return value;
  return publicShareManagementId(value);
}

function publicLinkJsonKey(tokenOrDigest) {
  const value = String(tokenOrDigest || "");
  const unmarked = value.startsWith("$") ? value.slice(1) : value;
  // Uppercase C is reserved for capabilities; check it before the
  // case-insensitive legacy hexadecimal token pattern.
  if (/^C[a-f0-9]{47}$/.test(unmarked)) return publicLinkStorageKey(unmarked);
  if (/^[a-f0-9]{48}$/i.test(unmarked)) return publicLinkStorageKey(unmarked) || publicShareTokenDigest(unmarked);
  if (/^(?:L|C)?[a-f0-9]{64}$/.test(unmarked)) return unmarked;
  return null;
}

function publicLinkEntryKey(entries, token) {
  if (!entries || typeof entries !== "object") return null;
  const jsonKey = publicLinkJsonKey(token);
  if (!jsonKey) return null;
  const markedKey = `$${token}`;
  if (Object.hasOwn(entries, markedKey)) return markedKey;
  if (Object.hasOwn(entries, token)) return token;
  const storageKey = publicLinkStorageKey(token);
  if (storageKey && Object.hasOwn(entries, storageKey)) return storageKey;
  if (/^[a-f0-9]{48}$/i.test(token || "")) {
    const legacyDigest = publicShareTokenDigest(token);
    if (Object.hasOwn(entries, legacyDigest)) return legacyDigest;
  }
  return jsonKey && Object.hasOwn(entries, jsonKey) ? jsonKey : null;
}

function publicLinkEntry(entries, token) {
  const key = publicLinkEntryKey(entries, token);
  return key ? entries[key] : null;
}

function setPublicLinkEntry(entries, token, link) {
  if (!entries || typeof entries !== "object" || !publicLinkJsonKey(token)) return false;
  // The marker keeps attacker-controlled tokens away from object prototype properties.
  entries[`$${token}`] = link;
  return true;
}

function encryptSharePasswordSessionToken(token) {
  if (!/^C[a-f0-9]{47}$/.test(token || "")) return null;
  const transitionUntil = Date.now() + SHARE_PASSWORD_SESSION_MS;
  const key = crypto.createHash("sha256")
    .update("rootark:share-password-session-transition-key:v1\0", "utf8")
    .update(String(JWT_SECRET), "utf8")
    .digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(`rootark:share-password-session-transition:v1\0${transitionUntil}`, "utf8"));
  const ciphertext = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return {
    version: 1,
    transitionUntil,
    iv: iv.toString("base64url"),
    tag: cipher.getAuthTag().toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
  };
}

function decryptSharePasswordSessionToken(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)
    || envelope.version !== 1 || !Number.isSafeInteger(envelope.transitionUntil)
    || envelope.transitionUntil <= Date.now()
    || typeof envelope.iv !== "string" || typeof envelope.tag !== "string"
    || typeof envelope.ciphertext !== "string") return null;
  try {
    const iv = Buffer.from(envelope.iv, "base64url");
    const tag = Buffer.from(envelope.tag, "base64url");
    const ciphertext = Buffer.from(envelope.ciphertext, "base64url");
    if (iv.length !== 12 || tag.length !== 16 || ciphertext.length !== 48
      || iv.toString("base64url") !== envelope.iv
      || tag.toString("base64url") !== envelope.tag
      || ciphertext.toString("base64url") !== envelope.ciphertext) return null;
    const key = crypto.createHash("sha256")
      .update("rootark:share-password-session-transition-key:v1\0", "utf8")
      .update(String(JWT_SECRET), "utf8")
      .digest();
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(Buffer.from(`rootark:share-password-session-transition:v1\0${envelope.transitionUntil}`, "utf8"));
    decipher.setAuthTag(tag);
    const token = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    return /^C[a-f0-9]{47}$/.test(token)
      ? { token, transitionUntil: envelope.transitionUntil }
      : null;
  } catch {
    return null;
  }
}

function withSharePasswordSessionTokenTransition(token, link) {
  if (!/^C[a-f0-9]{47}$/.test(token || "") || link?.shareKind !== "capability-v1"
    || !(link.passwordHash || link.password_hash)) return link;
  const previous = decryptSharePasswordSessionToken(link.passwordSessionTokenTransition);
  if (previous?.token === token) return link;
  // The prior password-session MAC used the bearer; keep its verifier input encrypted while old cookies expire.
  const transition = encryptSharePasswordSessionToken(token);
  if (!transition) return link;
  const { passwordSessionTokenTransition, ...metadata } = link;
  return { ...metadata, passwordSessionTokenTransition: transition };
}

function serializePublicLinks(entries) {
  return Object.fromEntries(Object.entries(entries || {}).flatMap(([tokenOrDigest, link]) => {
    const key = publicLinkJsonKey(tokenOrDigest);
    if (!key) return [];
    const token = tokenOrDigest.startsWith("$") ? tokenOrDigest.slice(1) : tokenOrDigest;
    return [[key, withSharePasswordSessionTokenTransition(token, link)]];
  }));
}

function writePublicLinksJson(entries) {
  persistPublicLinksFile(PUBLIC_LINKS_FILE, entries);
}
function loadPublicLinks({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      const entries = publicLinksRepository.loadPublicLinks({ strict });
      if (!shouldReadJsonFallback() || isStoreMissing(PUBLIC_LINKS_FILE, strict)) return entries;

      let fallbackEntries;
      try {
        fallbackEntries = loadPublicLinksFile(PUBLIC_LINKS_FILE);
        if (strict) assertStoreShape(fallbackEntries);
      } catch (error) {
        console.error("Falha ao ler links publicos JSON de fallback:", sanitizeLogValue(error.message));
        if (strict) throw error;
        return entries;
      }

      let recordedTokens;
      let revokedJsonKeys;
      try {
        const candidates = Object.keys(fallbackEntries || {}).filter((token) => publicLinkStorageKey(token));
        recordedTokens = publicLinksRepository.getRecordedPublicLinkTokens(candidates);
        revokedJsonKeys = publicLinksRepository.getRevokedPublicLinkJsonKeys();
      } catch (error) {
        console.error("Falha ao reconciliar links publicos JSON com SQLite:", sanitizeLogValue(error.message));
        if (strict) throw error;
        return entries;
      }
      const recordedJsonKeys = new Set([
        ...Object.entries(entries).flatMap(([token, link]) => [
          publicLinkJsonKey(token), publicShareManagementId(token, link),
        ]).filter(Boolean),
        ...revokedJsonKeys,
      ]);
      const unrecordedFallbackEntries = Object.fromEntries(
        Object.entries(fallbackEntries || {}).filter(([token, link]) => {
          const managementId = publicShareManagementId(token, link);
          if (publicLinkStorageKey(token)) {
            return !recordedTokens.has(token) && !(managementId
              && (recordedTokens.has(managementId) || recordedJsonKeys.has(managementId)));
          }
          const jsonKey = publicLinkJsonKey(token);
          return Boolean(jsonKey && !recordedJsonKeys.has(jsonKey)
            && !(managementId && recordedJsonKeys.has(managementId)));
        })
      );
      return { ...unrecordedFallbackEntries, ...entries };
    } catch (error) {
      console.error("Falha ao ler links publicos do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      return {};
    }
  }
  if (isStoreMissing(PUBLIC_LINKS_FILE, strict)) return {};
  const entries = loadPublicLinksFile(PUBLIC_LINKS_FILE);
  return strict ? assertStoreShape(entries) : entries;
}

function loadPublicLinkByToken(token) {
  const storageKey = publicLinkStorageKey(token);
  const storedCapabilityToken = /^C[a-f0-9]{64}$/.test(token || "");
  if (!storageKey || (!/^[a-f0-9]{48}$/i.test(token || "")
    && !/^C[a-f0-9]{47}$/.test(token || "") && !storedCapabilityToken)) return null;
  if (!shouldUseDatabase()) {
    if (storedCapabilityToken) return null;
    return publicLinkEntry(loadPublicLinks(), token);
  }
  try {
    const link = publicLinksRepository.getPublicLinkByToken(token);
    if (link || !shouldReadJsonFallback() || !fs.existsSync(PUBLIC_LINKS_FILE)) return link;
    const fallbackEntries = loadPublicLinksFile(PUBLIC_LINKS_FILE);
    const entryKey = publicLinkEntryKey(fallbackEntries, token);
    if (!fallbackEntries || typeof fallbackEntries !== "object" || !entryKey) return null;
    // A revoked SQLite row is authoritative over a stale JSON fallback entry.
    return publicLinksRepository.getRecordedPublicLinkTokens([token]).has(token)
      ? null : fallbackEntries[entryKey];
  } catch (error) {
    console.error("Falha ao ler link publico pelo token:", sanitizeLogValue(error.message));
    return null;
  }
}

function savePublicLinks(entries = {}, options = {}) {
  const nextEntries = entries && typeof entries === "object" ? entries : {};
  const { entries: normalizedEntries } = migratePublicLinkEntries(nextEntries);
  let removedFallbackEntries = {};
  if (shouldUseDatabase() && shouldReadJsonFallback() && fs.existsSync(PUBLIC_LINKS_FILE)) {
    const priorFallbackEntries = loadPublicLinksFile(PUBLIC_LINKS_FILE);
    const activeJsonKeys = new Set(Object.entries(normalizedEntries).flatMap(([token, link]) => [
      publicLinkJsonKey(token), publicShareManagementId(token, link),
    ]).filter(Boolean));
    removedFallbackEntries = Object.fromEntries(
      Object.entries(priorFallbackEntries || {}).filter(([token]) => {
        const jsonKey = publicLinkJsonKey(token);
        return jsonKey && !activeJsonKeys.has(jsonKey);
      })
    );
  }
  if (shouldUseDatabase()) {
    const repositoryEntries = Object.fromEntries(Object.entries(normalizedEntries).map(([token, link]) => {
      const rawToken = token.startsWith("$") ? token.slice(1) : token;
      const managementId = publicShareManagementId(rawToken, link);
      return [rawToken, withSharePasswordSessionTokenTransition(rawToken, managementId && !link.managementId
        ? { ...link, managementId } : link)];
    }));
    publicLinksRepository.savePublicLinks(repositoryEntries, {
      removedEntries: removedFallbackEntries,
      ...(options.capabilityRevocation
        ? { capabilityRevocation: options.capabilityRevocation } : {}),
    });
  }
  if (shouldWriteLegacyJson()) writePublicLinksJson(normalizedEntries);
  broadcastDataChanged("shares");
}

function incrementPublicLinkViews(shareToken, link, links) {
  if (shouldUseDatabase()) {
    const updatedViews = publicLinksRepository.incrementPublicLinkViews(shareToken, link);
    if (updatedViews !== null) {
      broadcastDataChanged("shares");
      if (shouldWriteLegacyJson() && links) {
        const key = publicLinkEntryKey(links, shareToken);
        if (key) links[key].views = updatedViews;
        writePublicLinksJson(links);
      }
      return updatedViews;
    }
  }

  link.views = (Number(link.views) || 0) + 1;
  savePublicLinks(links);
  return link.views;
}

function loadActionHistory() {
  if (shouldUseDatabase()) {
    try {
      const entries = actionHistoryRepository.loadActionHistory();
      if (entries.length || !shouldReadJsonFallback()) return entries;
    } catch (error) {
      console.error("Falha ao ler historico do SQLite:", sanitizeLogValue(error.message));
      if (!shouldReadJsonFallback()) return [];
    }
  }
  if (!fs.existsSync(ACTION_HISTORY_FILE)) return [];

  try {
    const entries = JSON.parse(fs.readFileSync(ACTION_HISTORY_FILE, "utf-8"));
    return Array.isArray(entries) ? entries : [];
  } catch (error) {
    console.error("Falha ao ler historico de acoes:", sanitizeLogValue(error.message));
    return [];
  }
}

function saveActionHistory(entries) {
  if (shouldUseDatabase()) actionHistoryRepository.saveActionHistory(entries);
  if (shouldWriteLegacyJson()) fs.writeFileSync(ACTION_HISTORY_FILE, JSON.stringify(entries, null, 2));
  broadcastDataChanged("history");
}

const AUDIT_EVENTS = {
  "auth.login.success": { severity: "info" },
  "auth.logout": { severity: "info" },
  "auth.login.failed": { severity: "warning" },
  "auth.login.blocked": { severity: "warning" },
  "auth.login.rate_limited": { severity: "warning" },
  "auth.token.invalid": { severity: "warning" },
  "file.upload": { severity: "info" },
  "upload.scan.clean": { severity: "info" },
  "upload.scan.failed": { severity: "warning" },
  "upload.scan.infected": { severity: "critical" },
  "upload.scan.suspicious": { severity: "warning" },
  "upload.quarantined": { severity: "warning" },
  "sync.burst.paused": { severity: "warning" },
  "sync.recovery.policy_changed": { severity: "warning" },
  "sync.device.resumed": { severity: "info" },
  "sync.device.resume.failed": { severity: "warning" },
  "sync.burst.reviewed": { severity: "info" },
  "quarantine.deleted": { severity: "critical" },
  "file.download": { severity: "info" },
  "file.delete": { severity: "warning" },
  "file.approve": { severity: "info" },
  "file.reject": { severity: "info" },
  "file.rename": { severity: "info" },
  "file.move": { severity: "info" },
  "file.access.denied": { severity: "warning" },
  "file.version.restore": { severity: "warning" },
  "file.version.delete": { severity: "warning" },
  "share.created": { severity: "info" },
  "share.opened": { severity: "info" },
  "share.password.failed": { severity: "warning" },
  "share.downloaded": { severity: "info" },
  "share.expired": { severity: "info" },
  "share.limit_reached": { severity: "warning" },
  "user.created": { severity: "info" },
  "user.updated": { severity: "info" },
  "user.deleted": { severity: "critical" },
  "user.permission.changed": { severity: "critical" },
  "user.password.changed": { severity: "warning" },
  "folder.created": { severity: "info" },
  "folder.deleted": { severity: "warning" },
  "folder.access.changed": { severity: "critical" },
  "account.access.changed": { severity: "critical" },
  "system.startup": { severity: "info" },
  "system.error": { severity: "error" },
  "system.anomaly.detected": { severity: "warning" },
  "backup.created": { severity: "info" },
  "backup.failed": { severity: "error" },
  "backup.deleted": { severity: "warning" },
  "backup.download.blocked": { severity: "warning" },
  "backup.downloaded": { severity: "info" },
  "backup.manifest.viewed": { severity: "info" },
  "backup.restore.started": { severity: "critical" },
  "backup.restore.completed": { severity: "critical" },
  "backup.restore.failed": { severity: "error" },
  "trash.file.moved": { severity: "warning" },
  "trash.folder.moved": { severity: "warning" },
  "trash.file.restored": { severity: "info" },
  "trash.folder.restored": { severity: "info" },
  "trash.file.permanently_deleted": { severity: "critical" },
  "trash.folder.permanently_deleted": { severity: "critical" },
  "trash.emptied": { severity: "critical" },
  "trash.restore.failed": { severity: "error" },
  "trash.delete.failed": { severity: "error" },
  "auth.2fa.disabled": { severity: "critical" },
  "auth.2fa.admin_reset": { severity: "critical" },
  "group.deleted": { severity: "critical" },
  "group.member.added": { severity: "critical" },
  "group.members.changed": { severity: "critical" },
  "file.encryption.access.grant": { severity: "critical" },
  "trash.delete.persistence_failed": { severity: "error" },
  "trash.remote_delete.failed": { severity: "error" },
  "trash.remote_delete.operational_failure": { severity: "error" },
  "webdav.error": { severity: "error" },
  "webdav.move.reconciliation.terminal": { severity: "error" },
  "audit.exported": { severity: "warning" },
  "auth.2fa.enrollment.failed": { severity: "warning" },
  "auth.2fa.disable.failed": { severity: "warning" },
  "auth.login.challenge.failed": { severity: "warning" },
  "auth.login.origin_denied": { severity: "warning" },
  "file.decrypt.failed": { severity: "warning" },
  "file.encryption.access.revoke": { severity: "warning" },
  "group.key_manifest.updated": { severity: "warning" },
  "group.member.removed": { severity: "warning" },
  "group.updated": { severity: "warning" },
  "share.capability_revoked": { severity: "warning" },
  "share.revoked": { severity: "warning" },
  "trash.remote_delete.cancellation_pending": { severity: "warning" },
  "trash.remote_delete.cancelled": { severity: "warning" },
  "webdav.delete": { severity: "warning" },
  "webdav.login.failed": { severity: "warning" },
  "webdav.move.reconciliation.queued": { severity: "warning" },
  "webdav.move.reconciliation.retry": { severity: "warning" },
  "auth.2fa.enabled": { severity: "info" },
  "auth.2fa.enrollment.started": { severity: "info" },
  "auth.login.challenge": { severity: "info" },
  "auth.login.challenge.success": { severity: "info" },
  "file.decrypt": { severity: "info" },
  "group.created": { severity: "info" },
  "share.capability_created": { severity: "info" },
  "trash.remote_delete.completed": { severity: "info" },
  "trash.remote_delete.queued": { severity: "info" },
  "upload.chunk_session.expired": { severity: "info" },
  "webdav.download": { severity: "info" },
  "webdav.list": { severity: "info" },
  "webdav.mkdir": { severity: "info" },
  "webdav.move": { severity: "info" },
  "webdav.move.reconciliation.completed": { severity: "info" },
  "webdav.upload": { severity: "info" },
  "zk_dev.signed_history.append": { severity: "info" },
};

function getDefaultAuditLogs() {
  return { logs: [] };
}

function loadAuditLogs(file = AUDIT_LOGS_FILE, strictJson = false, options = {}) {
  const forAppend = options.forAppend === true;
  const withAppendSource = (entries, legacyJsonFallback = false) => forAppend
    ? { ...entries, legacyJsonFallback }
    : entries;
  if (strictJson) return withAppendSource(auditRepository.readJsonAuditHistory(path.resolve(file)), true);
  if (shouldUseDatabase() && file === AUDIT_LOGS_FILE) {
    try {
      const entries = auditRepository.loadAuditLogs({ forAppend });
      if (entries.logs.length || !shouldReadJsonFallback()) return withAppendSource(entries);
    } catch (error) {
      console.error("Falha ao ler auditoria do SQLite:", sanitizeLogValue(error.message));
      // An enrolled strict audit authority must never be represented as an
      // empty, successful audit history after an integrity/sidecar failure.
      if (["AUDIT_INTEGRITY_FAILED", "AUDIT_HMAC_KEY_INVALID"].includes(error?.code)) {
        throw Object.assign(new Error("Audit history integrity unavailable", { cause: error }), {
          code: error.code,
        });
      }
      if (dbConfig.isStrictSyncModeObserved() || error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE") {
        throw Object.assign(new Error("Strict audit history unavailable", { cause: error }), {
          code: "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE",
        });
      }
      if (!shouldReadJsonFallback()) return withAppendSource(getDefaultAuditLogs());
    }
  }
  if (!fs.existsSync(file)) return withAppendSource(getDefaultAuditLogs());
  try {
    const entries = JSON.parse(fs.readFileSync(file, "utf-8"));
    return withAppendSource({ logs: Array.isArray(entries?.logs) ? entries.logs : [] }, shouldUseDatabase());
  } catch (error) {
    console.error("Falha ao ler audit logs:", sanitizeLogValue(error.message));
    return withAppendSource(getDefaultAuditLogs());
  }
}

function saveAuditLogs(entries, file = AUDIT_LOGS_FILE) {
  const normalized = { logs: Array.isArray(entries?.logs) ? entries.logs : [] };
  if (shouldUseDatabase() && file === AUDIT_LOGS_FILE) auditRepository.saveAuditLogs(normalized);
  if (file !== AUDIT_LOGS_FILE || shouldWriteLegacyJson()) {
    if (shouldUseDatabase()) fs.writeFileSync(file, JSON.stringify(normalized, null, 2));
    else auditRepository.persistJsonAuditFile(normalized, path.resolve(file));
  }
  if (file === AUDIT_LOGS_FILE) broadcastDataChanged("audit");
}

function getAuditActor(req, fallbackUsername = "system") {
  return {
    username: req?.user?.username || fallbackUsername || "system",
    role: req?.user?.role || null,
    ip: getClientIp(req),
    userAgent: req?.headers?.["user-agent"] || null,
  };
}

function getSafeWebDavAuditPath(req) {
  try {
    const pathname = new URL(req.originalUrl || req.url || WEBDAV_PATH, "http://localhost").pathname;
    return pathname.startsWith(WEBDAV_PATH) ? pathname : WEBDAV_PATH;
  } catch {
    return WEBDAV_PATH;
  }
}

function sendWebDavUnauthorized(req, res, reason = "invalid_credentials", status = 401, retryAfter) {
  res.setHeader("WWW-Authenticate", 'Basic realm="Root.ark WebDAV", charset="UTF-8"');
  if (retryAfter) res.setHeader("Retry-After", String(retryAfter));
  auditLog(
    "webdav.login.failed",
    getAuditActor(req, "anonymous"),
    { type: "webdav", id: WEBDAV_PATH },
    "authenticate",
    "failure",
    { reason, method: req.method, path: getSafeWebDavAuditPath(req) }
  );
  res.status(status).send(status === 429 ? "Too many authentication attempts" : "Authentication required");
  return false;
}

const webDavCredentialCache = createWebDavCredentialCache();

async function authenticateWebDavRequest(req, res) {
  if (!req.secure && !isDirectLoopbackWebDavDevelopmentRequest(req)) {
    auditLog(
      "webdav.login.failed",
      getAuditActor(req, "anonymous"),
      { type: "webdav", id: WEBDAV_PATH },
      "authenticate",
      "failure",
      { reason: "insecure_transport", method: req.method, path: getSafeWebDavAuditPath(req) }
    );
    res.status(403).send("HTTPS required");
    return false;
  }
  const header = String(req.headers.authorization || "");
  let username = "";
  let password = "";
  let parseFailure = "";
  if (!header.toLowerCase().startsWith("basic ")) {
    parseFailure = "missing_basic_auth";
  } else {
    try {
      const token = header.slice(6);
      if (!token || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(token)) {
        parseFailure = "malformed_basic_auth";
      } else {
        const credentialBytes = Buffer.from(token, "base64");
        if (credentialBytes.toString("base64") !== token) {
          parseFailure = "malformed_basic_auth";
        } else {
          const decoded = credentialBytes.toString("utf-8");
          if (!Buffer.from(decoded, "utf-8").equals(credentialBytes)) {
            parseFailure = "malformed_basic_auth";
          } else {
            const separator = decoded.indexOf(":");
            if (separator === -1) parseFailure = "malformed_basic_auth";
            else {
              username = decoded.slice(0, separator).trim();
              password = decoded.slice(separator + 1);
            }
          }
        }
      }
    } catch {
      parseFailure = "malformed_basic_auth";
    }
  }

  const security = getLoginSecurityState(req, username, getAuditActor);
  // Recently verified credentials (same hash/sessionVersion, user still enabled) skip bcrypt and the attempt reservation.
  let credentialKey = null;
  let cachedUser = null;
  let credentialVerified = false;
  if (!parseFailure) {
    credentialKey = webDavCredentialCache.keyFor(username, password);
    cachedUser = loadUsers().find((entry) => entry.username === username);
    credentialVerified = webDavCredentialCache.isVerified(credentialKey, cachedUser);
  }
  const rejection = credentialVerified ? null : getLoginRejection(security);
  if (rejection) {
    // A compare for the same credentials may already be in flight (parallel client requests): share its result.
    const pending = !parseFailure ? webDavCredentialCache.getInflight(credentialKey) : null;
    if (!pending) return sendWebDavUnauthorized(req, res, rejection.reason, 429, rejection.retryAfter);
  }
  if (parseFailure) {
    security.ipState.attempts += 1;
    registerFailedLoginAttempt(security.ipState, security.now, security.config);
    registerFailedLoginAttempt(security.usernameState, security.now, security.config);
    return sendWebDavUnauthorized(req, res, parseFailure);
  }

  let user = cachedUser;
  const snapshot = user ? { password: String(user.password || ""), sessionVersion: user.sessionVersion || 0 } : null;
  let reservation = null;
  let passwordOk = credentialVerified;
  if (!credentialVerified) {
    const pending = webDavCredentialCache.getInflight(credentialKey);
    if (pending && user && !user.disabled) {
      // Coalesce with the in-flight compare for identical credentials; no extra reservation.
      passwordOk = await pending;
    } else {
      // Reserve the attempt synchronously before the async compare so concurrent requests count toward the limits.
      reservation = reserveLoginAttempt(security);
      if (user && !user.disabled) {
        const compare = bcrypt.compare(password, snapshot.password).then(Boolean, () => false);
        webDavCredentialCache.setInflight(credentialKey, compare);
        passwordOk = await compare;
      }
    }
    // Re-validate against fresh data after every await: still exists, enabled, same password hash and sessionVersion.
    if (passwordOk) {
      const current = loadUsers().find((entry) => entry.username === username);
      const unchanged = Boolean(current) && !current.disabled && String(current.password || "") === snapshot.password && (current.sessionVersion || 0) === snapshot.sessionVersion;
      if (unchanged) {
        user = current;
        webDavCredentialCache.remember(credentialKey, current);
      } else {
        passwordOk = false;
      }
    }
  }
  if (!user || user.disabled || !passwordOk) {
    reservation?.failure();
    const failureRejection = getLoginRejection(security);
    if (failureRejection && failureRejection.reason !== "rate_limit") {
      return sendWebDavUnauthorized(req, res, failureRejection.reason, 429, failureRejection.retryAfter);
    }
    return sendWebDavUnauthorized(req, res, "invalid_credentials");
  }
  reservation?.success();
  if (reservation) resetLoginUsernameState(security);

  let totpPolicy;
  try {
    totpPolicy = validateTotpPolicy();
  } catch {
    auditLog(
      "webdav.login.failed",
      getAuditActor(req, "anonymous"),
      { type: "webdav", id: WEBDAV_PATH },
      "authenticate",
      "failure",
      { reason: "totp_policy_unavailable", method: req.method, path: getSafeWebDavAuditPath(req) }
    );
    res.status(503).send("Authentication policy unavailable");
    return false;
  }
  if (user.totpEnabled || isTotpRequired(user, totpPolicy)) {
    return sendWebDavUnauthorized(req, res, "totp_required");
  }

  req.user = {
    username: user.username,
    role: user.role,
    permissions: normalizeUserPermissions(user),
    sessionVersion: user.sessionVersion || 0,
  };
  return true;
}

function parseWebDavSegments(req) {
  const pathname = new URL(req.originalUrl || req.url || WEBDAV_PATH, "http://localhost").pathname;
  if (!isWebDavRequestPath(pathname)) return null;

  const suffix = pathname.slice(WEBDAV_PATH.length).replace(/^\/+|\/+$/g, "");
  if (!suffix) return [];

  return suffix.split("/").map((segment) => {
    let decoded = segment;
    for (let index = 0; index < 3; index += 1) {
      let next;
      try {
        next = decodeURIComponent(decoded);
      } catch {
        throw new Error("Caminho WebDAV invalido");
      }
      if (next === decoded) break;
      decoded = next;
    }
    if (
      !decoded ||
      decoded === "." ||
      decoded === ".." ||
      decoded.includes("/") ||
      decoded.includes("\\") ||
      decoded.includes("\0") ||
      hasWindowsStreamSyntax(decoded)
    ) {
      throw new Error("Caminho WebDAV invalido");
    }
    return decoded;
  });
}

function archiveAuditLogs(logs, strictJson = false, options = {}) {
  if (!logs.length) return;
  if (shouldUseDatabase()) {
    // The FULL-synchronous private audit sidecar is the durable archive in
    // SQLite mode. Never also append its contents to the legacy JSON archive.
    auditRepository.archiveAuditLogs(logs, options);
    return;
  }
  auditRepository.appendJsonArchiveLogs(logs);
}

function appendAuditLog(log) {
  if (!shouldUseDatabase()) {
    return auditRepository.withJsonAuditLock(() => appendAuditLogUnlocked(log, false));
  }
  return appendAuditLogUnlocked(log, true);
}

function appendAuditLogBatch(logs) {
  if (!Array.isArray(logs)) throw new TypeError("Audit events must be an array");
  if (!logs.length) return [];
  if (!shouldUseDatabase()) {
    return auditRepository.withJsonAuditLock(() => appendAuditLogBatchUnlocked(logs, false));
  }
  return appendAuditLogBatchUnlocked(logs, true);
}

function appendAuditLogBatchUnlocked(logs, sqliteAudit) {
  if (sqliteAudit && auditRepository.deferIfStrictSyncWriter(logs[0])) {
    for (const log of logs.slice(1)) auditRepository.deferAuditLog(log);
    broadcastDataChanged("audit");
    return logs.map(({ id }) => id);
  }

  const entries = loadAuditLogs(AUDIT_LOGS_FILE, !sqliteAudit, { forAppend: sqliteAudit });
  const known = new Map(entries.logs.map((entry) => [entry?.id, entry]));
  const additions = [];
  for (const log of logs) {
    const existing = known.get(log.id);
    if (existing) {
      if (!sqliteAudit && JSON.stringify(existing) !== JSON.stringify(log)) {
        throw new Error("Audit event identity collision");
      }
      continue;
    }
    known.set(log.id, log);
    additions.push(log);
  }
  if (!additions.length) {
    if (sqliteAudit) {
      auditRepository.appendAuditLogs(entries.legacyJsonFallback ? [...entries.logs, ...logs] : logs);
    }
    return logs.map(({ id }) => id);
  }

  const cutoff = Date.now() - AUDIT_RETENTION_MS;
  const expired = [];
  const retained = entries.logs.filter((entry) => {
    const time = new Date(entry.timestamp).getTime();
    if (Number.isFinite(time) && time >= cutoff) return true;
    if (sqliteAudit) expired.push(entry);
    return false;
  });
  retained.push(...additions);
  if (retained.length > MAX_AUDIT_LOGS) {
    expired.push(...retained.slice(0, retained.length - MAX_AUDIT_LOGS));
    entries.logs = retained.slice(-MAX_AUDIT_LOGS);
  } else {
    entries.logs = retained;
  }

  try {
    if (sqliteAudit) {
      archiveAuditLogs(expired, false, { appendOnly: true });
      auditRepository.appendAuditLogs(entries.legacyJsonFallback ? [...entries.logs, ...logs] : logs);
      if (shouldWriteLegacyJson()) fs.writeFileSync(AUDIT_LOGS_FILE, JSON.stringify({ logs: entries.logs }, null, 2));
      broadcastDataChanged("audit");
    } else {
      archiveAuditLogs(expired, false);
      saveAuditLogs(entries);
    }
  } catch (error) {
    const busyCodes = ["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"];
    const writerContention = busyCodes.includes(error?.code) || error?.auditWriterBusy === true
      || (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE"
        && (error?.cause?.auditWriterBusy === true || busyCodes.includes(error?.cause?.code)));
    if (!sqliteAudit || !writerContention) throw error;
    for (const log of logs) auditRepository.deferAuditLog(log);
    broadcastDataChanged("audit");
  }
  return logs.map(({ id }) => id);
}

function appendAuditLogUnlocked(log, sqliteAudit) {
  // The strict Sync account fence reserves the main SQLite writer across
  // physical durability. Persist this event to the independent FULL sidecar
  // first so a failed login during that window cannot lose its audit trail.
  if (sqliteAudit && auditRepository.deferIfStrictSyncWriter(log)) {
    broadcastDataChanged("audit");
    return;
  }
  const entries = loadAuditLogs(AUDIT_LOGS_FILE, !sqliteAudit, { forAppend: sqliteAudit });
  const existing = entries.logs.find((entry) => entry?.id === log.id);
  if (existing) {
    if (JSON.stringify(existing) !== JSON.stringify(log)) throw new Error("Audit event identity collision");
    return;
  }
  const cutoff = Date.now() - AUDIT_RETENTION_MS;
  const expired = [];
  const retained = entries.logs.filter((entry) => {
    const time = new Date(entry.timestamp).getTime();
    if (Number.isFinite(time) && time >= cutoff) return true;
    // JSON mode historically drops expired records. SQLite must archive them
    // durably before retention; monotonic UPSERT otherwise keeps them forever.
    if (sqliteAudit) expired.push(entry);
    return false;
  });

  retained.push(log);
  if (retained.length > MAX_AUDIT_LOGS) {
    expired.push(...retained.slice(0, retained.length - MAX_AUDIT_LOGS));
    entries.logs = retained.slice(-MAX_AUDIT_LOGS);
  } else {
    entries.logs = retained;
  }

  try {
    if (sqliteAudit) {
      archiveAuditLogs(expired, !sqliteAudit, { appendOnly: sqliteAudit });
      auditRepository.appendAuditLogs(entries.legacyJsonFallback ? entries.logs : [log]);
      if (shouldWriteLegacyJson()) fs.writeFileSync(AUDIT_LOGS_FILE, JSON.stringify({ logs: entries.logs }, null, 2));
      broadcastDataChanged("audit");
    } else {
      archiveAuditLogs(expired, !sqliteAudit, { appendOnly: sqliteAudit });
      saveAuditLogs(entries);
    }
  } catch (error) {
    // The backup can acquire BEGIN IMMEDIATE after our initial writer probe.
    // Keep the failed login durable in the FULL sidecar if this last main
    // write lost the race; never mask schema, integrity or journal failures.
    const busyCodes = ["SQLITE_BUSY", "SQLITE_LOCKED", "SQLITE_BUSY_SNAPSHOT"];
    const writerContention = busyCodes.includes(error?.code) || error?.auditWriterBusy === true
      || (error?.code === "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE"
        && (error?.cause?.auditWriterBusy === true || busyCodes.includes(error?.cause?.code)));
    if (!sqliteAudit || !writerContention) {
      throw error;
    }
    auditRepository.deferAuditLog(log);
    broadcastDataChanged("audit");
  }
}

function createAuditLogRecord(eventType, actor, target, action, result, details = {}, options = {}) {
  if (options?.id !== undefined
    && (typeof options.id !== "string" || !options.id || options.id.length > 128)) {
    throw new TypeError("Invalid audit event ID");
  }
  const log = {
    id: options?.id || crypto.randomUUID(),
    timestamp: options?.timestamp || new Date().toISOString(),
    eventType: sanitizeAuditValue(eventType, 120),
    severity: AUDIT_EVENTS[eventType]?.severity || "info",
    actor: sanitizeAuditValue({
      username: actor?.username || "system",
      role: actor?.role || null,
      ...(Number.isSafeInteger(actor?.sessionVersion) && actor.sessionVersion >= 0
        ? { sessionVersion: actor.sessionVersion } : {}),
      ip: actor?.ip || null,
      userAgent: actor?.userAgent || null,
    }),
    target: target ? sanitizeAuditValue(target) : null,
    action: sanitizeAuditValue(action, 120),
    result: result === "failure" || result === "partial" ? result : "success",
    details: sanitizeAuditValue(details),
  };
  return log;
}

function auditLog(eventType, actor, target, action, result, details = {}, options = {}) {
  const log = createAuditLogRecord(eventType, actor, target, action, result, details, options);
  appendAuditLog(log);
  if (log.severity === "critical" || log.severity === "error") {
    console.error(`[AUDIT ${log.severity.toUpperCase()}]`, {
      id: log.id,
      timestamp: log.timestamp,
      eventType: log.eventType,
      severity: log.severity,
      result: log.result,
    });
  }
  return log.id;
}

function auditLogBatch(events) {
  if (!Array.isArray(events)) throw new TypeError("Audit event batch must be an array");
  const logs = events.map(({ eventType, actor, target, action, result, details, options }) =>
    createAuditLogRecord(eventType, actor, target, action, result, details, options));
  appendAuditLogBatch(logs);
  for (const log of logs) {
    if (log.severity === "critical" || log.severity === "error") {
      console.error(`[AUDIT ${log.severity.toUpperCase()}]`, {
        id: log.id,
        timestamp: log.timestamp,
        eventType: log.eventType,
        severity: log.severity,
        result: log.result,
      });
    }
  }
  return logs.map(({ id }) => id);
}

function addActionHistory(action, fileName, actor, details = {}) {
  try {
    const entries = loadActionHistory();

    entries.unshift({
      id: crypto.randomUUID(),
      action,
      fileName,
      actor: actor || "sistema",
      timestamp: new Date().toISOString(),
      details,
    });

    saveActionHistory(entries.slice(0, MAX_ACTION_HISTORY_ENTRIES));
  } catch (error) {
    console.error("Falha ao registrar historico de acoes:", sanitizeLogValue(error.message));
  }
}

function cleanupExpiredPublicLinks(entries = loadPublicLinks()) {
  const now = Date.now();
  let changed = false;

  for (const [token, link] of Object.entries(entries)) {
    const expiresAt = new Date(link.expiresAt).getTime();
    const maxViews = Number(link.maxViews) || 0;
    const views = Number(link.views) || 0;
    const activeViewers = cleanupShareViewers(link, now);
    if (activeViewers.changed) changed = true;

    if (
      !Number.isFinite(expiresAt) ||
      expiresAt <= now ||
      (maxViews > 0 && views >= maxViews && Object.keys(activeViewers.viewers).length === 0)
    ) {
      delete entries[token];
      changed = true;
    }
  }

  if (changed) savePublicLinks(entries);
  return entries;
}

function removePublicLinksForFile(fileName, folderId = null) {
  const entries = loadPublicLinks();
  let changed = false;

  for (const [token, link] of Object.entries(entries)) {
    const sameFolder = !folderId || (link.folderId || ROOT_FOLDER_ID) === folderId;
    if (link.fileName === fileName && sameFolder) {
      delete entries[token];
      changed = true;
    }
  }

  if (changed) savePublicLinks(entries);
}

function renamePublicLinksForFile(oldName, newName, folderId = null) {
  const entries = loadPublicLinks();
  let changed = false;

  for (const link of Object.values(entries)) {
    const sameFolder = !folderId || (link.folderId || ROOT_FOLDER_ID) === folderId;
    if (link.fileName === oldName && sameFolder) {
      link.fileName = newName;
      changed = true;
    }
  }

  if (changed) savePublicLinks(entries);
}

function movePublicLinksForFile(oldName, newName, fromFolderId, toFolderId) {
  const entries = loadPublicLinks();
  let changed = false;

  for (const link of Object.values(entries)) {
    if (link.fileName === oldName && (link.folderId || ROOT_FOLDER_ID) === fromFolderId) {
      link.fileName = newName;
      link.folderId = toFolderId;
      changed = true;
    }
  }

  if (changed) savePublicLinks(entries);
}

function removePublicLinksForFolder(folderId) {
  const entries = loadPublicLinks();
  let changed = false;

  for (const [token, link] of Object.entries(entries)) {
    if ((link.folderId || ROOT_FOLDER_ID) === folderId) {
      delete entries[token];
      changed = true;
    }
  }

  if (changed) savePublicLinks(entries);
}

const SHARE_OPERATIONS = ["view", "preview", "download"];

// Creation input: absent means all operations (backward compatible); present must be a non-empty, unique subset.
function normalizeSharePermissionsInput(rawValue) {
  if (rawValue === undefined) return [...SHARE_OPERATIONS];
  if (!Array.isArray(rawValue) || rawValue.length === 0) return null;
  if (!rawValue.every((item) => typeof item === "string" && SHARE_OPERATIONS.includes(item))) return null;
  if (new Set(rawValue).size !== rawValue.length) return null;
  return SHARE_OPERATIONS.filter((operation) => rawValue.includes(operation));
}

// Links with no permissions field are pre-migration legacy links (all operations). Every new link stores an explicit array,
// and null or any other non-array value fails closed as no operations.
function getShareLinkPermissions(link) {
  if (!link || typeof link !== "object") return [];
  if (link.permissions === undefined) return [...SHARE_OPERATIONS];
  if (!Array.isArray(link.permissions)) return [];
  return link.permissions.filter((operation) => SHARE_OPERATIONS.includes(operation));
}

function getShareExpirationMinutes(rawValue) {
  const minutes = Number(rawValue);
  if (!Number.isFinite(minutes)) return null;

  const rounded = Math.floor(minutes);
  if (rounded < 1 || rounded > MAX_SHARE_EXPIRATION_MINUTES) return null;

  return rounded;
}

function getShareMaxViews(rawValue) {
  const views = Number(rawValue);
  if (!Number.isFinite(views)) return 0;

  const rounded = Math.floor(views);
  if (rounded < 0 || rounded > MAX_SHARE_VIEWS) return null;

  return rounded;
}

function getShareMaxDownloads(rawValue) {
  const downloads = Number(rawValue);
  if (!Number.isFinite(downloads)) return 0;

  const rounded = Math.floor(downloads);
  if (rounded < 0 || rounded > MAX_SHARE_DOWNLOADS) return null;

  return rounded;
}

// New capabilities default to one use per counter. Unlimited access requires
// an explicit integer zero; malformed values must never become unlimited.
function getCapabilityShareLimit(body, key, maximum) {
  if (!Object.hasOwn(body, key)) return 1;
  const rawValue = body[key];
  if (typeof rawValue === "string") {
    if (!/^\d+$/.test(rawValue)) return null;
  } else if (typeof rawValue === "number") {
    const lexeme = body[capabilityQuotaLexemes]?.[key];
    if (typeof lexeme !== "string" || !/^(?:0|[1-9]\d*)$/.test(lexeme)) return null;
  } else {
    return null;
  }
  const value = Number(rawValue);
  if (!Number.isSafeInteger(value) || value < 0 || value > maximum) return null;
  return value;
}

function getSharePassword(password) {
  const value = typeof password === "string" ? password.trim() : "";
  if (!value) return null;
  if (value.length < 8 || value.length > 128) return undefined;
  return value;
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function hasSharePassword(link) {
  return Boolean(link?.passwordHash || link?.password_hash);
}

function shareCookieId(req, token) {
  if (req?.capabilityAlias) return req.capabilityAlias;
  return crypto.createHash("sha256").update(String(token || ""), "utf8").digest("hex");
}

function shareRouteId(req, token) {
  return req?.capabilityAlias || token;
}

function getSharePasswordCookieName(token, req = null) {
  return `rootark_share_pwd_${shareCookieId(req, token)}`;
}

function getSharePasswordSessionMac(token, passwordHash, expiresAtMs) {
  return makeSharePasswordSessionMac(JWT_SECRET, token, passwordHash, expiresAtMs);
}

function setSharePasswordCookie(req, res, token, link) {
  const passwordHash = link?.passwordHash || link?.password_hash || null;
  const linkExpiresAtMs = new Date(link?.expiresAt).getTime();
  const expiresAtMs = Math.min(Date.now() + SHARE_PASSWORD_SESSION_MS, linkExpiresAtMs);
  if (!passwordHash || !Number.isFinite(linkExpiresAtMs) || expiresAtMs <= Date.now()) return;

  const mac = getSharePasswordSessionMac(shareRouteId(req, token), passwordHash, expiresAtMs).toString("base64url");
  res.cookie(getSharePasswordCookieName(token, req), `v2.${expiresAtMs}.${mac}`, {
    httpOnly: true,
    sameSite: req.capabilityAlias ? "strict" : "lax",
    secure: isShareCookieSecure(req),
    expires: new Date(expiresAtMs),
  });
}

function hasValidSharePasswordSession(req, token, link) {
  if (!hasSharePassword(link)) return true;

  let cookieValue = "";
  try {
    cookieValue = getCookieValue(req, getSharePasswordCookieName(token, req));
    if (!cookieValue && !req?.capabilityAlias && /^[a-f0-9]{48}$/i.test(token || "")) {
      cookieValue = getCookieValue(req, `rootark_share_pwd_${token}`);
    }
  } catch {
    return false;
  }

  const match = /^v([12])\.(\d{1,16})\.([A-Za-z0-9_-]{43})$/.exec(cookieValue);
  if (!match) return false;

  const version = Number(match[1]);
  const expiresAtMs = Number(match[2]);
  const linkExpiresAtMs = new Date(link.expiresAt).getTime();
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now() || !Number.isFinite(linkExpiresAtMs) || expiresAtMs > linkExpiresAtMs) {
    return false;
  }

  const providedMac = Buffer.from(match[3], "base64url");
  if (providedMac.length !== 32 || providedMac.toString("base64url") !== match[3]) return false;

  const passwordHash = link.passwordHash || link.password_hash;
  const expectedMacs = version === 1
    ? [
      getLegacySharePasswordSessionMac(JWT_SECRET, token, passwordHash, expiresAtMs),
      getLegacySharePasswordSessionMac(JWT_SECRET, shareRouteId(req, token), passwordHash, expiresAtMs),
    ]
    : [
      getSharePasswordSessionMac(shareRouteId(req, token), passwordHash, expiresAtMs),
      getSharePasswordSessionMac(token, passwordHash, expiresAtMs),
    ];
  if (expectedMacs.some((expectedMac) => crypto.timingSafeEqual(providedMac, expectedMac))) return true;
  if (!req?.capabilityAlias || link.shareKind !== "capability-v1") return false;

  const transition = decryptSharePasswordSessionToken(link.passwordSessionTokenTransition);
  if (!transition || expiresAtMs > transition.transitionUntil) return false;
  const transitionMac = version === 1
    ? getLegacySharePasswordSessionMac(JWT_SECRET, transition.token, passwordHash, expiresAtMs)
    : getSharePasswordSessionMac(transition.token, passwordHash, expiresAtMs);
  return crypto.timingSafeEqual(providedMac, transitionMac);
}

function getShareFailurePage(message = "Este link nao esta disponivel.") {
  const safeMessage = escapeHtml(message);
  return `<!doctype html>
<html lang="pt-BR">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <link rel="icon" href="/assets/logo.svg" type="image/svg+xml" />
    <meta name="robots" content="noindex, nofollow, noarchive" />
    <title>Root.ark - Link indisponivel</title>
    <style>
      body{min-height:100vh;margin:0;display:grid;place-items:center;background:#020202;color:#fff;font-family:Arial,sans-serif}
      .card{width:min(460px,calc(100% - 32px));padding:26px;border:1px solid #044879;border-radius:18px;background:#111012;text-align:center;box-shadow:0 24px 80px rgba(0,0,0,.45)}
      h1{margin:0 0 10px;font-size:2rem} p{color:#b8b8b8;line-height:1.5}
    </style>
  </head>
  <body><main class="card"><h1>ROOT.ark</h1><p>${safeMessage}</p></main></body>
</html>`;
}

function getTemporaryExpiresAt(rawValue) {
  if (rawValue === null || rawValue === undefined || rawValue === "" || rawValue === false) {
    return null;
  }

  const date = new Date(rawValue);
  const timestamp = date.getTime();
  const now = Date.now();

  if (!Number.isFinite(timestamp) || timestamp <= now || timestamp - now > MAX_TEMPORARY_EXPIRATION_MS) {
    return undefined;
  }

  return date.toISOString();
}

function getTemporaryExpirationFromBody(body = {}) {
  if (body.temporary === false || body.expiresAt === null) return null;
  if (body.expiresAt !== undefined) return getTemporaryExpiresAt(body.expiresAt);

  const amount = Number(body.durationAmount);
  const unit = String(body.durationUnit || "").toLowerCase();
  if (body.durationAmount === undefined && body.durationUnit === undefined) return null;
  if (!Number.isFinite(amount) || amount <= 0) return undefined;

  const multiplier = unit.startsWith("day") || unit === "dias" || unit === "dia"
    ? 24 * 60 * 60 * 1000
    : 60 * 60 * 1000;
  const durationMs = Math.floor(amount) * multiplier;

  if (durationMs <= 0 || durationMs > MAX_TEMPORARY_EXPIRATION_MS) return undefined;
  return new Date(Date.now() + durationMs).toISOString();
}

function isShareViewerId(viewerId) {
  return typeof viewerId === "string" && /^[a-f0-9]{32}$/.test(viewerId);
}

function cleanupShareViewers(link, now = Date.now()) {
  const viewers = link.activeViewers && typeof link.activeViewers === "object" ? link.activeViewers : {};
  let changed = false;

  for (const [viewerId, viewer] of Object.entries(viewers)) {
    if (!isShareViewerId(viewerId)) {
      delete viewers[viewerId];
      changed = true;
      continue;
    }
    const expiresAt = new Date(viewer?.expiresAt).getTime();
    if (!Number.isFinite(expiresAt) || expiresAt <= now) {
      delete viewers[viewerId];
      changed = true;
    }
  }

  link.activeViewers = viewers;
  return { viewers, changed };
}

function getCookieValue(req, name) {
  const cookies = String(req.headers.cookie || "").split(";");

  for (const cookie of cookies) {
    const [rawKey, ...rawValue] = cookie.trim().split("=");
    if (rawKey === name) {
      return decodeURIComponent(rawValue.join("="));
    }
  }

  return "";
}

function setShareViewerCookie(req, res, token, viewerId, expiresAt) {
  const maxAge = Math.max(1, Math.min(SHARE_VIEW_SESSION_MS, expiresAt - Date.now()));
  res.cookie(`rootark_share_${shareCookieId(req, token)}`, viewerId, {
    httpOnly: true,
    sameSite: "strict",
    secure: isShareCookieSecure(req),
    maxAge,
  });
}

function setShareDownloadReceiptCookie(req, res, token) {
  const alias = shareCookieId(req, token);
  res.cookie(`rootark_share_dl_${alias}`, crypto.randomBytes(16).toString("base64url"), {
    httpOnly: false,
    sameSite: "strict",
    secure: isShareCookieSecure(req),
    maxAge: 5 * 60 * 1000,
    // The fragment landing page stays at /share/c after the exchange. Its
    // JavaScript must be able to observe the receipt; an alias-only cookie
    // path would be invisible there and leave the download UI blocked.
    path: req.capabilityAlias ? "/share/c" : `/share/${shareRouteId(req, token)}`,
  });
}

// The page submits a real <form> to download. Under no-referrer browsers send
// "Origin: null" on it; strict-origin keeps the origin and never leaks a path.
const PUBLIC_SHARE_PAGE_REFERRER_POLICY = "strict-origin";

function renderPublicSharePage(token, scriptNonce, capabilityLanding = false) {
  const safeToken = capabilityLanding ? "" : String(token).replace(/[^a-f0-9]/gi, "");
  const safeCookieId = capabilityLanding ? "" : publicShareTokenDigest(safeToken);

  return `<!doctype html>
<html lang="pt-BR">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="robots" content="noindex, nofollow, noarchive" />
    <meta property="og:title" content="Root.ark - Compartilhamento" />
    <meta property="og:description" content="Acesse um arquivo compartilhado com segurança pelo Root.ark." />
    <link rel="icon" href="/assets/logo.svg" type="image/svg+xml" />
    <title>Root.ark - Compartilhamento</title>
    <style>
      :root {
        --blue: #044879;
        --blue-soft: #60a0ce;
        --panel: #111012;
        --muted: #b8b8b8;
      }

      * { box-sizing: border-box; }

      body {
        min-height: 100vh;
        margin: 0;
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 24px;
        background: #020202;
        color: white;
        font-family: Arial, sans-serif;
      }

      body::before {
        content: "";
        position: fixed;
        inset: 0;
        background:
          radial-gradient(circle at 50% 0%, rgba(4, 72, 121, 0.35), transparent 34%),
          linear-gradient(180deg, rgba(4, 72, 121, 0.18), transparent 44%),
          #020202;
        pointer-events: none;
      }

      .card {
        position: relative;
        z-index: 1;
        width: min(760px, 100%);
        padding: 26px;
        border: 1px solid var(--blue);
        border-radius: 20px;
        background: rgba(17, 16, 18, 0.94);
        box-shadow: 0 28px 90px rgba(0, 0, 0, 0.55);
      }

      .brand {
        text-align: center;
        margin-bottom: 22px;
      }

      .brand h1 {
        margin: 0;
        font-size: clamp(2.2rem, 8vw, 4rem);
        letter-spacing: -0.08em;
      }

      .brand span {
        display: inline-block;
        background: var(--blue);
        border-radius: 14px;
        padding: 0 8px;
        letter-spacing: -0.06em;
      }

      .file-box {
        border: 1px solid rgba(4, 72, 121, 0.8);
        border-radius: 16px;
        padding: 18px;
        background: rgba(2, 2, 2, 0.42);
      }

      h2 {
        margin: 0 0 8px;
        overflow-wrap: anywhere;
      }

      p {
        color: var(--muted);
        line-height: 1.5;
      }

      .meta {
        display: flex;
        flex-wrap: wrap;
        gap: 8px;
        margin: 14px 0;
      }

      .pill {
        border: 1px solid rgba(96, 160, 206, 0.55);
        color: var(--blue-soft);
        border-radius: 999px;
        padding: 6px 10px;
        font-size: 0.85rem;
      }

      .actions {
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        margin-top: 18px;
      }

      button, a {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-height: 42px;
        padding: 10px 14px;
        border-radius: 10px;
        border: 1px solid var(--blue);
        background: transparent;
        color: var(--blue-soft);
        cursor: pointer;
        text-decoration: none;
        font-weight: 700;
      }

      .primary {
        background: var(--blue);
        color: white;
      }

      input {
        width: 100%;
        margin-top: 10px;
        padding: 12px;
        border-radius: 10px;
        border: 1px solid var(--blue);
        background: rgba(17, 16, 18, 0.9);
        color: white;
      }

      .password-label {
        display: block;
        margin-top: 10px;
        color: var(--muted);
        font-weight: 700;
      }

      .hidden { display: none !important; }

      .preview {
        margin-top: 18px;
        border: 1px solid rgba(4, 72, 121, 0.7);
        border-radius: 14px;
        overflow: hidden;
        min-height: 220px;
        background: #050505;
      }

      .preview iframe,
      .preview video,
      .preview audio,
      .preview img {
        width: 100%;
        max-height: 520px;
        border: 0;
        display: block;
      }

      .preview audio { margin: 40px auto; width: calc(100% - 36px); }

      .qr {
        margin-top: 16px;
        display: grid;
        place-items: center;
      }

      .qr img {
        width: 172px;
        height: 172px;
        border-radius: 14px;
        background: white;
        padding: 8px;
      }

      .status {
        min-height: 22px;
      }

      button:disabled {
        opacity: .5;
        cursor: not-allowed;
      }

      @media (max-width: 560px) {
        body { padding: 14px; }
        .card { padding: 18px; }
        .actions { flex-direction: column; }
        button, a { width: 100%; }
      }
    </style>
  </head>
  <body>
    <main class="card">
      <div class="brand">
        <h1>ROOT<span>.ark</span></h1>
        <p>Compartilhamento publico seguro</p>
      </div>
      <section class="file-box">
        <h2 id="fileName">Validando link...</h2>
        <p class="status" id="status" role="status" aria-live="polite" aria-atomic="true">Aguarde um instante.</p>
        <div class="actions">
          <button type="button" class="hidden" id="downloadRecoveryButton">Abrir link original</button>
        </div>

        <div id="passwordBox" class="hidden">
          <p>Este link esta protegido. Digite a senha para continuar.</p>
          <form id="sharePasswordForm">
            <label class="password-label" for="sharePassword">Senha do link</label>
            <input type="password" id="sharePassword" placeholder="Digite a senha" aria-label="Senha do link" autocomplete="current-password" />
            <div class="actions">
              <button type="submit" class="primary" id="passwordButton">Acessar</button>
            </div>
          </form>
        </div>

        <div id="contentBox" class="hidden">
          <div class="meta" id="meta"></div>
          <div class="actions">
            <form id="shareDownloadForm" method="post" action="/share/${safeToken}/download">
              <button class="primary" id="downloadButton" type="submit">Download</button>
            </form>
            <button type="button" id="previewButton">Preview</button>
            <button type="button" id="copyButton">Copiar link</button>
            <button type="button" id="qrButton">QR Code</button>
          </div>
          <div class="preview hidden" id="previewBox"></div>
          <div class="qr hidden" id="qrBox"></div>
        </div>
      </section>
    </main>
    <script nonce="${scriptNonce}">
      let token = "${safeToken}";
      let receiptId = "${safeCookieId}";
      const capabilityLanding = ${capabilityLanding ? "true" : "false"};
      // Only volatile memory retains the original fragment for Copy / QR.
      // The request target and every subsequent Cookie use an unrelated
      // server-generated alias; never persist the bearer in Web Storage.
      let originalShareUrl = window.location.href;
      let capabilitySecret = "";
      const fileName = document.getElementById("fileName");
      const status = document.getElementById("status");
      const downloadRecoveryButton = document.getElementById("downloadRecoveryButton");
      const passwordBox = document.getElementById("passwordBox");
      const contentBox = document.getElementById("contentBox");
      const passwordForm = document.getElementById("sharePasswordForm");
      const downloadForm = document.getElementById("shareDownloadForm");
      const passwordInput = document.getElementById("sharePassword");
      const passwordButton = document.getElementById("passwordButton");
      const downloadButton = document.getElementById("downloadButton");
      const meta = document.getElementById("meta");
      const previewButton = document.getElementById("previewButton");
      const previewBox = document.getElementById("previewBox");
      const qrButton = document.getElementById("qrButton");
      const qrBox = document.getElementById("qrBox");
      const copyButton = document.getElementById("copyButton");
      let accessRequestPending = false;
      let currentShareAccess = null;
      let downloadReceiptPending = false;

      function readDownloadReceipt() {
        const prefix = "rootark_share_dl_" + receiptId + "=";
        return String(document.cookie || "").split(";").map((cookie) => cookie.trim())
          .find((cookie) => cookie.startsWith(prefix))?.slice(prefix.length) || "";
      }

      function formatSize(bytes) {
        const size = Number(bytes) || 0;
        if (size < 1024) return size + " B";
        if (size < 1024 * 1024) return Math.round(size / 1024) + " KB";
        if (size < 1024 * 1024 * 1024) return (size / 1024 / 1024).toFixed(1) + " MB";
        return (size / 1024 / 1024 / 1024).toFixed(1) + " GB";
      }

      function renderAccess(data) {
        currentShareAccess = data;
        passwordInput.value = "";
        passwordBox.classList.add("hidden");
        contentBox.classList.remove("hidden");
        const allowedOperations = Array.isArray(data.permissions) ? data.permissions : ["view", "preview", "download"];
        fileName.textContent = data.fileName || "Arquivo compartilhado";
        status.textContent = downloadReceiptPending && !readDownloadReceipt()
          ? "O download ainda nao foi confirmado. Aguarde antes de tentar novamente."
          : "Link valido ate " + new Date(data.expiresAt).toLocaleString("pt-BR") + ".";
        meta.innerHTML = [
          data.fileType ? '<span class="pill">' + String(data.fileType).replace(/[&<>"']/g, (char) => "&#" + char.charCodeAt(0) + ";") + '</span>' : "",
          typeof data.size === "number" ? '<span class="pill">' + formatSize(data.size) + '</span>' : "",
          !allowedOperations.includes("view") ? "" : data.remainingViews !== null ? '<span class="pill">' + data.remainingViews + ' visualizacoes restantes</span>' : '<span class="pill">Visualizacoes ilimitadas</span>',
          data.remainingDownloads !== null ? '<span class="pill">' + data.remainingDownloads + ' downloads restantes</span>' : '<span class="pill">Downloads ilimitados</span>'
        ].filter(Boolean).join("");
        downloadForm.hidden = !allowedOperations.includes("download");
        previewButton.hidden = !data.canPreview || !allowedOperations.includes("preview");
        previewButton.classList.toggle("hidden", previewButton.hidden);
        downloadButton.disabled = downloadReceiptPending || data.remainingDownloads === 0;
      }

      async function refreshShareAccess() {
        downloadButton.disabled = true;
        status.textContent = "Atualizando os limites de acesso...";
        try {
          const response = await fetch("/share/" + token + "/status", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}"
          });
          const data = await response.json();
          if (!response.ok) {
            if (response.status === 401 && data.passwordRequired) {
              fileName.textContent = "Link protegido";
              status.textContent = "A sessao do link expirou. Informe a senha novamente.";
              passwordInput.value = "";
              passwordBox.classList.remove("hidden");
              contentBox.classList.add("hidden");
              previewBox.replaceChildren();
              delete previewBox.dataset.loaded;
              previewBox.classList.add("hidden");
              passwordInput.focus();
              return false;
            }
            throw new Error("Share access refresh failed");
          }
          renderAccess({ ...currentShareAccess, ...data });
          if (data.remainingDownloads === 0 && (!downloadReceiptPending || readDownloadReceipt())) {
            status.textContent = "Limite de downloads atingido.";
          }
          return true;
        } catch {
          downloadButton.disabled = true;
          status.textContent = downloadReceiptPending && !readDownloadReceipt()
            ? "O download ainda nao foi confirmado. Aguarde antes de tentar novamente."
            : capabilityLanding
            ? "A sessao temporaria expirou. Abra novamente o link original."
            : "Nao foi possivel atualizar os limites. Recarregue a pagina.";
          return false;
        }
      }

      async function accessShare(password = "") {
        if (accessRequestPending) return;
        accessRequestPending = true;
        status.textContent = "Validando link...";
        passwordButton.disabled = true;
        passwordButton.textContent = "Validando...";
        try {
          const response = await fetch("/share/" + token + "/password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ password })
          });
          const data = await response.json();

          if (response.status === 401 && data.passwordRequired) {
            fileName.textContent = "Link protegido";
            status.textContent = password
              ? "Nao foi possivel validar a senha. Verifique se ela esta correta e tente novamente."
              : "Informe a senha para continuar.";
            passwordInput.value = "";
            passwordBox.classList.remove("hidden");
            contentBox.classList.add("hidden");
            passwordInput.focus();
            return;
          }

          if (!response.ok) {
            fileName.textContent = "Link indisponivel";
            status.textContent = data.error || "Nao foi possivel acessar este compartilhamento.";
            passwordBox.classList.add("hidden");
            contentBox.classList.add("hidden");
            return false;
          }

          if (capabilityLanding && !downloadRecoveryButton.classList.contains("hidden")) {
            downloadReceiptPending = false;
            downloadRecoveryButton.classList.add("hidden");
          }
          renderAccess(data);
          if (password) {
            const nextControl = data.canPreview ? previewButton : downloadButton;
            if (!nextControl.hidden && !nextControl.disabled) nextControl.focus();
          }
          return true;
        } catch {
          fileName.textContent = "Validacao indisponivel";
          status.textContent = "Nao foi possivel validar o link. Tente novamente ou recarregue a pagina.";
          return false;
        } finally {
          accessRequestPending = false;
          passwordButton.disabled = false;
          passwordButton.textContent = "Acessar";
        }
      }

      async function activateCapability(secret) {
        const response = await fetch("/share/c/exchange", {
          method: "POST", credentials: "same-origin", cache: "no-store",
          redirect: "error", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: secret }),
        });
        if (!response.ok) throw new Error("capability unavailable");
        const data = await response.json();
        if (!/^[a-f0-9]{32}$/.test(data.handle)) throw new Error("invalid handle");
        token = data.handle;
        receiptId = data.handle;
        downloadForm.action = "/share/" + token + "/download";
        return accessShare();
      }

      passwordForm.addEventListener("submit", (event) => {
        event.preventDefault();
        accessShare(passwordInput.value);
      });

      downloadRecoveryButton.addEventListener("click", async () => {
        if (!capabilityLanding) {
          window.location.assign(originalShareUrl);
          return;
        }
        downloadRecoveryButton.disabled = true;
        try {
          await activateCapability(capabilitySecret);
        } catch {
          fileName.textContent = "Link indisponivel";
          status.textContent = "Nao foi possivel ativar este compartilhamento.";
        } finally {
          downloadRecoveryButton.disabled = false;
        }
      });

      downloadForm.addEventListener("submit", (event) => {
        if (downloadReceiptPending) {
          event.preventDefault();
          return;
        }
        downloadReceiptPending = true;
        const previousReceipt = readDownloadReceipt();
        let attempts = 0;
        let statusRefreshAttempted = false;
        const initialReceiptPollLimit = 80;
        const statusReceiptPollLimit = 20;
        downloadButton.disabled = true;
        status.textContent = "Download solicitado. Atualizando os limites...";
        const waitForDownloadReceipt = () => {
          const receipt = readDownloadReceipt();
          if (receipt && receipt !== previousReceipt) {
            refreshShareAccess().then((refreshed) => {
              downloadReceiptPending = false;
              downloadButton.disabled = !refreshed || currentShareAccess?.remainingDownloads === 0;
            });
            return;
          }
          attempts += 1;
          if (attempts >= (statusRefreshAttempted ? statusReceiptPollLimit : initialReceiptPollLimit)) {
            if (!statusRefreshAttempted) {
              statusRefreshAttempted = true;
              attempts = 0;
              refreshShareAccess().finally(() => {
                setTimeout(waitForDownloadReceipt, 1000);
              });
              return;
            }

            status.textContent = "O download nao foi confirmado. Abra o link original para revalidar o acesso.";
            downloadRecoveryButton.classList.remove("hidden");
            downloadRecoveryButton.focus();
            return;
          }
          setTimeout(waitForDownloadReceipt, statusRefreshAttempted ? 1000 : 250);
        };
        setTimeout(waitForDownloadReceipt, 250);
      });

      previewButton.addEventListener("click", () => {
        previewBox.classList.toggle("hidden");
        if (!previewBox.dataset.loaded) {
          const previewFrame = document.createElement("iframe");
          previewFrame.title = "Preview";
          previewFrame.name = "rootark-share-preview-" + token;
          previewFrame.addEventListener("load", () => {
            try {
              if (previewFrame.contentDocument?.location?.href === "about:blank") return;
              if (previewFrame.contentDocument?.body?.textContent?.trim() === "Abra a pagina do compartilhamento novamente.") {
                previewBox.replaceChildren();
                delete previewBox.dataset.loaded;
                previewBox.classList.add("hidden");
              }
            } catch {}
            refreshShareAccess();
          });
          const previewForm = document.createElement("form");
          previewForm.method = "POST";
          previewForm.action = "/share/" + token + "/preview";
          previewForm.target = previewFrame.name;
          previewForm.hidden = true;
          previewBox.replaceChildren(previewFrame, previewForm);
          previewBox.dataset.loaded = "1";
          previewForm.requestSubmit();
        }
      });

      qrButton.addEventListener("click", async () => {
        qrBox.classList.toggle("hidden");
        if (!qrBox.dataset.loaded) {
          if (capabilityLanding) {
            if (!capabilitySecret) return;
            try {
              const response = await fetch("/share/c/qr", {
                method: "POST", credentials: "same-origin", cache: "no-store",
                redirect: "error", headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ token: capabilitySecret }),
              });
              if (!response.ok || !String(response.headers.get("content-type") || "")
                .startsWith("image/png")) throw new Error("QR unavailable");
              const blob = await response.blob();
              const objectUrl = URL.createObjectURL(blob);
              const image = document.createElement("img");
              image.alt = "QR Code do link";
              image.onload = () => URL.revokeObjectURL(objectUrl);
              image.onerror = () => URL.revokeObjectURL(objectUrl);
              image.src = objectUrl;
              qrBox.replaceChildren(image);
              qrBox.dataset.loaded = "1";
            } catch {
              status.textContent = "Nao foi possivel criar o QR Code.";
            }
          } else {
            qrBox.innerHTML = '<img alt="QR Code do link" src="/share/' + token + '/qr" />';
            qrBox.dataset.loaded = "1";
          }
        }
      });

      copyButton.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(originalShareUrl);
          status.textContent = "Link copiado.";
        } catch {
          status.textContent = "Nao foi possivel copiar automaticamente.";
        }
      });

      if (capabilityLanding) {
        const secret = window.location.hash.slice(1);
        // Strip the secret immediately, before any fetch/iframe/QR request.
        window.history.replaceState(null, "", "/share/c");
        if (!/^C[a-f0-9]{47}$/.test(secret)) {
          fileName.textContent = "Link indisponivel";
          status.textContent = "Abra novamente o link original para acessar este compartilhamento.";
        } else {
          capabilitySecret = secret;
          originalShareUrl = window.location.origin + "/share/c#" + secret;
          activateCapability(secret).catch(() => {
            fileName.textContent = "Link indisponivel";
            status.textContent = "Nao foi possivel ativar este compartilhamento.";
          });
        }
      } else {
        accessShare();
      }
    </script>
  </body>
</html>`;
}
function buildPublicShareUrl(req, token) {
  return `${req.protocol}://${req.get("host")}/share/${token}`;
}
function isDirectLoopbackRequest(req) {
  const remoteAddress = String(req.socket?.remoteAddress || "");
  if (!["::1", "127.0.0.1", "::ffff:127.0.0.1"].includes(remoteAddress)) return false;
  const hasForwardedHeaders = Object.keys(req.headers || {}).some((name) =>
    name === "forwarded" || name.startsWith("x-forwarded-") || name === "x-real-ip");
  if (hasForwardedHeaders) return false;
  // Express derives req.hostname/protocol from forwarded headers whenever the
  // immediate peer is trusted. A local reverse proxy is still a proxy: an
  // external caller must not gain the local-development exception by sending
  // X-Forwarded-Host: localhost through a trusted loopback hop.
  const trustProxy = app.get("trust proxy fn");
  if (typeof trustProxy === "function") {
    try {
      if (trustProxy(remoteAddress, 0)) return false;
    } catch {
      return false;
    }
  }
  return ["localhost", "127.0.0.1", "[::1]"]
    .includes(String(req.hostname || "").toLowerCase());
}
function isDirectLoopbackTestRequest(req) {
  return NODE_ENV === "test" && isDirectLoopbackRequest(req);
}
function isDirectLoopbackWebDavDevelopmentRequest(req) {
  // Production must prove HTTPS through the configured trusted-proxy chain or
  // a TLS socket. Only direct loopback access is allowed in other environments.
  return NODE_ENV !== "production" && isDirectLoopbackRequest(req);
}
function capabilityPublicOrigin(req) {
  const configured = String(process.env.ROOTARK_CAPABILITY_PUBLIC_ORIGIN || "").trim();
  if (configured) {
    try {
      const url = new URL(configured);
      // A canonical, operator-configured dedicated HTTPS origin avoids Host
      // poisoning and prevents old host-only Csecret cookies from following
      // newly generated capability links to the separate host.
      if (url.protocol !== "https:" || url.username || url.password
        || url.pathname !== "/" || url.search || url.hash
        || !url.hostname || ![url.origin, `${url.origin}/`].includes(configured)) return null;
      return url.origin;
    } catch { return null; }
  }
  // The loopback exception exists only for disposable fixtures. Production
  // must always have an operator-approved canonical HTTPS origin, regardless
  // of Host, X-Forwarded-Host, or which address a reverse proxy uses.
  if (NODE_ENV === "test" && isDirectLoopbackTestRequest(req)) {
    return getExpectedOrigin(req, app.get("trust proxy fn"));
  }
  return null;
}
function capabilityStoreAvailable() {
  // JSON public-links maps have no cross-process CAS or durable tombstone.
  // A stale load+save racing revoke could resurrect a capability. Keep JSON
  // fixtures in the explicit test sandbox only; real self-hosted capabilities
  // require the local transactional SQLite repository (no cloud dependency).
  return shouldUseDatabase() || NODE_ENV === "test";
}
function buildPublicCapabilityUrl(req, token) {
  const origin = capabilityPublicOrigin(req);
  if (!origin) throw new Error("Canonical capability origin unavailable");
  return `${origin}/share/c#${token}`;
}

function redactShareTokenFromAuditValue(value, token) {
  const literal = String(token || "");
  if (!literal) return value;

  const escapedToken = literal.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const tokenPattern = new RegExp(escapedToken, "gi");
  const redactString = (text) => String(text).replace(tokenPattern, "[REDACTED]");
  const redact = (item) => {
    if (typeof item === "string") return redactString(item);
    if (Array.isArray(item)) return item.map(redact);
    if (item && typeof item === "object") {
      return Object.fromEntries(Object.entries(item).map(([key, nested]) => [redactString(key), redact(nested)]));
    }
    return item;
  };

  return redact(value);
}

function getShareAuditActor(req) {
  return { ...getAuditActor(req, "public"), username: "public", role: "public" };
}

function logShareAudit(req, eventType, token, link, action, result, details = {}) {
  const auditTokenId = publicShareAuditId(token);
  const auditDetails = redactShareTokenFromAuditValue(details, token);
  if (auditDetails && typeof auditDetails === "object") {
    delete auditDetails.fileName;
    delete auditDetails.folderId;
  }
  auditLog(
    eventType,
    redactShareTokenFromAuditValue(getShareAuditActor(req), token),
    { type: "public_link", id: auditTokenId },
    action,
    result,
    auditDetails
  );
}

function getShareFileInfo(link) {
  const folderId = link.folderId || ROOT_FOLDER_ID;
  const fileName = path.basename(link.fileName || "");
  if (!fileName || fileName !== link.fileName) return null;

  const filePath = path.join(getFolderStoragePath("./uploads", folderId), fileName);
  return { folderId, fileName, filePath };
}

// A capability pins the opened file generation, not the mutable filename. Use
// the same verified file-handle path as byte serving and bind to its inode and
// change timestamps. Cloud cache hydration has no durable inode, so issuing
// these local-file capabilities is disabled for cloud providers.
function shareFileIdentity(filePath, openedStats = null) {
  let handle;
  try {
    const stats = openedStats || (handle = openReadHandle(filePath)).stats;
    // ctime is not caller-restorable with ordinary fs.utimes; binding only to
    // inode/size/birth/mtime allowed same-inode same-size rewrites followed by
    // an mtime reset to silently replace an issued capability's bytes.
    const values = [stats.dev, stats.ino, stats.size,
      stats.birthtimeMs, stats.mtimeMs, stats.ctimeMs];
    if (values.some((value) => !Number.isFinite(value))) return null;
    return crypto.createHash("sha256").update(JSON.stringify(values)).digest("hex");
  } catch {
    return null;
  } finally {
    if (handle) fs.closeSync(handle.fd);
  }
}

function shareCapabilityMatches(link, fileInfo, token, openedStats = null) {
  // Legacy tokens are lowercase; the reserved uppercase C prefix survives
  // loss of metadata_json, so corrupt capability records cannot downgrade.
  if (!token.startsWith("C") && link.shareKind === undefined) return true;
  const binding = link.resourceBinding;
  // Earlier v1 identities without ctime cannot prove the pinned generation.
  // Fail closed; owners must reissue rather than silently upgrading trust.
  if (link.shareKind !== "capability-v1" || binding?.version !== 2
    || binding.folderId !== fileInfo.folderId || binding.fileName !== fileInfo.fileName
    || typeof binding.identity !== "string" || !/^[a-f0-9]{64}$/.test(binding.identity)) return false;
  const currentIdentity = shareFileIdentity(fileInfo.filePath, openedStats);
  return currentIdentity !== null && currentIdentity === binding.identity;
}

function shareCapabilityPageAvailable(link, token) {
  if (!token.startsWith("C")) return true;
  const fileInfo = getShareFileInfo(link);
  return Boolean(fileInfo && shareCapabilityMatches(link, fileInfo, token));
}

async function ensureShareFileAvailable(link) {
  const info = getShareFileInfo(link);
  if (!info) return null;
  if (!isFolderAvailable(info.folderId) || isFileInTrash(info.folderId, info.fileName) || isFileExpired(info.folderId, info.fileName)) return null;
  if (restoreProviderOrphans.isSuppressed(info.folderId, info.fileName)) return null;
  if (getEncryptedFileMetadata(info.folderId, info.fileName)) return null;
  await ensureCloudFileCached(info.folderId, info.fileName, info.filePath, "uploads", () => !isFileInTrash(info.folderId, info.fileName));
  if (!isFolderAvailable(info.folderId) || isFileInTrash(info.folderId, info.fileName) || isFileExpired(info.folderId, info.fileName)
    || restoreProviderOrphans.isSuppressed(info.folderId, info.fileName)) return null;
  if (!isExistingFile(info.filePath)) return null;
  return info;
}

function getPublicShareTypeLabel(fileName) {
  const extension = path.extname(fileName || "").replace(".", "").toUpperCase();
  return extension || "Arquivo";
}

function getPublicShareCanPreview(fileName) {
  return ["image", "pdf", "audio", "video"].includes(getPreviewKind(fileName));
}

function getActiveShareViewer(req, token, link) {
  const { viewers } = cleanupShareViewers(link);
  const cookieNames = [`rootark_share_${shareCookieId(req, token)}`];
  if (!req?.capabilityAlias && /^[a-f0-9]{48}$/i.test(token || "")) {
    cookieNames.push(`rootark_share_${token}`);
  }
  for (const cookieName of cookieNames) {
    const viewerId = getCookieValue(req, cookieName);
    if (isShareViewerId(viewerId) && Object.prototype.hasOwnProperty.call(viewers, viewerId)) {
      return { id: viewerId, viewer: viewers[viewerId] };
    }
  }
  return null;
}

function createShareViewer(req, res, token, link, expiresAt) {
  const { viewers } = cleanupShareViewers(link);
  const viewerId = crypto.randomBytes(16).toString("hex");
  viewers[viewerId] = {
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Math.min(Date.now() + SHARE_VIEW_SESSION_MS, expiresAt)).toISOString(),
  };
  link.activeViewers = viewers;
  setShareViewerCookie(req, res, token, viewerId, expiresAt);
}

function getShareLimitState(link) {
  const maxViews = Number(link.maxViews) || 0;
  const views = Number(link.views) || 0;
  const maxDownloads = Number(link.maxDownloads) || 0;
  const downloads = Number(link.downloads) || 0;

  return {
    maxViews,
    views,
    maxDownloads,
    downloads,
    remainingViews: maxViews > 0 ? Math.max(0, maxViews - views) : null,
    remainingDownloads: maxDownloads > 0 ? Math.max(0, maxDownloads - downloads) : null,
  };
}

const CAPABILITY_SESSION_MS = 5 * 60 * 1000;
const MAX_CAPABILITY_SESSIONS = 8;
function capabilitySessionHash(alias, cookie) {
  return crypto.createHash("sha256").update("rootark:capability-http-session:v1\0")
    .update(alias).update("\0").update(cookie).digest("hex");
}

function activeCapabilitySession(req, alias) {
  if (!capabilityStoreAvailable()) return null;
  if (!/^[a-f0-9]{32}$/.test(alias)) return null;
  // Duplicate cookies are ambiguous across Path/Domain; reject rather than
  // letting an attacker influence which credential the parser selects.
  const cookieName = `rootark_cap_${alias}`;
  const matches = String(req.headers.cookie || "").split(";").map((part) => part.trim())
    .filter((part) => part.startsWith(`${cookieName}=`));
  if (matches.length !== 1) return null;
  const cookie = matches[0].slice(cookieName.length + 1);
  if (!/^[a-f0-9]{64}$/.test(cookie)) return null;
  const indexed = shouldUseDatabase() ? publicLinksRepository.findCapabilitySessionByAlias(alias) : null;
  const candidates = shouldUseDatabase()
    ? (indexed ? [[indexed.token, indexed.link, indexed.session]] : [])
    : Object.entries(loadPublicLinks()).map(([token, link]) => [token, link, link?.capabilitySessions?.[alias]]);
  for (const [token, link, session] of candidates) {
    if ((!/^C[a-f0-9]{47}$/.test(token) && !/^C[a-f0-9]{64}$/.test(token))
      || link?.shareKind !== "capability-v1") continue;
    if (!session || !/^[a-f0-9]{64}$/.test(session.hash || "")) continue;
    const validUntil = new Date(session.expiresAt).getTime();
    const linkExpiry = new Date(link.expiresAt).getTime();
    if (!Number.isFinite(validUntil) || validUntil <= Date.now()
      || !Number.isFinite(linkExpiry) || linkExpiry <= Date.now()
      || validUntil > linkExpiry) return null;
    const received = Buffer.from(capabilitySessionHash(alias, cookie), "hex");
    const expected = Buffer.from(session.hash, "hex");
    if (!crypto.timingSafeEqual(received, expected)) return null;
    const info = getShareFileInfo(link);
    if (!info || !shareCapabilityMatches(link, info, token)) return null;
    return { token, alias };
  }
  return null;
}

function validateShareToken(rawToken, req = null) {
  const token = String(rawToken || "");
  // Old lower-case 48-hex shares remain compatible. Reserved uppercase C
  // capabilities MUST NOT be retrievable by their original bearer pathname.
  if (/^[a-f0-9]{48}$/.test(token)) return token;
  if (req && /^[a-f0-9]{32}$/.test(token)) {
    const session = activeCapabilitySession(req, token);
    if (session) {
      req.capabilityAlias = session.alias;
      return session.token;
    }
  }
  return "";
}

function requireSameOriginPublicShareMutation(req, res, next) {
  const origin = req.headers.origin;
  if (!origin || origin !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
    return res.status(403).type("text/plain").send("Origem negada");
  }
  return next();
}

function requireSameOriginPublicSharePreview(req, res, next) {
  const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
  const origin = req.headers.origin;
  if ((!fetchSite && !origin)
    || (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none")
    || (origin && origin !== getExpectedOrigin(req, app.get("trust proxy fn")))) {
    return res.status(403).type("text/plain").send("Origem negada");
  }
  return next();
}

function getShareAccessCookieRequired(link, countDownloadOncePerViewer = false) {
  return hasSharePassword(link)
    || (Number(link.maxViews) || 0) > 0
    || (countDownloadOncePerViewer && (Number(link.maxDownloads) || 0) > 0);
}

// Test-only pause points (NODE_ENV=test) used to race a permission change against an in-flight request.
async function pauseShareAccessForTest(point, operation = null) {
  if (process.env.NODE_ENV !== "test" || process.env.ROOTARK_TEST_SHARE_PAUSE_POINT !== point) return;
  // The deterministic descriptor-substitution barrier belongs only to the
  // download being attacked. Its preceding viewer POST must remain available.
  if (point === "reserve" && process.env.ROOTARK_TEST_SHARE_PAUSE_MARKER
    && operation !== "download") return;
  if ((point === "exchange-commit" || point === "reserve") && process.env.ROOTARK_TEST_SHARE_PAUSE_MARKER) {
    fs.writeFileSync(process.env.ROOTARK_TEST_SHARE_PAUSE_MARKER,
      point === "exchange-commit" ? "snapshot-read-before-admission" : "before-descriptor-open");
    if (process.env.ROOTARK_TEST_SHARE_PAUSE_RELEASE) {
      const release = process.env.ROOTARK_TEST_SHARE_PAUSE_RELEASE;
      const deadline = Date.now() + 15_000;
      while (!fs.existsSync(release)) {
        if (Date.now() >= deadline) throw new Error("Test exchange-commit release barrier expired");
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      return;
    }
  }
  await new Promise((resolve) => setTimeout(resolve, Number(process.env.ROOTARK_TEST_SHARE_PAUSE_MS) || 0));
}

async function resolveShareAccess(req, res, token, options = {}) {
  const liveCapabilitySession = () => !req.capabilityAlias
    || activeCapabilitySession(req, req.capabilityAlias)?.token === token;
  if (!liveCapabilitySession()) return { status: 404, error: "Capacidade indisponivel" };
  const databaseBacked = shouldUseDatabase();
  let currentLinks = databaseBacked ? null : loadPublicLinks();
  const link = databaseBacked ? loadPublicLinkByToken(token) : publicLinkEntry(currentLinks, token);
  if (!link) return { status: 404, error: "Link indisponivel." };
  if (!hasCurrentShareCreatorAccess(link)) return { status: 404, error: "Link indisponivel." };

  const expiresAt = new Date(link.expiresAt).getTime();
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    logShareAudit(req, "share.expired", token, link, "expired", "failure");
    return { status: 404, error: "Link indisponivel." };
  }

  let viewPermitted = getShareLinkPermissions(link).includes("view");

  const passwordHash = link.passwordHash || link.password_hash || null;
  let verifiedPasswordHash = null;
  if (passwordHash && !hasValidSharePasswordSession(req, token, link)) {
    if (!options.password) return { status: 401, error: "Senha obrigatoria.", passwordRequired: true };
    if (!await bcrypt.compare(String(options.password), passwordHash)) {
      logShareAudit(req, "share.password.failed", token, link, "password", "failure");
      return { status: 401, error: "Nao foi possivel acessar este link.", passwordRequired: true };
    }
    setSharePasswordCookie(req, res, token, link);
    verifiedPasswordHash = passwordHash;
  }

  // Operation checks run only after the password is verified, so callers cannot learn the permissions without it.
  if (options.requireAnyOperation && getShareLinkPermissions(link).length === 0) {
    logShareAudit(req, "share.operation_denied", token, link, "password", "failure", { operation: "any" });
    return { status: 403, error: "Operacao nao permitida por este link." };
  }
  if (options.operation && !getShareLinkPermissions(link).includes(options.operation)) {
    logShareAudit(req, "share.operation_denied", token, link, options.operation, "failure", { operation: options.operation });
    return { status: 403, error: "Operacao nao permitida por este link." };
  }

  const limits = getShareLimitState(link);
  const activeShareViewer = getActiveShareViewer(req, token, link);
  const viewerAlreadyActive = Boolean(activeShareViewer);
  let downloadAlreadyCounted = Boolean(options.countDownloadOncePerViewer && activeShareViewer?.viewer.downloadCounted);
  if (options.countView && viewPermitted && !viewerAlreadyActive && limits.maxViews > 0 && limits.views >= limits.maxViews) {
    logShareAudit(req, "share.limit_reached", token, link, "view", "failure", { limit: "views" });
    return { status: 410, error: "Link indisponivel." };
  }

  if (options.requireViewer && getShareAccessCookieRequired(link, options.countDownloadOncePerViewer) && !viewerAlreadyActive && !options.countView) {
    return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
  }
  if (options.requireDownloadCountedViewer && (Number(link.maxDownloads) || 0) > 0 && !downloadAlreadyCounted) {
    return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
  }

  if (options.countDownload && !downloadAlreadyCounted && limits.maxDownloads > 0 && limits.downloads >= limits.maxDownloads) {
    logShareAudit(req, "share.limit_reached", token, link, "download", "failure", { limit: "downloads" });
    return { status: 410, error: "Link indisponivel." };
  }

  const fileInfo = await ensureShareFileAvailable(link);
  if (!fileInfo || !shareCapabilityMatches(link, fileInfo, token)) return { status: 404, error: "Link indisponivel." };

  // Provider hydration yields the event loop. Reload and revalidate the link so
  // concurrent requests cannot consume the same final view/download allowance
  // or overwrite link metadata saved while this request was waiting.
  await pauseShareAccessForTest("reload");
  currentLinks = databaseBacked ? null : loadPublicLinks();
  let currentLink = databaseBacked ? loadPublicLinkByToken(token) : publicLinkEntry(currentLinks, token);
  if (!liveCapabilitySession()) return { status: 404, error: "Capacidade indisponivel" };
  if (!currentLink || currentLink.fileName !== link.fileName || (currentLink.folderId || ROOT_FOLDER_ID) !== (link.folderId || ROOT_FOLDER_ID)) {
    return { status: 404, error: "Link indisponivel." };
  }
  if (!hasCurrentShareCreatorAccess(currentLink)) return { status: 404, error: "Link indisponivel." };
  if (!shareCapabilityMatches(currentLink, fileInfo, token)) return { status: 404, error: "Link indisponivel." };
  const currentExpiresAt = new Date(currentLink.expiresAt).getTime();
  if (!Number.isFinite(currentExpiresAt) || currentExpiresAt <= Date.now()) {
    logShareAudit(req, "share.expired", token, currentLink, "expired", "failure");
    return { status: 404, error: "Link indisponivel." };
  }
  const currentPasswordHash = currentLink.passwordHash || currentLink.password_hash || null;
  if (currentPasswordHash && !hasValidSharePasswordSession(req, token, currentLink) && currentPasswordHash !== verifiedPasswordHash) {
    return { status: 401, error: "Senha obrigatoria.", passwordRequired: true };
  }
  // Re-authorize against the freshly reloaded link: permissions may have changed while the file was being resolved.
  if (options.requireAnyOperation && getShareLinkPermissions(currentLink).length === 0) {
    logShareAudit(req, "share.operation_denied", token, currentLink, "password", "failure", { operation: "any" });
    return { status: 403, error: "Operacao nao permitida por este link." };
  }
  if (options.operation && !getShareLinkPermissions(currentLink).includes(options.operation)) {
    logShareAudit(req, "share.operation_denied", token, currentLink, options.operation, "failure", { operation: options.operation });
    return { status: 403, error: "Operacao nao permitida por este link." };
  }
  viewPermitted = getShareLinkPermissions(currentLink).includes("view");
  if (options.requirePreview && !getPublicShareCanPreview(fileInfo.fileName)) {
    return { status: 415, error: "Preview indisponivel" };
  }
  const currentLimits = getShareLimitState(currentLink);
  let currentShareViewer = getActiveShareViewer(req, token, currentLink);
  const currentViewerAlreadyActive = Boolean(currentShareViewer);
  downloadAlreadyCounted = Boolean(options.countDownloadOncePerViewer && currentShareViewer?.viewer.downloadCounted);
  if (options.countView && viewPermitted && !currentViewerAlreadyActive && currentLimits.maxViews > 0 && currentLimits.views >= currentLimits.maxViews) {
    logShareAudit(req, "share.limit_reached", token, currentLink, "view", "failure", { limit: "views" });
    return { status: 410, error: "Link indisponivel." };
  }
  if (options.requireViewer && getShareAccessCookieRequired(currentLink, options.countDownloadOncePerViewer) && !currentViewerAlreadyActive && !options.countView) {
    return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
  }
  if (options.requireDownloadCountedViewer && (Number(currentLink.maxDownloads) || 0) > 0 && !downloadAlreadyCounted) {
    return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
  }
  if (options.countDownload && !downloadAlreadyCounted && currentLimits.maxDownloads > 0 && currentLimits.downloads >= currentLimits.maxDownloads) {
    logShareAudit(req, "share.limit_reached", token, currentLink, "download", "failure", { limit: "downloads" });
    return { status: 410, error: "Link indisponivel." };
  }

  let databaseViewReserved = false;
  let databaseDownloadReserved = false;
  const reserveDatabaseShareQuota = (kind, viewer, downloadViewerId) => {
    const reservation = publicLinksRepository.consumePublicLinkQuota(token, {
      kind,
      expectedFileName: currentLink.fileName,
      expectedFolderId: currentLink.folderId || ROOT_FOLDER_ID,
      expectedPasswordHash: currentLink.passwordHash || currentLink.password_hash || null,
      ...(shouldReadJsonFallback() ? { fallbackLinks: { [token]: currentLink } } : {}),
      ...(viewer ? { viewer } : {}),
      ...(downloadViewerId ? { downloadViewerId } : {}),
      ...(options.operation ? { requiredOperation: options.operation } : {}),
    });
    if (reservation.status === "operation_denied") {
      logShareAudit(req, "share.operation_denied", token, currentLink, options.operation || "operation", "failure", { operation: options.operation || null });
      return { status: 403, error: "Operacao nao permitida por este link." };
    }
    if (reservation.status !== "ok") {
      if (reservation.status === "limit") {
        logShareAudit(req, "share.limit_reached", token, currentLink, "limit", "failure", { limit: reservation.limit || (kind === "view" ? "views" : "downloads") });
        return { status: 410, error: "Link indisponivel." };
      }
      if (reservation.status === "expired") {
        logShareAudit(req, "share.expired", token, currentLink, "expired", "failure");
        return { status: 404, error: "Link indisponivel." };
      }
      if (reservation.status === "password_changed") {
        return { status: 401, error: "Senha obrigatoria.", passwordRequired: true };
      }
      return { status: 404, error: "Link indisponivel." };
    }

    currentLink = reservation.link;
    if (currentLinks) setPublicLinkEntry(currentLinks, token, currentLink);
    if (kind === "download") {
      downloadAlreadyCounted = Boolean(reservation.alreadyConsumed);
    }
    if (shouldWriteLegacyJson()) {
      const legacyLinks = currentLinks || loadPublicLinks();
      setPublicLinkEntry(legacyLinks, token, currentLink);
      writePublicLinksJson(legacyLinks);
    }
    broadcastDataChanged("shares");
    return null;
  };

  if (shouldUseDatabase() && options.countView && !currentViewerAlreadyActive) {
    const viewerId = crypto.randomBytes(16).toString("hex");
    const viewerCreatedAt = new Date().toISOString();
    const viewerExpiresAt = new Date(Math.min(Date.now() + SHARE_VIEW_SESSION_MS, currentExpiresAt)).toISOString();
    const failure = reserveDatabaseShareQuota(viewPermitted ? "view" : "session", { id: viewerId, createdAt: viewerCreatedAt, expiresAt: viewerExpiresAt });
    if (failure) return failure;
    setShareViewerCookie(req, res, token, viewerId, new Date(currentLink.expiresAt).getTime());
    databaseViewReserved = true;
  }

  if (options.countView && !currentViewerAlreadyActive) {
    if (!databaseViewReserved) {
      createShareViewer(req, res, token, currentLink, currentExpiresAt);
      if (viewPermitted) {
        currentLink.lastViewedAt = new Date().toISOString();
        currentLink.views = incrementPublicLinkViews(token, currentLink, currentLinks);
      } else {
        setPublicLinkEntry(currentLinks, token, currentLink);
        savePublicLinks(currentLinks);
      }
    }
    if (viewPermitted) logShareAudit(req, "share.opened", token, currentLink, "opened", "success");
  }

  // Run synchronously as close as possible to streaming the bytes. The link
  // may change while the file lookup and authorization requests are awaited.
  const revalidateStreamAccess = (readHandle = null) => {
    if (!liveCapabilitySession()) {
      return { status: 404, error: "Capacidade indisponivel" };
    }
    const latestLinks = databaseBacked ? null : loadPublicLinks();
    const latestLink = databaseBacked ? loadPublicLinkByToken(token) : publicLinkEntry(latestLinks, token);
    if (!latestLink || latestLink.fileName !== currentLink.fileName
      || (latestLink.folderId || ROOT_FOLDER_ID) !== (currentLink.folderId || ROOT_FOLDER_ID)) {
      return { status: 404, error: "Link indisponivel." };
    }
    if (!hasCurrentShareCreatorAccess(latestLink)) return { status: 404, error: "Link indisponivel." };
    if (!shareCapabilityMatches(latestLink, fileInfo, token, readHandle?.stats)) {
      return { status: 404, error: "Link indisponivel." };
    }
    const latestExpiresAt = new Date(latestLink.expiresAt).getTime();
    if (!Number.isFinite(latestExpiresAt) || latestExpiresAt <= Date.now()) {
      logShareAudit(req, "share.expired", token, latestLink, "expired", "failure");
      return { status: 404, error: "Link indisponivel." };
    }
    const latestPasswordHash = latestLink.passwordHash || latestLink.password_hash || null;
    if (latestPasswordHash && !hasValidSharePasswordSession(req, token, latestLink)
      && latestPasswordHash !== verifiedPasswordHash) {
      return { status: 401, error: "Senha obrigatoria.", passwordRequired: true };
    }
    if (options.operation && !getShareLinkPermissions(latestLink).includes(options.operation)) {
      logShareAudit(req, "share.operation_denied", token, latestLink, options.operation, "failure", { operation: options.operation });
      return { status: 403, error: "Operacao nao permitida por este link." };
    }
    const latestViewer = getActiveShareViewer(req, token, latestLink);
    if (options.requireViewer && getShareAccessCookieRequired(latestLink, options.countDownloadOncePerViewer) && !latestViewer) {
      return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
    }
    const latestAlreadyCounted = Boolean(options.countDownloadOncePerViewer && latestViewer?.viewer.downloadCounted);
    if (options.requireDownloadCountedViewer && (Number(latestLink.maxDownloads) || 0) > 0 && !latestAlreadyCounted) {
      return { status: 403, error: "Abra a pagina do compartilhamento novamente." };
    }
    const latestLimits = getShareLimitState(latestLink);
    if (options.countDownload && !latestAlreadyCounted && latestLimits.maxDownloads > 0 && latestLimits.downloads >= latestLimits.maxDownloads) {
      logShareAudit(req, "share.limit_reached", token, latestLink, "download", "failure", { limit: "downloads" });
      return { status: 410, error: "Link indisponivel." };
    }
    currentLinks = latestLinks;
    currentLink = latestLink;
    currentShareViewer = latestViewer;
    downloadAlreadyCounted = latestAlreadyCounted;
    return null;
  };

  const reserveDownloadQuota = (readHandle = null) => {
    if (!options.countDownload) return null;
    // A repeat preview can already have paid its quota. Recheck its
    // capability and token even then, in both SQLite and JSON storage.
    const failure = revalidateStreamAccess(readHandle);
    if (failure) return failure;
    if (downloadAlreadyCounted) return null;
    if (shouldUseDatabase()) {
      const failure = reserveDatabaseShareQuota(
        "download",
        null,
        options.countDownloadOncePerViewer ? currentShareViewer?.id : undefined
      );
      if (failure) return failure;
      databaseDownloadReserved = true;
    }
    if (!databaseDownloadReserved) {
      currentLink.downloads = (Number(currentLink.downloads) || 0) + 1;
      currentLink.lastDownloadedAt = new Date().toISOString();
      if (options.countDownloadOncePerViewer && currentShareViewer) {
        currentShareViewer.viewer.downloadCounted = true;
        currentLink.activeViewers = currentLink.activeViewers || {};
      }
      setPublicLinkEntry(currentLinks, token, currentLink);
      savePublicLinks(currentLinks);
    }
    if (downloadAlreadyCounted) return null;
    downloadAlreadyCounted = true;
    logShareAudit(req, "share.downloaded", token, currentLink, "downloaded", "success");
    return null;
  };

  if (options.countDownload && !options.deferDownloadReservation) {
    const failure = reserveDownloadQuota();
    if (failure) return failure;
  }

  await pauseShareAccessForTest("reserve", options.operation);
  return {
    link: currentLink,
    fileInfo,
    limits: getShareLimitState(currentLink),
    expiresAt: currentExpiresAt,
    ...(options.deferDownloadReservation ? { reserveDownload: reserveDownloadQuota } : {}),
    ...(options.requireDownloadCountedViewer ? { revalidateStreamAccess } : {}),
  };
}

// Session-only payload for links without the view permission: no file name or size.
function getShareSessionPayload(link, fileInfo, limits) {
  return {
    permissions: getShareLinkPermissions(link),
    expiresAt: link.expiresAt,
    remainingViews: null,
    remainingDownloads: limits.remainingDownloads,
    canPreview: getPublicShareCanPreview(fileInfo.fileName),
  };
}

function getShareAccessPayload(access, extra = {}) {
  if (getShareLinkPermissions(access.link).includes("view")) {
    return { ...getSharePublicPayload(access.link, access.fileInfo, access.limits), ...extra };
  }
  return { ...getShareSessionPayload(access.link, access.fileInfo, access.limits), ...extra };
}

function getSharePublicPayload(link, fileInfo, limits) {
  const stats = fs.statSync(fileInfo.filePath);
  return {
    fileName: fileInfo.fileName,
    fileType: getPublicShareTypeLabel(fileInfo.fileName),
    size: stats.size,
    expiresAt: link.expiresAt,
    views: Number(link.views) || 0,
    maxViews: Number(link.maxViews) || 0,
    downloads: Number(link.downloads) || 0,
    maxDownloads: Number(link.maxDownloads) || 0,
    remainingViews: limits.remainingViews,
    remainingDownloads: limits.remainingDownloads,
    canPreview: getPublicShareCanPreview(fileInfo.fileName),
    permissions: getShareLinkPermissions(link),
  };
}

function getFolderById(folderId = ROOT_FOLDER_ID) {
  return loadFolders().find((folder) => folder.id === folderId) || null;
}

// Issue #472: nobody sees another account's files without a share, administrators
// included. Managers only take care of what has no recorded owner.
function managesUnowned(req, owner) {
  return (!owner || owner === "sistema") && Boolean(canManageAccess(req));
}

// Who may change sharing: the owner. An edit grant is about content only.
function administersAccess(req, owner) {
  return Boolean(req.user?.username && owner === req.user.username) || managesUnowned(req, owner);
}

function getRecordedOwner(folderId, fileName, entries) {
  return getFilePermissionEntry(folderId, fileName, entries)?.owner;
}

// Windows and macOS open the same file under other spellings (case, trailing dot,
// short name, stream), which would miss its owner record and look unowned.
function isAliasName(folderId, fileName, entries) {
  const name = path.basename(fileName || "");
  if (!name) return false;
  const directory = path.resolve(getFolderStoragePath("./uploads", folderId));
  const target = path.resolve(directory, name);
  if (!target.startsWith(directory + path.sep)) return true;
  try {
    return path.basename(fs.realpathSync.native(target)) !== name;
  } catch (error) {
    if (error.code !== "ENOENT") return true;
  }
  // Cloud-only file: the permission records hold the only spelling.
  const key = getFilePermissionKey(folderId, name);
  if (entries[key]) return false;
  const lower = key.toLowerCase();
  return Object.keys(entries).some((other) => other.toLowerCase() === lower);
}

// "Share everything I own" lives in its own file: a row in the file permissions
// would look like a file to the database, trash and evidence readers.
function loadAccountShares({ strict = false } = {}) {
  if (shouldUseDatabase()) {
    try {
      // SQLite is authoritative after migration; stale JSON grants must not reappear after revocation.
      return accountSharesRepository.loadAccountShares({ strict });
    } catch (error) {
      console.error("Falha ao ler compartilhamentos de conta do SQLite:", sanitizeLogValue(error.message));
      if (strict) throw error;
      return {};
    }
  }
  if (isStoreMissing(ACCOUNT_SHARES_FILE, strict)) return {};
  try {
    const shares = JSON.parse(fs.readFileSync(ACCOUNT_SHARES_FILE, "utf-8"));
    if (!shares || typeof shares !== "object" || Array.isArray(shares)) {
      if (strict) throw new Error("Account shares store has an invalid shape");
      return {};
    }
    return strict ? assertStoreShape(shares) : shares;
  } catch (error) {
    if (strict) throw error;
    return {}; // unreadable means nothing is shared
  }
}

function saveAccountShares(shares) {
  if (shouldUseDatabase()) accountSharesRepository.saveAccountShares(shares);
  if (shouldWriteLegacyJson()) fs.writeFileSync(ACCOUNT_SHARES_FILE, JSON.stringify(shares, null, 2));
  broadcastDataChanged("permissions");
}

// Read once per loaded permission snapshot, and scanned once per account.
const accountShareSnapshots = new WeakMap();
const sharedFolderSnapshots = new WeakMap();

function getGrant(acl, username) {
  if (!acl) return { read: false, edit: false };
  const direct = acl.users && Object.hasOwn(acl.users, username) ? acl.users[username] : null;
  const member = Boolean(groupsStore?.isMember(username, acl.groupIds));
  return { read: Boolean(direct?.read || direct?.edit || member), edit: Boolean(direct?.edit) };
}

function getAccountShare(owner, entries) {
  let shares = accountShareSnapshots.get(entries);
  if (!shares) accountShareSnapshots.set(entries, shares = loadAccountShares());
  const entry = owner && Object.hasOwn(shares, owner) ? shares[owner] : null;
  return entry ? { users: normalizeFilePermissionEntry(entry).users, groupIds: entry.groupIds || [] } : null;
}

function mergeGrants(...grants) {
  return { read: grants.some((grant) => grant.read), edit: grants.some((grant) => grant.edit) };
}

// What the folder itself hands to an account. The root is nobody's: it hands nothing.
function getFolderGrant(req, folder, entries) {
  const username = req.user?.username;
  if (!username || folder.isRoot || folder.id === ROOT_FOLDER_ID) return { read: false, edit: false };
  if (folder.createdBy === username) return { read: true, edit: true };
  // Account managers never receive another account's content, even when a
  // file or folder share names them or one of their groups.
  if (canManageAccess(req)) return { read: false, edit: false };
  entries = entries || loadFilePermissions();
  return mergeGrants(
    getGrant({ users: normalizeFolderAccessEntry(folder).users, groupIds: folder.groupIds }, username),
    getGrant(getAccountShare(folder.createdBy, entries), username),
  );
}

function getFileGrant(req, folder, fileName, entries) {
  const username = req.user?.username;
  const entry = getFilePermissionEntry(folder.id, fileName, entries);
  const permissions = normalizeFilePermissionEntry(entry);
  // Account principals are case-sensitive in login and SQLite.
  if (!username) return { read: false, edit: false };
  if (permissions.owner === username) return { read: true, edit: true };
  if (canManageAccess(req)) return { read: false, edit: false };
  return mergeGrants(
    getGrant({ users: permissions.users, groupIds: entry?.groupIds }, username),
    getGrant(getAccountShare(permissions.owner, entries), username),
    // `public` means "inherits the folder's sharing", never "everyone".
    permissions.public ? getFolderGrant(req, folder, entries) : { read: false, edit: false },
  );
}

// A single shared file must be reachable even inside a folder that is not shared.
function holdsSharedFile(req, folder, entries) {
  let byUser = sharedFolderSnapshots.get(entries);
  if (!byUser) sharedFolderSnapshots.set(entries, byUser = new Map());
  const username = req.user?.username;
  let folderIds = byUser.get(username);
  if (!folderIds) {
    byUser.set(username, folderIds = new Set());
    for (const key of Object.keys(entries)) {
      const slash = key.indexOf("/");
      const folderId = key.slice(0, slash);
      if (!folderIds.has(folderId) && getFileGrant(req, { id: folderId }, key.slice(slash + 1), entries).read) folderIds.add(folderId);
    }
  }
  return folderIds.has(folder.id);
}

function hasFolderAccess(req, folder, entries) {
  if (!folder || !isFolderAvailable(folder.id)) return false;
  if (folder.isRoot || folder.id === ROOT_FOLDER_ID) return true;
  if (managesUnowned(req, folder.createdBy)) return true;
  const permissions = entries || loadFilePermissions();
  return getFolderGrant(req, folder, permissions).read || holdsSharedFile(req, folder, permissions);
}

function canManageAccess(req) {
  return req.user?.role === "admin" || req.user?.permissions?.manageUsers;
}

function isShareRecipientEligible(user) {
  return Boolean(user) && !canManageAccess({ user });
}

function getEligibleShareUsers(owner) {
  return loadUsers().filter((user) => user.username !== owner && isShareRecipientEligible(user));
}

function getShareRecipientError(usernames, users = loadUsers(), actorUsername = null) {
  const usersByName = new Map(users.map((user) => [user.username, user]));
  const invalid = [];
  let hasManager = false;
  for (const rawName of usernames) {
    const username = String(rawName || "").trim();
    if (!username || username === actorUsername) continue;
    const user = usersByName.get(username);
    if (!user) invalid.push(username);
    else if (!isShareRecipientEligible(user)) hasManager = true;
  }
  if (invalid.length) return `Usuarios invalidos: ${invalid.join(", ")}`;
  if (hasManager) return "Administradores e gerentes nao podem receber compartilhamentos de outra conta";
  return null;
}

function isRestoreProviderOrphanDenied(req, folderId, fileName) {
  return Boolean(fileName) && restoreProviderOrphans.isSuppressed(folderId, fileName) && !canManageAccess(req);
}

function sameUsername(left, right) {
  return String(left || "").trim().toLowerCase() === String(right || "").trim().toLowerCase();
}

function canViewAnalytics(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.viewAnalytics);
}

function canViewAuditLogs(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.viewAuditLogs);
}

function canManageBackups(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.manageBackups);
}

function canManageTrash(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.manageTrash);
}

function canMoveToTrash(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.delete);
}

function requireAnalyticsAccess(req, res, next) {
  if (!canViewAnalytics(req)) {
    return res.status(403).json({ error: "Permissao negada: viewAnalytics" });
  }

  next();
}

function requireAuditAccess(req, res, next) {
  if (!canViewAuditLogs(req)) {
    auditLog("file.access.denied", getAuditActor(req), { type: "audit", id: req.path }, "read", "failure", {
      reason: "missing_viewAuditLogs",
    });
    return res.status(403).json({ error: "Permissao negada: viewAuditLogs" });
  }

  next();
}

function requireBackupAccess(req, res, next) {
  if (!canManageBackups(req)) {
    return res.status(403).json({ error: "Permissao negada: manageBackups" });
  }
  next();
}

function requireTrashManageAccess(req, res, next) {
  if (!canManageTrash(req)) {
    return res.status(403).json({ error: "Permissao negada: manageTrash" });
  }
  next();
}

function canCreateFolders(req) {
  return canManageAccess(req) || Boolean(req.user?.permissions?.createFolders);
}

function hasFolderEditAccess(req, folder, entries) {
  if (!folder || folder.isRoot || folder.id === ROOT_FOLDER_ID) return false;
  if (managesUnowned(req, folder.createdBy)) return true;
  return getFolderGrant(req, folder, entries).edit;
}

function hasWritableFolderContent(req, folder) {
  if (!folder || !hasFolderAccess(req, folder)) return false;
  // Every account may upload to the root (what it creates there is private);
  // named folders require edit ownership or an explicit edit grant.
  if (folder.isRoot || folder.id === ROOT_FOLDER_ID) return true;
  return hasFolderEditAccess(req, folder);
}

function hasSharing(acl) {
  return Boolean(Object.keys(acl?.users || {}).length || acl?.groupIds?.length);
}

function serializeFolderForUser(req, folder, entries = loadFilePermissions()) {
  const access = normalizeFolderAccessEntry(folder);
  return {
    ...folder,
    owner: access.owner,
    users: access.users,
    allowedUsers: Object.entries(access.users)
      .filter(([, permission]) => permission.read || permission.edit)
      .map(([username]) => username),
    canEdit: hasFolderEditAccess(req, folder, entries),
    canManageAccess: !folder.isRoot && folder.id !== ROOT_FOLDER_ID && administersAccess(req, folder.createdBy),
    shared: hasSharing({ users: access.users, groupIds: folder.groupIds }) || hasSharing(getAccountShare(folder.createdBy, entries)),
  };
}

function normalizeAccessUsers(rawUsers = {}, legacyAllowedUsers = []) {
  const users = {};

  if (rawUsers && typeof rawUsers === "object" && !Array.isArray(rawUsers)) {
    for (const [username, access] of Object.entries(rawUsers)) {
      const cleanUsername = String(username || "").trim();
      if (!cleanUsername) continue;

      const canEdit = Boolean(access?.edit);
      const canRead = Boolean(access?.read) || canEdit;
      if (canRead || canEdit) {
        users[cleanUsername] = { read: canRead, edit: canEdit };
      }
    }
  }

  for (const username of legacyAllowedUsers) {
    users[username] = {
      read: true,
      edit: Boolean(users[username]?.edit),
    };
  }

  return users;
}

function normalizeFolderAccessEntry(folder = {}) {
  return {
    owner: folder.createdBy || "sistema",
    users: normalizeAccessUsers(folder.users, normalizeAllowedUsers(folder.allowedUsers)),
  };
}

function getFilePermissionKey(folderId, fileName) {
  return `${folderId || ROOT_FOLDER_ID}/${path.basename(fileName || "")}`;
}

function getFileExpirationKey(folderId, fileName) {
  return `${folderId || ROOT_FOLDER_ID}/${path.basename(fileName || "")}`;
}

function getFileExpirationEntry(folderId, fileName, entries = loadFileExpirations()) {
  return entries[getFileExpirationKey(folderId, fileName)] || null;
}

function isFileExpired(folderId, fileName, entries = loadFileExpirations()) {
  const expiresAt = new Date(getFileExpirationEntry(folderId, fileName, entries)?.expiresAt).getTime();
  return Number.isFinite(expiresAt) && expiresAt <= Date.now();
}

function isFolderExpired(folder) {
  const rawExpiresAt = folder?.expiresAt;
  if (rawExpiresAt === null || rawExpiresAt === undefined || rawExpiresAt === "") return false;
  const expiresAt = new Date(rawExpiresAt).getTime();
  return Number.isFinite(expiresAt) && expiresAt <= Date.now();
}

function isFolderAvailable(folderId, folders = loadFolders()) {
  if (folderId === ROOT_FOLDER_ID) return true;
  const folder = folders.find((item) => item.id === folderId);
  return Boolean(folder && !isFolderExpired(folder));
}

function getFileVersionKey(folderId, fileName) {
  return `${folderId || ROOT_FOLDER_ID}/${path.basename(fileName || "")}`;
}

function getEncryptedFileKey(folderId, fileName) {
  return `${folderId || ROOT_FOLDER_ID}/${path.basename(fileName || "")}`;
}

function getEncryptedFileMetadata(folderId, fileName, entries = loadEncryptedFiles()) {
  const name = path.basename(fileName || "");
  const key = getEncryptedFileKey(folderId, name);
  if (Object.hasOwn(entries, key)) return entries[key];
  if (Object.hasOwn(entries, name)) return entries[name];

  for (const [entryKey, entry] of Object.entries(entries || {})) {
    const entryName = path.basename(entry?.fileName || entry?.originalFilename || entryKey);
    const entryFolderId = entry?.folderId || (String(entryKey).includes("/") ? String(entryKey).split("/")[0] : ROOT_FOLDER_ID);
    if (entryName === name && entryFolderId === (folderId || ROOT_FOLDER_ID)) {
      return entry;
    }
  }

  return null;
}

function getStoredVersionName(fileName, version) {
  return `${path.basename(fileName || "")}.v${version}`;
}

function normalizeVersionHistory(entry) {
  const versions = Array.isArray(entry?.versions)
    ? entry.versions
        .map((version) => ({
          version: Number(version.version),
          storedAs: path.basename(version.storedAs || ""),
          uploadedBy: version.uploadedBy || "sistema",
          // A missing historical date cannot be fabricated during a read:
          // the signed migration pin needs a stable, independently checkable value.
          uploadedAt: typeof version.uploadedAt === "string" && Number.isFinite(Date.parse(version.uploadedAt))
            ? version.uploadedAt : null,
          size: Number(version.size) || 0,
          comment: version.comment || "",
        }))
        .filter((version) => Number.isInteger(version.version) && version.version > 0 && version.storedAs)
    : [];
  const highestVersion = versions.reduce((max, version) => Math.max(max, version.version), 0);

  return {
    currentVersion: Number(entry?.currentVersion) || highestVersion || 0,
    versions,
  };
}

function getVersionHistory(folderId, fileName, entries = loadFileVersions()) {
  return normalizeVersionHistory(entries[getFileVersionKey(folderId, fileName)]);
}

function ensureVersionHistory(folder, fileName, uploadedBy = "sistema", comment = "Versao inicial", { persist = true } = {}) {
  const entries = loadFileVersions();
  const key = getFileVersionKey(folder.id, fileName);
  const history = normalizeVersionHistory(entries[key]);

  if (history.currentVersion && history.versions.length) {
    return { entries, key, history };
  }

  const currentPath = path.join(folder.uploadDir, fileName);
  if (!isExistingFile(currentPath)) {
    return { entries, key, history: { currentVersion: 0, versions: [] } };
  }

  const stats = fs.statSync(currentPath);
  const createdHistory = {
    currentVersion: 1,
    versions: [{
      version: 1,
      storedAs: fileName,
      uploadedBy,
      uploadedAt: stats.birthtime?.toISOString?.() || new Date().toISOString(),
      size: stats.size,
      comment,
    }],
  };

  entries[key] = createdHistory;
  if (persist) saveFileVersions(entries);
  return { entries, key, history: createdHistory };
}

function pruneFileVersions(entries, key) {
  const history = normalizeVersionHistory(entries[key]);
  const prunedStoredNames = [];
  let changed = false;

  while (history.versions.length > MAX_FILE_VERSIONS) {
    const removable = history.versions
      .filter((version) => version.version !== history.currentVersion)
      .sort((a, b) => a.version - b.version)[0];

    if (!removable) break;

    if (removable.storedAs) prunedStoredNames.push(removable.storedAs);

    history.versions = history.versions.filter((version) => version.version !== removable.version);
    changed = true;
  }

  if (changed) entries[key] = history;
  return prunedStoredNames;
}

function prepareCloudUploadAbsenceMutations(folderId, currentFileName, storedNames) {
  const cloudEnabled = isCloudStorageEnabled();
  const snapshots = [];
  const rollback = () => {
    for (const snapshot of [...snapshots].reverse()) {
      try { cloudUploadMutationQueue.restoreRecord(folderId, snapshot.fileName, snapshot.record); }
      catch (error) { console.error("[cloud-upload] pruned-version queue rollback failed:", sanitizeLogValue(error.message)); }
    }
  };
  try {
    for (const fileName of new Set(storedNames.filter((value) => typeof value === "string" && value === path.basename(value) && value !== path.basename(currentFileName)))) {
      const record = cloudUploadMutationQueue.getRecord(folderId, fileName);
      if (!cloudEnabled && !record) continue;
      snapshots.push({ fileName, record });
      cloudUploadMutationQueue.setDesired(folderId, fileName, "absent");
    }
  } catch (error) {
    rollback();
    throw error;
  }
  return { queued: snapshots.length > 0, rollback };
}

function deletePrunedFileVersions(folder, key, storedNames, cloudQueuePrepared = false) {
  for (const storedAs of storedNames) {
    if (typeof storedAs !== "string" || storedAs !== path.basename(storedAs) || storedAs === path.basename(key)) continue;

    const storedPath = path.join(folder.uploadDir, storedAs);
    try {
      if (fs.existsSync(storedPath)) fs.rmSync(storedPath, { force: true });
    } catch (error) {
      console.error("Erro ao remover versao antiga local:", sanitizeLogValue(error.message));
    }

  }
  if (cloudQueuePrepared) processCloudUploadMutationsLater();
}

function restoreFileVersionsJsonSnapshot(snapshot) {
  if (!shouldWriteLegacyJson()) return;
  const target = path.resolve(FILE_VERSIONS_FILE);
  if (snapshot === null) {
    fs.rmSync(target, { force: true });
    return;
  }

  const rollbackPath = `${target}.rollback-${crypto.randomBytes(8).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(rollbackPath, snapshot, { flag: "wx", mode: 0o600 });
    fs.renameSync(rollbackPath, target);
  } finally {
    fs.rmSync(rollbackPath, { force: true });
  }
}

function recordApprovedFileVersion(folder, fileName, pendingPath, uploadedBy, comment = "") {
  const currentPath = path.join(folder.uploadDir, fileName);
  const exists = isExistingFile(currentPath);
  const initialComment = comment || "Versao inicial";
  let historySnapshot = null;
  if (shouldWriteLegacyJson()) {
    try { historySnapshot = fs.readFileSync(FILE_VERSIONS_FILE); }
    catch (error) { if (error.code !== "ENOENT") throw error; }
  }

  if (!exists) {
    let promoted = false;
    try {
      fs.renameSync(pendingPath, currentPath);
      promoted = true;
      const { entries } = ensureVersionHistory(folder, fileName, uploadedBy || "sistema", initialComment, { persist: false });
      saveFileVersions(entries, { tolerateLegacyJsonMirrorFailure: true });
    } catch (error) {
      try {
        if (promoted && isExistingFile(currentPath) && !isExistingFile(pendingPath)) fs.renameSync(currentPath, pendingPath);
        restoreFileVersionsJsonSnapshot(historySnapshot);
      } catch (rollbackError) {
        console.error("Erro ao reverter aprovacao inicial:", sanitizeLogValue(rollbackError.message));
      }
      throw error;
    }
    return { currentVersion: 1, replaced: false };
  }

  let archivedPath = null;
  let currentArchived = false;
  let pendingPromoted = false;
  let entries;
  let key;
  let history;
  let cloudPrunePreparation = null;
  try {
    const currentOwner = normalizeFilePermissionEntry(getFilePermissionEntry(folder.id, fileName)).owner;
    ({ entries, key, history } = ensureVersionHistory(folder, fileName, currentOwner, "Versao inicial", { persist: false }));
    const oldCurrentVersion = history.currentVersion || 1;
    const archivedName = getStoredVersionName(fileName, oldCurrentVersion);
    archivedPath = path.join(folder.uploadDir, archivedName);
    if (fs.existsSync(archivedPath)) throw new Error("Arquivo de versao atual ja existe");

    fs.renameSync(currentPath, archivedPath);
    currentArchived = true;
    for (const version of history.versions) {
      if (version.version === oldCurrentVersion) {
        version.storedAs = archivedName;
        version.size = fs.statSync(archivedPath).size;
      }
    }

    fs.renameSync(pendingPath, currentPath);
    pendingPromoted = true;
    const stats = fs.statSync(currentPath);
    const newVersion = oldCurrentVersion + 1;
    history.currentVersion = newVersion;
    history.versions.push({
      version: newVersion,
      storedAs: fileName,
      uploadedBy: uploadedBy || "sistema",
      uploadedAt: new Date().toISOString(),
      size: stats.size,
      comment: comment || "",
    });

    entries[key] = history;
    const prunedStoredNames = pruneFileVersions(entries, key);
    cloudPrunePreparation = prepareCloudUploadAbsenceMutations(folder.id, fileName, prunedStoredNames);
    saveFileVersions(entries, { tolerateLegacyJsonMirrorFailure: true });
    deletePrunedFileVersions(folder, key, prunedStoredNames, cloudPrunePreparation?.queued);
    return { currentVersion: newVersion, replaced: true };
  } catch (error) {
    if (cloudPrunePreparation) cloudPrunePreparation.rollback();
    try {
      if (pendingPromoted && isExistingFile(currentPath) && !isExistingFile(pendingPath)) fs.renameSync(currentPath, pendingPath);
      if (currentArchived && archivedPath && isExistingFile(archivedPath) && !isExistingFile(currentPath)) fs.renameSync(archivedPath, currentPath);
      restoreFileVersionsJsonSnapshot(historySnapshot);
    } catch (rollbackError) {
      console.error("Erro ao reverter aprovacao de versao:", sanitizeLogValue(rollbackError.message));
    }
    throw error;
  }
}

function syncFileVersionsToCloud(folderId, fileName) {
  if (!isCloudStorageEnabled()) return false;
  const folder = {
    id: folderId || ROOT_FOLDER_ID,
    uploadDir: getFolderStoragePath("./uploads", folderId || ROOT_FOLDER_ID),
  };
  const history = getVersionHistory(folder.id, fileName);
  const storedNames = new Set([
    path.basename(fileName || ""),
    ...history.versions.map((version) => path.basename(version.storedAs || "")).filter(Boolean),
  ]);

  let queued = false;
  for (const storedName of storedNames) {
    const storedPath = path.join(folder.uploadDir, storedName);
    if (isExistingFile(storedPath)) {
      cloudUploadMutationQueue.setDesired(folder.id, storedName, "present");
      queued = true;
    }
  }
  if (queued) processCloudUploadMutationsLater();
  return queued;
}

function getApprovedFileCloudMutationNames(folder, fileName, pendingPath) {
  const names = new Set([path.basename(fileName || "")]);
  const currentPath = path.join(folder.uploadDir, fileName);
  const entries = loadFileVersions();
  const key = getFileVersionKey(folder.id, fileName);
  if (!isExistingFile(currentPath)) {
    for (const version of getVersionHistory(folder.id, fileName, entries).versions) {
      const storedName = path.basename(version.storedAs || "");
      if (storedName && isExistingFile(path.join(folder.uploadDir, storedName))) names.add(storedName);
    }
    return [...names];
  }

  const owner = normalizeFilePermissionEntry(getFilePermissionEntry(folder.id, fileName)).owner;
  const ensured = ensureVersionHistory(folder, fileName, owner, "Versao inicial", { persist: false });
  const history = normalizeVersionHistory(ensured.history);
  const oldCurrentVersion = history.currentVersion || 1;
  const archivedName = getStoredVersionName(fileName, oldCurrentVersion);
  const nextVersion = oldCurrentVersion + 1;
  const versions = history.versions.map((version) => version.version === oldCurrentVersion
    ? { ...version, storedAs: archivedName, size: fs.statSync(currentPath).size }
    : { ...version });
  versions.push({ version: nextVersion, storedAs: path.basename(fileName), size: fs.statSync(pendingPath).size });
  entries[key] = { currentVersion: nextVersion, versions };
  pruneFileVersions(entries, key);
  for (const version of normalizeVersionHistory(entries[key]).versions) {
    const storedName = path.basename(version.storedAs || "");
    if (storedName && (storedName === path.basename(fileName) || storedName === archivedName || isExistingFile(path.join(folder.uploadDir, storedName)))) names.add(storedName);
  }
  return [...names];
}

function getRestoredVersionCloudMutationNames(folder, fileName, key, history, archivedName, newVersion, restoredSize, archivedSize) {
  const projected = {
    currentVersion: newVersion,
    versions: history.versions.map((version) => version.version === history.currentVersion
      ? { ...version, storedAs: archivedName, size: archivedSize }
      : { ...version }),
  };
  projected.versions.push({ version: newVersion, storedAs: fileName, size: restoredSize });
  const projectedEntries = { [key]: projected };
  pruneFileVersions(projectedEntries, key);
  return [...new Set([
    fileName,
    ...normalizeVersionHistory(projectedEntries[key]).versions.map((version) => path.basename(version.storedAs || "")).filter(Boolean),
  ])].filter((storedName) => storedName === fileName || storedName === archivedName || isExistingFile(path.join(folder.uploadDir, storedName)));
}

function prepareCloudUploadMutations(folderId, fileNames) {
  if (!isCloudStorageEnabled()) return { queued: false, rollback() {} };
  const snapshots = [];
  const rollback = () => {
    for (const snapshot of [...snapshots].reverse()) {
      try { cloudUploadMutationQueue.restoreRecord(folderId, snapshot.fileName, snapshot.record); }
      catch (error) { console.error("[cloud-upload] approval queue rollback failed:", sanitizeLogValue(error.message)); }
    }
  };
  try {
    for (const fileName of new Set(fileNames.map((value) => path.basename(value || "")).filter(Boolean))) {
      const record = cloudUploadMutationQueue.getRecord(folderId, fileName);
      snapshots.push({ fileName, record });
      cloudUploadMutationQueue.setDesired(folderId, fileName, "present");
    }
  } catch (error) {
    rollback();
    throw error;
  }
  return { queued: snapshots.length > 0, rollback };
}

function getVersionFilePath(folder, fileName, versionNumber) {
  const history = getVersionHistory(folder.id, fileName);
  const version = history.versions.find((item) => item.version === Number(versionNumber));
  if (!version) return null;

  return {
    history,
    version,
    filePath: path.join(folder.uploadDir, version.storedAs),
  };
}

function isStoredVersionFile(folderId, fileName, entries = loadFileVersions()) {
  const name = path.basename(fileName || "");

  for (const [key, value] of Object.entries(entries)) {
    if (!key.startsWith(`${folderId || ROOT_FOLDER_ID}/`)) continue;
    const primaryName = path.basename(key);
    if (name === primaryName) continue;

    const history = normalizeVersionHistory(value);
    if (history.versions.some((version) => version.storedAs === name && version.version !== history.currentVersion)) {
      return true;
    }
  }

  const suffix = name.match(/\.v\d+$/i);
  if (!suffix) return false;
  if (entries[getFileVersionKey(folderId, name)]) return false;

  const permissions = loadFilePermissions();
  if (getFilePermissionEntry(folderId, name, permissions)) return false;
  const primaryName = name.slice(0, -suffix[0].length);
  return Boolean(
    getFilePermissionEntry(folderId, primaryName, permissions) ||
    entries[getFileVersionKey(folderId, primaryName)]
  );
}

async function removeFileVersions(folderId, fileName, { remoteAlreadyDeleted = false } = {}) {
  const entries = loadFileVersions();
  const key = getFileVersionKey(folderId, fileName);
  const history = normalizeVersionHistory(entries[key]);
  const uploadDir = getFolderStoragePath("./uploads", folderId);

  for (const version of history.versions) {
    if (version.storedAs && version.storedAs !== fileName) {
      if (!remoteAlreadyDeleted && isCloudStorageEnabled()) {
        await deleteFileFromCloud(folderId, version.storedAs, "uploads");
      }
      fs.rmSync(path.join(uploadDir, version.storedAs), { force: true });
    }
  }

  if (entries[key]) {
    delete entries[key];
    saveFileVersions(entries);
  }
}

function getActionHistoryForFile(folderId, fileName, limit = 80) {
  const targetFolderId = folderId || ROOT_FOLDER_ID;
  const targetName = path.basename(fileName || "");

  if (!targetName) return [];

  return loadActionHistory()
    .filter((entry) => {
      const details = entry.details || {};
      const entryFolderId = details.folderId || details.toFolderId || details.fromFolderId || ROOT_FOLDER_ID;
      const sameFolder = entryFolderId === targetFolderId ||
        details.toFolderId === targetFolderId ||
        details.fromFolderId === targetFolderId;
      const names = [
        entry.fileName,
        details.oldName,
        details.newName,
        details.originalName,
      ].filter(Boolean).map((name) => path.basename(String(name)));

      return sameFolder && names.includes(targetName);
    })
    .slice(0, limit);
}

function renameFileVersions(folderId, oldName, newName) {
  const entries = loadFileVersions();
  const oldKey = getFileVersionKey(folderId, oldName);
  const newKey = getFileVersionKey(folderId, newName);
  const history = normalizeVersionHistory(entries[oldKey]);
  if (!entries[oldKey]) return;

  const uploadDir = getFolderStoragePath("./uploads", folderId);
  for (const version of history.versions) {
    const nextStoredAs = version.version === history.currentVersion
      ? newName
      : getStoredVersionName(newName, version.version);

    if (version.storedAs !== oldName && version.storedAs !== nextStoredAs) {
      const oldVersionPath = path.join(uploadDir, version.storedAs);
      const newVersionPath = path.join(uploadDir, nextStoredAs);
      if (fs.existsSync(oldVersionPath)) fs.renameSync(oldVersionPath, newVersionPath);
    }

    version.storedAs = nextStoredAs;
  }

  entries[newKey] = history;
  delete entries[oldKey];
  saveFileVersions(entries);
}

function moveFileVersions(oldFolderId, oldName, newFolderId, newName) {
  const entries = loadFileVersions();
  const oldKey = getFileVersionKey(oldFolderId, oldName);
  const newKey = getFileVersionKey(newFolderId, newName);
  const history = normalizeVersionHistory(entries[oldKey]);
  if (!entries[oldKey]) return;

  const oldUploadDir = getFolderStoragePath("./uploads", oldFolderId);
  const newUploadDir = getFolderStoragePath("./uploads", newFolderId);
  if (!fs.existsSync(newUploadDir)) fs.mkdirSync(newUploadDir, { recursive: true });

  for (const version of history.versions) {
    const nextStoredAs = version.version === history.currentVersion
      ? newName
      : getStoredVersionName(newName, version.version);

    if (version.storedAs !== oldName) {
      const oldVersionPath = path.join(oldUploadDir, version.storedAs);
      const newVersionPath = path.join(newUploadDir, nextStoredAs);
      if (fs.existsSync(oldVersionPath)) fs.renameSync(oldVersionPath, newVersionPath);
    }

    version.storedAs = nextStoredAs;
  }

  entries[newKey] = history;
  delete entries[oldKey];
  saveFileVersions(entries);
}

function removeFileVersionsForFolder(folderId) {
  const entries = loadFileVersions();
  let changed = false;

  for (const key of Object.keys(entries)) {
    if (entries[key]?.folderId === folderId || key.startsWith(`${folderId}/`)) {
      delete entries[key];
      changed = true;
    }
  }

  if (changed) saveFileVersions(entries);
}

function cleanupOpenFileTokens() {
  const now = Date.now();

  for (const [token, entry] of openFileTokens.entries()) {
    if (!entry?.expiresAt || entry.expiresAt <= now) {
      openFileTokens.delete(token);
    }
  }
}

function createOpenFileToken(folderId, fileName, options = {}) {
  cleanupOpenFileTokens();
  const token = crypto.randomBytes(24).toString("hex");
  openFileTokens.set(token, {
    folderId,
    fileName,
    filePath: options.filePath || null,
    downloadName: options.downloadName || fileName,
    cloudFileName: options.cloudFileName || path.basename(options.filePath || fileName),
    managerReviewUsername: options.managerReviewUsername || null,
    browserSessionHash: null,
    redemptionInProgress: false,
    expiresAt: Date.now() + OPEN_FILE_TOKEN_TTL_MS,
  });
  return token;
}

function isActiveContentFile(fileName) {
  return [".html", ".htm", ".svg", ".xml", ".xhtml", ".xht", ".mhtml", ".mht", ".js", ".mjs", ".cjs"].includes(path.extname(fileName || "").toLowerCase());
}

function getFileContentDisposition(fileName, dispositionType = "inline") {
  const fallbackName = path.basename(fileName || "arquivo")
    .replace(/[^\x20-\x7E]/g, "_")
    .replace(/["\\]/g, "_");
  const safeDisposition = dispositionType === "attachment" || isActiveContentFile(fileName) ? "attachment" : "inline";

  return `${safeDisposition}; filename="${fallbackName}"; filename*=UTF-8''${encodeURIComponent(fileName)}`;
}

function getMimeType(fileName) {
  const extension = path.extname(fileName || "").toLowerCase();
  const types = {
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".pdf": "application/pdf",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".png": "image/png",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".svg": "image/svg+xml",
    ".bmp": "image/bmp",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".m4v": "video/mp4",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".ogg": "audio/ogg",
    ".oga": "audio/ogg",
    ".m4a": "audio/mp4",
    ".flac": "audio/flac",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".cjs": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".md": "text/markdown; charset=utf-8",
    ".csv": "text/csv; charset=utf-8",
    ".xml": "application/xml; charset=utf-8",
    ".yml": "text/yaml; charset=utf-8",
    ".yaml": "text/yaml; charset=utf-8",
    ".zip": "application/zip",
    ".exe": "application/octet-stream",
    ".msi": "application/octet-stream",
    ".doc": "application/msword",
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xls": "application/vnd.ms-excel",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".ppt": "application/vnd.ms-powerpoint",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  };

  return types[extension] || "application/octet-stream";
}

function getPreviewKind(fileName) {
  const extension = path.extname(fileName || "").toLowerCase();
  if ([".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"].includes(extension)) return "image";
  if (extension === ".pdf") return "pdf";
  if ([".mp3", ".wav", ".ogg", ".oga", ".flac", ".m4a"].includes(extension)) return "audio";
  if ([".mp4", ".webm", ".mov", ".m4v"].includes(extension)) return "video";
  if ([".doc", ".docx"].includes(extension)) return "document";
  if ([
    ".txt", ".json", ".js", ".mjs", ".cjs", ".css", ".html", ".htm", ".md", ".csv",
    ".xml", ".yml", ".yaml", ".log", ".ini", ".env", ".sql", ".sh", ".bat", ".ps1",
    ".py", ".java", ".c", ".cpp", ".h", ".hpp", ".cs", ".php", ".rb", ".go", ".rs",
    ".ts", ".tsx", ".jsx",
  ].includes(extension)) return "text";
  return "unsupported";
}

function isInlinePreviewFile(fileName) {
  return ["image", "pdf", "audio", "video"].includes(getPreviewKind(fileName));
}

function getServerMasterKey(options = {}) {
  return readServerMasterKey({ ...options, filePath: SERVER_MASTER_KEY_FILE });
}

async function deriveKeyFromPassword(password, salt = null) {
  const effectiveSalt = salt || crypto.randomBytes(16);
  return {
    key: await pbkdf2Async(String(password || ""), effectiveSalt, ENCRYPTION_ITERATIONS, 32, "sha256"),
    salt: effectiveSalt,
  };
}

async function getUserEncryptionKey(username) {
  const serverSecret = getServerMasterKey();
  const userSalt = crypto.createHash("sha256").update(`${username || "sistema"}:rootark-user-key`).digest();
  return pbkdf2Async(serverSecret, userSalt, ENCRYPTION_ITERATIONS, 32, "sha256");
}

async function resolveEncryptionKeys(level, req, password, metadata = null) {
  const owner = metadata?.accessControl?.owner || metadata?.uploadedBy || req.user?.username;
  if (level === "server-key") return [{ key: getServerMasterKey(), type: "server" }];
  if (level === "user-key") return [{ key: await getUserEncryptionKey(owner), type: "user" }];
  if (level === "password") {
    if (!password || String(password).length < 8) throw new Error("Senha obrigatoria com no minimo 8 caracteres");
    const salt = metadata?.salt ? Buffer.from(metadata.salt, "hex") : null;
    const derived = await deriveKeyFromPassword(password, salt);
    return [{ key: derived.key, type: "password", salt: derived.salt }];
  }
  if (level === "dual") {
    if (!password || String(password).length < 8) throw new Error("Senha obrigatoria com no minimo 8 caracteres");
    const salt = metadata?.salt ? Buffer.from(metadata.salt, "hex") : null;
    const derived = await deriveKeyFromPassword(password, salt);
    try {
      return [
        { key: getServerMasterKey(), type: "server" },
        { key: derived.key, type: "password", salt: derived.salt },
      ];
    } catch (error) {
      derived.key.fill(0);
      throw error;
    }
  }
  return [];
}

async function encryptFileInPlace(filePath, options) {
  const level = options.encryptionLevel || "none";
  if (level === "none") return null;
  if (!ENCRYPTION_LEVELS[level]) throw new Error("Nivel de criptografia invalido");
  const expiresInDays = options.expiresInDays ? Number(options.expiresInDays) : null;
  if (options.expiresInDays && (!Number.isFinite(expiresInDays) || expiresInDays <= 0 || expiresInDays > 365)) {
    throw new Error("Expiracao criptografada invalida");
  }

  const owner = options.req.user.username;
  const fileEncryptionContextId = crypto.randomBytes(16).toString("base64url");
  const aad = buildFileEncryptionAad({
    fileEncryptionContextId,
    uploadedBy: owner,
    accessControl: { owner },
  });
  let buffer = fs.readFileSync(filePath);
  const layers = [];
  let keys = [];
  try {
    keys = await resolveEncryptionKeys(level, options.req, options.password);

    for (const layer of keys) {
      const previous = buffer;
      const encrypted = encryptBuffer(previous, layer.key, aad);
      buffer = encrypted.encrypted;
      previous.fill(0);
      layers.push({
        type: layer.type,
        iv: encrypted.iv.toString("hex"),
        authTag: encrypted.authTag.toString("hex"),
      });
      if (layer.salt) layers[layers.length - 1].salt = layer.salt.toString("hex");
    }

    if (typeof options.revalidateBeforeWrite !== "function") {
      throw new Error("Encrypted upload requires an authorization revalidation callback");
    }
    const authorizedToWrite = await options.revalidateBeforeWrite();
    if (!authorizedToWrite) {
      const error = new Error("Encrypted upload authorization changed before encryption output was written");
      error.code = "ENCRYPTED_UPLOAD_AUTHORIZATION_CHANGED";
      throw error;
    }

    fs.writeFileSync(filePath, buffer);
    return {
      originalFilename: options.originalName,
      fileName: options.fileName,
      folderId: options.folderId,
      uploadedBy: owner,
      uploadedAt: new Date().toISOString(),
      size: options.originalSize,
      encryptedSize: buffer.length,
      encryptionLevel: level,
      encryptionVersion: 2,
      fileEncryptionContextId,
      algorithm: "aes-256-gcm",
      keyDerivation: level === "password" || level === "dual" ? "pbkdf2" : null,
      iterations: level === "password" || level === "dual" ? ENCRYPTION_ITERATIONS : null,
      salt: layers.find((layer) => layer.salt)?.salt || null,
      layers,
      accessControl: {
        owner,
        authorizedUsers: [owner],
        requiresPassword: level === "password" || level === "dual",
        expiresAt: expiresInDays ? new Date(Date.now() + expiresInDays * 24 * 60 * 60 * 1000).toISOString() : null,
      },
      metadata: {
        mimeType: options.mimeType || getMimeType(options.originalName),
        isEncrypted: true,
        canPreview: false,
      },
    };
  } finally {
    for (const layer of keys) if (layer.key instanceof Uint8Array) layer.key.fill(0);
    buffer.fill(0);
  }
}

async function decryptEncryptedFileBuffer(encryptedBuffer, metadata, req, password) {
  let buffer = encryptedBuffer;
  const layers = Array.isArray(metadata.layers) ? metadata.layers.slice().reverse() : [];

  try {
    const aad = metadata.encryptionVersion === 2 ? buildFileEncryptionAad(metadata) : undefined;
    if (metadata.encryptionVersion !== undefined
      && metadata.encryptionVersion !== 1 && metadata.encryptionVersion !== 2) {
      throw new Error("Versao de criptografia invalida");
    }
    for (const layer of layers) {
      let key;
      if (layer.type === "server") key = getServerMasterKey();
      if (layer.type === "user") key = await getUserEncryptionKey(metadata.accessControl?.owner || metadata.uploadedBy);
      if (layer.type === "password") {
        if (!password) throw new Error("Senha obrigatoria");
        key = (await deriveKeyFromPassword(password, Buffer.from(layer.salt || metadata.salt, "hex"))).key;
      }
      if (!key) throw new Error("Camada de criptografia invalida");
      try {
        const encrypted = buffer;
        buffer = decryptBuffer(encrypted, key, layer.iv, layer.authTag, aad);
        encrypted.fill(0);
      } finally {
        if (key instanceof Uint8Array) key.fill(0);
      }
    }
    return buffer;
  } catch (error) {
    buffer.fill(0);
    throw error;
  }
}

function revalidateEncryptedUploadAuthorization(req, res, folderId) {
  if (!refreshAuthenticatedUser(req, res)) return false;
  const currentFolder = getFolderById(folderId);
  if (!currentFolder || !isFolderAvailable(folderId)) {
    res.status(404).json({ error: "Pasta nao encontrada" });
    return false;
  }
  if (!req.user?.permissions?.upload || !hasWritableFolderContent(req, currentFolder)) {
    res.status(403).json({ error: "Permissao negada para upload nesta pasta" });
    return false;
  }
  req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(folderId) };
  return true;
}

function getEncryptedAuthorizedUsers(metadata) {
  const users = new Set(metadata?.accessControl?.authorizedUsers || []);
  const owner = metadata?.accessControl?.owner || metadata?.uploadedBy;
  if (owner) users.add(owner);
  return users;
}

function canAccessEncryptedFile(req, metadata) {
  if (!metadata) return true;
  if (managesUnowned(req, metadata.accessControl?.owner || metadata.uploadedBy)) return true;

  const level = metadata.encryptionLevel || "server-key";
  if (level === "server-key" || level === "password") {
    return true;
  }

  if (level === "user-key" || level === "dual") {
    // The stored key owner is an exact SQLite account principal. Case-folding
    // here would let a distinct account with file ACL read access decrypt
    // another principal's user-key ciphertext using that stored owner key.
    return Array.from(getEncryptedAuthorizedUsers(metadata)).some((username) => username === req.user?.username);
  }

  return false;
}

function saveEncryptedMetadata(folderId, fileName, metadata) {
  const entries = loadEncryptedFiles();
  entries[getEncryptedFileKey(folderId, fileName)] = metadata;
  saveEncryptedFiles(entries);
}

function promoteEncryptedMetadataAfterApproval(folderId, fileName, uploadedBy) {
  const entries = loadEncryptedFiles();
  const name = path.basename(fileName || "");
  const exactKey = getEncryptedFileKey(folderId, name);
  const legacyKeys = [exactKey, name];
  let metadata = null;

  for (const key of legacyKeys) {
    if (entries[key]) {
      metadata = entries[key];
      break;
    }
  }

  if (!metadata) {
    for (const [key, entry] of Object.entries(entries)) {
      const entryName = path.basename(entry?.fileName || entry?.originalFilename || key);
      const entryFolderId = entry?.folderId || (String(key).includes("/") ? String(key).split("/")[0] : ROOT_FOLDER_ID);
      if (entryName === name && entryFolderId === (folderId || ROOT_FOLDER_ID)) {
        metadata = entry;
        break;
      }
    }
  }

  if (!metadata) return null;

  const owner = metadata.accessControl?.owner || metadata.uploadedBy || uploadedBy || "sistema";
  const authorizedUsers = new Set(metadata.accessControl?.authorizedUsers || []);
  if (owner) authorizedUsers.add(owner);
  if (uploadedBy) authorizedUsers.add(uploadedBy);

  const promoted = {
    ...metadata,
    folderId: folderId || ROOT_FOLDER_ID,
    fileName: name,
    accessControl: {
      ...(metadata.accessControl || {}),
      owner,
      authorizedUsers: Array.from(authorizedUsers),
    },
    updatedAt: new Date().toISOString(),
  };

  for (const key of Object.keys(entries)) {
    const entry = entries[key];
    const entryName = path.basename(entry?.fileName || entry?.originalFilename || key);
    const entryFolderId = entry?.folderId || (String(key).includes("/") ? String(key).split("/")[0] : ROOT_FOLDER_ID);
    if ((key === name || key === exactKey || entryName === name) && entryFolderId === (folderId || ROOT_FOLDER_ID)) {
      delete entries[key];
    }
  }

  entries[exactKey] = promoted;
  saveEncryptedFiles(entries);
  return promoted;
}

function removeEncryptedMetadata(folderId, fileName) {
  const entries = loadEncryptedFiles();
  const key = getEncryptedFileKey(folderId, fileName);
  if (!entries[key]) return;
  delete entries[key];
  saveEncryptedFiles(entries);
}

function renameEncryptedMetadata(folderId, oldName, newName) {
  const entries = loadEncryptedFiles();
  const oldKey = getEncryptedFileKey(folderId, oldName);
  const newKey = getEncryptedFileKey(folderId, newName);
  if (!entries[oldKey]) return;
  entries[newKey] = { ...entries[oldKey], fileName: newName };
  delete entries[oldKey];
  saveEncryptedFiles(entries);
}

function moveEncryptedMetadata(oldFolderId, oldName, newFolderId, newName) {
  const entries = loadEncryptedFiles();
  const oldKey = getEncryptedFileKey(oldFolderId, oldName);
  const newKey = getEncryptedFileKey(newFolderId, newName);
  if (!entries[oldKey]) return;
  entries[newKey] = { ...entries[oldKey], folderId: newFolderId, fileName: newName };
  delete entries[oldKey];
  saveEncryptedFiles(entries);
}

function removeEncryptedMetadataForFolder(folderId) {
  const entries = loadEncryptedFiles();
  let changed = false;
  for (const key of Object.keys(entries)) {
    if (entries[key]?.folderId === folderId || key.startsWith(`${folderId}/`)) {
      delete entries[key];
      changed = true;
    }
  }
  if (changed) saveEncryptedFiles(entries);
}

function getPublicEncryptionMetadata(metadata) {
  if (!metadata) return null;
  return {
    isEncrypted: true,
    encryptionLevel: metadata.encryptionLevel,
    originalFilename: metadata.originalFilename,
    requiresPassword: Boolean(metadata.accessControl?.requiresPassword),
    expiresAt: metadata.accessControl?.expiresAt || null,
    canPreview: false,
    owner: metadata.accessControl?.owner || metadata.uploadedBy,
  };
}

function parseRangeHeader(rangeHeader, size) {
  if (!rangeHeader || !String(rangeHeader).startsWith("bytes=")) return null;

  const range = String(rangeHeader).replace("bytes=", "").split(",")[0].trim();
  const [rawStart, rawEnd] = range.split("-");
  let start;
  let end;

  if (rawStart === "") {
    const suffixLength = Number(rawEnd);
    if (!Number.isInteger(suffixLength) || suffixLength <= 0) return null;
    start = Math.max(size - suffixLength, 0);
    end = size - 1;
  } else {
    start = Number(rawStart);
    end = rawEnd ? Number(rawEnd) : size - 1;
  }

  if (
    !Number.isInteger(start) ||
    !Number.isInteger(end) ||
    start < 0 ||
    end < start ||
    start >= size
  ) {
    return { invalid: true };
  }

  return {
    start,
    end: Math.min(end, size - 1),
  };
}

async function sendOptimizedFile(req, res, filePath, downloadName, dispositionType = "inline", options = {}) {
  let readHandle;
  try {
    readHandle = openReadHandle(filePath);
  } catch (error) {
    const unavailable = new Set(["ENOENT", "ENOTDIR", "ELOOP", "FILE_NOT_REGULAR", "FILE_HANDLE_CHANGED"]);
    if (unavailable.has(error.code)) return res.status(404).send("Arquivo nao encontrado");
    console.error("Erro ao abrir arquivo para transmissao:", sanitizeLogValue(error.message));
    return res.status(500).send("Nao foi possivel abrir o arquivo");
  }
  const { stats } = readHandle;
  const size = stats.size;
  const safeName = path.basename(downloadName || path.basename(filePath));
  const range = parseRangeHeader(req.headers.range, size);
  if (range?.invalid) {
    cleanupReadHandle(readHandle);
    res.writeHead(416, {
      "Content-Range": `bytes */${size}`,
      "Accept-Ranges": "bytes",
    });
    res.end();
    return;
  }
  let snapshotAbortController = null;
  let releaseSnapshotBudget = null;
  if (options.snapshotBeforeSend === true) {
    snapshotAbortController = new AbortController();
    const abortSnapshot = () => {
      if (!snapshotAbortController.signal.aborted) {
        snapshotAbortController.abort(new Error("Share client disconnected during snapshot"));
      }
    };
    res.once("close", abortSnapshot);
    req.once("aborted", abortSnapshot);
    if (req.aborted || res.destroyed) abortSnapshot();
    if (snapshotAbortController.signal.aborted) {
      cleanupReadHandle(readHandle);
      return;
    }
    releaseSnapshotBudget = privateShareSnapshotBudget.reserve(size);
    if (!releaseSnapshotBudget) {
      cleanupReadHandle(readHandle);
      res.setHeader("Retry-After", "5");
      return res.status(503).type("text/plain").send("Compartilhamento temporariamente ocupado.");
    }
    readHandle.cleanupCallback = releaseSnapshotBudget;
    releaseSnapshotBudget = null;
    try {
      readHandle = await snapshotReadHandle(filePath, readHandle, { signal: snapshotAbortController.signal });
    } catch (error) {
      if (snapshotAbortController.signal.aborted || req.aborted || res.destroyed) return;
      const unavailable = new Set(["ENOENT", "ENOTDIR", "ELOOP", "FILE_NOT_REGULAR", "FILE_HANDLE_CHANGED"]);
      const safeCode = safeSnapshotErrorCode(error);
      if (unavailable.has(safeCode)) return res.status(404).send("Arquivo nao encontrado");
      console.error("Erro ao preparar snapshot para transmissao:", safeCode);
      return res.status(500).send("Nao foi possivel preparar o arquivo");
    }
    if (snapshotAbortController.signal.aborted || req.aborted || res.destroyed) {
      cleanupReadHandle(readHandle);
      return;
    }
  }
  const { fd } = readHandle;
  const cacheControl = options.cacheControl || "private, max-age=3600";
  const highWaterMark = Number(options.highWaterMark) || 1024 * 1024;
  // Versioned legacy migration signs/pins the historical upload date, not
  // the filesystem mtime of a freshly rehydrated ciphertext cache copy.
  // Never silently omit or emit a noncanonical HTTP date when opted in.
  let lastModified = null;
  if (options.includeLastModified === true) {
    lastModified = options.lastModified;
    if (typeof lastModified !== "string" || !Number.isFinite(Date.parse(lastModified))
      || new Date(lastModified).toUTCString() !== lastModified) {
      cleanupReadHandle(readHandle);
      return res.status(409).send("Metadados historicos da versao indisponiveis");
    }
  }

  if (typeof options.beforeSend === "function") {
    if (req.aborted || res.destroyed || snapshotAbortController?.signal.aborted) {
      cleanupReadHandle(readHandle);
      return;
    }
    let rejection;
    try {
      rejection = options.beforeSend(readHandle);
    } catch {
      cleanupReadHandle(readHandle);
      return res.status(500).send("Erro ao autorizar transmissao");
    }
    if (rejection) {
      cleanupReadHandle(readHandle);
      if (typeof options.onBeforeSendReject === "function") return options.onBeforeSendReject(rejection);
      return res.status(rejection.status || 403).type("text/plain").send(rejection.error || "Link indisponivel.");
    }
  }

  const commonHeaders = {
    "Accept-Ranges": "bytes",
    "Cache-Control": cacheControl,
    "Content-Type": options.contentType || getMimeType(safeName),
    "Content-Disposition": getFileContentDisposition(safeName, dispositionType),
    "X-Content-Type-Options": "nosniff",
  };
  if (lastModified !== null) commonHeaders["Last-Modified"] = lastModified;
  if (isActiveContentFile(safeName)) commonHeaders["Content-Security-Policy"] = "sandbox; default-src 'none'";

  const streamOptions = { highWaterMark };
  if (readHandle.cleanupPath) streamOptions.start = 0;
  let statusCode = 200;
  let headers = {
    ...commonHeaders,
    "Content-Length": size,
  };

  if (range) {
    statusCode = 206;
    streamOptions.start = range.start;
    streamOptions.end = range.end;
    headers = {
      ...commonHeaders,
      "Content-Range": `bytes ${range.start}-${range.end}/${size}`,
      "Content-Length": range.end - range.start + 1,
    };
  }

  let stream;
  try {
    res.writeHead(statusCode, headers);
    stream = fs.createReadStream(null, { ...streamOptions, fd, autoClose: true });
    // Ownership of fd is transferred to ReadStream. Cleanup must never close
    // the numeric descriptor again after Node has auto-closed it.
    readHandle.fdOwned = false;
    if (readHandle.cleanupPath) readHandle.fdTransferredToStream = true;
  } catch (error) {
    cleanupReadHandle(readHandle);
    if (!res.headersSent) return res.status(500).send("Erro ao transmitir arquivo");
    return res.destroy(error);
  }

  stream.on("error", (error) => {
    console.error("Erro ao transmitir arquivo:", sanitizeLogValue(error.message));
    if (!res.headersSent) res.status(500).end("Erro ao transmitir arquivo");
    else res.destroy(error);
  });
  stream.once("close", () => cleanupReadHandle(readHandle));

  res.once("close", () => {
    if (!res.writableEnded && !stream.destroyed) stream.destroy();
  });

  stream.pipe(res);
}

function removeFileExpiration(folderId, fileName) {
  const entries = loadFileExpirations();
  const key = getFileExpirationKey(folderId, fileName);
  if (!entries[key]) return;

  delete entries[key];
  saveFileExpirations(entries);
}

function renameFileExpiration(folderId, oldName, newName) {
  const entries = loadFileExpirations();
  const oldKey = getFileExpirationKey(folderId, oldName);
  const newKey = getFileExpirationKey(folderId, newName);
  if (!entries[oldKey]) return;

  entries[newKey] = {
    ...entries[oldKey],
    folderId,
    fileName: newName,
    updatedAt: new Date().toISOString(),
  };
  delete entries[oldKey];
  saveFileExpirations(entries);
}

function moveFileExpiration(oldFolderId, oldName, newFolderId, newName) {
  const entries = loadFileExpirations();
  const oldKey = getFileExpirationKey(oldFolderId, oldName);
  const newKey = getFileExpirationKey(newFolderId, newName);
  if (!entries[oldKey]) return;

  entries[newKey] = {
    ...entries[oldKey],
    folderId: newFolderId,
    fileName: newName,
    updatedAt: new Date().toISOString(),
  };
  delete entries[oldKey];
  saveFileExpirations(entries);
}

function removeFileExpirationsForFolder(folderId) {
  const entries = loadFileExpirations();
  let changed = false;

  for (const key of Object.keys(entries)) {
    if (entries[key]?.folderId === folderId || key.startsWith(`${folderId}/`)) {
      delete entries[key];
      changed = true;
    }
  }

  if (changed) saveFileExpirations(entries);
}

function getFilePermissionEntry(folderId, fileName, entries = loadFilePermissions()) {
  return entries[getFilePermissionKey(folderId, fileName)] || null;
}

function normalizeFilePermissionEntry(entry) {
  const legacyAllowedUsers = normalizeAllowedUsers(entry?.allowedUsers);
  const rawUsers = entry?.users && typeof entry.users === "object" ? entry.users : {};
  // A Map, never an object written through a request-controlled key.
  const users = new Map();

  for (const [username, access] of Object.entries(rawUsers)) {
    const cleanUsername = String(username || "").trim();
    if (!cleanUsername) continue;

    const canEdit = Boolean(access?.edit);
    const canRead = Boolean(access?.read) || canEdit;
    if (canRead || canEdit) {
      users.set(cleanUsername, { read: canRead, edit: canEdit });
    }
  }

  for (const username of legacyAllowedUsers) {
    users.set(username, { read: true, edit: Boolean(users.get(username)?.edit) });
  }

  return {
    public: entry ? Boolean(entry.public) : true,
    owner: entry?.owner || "sistema",
    users: Object.fromEntries(users),
  };
}

function toPublicUserRecord({ password, totpSecret, totpPendingSecret, totpRecoveryHashes, totpLastUsedStep, storageRevision, ...user }) {
  return user;
}

function normalizeFolderGroupIds(value, allowMissing = true) {
  if (value === undefined && allowMissing) return undefined;
  if (!groupsStore) return null;
  return groupsStore?.validateIds(value);
}

function hasFileAccess(req, folder, fileName, entries = loadFilePermissions(), expirationEntries = loadFileExpirations(), orphanSnapshot = null) {
  if (!hasFolderAccess(req, folder, entries) || isFileExpired(folder.id, fileName, expirationEntries)) return false;
  if (isAliasName(folder.id, fileName, entries)) return false;
  if (managesUnowned(req, getRecordedOwner(folder.id, fileName, entries))) return true;
  const grant = getFileGrant(req, folder, fileName, entries);
  if (restoreProviderOrphans.isSuppressed(folder.id, fileName, "uploads", orphanSnapshot)) return Boolean(canManageAccess(req)) && grant.read;
  return grant.read;
}

function hasFileEditAccess(req, folder, fileName, entries = loadFilePermissions(), orphanSnapshot = null) {
  if (!hasFolderAccess(req, folder, entries) || isAliasName(folder.id, fileName, entries)) return false;
  if (managesUnowned(req, getRecordedOwner(folder.id, fileName, entries))) return true;
  const grant = getFileGrant(req, folder, fileName, entries);
  if (restoreProviderOrphans.isSuppressed(folder.id, fileName, "uploads", orphanSnapshot)) return Boolean(canManageAccess(req)) && grant.edit;
  return grant.edit;
}

function hasPublicShareAccess(req, folder, fileName, entries = loadFilePermissions(), expirationEntries = loadFileExpirations(), orphanSnapshot = null) {
  if (!hasFolderAccess(req, folder, entries) || isFileExpired(folder.id, fileName, expirationEntries)) return false;
  if (isAliasName(folder.id, fileName, entries)) return false;
  if (managesUnowned(req, getRecordedOwner(folder.id, fileName, entries))) return true;
  if (restoreProviderOrphans.isSuppressed(folder.id, fileName, "uploads", orphanSnapshot)
    && !(canManageAccess(req) && getFileGrant(req, folder, fileName, entries).read)) return false;
  const owner = getFilePermissionEntry(folder.id, fileName, entries)?.owner;
  // Authentication and the account store distinguish "Alice" from "alice".
  // A different account with only a case-colliding name must never mint a
  // public capability for the owner's private file.
  return typeof owner === "string" && owner.trim() !== "" && !sameUsername(owner, "sistema")
    && owner === req.user?.username;
}

function hasCurrentShareCreatorAccess(link) {
  const creatorUsername = typeof link?.createdBy === "string" ? link.createdBy : "";
  if (!creatorUsername) return false;
  try {
    const creator = loadCurrentAuthenticatedUser(creatorUsername);
    const folder = getFolderById(link.folderId || ROOT_FOLDER_ID);
    if (!creator || creator.disabled || creator.username !== creatorUsername || !folder) return false;
    const permissions = normalizeUserPermissions(creator);
    if (permissions.listFiles !== true) return false;
    const creatorUser = {
      username: creator.username,
      role: creator.role,
      permissions,
    };
    return hasPublicShareAccess({ user: creatorUser }, folder, link.fileName);
  } catch {
    return false;
  }
}

function hasReadableFolderAccess(req, folder) {
  return hasFolderAccess(req, folder);
}

function getReadableFolderOrRespond(req, res, rawFolderId = ROOT_FOLDER_ID) {
  const folderId = String(rawFolderId || ROOT_FOLDER_ID);
  const folder = getFolderById(folderId);

  if (!folder || !isFolderAvailable(folderId)) {
    res.status(404).json({ error: "Pasta nao encontrada" });
    return null;
  }

  if (!hasReadableFolderAccess(req, folder)) {
    res.status(403).json({ error: "Acesso negado a esta pasta" });
    return null;
  }

  const paths = ensureFolderDirectories(folder.id);
  return { ...folder, ...paths };
}

function removeFilePermission(folderId, fileName) {
  const entries = loadFilePermissions();
  const key = getFilePermissionKey(folderId, fileName);
  if (!entries[key]) return;

  delete entries[key];
  saveFilePermissions(entries);
}

function renameFilePermission(folderId, oldName, newName) {
  const entries = loadFilePermissions();
  const oldKey = getFilePermissionKey(folderId, oldName);
  const newKey = getFilePermissionKey(folderId, newName);
  if (!entries[oldKey]) return;

  entries[newKey] = {
    ...entries[oldKey],
    folderId,
    fileName: newName,
    updatedAt: new Date().toISOString(),
  };
  delete entries[oldKey];
  saveFilePermissions(entries);
}

function moveFilePermission(oldFolderId, oldName, newFolderId, newName, inheritDestinationSharing = true) {
  const entries = loadFilePermissions();
  const oldKey = getFilePermissionKey(oldFolderId, oldName);
  const newKey = getFilePermissionKey(newFolderId, newName);
  const current = entries[oldKey] || {
    folderId: oldFolderId,
    fileName: oldName,
    public: true,
    users: {},
    groupIds: [],
  };

  entries[newKey] = {
    ...current,
    folderId: newFolderId,
    fileName: newName,
    public: inheritDestinationSharing ? current.public : false,
    updatedAt: new Date().toISOString(),
  };
  delete entries[oldKey];
  saveFilePermissions(entries);
}

function setFileOwner(folderId, fileName, owner) {
  if (!owner) return;

  const entries = loadFilePermissions();
  const key = getFilePermissionKey(folderId, fileName);
  const current = normalizeFilePermissionEntry(entries[key]);
  const recordedOwner = entries[key]?.owner;

  entries[key] = {
    folderId,
    fileName,
    // A new version never takes the file away from its owner (issue #472).
    owner: recordedOwner && recordedOwner !== "sistema" ? recordedOwner : owner,
    public: current.public,
    users: current.users,
    groupIds: entries[key]?.groupIds || [],
    updatedAt: new Date().toISOString(),
    updatedBy: "sistema",
  };

  saveFilePermissions(entries);
}

function removeFilePermissionsForFolder(folderId) {
  const entries = loadFilePermissions();
  let changed = false;

  for (const key of Object.keys(entries)) {
    if (entries[key]?.folderId === folderId || key.startsWith(`${folderId}/`)) {
      delete entries[key];
      changed = true;
    }
  }

  if (changed) saveFilePermissions(entries);
}

function removeUserFromFilePermissions(username) {
  const entries = loadFilePermissions();
  let changed = false;

  const shares = loadAccountShares();
  const kept = Object.fromEntries(Object.entries(shares).filter(([owner]) => owner !== username)
    .map(([owner, share]) => [owner, { ...share, users: Object.fromEntries(Object.entries(share.users || {}).filter(([name]) => name !== username)) }]));
  if (JSON.stringify(kept) !== JSON.stringify(shares)) saveAccountShares(kept);

  for (const entry of Object.values(entries)) {
    if (Array.isArray(entry.allowedUsers)) {
      const nextUsers = entry.allowedUsers.filter((user) => user !== username);
      if (nextUsers.length !== entry.allowedUsers.length) {
        entry.allowedUsers = nextUsers;
        changed = true;
      }
    }

    if (entry.users && typeof entry.users === "object") {
      const matchingUser = Object.entries(entry.users).find(([candidate]) => candidate === username);
      if (matchingUser?.[1]) {
        entry.users = Object.fromEntries(Object.entries(entry.users).filter(([candidate]) => candidate !== username));
        entry.updatedAt = new Date().toISOString();
        changed = true;
      }
    }
  }

  if (changed) saveFilePermissions(entries);
}

function removeUserFromFolderPermissions(username) {
  const folders = loadFolders();
  let changed = false;

  for (const folder of folders) {
    if (Array.isArray(folder.allowedUsers)) {
      const nextUsers = folder.allowedUsers.filter((user) => user !== username);
      if (nextUsers.length !== folder.allowedUsers.length) {
        folder.allowedUsers = nextUsers;
        changed = true;
      }
    }

    if (folder.users && typeof folder.users === "object") {
      const matchingUser = Object.entries(folder.users).find(([candidate]) => candidate === username);
      if (matchingUser?.[1]) {
        folder.users = Object.fromEntries(Object.entries(folder.users).filter(([candidate]) => candidate !== username));
        folder.updatedAt = new Date().toISOString();
        changed = true;
      }
    }
  }

  if (changed) saveFolders(folders);
}

async function deleteFolderContents(folder) {
  const folderId = folder.id;
  const uploadDir = getFolderStoragePath("./uploads", folderId);
  const tempDir = getFolderStoragePath("./temp", folderId);

  if (!isSafeFolderChildPath("./uploads", uploadDir) || !isSafeFolderChildPath("./temp", tempDir)) {
    throw new Error("Caminho de pasta invalido");
  }

  await deleteCloudFolder(folderId);
  removePendingEntriesForFolder(folderId);
  removePublicLinksForFolder(folderId);
  removeFilePermissionsForFolder(folderId);
  removeFileExpirationsForFolder(folderId);
  removeFileVersionsForFolder(folderId);
  removeEncryptedMetadataForFolder(folderId);
  fs.rmSync(uploadDir, { recursive: true, force: true });
  fs.rmSync(tempDir, { recursive: true, force: true });
}

function shouldAutoCleanupTrash() {
  return String(process.env.TRASH_AUTO_CLEANUP_ENABLED || "false").toLowerCase() === "true";
}

function isTrashEnabled() {
  return String(process.env.TRASH_ENABLED || "true").toLowerCase() !== "false";
}

function getTrashRetentionDays() {
  const days = Number(process.env.TRASH_RETENTION_DAYS || 30);
  return Number.isFinite(days) && days > 0 ? days : 30;
}

async function cleanupExpiredTrashItems() {
  // Direct retention cleanup is also called independently of the guarded
  // processPendingCloudTrashItems() retry loop. Do not queue a destructive
  // expired-item operation, much less call its provider, under strict cutover.
  if (isZk10LegacyBackupStrict()) return;
  if (!isTrashEnabled()) return;
  if (!shouldAutoCleanupTrash()) return;

  const cutoff = Date.now() - getTrashRetentionDays() * 24 * 60 * 60 * 1000;
  const items = trashRepository.listTrashItems().filter((item) => {
    const deletedAt = new Date(item.deletedAt).getTime();
    return Number.isFinite(deletedAt) && deletedAt <= cutoff;
  });

  let cleanedCount = 0;
  for (const item of items) {
    const cleanupItem = async () => {
      let current;
      try {
        current = trashRepository.getTrashItem(item.id);
      } catch (error) {
        auditLog("trash.delete.failed", { username: "system", role: "system" }, { type: "trash", id: item.id }, "auto_cleanup", "failure", { error: error.message });
        return false;
      }
      const currentDeletedAt = new Date(current?.deletedAt).getTime();
      if (
        !current || current.status !== "trashed" || current.itemType !== item.itemType ||
        current.originalFolderId !== item.originalFolderId || current.originalFileName !== item.originalFileName ||
        current.trashPath !== item.trashPath || current.deletedAt !== item.deletedAt ||
        !Number.isFinite(currentDeletedAt) || currentDeletedAt > cutoff
      ) return false;

      try {
        if (!isCloudStorageEnabled()) {
          trashService.permanentlyDelete({ item: current, deletedBy: "system", loaders: getTrashLoaders() });
        } else {
          const pending = trashService.queueRemoteDeletion({ item: current, deletedBy: "system", loaders: getTrashLoaders(), provider: getCloudStorageStatus().provider });
          if (pending.status === "remote_delete_pending" && pending.metadata?.remoteDeletion) {
            auditLog("trash.remote_delete.queued", { username: "system", role: "system" }, { type: "trash", id: current.id }, "remote_delete", "success", {});
            try {
              const result = await processCloudTrashDeletion(pending);
              const persisted = trashRepository.getTrashItem(current.id) || result;
              const state = persisted.metadata?.remoteDeletion?.state;
              if (state === "completed") auditLog("trash.remote_delete.completed", { username: "system", role: "system" }, { type: "trash", id: current.id }, "remote_delete", "success", {});
              else if (state === "cancelled") auditLog("trash.remote_delete.cancelled", { username: "system", role: "system" }, { type: "trash", id: current.id }, "remote_delete", "success", { reason: persisted.metadata?.remoteDeletion?.cancellationReason });
              else if (state === "terminal_failure") auditLog("trash.remote_delete.failed", { username: "system", role: "system" }, { type: "trash", id: current.id }, "remote_delete", "failure", { category: persisted.metadata?.remoteDeletion?.failureCategory });
              else return false;
            } catch (error) {
              auditLog("trash.remote_delete.operational_failure", { username: "system", role: "system" }, { type: "trash", id: current.id }, "remote_delete", "failure", { category: error.code || "persistence_error" });
              console.error("[cloud-trash] remote deletion state could not be persisted:", error.code || "persistence_error");
              return false;
            }
          }
        }
        if (!isCloudStorageEnabled()) {
          auditLog(
            current.itemType === "file" ? "trash.file.permanently_deleted" : "trash.folder.permanently_deleted",
            { username: "system", role: "system" },
            { type: "trash", id: current.id },
            "auto_cleanup",
            "success",
            { retentionDays: getTrashRetentionDays(), itemType: current.itemType }
          );
        }
        return true;
      } catch (error) {
        auditLog("trash.delete.failed", { username: "system", role: "system" }, { type: "trash", id: item.id }, "auto_cleanup", "failure", {
          error: error.message,
        });
        return false;
      }
    };

    try {
      const cleaned = item.itemType === "file"
        ? await cloudFileLifecycleLock.run(item.originalFolderId, item.originalFileName, cleanupItem)
        : item.itemType === "folder"
          ? await cloudFileLifecycleLock.runFolder(item.originalFolderId, cleanupItem)
          : await cleanupItem();
      if (cleaned) cleanedCount += 1;
    } catch (error) {
      auditLog("trash.delete.failed", { username: "system", role: "system" }, { type: "trash", id: item.id }, "auto_cleanup", "failure", {
        error: error.message,
      });
    }
  }

  if (cleanedCount) broadcastDataChanged("trash", { action: "auto_cleanup", count: cleanedCount });
}

async function cleanupExpiredTemporaryItems() {
  const now = Date.now();

  for (const folder of loadFolders()) {
    const expiresAt = folder.expiresAt ? new Date(folder.expiresAt).getTime() : null;
    if (folder.id === ROOT_FOLDER_ID || !Number.isFinite(expiresAt) || expiresAt > now) continue;
    try {
      await cloudFileLifecycleLock.runFolder(folder.id, async () => {
        const currentFolders = loadFolders();
        const currentFolder = currentFolders.find((item) => item.id === folder.id);
        const currentExpiry = new Date(currentFolder?.expiresAt).getTime();
        if (!currentFolder || !Number.isFinite(currentExpiry) || currentExpiry > now) return;
        await deleteFolderContents(currentFolder);
        saveFolders(currentFolders.filter((item) => item.id !== currentFolder.id));
        addActionHistory("folder_expired", currentFolder.name, "sistema", {
          folderId: currentFolder.id,
          folderName: currentFolder.name,
          expiresAt: currentFolder.expiresAt,
        });
      });
    } catch (error) {
      console.error("Falha ao limpar pasta temporaria:", sanitizeLogValue(error.message));
    }
  }

  try {
    for (const [key, entry] of Object.entries(loadFileExpirations())) {
      const expiresAt = new Date(entry?.expiresAt).getTime();
      if (!Number.isFinite(expiresAt) || expiresAt > now) continue;

      const folderId = entry.folderId || ROOT_FOLDER_ID;
      const fileName = path.basename(entry.fileName || "");
      if (!fileName) continue;
      await cloudFileLifecycleLock.run(folderId, fileName, async () => {
        const expirations = loadFileExpirations();
        const current = expirations[key];
        const currentExpiry = new Date(current?.expiresAt).getTime();
        if (
          !current || (current.folderId || ROOT_FOLDER_ID) !== folderId || path.basename(current.fileName || "") !== fileName ||
          !Number.isFinite(currentExpiry) || currentExpiry > now
        ) return;

        const filePath = path.join(getFolderStoragePath("./uploads", folderId), fileName);
        const versionNames = getVersionHistory(folderId, fileName).versions
          .map((version) => path.basename(version.storedAs || ""))
          .filter(Boolean);
        if (isCloudStorageEnabled()) {
          for (const storedName of new Set([fileName, ...versionNames])) {
            await deleteFileFromCloud(folderId, storedName, "uploads");
          }
        }
        if (isExistingFile(filePath)) fs.unlinkSync(filePath);
        removePublicLinksForFile(fileName, folderId);
        removeFilePermission(folderId, fileName);
        await removeFileVersions(folderId, fileName, { remoteAlreadyDeleted: isCloudStorageEnabled() });
        delete expirations[key];
        saveFileExpirations(expirations);
        addActionHistory("file_expired", fileName, "sistema", {
          folderId,
          expiresAt: current.expiresAt,
        });
      });
    }
  } catch (error) {
    console.error("Falha ao limpar arquivos temporarios:", sanitizeLogValue(error.message));
  }
}

function sanitizeFolderName(name) {
  const normalized = String(name || "").trim().slice(0, 60);
  return isReservedWindowsDeviceName(normalized) ? "" : normalized;
}

function normalizeAllowedUsers(value) {
  if (Array.isArray(value)) {
    return [...new Set(value.map((user) => String(user).trim()).filter(Boolean))];
  }

  if (typeof value === "string") {
    return [...new Set(value.split(",").map((user) => user.trim()).filter(Boolean))];
  }

  return [];
}

function createFolderId() {
  return crypto.randomBytes(8).toString("hex");
}

function getFolderStoragePath(baseDir, folderId = ROOT_FOLDER_ID) {
  if (folderId === ROOT_FOLDER_ID) return path.resolve(baseDir);
  return path.resolve(baseDir, folderId);
}

function ensureFolderDirectories(folderId) {
  const uploadDir = getFolderStoragePath("./uploads", folderId);
  const tempDir = getFolderStoragePath("./temp", folderId);

  if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir, { recursive: true });
  if (!fs.existsSync(tempDir)) fs.mkdirSync(tempDir, { recursive: true });

  return { uploadDir, tempDir };
}

function isSafeFolderChildPath(baseDir, targetPath) {
  const basePath = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  return resolvedTarget.startsWith(`${basePath}${path.sep}`);
}

function isSafeChildPath(baseDir, targetPath) {
  const basePath = path.resolve(baseDir);
  const resolvedTarget = path.resolve(targetPath);
  return resolvedTarget === basePath || resolvedTarget.startsWith(`${basePath}${path.sep}`);
}

function sanitizeQuarantineFilename(name) {
  const base = path.basename(String(name || "upload.bin")).replace(/[<>:"/\\|?*\x00-\x1F]/g, "_").trim();
  return (base || "upload.bin").slice(0, 120);
}

function getClamAvPort() {
  return Number.isInteger(CLAMAV_PORT) && CLAMAV_PORT > 0 ? CLAMAV_PORT : 3310;
}

function scanFileWithClamAv(filePath) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: CLAMAV_HOST, port: getClamAvPort() });
    const chunks = [];
    let settled = false;

    function finish(error, result) {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (error) reject(error);
      else resolve(result);
    }

    socket.setTimeout(5000, () => finish(new Error("ClamAV indisponivel: timeout")));
    socket.on("error", (error) => finish(error));
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("end", () => {
      const response = Buffer.concat(chunks).toString("utf-8").replace(/\0+$/g, "").trim();
      if (/FOUND$/i.test(response)) {
        const virus = response.replace(/^stream:\s*/i, "").replace(/\s+FOUND$/i, "");
        return finish(null, { status: "infected", provider: "clamav", virus, raw: response.slice(0, 300) });
      }
      if (/OK$/i.test(response)) {
        return finish(null, { status: "clean", provider: "clamav", raw: response.slice(0, 300) });
      }
      return finish(new Error(response || "Resposta invalida do ClamAV"));
    });

    socket.on("connect", () => {
      socket.write(Buffer.from("zINSTREAM\0"));
      const input = fs.createReadStream(filePath);
      input.on("data", (chunk) => {
        const size = Buffer.alloc(4);
        size.writeUInt32BE(chunk.length, 0);
        socket.write(size);
        socket.write(chunk);
      });
      input.on("end", () => socket.write(Buffer.alloc(4)));
      input.on("error", (error) => finish(error));
    });
  });
}

function quarantineUploadedFile(req, options) {
  const folderId = options.folderId || ROOT_FOLDER_ID;
  const originalFilename = path.basename(options.originalName || options.fileName || "upload.bin");
  const storedQuarantineFilename = `${Date.now()}-${crypto.randomBytes(8).toString("hex")}-${sanitizeQuarantineFilename(originalFilename)}`;
  const destinationPath = path.join(UPLOAD_QUARANTINE_DIR, storedQuarantineFilename);

  fs.mkdirSync(UPLOAD_QUARANTINE_DIR, { recursive: true });
  if (!isSafeChildPath(UPLOAD_QUARANTINE_DIR, destinationPath)) {
    throw new Error("Caminho de quarentena invalido");
  }

  try {
    fs.renameSync(options.filePath, destinationPath);
  } catch (error) {
    fs.copyFileSync(options.filePath, destinationPath);
    fs.rmSync(options.filePath, { force: true });
  }

  const entries = loadQuarantine();
  const item = {
    id: crypto.randomUUID(),
    originalFilename,
    storedQuarantineFilename,
    uploader: req.user?.username || "anonymous",
    folderId,
    size: Number(options.size) || fs.statSync(destinationPath).size,
    reason: options.reason || "blocked",
    scanResult: options.scanResult || {},
    timestamp: new Date().toISOString(),
  };
  entries.items.unshift(item);
  saveQuarantine(entries);

  auditLog("upload.quarantined", getAuditActor(req), { type: "quarantine", id: item.id }, "quarantined", "success", {
    reason: item.reason,
    result: item.scanResult?.status || "blocked",
  });

  return item;
}

function quarantineNotice(item) {
  return {
    id: item.id,
    reason: item.reason,
    size: item.size,
    timestamp: item.timestamp,
  };
}

async function scanUploadBeforePending(req, options) {
  const fileName = path.basename(options.fileName || options.originalName || "");
  const folderId = options.folderId || ROOT_FOLDER_ID;
  let extensionNameEnd = fileName.length;
  while (extensionNameEnd > 0) {
    const lastCharacter = fileName[extensionNameEnd - 1];
    if (lastCharacter !== "." && lastCharacter !== " ") break;
    extensionNameEnd -= 1;
  }
  const extension = path.extname(fileName.slice(0, extensionNameEnd)).toLowerCase();
  const auditTarget = { type: "file", id: fileName };

  if (UPLOAD_BLOCK_EXECUTABLES && UPLOAD_SUSPICIOUS_EXTENSIONS.has(extension)) {
    const scanResult = { status: "suspicious", provider: "extension-block", extension };
    auditLog("upload.scan.suspicious", getAuditActor(req), auditTarget, "scan", "failure", {
      filename: fileName,
      folderId,
      reason: "suspicious_extension",
      extension,
    });
    const quarantine = quarantineUploadedFile(req, {
      ...options,
      reason: "suspicious_extension",
      scanResult,
    });
    return {
      allowed: false,
      status: 415,
      error: "Upload bloqueado por politica de seguranca.",
      quarantine,
      scanResult,
    };
  }

  if (!UPLOAD_SCAN_ENABLED) {
    return { allowed: true, scanResult: { status: "skipped", provider: "disabled" } };
  }

  if (UPLOAD_SCAN_PROVIDER !== "clamav") {
    auditLog("upload.scan.clean", getAuditActor(req), auditTarget, "scan", "success", {
      filename: fileName,
      folderId,
      provider: UPLOAD_SCAN_PROVIDER,
      result: "skipped",
    });
    return { allowed: true, scanResult: { status: "skipped", provider: UPLOAD_SCAN_PROVIDER } };
  }

  try {
    const scanResult = await scanFileWithClamAv(options.filePath);
    if (scanResult.status === "infected") {
      auditLog("upload.scan.infected", getAuditActor(req), auditTarget, "scan", "failure", {
        filename: fileName,
        folderId,
        provider: "clamav",
        virus: scanResult.virus,
        reason: "clamav_infected",
      });
      const quarantine = quarantineUploadedFile(req, {
        ...options,
        reason: "clamav_infected",
        scanResult,
      });
      return {
        allowed: false,
        status: 422,
        error: "Upload bloqueado pela verificacao de seguranca.",
        quarantine,
        scanResult,
      };
    }

    auditLog("upload.scan.clean", getAuditActor(req), auditTarget, "scan", "success", {
      filename: fileName,
      folderId,
      provider: "clamav",
      result: scanResult.status,
    });
    return { allowed: true, scanResult };
  } catch (error) {
    const scanResult = { status: "failed", provider: "clamav", error: error.message };
    auditLog("upload.scan.failed", getAuditActor(req), auditTarget, "scan", "failure", {
      filename: fileName,
      folderId,
      provider: "clamav",
      failClosed: UPLOAD_FAIL_CLOSED,
      reason: UPLOAD_FAIL_CLOSED ? "scan_failed_fail_closed" : "scan_failed",
      error: error.message,
    });

    if (UPLOAD_FAIL_CLOSED) {
      const quarantine = quarantineUploadedFile(req, {
        ...options,
        reason: "scan_failed_fail_closed",
        scanResult,
      });
      return {
        allowed: false,
        status: 503,
        error: "Upload bloqueado: scanner indisponivel.",
        quarantine,
        scanResult,
      };
    }

    return { allowed: true, scanResult };
  }
}

function removePendingEntriesForFolder(folderId) {
  const entries = loadPendingUploads();
  let changed = false;

  for (const key of Object.keys(entries)) {
    if (key.startsWith(`${folderId}/`) || entries[key]?.folderId === folderId) {
      delete entries[key];
      changed = true;
    }
  }

  if (changed) savePendingUploads(entries);
}

function getAccessibleFolderOrRespond(req, res, rawFolderId = ROOT_FOLDER_ID) {
  const folder = getAccessibleFolderRecordOrRespond(req, res, rawFolderId);
  if (!folder) return null;
  const paths = ensureFolderDirectories(folder.id);
  return { ...folder, ...paths };
}

function getAccessibleFolderRecordOrRespond(req, res, rawFolderId = ROOT_FOLDER_ID) {
  const folderId = String(rawFolderId || ROOT_FOLDER_ID);
  const folder = getFolderById(folderId);

  if (!folder || !isFolderAvailable(folderId)) {
    res.status(404).json({ error: "Pasta nao encontrada" });
    return null;
  }

  if (!hasFolderAccess(req, folder)) {
    res.status(403).json({ error: "Acesso negado a esta pasta" });
    return null;
  }

  return folder;
}

function getPendingKey(folderId, fileName) {
  return `${folderId || ROOT_FOLDER_ID}/${path.basename(fileName || "")}`;
}

function pendingUploadIdentity(key, entry) {
  const rawKey = String(key || "");
  const slash = rawKey.lastIndexOf("/");
  const name = path.basename(entry?.fileName || (slash >= 0 ? rawKey.slice(slash + 1) : rawKey));
  return {
    name,
    folderId: entry?.folderId || (slash >= 0 ? rawKey.slice(0, slash) : ROOT_FOLDER_ID),
  };
}

function isPendingApprovalId(value) {
  return typeof value === "string"
    && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value);
}

function ensurePendingApprovalIds(entries) {
  let changed = false;
  for (const entry of Object.values(entries)) {
    if (!entry || typeof entry !== "object" || isPendingApprovalId(entry.approvalId)) continue;
    entry.approvalId = crypto.randomUUID();
    changed = true;
  }
  if (changed) savePendingUploads(entries);
  return entries;
}

function isValidFileNameLength(fileName) {
  return fileName.length <= MAX_FILE_NAME_LENGTH;
}

// On Windows a colon selects an NTFS alternate data stream ("a.pdf:x", "a.pdf::$DATA"),
// which would bypass name-keyed trash, expiry and encryption metadata.
function hasWindowsStreamSyntax(fileName, platform = process.platform) {
  return platform === "win32" && String(fileName || "").includes(":");
}

function shortenFileName(fileName) {
  const inputName = path.basename(fileName || "");
  const safeName = hasWindowsStreamSyntax(inputName) ? inputName.replace(/:/g, "_") : inputName;
  if (safeName.length <= MAX_FILE_NAME_LENGTH) return safeName;

  const extension = path.extname(safeName);
  const baseName = path.basename(safeName, extension);
  const maxBaseLength = Math.max(1, MAX_FILE_NAME_LENGTH - extension.length);

  return `${baseName.slice(0, maxBaseLength)}${extension}`;
}

// `replacingRequest` lets an upload reuse a published name (a new version), which
// is allowed only to someone who may edit that file.
function getAvailableUploadFileName(originalName, folderId = ROOT_FOLDER_ID, replacingRequest = null) {
  const shortenedName = shortenFileName(originalName);
  const extension = path.extname(shortenedName);
  const baseName = path.basename(shortenedName, extension);
  let candidate = shortenedName;
  let counter = 1;
  const uploadDir = getFolderStoragePath("./uploads", folderId);
  const tempDir = getFolderStoragePath("./temp", folderId);

  const folder = replacingRequest && getFolderById(folderId);
  const mayReplace = (name) => Boolean(folder) && hasFileEditAccess(replacingRequest, folder, name);
  // A file that exists only in cloud storage still has its ownership entry.
  const isTaken = (name) => fs.existsSync(path.join(tempDir, name))
    || (fs.existsSync(path.join(uploadDir, name)) && !mayReplace(name))
    || (Boolean(folder) && !mayReplace(name)
      && (Boolean(getFilePermissionEntry(folderId, name)) || isAliasName(folderId, name, loadFilePermissions())));

  while (isTaken(candidate)) {
    const suffix = `-${counter}`;
    const maxBaseLength = Math.max(1, MAX_FILE_NAME_LENGTH - extension.length - suffix.length);
    candidate = `${baseName.slice(0, maxBaseLength)}${suffix}${extension}`;
    counter += 1;
  }

  return candidate;
}

function isExistingFile(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

function isGzipFile(filePath) {
  try {
    const fd = fs.openSync(filePath, "r");
    const buffer = Buffer.alloc(2);
    fs.readSync(fd, buffer, 0, 2, 0);
    fs.closeSync(fd);
    return buffer[0] === 0x1f && buffer[1] === 0x8b;
  } catch {
    return false;
  }
}

async function decompressUploadedFileIfNeeded(req) {
  const compression = String(req.body?.rootarkCompression || req.query?.rootarkCompression || "").toLowerCase();
  const trustedPath = getTrustedUploadStagingPath(req.file);
  if (!trustedPath) return false;

  const extension = path.extname(req.file.originalname || req.file.filename || "").toLowerCase();
  const hasGzipHeader = isGzipFile(trustedPath);
  const shouldDecompress = compression === "gzip" || (hasGzipHeader && extension !== ".gz");
  if (!shouldDecompress) return false;

  if (!hasGzipHeader) {
    throw new Error("Upload marcado como compactado, mas o arquivo nao esta em gzip");
  }

  const compressedPath = trustedPath;
  const outputPath = `${compressedPath}.decompressed`;

  try {
    await gunzipUpload(
      fs.createReadStream(compressedPath),
      fs.createWriteStream(outputPath),
      SINGLE_UPLOAD_MAX_BYTES
    );
    fs.rmSync(compressedPath, { force: true });
    fs.renameSync(outputPath, compressedPath);
    req.file.size = fs.statSync(compressedPath).size;
    return true;
  } catch (error) {
    fs.rmSync(outputPath, { force: true });
    if (error.code === "UPLOAD_EXPANDED_SIZE_LIMIT") throw error;
    throw new Error("Nao foi possivel descompactar o upload");
  }
}

async function repairCompressedTempUploads(directory = path.resolve("./temp"), options = {}) {
  // The chunk ledger owns this subtree. Raw opens/closes of its SQLite files
  // can release the live connection's POSIX WAL locks; parts are opaque bytes.
  if (sameChunkStoragePath(directory, CHUNK_UPLOAD_DIR)) return;
  if (!fs.existsSync(directory)) return;

  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);

    if (entry.isDirectory()) {
      if (!options.owner) await repairCompressedTempUploads(fullPath, options);
      continue;
    }

    if (!entry.isFile()) continue;
    if (options.owner && getPendingUploadOwner(options.folderId, entry.name) !== options.owner) continue;
    if (path.extname(entry.name).toLowerCase() === ".gz") continue;
    if (!isGzipFile(fullPath)) continue;

    const outputPath = `${fullPath}.repair`;
    try {
      await gunzipUpload(
        fs.createReadStream(fullPath),
        fs.createWriteStream(outputPath),
        SINGLE_UPLOAD_MAX_BYTES
      );
      fs.renameSync(outputPath, fullPath);
      console.log(`[upload-repair] Arquivo temporario descompactado: ${path.basename(fullPath)}`);
    } catch (error) {
      fs.rmSync(outputPath, { force: true });
      console.error(`[upload-repair] Falha ao recuperar ${path.basename(fullPath)} (${error.code || "UNKNOWN"})`);
    }
  }
}

function cleanupOrphanTempUploads(directory = path.resolve("./temp"), options = {}) {
  if (!fs.existsSync(directory)) return;

  const pendingUploads = loadPendingUploads();
  const pendingNames = new Set();
  for (const [key, entry] of Object.entries(pendingUploads)) {
    const folderId = entry?.folderId || (String(key).includes("/") ? String(key).split("/")[0] : ROOT_FOLDER_ID);
    const fileName = path.basename(entry?.fileName || key);
    pendingNames.add(path.join(getFolderStoragePath("./temp", folderId), fileName));
  }

  const now = Date.now();
  const privateShareSnapshotDirectory = getPrivateShareSnapshotDirectory();
  const walk = (currentDir) => {
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
      const fullPath = path.join(currentDir, entry.name);
      if (path.resolve(fullPath) === privateShareSnapshotDirectory) continue;
      if (fullPath.startsWith(CHUNK_UPLOAD_DIR)) continue;
      if (fullPath.startsWith(SIMPLE_UPLOAD_INCOMING_DIR)) continue;

      if (entry.isDirectory()) {
        if (!options.owner) walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      if (pendingNames.has(path.resolve(fullPath))) continue;
      if (options.owner && getPendingUploadOwner(options.folderId, entry.name) !== options.owner) continue;

      const stats = fs.statSync(fullPath);
      const internalTempFile = /\.(upload|part|repair|decompressed)$/i.test(entry.name);
      const maxAge = internalTempFile ? 5 * 60 * 1000 : 24 * 60 * 60 * 1000;
      if (now - stats.mtimeMs > maxAge) {
        fs.rmSync(fullPath, { force: true });
      }
    }
  };

  walk(directory);
}

function cleanupIncomingUploads() {
  for (const directory of [SIMPLE_UPLOAD_INCOMING_DIR, CHUNK_UPLOAD_INCOMING_DIR]) {
    if (!fs.existsSync(directory)) continue;

    const now = Date.now();
    const chunkOperations = directory === CHUNK_UPLOAD_INCOMING_DIR && chunkUploadQuota
      ? new Map(chunkUploadQuota.operations().map((operation) => [path.resolve(CHUNK_UPLOAD_DIR, operation.relativePath), operation]))
      : null;
    for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
      const fullPath = path.join(directory, entry.name);
      if (!entry.isFile()) continue;
      const isChunkStagingFile = directory === CHUNK_UPLOAD_INCOMING_DIR && /^[a-f0-9]{32}$/i.test(entry.name);
      const isSimpleStagingFile = directory === SIMPLE_UPLOAD_INCOMING_DIR && /^\d+-[a-f0-9]{16}\.(?:upload|webdav)$/i.test(entry.name);
      if (!isSimpleStagingFile && !isChunkStagingFile) continue;

      let stats;
      try { stats = fs.lstatSync(fullPath); }
      catch (error) { if (error.code === "ENOENT") continue; else throw error; }
      if (isChunkStagingFile && (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1)) continue;
      if (now - stats.mtimeMs <= 5 * 60 * 1000) continue;
      if (isChunkStagingFile) {
        if (!chunkOperations) continue;
        const operation = chunkOperations.get(path.resolve(fullPath));
        if (!operation || !["reserved", "writing", "staged"].includes(operation.state)) continue;
        if (stats.size > operation.chargeBytes) continue;
        if (chunkUploadQuota.ownerStatus(operation) !== "dead" || !chunkUploadQuota.claim(operation)) continue;
        const claimedPath = getChunkQuotaOperationFile(operation);
        let currentStats;
        try { currentStats = fs.lstatSync(claimedPath); }
        catch (error) {
          if (error.code === "ENOENT") currentStats = null;
          else {
            if (!chunkUploadQuota.restoreOwner(operation)) throw new Error("Unable to restore stale incoming operation ownership after validation error", { cause: error });
            throw error;
          }
        }
        const changedOrUnsafe = currentStats && (currentStats.isSymbolicLink() || !currentStats.isFile() || currentStats.nlink !== 1 || currentStats.size > operation.chargeBytes || currentStats.dev !== stats.dev || currentStats.ino !== stats.ino || currentStats.size !== stats.size);
        if (changedOrUnsafe) {
          if (!chunkUploadQuota.restoreOwner(operation)) throw new Error("Unable to restore stale incoming operation ownership after file changed");
          continue;
        }
        if (currentStats) {
          try { fs.unlinkSync(claimedPath); }
          catch (error) {
            if (error.code !== "ENOENT" && !chunkUploadQuota.restoreOwner(operation)) throw new Error("Unable to restore stale incoming operation ownership after unlink failure", { cause: error });
            if (error.code !== "ENOENT") throw error;
          }
        }
        if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release stale chunk incoming operation");
        continue;
      }
      fs.rmSync(fullPath, { force: true });
    }
  }
}

function getPendingUploadEntry(folderId, fileName, entries = loadPendingUploads()) {
  const key = getPendingKey(folderId, fileName);
  if (Object.hasOwn(entries, key)) return entries[key] || null;
  if (Object.hasOwn(entries, fileName)) {
    const legacyEntry = entries[fileName];
    const legacyFolderId = legacyEntry?.folderId || ROOT_FOLDER_ID;
    if (legacyFolderId === (folderId || ROOT_FOLDER_ID)) return legacyEntry || null;
  }
  return null;
}

function getPendingUploadOwner(folderId, fileName) {
  return getPendingUploadEntry(folderId, fileName)?.uploadedBy || null;
}

function findPendingApprovalById(req, approvalId) {
  if (!req.user?.permissions?.approve || !isPendingApprovalId(approvalId)) return null;
  const entries = ensurePendingApprovalIds(loadPendingUploads());
  for (const [key, entry] of Object.entries(entries)) {
    if (entry?.approvalId !== approvalId) continue;
    const { folderId, name } = pendingUploadIdentity(key, entry);
    const folder = getApprovalFolderById(folderId);
    if (!folder || !name) return null;
    return {
      folder,
      name,
      approvalId,
      pendingPath: path.join(folder.tempDir, name),
      restoreOrphan: restoreProviderOrphans.isSuppressed(folder.id, name, "temp"),
    };
  }
  return null;
}

function getApprovalFolderById(folderId) {
  const folder = getFolderById(folderId || ROOT_FOLDER_ID);
  if (!folder) return null;
  return { ...folder, ...ensureFolderDirectories(folder.id) };
}

async function findPendingApprovalTarget(req, requestedFolder, fileName, { allowRestoreOrphan = false } = {}) {
  const name = path.basename(fileName || "");
  if (!name) return null;

  const candidates = [];
  const pushCandidate = (folderId) => {
    const folder = getApprovalFolderById(folderId);
    if (!folder) return;
    if (!hasFolderAccess(req, folder)) return;
    if (candidates.some((candidate) => candidate.folder.id === folder.id)) return;
    candidates.push({
      folder,
      name,
      pendingPath: path.join(folder.tempDir, name),
    });
  };

  pushCandidate(requestedFolder?.id || ROOT_FOLDER_ID);

  const pendingUploads = loadPendingUploads();
  for (const [key, entry] of Object.entries(pendingUploads)) {
    const entryName = path.basename(entry?.fileName || key);
    if (entryName !== name) continue;
    const folderId = entry?.folderId || (String(key).includes("/") ? String(key).split("/")[0] : ROOT_FOLDER_ID);
    pushCandidate(folderId);
  }

  for (const folder of loadFolders()) {
    pushCandidate(folder.id);
  }

  for (const candidate of candidates) {
    const pendingEntry = getPendingUploadEntry(candidate.folder.id, name, pendingUploads);
    if (!pendingEntry) continue;
    if (restoreProviderOrphans.isSuppressed(candidate.folder.id, name, "temp")) {
      if (allowRestoreOrphan) return { ...candidate, restoreOrphan: true };
      continue;
    }
    await ensureCloudFileCached(candidate.folder.id, name, candidate.pendingPath, "temp");
    if (isExistingFile(candidate.pendingPath)) return candidate;
  }

  return null;
}

function canAccessPendingFile(req, folderId, fileName) {
  const owner = getPendingUploadOwner(folderId, fileName);
  if (owner && owner === req.user?.username) return true;
  if (!owner && managesUnowned(req, owner)) return true;
  const folder = getFolderById(folderId);
  // Account principals are case-sensitive in login and SQLite. A user with
  // upload permission must not preview another account's pending bytes. A file
  // share opens folder navigation, not access to other pending uploads.
  return Boolean(!canManageAccess(req) && folder && !folder.isRoot && folder.id !== ROOT_FOLDER_ID
    && getFolderGrant(req, folder, loadFilePermissions()).read);
}

function resolveScopedFile(scope, rawName, rawFolderId = ROOT_FOLDER_ID) {
  const name = path.basename(rawName || "");
  const folderId = String(rawFolderId || ROOT_FOLDER_ID);

  if (!name) {
    return null;
  }

  const folder = getFolderById(folderId);
  if (!folder || !isFolderAvailable(folderId)) return null;

  if (scope === "public") {
    return {
      name,
      folder,
      folderId,
      filePath: path.join(getFolderStoragePath("./uploads", folderId), name),
      isPending: false,
    };
  }

  if (scope === "pending") {
    return {
      name,
      folder,
      folderId,
      filePath: path.join(getFolderStoragePath("./temp", folderId), name),
      isPending: true,
    };
  }

  return null;
}

async function ensurePreviewAccess(req, res, scope, rawName, rawFolderId = ROOT_FOLDER_ID) {
  const target = resolveScopedFile(scope, rawName, rawFolderId);
  if (!target) {
    res.status(400).json({ error: "Arquivo invalido" });
    return null;
  }

  if (!target.isPending && isFileExpired(target.folderId, target.name)) {
    res.status(410).json({ error: "Arquivo expirado" });
    return null;
  }

  if (target.isPending && !hasFolderAccess(req, target.folder)) {
    res.status(403).json({ error: "Acesso negado a esta pasta" });
    return null;
  }

  if (target.isPending && restoreProviderOrphans.isSuppressed(target.folderId, target.name, "temp")) {
    res.status(409).json({ error: "Payload pendente nao consta no backup restaurado; rejeite ou envie novamente" });
    return null;
  }

  if (target.isPending) {
    if (!req.user?.permissions?.listPending && !req.user?.permissions?.upload) {
      res.status(403).json({ error: "Permissao negada: listPending" });
      return null;
    }

    if (!canAccessPendingFile(req, target.folderId, target.name)) {
      res.status(403).json({ error: "Permissao negada para esse arquivo" });
      return null;
    }
  } else if (!req.user?.permissions?.listFiles) {
    res.status(403).json({ error: "Permissao negada: listFiles" });
    return null;
  } else if (!hasFileAccess(req, target.folder, target.name)) {
    res.status(404).json({ error: "Arquivo nao encontrado" });
    return null;
  } else if (isFileInTrash(target.folderId, target.name)) {
    res.status(410).json({ error: "Arquivo esta na lixeira" });
    return null;
  }

  if (getEncryptedFileMetadata(target.folderId, target.name)) {
    res.status(403).json({ error: "Preview indisponivel para arquivos criptografados" });
    return null;
  }

  await ensureCloudFileCached(target.folderId, target.name, target.filePath, target.isPending ? "temp" : "uploads");
  if (!refreshAuthenticatedUser(req, res)) return null;
  if (target.isPending && restoreProviderOrphans.isSuppressed(target.folderId, target.name, "temp")) {
    res.status(409).json({ error: "Payload pendente nao consta no backup restaurado; rejeite ou envie novamente" });
    return null;
  }
  const currentFolder = getFolderById(target.folderId);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) {
    res.status(403).json({ error: "Acesso negado a esta pasta" });
    return null;
  }
  if (target.isPending) {
    if (!req.user?.permissions?.listPending && !req.user?.permissions?.upload) {
      res.status(403).json({ error: "Permissao negada: listPending" });
      return null;
    }
    if (!canAccessPendingFile(req, target.folderId, target.name) || !getPendingUploadEntry(target.folderId, target.name)) {
      res.status(403).json({ error: "Permissao negada para esse arquivo" });
      return null;
    }
  } else {
    if (!req.user?.permissions?.listFiles) {
      res.status(403).json({ error: "Permissao negada: listFiles" });
      return null;
    }
    if (!hasFileAccess(req, currentFolder, target.name)) {
      res.status(404).json({ error: "Arquivo nao encontrado" });
      return null;
    }
    if (isFileInTrash(target.folderId, target.name)) {
      res.status(410).json({ error: "Arquivo esta na lixeira" });
      return null;
    }
    if (getEncryptedFileMetadata(target.folderId, target.name)) {
      res.status(403).json({ error: "Preview indisponivel para arquivos criptografados" });
      return null;
    }
  }
  if (!isFolderAvailable(target.folderId) || (!target.isPending && isFileExpired(target.folderId, target.name))) {
    res.status(410).json({ error: "Arquivo expirado" });
    return null;
  }
  if (!fs.existsSync(target.filePath)) {
    res.status(404).json({ error: "Arquivo nao encontrado" });
    return null;
  }

  return target;
}

function listFilesWithDetails(directory, callback) {
  fs.readdir(directory, (readError, files) => {
    if (readError) {
      callback(readError);
      return;
    }

    const items = [];

    for (const name of files) {
      try {
        const filePath = path.join(directory, name);
        const stats = fs.lstatSync(filePath);

        if (stats.isFile()) {
          items.push({
            name,
            size: stats.size,
            uploadedAt: stats.birthtime.toISOString(),
            modifiedAt: stats.mtime.toISOString(),
          });
        }
      } catch (error) {
        // The file may be renamed or removed between readdir() and stat().
        if (error.code === "ENOENT") {
          continue;
        }

        callback(error);
        return;
      }
    }

    callback(null, items);
  });
}

function listFilesWithDetailsAsync(directory) {
  return new Promise((resolve, reject) => {
    listFilesWithDetails(directory, (error, files) => {
      if (error) reject(error);
      else resolve(files);
    });
  });
}

async function listFilesWithCloudDetails(directory, folderId, area = "uploads") {
  const files = await listFilesWithDetailsAsync(directory);
  if (!isCloudStorageEnabled()) return files;

  try {
    const localNames = new Set(files.map((file) => file.name));
    const cloudFiles = await listCloudFiles(folderId, area);
    for (const cloudFile of cloudFiles) {
      const name = path.basename(String(cloudFile.name || ""));
      if (!name || name !== cloudFile.name || localNames.has(name)) continue;
      const size = Number(cloudFile.size);
      const modifiedAt = cloudFile.modifiedAt || cloudFile.uploadedAt || null;
      files.push({
        name,
        size: Number.isFinite(size) ? size : 0,
        uploadedAt: cloudFile.uploadedAt || modifiedAt,
        modifiedAt,
      });
      localNames.add(name);
    }
  } catch (error) {
    console.error("[cloud-storage] list metadata failed:", sanitizeLogValue(error.message));
  }

  return files;
}

async function getListedFileDetails(folder, fileName) {
  if (isStoredVersionFile(folder.id, fileName)) return null;
  if (isFileInTrash(folder.id, fileName)) return null;
  const files = await listFilesWithCloudDetails(folder.uploadDir, folder.id, "uploads");
  return files.find((file) => file.name === fileName) || null;
}

// Process-local account windows bound one server instance; coordinated limits across replicas need shared storage, as does issue #94.
const cloudMetadataRateLimits = new Map();
const CLOUD_METADATA_RATE_LIMIT_MAX = 30;
const CLOUD_METADATA_RATE_LIMIT_WINDOW_MS = 60 * 1000;
let cloudMetadataRateLimitCleanupAt = 0;

function consumeCloudMetadataRateLimit(req, res) {
  const now = Date.now();
  if (now >= cloudMetadataRateLimitCleanupAt) {
    for (const [key, state] of cloudMetadataRateLimits) {
      if (now - state.windowStart >= CLOUD_METADATA_RATE_LIMIT_WINDOW_MS) cloudMetadataRateLimits.delete(key);
    }
    cloudMetadataRateLimitCleanupAt = now + CLOUD_METADATA_RATE_LIMIT_WINDOW_MS;
  }

  const username = String(req.user?.username || "").trim().toLowerCase();
  const route = req.route?.path || req.path;
  const method = req.method === "HEAD" ? "GET" : req.method;
  const key = `${username}\0${method}\0${route}`;
  let state = cloudMetadataRateLimits.get(key);
  if (!state || now - state.windowStart >= CLOUD_METADATA_RATE_LIMIT_WINDOW_MS) {
    state = { attempts: 0, windowStart: now };
    cloudMetadataRateLimits.set(key, state);
  }
  if (state.attempts >= CLOUD_METADATA_RATE_LIMIT_MAX) {
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil((state.windowStart + CLOUD_METADATA_RATE_LIMIT_WINDOW_MS - now) / 1000))));
    res.status(429).json({ error: "Muitas requisicoes. Tente novamente em instantes." });
    return false;
  }
  state.attempts += 1;
  return true;
}

function getDirectorySize(directory) {
  if (!fs.existsSync(directory)) return 0;

  let total = 0;
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    const fullPath = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      total += getDirectorySize(fullPath);
    } else if (entry.isFile()) {
      total += fs.statSync(fullPath).size;
    }
  }

  return total;
}

function getMonthKey(date) {
  return date.toISOString().slice(0, 7);
}

function getDayKey(date) {
  return date.toISOString().slice(0, 10);
}

function getUploadsByMonth(months = 6) {
  const analytics = loadAnalytics();
  const count = Math.min(Math.max(Number(months) || 6, 1), 24);
  const result = [];
  const now = new Date();

  for (let index = count - 1; index >= 0; index -= 1) {
    const monthStart = new Date(now.getFullYear(), now.getMonth() - index, 1);
    const monthEnd = new Date(now.getFullYear(), now.getMonth() - index + 1, 1);
    const uploads = analytics.uploads.filter((upload) => {
      const date = new Date(upload.uploadedAt);
      return date >= monthStart && date < monthEnd;
    });

    result.push({
      month: getMonthKey(monthStart),
      count: uploads.length,
      totalSize: uploads.reduce((sum, upload) => sum + (Number(upload.size) || 0), 0),
    });
  }

  return result;
}

function getUploadsByUser(limit = 10) {
  const analytics = loadAnalytics();
  const totals = Object.create(null);

  for (const upload of analytics.uploads) {
    const username = upload.uploadedBy || "desconhecido";
    if (!totals[username]) totals[username] = { username, count: 0, totalSize: 0 };
    totals[username].count += 1;
    totals[username].totalSize += Number(upload.size) || 0;
  }

  return Object.values(totals)
    .sort((a, b) => b.count - a.count || b.totalSize - a.totalSize)
    .slice(0, Math.min(Math.max(Number(limit) || 10, 1), 50));
}

function getActiveUsers(days = 30) {
  const analytics = loadAnalytics();
  const count = Math.min(Math.max(Number(days) || 30, 1), 365);
  const result = [];
  const byDay = {};

  for (let index = count - 1; index >= 0; index -= 1) {
    const day = new Date(Date.now() - index * 24 * 60 * 60 * 1000);
    byDay[getDayKey(day)] = new Set();
  }

  for (const login of analytics.logins) {
    const date = new Date(login.loginAt);
    const key = Number.isFinite(date.getTime()) ? getDayKey(date) : "";
    if (byDay[key]) byDay[key].add(login.username);
  }

  for (const [date, users] of Object.entries(byDay)) {
    result.push({ date, uniqueUsers: users.size });
  }

  return result;
}

function getFileTypes() {
  const analytics = loadAnalytics();
  const totals = {};

  for (const upload of analytics.uploads) {
    const extension = path.extname(upload.filename || "").toLowerCase() || "sem extensao";
    if (!totals[extension]) totals[extension] = { extension, count: 0, totalSize: 0 };
    totals[extension].count += 1;
    totals[extension].totalSize += Number(upload.size) || 0;
  }

  return Object.values(totals).sort((a, b) => b.count - a.count || b.totalSize - a.totalSize);
}

// Analytics and audit keep their counts, but a file name reaches only the account
// that performed the recorded action.
const PRIVATE_NAME = "arquivo privado";

function getMostDownloadedFiles(limit = 10, viewer = null) {
  const analytics = loadAnalytics();
  const totals = Object.create(null);

  for (const download of analytics.downloads) {
    const filename = download.downloadedBy === viewer ? download.filename || "arquivo" : PRIVATE_NAME;
    if (!totals[filename]) totals[filename] = { filename, downloads: 0 };
    totals[filename].downloads += 1;
  }

  return Object.values(totals)
    .sort((a, b) => b.downloads - a.downloads)
    .slice(0, Math.min(Math.max(Number(limit) || 10, 1), 50));
}

function getAnalyticsSummary(viewer) {
  return { ...getSharedAnalyticsSummary(), mostDownloadedFile: getMostDownloadedFiles(1, viewer)[0]?.filename || "" };
}

function getSharedAnalyticsSummary() {
  if (analyticsSummaryCache && analyticsSummaryCache.expiresAt > Date.now()) {
    return analyticsSummaryCache.value;
  }

  const analytics = loadAnalytics();
  const today = getDayKey(new Date());
  const currentMonth = getMonthKey(new Date());
  const activeToday = new Set(
    analytics.logins
      .filter((login) => String(login.loginAt || "").startsWith(today))
      .map((login) => login.username)
  );
  const uploadsThisMonth = analytics.uploads.filter((upload) => String(upload.uploadedAt || "").startsWith(currentMonth));
  const topUser = getUploadsByUser(1)[0]?.username || "";
  const pendingUploads = loadPendingUploads();

  const summary = {
    totalUploads: analytics.uploads.length,
    totalDownloads: analytics.downloads.length,
    totalUsers: loadUsers().length,
    activeUsersToday: activeToday.size,
    storageUsed: getDirectorySize("./uploads"),
    pendingApprovals: Object.keys(pendingUploads).length,
    uploadsThisMonth: uploadsThisMonth.length,
    mostActiveUser: topUser,
  };

  analyticsSummaryCache = {
    value: summary,
    expiresAt: Date.now() + ANALYTICS_SUMMARY_CACHE_MS,
  };
  return summary;
}

function getRecentAnalyticsEvents(limit = 20, viewer = null) {
  const analytics = loadAnalytics();
  const events = [
    ...analytics.uploads.map((item) => ({
      type: "upload",
      username: item.uploadedBy,
      filename: item.filename,
      timestamp: item.uploadedAt,
    })),
    ...analytics.downloads.map((item) => ({
      type: "download",
      username: item.downloadedBy,
      filename: item.filename,
      timestamp: item.downloadedAt,
    })),
    ...analytics.logins.map((item) => ({
      type: "login",
      username: item.username,
      filename: "",
      timestamp: item.loginAt,
    })),
    ...analytics.deletions.map((item) => ({
      type: "delete",
      username: item.deletedBy,
      filename: item.filename,
      timestamp: item.deletedAt,
    })),
    ...analytics.approvals.map((item) => ({
      type: "approval",
      username: item.approvedBy,
      filename: item.filename,
      timestamp: item.approvedAt,
    })),
    ...analytics.rejections.map((item) => ({
      type: "rejection",
      username: item.rejectedBy,
      filename: item.filename,
      timestamp: item.rejectedAt,
    })),
    ...analytics.restores.map((item) => ({
      type: "restore",
      username: item.restoredBy,
      filename: item.filename,
      timestamp: item.restoredAt,
    })),
    ...analytics.versionDeletions.map((item) => ({
      type: "versionDeletion",
      username: item.deletedBy,
      filename: item.filename,
      timestamp: item.deletedAt,
    })),
  ].filter((event) => Number.isFinite(new Date(event.timestamp).getTime()));

  return events
    .sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
    .slice(0, Math.min(Math.max(Number(limit) || 20, 1), 100))
    .map((event) => (event.username === viewer || !event.filename ? event : { ...event, filename: PRIVATE_NAME }));
}

function getNestedValue(item, key) {
  return String(key).split(".").reduce((value, part) => value?.[part], item);
}

function countBy(items, key) {
  return items.reduce((acc, item) => {
    const value = getNestedValue(item, key) || "desconhecido";
    acc[value] = (acc[value] || 0) + 1;
    return acc;
  }, {});
}

function findSuspiciousIPs(logs) {
  return Object.entries(countBy(logs.filter((log) => log.eventType === "auth.login.failed"), "actor.ip"))
    .filter(([, count]) => count >= 5)
    .map(([ip, failedAttempts]) => ({ ip, failedAttempts }));
}

const AUDIT_FILE_TARGETS = new Set(["file", "folder", "trash", "webdav", "quarantine"]);
const AUDIT_NAME_DETAILS = ["fileName", "filename", "originalFileName", "originalName", "folderName", "name", "oldName", "newName", "from", "to", "path"];
const PRIVATE_ACCOUNT = "conta privada";
const AUDIT_QUARANTINE_SAFE_DETAILS = new Set(["reason", "result", "failClosed", "provider"]);

function isQuarantineAuditLog(log) {
  if (log.target?.type === "quarantine") return true;
  if (log.eventType === "upload.scan.suspicious" || log.eventType === "upload.scan.infected") return true;
  return log.eventType === "upload.scan.failed" && log.details?.failClosed === true;
}

function redactAuditLog(log, viewer) {
  const isSelf = Boolean(viewer) && log.actor?.username === viewer;
  if (isQuarantineAuditLog(log)) {
    const uploaderEvent = log.eventType !== "quarantine.deleted";
    if (isSelf && uploaderEvent) return log;
    const details = Object.fromEntries(Object.entries(log.details || {})
      .filter(([key]) => AUDIT_QUARANTINE_SAFE_DETAILS.has(key)));
    return {
      ...log,
      ...(uploaderEvent ? {
        actor: log.actor ? { username: PRIVATE_ACCOUNT } : log.actor,
      } : {}),
      target: log.target ? { ...log.target, id: PRIVATE_NAME } : log.target,
      details,
    };
  }
  if (isSelf || !AUDIT_FILE_TARGETS.has(log.target?.type)) return log;
  const details = Object.fromEntries(Object.entries(log.details || {}).filter(([key]) => !AUDIT_NAME_DETAILS.includes(key)));
  return { ...log, target: { ...log.target, id: PRIVATE_NAME }, details };
}

function getFilteredAuditLogs(query = {}, viewer = null) {
  let logs = loadAuditLogs().logs;
  const { eventType, username, startDate, endDate, severity, result } = query;

  if (eventType) logs = logs.filter((log) => log.eventType === eventType);
  if (username) logs = logs.filter((log) => log.actor?.username === username);
  if (severity) logs = logs.filter((log) => log.severity === severity);
  if (result) logs = logs.filter((log) => log.result === result);
  if (startDate) logs = logs.filter((log) => new Date(log.timestamp) >= new Date(startDate));
  if (endDate) logs = logs.filter((log) => new Date(log.timestamp) <= new Date(`${endDate}T23:59:59.999Z`));

  return logs.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp))
    .map((log) => redactAuditLog(log, viewer))
    .filter((log) => !username || log.actor?.username === username);
}

function csvCell(value) {
  let text = String(value ?? "");
  if (/^[=+\-@]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function convertAuditLogsToCSV(logs) {
  const headers = ["ID", "Timestamp", "Event Type", "Severity", "Username", "Role", "IP", "Action", "Result", "Target", "Details"];
  const rows = logs.map((log) => [
    log.id,
    log.timestamp,
    log.eventType,
    log.severity,
    log.actor?.username,
    log.actor?.role,
    log.actor?.ip,
    log.action,
    log.result,
    log.target ? `${log.target.type || ""}:${log.target.id || ""}` : "",
    JSON.stringify(log.details || {}),
  ].map(csvCell).join(","));

  return `${headers.map(csvCell).join(",")}\n${rows.join("\n")}`;
}

function checkAnomalies(req, username) {
  const logs = loadAuditLogs().logs;
  const since = Date.now() - 60 * 60 * 1000;
  const recent = logs.filter((log) => (
    log.actor?.username === username &&
    new Date(log.timestamp).getTime() >= since
  ));
  const ips = [...new Set(recent.map((log) => log.actor?.ip).filter(Boolean))];
  const failedAttempts = recent.filter((log) => log.eventType === "auth.login.failed").length;

  if (ips.length > 3) {
    auditLog("system.anomaly.detected", { username: "system" }, { type: "user", id: username }, "flagged", "partial", {
      reason: "multiple_ips",
      count: ips.length,
      ips,
    });
  }

  if (failedAttempts >= 3) {
    auditLog("system.anomaly.detected", { username: "system" }, { type: "user", id: username }, "flagged", "partial", {
      reason: "bruteforce_pattern",
      failedAttempts,
      ip: getAuditActor(req, username).ip,
    });
  }
}

function getTrashLoaders() {
  return {
    loadFolders,
    saveFolders,
    loadFilePermissions,
    saveFilePermissions,
    loadFileExpirations,
    saveFileExpirations,
    loadFileVersions,
    saveFileVersions,
    loadEncryptedFiles,
    saveEncryptedFiles,
    loadPublicLinks,
    savePublicLinks,
  };
}

function serializeTrashItemForUser(item) {
  const remote = item.metadata?.remoteDeletion;
  return {
    id: item.id,
    itemType: item.itemType,
    originalFolderId: item.originalFolderId,
    originalFolderName: item.originalFolderName,
    originalFileName: item.originalFileName,
    deletedBy: item.deletedBy,
    deletedAt: item.deletedAt,
    sizeBytes: item.sizeBytes,
    status: item.status,
    ...(remote ? {
      remoteDeletion: {
        state: remote.state,
        operationId: remote.operationId,
        provider: remote.provider,
        attempts: remote.attempts,
        maxAttempts: remote.maxAttempts,
        queuedAt: remote.queuedAt,
        lastAttemptAt: remote.lastAttemptAt,
        nextAttemptAt: remote.nextAttemptAt,
        completedAt: remote.completedAt,
        failureCategory: remote.failureCategory,
        cancellationReason: remote.cancellationReason,
      },
    } : {}),
  };
}

// Who a trashed item belongs to, and who may therefore see it.
function canSeeTrashItem(req, item) {
  const accountStart = loadAccountStarts()[String(req.user?.username || "").trim()];
  const deletedHere = isTrashOwner(req.user, item, accountStart);
  const owner = item.restoreMetadata?.permissions?.owner || item.restoreMetadata?.folder?.createdBy;
  if (owner && owner !== "sistema") {
    // An item the owner deleted is bound to that account, not to whoever reuses the name.
    if (item.deletedBy === owner) return deletedHere;
    return owner === req.user?.username && !(item.deletedAt < accountStart) || deletedHere && item.itemType === "file";
  }
  return canManageTrash(req) || deletedHere;
}

function canRestoreTrashItem(req, item) {
  if (!canSeeTrashItem(req, item)) return false;
  if (canManageTrash(req) || item.restoreMetadata?.permissions?.owner === req.user?.username) return true;
  if (item.itemType === "folder") return true;
  const folder = getFolderById(item.originalFolderId);
  return item.itemType === "file" && folder && hasFolderAccess(req, folder);
}

// A version left behind by a trashed file, unless a live file now owns the name.
function isTrashedVersionName(folderId, name) {
  if (!trashService.isVersionName(name) || getFilePermissionEntry(folderId, name)) return false;
  const entries = loadFileVersions();
  if (entries[getFileVersionKey(folderId, name)]) return false;
  if (Object.entries(entries).some(([key, value]) => key.startsWith(`${folderId}/`)
    && normalizeVersionHistory(value).versions.some((version) => version.storedAs === name))) return false;
  return trashService.holdsStoredVersion(folderId, name);
}

function isFileInTrash(folderId, fileName) {
  const normalizedFolderId = folderId || ROOT_FOLDER_ID;
  const normalizedName = path.basename(fileName || "");
  if (!trashRepository.isFileTrashed(normalizedFolderId, normalizedName)) {
    return isTrashedVersionName(normalizedFolderId, normalizedName);
  }
  const pendingReplacement = trashRepository.listPendingFileRemoteDeletions(normalizedFolderId, normalizedName)
    .some(isTrashReplacementActive);
  return !pendingReplacement;
}

function hydrateFolderForWebDav(folder) {
  if (!folder) return null;
  return { ...folder, ...ensureFolderDirectories(folder.id) };
}

function findWebDavFolderByName(req, segment) {
  const target = String(segment || "").trim();
  const entries = loadFilePermissions();
  return loadFolders()
    .filter((folder) => !folder.deletedAt && folder.id !== ROOT_FOLDER_ID && hasFolderAccess(req, folder, entries))
    .find((folder) => folder.id === target || sameUsername(folder.name, target));
}

function getWebDavAccessibleFolders(req) {
  const entries = loadFilePermissions();
  return loadFolders()
    .filter((folder) => !folder.deletedAt && folder.id !== ROOT_FOLDER_ID && hasFolderAccess(req, folder, entries))
    .map(hydrateFolderForWebDav);
}

function getWebDavRootFolder() {
  return hydrateFolderForWebDav(getFolderById(ROOT_FOLDER_ID) || getDefaultFolders()[0]);
}

function isWebDavFileExpired(folderId, fileName) {
  const entry = getFileExpirationEntry(folderId, fileName);
  if (!entry?.expiresAt) return false;
  const expiresAt = new Date(entry.expiresAt).getTime();
  return Number.isFinite(expiresAt) && expiresAt <= Date.now();
}

function isWebDavEncryptedFile(folderId, fileName) {
  return Boolean(getEncryptedFileMetadata(folderId, fileName));
}

function isWebDavInternalStoredFile(folderId, fileName) {
  const name = path.basename(fileName || "");
  if (isStoredVersionFile(folderId, name)) return true;

  // With the version manifest missing, an unmarked `.vN` object is ambiguous:
  // it may be an ordinary file or orphaned historical bytes. WebDAV requires
  // file-local metadata to expose that ambiguous name; ordinary files that
  // have their own ACL or version history remain available.
  if (!/\.v\d+$/i.test(name)) return false;
  const versionEntries = loadFileVersions();
  if (versionEntries[getFileVersionKey(folderId, name)]) return false;
  return !getFilePermissionEntry(folderId, name, loadFilePermissions());
}

async function deleteCloudTrashItem(item) {
  assertZk10LegacyBackupNotStrict();
  if (!isCloudStorageEnabled()) return false;
  if (item.itemType === "folder") {
    const claimed = trashService.claimedFolderNames(item, getTrashLoaders());
    if (!claimed.size) await deleteCloudPrefix(getCloudKey(item.originalFolderId, "", "uploads"));
    else {
      for (const file of await listCloudFiles(item.originalFolderId, "uploads")) {
        if (!claimed.has(file.name)) await deleteFileFromCloud(item.originalFolderId, file.name, "uploads");
      }
    }
    await deleteCloudPrefix(getCloudKey(item.originalFolderId, "", "temp"));
    return true;
  }
  for (const storedName of trashService.ownedCloudNames(item, getTrashLoaders())) {
    await deleteFileFromCloud(item.originalFolderId || ROOT_FOLDER_ID, storedName, "uploads");
  }
  return true;
}

function isTrashReplacementActive(item) {
  if (item.itemType === "file") {
    const fileName = path.basename(item.originalFileName || "");
    if (!fileName) return false;
    const localPath = path.join(getFolderStoragePath("./uploads", item.originalFolderId || ROOT_FOLDER_ID), fileName);
    return isExistingFile(localPath);
  }
  if (item.itemType === "folder") {
    return loadFolders().some((folder) => folder.id === item.originalFolderId && !folder.deletedAt);
  }
  return false;
}

function processCloudTrashDeletion(item) {
  // Callers include HTTP DELETE /trash/:id, bulk deletion, startup retries,
  // and automatic expiry cleanup. Guard independently of those entry points.
  assertZk10LegacyBackupNotStrict();
  return trashService.processRemoteDeletion({
    item,
    provider: deleteCloudTrashItem,
    runFileLifecycleMutation: (folderId, fileName, work) => cloudFileLifecycleLock.run(folderId, fileName, work),
    runFolderLifecycleMutation: (folderId, work) => cloudFileLifecycleLock.runFolder(folderId, work),
    isReplacementActive: isTrashReplacementActive,
  });
}

async function processPendingCloudTrashItems() {
  // Do not replay unowned remote-delete jobs under experimental strict cutover.
  if (isZk10LegacyBackupStrict()) return;
  return restoreRequestGate.run(async () => {
    if (!isCloudStorageEnabled()) return;
    try {
      for (const item of trashRepository.listTrashItems({ status: "remote_delete_pending" })) {
        try {
          const result = await processCloudTrashDeletion(item);
          const state = result.metadata?.remoteDeletion?.state;
          if (state === "completed") auditLog("trash.remote_delete.completed", { username: "system", role: "system" }, { type: "trash", id: item.id }, "remote_delete", "success", {});
          else if (state === "cancelled") auditLog("trash.remote_delete.cancelled", { username: "system", role: "system" }, { type: "trash", id: item.id }, "remote_delete", "success", { reason: result.metadata?.remoteDeletion?.cancellationReason });
          else if (state === "terminal_failure") auditLog("trash.remote_delete.failed", { username: "system", role: "system" }, { type: "trash", id: item.id }, "remote_delete", "failure", { category: result.metadata?.remoteDeletion?.failureCategory });
        } catch (error) {
          auditLog("trash.remote_delete.operational_failure", { username: "system", role: "system" }, { type: "trash", id: item.id }, "remote_delete", "failure", { category: error.code || "persistence_error" });
          console.error("[cloud-trash] pending remote deletion failed:", error.code || "persistence_error");
        }
      }
    } catch (error) {
      console.error("[cloud-trash] pending retry failed:", error.code || "persistence_error");
    }
  });
}

function deleteCloudTrashItemLater(item) {
  if (!item) return;
  if (item.itemType === "folder") {
    // A whole-folder removal cannot spare objects; claimed ones keep the prefix.
    if (!trashService.claimedFolderNames(item, getTrashLoaders()).size) deleteCloudFolderLater(item.originalFolderId);
    return;
  }

  if (item.itemType === "file" && item.originalFileName) {
    for (const storedName of trashService.ownedCloudNames(item, getTrashLoaders())) {
      deleteCloudFileLater(item.originalFolderId || ROOT_FOLDER_ID, storedName, "uploads");
    }
  }
}

async function processPendingCloudRestoreSync() {
  if (isZk10LegacyBackupStrict()) return;
  return restoreRequestGate.run(async () => {
    if (!isCloudStorageEnabled()) return;
    for (const backup of backupService.listBackups()) {
      const state = backup.metadata?.restoreSync?.state;
      if (!["pending", "retry_wait", "terminal_failure"].includes(state)) continue;
      try {
        await restoreService.processRestoreSync({
          backupId: backup.id,
          runFileLifecycleMutation: (folderId, fileName, work) => cloudFileLifecycleLock.run(folderId, fileName, work),
        });
      } catch {
        // The durable entry remains retryable; never create an unhandled rejection.
      }
    }
  });
}

function initData() {
  if (!fs.existsSync("./data")) fs.mkdirSync("./data");
  if (!fs.existsSync("./data/trash")) fs.mkdirSync("./data/trash", { recursive: true });
  if (!fs.existsSync(UPLOAD_QUARANTINE_DIR)) fs.mkdirSync(UPLOAD_QUARANTINE_DIR, { recursive: true });
  try {
    ensureSafeChunkUploadStorage();
  } catch (error) {
    chunkUploadQuota = null;
    chunkUploadQuotaUnavailableReason = "ledger_unavailable";
    console.error("[chunk-upload] quota initialization unavailable:", error.code || error.name || "operation_failed");
  }
  if (!fs.existsSync(SIMPLE_UPLOAD_INCOMING_DIR)) fs.mkdirSync(SIMPLE_UPLOAD_INCOMING_DIR, { recursive: true });
  if (!fs.existsSync("./uploads")) fs.mkdirSync("./uploads");

  if (shouldUseDatabase()) {
    restoreService.recoverDatabaseRollback(dbConfig.getDatabasePath());
    // Folder group grants remain forward-only: absent DB data denies.
    runMigrations({ backup: String(process.env.DB_AUTO_BACKUP_ON_START || "false").toLowerCase() === "true" });
    auditRepository.validateAuditHmacChainAtStartup();
  }

  if (!shouldUseDatabase() || shouldWriteLegacyJson()) {
    if (!fs.existsSync(PENDING_UPLOADS_FILE)) savePendingUploads({});
    if (!fs.existsSync(PUBLIC_LINKS_FILE)) savePublicLinks({});
    if (!fs.existsSync(ACTION_HISTORY_FILE)) saveActionHistory([]);
    if (!fs.existsSync(FOLDERS_FILE)) saveFolders(getDefaultFolders());
    if (!fs.existsSync(FILE_PERMISSIONS_FILE)) saveFilePermissions({});
    if (!fs.existsSync(FILE_EXPIRATIONS_FILE)) saveFileExpirations({});
    if (!fs.existsSync(FILE_VERSIONS_FILE)) saveFileVersions({});
    if (!fs.existsSync(ENCRYPTED_FILES_FILE)) saveEncryptedFiles({});
    if (!fs.existsSync(ANALYTICS_FILE)) saveAnalytics(getDefaultAnalytics());
    // A pending whole-restore coordinator owns the JSON audit history until
    // startup rehydration and its terminal outcome have completed. Ordinary
    // initialization must not acquire the writer lock across that barrier;
    // the trusted terminal audit creates the missing file when required.
    if (!fs.existsSync(AUDIT_LOGS_FILE) && !restoreService.isWholeRestoreBlocked()) {
      if (shouldUseDatabase()) saveAuditLogs(getDefaultAuditLogs());
      else auditRepository.withJsonAuditLock(() => {
        if (!fs.existsSync(AUDIT_LOGS_FILE)) saveAuditLogs(getDefaultAuditLogs());
      });
    }
    if (!fs.existsSync(QUARANTINE_FILE) && !restoreService.hasPendingQuarantineRestore()) saveQuarantine(getDefaultQuarantine());
  }

  if (!fs.existsSync(QUARANTINE_FILE) && !restoreService.hasPendingQuarantineRestore()) saveQuarantine(getDefaultQuarantine());

  for (const folder of loadFolders()) {
    ensureFolderDirectories(folder.id);
  }

  const hasUsers = shouldUseDatabase()
    ? usersRepository.loadUsers().length > 0
    : fs.existsSync(USERS_FILE);

  if (!hasUsers) {
    const seedUsers = loadSeedUsers();
    const seedOptIn = process.env.ROOTARK_BOOTSTRAP_USERS_FROM_SEED === "true";
    if (seedUsers && !seedOptIn) throw new Error("User seed import requires ROOTARK_BOOTSTRAP_USERS_FROM_SEED=true.");
    if (seedOptIn && !seedUsers) throw new Error("ROOTARK_BOOTSTRAP_USERS_FROM_SEED is enabled but data/users.json is missing or invalid.");
    const users = seedUsers || getDefaultUsers();
    saveUsers(users);
    console.log(seedUsers ? "User seed imported from data/users.json." : "Explicit local development users created.");
  }

  // Import only after user bootstrap succeeds so a rejected empty-DB start leaves db:migrate-json recoverable.
  // Whole-restore startup still defers this import until its final acknowledgement.
  if (shouldUseDatabase() && !restoreService.isWholeRestoreBlocked()) {
    importAccountSharesOnStartup(path.resolve(path.dirname(ACCOUNT_SHARES_FILE)));
  }

  const persistedUsers = loadUsers();
  publishedSampleCredentialsPresent = hasPublishedSampleCredentials(persistedUsers);
  if (NODE_ENV !== "test" && publishedSampleCredentialsPresent) {
    throw new Error("Published sample credentials must be changed before startup outside NODE_ENV=test.");
  }
  trustedUserPasswordHashes = snapshotUserPasswordHashes(persistedUsers);
  try {
    initializeChunkUploadQuota();
    scrubLegacyChunkPasswords();
  } catch (error) {
    chunkUploadQuota = null;
    chunkUploadQuotaUnavailableReason = "ledger_unavailable";
    console.error("[chunk-upload] quota initialization unavailable:", error.code || error.name || "operation_failed");
  }
}

app.set("trust proxy", TRUSTED_PROXIES);
// Uses Express's default process-local store; deployments needing cross-process quotas must configure a shared store.
const createRouteRateLimit = () => rateLimit({
  windowMs: ROUTE_RATE_LIMIT_WINDOW_MS,
  limit: ROUTE_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Muitas solicitações. Tente novamente mais tarde." },
});
// UPLOAD_CHUNK_RATE_LIMIT_STORE=sqlite shares the chunk limiter across processes on one host only.
const uploadChunkRateLimitStore = UPLOAD_CHUNK_RATE_LIMIT_STORE === "sqlite"
  ? new SqliteSlidingWindowStore(path.join(CHUNK_UPLOAD_DIR, ".rate-limit.sqlite"), ROUTE_RATE_LIMIT_WINDOW_MS, UPLOAD_CHUNK_RATE_LIMIT_MAX)
  : new UploadChunkSlidingWindowStore(ROUTE_RATE_LIMIT_WINDOW_MS, UPLOAD_CHUNK_RATE_LIMIT_MAX);
const uploadChunkRateLimit = rateLimit({
  windowMs: ROUTE_RATE_LIMIT_WINDOW_MS,
  limit: UPLOAD_CHUNK_RATE_LIMIT_MAX,
  store: uploadChunkRateLimitStore,
  keyGenerator: (req) => String(req.user?.username || ""),
  standardHeaders: false,
  legacyHeaders: false,
  handler: (req, res) => {
    const resetAt = req.rateLimit?.resetTime?.getTime() ?? Date.now() + ROUTE_RATE_LIMIT_WINDOW_MS;
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil((resetAt - Date.now()) / 1000))));
    return res.status(429).json({ error: "Limite temporario de envios em blocos atingido. Tente novamente mais tarde." });
  },
});
const uploadChunkPeerRateLimit = rateLimit({
  windowMs: ROUTE_RATE_LIMIT_WINDOW_MS,
  limit: UPLOAD_CHUNK_IP_RATE_LIMIT_MAX,
  keyGenerator: (req) => ipKeyGenerator(getClientIp(req) || "unknown"),
  standardHeaders: false,
  legacyHeaders: false,
  handler: (req, res) => {
    const resetAt = req.rateLimit?.resetTime?.getTime() ?? Date.now() + ROUTE_RATE_LIMIT_WINDOW_MS;
    res.setHeader("Retry-After", String(Math.max(1, Math.ceil((resetAt - Date.now()) / 1000))));
    return res.status(429).json({ error: "Limite temporario de requisicoes em blocos atingido. Tente novamente mais tarde." });
  },
});
const versionsRateLimit = createRouteRateLimit();
const fileOpenTokenRateLimit = createRouteRateLimit();
const openFileRedemptionRateLimit = createRouteRateLimit();
const versionOpenTokenRateLimit = createRouteRateLimit();
const userListRateLimit = createRouteRateLimit();
const userChangeRateLimit = createRouteRateLimit();
const quarantineListRateLimit = createRouteRateLimit();
const quarantineDeleteRateLimit = createRouteRateLimit();
function shareRateLimitOperation(req) {
  const routePath = String(req.route?.path || "");
  if (routePath === "/share/c") return "capability-page";
  if (routePath === "/share/c/exchange") return "capability-exchange";
  if (routePath === "/share/c/qr") return "capability-qr";
  if (routePath === "/share/manage") return "owner-list";
  if (routePath === "/share/manage/:id") return "owner-revoke";
  if (routePath === "/share/capabilities/revoke") return "capability-revoke";
  if (routePath === "/share/capabilities") return "capability-create";
  if (routePath === "/share") return "legacy-create";
  if (routePath === "/share/capabilities/:token") return "capability-revoke";
  const legacyRoute = /^\/share\/:token(?:\/(password|status|view|download|preview|file|qr))?$/.exec(routePath);
  if (legacyRoute) {
    const namespace = /^[a-f0-9]{32}$/.test(String(req.params?.token || ""))
      ? "capability" : "legacy";
    return `${namespace}-${legacyRoute[1] || "open"}`;
  }
  return `other-${String(req.method || "get").toLowerCase()}`;
}
const shareRateLimitStore = new SqliteSlidingWindowStore(
  path.resolve("./data/.public-share-rate-limit.sqlite"),
  ROUTE_RATE_LIMIT_WINDOW_MS,
  ROUTE_RATE_LIMIT_MAX,
);
shareRateLimitStore.prefix = "public-share";
const shareRateLimit = rateLimit({
  windowMs: ROUTE_RATE_LIMIT_WINDOW_MS,
  limit: ROUTE_RATE_LIMIT_MAX,
  store: shareRateLimitStore,
  keyGenerator: (req) => `${shareRateLimitOperation(req)}:${ipKeyGenerator(
    req.ip || req.socket?.remoteAddress || "unknown")}`,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Muitas solicitações. Tente novamente mais tarde." },
});
const pendingRepairRateLimit = createRouteRateLimit();
const approveRateLimit = createRouteRateLimit();
const rejectRateLimit = createRouteRateLimit();
const deleteRateLimit = createRouteRateLimit();
const backupCreateRateLimit = createRouteRateLimit();
const backupRestoreRateLimit = createRouteRateLimit();
const renameRateLimit = createRouteRateLimit();
const moveRateLimit = createRouteRateLimit();
const fileAccessRateLimit = createRouteRateLimit();
const encryptedDownloadRateLimit = createRouteRateLimit();
const fileTemporaryRateLimit = createRouteRateLimit();
const fileListRateLimit = createRouteRateLimit();
const fileSearchRateLimit = createRouteRateLimit();
const webDavPropfindRateLimit = createRouteRateLimit();
const API_RATE_LIMIT_MAX = parsePositiveIntegerEnv(
  "API_RATE_LIMIT_MAX",
  Math.min(ROUTE_RATE_LIMIT_MAX * 10, 10_000),
  10_000,
);
const apiRequestRateLimit = rateLimit({
  windowMs: ROUTE_RATE_LIMIT_WINDOW_MS,
  limit: API_RATE_LIMIT_MAX,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: "Muitas solicitações. Tente novamente mais tarde." },
  skip: shouldSkipApiRequestRateLimit,
});
const restoreRequestGate = createRestoreRequestGate({
  directory: RESTORE_ACTIVE_REQUESTS_DIR,
  isBlocked: restoreService.isWholeRestoreBlocked,
});
const startupRestoreLease = restoreRequestGate.acquire({ allowBlocked: true });
process.once("exit", startupRestoreLease);
let startupRestoreState;
try {
  startupRestoreState = restoreService.assertNoPendingWholeRestore();
  restoreProviderOrphans.initialize({ requirePolicy: restoreService.requiresProviderOrphanPolicyAtStartup(startupRestoreState) });
} catch (error) {
  startupRestoreLease();
  throw error;
}
const APP_CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "font-src 'self' data:",
  "connect-src 'self' ws: wss:",
  "frame-src 'self' blob:",
  "worker-src 'self' blob:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'self'",
].join("; ");
const independentCatalogConnectOrigins = parseIndependentCatalogConnectOrigins(
  process.env.ROOTARK_ZK1_INDEPENDENT_CATALOG_CONNECT_ORIGINS);
const WORKSPACE_CONTENT_SECURITY_POLICY = independentCatalogConnectOrigins.length
  ? APP_CONTENT_SECURITY_POLICY.replace("connect-src 'self' ws: wss:",
    "connect-src 'self' ws: wss: " + independentCatalogConnectOrigins.join(" "))
  : APP_CONTENT_SECURITY_POLICY;
app.use((req, res, next) => {
  const isWorkspace = req.path === "/" || req.path === "/index.html";
  // One-way migration of legacy capability cookies that carried the Csecret
  // in their NAME on the old main host. We cannot undo the browser's first
  // request header (operators must redact proxy Cookie logs), but deleting
  // only these names avoids logging out unrelated authenticated users and
  // stops their propagation on subsequent requests. New capabilities must be
  // issued on a dedicated canonical origin, never this legacy cookie host.
  const oldCapabilityCookieNames = [...new Set(String(req.headers.cookie || "")
    .split(";").map((part) => part.trim().split("=", 1)[0])
    .filter((name) => /^rootark_share_(?:pwd_)?C[a-f0-9]{47}$/.test(name)))].slice(0, 16);
  for (const name of oldCapabilityCookieNames) {
    res.clearCookie(name, { path: "/" });
  }
  res.setHeader("Content-Security-Policy",
    isWorkspace ? WORKSPACE_CONTENT_SECURITY_POLICY : APP_CONTENT_SECURITY_POLICY);
  res.setHeader("X-Frame-Options", "SAMEORIGIN");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  if (req.secure) res.setHeader("Strict-Transport-Security", "max-age=31536000");
  next();
});
app.use((req, res, next) => {
  if (req.path === "/" || req.path.endsWith(".html")) {
    res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate");
    res.setHeader("Pragma", "no-cache");
    res.setHeader("Expires", "0");
  }
  next();
});
app.use(express.static("./public"));
// Mounted here, not through a helper, so CodeQL can see that every route below is limited.
// The limiter must stay ahead of the restore gate: a 429 must not take a lease.
app.use(apiRequestRateLimit);
app.use(restoreRequestGate.middleware);
registerReadinessRoutes(app, {
  getReadiness: () => getDeploymentReadiness({
    env: process.env,
    masterKeyFile: SERVER_MASTER_KEY_FILE,
    cloudStatus: cloudStorage.status(),
    validateTotp: validateTotpPolicy,
  }),
});
if ((NODE_ENV === "development" || NODE_ENV === "test")
  && process.env.ROOTARK_ZK1_CONTENT_CONFIG) {
  app.get("/zk1-protected-file-lab.html", (_req, res) =>
    res.sendFile(path.join(__dirname, "dev-ui", "zk1-protected-file-lab.html"),
      { dotfiles: "allow" }));
}
const loadCurrentUser = (username) => loadUsers().find((user) => user.username === username);
const loadCurrentAuthenticatedUser = (username) => loadUsers({ failOnDatabaseError: true }).find((user) => user.username === username);
const authenticate = createAuthenticate({ jwt, jwtSecret: JWT_SECRET, loadUser: loadCurrentAuthenticatedUser, normalizeUserPermissions });
const authenticateRealtimeToken = createRealtimeAuthenticator({ jwt, jwtSecret: JWT_SECRET, loadUser: loadCurrentUser, normalizeUserPermissions });
const requestedZk10LegacyHttpStrict = String(process.env.ROOTARK_ZK10_SYNC_CUTOVER_STRICT || "").trim();
const strictZk10LegacyHttpEgress = requestedZk10LegacyHttpStrict !== ""
  && requestedZk10LegacyHttpStrict !== "0" && requestedZk10LegacyHttpStrict !== "off";
// DEV-OFF owner-original-byte ingress fence. It is intentionally deny-only:
// neither a JWT nor multipart owner-signature fields can establish a signed
// pre-upload digest, a current independent issuer, or an off-host floor.
// Keep the existing in-memory peer/API rate limits ahead of authentication,
// then deny BEFORE body parsing, folder preparation or Multer can stage bytes.
// The account-scoped chunk limiter (possibly SQLite) is deliberately later.
app.post("/upload-chunk", uploadChunkPeerRateLimit);
app.use((req, res, next) => {
  if (!strictZk10LegacyHttpEgress) return next();
  const simple = (req.method === "POST" || req.method === "PUT")
    && /^\/upload\/?$/i.test(req.path);
  const chunk = req.method === "POST" && /^\/upload-chunk\/?$/i.test(req.path);
  if (!simple && !chunk) return next();
  return authenticate(req, res, () => res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 independent owner-signed original-byte ingress authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  }));
});
app.use((req, res, next) => {
  if (WEBDAV_ENABLED && isWebDavRequestPath(req.path)) return next();
  if (shouldDeferZk1JsonParsing(req, {
    contentConfig: process.env.ROOTARK_ZK1_CONTENT_CONFIG, environment: NODE_ENV,
  })) return next();
  if (req.method === "POST" && /^\/share\/capabilities\/?$/i.test(req.path)) {
    return capabilityShareJsonParser(req, res, next);
  }
  if (req.path === "/sync/v1" || req.path.startsWith("/sync/v1/")) return syncJsonParser(req, res, next);
  return createJsonBodyParser()(req, res, next);
});

// Deliberately opt-in, development/test only. The shared /ws socket already
// authenticates and limits the session; the room broker rechecks the current
// authoritative user/permission record for every room action and delivery.
const ROOTARK_P2P_EXPERIMENTAL = ["development", "test"].includes(NODE_ENV)
  && process.env.ROOTARK_P2P_EXPERIMENTAL === "true";
// Mirror the broker's explicit room protocol. Only these dev/test frames may
// use its separate 120/10s limit; ordinary /ws events stay on the 30-frame
// realtime budget, including malformed or oversized attempted P2P frames.
const P2P_ROOM_MESSAGE_TYPES = new Set([
  "join", "invite", "revoke", "kick", "request-peer", "consent", "signal",
]);
function registerExperimentalP2p() {
  if (!ROOTARK_P2P_EXPERIMENTAL) return;
  const { makeBroker } = require("./experiments/issue242-webrtc/server.cjs");
  const p2pUser = (username) => loadUsers({ failOnDatabaseError: true, allowJsonFallback: false })
    .find((user) => user.username === username);
  const p2pAuthenticator = createRealtimeAuthenticator({
    jwt, jwtSecret: JWT_SECRET, loadUser: p2pUser, normalizeUserPermissions,
  });
  const MAX_P2P_CIPHERTEXT = 32 * 1024 * 1024;
  async function currentP2pCiphertext(folderId, fileName, expectedSize) {
    // This remains local-only and dev/test-only: no reads from cloud caches,
    // no symlinks, no hardlinked aliases and never decrypt any stored bytes.
    let handle;
    try {
      if (!Number.isSafeInteger(expectedSize) || expectedSize < 1
        || expectedSize > MAX_P2P_CIPHERTEXT) return null;
      const directory = getFolderStoragePath("./uploads", folderId);
      const source = path.resolve(directory, fileName);
      if (!isSafeChildPath("./uploads", directory) ||
        !isSafeFolderChildPath(directory, source)) return null;
      const expectedDirectory = path.normalize(directory);
      const directoryStillTrusted = async () => {
        const real = path.normalize(await fs.promises.realpath(directory));
        return process.platform === "win32"
          ? real.toLowerCase() === expectedDirectory.toLowerCase()
          : real === expectedDirectory;
      };
      if (!await directoryStillTrusted()) return null;
      const expectedBytes = BigInt(expectedSize);
      const validFile = (stats) => stats.isFile() && !stats.isSymbolicLink()
        && stats.ino !== 0n && stats.nlink === 1n && stats.size === expectedBytes;
      const sameVersion = (a, b) => a.dev === b.dev && a.ino === b.ino
        && a.size === b.size && a.nlink === b.nlink
        && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs
        && a.birthtimeNs === b.birthtimeNs && a.mode === b.mode;
      // Windows Node has no O_NOFOLLOW: deny a preexisting reparse point
      // BEFORE open. This precheck alone is NOT an atomic native no-reparse
      // guarantee against a privileged concurrent filesystem attacker.
      let windowsPrecheck = null;
      if (process.platform === "win32") {
        windowsPrecheck = await fs.promises.lstat(source, { bigint: true });
        if (!validFile(windowsPrecheck)) return null;
      }
      // POSIX opens the pinned FD FIRST (O_NOFOLLOW also rejects a symlink
      // atomically). O_NONBLOCK prevents blocking on a hostile FIFO before
      // fstat can reject its type.
      handle = await fs.promises.open(source, fs.constants.O_RDONLY
        | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
      const opened = await handle.stat({ bigint: true });
      if (!validFile(opened)) return null;
      const pathname = await fs.promises.lstat(source, { bigint: true });
      if (!validFile(pathname) || !sameVersion(opened, pathname)
        || (windowsPrecheck && !sameVersion(windowsPrecheck, pathname))
        || !await directoryStillTrusted()) return null;
      const bytes = Buffer.allocUnsafe(512 * 1024);
      const digestHandle = async () => {
        const hash = crypto.createHash("sha256");
        for (let offset = 0; offset < expectedSize;) {
          const { bytesRead } = await handle.read(bytes, 0,
            Math.min(bytes.length, expectedSize - offset), offset);
          if (bytesRead <= 0) return null;
          hash.update(bytes.subarray(0, bytesRead));
          offset += bytesRead;
        }
        return hash.digest("hex");
      };
      let first;
      let second;
      try {
        first = await digestHandle();
        if (!first) return null;
        // Re-hash the pinned FD so same-tick overwrites without stat deltas fail closed.
        second = await digestHandle();
      } finally {
        bytes.fill(0);
      }
      if (!second || first !== second) return null;
      const after = await handle.stat({ bigint: true });
      const current = await fs.promises.lstat(source, { bigint: true });
      if (!validFile(after) || !validFile(current)
        || !sameVersion(opened, after) || !sameVersion(after, current)
        || !await directoryStillTrusted()) return null;
      return { bytes: expectedSize, sha256: first };
    } catch { return null; }
    finally { if (handle) await handle.close(); }
  }
  // This gate deliberately uses the existing, explicit per-file encrypted ACL.
  // It is NOT a ZK owner-signed capability: no grant from another branch or
  // decryption key is accepted. Exact folder+filename and object metadata are
  // pinned to each room so replacing an object cannot inherit an old invite.
  const authorizeP2pObject = async ({ owner, recipient, boundObject, pin }) => {
    const { folderId, fileName } = boundObject || {};
    if (typeof folderId !== "string" || typeof fileName !== "string"
      || !/^[a-zA-Z0-9_-]{1,80}$/.test(folderId)
      || fileName.length < 1 || fileName.length > 100
      || path.basename(fileName) !== fileName
      || /[/\\\x00-\x1f\x7f]/.test(fileName) || isCloudStorageEnabled()) return null;
    // Cheap, synchronous deny BEFORE touching up to 32 MiB of ciphertext.
    // A non-owner or unlisted recipient must never induce a disk hash; the
    // complete fresh ACL/metadata check below still runs AFTER the awaited
    // ciphertext read, so revocation during hashing remains fail closed.
    const prior = loadEncryptedFiles()[getEncryptedFileKey(folderId, fileName)];
    const earlyOwner = p2pUser(owner);
    const earlyRecipient = recipient === null ? null : p2pUser(recipient);
    const earlyFolder = getFolderById(folderId);
    const earlyAcl = prior?.accessControl;
    const earlyFileEntry = getFilePermissionEntry(folderId, fileName, loadFilePermissions());
    const earlyFileAcl = earlyFileEntry && normalizeFilePermissionEntry(earlyFileEntry);
    if (!earlyOwner || earlyOwner.disabled || normalizeUserPermissions(earlyOwner).listFiles !== true
      || (recipient !== null && (!earlyRecipient || earlyRecipient.disabled
        || normalizeUserPermissions(earlyRecipient).listFiles !== true))
      || !earlyFolder || !isFolderAvailable(folderId)
      || isFileExpired(folderId, fileName) || isFileInTrash(folderId, fileName)
      || isStoredVersionFile(folderId, fileName)
      || restoreProviderOrphans.isSuppressed(folderId, fileName, "uploads")
      || !prior || prior.folderId !== folderId || prior.fileName !== fileName
      || !["user-key", "dual"].includes(prior.encryptionLevel)
      || prior.algorithm !== "aes-256-gcm"
      || !Number.isSafeInteger(prior.encryptedSize) || prior.encryptedSize < 1
      || !earlyAcl || earlyAcl.owner !== owner || !Array.isArray(earlyAcl.authorizedUsers)
      || !earlyAcl.authorizedUsers.includes(owner)
      || (recipient !== null && !earlyAcl.authorizedUsers.includes(recipient))
      || (earlyAcl.expiresAt !== null && earlyAcl.expiresAt !== undefined
        && (!Number.isFinite(Date.parse(earlyAcl.expiresAt)) || Date.parse(earlyAcl.expiresAt) <= Date.now()))
      || !earlyFileEntry || earlyFileEntry.public !== false || earlyFileAcl?.owner !== owner
      || (recipient !== null && !earlyFileAcl.users?.[recipient]?.read)
      || !hasFolderAccess({ user: earlyOwner }, earlyFolder)
      || !hasFileAccess({ user: earlyOwner }, earlyFolder, fileName)
      || (recipient !== null && (!hasFolderAccess({ user: earlyRecipient }, earlyFolder)
        || !hasFileAccess({ user: earlyRecipient }, earlyFolder, fileName)))) return null;
    // No path/mtime cache can substitute for the current ciphertext SHA-256.
    const ciphertext = await currentP2pCiphertext(folderId, fileName, prior?.encryptedSize);
    if (!ciphertext) return null;
    const ownerUser = p2pUser(owner);
    const recipientUser = recipient === null ? null : p2pUser(recipient);
    if (!ownerUser || ownerUser.disabled || normalizeUserPermissions(ownerUser).listFiles !== true
      || (recipient !== null && (!recipientUser || recipientUser.disabled
        || normalizeUserPermissions(recipientUser).listFiles !== true))) return null;
    const folder = getFolderById(folderId);
    if (!folder || !isFolderAvailable(folderId) || isFileExpired(folderId, fileName)
      || isFileInTrash(folderId, fileName) || isStoredVersionFile(folderId, fileName)
      || restoreProviderOrphans.isSuppressed(folderId, fileName, "uploads")) return null;
    const metadata = loadEncryptedFiles()[getEncryptedFileKey(folderId, fileName)];
    const acl = metadata?.accessControl;
    // Legacy hasFileAccess defaults an absent file-permissions record to
    // public. A protected room may not treat missing/failed ACL storage as an
    // affirmative recipient grant: require the private explicit owner ACL.
    const fileAclEntry = getFilePermissionEntry(folderId, fileName, loadFilePermissions());
    const fileAcl = fileAclEntry && normalizeFilePermissionEntry(fileAclEntry);
    if (!metadata || metadata.folderId !== folderId || metadata.fileName !== fileName
      || !["user-key", "dual"].includes(metadata.encryptionLevel)
      || metadata.algorithm !== "aes-256-gcm"
      || !Number.isSafeInteger(metadata.encryptedSize) || metadata.encryptedSize < 1
      || !Number.isSafeInteger(metadata.size) || metadata.size < 1
      || !Array.isArray(metadata.layers) || metadata.layers.length < 1
      || typeof metadata.uploadedAt !== "string" || !Number.isFinite(Date.parse(metadata.uploadedAt))
      || !acl || acl.owner !== owner || !Array.isArray(acl.authorizedUsers)
      || !acl.authorizedUsers.includes(owner)
      || !fileAclEntry || fileAclEntry.public !== false || fileAcl?.owner !== owner
      || (recipient !== null && !fileAcl.users[recipient]?.read)
      || (acl.expiresAt !== null && acl.expiresAt !== undefined &&
        (!Number.isFinite(Date.parse(acl.expiresAt)) || Date.parse(acl.expiresAt) <= Date.now()))) return null;
    const permitted = (user) => hasFolderAccess({ user }, folder) &&
      hasFileAccess({ user }, folder, fileName);
    if (!permitted(ownerUser) || (recipient !== null &&
      (!acl.authorizedUsers.includes(recipient) || !permitted(recipientUser)))) return null;
    if (metadata.encryptedSize !== ciphertext.bytes) return null;
    // Ignore only mutable ACL membership and its timestamp. Every other
    // security-relevant metadata field must remain byte-for-byte stable.
    const { accessControl: _acl, updatedAt: _updatedAt, ...pinnedMetadata } = metadata;
    const fingerprint = crypto.createHash("sha256")
      .update(JSON.stringify(pinnedMetadata)).update(ciphertext.sha256).digest("hex");
    if (pin !== null && fingerprint !== pin) return null;
    return { fingerprint, ...ciphertext };
  };
  const p2pBroker = makeBroker({
    sharedWss: wss,
    authenticateSession: (req) => {
      const user = p2pAuthenticator(parseCookies(req.headers.cookie).get("rootark_session"));
      return user?.permissions.listFiles === true ? user : null;
    },
    authorizeRecipient: (_host, username) => {
      const recipient = p2pUser(username);
      return recipient && !recipient.disabled && normalizeUserPermissions(recipient).listFiles === true
        ? { username: recipient.username, sessionVersion: recipient.sessionVersion || 0 } : null;
    },
    authorizeObject: authorizeP2pObject,
  });
  const p2pDir = path.join(__dirname, "experiments", "issue242-webrtc");
  const p2pCsp = [
    "default-src 'none'", "script-src 'self'", "style-src 'self' 'unsafe-inline'",
    "connect-src 'self' ws: wss:", "img-src 'self'", "object-src 'none'",
    "base-uri 'none'", "form-action 'none'", "frame-ancestors 'self'",
  ].join("; ");
  const p2pHeaders = (res) => res.set({
    "Cache-Control": "no-store", "Content-Security-Policy": p2pCsp,
    "Cross-Origin-Resource-Policy": "same-origin",
  });
  app.get("/p2p", authenticate, requirePermission("listFiles"), (req, res, next) =>
    req.path === "/p2p" ? res.redirect(302, "/p2p/") : next());
  app.get("/p2p/", authenticate, requirePermission("listFiles"), (_req, res) =>
    p2pHeaders(res).type("text/html").send(fs.readFileSync(path.join(p2pDir, "index.html"))));
  for (const asset of ["client.js", "transfer-protocol.js"]) {
    app.get("/p2p/" + asset, authenticate, requirePermission("listFiles"), (_req, res) =>
      p2pHeaders(res).type("application/javascript").send(fs.readFileSync(path.join(p2pDir, asset))));
  }
  app.post("/p2p/rooms", authenticate, requirePermission("listFiles"), async (req, res) => {
    if (req.get("origin") !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
      return res.status(403).json({ error: "Origin denied" });
    }
    let result;
    try { result = await p2pBroker.createRoom(req, res); }
    catch {
      if (res.destroyed) return;
      return res.status(403).json({ error: "Sala indisponivel" });
    }
    if (res.destroyed) return;
    if (result.status !== 200) return res.status(result.status).json({ error: "Sala indisponivel" });
    const { roomId, hostKey, expires, boundObject } = result;
    return p2pHeaders(res).json({ roomId, hostKey, expires, ...(boundObject ? { boundObject } : {}) });
  });
  app.post("/p2p/rooms/release", authenticate, requirePermission("listFiles"), (req, res) => {
    if (req.get("origin") !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
      return res.status(403).json({ error: "Origin denied" });
    }
    const result = p2pBroker.releaseReservedRoom(req, req.body);
    return res.sendStatus(result.status);
  });
  server.once("close", () => { void p2pBroker.close(); });
}

// DEV-OFF deny-only guard for authenticated legacy HTTP reads. JWT proves a
// session, NOT an independently signed immutable owner/account cutover state.
// There is no off-host monotonic floor or external authority in this process.
// Install before the route handlers so HEAD, If-None-Match, Range and file
// streams cannot produce legacy metadata, 304s or bytes under strict cutover.
const legacyAuthenticatedHttpReadPaths = [
  /^\/files\/(?:search|[^/]+)\/?$/i,
  /^\/list\/?$/i,
  /^\/versions\/[^/]+\/?$/i,
  /^\/download\/[^/]+\/v\/[^/]+\/?$/i,
  /^\/history\/?$/i,
  /^\/preview\/(?:file|text)\/[^/]+\/[^/]+\/?$/i,
  // Other genuine authenticated metadata responders, including routes
  // registered by separate route modules below. Keep this data-plane list
  // bounded: do not block auth, health, or unrelated POST mutations.
  /^\/folders\/?$/i,
  /^\/folders\/[^/]+\/access\/?$/i,
  /^\/file-access\/?$/i,
  /^\/encrypted\/[^/]+\/metadata\/?$/i,
  /^\/pending\/?$/i,
  /^\/quarantine\/?$/i,
  /^\/trash(?:\/summary)?\/?$/i,
  /^\/backups(?:\/latest-status|\/[^/]+\/(?:manifest|download))?\/?$/i,
  /^\/analytics\/(?:summary|uploads-by-month|uploads-by-user|active-users|file-types|downloads-by-file|recent)\/?$/i,
  /^\/audit\/(?:logs|summary)\/?$/i,
  /^\/groups(?:\/[^/]+\/key-manifest)?\/?$/i,
];
// These are POST *read responses*, not mutations: one returns decrypted
// plaintext, the other exports private audit records as JSON/CSV.
const legacyAuthenticatedHttpPostReadPaths = [
  /^\/encrypted-download\/[^/]+\/?$/i,
  /^\/audit\/export\/?$/i,
];
app.use((req, res, next) => {
  if (!strictZk10LegacyHttpEgress) return next();
  const readGet = (req.method === "GET" || req.method === "HEAD")
    && legacyAuthenticatedHttpReadPaths.some((pattern) => pattern.test(req.path));
  const readPost = req.method === "POST"
    && legacyAuthenticatedHttpPostReadPaths.some((pattern) => pattern.test(req.path));
  if (!readGet && !readPost) return next();
  return authenticate(req, res, () => res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external authenticated owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  }));
});

function refreshAuthenticatedUserState(req) {
  if (isAuthTokenExpired(req)) return { status: 401, error: "Sessao invalida ou expirada" };
  let user;
  try {
    user = loadCurrentAuthenticatedUser(req.user?.username);
  } catch {
    return { status: 503, error: "Autorizacao indisponivel" };
  }

  if (!user || user.disabled || (user.sessionVersion || 0) !== req.user?.sessionVersion) {
    return { status: 401, error: "Sessao invalida ou expirada" };
  }

  req.user = {
    ...req.user,
    username: user.username,
    role: user.role,
    permissions: normalizeUserPermissions(user),
    sessionVersion: user.sessionVersion || 0,
    totpEnabled: Boolean(user.totpEnabled),
  };
  return null;
}

function refreshAuthenticatedUser(req, res) {
  const failure = refreshAuthenticatedUserState(req);
  if (failure) {
    res.status(failure.status).json({ error: failure.error });
    return false;
  }
  return true;
}

function revalidateBackupAccess(req) {
  const failure = refreshAuthenticatedUserState(req);
  if (failure) return failure;
  if (!canManageBackups(req)) return { status: 403, error: "Permissao negada: manageBackups" };
  return null;
}

function revalidateTrashManageAccess(req, res) {
  if (!refreshAuthenticatedUser(req, res)) return false;
  if (!canManageTrash(req)) {
    res.status(403).json({ error: "Permissao negada: manageTrash" });
    return false;
  }
  return true;
}

app.get("/auth/session.js", authenticate, (req, res) => {
  res.set({
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
  });
  const requestOrigin = req.get("origin");
  if (requestOrigin && requestOrigin !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
    return res.status(403).json({ error: "Origin denied" });
  }
  res.type("application/javascript");
  const identity = JSON.stringify({ username: req.user.username, role: req.user.role, permissions: req.user.permissions }).replace(/</g, "\\u003c");
  res.send(`window.ROOTARK_AUTH=${identity};`);
});

wss.on("connection", (socket, req) => {
  realtimeUpgradeGuard.trackConnection(socket, req);
  if (restoreService.isWholeRestoreBlocked()) {
    socket.close(1012, "Restore recovery required");
    return;
  }
  const user = req.rootarkRealtimeUser;
  socket.user = user;
  socket.isAlive = true;
  socket.lastActivityAt = Date.now();
  socket.on("error", () => {});
  registerRealtimePongHandler(socket, refreshRealtimeUser);
  socket.realtimeRate = { startedAt: Date.now(), count: 0 };
  sendRealtime(socket, "connected", { username: user.username });

  socket.on("message", (rawMessage, isBinary) => {
    socket.lastActivityAt = Date.now();
    if (restoreService.isWholeRestoreBlocked()) return socket.close(1012, "Restore recovery required");
    if (!refreshRealtimeUser(socket)) return;
    if (isBinary) return socket.close(1003, "Quadro binario nao suportado");
    let message = {};
    try {
      message = JSON.parse(rawMessage.toString());
    } catch {
      message = null;
    }
    const p2pRoomFrame = ROOTARK_P2P_EXPERIMENTAL && rawMessage.length <= 16_384
      && message && typeof message === "object" && !Array.isArray(message)
      && !Object.hasOwn(message, "event") && P2P_ROOM_MESSAGE_TYPES.has(message.type);
    if (!p2pRoomFrame) {
      // The experimental room broker independently enforces 120/10s on P2P
      // frames. Do not spend this separate budget on valid room signalling.
      const now = Date.now();
      if (now - socket.realtimeRate.startedAt >= REALTIME_RATE_WINDOW_MS) socket.realtimeRate = { startedAt: now, count: 0 };
      socket.realtimeRate.count += 1;
      if (socket.realtimeRate.count > REALTIME_MAX_MESSAGES_PER_WINDOW) return socket.close(1008, "Limite de mensagens excedido");
    }

    if (message?.event === "ping") {
      sendRealtime(socket, "pong", {});
    }
  });
});

const requirePermission = createRequirePermission();
registerExperimentalP2p();

// Opt-in authenticated ZK-1 ciphertext I/O with pinned remote CAS + witness.
// This is an experimental single-scope integration, not a replacement for
// legacy file, sync, cloud, backup or WebDAV routes and not complete ZK.
if (process.env.ROOTARK_ZK1_CONTENT_CONFIG) {
  if (!["development", "test"].includes(NODE_ENV)) {
    throw new Error("ROOTARK_ZK1_CONTENT_CONFIG requires development or test mode");
  }
  // Optional operator-owned JavaScript provisioning (trusted startup code)
  // constructs real provider readers and OFF-SERVER pinned public trust roots.
  // This opt-in module is executed only in development/test, never from a
  // request body or legacy file and never with production restore privileges.
  let multiproviderRestore = null;
  if (process.env.ROOTARK_ZK1_MULTIPROVIDER_RESTORE_MODULE) {
    const filename = process.env.ROOTARK_ZK1_MULTIPROVIDER_RESTORE_MODULE;
    if (!path.isAbsolute(filename)) throw new Error("ZK restore provisioning requires absolute module path");
    const stat = fs.lstatSync(filename);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1) {
      throw new Error("ZK restore provisioning must be an ordinary operator-owned file");
    }
    const provision = require(filename);
    if (typeof provision !== "function") {
      throw new Error("ZK restore provisioning must export a function");
    }
    multiproviderRestore = provision();
  }
  const zk1ContentStore = registerZk1ProtectedContentFromConfig({
    app, authenticate, requirePermission,
    configPath: process.env.ROOTARK_ZK1_CONTENT_CONFIG, environment: NODE_ENV,
    multiproviderRestore,
  });
  server.once("close", () => zk1ContentStore.close());
} else if (process.env.ROOTARK_ZK1_MULTIPROVIDER_RESTORE_MODULE) {
  throw new Error("ZK multiprovider restore requires protected content bootstrap");
}

if (process.env.SYNC_ATOMIC_DEVICE_REGISTRY !== undefined
  && !["true", "false"].includes(process.env.SYNC_ATOMIC_DEVICE_REGISTRY)) {
  throw new Error("SYNC_ATOMIC_DEVICE_REGISTRY must be explicitly true or false");
}
const syncRoutes = registerSyncRoutes({
  app,
  authenticate,
  requirePermission,
  storagePath: process.env.SYNC_OBJECTS_FILE || "./data/sync-objects.json",
  requireDeviceAuthorization: true,
  deviceRegistryPath: process.env.SYNC_DEVICE_REGISTRY || "",
  atomicDeviceRegistry: process.env.SYNC_ATOMIC_DEVICE_REGISTRY === "true",
  auditLog,
  auditLogBatch,
  bcrypt,
  loadUsers,
  saveUsers,
  commitSyncResumeProof: shouldUseDatabase() && !shouldWriteLegacyJson()
    ? commitSyncResumeProof : null,
  getTotpKey: () => getServerMasterKey({ createIfMissing: false }),
});

function removeGroupFromShares(groupId) {
  const without = (entry) => (entry.groupIds?.includes(groupId)
    ? { ...entry, groupIds: entry.groupIds.filter((id) => id !== groupId) }
    : entry);
  for (const [load, save] of [[loadFilePermissions, saveFilePermissions], [loadAccountShares, saveAccountShares]]) {
    const entries = load();
    if (!Object.values(entries).some((entry) => entry.groupIds?.includes(groupId))) continue;
    save(Object.fromEntries(Object.entries(entries).map(([key, entry]) => [key, without(entry)])));
  }
}

function isGroupUsedForSharing(groupId) {
  const referencesGroup = (entry) => Array.isArray(entry?.groupIds) && entry.groupIds.includes(groupId);
  return loadFolders().some(referencesGroup)
    || Object.values(loadFilePermissions()).some(referencesGroup)
    || Object.values(loadAccountShares()).some(referencesGroup);
}

groupsStore = registerGroupRoutes({
  app,
  removeGroupFromShares,
  authenticate,
  requirePermission,
  loadUsers,
  loadFolders,
  isGroupUsedForSharing,
  saveFolders,
  auditLog,
  getAuditActor,
  storagePath: process.env.GROUPS_FILE || GROUPS_FILE,
}).store;

if (WEBDAV_ENABLED) {
  registerWebDavRoutes();
}

app.get("/storage/status", authenticate, requirePermission("manageUsers"), (req, res) => {
  res.json(getCloudStorageStatus());
});

function requireQuarantineAccess(req, res, next) {
  if (!canManageAccess(req)) {
    return res.status(403).json({ error: "Permissao negada: manageUsers" });
  }
  next();
}

app.get("/quarantine", quarantineListRateLimit, authenticate, (req, res) => {
  const entries = loadQuarantine();
  const items = [];
  for (const item of entries.items) {
    if (item.uploader === req.user.username) {
      items.push({
        id: item.id,
        originalFilename: item.originalFilename,
        uploader: item.uploader,
        folderId: item.folderId,
        size: item.size,
        reason: item.reason,
        scanResult: item.scanResult,
        timestamp: item.timestamp,
      });
    } else if (canManageAccess(req)) {
      items.push({
        id: item.id,
        reason: item.reason,
        size: item.size,
        timestamp: item.timestamp,
      });
    }
  }
  res.json(items);
});

app.delete("/quarantine/:id", quarantineDeleteRateLimit, authenticate, requireQuarantineAccess, (req, res) => {
  const id = String(req.params.id || "").trim();
  const entries = loadQuarantine();
  const item = entries.items.find((entry) => entry.id === id);
  if (!item) return res.status(404).json({ error: "Arquivo em quarentena nao encontrado" });

  const quarantinePath = path.join(UPLOAD_QUARANTINE_DIR, path.basename(item.storedQuarantineFilename || ""));
  if (!isSafeChildPath(UPLOAD_QUARANTINE_DIR, quarantinePath)) {
    return res.status(400).json({ error: "Registro de quarentena invalido" });
  }

  fs.rmSync(quarantinePath, { force: true });
  saveQuarantine({ items: entries.items.filter((entry) => entry.id !== id) });
  auditLog("quarantine.deleted", getAuditActor(req), { type: "quarantine", id }, "deleted", "success", {
    reason: item.reason,
  });
  res.json({ message: "Arquivo removido da quarentena" });
});

registerAuthRoutes(app, {
  authenticate,
  auditLog,
  bcrypt,
  checkAnomalies,
  getAuditActor,
  getExpectedOrigin: (req) => getExpectedOrigin(req, app.get("trust proxy fn")),
  jwt,
  jwtSecret: JWT_SECRET,
  getTotpKey: () => getServerMasterKey({ createIfMissing: false }),
  qrcode: QRCode,
  sessionCookieOptions: SESSION_COOKIE_OPTIONS,
  loadUsers,
  saveUsers,
  logAnalyticsEvent,
  normalizeUserPermissions,
  requirePermission,
});

app.get("/users", userListRateLimit, authenticate, requirePermission("manageUsers"), (req, res) => {
  const users = loadUsers().map(({ password, totpSecret, totpPendingSecret, totpRecoveryHashes, totpLastUsedStep, ...rest }) => ({
    ...rest,
    permissions: normalizeUserPermissions(rest),
  }));
  res.json(users);
});

// Delegated user managers must not create admins or change admin accounts.
function isAdminEscalationBlocked(req, role, targetUser = null) {
  if (req.user?.role === "admin") return false;
  return role === "admin" || targetUser?.role === "admin";
}

// Fresh-record re-check of the acting user after an async step: exists, enabled, same sessionVersion, still manageUsers.
function getFreshUserManager(req, users) {
  const actor = users.find((entry) => entry.username === req.user?.username);
  if (!actor || actor.disabled || (actor.sessionVersion || 0) !== (req.user?.sessionVersion || 0)) return null;
  return normalizeUserPermissions(actor).manageUsers ? actor : null;
}

// A delegated user manager may only hand out permissions they hold themselves.
function grantsUnheldPermission(actor, permissions, current = {}) {
  if (actor?.role === "admin") return false;
  const held = normalizeUserPermissions(actor);
  const base = getBasePermissions();
  return Object.entries(permissions || {}).some(([key, value]) => value && !current[key] && !base[key] && !held[key]);
}

app.post("/users", userChangeRateLimit, authenticate, requirePermission("manageUsers"), async (req, res) => {
  const { username, password, role, permissions } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: "username e password obrigatorios" });
  }
  if (typeof username !== "string") {
    return res.status(400).json({ error: "username invalido" });
  }
  if (!isValidPermissionsInput(permissions)) {
    return res.status(400).json({ error: "Permissoes invalidas" });
  }
  if (!isValidRoleInput(role)) {
    return res.status(400).json({ error: "Cargo invalido" });
  }
  if (isAdminEscalationBlocked(req, role)) {
    return res.status(403).json({ error: "Somente administradores podem criar administradores" });
  }
  if (isPublishedSamplePassword(password)) {
    return res.status(400).json({ error: "Senha de amostra publicada nao permitida" });
  }
  if (!hasMinimumAccountPasswordLength(password)) {
    return res.status(400).json({ error: "Senha deve ter pelo menos 16 caracteres" });
  }

  if (loadUsers().find((u) => u.username === username)) {
    return res.status(409).json({ error: "Usuario ja existe" });
  }
  // Waited for here because nothing may be awaited between the account re-load and its save.
  await syncRoutes.ready.catch(() => {});
  const passwordHash = await bcrypt.hash(String(password), 10);
  // Re-load after the async hash so concurrent user changes are not lost, and re-check the actor.
  const users = loadUsers();
  const freshActor = getFreshUserManager(req, users);
  if (!freshActor) return res.status(403).json({ error: "Permissao negada" });
  if (freshActor.role !== "admin" && role === "admin") {
    return res.status(403).json({ error: "Somente administradores podem criar administradores" });
  }
  if (grantsUnheldPermission(freshActor, permissions)) {
    return res.status(403).json({ error: "Voce so pode conceder permissoes que possui" });
  }
  if (users.find((u) => u.username === username)) {
    return res.status(409).json({ error: "Usuario ja existe" });
  }
  // Only deleted accounts: ownership seeded for a name never used stays claimable.
  // Trash is left out; its self-service restore is already bound to the account generation.
  let nameStillOwns;
  try {
    // Strict reads: a store that failed to load must not look like one without owners.
    const strict = { strict: true };
    // Check the identity that will be persisted: SQLite trims account names, JSON does not.
    const identity = shouldUseDatabase() ? username.trim() : username;
    if (!wasUsernameDeleted(identity)) {
      nameStillOwns = false;
    } else {
      const accountShares = loadAccountShares(strict);
      const ownAccountShare = Object.hasOwn(accountShares, identity) ? accountShares[identity] : null;
      const ownAccountShareHasRecipients = Boolean(ownAccountShare && (
        Object.entries(normalizeFilePermissionEntry(ownAccountShare).users).some(([recipient]) => recipient !== identity)
        || (Array.isArray(ownAccountShare.groupIds) && ownAccountShare.groupIds.length > 0)
      ));
      nameStillOwns = ownsRetainedResource([
        loadFolders(strict),
        loadFilePermissions(strict),
        Object.values(accountShares),
        loadEncryptedFiles(strict),
        loadPublicLinks(strict),
        loadPendingUploads(strict),
        loadQuarantine({ strict: true }).items,
      ], identity)
        || ownAccountShareHasRecipients
        || ownsRetainedSyncContent(syncRoutes.store.readSnapshot().users, identity);
    }
  } catch (error) {
    console.error("Falha ao confirmar recursos de conta excluida:", sanitizeLogValue(error.message));
    auditLog("user.created", getAuditActor(req), { type: "user", id: username }, "attempted", "failure", {
      reason: "retained_resources_unreadable",
    });
    return res.status(503).json({ error: "Nao foi possivel confirmar se o nome esta livre; tente novamente" });
  }
  if (nameStillOwns) {
    auditLog("user.created", getAuditActor(req), { type: "user", id: username }, "attempted", "failure", {
      reason: "username_owns_retained_resources",
    });
    return res.status(409).json({ error: "Nome indisponivel: ainda ha recursos de uma conta excluida com este nome" });
  }

  const base = {
    ...getBasePermissions(),
    ...permissions,
  };

  const finalPermissions =
    role === "admin"
      ? Object.fromEntries(Object.keys(base).map((key) => [key, true]))
      : base;

  users.push({
    username,
    password: passwordHash,
    role: role || "user",
    permissions: finalPermissions,
    sessionVersion: getCreatedUserSessionVersion(username),
  });

  rememberAccountStart(username);
  saveUsers(users, { allowRecreateUsernames: [username] });
  auditLog("user.created", getAuditActor(req), { type: "user", id: username }, "created", "success", {
    role: role || "user",
    permissions: finalPermissions,
  });
  res.status(201).json({ message: "Usuario criado" });
});

app.put("/users/:username", userChangeRateLimit, authenticate, requirePermission("manageUsers"), async (req, res) => {
  let users = loadUsers();
  let idx = users.findIndex((u) => u.username === req.params.username);
  if (idx === -1) return res.status(404).json({ error: "Usuario nao encontrado" });
  if (isAdminEscalationBlocked(req, req.body.role, users[idx])) {
    return res.status(403).json({ error: "Somente administradores podem alterar administradores" });
  }

  if (req.params.username === req.user.username && req.body.permissions?.manageUsers === false) {
    return res.status(400).json({ error: "Voce nao pode revogar sua propria permissao manageUsers" });
  }

  const { password, role, permissions } = req.body;
  if (password && req.params.username !== req.user.username) {
    auditLog("user.password.changed", getAuditActor(req), { type: "user", id: req.params.username }, "modified", "failure", {
      reason: "cross_account_password_reset_forbidden",
    });
    return res.status(403).json({ error: "Nao e permitido redefinir a senha de outra conta pelo aplicativo" });
  }
  if (!isValidPermissionsInput(permissions)) {
    return res.status(400).json({ error: "Permissoes invalidas" });
  }
  if (!isValidRoleInput(role)) {
    return res.status(400).json({ error: "Cargo invalido" });
  }
  if (isPublishedSamplePassword(password)) {
    return res.status(400).json({ error: "Senha de amostra publicada nao permitida" });
  }
  if (password && !hasMinimumAccountPasswordLength(password)) {
    return res.status(400).json({ error: "Senha deve ter pelo menos 16 caracteres" });
  }
  let passwordHash = null;
  if (password) {
    passwordHash = await bcrypt.hash(String(password), 10);
    // Re-load after the async hash and re-validate so concurrent user changes are not lost.
    users = loadUsers();
    const freshActor = getFreshUserManager(req, users);
    if (!freshActor) return res.status(403).json({ error: "Permissao negada" });
    idx = users.findIndex((u) => u.username === req.params.username);
    if (idx === -1) return res.status(404).json({ error: "Usuario nao encontrado" });
    if (freshActor.role !== "admin" && (req.body.role === "admin" || users[idx].role === "admin")) {
      return res.status(403).json({ error: "Somente administradores podem alterar administradores" });
    }
  }
  if (password && outranksActor(users.find((entry) => entry.username === req.user.username), users[idx], normalizeUserPermissions)) {
    return res.status(403).json({ error: "Voce nao pode trocar a senha de uma conta com permissoes que voce nao possui" });
  }
  if (grantsUnheldPermission(users.find((entry) => entry.username === req.user.username), permissions, normalizeUserPermissions(users[idx]))) {
    return res.status(403).json({ error: "Voce so pode conceder permissoes que possui" });
  }
  const before = JSON.parse(JSON.stringify(users[idx]));
  const demotedFromAdmin = before.role === "admin" && role && role !== "admin";
  const sessionChanged = Boolean(password || (role && role !== users[idx].role) || (permissions && Object.entries(permissions).some(([key, value]) => users[idx].permissions?.[key] !== value)) || req.body.disabled !== undefined && Boolean(req.body.disabled) !== Boolean(users[idx].disabled));
  if (passwordHash) users[idx].password = passwordHash;
  if (role) users[idx].role = role;
  if (demotedFromAdmin) users[idx].permissions = getBasePermissions();
  if (permissions) users[idx].permissions = { ...users[idx].permissions, ...permissions };
  if (req.body.disabled !== undefined) users[idx].disabled = Boolean(req.body.disabled);
  if (sessionChanged) users[idx].sessionVersion = (users[idx].sessionVersion || 0) + 1;
  users[idx].permissions = normalizeUserPermissions(users[idx]);

  saveUsers(users);
  const changes = {};
  if (role && before.role !== users[idx].role) changes.role = { from: before.role, to: users[idx].role };
  if (password) changes.password = { from: "changed", to: "changed" };
  if (permissions) {
    for (const [key, value] of Object.entries(permissions)) {
      if (before.permissions?.[key] !== value) {
        changes[`permissions.${key}`] = { from: Boolean(before.permissions?.[key]), to: Boolean(value) };
      }
    }
  }
  auditLog(
    permissions ? "user.permission.changed" : password ? "user.password.changed" : "user.updated",
    getAuditActor(req),
    { type: "user", id: req.params.username },
    "modified",
    "success",
    { changes, modifiedBy: req.user.username }
  );

  const { password: _, totpSecret, totpPendingSecret, totpRecoveryHashes, totpLastUsedStep, ...updated } = users[idx];
  res.json({ message: "Usuario atualizado", user: updated });
});

app.delete("/users/:username", userChangeRateLimit, authenticate, requirePermission("manageUsers"), (req, res) => {
  if (req.params.username === req.user.username) {
    auditLog("user.deleted", getAuditActor(req), { type: "user", id: req.params.username }, "attempted", "failure", {
      reason: "cannot_delete_self",
    });
    return res.status(400).json({ error: "Voce nao pode excluir a si mesmo" });
  }

  const users = loadUsers();
  const filtered = users.filter((u) => u.username !== req.params.username);
  if (filtered.length === users.length) {
    return res.status(404).json({ error: "Usuario nao encontrado" });
  }
  if (isAdminEscalationBlocked(req, undefined, users.find((u) => u.username === req.params.username))) {
    return res.status(403).json({ error: "Somente administradores podem alterar administradores" });
  }

  revokeMembershipThenCommit(groupsStore, req.params.username, () => {
    if (shouldWriteLegacyJson()) rememberUserGenerations(users);
    saveUsers(filtered, { expectedDeletedUsers: users.filter((u) => u.username === req.params.username) });
  }, () => loadUsers().some((u) => u.username === req.params.username));
  removeUserFromFilePermissions(req.params.username);
  removeUserFromFolderPermissions(req.params.username);
  auditLog("user.deleted", getAuditActor(req), { type: "user", id: req.params.username }, "deleted", "success", {
    deletedBy: req.user.username,
  });
  res.json({ message: "Usuario excluido" });
});

app.get("/file-access", fileAccessRateLimit, authenticate, async (req, res) => {
  const rawName = typeof req.query.name === "string" ? req.query.name.trim() : "";
  const name = path.basename(rawName);
  const folder = getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (!administersAccess(req, getRecordedOwner(folder.id, name)) || !hasFileEditAccess(req, folder, name)) {
    return res.status(403).json({ error: "Somente o dono altera o compartilhamento deste arquivo" });
  }
  if (!consumeCloudMetadataRateLimit(req, res)) return;
  if (!await getListedFileDetails(folder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFileEditAccess(req, currentFolder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }

  const entry = getFilePermissionEntry(folder.id, name);
  const normalizedEntry = normalizeFilePermissionEntry(entry);
  res.json({
    folderId: folder.id,
    fileName: name,
    owner: normalizedEntry.owner,
    public: normalizedEntry.public,
    users: normalizedEntry.users,
    groupIds: entry?.groupIds || [],
    groups: listShareGroups(),
    eligibleUsers: getEligibleShareUsers().map(toPublicUserRecord),
    allowedUsers: Object.entries(normalizedEntry.users)
      .filter(([, access]) => access.read || access.edit)
      .map(([username]) => username),
    inherited: !entry || Boolean(entry.inheritFolderAccess),
  });
});

app.put("/file-access", fileAccessRateLimit, authenticate, async (req, res) => {
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const folder = getAccessibleFolderOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
  if (!administersAccess(req, getRecordedOwner(folder.id, name)) || !hasFileEditAccess(req, folder, name)) {
    return res.status(403).json({ error: "Somente o dono altera o compartilhamento deste arquivo" });
  }
  if (!consumeCloudMetadataRateLimit(req, res)) return;
  if (!await getListedFileDetails(folder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolderRecord = getFolderById(folder.id);
  const currentFolder = currentFolderRecord && { ...currentFolderRecord, ...ensureFolderDirectories(currentFolderRecord.id) };
  if (!currentFolder || !hasFileEditAccess(req, currentFolder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }

  const groupIds = normalizeFolderGroupIds(req.body.groupIds);
  if (groupIds === null) return res.status(400).json({ error: "Grupos invalidos" });
  const publicAccess = Boolean(req.body.public);
  const requestedUsers = req.body.users && typeof req.body.users === "object"
    ? req.body.users
    : Object.fromEntries(normalizeAllowedUsers(req.body.allowedUsers).map((username) => [
        username,
        { read: true, edit: false },
      ]));
  const recipientError = getShareRecipientError(Object.keys(requestedUsers), loadUsers(), req.user.username);
  if (recipientError) return res.status(400).json({ error: recipientError });
  const userAccess = {};

  for (const [username, access] of Object.entries(requestedUsers)) {
    const cleanUsername = String(username || "").trim();
    if (!cleanUsername || cleanUsername === req.user.username) continue;

    const canEdit = Boolean(access?.edit);
    const canRead = Boolean(access?.read) || canEdit;
    if (canRead || canEdit) {
      userAccess[cleanUsername] = { read: canRead, edit: canEdit };
    }
  }

  if (!await getListedFileDetails(currentFolder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const finalFolderRecord = getFolderById(folder.id);
  const finalFolder = finalFolderRecord && { ...finalFolderRecord, ...ensureFolderDirectories(finalFolderRecord.id) };
  if (!finalFolder || !hasFileEditAccess(req, finalFolder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }
  const finalRecipientError = getShareRecipientError(Object.keys(userAccess), loadUsers(), req.user.username);
  if (finalRecipientError) return res.status(400).json({ error: finalRecipientError });
  const entries = loadFilePermissions();
  const key = getFilePermissionKey(folder.id, name);
  const sharedGroupIds = groupIds === undefined ? entries[key]?.groupIds || [] : groupIds;
  const hasSpecificUsers = Object.keys(userAccess).length > 0 || sharedGroupIds.length > 0;

  if (publicAccess && !hasSpecificUsers) {
    if (entries[key]) {
      const previous = normalizeFilePermissionEntry(entries[key]);
      entries[key] = {
        folderId: folder.id,
        fileName: name,
        owner: previous.owner,
        public: true,
        users: {},
        groupIds: [],
        inheritFolderAccess: true,
        updatedAt: new Date().toISOString(),
        updatedBy: req.user.username,
      };
    } else {
      delete entries[key];
    }
  } else {
    const previous = normalizeFilePermissionEntry(entries[key]);
    entries[key] = {
      folderId: folder.id,
      fileName: name,
      owner: previous.owner,
      public: publicAccess,
      users: userAccess,
      groupIds: sharedGroupIds,
      updatedAt: new Date().toISOString(),
      updatedBy: req.user.username,
    };
  }

  saveFilePermissions(entries);
  addActionHistory("file_access_updated", name, req.user.username, {
    folderId: folder.id,
    folderName: folder.name,
    public: publicAccess,
    users: userAccess,
    inherited: publicAccess && !hasSpecificUsers,
  });

  res.json({
    message: "Permissoes do arquivo atualizadas",
    folderId: folder.id,
    fileName: name,
    owner: entries[key]?.owner || "sistema",
    public: publicAccess,
    users: userAccess,
    eligibleUsers: getEligibleShareUsers().map(toPublicUserRecord),
    allowedUsers: Object.keys(userAccess),
    inherited: publicAccess && !hasSpecificUsers,
  });
  }, res);
});

const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    fs.mkdirSync(SIMPLE_UPLOAD_INCOMING_DIR, { recursive: true });
    cb(null, SIMPLE_UPLOAD_INCOMING_DIR);
  },
  filename: (req, file, cb) => {
    try {
      req.uploadFinalFileName = getAvailableUploadFileName(file.originalname, req.uploadFolder?.id || ROOT_FOLDER_ID, req);
      const filename = `${Date.now()}-${crypto.randomBytes(8).toString("hex")}.upload`;
      req[UPLOAD_STAGING_PATH] = path.join(SIMPLE_UPLOAD_INCOMING_DIR, filename);
      cb(null, filename);
    } catch (error) {
      cb(error);
    }
  },
});

const upload = multer({
  storage,
  defParamCharset: "utf8",
  limits: { fileSize: SINGLE_UPLOAD_MAX_BYTES, files: 1, fields: 10, fieldNestingDepth: 0 },
});
const chunkUpload = multer({
  storage: multer.diskStorage({
    destination: (req, file, callback) => {
      try {
        assertSafeChunkStorageRoot();
        callback(null, CHUNK_UPLOAD_INCOMING_DIR);
      } catch (error) {
        callback(error);
      }
    },
    filename: (req, file, callback) => {
      const filename = req[CHUNK_UPLOAD_QUOTA_OPERATION_ID];
      if (!/^[a-f0-9]{32}$/.test(filename || "")) return callback(new Error("Missing chunk quota reservation"));
      req[CHUNK_UPLOAD_INCOMING_FILE_PATH] = path.join(CHUNK_UPLOAD_INCOMING_DIR, filename);
      callback(null, filename);
    },
  }),
  defParamCharset: "utf8",
  limits: { fileSize: SINGLE_UPLOAD_MAX_BYTES, files: 1, fields: 10, fieldNestingDepth: 0 },
});

function rejectLargeSingleUpload(req, res, next) {
  const contentLength = Number(req.headers["content-length"]) || 0;
  if (contentLength > SINGLE_UPLOAD_MAX_BYTES + 1024 * 512) {
    return res.status(413).json({
      error: "Arquivo grande demais para upload simples. Recarregue a pagina para usar o upload em blocos.",
      useChunkedUpload: true,
      maxSingleUploadBytes: SINGLE_UPLOAD_MAX_BYTES,
    });
  }

  next();
}

function handleUploadSingle(req, res, next) {
  const requestBodyTimeout = setTimeout(() => req.destroy(), 5 * 60 * 1000);
  const clearRequestBodyTimeout = () => clearTimeout(requestBodyTimeout);
  req.once("end", clearRequestBodyTimeout);
  req.once("aborted", clearRequestBodyTimeout);
  req.once("error", clearRequestBodyTimeout);
  req.once("close", clearRequestBodyTimeout);

  upload.single("file")(req, res, (error) => {
    if (!error) {
      const trustedPath = getTrustedUploadStagingPath(req);
      if (!req.file || !trustedPath || req.file.path !== trustedPath) {
        if (trustedPath) fs.rmSync(trustedPath, { force: true });
        res.status(400).json({ error: "Upload nao concluido" });
        return;
      }

      Object.defineProperty(req.file, UPLOAD_STAGING_PATH, { value: trustedPath, writable: true });
      next();
      return;
    }

    const trustedPath = getTrustedUploadStagingPath(req);
    if (trustedPath) fs.rmSync(trustedPath, { force: true });

    return respondWithSafeError(res, error, { status: 400, message: "Upload nao concluido", operation: "upload" });
  });
}

function getTrustedUploadStagingPath(valueHolder) {
  const value = valueHolder?.[UPLOAD_STAGING_PATH];
  if (typeof value !== "string") return null;
  const resolved = path.resolve(value);
  return isSafeChildPath(SIMPLE_UPLOAD_INCOMING_DIR, resolved) ? resolved : null;
}

function handleChunkUploadSingle(req, res, next) {
  chunkUpload.single("chunk")(req, res, (error) => {
    if (!error) {
      if (req.file && typeof req[CHUNK_UPLOAD_INCOMING_FILE_PATH] === "string") {
        Object.defineProperty(req.file, CHUNK_UPLOAD_INCOMING_FILE_PATH, { value: req[CHUNK_UPLOAD_INCOMING_FILE_PATH] });
      }
      const hintedUploadId = req.get("X-Rootark-Upload-Id");
      if (typeof hintedUploadId === "string" && req.body?.uploadId !== hintedUploadId) {
        removeAndReleaseChunkUploadIncoming(req);
        res.status(400).json({ error: "Identificador da sessão de upload inconsistente" });
        return;
      }
      if (req.file) {
        try {
          const incomingPath = getChunkUploadIncomingFilePath(req.file);
          const stats = incomingPath && fs.lstatSync(incomingPath);
          if (!stats?.isFile() || stats.nlink !== 1 || stats.size !== req.file.size || stats.size > SINGLE_UPLOAD_MAX_BYTES) throw new Error("Invalid chunk staging file");
          if (process.platform !== "win32") fs.chmodSync(incomingPath, 0o600);
          const operation = chunkUploadQuota.operationForPath(path.relative(CHUNK_UPLOAD_DIR, incomingPath));
          if (!operation || operation.operationId !== req[CHUNK_UPLOAD_QUOTA_OPERATION_ID] || operation.state !== "reserved" || operation.chargeBytes !== SINGLE_UPLOAD_MAX_BYTES) {
            throw new Error("Incoming chunk reservation does not match its verified file");
          }
          chunkUploadQuota.transition({ operationId: operation.operationId, state: "staged", chargeBytes: stats.size });
        } catch {
          removeAndReleaseChunkUploadIncoming(req);
          res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
          return;
        }
      }
      next();
      return;
    }

    if (req.file && typeof req[CHUNK_UPLOAD_INCOMING_FILE_PATH] === "string") {
      Object.defineProperty(req.file, CHUNK_UPLOAD_INCOMING_FILE_PATH, { value: req[CHUNK_UPLOAD_INCOMING_FILE_PATH] });
    }
    removeAndReleaseChunkUploadIncoming(req);
    req.resume();
    return respondWithSafeError(res, error, {
      status: error.code === "LIMIT_FILE_SIZE" ? 413 : 400,
      message: "Upload do bloco nao concluido",
      operation: "chunk-upload",
    });
  });
}

function reserveChunkUploadBeforeMulter(req, res, next) {
  if (!chunkUploadQuota) {
    return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
  }
  const operationId = crypto.randomBytes(16).toString("hex");
  try {
    let legacySessionKey = null;
    const hintedUploadId = req.get("X-Rootark-Upload-Id");
    if (typeof hintedUploadId === "string" && /^[a-zA-Z0-9_-]{1,80}$/.test(hintedUploadId)) {
      const folderId = req.uploadFolder?.id || ROOT_FOLDER_ID;
      const sessionKey = `${folderId}/${hintedUploadId}`;
      if (chunkUploadQuota.isLegacySession(sessionKey, req.user?.username)) {
        const sessionDir = getChunkSessionDir(folderId, hintedUploadId);
        const metadataFile = sessionDir && readChunkMetadataFile(path.join(sessionDir, "metadata.json"));
        let metadata = null;
        try { if (metadataFile?.links === 1n) metadata = JSON.parse(metadataFile.contents); }
        catch { metadata = null; }
        const validMetadata = metadata && metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] !== true && !isChunkSessionExpiredMarker(metadata) &&
          (isValidChunkSessionMetadata(metadata, hintedUploadId, folderId) || isValidLegacyChunkSessionMetadata(metadata, hintedUploadId, folderId));
        if (!validMetadata || metadata.uploadedBy !== req.user?.username || metadata.uploaderSessionVersion !== req.user?.sessionVersion) {
          return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
        }
        legacySessionKey = sessionKey;
        req[CHUNK_UPLOAD_LEGACY_SESSION_AUTHORIZED] = true;
      }
    }
    chunkUploadQuota.reserve({
      operationId,
      accountKey: req.user?.username,
      legacySessionKey,
      reservedBytes: SINGLE_UPLOAD_MAX_BYTES,
      relativePath: path.join("incoming", operationId),
    });
    req[CHUNK_UPLOAD_QUOTA_OPERATION_ID] = operationId;
    const requestBodyTimeout = setTimeout(() => req.destroy(), 5 * 60 * 1000);
    const clearRequestBodyTimeout = () => clearTimeout(requestBodyTimeout);
    req.once("end", clearRequestBodyTimeout);
    req.once("aborted", clearRequestBodyTimeout);
    req.once("error", clearRequestBodyTimeout);
    req.once("close", clearRequestBodyTimeout);
    next();
  } catch (error) {
    if (error.code === "CHUNK_QUOTA_EXCEEDED") {
      return res.status(507).json({ error: "Espaco temporario de upload insuficiente. Tente novamente depois que outros envios forem concluídos.", code: "CHUNK_QUOTA_EXCEEDED" });
    }
    if (error.code === "CHUNK_QUOTA_LEGACY_ACCOUNT_QUARANTINED") {
      return res.status(409).json({ error: "Conclua ou remova as sessões antigas de upload antes de iniciar um novo envio.", code: error.code });
    }
    if (error.code === "CHUNK_QUOTA_SESSION_OWNER_MISMATCH") {
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }
    console.error("[chunk-upload] quota reservation failed:", error.code || error.name || "operation_failed");
    return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
  }
}

function removeAndReleaseChunkUploadIncoming(req) {
  const operationId = req?.[CHUNK_UPLOAD_QUOTA_OPERATION_ID];
  if (!operationId || req.chunkPartCommitted) return false;
  try {
    const operation = chunkUploadQuota.operations().find((item) => item.operationId === operationId);
    if (!operation || operation.relativePath !== path.join("incoming", operationId)) return false;
    const incomingPath = getChunkQuotaOperationFile(operation);
    const requestPath = req.file ? getChunkUploadIncomingFilePath(req.file) : req[CHUNK_UPLOAD_INCOMING_FILE_PATH];
    if (typeof requestPath === "string" && path.resolve(requestPath) !== path.resolve(incomingPath)) return false;
    assertSafeChunkStorageRoot();
    let stats;
    try { stats = fs.lstatSync(incomingPath); } catch (error) { if (error.code !== "ENOENT") throw error; }
    if (stats) {
      if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1) return false;
      fs.unlinkSync(incomingPath);
    }
    try {
      fs.lstatSync(incomingPath);
      return false;
    } catch (error) {
      if (error.code !== "ENOENT") return false;
    }
  } catch {
    return false;
  }
  try {
    return chunkUploadQuota.release(operationId);
  } catch (error) {
    console.error("[chunk-upload] quota release retained:", error.code || error.name || "operation_failed");
    return false;
  }
}

function removeChunkSessionAndReleaseQuota(sessionDir, folderId, uploadId) {
  assertSafeChunkSessionDirectory(sessionDir, { allowMissing: true });
  fs.rmSync(sessionDir, { recursive: true, force: true });
  try {
    fs.lstatSync(sessionDir);
    return false;
  } catch (error) {
    if (error.code !== "ENOENT") return false;
  }
  if (chunkUploadQuota) {
    try {
      chunkUploadQuota.releaseSession(`${folderId}/${uploadId}`);
    } catch (error) {
      console.error("[chunk-upload] session quota release retained:", error.code || error.name || "operation_failed");
    }
  }
  return true;
}

function removeChunkSessionAfterQuotaHandoff(sessionDir, folderId, uploadId, handoffOperationId) {
  assertSafeChunkSessionDirectory(sessionDir);
  const metadata = loadChunkMetadata(sessionDir, uploadId, folderId);
  if (!metadata) throw new Error("Chunk session metadata is unavailable after handoff");
  if (metadata.__chunkQuotaHandoffComplete !== true) {
    replaceChunkMetadataFile(sessionDir, path.join(sessionDir, "metadata.json"), {
      ...metadata,
      [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY]: true,
      __chunkQuotaHandoffComplete: true,
    });
  }
  const entries = fs.readdirSync(sessionDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "metadata.json") continue;
    const match = /^(0|[1-9]\d{0,3})\.part$/.exec(entry.name);
    if (!match || entry.isSymbolicLink() || !entry.isFile()) throw new Error("Unexpected chunk session content after handoff");
    const partPath = path.join(sessionDir, entry.name);
    const stats = fs.lstatSync(partPath);
    const operation = chunkUploadQuota.operationForPath(path.relative(CHUNK_UPLOAD_DIR, partPath));
    if (!operation || operation.state !== "part_committed" || stats.nlink !== 1 || stats.size !== operation.chargeBytes) throw new Error("Chunk part cleanup is not ledger-confirmed");
    fs.unlinkSync(partPath);
    if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release handed-off chunk part");
  }
  const handoff = chunkUploadQuota.operationsForSession(`${folderId}/${uploadId}`).find((operation) => operation.state === "handed_off");
  if (!handoff || handoff.operationId !== handoffOperationId) throw new Error("Handed-off session marker is unavailable");
  fs.unlinkSync(path.join(sessionDir, "metadata.json"));
  fs.rmdirSync(sessionDir);
  if (chunkUploadQuota.releaseSession(`${folderId}/${uploadId}`) !== 1) throw new Error("Unable to release handed-off assembly marker");
}

function getChunkAssemblySizeIfCompleting(sessionDir, totalChunks, incomingIndex, incomingSize, accountKey, sessionKey) {
  let existingOtherParts = 0;
  for (const entry of fs.readdirSync(sessionDir, { withFileTypes: true })) {
    const match = /^(0|[1-9]\d{0,3})\.part$/.exec(entry.name);
    if (!match) continue;
    const index = Number(match[1]);
    if (index < totalChunks && index !== incomingIndex) existingOtherParts += 1;
  }
  if (existingOtherParts !== totalChunks - 1) return null;

  const operationsByPath = new Map();
  for (const operation of chunkUploadQuota.operationsForSession(sessionKey)) {
    if (operationsByPath.has(operation.relativePath)) throw new Error("Duplicate chunk quota path");
    operationsByPath.set(operation.relativePath, operation);
  }

  let totalBytes = incomingSize;
  for (let index = 0; index < totalChunks; index += 1) {
    if (index === incomingIndex) continue;
    const partPath = path.join(sessionDir, CHUNK_PART_FILENAMES[index]);
    let stats;
    try {
      stats = fs.lstatSync(partPath);
    } catch (error) {
      if (error.code === "ENOENT") return null;
      throw error;
    }
    if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1) throw new Error("Unsafe chunk part");
    const operation = operationsByPath.get(path.relative(CHUNK_UPLOAD_DIR, partPath));
    if (!operation || operation.state !== "part_committed" || !quotaAccountKeyMayBelongToUsername(operation.accountKey, accountKey) || operation.chargeBytes !== stats.size) {
      throw new Error("Chunk part does not match its quota charge");
    }
    totalBytes += stats.size;
    if (!Number.isSafeInteger(totalBytes)) throw new Error("Chunk assembly size is unsafe");
  }
  return totalBytes;
}

function parseChunkHandoffDestination(value) {
  if (typeof value !== "string") return null;
  const separator = value.lastIndexOf("#");
  if (separator < 1) return null;
  const encodedName = value.slice(0, separator);
  const sizeAndProof = value.slice(separator + 1);
  const ownerSeparator = sizeAndProof.indexOf("@");
  const sizeText = ownerSeparator < 0 ? sizeAndProof : sizeAndProof.slice(0, ownerSeparator);
  const ownerProof = ownerSeparator < 0 ? null : sizeAndProof.slice(ownerSeparator + 1);
  if (!encodedName || encodedName.length > 1024 || !/^(0|[1-9]\d*)$/.test(sizeText)
    || (ownerProof !== null && !/^[a-f0-9]{64}$/.test(ownerProof))) return null;
  const expectedSize = Number(sizeText);
  if (!Number.isSafeInteger(expectedSize)) return null;
  let fileName;
  try { fileName = decodeURIComponent(encodedName); }
  catch { return null; }
  if (!fileName || fileName === "." || fileName === ".." || path.basename(fileName) !== fileName
    || /[\\/]/.test(fileName) || encodeURIComponent(fileName) !== encodedName) return null;
  return { fileName, encodedName, expectedSize, ownerProof };
}

function matchesChunkHandoffOwnerProof(ownerProof, username) {
  return typeof username === "string" && typeof ownerProof === "string"
    && crypto.createHash("sha256").update(username, "utf8").digest("hex") === ownerProof;
}

function removeAndReleaseChunkAssembly(req, sessionDir) {
  const operationId = req?.[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID];
  if (!operationId) return false;
  const operation = chunkUploadQuota.operations().find((item) => item.operationId === operationId);
  if (!operation) return false;
  const stagedPath = path.join(sessionDir, "assembled.upload");
  try {
    assertSafeChunkSessionDirectory(sessionDir);
    const paths = [stagedPath];
    let handoffExpectedSize = null;
    if (["handoff_published", "handed_off"].includes(operation.state)) return false;
    if (operation.state === "handoff_pending") {
      const [folderId, uploadId] = String(operation.sessionKey || "").split("/");
      const handoffParts = operation.relativePath.split(/[\\/]/);
      const parsedHandoff = parseChunkHandoffDestination(handoffParts[2]);
      if (!parsedHandoff || handoffParts.length !== 3 || handoffParts[0] !== "handoff" || handoffParts[1] !== folderId
        || uploadId !== path.basename(sessionDir) || parsedHandoff.expectedSize !== operation.chargeBytes) return false;
      if (parsedHandoff.ownerProof !== null && !matchesChunkHandoffOwnerProof(parsedHandoff.ownerProof, req?.user?.username)) return false;
      const { fileName, expectedSize } = parsedHandoff;
      handoffExpectedSize = expectedSize;
      const folderPaths = ensureFolderDirectories(folderId);
      const destinationPath = path.join(folderPaths.tempDir, fileName);
      if (!isSafeChildPath(folderPaths.tempDir, destinationPath)) return false;
      const pendingKey = getPendingKey(folderId, fileName);
      if (loadPendingUploads()[pendingKey] || loadEncryptedFiles()[getEncryptedFileKey(folderId, fileName)] || (isCloudStorageEnabled() && cloudTempMutationQueue.getRecord(folderId, fileName))) return false;
      paths.push(destinationPath);
    }
    const statsByPath = paths.map((filePath) => {
      try {
        const stats = fs.lstatSync(filePath);
        if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1) throw new Error("Unsafe chunk assembly file");
        return stats;
      } catch (error) {
        if (error.code === "ENOENT") return null;
        throw error;
      }
    });
    if (operation.state === "handoff_pending" && statsByPath.every(Boolean)) return false;
    if (operation.state === "handoff_pending" && statsByPath.some((stats) => stats && stats.size !== handoffExpectedSize)) return false;
    if (statsByPath[0] && (operation.state === "handoff_pending" ? statsByPath[0].size !== handoffExpectedSize : statsByPath[0].size > operation.chargeBytes)) return false;
    if (statsByPath[1] && statsByPath[1].size !== handoffExpectedSize) return false;
    for (let index = 0; index < paths.length; index += 1) {
      if (statsByPath[index]) fs.unlinkSync(paths[index]);
    }
    for (const filePath of paths) {
      try {
        fs.lstatSync(filePath);
        return false;
      } catch (error) {
        if (error.code !== "ENOENT") return false;
      }
    }
  } catch (error) {
    console.error("[chunk-upload] assembly cleanup retained:", error.code || error.name || "operation_failed");
    return false;
  }
  try {
    return chunkUploadQuota.release(operationId);
  } catch (error) {
    console.error("[chunk-upload] assembly quota release retained:", error.code || error.name || "operation_failed");
    return false;
  }
}

function getChunkUploadIncomingFilePath(file) {
  const trustedPath = file?.[CHUNK_UPLOAD_INCOMING_FILE_PATH];
  const filename = typeof file?.filename === "string" ? file.filename : "";
  if (!/^[a-f0-9]{32}$/.test(filename)) return null;
  if (typeof trustedPath !== "string") return null;
  const incomingPath = path.resolve(trustedPath);
  if (path.basename(incomingPath) !== filename) return null;
  return isSafeChildPath(CHUNK_UPLOAD_INCOMING_DIR, incomingPath) ? incomingPath : null;
}

function removeChunkUploadIncomingFile(file) {
  const incomingPath = getChunkUploadIncomingFilePath(file);
  if (!incomingPath) return false;
  try {
    assertSafeChunkStorageRoot();
  } catch {
    return false;
  }
  fs.rmSync(incomingPath, { force: true });
  return true;
}

function prepareUploadFolder(req, res, next) {
  const folder = getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;
  if (!hasWritableFolderContent(req, folder)) {
    return res.status(403).json({ error: "Permissao negada para editar esta pasta" });
  }

  req.uploadFolder = folder;
  next();
}

function listShareGroups() {
  return (groupsStore?.list() || []).map((group) => ({ id: group.id, name: group.name }));
}

// "Share everything I own": always and only the signed-in account's own entry.
function getAccountAccessPayload(username) {
  const share = getAccountShare(username, {});
  return {
    users: share?.users || {},
    groupIds: share?.groupIds || [],
    groups: listShareGroups(),
    eligibleUsers: getEligibleShareUsers(username).map((user) => user.username),
  };
}

app.get("/account-access", fileAccessRateLimit, authenticate, (req, res) => {
  res.json(getAccountAccessPayload(req.user.username));
});

app.put("/account-access", fileAccessRateLimit, authenticate, (req, res) => {
  const owner = req.user.username;
  const requested = req.body?.users;
  const groupIds = req.body?.groupIds === undefined ? [] : normalizeFolderGroupIds(req.body.groupIds);
  if (!requested || typeof requested !== "object" || Array.isArray(requested)) {
    return res.status(400).json({ error: "Usuarios invalidos" });
  }
  const recipientError = getShareRecipientError(Object.keys(requested), loadUsers(), owner);
  if (recipientError) return res.status(400).json({ error: recipientError });
  if (groupIds === null) return res.status(400).json({ error: "Grupos invalidos" });
  // "sistema" marks files without an owner; an account with that name owns none of them.
  if (sameUsername(owner, "sistema")) return res.status(403).json({ error: "Conta sem arquivos proprios" });

  const users = normalizeFilePermissionEntry({ users: requested }).users;
  delete users[owner];
  const shares = new Map(Object.entries(loadAccountShares()));
  if (Object.keys(users).length || groupIds.length) {
    shares.set(owner, { users, groupIds, updatedAt: new Date().toISOString() });
  } else {
    shares.delete(owner);
  }
  saveAccountShares(Object.fromEntries(shares));
  auditLog("account.access.changed", getAuditActor(req), { type: "user", id: owner }, "modified", "success", {
    users, groupIds,
  });
  res.json(getAccountAccessPayload(owner));
});

app.get("/folders", authenticate, (req, res) => {
  const entries = loadFilePermissions();
  const folders = loadFolders()
    .filter((folder) => hasFolderAccess(req, folder, entries))
    .map((folder) => serializeFolderForUser(req, folder, entries));
  res.json(folders);
});

app.post("/folders", authenticate, (req, res) => {
  if (!canCreateFolders(req)) {
    return res.status(403).json({ error: "Permissao negada: createFolders" });
  }

  const name = sanitizeFolderName(req.body.name);
  const requestedUsers = req.body.users && typeof req.body.users === "object"
    ? req.body.users
    : Object.fromEntries(normalizeAllowedUsers(req.body.allowedUsers).map((username) => [
        username,
        { read: true, edit: false },
      ]));
  const folderUsers = {};
  const groupIds = normalizeFolderGroupIds(req.body.groupIds);
  const expiresAt = getTemporaryExpirationFromBody(req.body);

  if (!name) {
    return res.status(400).json({ error: "Nome da pasta e obrigatorio" });
  }

  if (expiresAt === undefined) {
    return res.status(400).json({ error: "Expiracao temporaria invalida" });
  }

  if (groupIds === null) {
    return res.status(400).json({ error: "Grupos invalidos" });
  }

  const recipientError = getShareRecipientError(Object.keys(requestedUsers), loadUsers(), req.user.username);
  if (recipientError) return res.status(400).json({ error: recipientError });

  for (const [username, access] of Object.entries(requestedUsers)) {
    const cleanUsername = String(username || "").trim();
    if (!cleanUsername || cleanUsername === req.user.username) continue;

    const canEdit = Boolean(access?.edit);
    const canRead = Boolean(access?.read) || canEdit;
    if (canRead || canEdit) {
      folderUsers[cleanUsername] = { read: canRead, edit: canEdit };
    }
  }

  const folders = loadFolders();
  const folder = {
    id: createFolderId(),
    name,
    createdBy: req.user.username,
    createdAt: new Date().toISOString(),
    expiresAt,
    users: folderUsers,
    allowedUsers: Object.keys(folderUsers),
    groupIds: groupIds || [],
    isRoot: false,
  };

  folders.push(folder);
  saveFolders(folders);
  ensureFolderDirectories(folder.id);
  auditLog("folder.created", getAuditActor(req), { type: "folder", id: folder.id }, "created", "success", {
    name,
    users: folderUsers,
    expiresAt,
  });
  addActionHistory("folder_created", name, req.user.username, {
    folderId: folder.id,
    users: folderUsers,
    expiresAt,
  });
  res.status(201).json(serializeFolderForUser(req, folder));
});

app.get("/folders/:id/access", authenticate, (req, res) => {
  const folderId = String(req.params.id || "");
  const folder = getFolderById(folderId);

  if (!folder) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (folderId === ROOT_FOLDER_ID || folder.isRoot) {
    return res.status(400).json({ error: "A pasta padrao nao pode ter acesso alterado" });
  }
  if (!administersAccess(req, folder.createdBy)) {
    return res.status(403).json({ error: "Somente o dono altera o compartilhamento desta pasta" });
  }

  const normalized = normalizeFolderAccessEntry(folder);
  res.json({
    folderId: folder.id,
    folderName: folder.name,
    owner: normalized.owner,
    users: normalized.users,
    groupIds: folder.groupIds || [],
    groups: listShareGroups(),
    eligibleUsers: getEligibleShareUsers().map(toPublicUserRecord),
  });
});

app.put("/folders/:id/access", authenticate, (req, res) => {
  const folderId = String(req.params.id || "");

  if (folderId === ROOT_FOLDER_ID) {
    return res.status(400).json({ error: "A pasta padrao nao pode ter acesso alterado" });
  }

  const folders = loadFolders();
  const folder = folders.find((item) => item.id === folderId);
  if (!folder) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!administersAccess(req, folder.createdBy)) {
    return res.status(403).json({ error: "Somente o dono altera o compartilhamento desta pasta" });
  }

  const groupIds = normalizeFolderGroupIds(req.body.groupIds);
  if (groupIds === null) {
    return res.status(400).json({ error: "Grupos invalidos" });
  }

  const requestedUsers = req.body.users && typeof req.body.users === "object"
    ? req.body.users
    : Object.fromEntries(normalizeAllowedUsers(req.body.allowedUsers).map((username) => [
        username,
        { read: true, edit: false },
      ]));
  const folderUsers = {};
  const recipientError = getShareRecipientError(Object.keys(requestedUsers), loadUsers(), req.user.username);
  if (recipientError) return res.status(400).json({ error: recipientError });

  for (const [username, access] of Object.entries(requestedUsers)) {
    const cleanUsername = String(username || "").trim();
    if (!cleanUsername || cleanUsername === req.user.username) continue;

    const canEdit = Boolean(access?.edit);
    const canRead = Boolean(access?.read) || canEdit;
    if (canRead || canEdit) {
      folderUsers[cleanUsername] = { read: canRead, edit: canEdit };
    }
  }

  folder.users = folderUsers;
  folder.allowedUsers = Object.keys(folderUsers);
  if (groupIds !== undefined) folder.groupIds = groupIds;
  folder.updatedAt = new Date().toISOString();
  saveFolders(folders);
  auditLog("folder.access.changed", getAuditActor(req), { type: "folder", id: folderId }, "modified", "success", {
    folderName: folder.name,
    users: folderUsers,
  });
  addActionHistory("folder_access_updated", folder.name, req.user.username, {
    folderId,
    users: folderUsers,
  });
  res.json(serializeFolderForUser(req, folder));
});

app.put("/folders/:id/name", authenticate, (req, res) => {
  const folderId = String(req.params.id || "");
  const name = sanitizeFolderName(req.body.name);

  if (!folderId || folderId === ROOT_FOLDER_ID) {
    return res.status(400).json({ error: "A pasta padrao nao pode ser renomeada" });
  }

  if (!name) {
    return res.status(400).json({ error: "Nome da pasta e obrigatorio" });
  }

  const folders = loadFolders();
  const folder = folders.find((item) => item.id === folderId);
  if (!folder) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!hasFolderEditAccess(req, folder)) {
    return res.status(403).json({ error: "Permissao negada para editar esta pasta" });
  }

  const oldName = folder.name;
  if (oldName === name) {
    return res.status(400).json({ error: "O novo nome precisa ser diferente do atual" });
  }

  folder.name = name;
  folder.updatedAt = new Date().toISOString();
  saveFolders(folders);
  addActionHistory("folder_renamed", name, req.user.username, {
    folderId,
    oldName,
    newName: name,
  });

  res.json(serializeFolderForUser(req, folder));
});

app.put("/folders/:id/temporary", authenticate, (req, res) => {
  const folderId = String(req.params.id || "");

  if (!folderId || folderId === ROOT_FOLDER_ID) {
    return res.status(400).json({ error: "A pasta padrao nao pode ser temporaria" });
  }

  const expiresAt = getTemporaryExpirationFromBody(req.body);
  if (expiresAt === undefined) {
    return res.status(400).json({ error: "Expiracao temporaria invalida" });
  }

  const folder = loadFolders().find((item) => item.id === folderId);
  if (!folder) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!hasFolderEditAccess(req, folder)) {
    return res.status(403).json({ error: "Permissao negada para editar esta pasta" });
  }
  return runCloudFolderLifecycleMutation(folderId, () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    const currentFolders = loadFolders();
    const currentFolder = currentFolders.find((item) => item.id === folderId);
    if (!currentFolder) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderEditAccess(req, currentFolder)) return res.status(403).json({ error: "Permissao negada para editar esta pasta" });
    if (isFolderExpired(currentFolder) && (!expiresAt || new Date(expiresAt).getTime() > Date.now())) {
      return res.status(409).json({ error: "Pasta expirada aguardando limpeza e nao pode ser reativada" });
    }
    currentFolder.expiresAt = expiresAt;
    currentFolder.updatedAt = new Date().toISOString();
    saveFolders(currentFolders);
    addActionHistory("folder_temporary_updated", currentFolder.name, req.user.username, {
      folderId,
      folderName: currentFolder.name,
      expiresAt,
      temporary: Boolean(expiresAt),
    });
    return res.json(serializeFolderForUser(req, currentFolder));
  }, res);
});

app.delete("/folders/:id", authenticate, (req, res) => {
  if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
  const folderId = String(req.params.id || "");

  if (!folderId || folderId === ROOT_FOLDER_ID) {
    return res.status(400).json({ error: "A pasta padrao nao pode ser excluida" });
  }

  const folders = loadFolders();
  const folder = folders.find((item) => item.id === folderId);
  if (!folder) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!canMoveToTrash(req)) {
    return res.status(403).json({ error: "Permissao negada: delete" });
  }
  return runCloudFolderLifecycleMutation(folderId, () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    if (!canMoveToTrash(req)) return res.status(403).json({ error: "Permissao negada: delete" });
    const currentFolder = loadFolders().find((item) => item.id === folderId);
    if (!currentFolder) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderEditAccess(req, currentFolder)) return res.status(403).json({ error: "Permissao negada para excluir esta pasta" });
    try {
      const paths = ensureFolderDirectories(currentFolder.id);
      const trashItem = trashService.moveFolderToTrash({
        folder: { ...currentFolder, ...paths },
        deletedBy: req.user.username,
        deleterSessionVersion: req.user.sessionVersion,
        loaders: getTrashLoaders(),
      });
      auditLog("trash.folder.moved", getAuditActor(req), { type: "trash", id: trashItem.id }, "moved", "success", {
        itemType: "folder",
        originalFolderId: folderId,
        folderName: currentFolder.name,
      });
      addActionHistory("folder_deleted", currentFolder.name, req.user.username, { folderId, trashId: trashItem.id });
      broadcastDataChanged("trash", { folderId, itemType: "folder" });
      return res.json({ message: "Pasta movida para lixeira", trashItem: serializeTrashItemForUser(trashItem) });
    } catch (error) {
      auditLog("trash.delete.failed", getAuditActor(req), { type: "folder", id: folderId }, "move_to_trash", "failure", {
        error: error.message,
      });
      return res.status(500).json({ error: "Erro ao mover pasta para lixeira" });
    }
  }, res);
});

// These per-IP listing limits run before authentication so they also bound anonymous requests; NAT clients share the configured quota.
app.get("/files/search", fileSearchRateLimit, authenticate, requirePermission("listFiles"), handleFileSearch);

app.get("/files/:name", authenticate, requirePermission("listFiles"), async (req, res) => {
  if (req.authType === "cookie") {
    const expectedOrigin = getExpectedOrigin(req, app.get("trust proxy fn"));
    const origin = req.headers.origin;
    const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
    const referer = req.headers.referer;
    let refererOrigin = "";
    if (!fetchSite && referer) {
      try { refererOrigin = new URL(referer).origin; } catch {}
    }
    if ((origin && origin !== expectedOrigin)
      || (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none")
      || (!fetchSite && referer && refererOrigin !== expectedOrigin)
      || (!origin && !fetchSite && !referer)) {
      return res.status(403).json({ error: "Origem negada" });
    }
  }

  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  const name = path.basename(req.params.name);
  if (isStoredVersionFile(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (isFileInTrash(folder.id, name)) {
    return res.status(410).json({ error: "Arquivo esta na lixeira" });
  }
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });

  if (!hasFileAccess(req, folder, name)) {
    auditLog("file.access.denied", getAuditActor(req), { type: "file", id: name }, "download", "failure", {
      folderId: folder.id,
      reason: "hasFileAccess_false",
    });
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Use a rota de download criptografado para este arquivo" });
  }

  const filePath = path.join(folder.uploadDir, name);
  if (isCloudStorageEnabled() && !isExistingFile(filePath) && !consumeCloudMetadataRateLimit(req, res)) return;
  await ensureCloudFileCached(folder.id, name, filePath, "uploads");
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (isFileInTrash(folder.id, name)) return res.status(410).json({ error: "Arquivo esta na lixeira" });
  if (getEncryptedFileMetadata(folder.id, name)) return res.status(403).json({ error: "Use a rota de download criptografado para este arquivo" });
  if (!isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (!isExistingFile(filePath)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  if (req.method !== "HEAD") {
    logAnalyticsEvent("download", {
      filename: name,
      downloadedBy: req.user.username,
      folderId: folder.id,
      folderName: folder.name,
    });
    auditLog("file.download", getAuditActor(req), { type: "file", id: name }, "downloaded", "success", {
      folderId: folder.id,
      folderName: folder.name,
    });
  }

  sendOptimizedFile(req, res, filePath, name, "attachment");
});

// The experimental ZK10 Sync strict switch cannot authorize anonymous file
// egress: neither a JWT/local file owner nor a public token proves the
// independent immutable-account/object mapping. Until a current external
// issuer and owner inventory are wired through these routes, strict means
// denial of *both* legacy token issuance and anonymous redemption. Default
// OFF retains the #63/#64 legacy behavior; this is not production cutover.
const requestedZk10AnonymousFence = String(process.env.ROOTARK_ZK10_SYNC_CUTOVER_STRICT || "").trim();
const strictZk10AnonymousFence = requestedZk10AnonymousFence !== ""
  && requestedZk10AnonymousFence !== "0" && requestedZk10AnonymousFence !== "off";
app.use(["/file-open-token", "/version-open-token", "/open-file", "/share"], (req, res, next) => {
  if (!strictZk10AnonymousFence) return next();
  return res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external anonymous owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  });
});

app.post("/file-open-token", fileOpenTokenRateLimit, authenticate, requirePermission("listFiles"), async (req, res) => {
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const folder = getReadableFolderOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }
  if (isStoredVersionFile(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (isFileInTrash(folder.id, name)) {
    return res.status(410).json({ error: "Arquivo esta na lixeira" });
  }
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });

  if (!hasFileAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Arquivo criptografado. Use Download para informar a senha quando necessario." });
  }

  const filePath = path.join(folder.uploadDir, name);
  if (isCloudStorageEnabled() && !isExistingFile(filePath) && !consumeCloudMetadataRateLimit(req, res)) return;
  await ensureCloudFileCached(folder.id, name, filePath, "uploads", () => !isFileInTrash(folder.id, name));
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }
  if (getEncryptedFileMetadata(folder.id, name)) return res.status(403).json({ error: "Arquivo criptografado. Use Download para informar a senha quando necessario." });
  if (!isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (isFileInTrash(folder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (!isExistingFile(filePath)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  const managerReviewUsername = restoreProviderOrphans.isSuppressed(folder.id, name, "uploads")
    ? req.user.username
    : null;
  const openToken = createOpenFileToken(folder.id, name, { managerReviewUsername });
  if (req.body.download === true) {
    logAnalyticsEvent("download", {
      filename: name,
      downloadedBy: req.user.username,
      folderId: folder.id,
      folderName: folder.name,
    });
    auditLog("file.download", getAuditActor(req), { type: "file", id: name }, "downloaded", "success", {
      folderId: folder.id,
      folderName: folder.name,
      via: "file-open-token",
    });
  }

  res.json({
    url: `/open-file/${openToken}/${encodeURIComponent(name)}`,
    downloadUrl: `/open-file/${openToken}/${encodeURIComponent(name)}?download=1`,
    expiresAt: new Date(Date.now() + OPEN_FILE_TOKEN_TTL_MS).toISOString(),
  });
});

app.get("/open-file/:token/:name", openFileRedemptionRateLimit, (req, res, next) => {
  cleanupOpenFileTokens();
  const entry = openFileTokens.get(String(req.params.token || ""));
  if (!entry) return next();
  return authenticate(req, res, next);
}, async (req, res) => {
  const openToken = String(req.params.token || "");
  const entry = openFileTokens.get(openToken);

  if (!entry) {
    return res.status(404).send("Link de abertura expirado ou invalido");
  }

  const name = path.basename(req.params.name || "");
  if (!name || name !== entry.fileName) {
    return res.status(400).send("Nome de arquivo invalido");
  }
  if (isFileInTrash(entry.folderId, entry.fileName)) {
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }
  if (!isFolderAvailable(entry.folderId) || isFileExpired(entry.folderId, entry.fileName)) {
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }

  const filePath = entry.filePath || path.join(getFolderStoragePath("./uploads", entry.folderId), name);
  const cloudFileName = entry.cloudFileName || entry.downloadName || name;
  const canRedeemOpenFileToken = () => {
    if (entry.managerReviewUsername) {
      return Boolean(
        req.user &&
        req.user.username === entry.managerReviewUsername &&
        refreshAuthenticatedUser(req, res) &&
        canManageAccess(req)
      );
    }
    if (!req.user || !refreshAuthenticatedUser(req, res)) return false;
    const currentFolder = getFolderById(entry.folderId);
    return Boolean(
      req.user.permissions?.listFiles &&
      currentFolder &&
      hasFolderAccess(req, currentFolder) &&
      hasFileAccess(req, currentFolder, entry.fileName) &&
      !restoreProviderOrphans.isSuppressed(entry.folderId, cloudFileName)
    );
  };
  if (!canRedeemOpenFileToken()) {
    if (res.headersSent) {
      openFileTokens.delete(openToken);
      return;
    }
    if (!entry.managerReviewUsername) openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }
  const browserSessionCookie = parseCookies(req.headers.cookie).get("rootark_open_file") || "";
  let newBrowserSessionCookie = null;
  let initialRedemptionReserved = false;
  if (entry.browserSessionHash) {
    const receivedHash = browserSessionCookie
      ? crypto.createHash("sha256").update(browserSessionCookie).digest()
      : Buffer.alloc(0);
    const expectedHash = Buffer.from(entry.browserSessionHash, "hex");
    if (receivedHash.length !== expectedHash.length || !crypto.timingSafeEqual(receivedHash, expectedHash)) {
      return res.status(404).send("Arquivo nao encontrado");
    }
  } else if (req.method !== "HEAD") {
    if (entry.redemptionInProgress) return res.status(404).send("Arquivo nao encontrado");
    entry.redemptionInProgress = true;
    initialRedemptionReserved = true;
    newBrowserSessionCookie = crypto.randomBytes(32).toString("base64url");
  }
  try {
    await ensureCloudFileCached(entry.folderId, cloudFileName, filePath, "uploads", () => !isFileInTrash(entry.folderId, entry.fileName), entry.fileName);
  } catch (error) {
    if (initialRedemptionReserved) entry.redemptionInProgress = false;
    throw error;
  }
  if (req.aborted || res.destroyed || res.writableEnded) {
    if (initialRedemptionReserved) entry.redemptionInProgress = false;
    return;
  }
  if (!canRedeemOpenFileToken()) {
    if (res.headersSent) {
      openFileTokens.delete(openToken);
      return;
    }
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }
  if (!isFolderAvailable(entry.folderId) || isFileExpired(entry.folderId, entry.fileName)) {
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }
  if (isFileInTrash(entry.folderId, entry.fileName)) {
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }
  if (!isExistingFile(filePath)) {
    openFileTokens.delete(openToken);
    return res.status(404).send("Arquivo nao encontrado");
  }

  if (newBrowserSessionCookie) {
    entry.browserSessionHash = crypto.createHash("sha256").update(newBrowserSessionCookie).digest("hex");
    entry.redemptionInProgress = false;
    res.cookie("rootark_open_file", newBrowserSessionCookie, {
      ...SESSION_COOKIE_OPTIONS,
      httpOnly: true,
      sameSite: "strict",
      maxAge: Math.max(0, entry.expiresAt - Date.now()),
      path: "/open-file/" + openToken,
    });
  }

  const dispositionType = req.query.download === "1" ? "attachment" : "inline";
  sendOptimizedFile(req, res, filePath, entry.downloadName || name, dispositionType, {
    cacheControl: "private, max-age=3600",
  });
});

app.get("/encrypted/:filename/metadata", authenticate, requirePermission("listFiles"), (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  const metadata = getEncryptedFileMetadata(folder.id, name);
  if (!hasFileAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }
  if (!metadata) return res.json({ isEncrypted: false });

  if (!canAccessEncryptedFile(req, metadata)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  res.json(getPublicEncryptionMetadata(metadata));
});

app.post("/encrypted-download/:filename", encryptedDownloadRateLimit, authenticate, requirePermission("listFiles"), createJsonBodyParser(), async (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  let metadata = getEncryptedFileMetadata(folder.id, name);
  if (!metadata) return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  if (isFileInTrash(folder.id, name)) {
    return res.status(410).json({ error: "Arquivo esta na lixeira" });
  }

  if (!hasFileAccess(req, folder, name) || !canAccessEncryptedFile(req, metadata)) {
    auditLog("file.access.denied", getAuditActor(req), { type: "file", id: name }, "decrypt", "failure", {
      folderId: folder.id,
      reason: "encrypted_access_denied",
    });
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  if (metadata.accessControl?.expiresAt && new Date(metadata.accessControl.expiresAt).getTime() <= Date.now()) {
    return res.status(410).json({ error: "Arquivo criptografado expirado" });
  }

  if (metadata.accessControl?.requiresPassword && !req.body?.password) {
    return res.status(422).json({ error: "Senha obrigatoria para este arquivo" });
  }

  const filePath = path.join(folder.uploadDir, name);
  await ensureCloudFileCached(folder.id, name, filePath, "uploads", () => !isFileInTrash(folder.id, name));
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolder = getFolderById(folder.id);
  const currentMetadata = getEncryptedFileMetadata(folder.id, name);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name) || !currentMetadata || !canAccessEncryptedFile(req, currentMetadata)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }
  if (currentMetadata.accessControl?.expiresAt && new Date(currentMetadata.accessControl.expiresAt).getTime() <= Date.now()) {
    return res.status(410).json({ error: "Arquivo criptografado expirado" });
  }
  if (currentMetadata.accessControl?.requiresPassword && !req.body?.password) {
    return res.status(422).json({ error: "Senha obrigatoria para este arquivo" });
  }
  metadata = currentMetadata;
  if (!isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (isFileInTrash(folder.id, name)) return res.status(410).json({ error: "Arquivo esta na lixeira" });
  if (!isExistingFile(filePath)) return res.status(404).json({ error: "Arquivo nao encontrado" });

  try {
    const decrypted = await decryptEncryptedFileBuffer(fs.readFileSync(filePath), metadata, req, req.body?.password || "");
    const rejectPlaintext = (status, error) => {
      decrypted.fill(0);
      return res.status(status).json({ error });
    };
    if (!refreshAuthenticatedUser(req, res)) {
      decrypted.fill(0);
      return;
    }
    const currentFolder = getFolderById(folder.id);
    const currentMetadata = getEncryptedFileMetadata(folder.id, name);
    if (!currentFolder || !isFolderAvailable(folder.id) || !hasFolderAccess(req, currentFolder)) {
      return rejectPlaintext(404, "Pasta nao encontrada");
    }
    if (!currentMetadata) return rejectPlaintext(404, "Arquivo criptografado nao encontrado");
    if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name) || !canAccessEncryptedFile(req, currentMetadata)) {
      auditLog("file.access.denied", getAuditActor(req), { type: "file", id: name }, "decrypt", "failure", {
        folderId: folder.id,
        reason: "encrypted_access_denied_after_decryption",
      });
      return rejectPlaintext(403, "Acesso negado a este arquivo");
    }
    if (currentMetadata.accessControl?.expiresAt && new Date(currentMetadata.accessControl.expiresAt).getTime() <= Date.now()) {
      return rejectPlaintext(410, "Arquivo criptografado expirado");
    }
    if (currentMetadata.accessControl?.requiresPassword && !req.body?.password) {
      return rejectPlaintext(422, "Senha obrigatoria para este arquivo");
    }
    if (isFileExpired(folder.id, name)) return rejectPlaintext(410, "Arquivo expirado");
    if (isFileInTrash(folder.id, name)) return rejectPlaintext(410, "Arquivo esta na lixeira");
    if (!isExistingFile(filePath)) return rejectPlaintext(404, "Arquivo nao encontrado");
    metadata = currentMetadata;
    logAnalyticsEvent("download", {
      filename: name,
      downloadedBy: req.user.username,
      folderId: currentFolder.id,
      folderName: currentFolder.name,
    });
    auditLog("file.decrypt", getAuditActor(req), { type: "file", id: name }, "decrypted", "success", {
      folderId: folder.id,
      encryptionLevel: metadata.encryptionLevel,
    });
    res.setHeader("Content-Type", metadata.metadata?.mimeType || getMimeType(metadata.originalFilename));
    res.setHeader("Content-Disposition", getFileContentDisposition(metadata.originalFilename || name, "attachment"));
    res.setHeader("Cache-Control", "no-store");
    res.send(decrypted);
  } catch (error) {
    auditLog("file.decrypt.failed", getAuditActor(req), { type: "file", id: name }, "decrypt", "failure", {
      folderId: folder.id,
      reason: "bad_key_or_corrupt_file",
    });
    res.status(422).json({ error: "Falha na descriptografia: senha incorreta ou arquivo corrompido" });
  }
});

app.post("/encrypted/:filename/grant-access", authenticate, (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getAccessibleFolderOrRespond(req, res, req.body.folderId || req.query.folderId);
  if (!folder) return;
  return runCloudFileLifecycleMutation(folder.id, name, async () => {
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolderRecord = getFolderById(folder.id);
  const currentFolder = currentFolderRecord && { ...currentFolderRecord, ...ensureFolderDirectories(currentFolderRecord.id) };
  if (!currentFolder || !isFolderAvailable(currentFolder.id) || !hasFolderAccess(req, currentFolder)) {
    return res.status(404).json({ error: "Pasta nao encontrada" });
  }
  const username = String(req.body.username || "").trim();
  const listedFile = await getListedFileDetails(currentFolder, name);
  if (!listedFile || isFileExpired(currentFolder.id, name)) {
    return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const firstFolderRecord = getFolderById(folder.id);
  const firstFolder = firstFolderRecord && { ...firstFolderRecord, ...ensureFolderDirectories(firstFolderRecord.id) };
  if (!firstFolder || !isFolderAvailable(firstFolder.id) || !hasFolderAccess(req, firstFolder)) {
    return res.status(404).json({ error: "Pasta nao encontrada" });
  }
  const metadata = getEncryptedFileMetadata(firstFolder.id, name);
  if (!metadata) return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  if (!administersAccess(req, metadata.accessControl?.owner)) {
    return res.status(403).json({ error: "Apenas o dono ou admin pode conceder acesso" });
  }
  if (!loadUsers().some((user) => user.username === username)) {
    return res.status(404).json({ error: "Usuario nao encontrado" });
  }
  if (!await getListedFileDetails(currentFolder, name) || isFileExpired(currentFolder.id, name)) {
    return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const finalFolderRecord = getFolderById(folder.id);
  const finalFolder = finalFolderRecord && { ...finalFolderRecord, ...ensureFolderDirectories(finalFolderRecord.id) };
  if (!finalFolder || !isFolderAvailable(finalFolder.id) || !hasFolderAccess(req, finalFolder) || isFileExpired(finalFolder.id, name)) {
    return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  }
  const finalMetadata = getEncryptedFileMetadata(finalFolder.id, name);
  if (!finalMetadata) return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  if (!administersAccess(req, finalMetadata.accessControl?.owner)) {
    return res.status(403).json({ error: "Apenas o dono ou admin pode conceder acesso" });
  }
  const users = loadUsers();
  if (!users.some((user) => user.username === username)) {
    return res.status(404).json({ error: "Usuario nao encontrado" });
  }
  const recipientError = getShareRecipientError([username], users, req.user.username);
  if (recipientError) return res.status(400).json({ error: recipientError });
  const entries = loadEncryptedFiles();
  const key = getEncryptedFileKey(finalFolder.id, name);
  if (!entries[key]?.accessControl) return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  const authorizedUsers = new Set(entries[key].accessControl.authorizedUsers || []);
  authorizedUsers.add(username);
  entries[key].accessControl.authorizedUsers = [...authorizedUsers];
  saveEncryptedFiles(entries);
  auditLog("file.encryption.access.grant", getAuditActor(req), { type: "file", id: name }, "granted", "success", {
    folderId: folder.id,
    username,
  });
  res.json({ message: `Acesso concedido para ${username}` });
  }, res);
});

app.delete("/encrypted/:filename/revoke-access", authenticate, (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getAccessibleFolderOrRespond(req, res, req.body.folderId || req.query.folderId);
  if (!folder) return;
  const username = String(req.body.username || "").trim();
  const metadata = getEncryptedFileMetadata(folder.id, name);
  if (!metadata) return res.status(404).json({ error: "Arquivo criptografado nao encontrado" });
  if (!administersAccess(req, metadata.accessControl?.owner)) {
    return res.status(403).json({ error: "Apenas o dono ou admin pode revogar acesso" });
  }
  const entries = loadEncryptedFiles();
  const key = getEncryptedFileKey(folder.id, name);
  entries[key].accessControl.authorizedUsers = (entries[key].accessControl.authorizedUsers || [])
    .filter((item) => item !== username || item === entries[key].accessControl.owner);
  saveEncryptedFiles(entries);
  auditLog("file.encryption.access.revoke", getAuditActor(req), { type: "file", id: name }, "revoked", "success", {
    folderId: folder.id,
    username,
  });
  res.json({ message: `Acesso revogado para ${username}` });
});

async function registerPendingUpload(req, options) {
  const folderId = req.uploadFolder?.id || ROOT_FOLDER_ID;
  const fileName = path.basename(options.fileName || "");
  const originalName = path.basename(options.originalName || fileName);
  const uploadedAt = new Date().toISOString();
  const versionComment = typeof options.versionComment === "string" ? options.versionComment.slice(0, 500) : "";
  const compressedUpload = Boolean(options.compressedUpload);
  const size = Number(options.size) || 0;
  const encryptionMetadata = options.encryptionMetadata || null;

  const pendingUploads = loadPendingUploads();
  const pendingKey = getPendingKey(folderId, fileName);
  const previousPending = pendingUploads[pendingKey];
  const encryptedKey = encryptionMetadata ? getEncryptedFileKey(folderId, fileName) : null;
  const previousEncryptedValue = encryptionMetadata ? loadEncryptedFiles()[encryptedKey] : undefined;
  const cloudEnabled = isCloudStorageEnabled();
  const previousCloudIntent = cloudEnabled ? cloudTempMutationQueue.getRecord(folderId, fileName) : null;
  const wasSuppressed = restoreProviderOrphans.isSuppressed(folderId, fileName, "temp");
  try {
    pendingUploads[pendingKey] = {
      uploadedBy: req.user.username,
      uploadedAt,
      approvalId: crypto.randomUUID(),
      originalName: originalName !== fileName ? originalName : undefined,
      versionComment,
      compressedUpload,
      folderId,
    };
    savePendingUploads(pendingUploads);
    if (encryptionMetadata) saveEncryptedMetadata(folderId, fileName, encryptionMetadata);
    if (cloudEnabled) cloudTempMutationQueue.setDesired(folderId, fileName, "present");
    await restoreProviderOrphans.clear(folderId, fileName, "temp", cloudStorage);
  } catch (error) {
    try {
      const rollbackPending = loadPendingUploads();
      if (previousPending === undefined) delete rollbackPending[pendingKey];
      else rollbackPending[pendingKey] = previousPending;
      savePendingUploads(rollbackPending);
    } catch (rollbackError) {
      console.error("[upload] pending rollback failed:", sanitizeLogValue(rollbackError.message));
    }
    if (encryptionMetadata) {
      try {
        const rollbackEncrypted = loadEncryptedFiles();
        if (previousEncryptedValue === undefined) delete rollbackEncrypted[encryptedKey];
        else rollbackEncrypted[encryptedKey] = previousEncryptedValue;
        saveEncryptedFiles(rollbackEncrypted);
      } catch (rollbackError) {
        console.error("[upload] encryption rollback failed:", sanitizeLogValue(rollbackError.message));
      }
    }
    if (cloudEnabled) {
      try { cloudTempMutationQueue.restoreRecord(folderId, fileName, previousCloudIntent); }
      catch (rollbackError) { console.error("[upload] cloud queue rollback failed:", sanitizeLogValue(rollbackError.message)); }
    }
    if (wasSuppressed) {
      try { await restoreProviderOrphans.suppress(folderId, fileName, "temp"); }
      catch (rollbackError) { console.error("[upload] restore visibility rollback failed:", sanitizeLogValue(rollbackError.message)); }
    }
    throw error;
  }
  logAnalyticsEvent("upload", {
    filename: fileName,
    uploadedBy: req.user.username,
    uploadedAt,
    size,
    folderId,
    folderName: req.uploadFolder?.name,
  });
  auditLog("file.upload", getAuditActor(req), {
    type: "file",
    id: fileName,
    metadata: { size, mimeType: options.mimeType || "" },
  }, "created", "success", {
    destination: "temp",
    requiresApproval: true,
    folderId,
    folderName: req.uploadFolder?.name,
    chunkedUpload: Boolean(options.chunkedUpload),
    encrypted: Boolean(encryptionMetadata),
    encryptionLevel: encryptionMetadata?.encryptionLevel || "none",
  });
  addActionHistory("upload_pending", fileName, req.user.username, {
    status: "pending",
    originalName: originalName !== fileName ? originalName : null,
    versionComment,
    compressedUpload,
    chunkedUpload: Boolean(options.chunkedUpload),
    folderId,
    folderName: req.uploadFolder?.name,
  });

  return {
    message: "Upload enviado para aprovacao",
    fileName,
    originalName,
    folderId,
    renamed: originalName !== fileName,
    compressedUpload,
    chunkedUpload: Boolean(options.chunkedUpload),
    encrypted: Boolean(encryptionMetadata),
    encryptionLevel: encryptionMetadata?.encryptionLevel || "none",
  };
}

function getChunkSessionDir(folderId, uploadId) {
  const safeFolderId = String(folderId || ROOT_FOLDER_ID);
  const safeUploadId = String(uploadId || "");
  if (!/^[a-zA-Z0-9_-]{1,80}$/.test(safeFolderId) || !/^[a-zA-Z0-9_-]{1,80}$/.test(safeUploadId)) return null;

  const sessionDir = path.join(CHUNK_UPLOAD_DIR, safeFolderId, safeUploadId);
  if (!isSafeChildPath(CHUNK_UPLOAD_DIR, sessionDir)) return null;
  try {
    assertSafeChunkSessionDirectory(sessionDir, { allowMissing: true });
  } catch {
    return null;
  }
  return sessionDir;
}

function sameChunkStoragePath(left, right) {
  const resolvedLeft = path.resolve(left);
  const resolvedRight = path.resolve(right);
  return process.platform === "win32"
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight;
}

function assertChunkStorageDirectory(directory, expectedPath) {
  const stats = fs.lstatSync(directory);
  if (stats.isSymbolicLink() || !stats.isDirectory()) throw new Error("Unsafe chunk-upload storage directory");
  const actualPath = fs.realpathSync.native(directory);
  if (!sameChunkStoragePath(actualPath, expectedPath)) throw new Error("Chunk-upload storage path is aliased");
}

function ensureSafeChunkStorageDirectory(directory, expectedPath) {
  if (process.platform !== "win32") assertSafeChunkUploadAncestors(directory);
  try {
    fs.lstatSync(directory);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    if (process.platform === "win32") fs.mkdirSync(directory);
    else fs.mkdirSync(directory, { mode: 0o700 });
  }
  assertChunkStorageDirectory(directory, expectedPath);
  if (process.platform !== "win32") fs.chmodSync(directory, 0o700);
  if (process.platform !== "win32") assertSafeChunkUploadAncestors(directory);
}

function ensureSafeChunkUploadStorage() {
  const runtimeRoot = fs.realpathSync.native(process.cwd());
  if (process.platform !== "win32") assertSafeChunkUploadAncestors(runtimeRoot);
  const expectedTempPath = path.join(runtimeRoot, "temp");
  const expectedChunkPath = path.join(expectedTempPath, ".chunks");
  ensureSafeChunkStorageDirectory(path.resolve("./temp"), expectedTempPath);
  if (process.platform === "win32") return;
  ensureSafeChunkStorageDirectory(CHUNK_UPLOAD_DIR, expectedChunkPath);
  ensureSafeChunkStorageDirectory(CHUNK_UPLOAD_INCOMING_DIR, path.join(expectedChunkPath, "incoming"));
}

function assertSafeChunkStorageRoot() {
  const runtimeRoot = fs.realpathSync.native(process.cwd());
  const tempPath = path.resolve("./temp");
  const expectedTempPath = path.join(runtimeRoot, "temp");
  assertChunkStorageDirectory(tempPath, expectedTempPath);
  const expectedChunkPath = path.join(expectedTempPath, ".chunks");
  assertChunkStorageDirectory(CHUNK_UPLOAD_DIR, expectedChunkPath);
  let incomingExists = true;
  try { fs.lstatSync(CHUNK_UPLOAD_INCOMING_DIR); }
  catch (error) {
    if (error.code !== "ENOENT" || chunkUploadQuota) throw error;
    incomingExists = false;
  }
  if (incomingExists) assertChunkStorageDirectory(CHUNK_UPLOAD_INCOMING_DIR, path.join(expectedChunkPath, "incoming"));
  if (process.platform !== "win32") assertSafeChunkUploadAncestors(CHUNK_UPLOAD_INCOMING_DIR);
}

function initializeChunkUploadQuota() {
  chunkUploadQuota = null;
  chunkUploadQuotaUnavailableReason = CHUNK_UPLOAD_QUOTA_CONFIG.enabled ? "ledger_unavailable" : CHUNK_UPLOAD_QUOTA_CONFIG.reason;
  if (!CHUNK_UPLOAD_QUOTA_CONFIG.enabled) return;
  try {
    if (process.platform !== "win32") assertSafeChunkStorageRoot();
    chunkUploadQuota = createChunkUploadQuota({
      rootDir: CHUNK_UPLOAD_DIR,
      perAccountBytes: CHUNK_UPLOAD_QUOTA_CONFIG.perAccountBytes,
      systemBytes: CHUNK_UPLOAD_QUOTA_CONFIG.systemBytes,
      perAccountEntries: CHUNK_UPLOAD_QUOTA_CONFIG.perAccountEntries,
      systemEntries: CHUNK_UPLOAD_QUOTA_CONFIG.systemEntries,
    });
    if (process.platform === "win32") {
      ensureSafeChunkStorageDirectory(CHUNK_UPLOAD_INCOMING_DIR, path.join(CHUNK_UPLOAD_DIR, "incoming"));
      assertSafeChunkStorageRoot();
    }
    const ledgerWasReady = chunkUploadQuota.isReady();
    const legacyState = readLegacyChunkQuotaOperations({ includeOperations: !ledgerWasReady });
    const initialization = chunkUploadQuota.initialize(legacyState.operations, legacyState.sessions);
    if (initialization.entryCapacityExceeded) {
      console.error("[chunk-upload] existing entries exceed configured limits; new reservations remain blocked until cleanup reduces usage");
    }
    const knownSessions = new Set(chunkUploadQuota.sessions().map((session) => session.sessionKey));
    chunkUploadQuota.registerSessions(legacyState.sessions.filter((session) => !knownSessions.has(session.sessionKey)));
    if (!chunkUploadQuota.isReady()) throw new Error("Chunk quota ledger readiness was not committed");
    recoverDeadChunkQuotaOperations();
    assertChunkQuotaFilesystemTracked();
    chunkUploadQuotaUnavailableReason = null;
  } catch (error) {
    chunkUploadQuota?.close();
    chunkUploadQuota = null;
    console.error("[chunk-upload] quota initialization unavailable:", error.code || error.name || "operation_failed");
  }
}

function readLegacyChunkQuotaOperations({ includeOperations = true, applyDeferredMutations = true } = {}) {
  const rows = [];
  const sessions = new Map();
  const rootEntries = fs.readdirSync(CHUNK_UPLOAD_DIR, { withFileTypes: true }).sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
  const knownFiles = new Set(["incoming", ".quota.sqlite", ".quota.sqlite-journal", ".quota.sqlite-wal", ".quota.sqlite-shm"]);
  const directoriesToSecure = new Map();
  const filesToSecure = new Map();
  const expiredPartsToRemove = new Map();
  const rememberDirectory = (directory) => {
    assertSafeChunkSessionDirectory(directory, { repairPermissions: false });
    const stats = fs.lstatSync(directory, { bigint: true });
    if (stats.isSymbolicLink() || !stats.isDirectory()) throw new Error("Unsafe legacy chunk session directory");
    const resolved = path.resolve(directory);
    const existing = directoriesToSecure.get(resolved);
    if (existing && (existing.dev !== stats.dev || existing.ino !== stats.ino)) throw new Error("Legacy chunk session directory changed during validation");
    directoriesToSecure.set(resolved, { path: directory, dev: stats.dev, ino: stats.ino });
  };
  const rememberFile = (filePath, expectedLinks = 1n, expectedIdentity = null) => {
    const stats = fs.lstatSync(filePath, { bigint: true });
    if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== expectedLinks || expectedLinks !== 1n) {
      throw new Error("Unsafe legacy chunk session file");
    }
    if (expectedIdentity && (stats.dev !== expectedIdentity.dev || stats.ino !== expectedIdentity.ino)) {
      throw new Error("Legacy chunk session file changed during validation");
    }
    const resolved = path.resolve(filePath);
    const existing = filesToSecure.get(resolved);
    if (existing && (existing.dev !== stats.dev || existing.ino !== stats.ino)) throw new Error("Legacy chunk session file changed during validation");
    const identity = { path: filePath, dev: stats.dev, ino: stats.ino, size: stats.size };
    filesToSecure.set(resolved, identity);
    return identity;
  };
  const readyLedgerSessionEntriesAreSafe = (entries, sessionPath, sessionKey, totalChunks, metadata) => {
    const operations = chunkUploadQuota?.operationsForSession(sessionKey) || [];
    const normalizeRelativePath = (relativePath) => {
      const normalized = relativePath.split(/[\\/]/).join("/");
      return process.platform === "win32" ? normalized.toLowerCase() : normalized;
    };
    for (const entry of entries) {
      if (entry.isSymbolicLink()) return false;
      if (entry.name === "metadata.json") {
        if (!entry.isFile()) return false;
        continue;
      }
      if (!entry.isFile()) return false;
      const filePath = path.join(sessionPath, entry.name);
      const relativePath = path.relative(CHUNK_UPLOAD_DIR, filePath);
      const matches = operations.filter((operation) => normalizeRelativePath(operation.relativePath) === normalizeRelativePath(relativePath));
      const committed = matches.filter((operation) => operation.state === "part_committed");
      const promoting = matches.filter((operation) => operation.state === "promoting");
      let interruptedRollback = false;
      if (matches.length === 2 && committed.length === 1 && promoting.length === 1 &&
          committed[0].sessionKey === promoting[0].sessionKey && committed[0].accountKey === promoting[0].accountKey) {
        const fileStats = fs.lstatSync(filePath);
        interruptedRollback = fileStats.isFile() && !fileStats.isSymbolicLink() && fileStats.nlink === 1 && fileStats.size === committed[0].chargeBytes;
      }
      let operation = matches.length === 1 ? matches[0] : interruptedRollback ? committed[0] : null;
      let pendingHandoffScratch = false;
      if (!operation && matches.length === 0 && entry.name === "assembled.upload") {
        const pendingHandoffs = operations.filter((candidate) => candidate.state === "handoff_pending");
        if (pendingHandoffs.length !== 1) return false;
        operation = pendingHandoffs[0];
        pendingHandoffScratch = true;
      }
      if (!operation || (matches.length > 1 && !interruptedRollback)) return false;
      const partMatch = /^(0|[1-9]\d{0,3})\.part$/.exec(entry.name);
      const backupMatch = /^\.replacement-[a-zA-Z0-9_-]{1,120}\.part$/.test(entry.name);
      const allowed =
        (operation.state === "part_committed" && partMatch && Number(partMatch[1]) < Math.min(totalChunks, MAX_UPLOAD_CHUNKS)) ||
        (operation.state === "promoting" && ((partMatch && Number(partMatch[1]) < Math.min(totalChunks, MAX_UPLOAD_CHUNKS)) || backupMatch)) ||
        (["reserved", "assembling", "assembled", "encrypting"].includes(operation.state) && entry.name === "assembled.upload") ||
        (pendingHandoffScratch && operation.state === "handoff_pending");
      if (!allowed) return false;
      if (pendingHandoffScratch) {
        const segments = operation.relativePath.split(/[\\/]/);
        if (segments.length !== 3 || segments[0] !== "handoff" || segments[1] !== sessionKey.split("/")[0]) return false;
        const encodedNameAndSize = segments[2];
        const sizeSeparator = encodedNameAndSize.lastIndexOf("#");
        const encodedName = sizeSeparator > 0 ? encodedNameAndSize.slice(0, sizeSeparator) : "";
        const parsedHandoff = parseChunkHandoffDestination(encodedNameAndSize);
        const sizeText = parsedHandoff?.expectedSize;
        if (!encodedName || !/^(0|[1-9]\d*)$/.test(sizeText)) return false;
        if (parsedHandoff?.ownerProof !== null && !matchesChunkHandoffOwnerProof(parsedHandoff.ownerProof, metadata?.uploadedBy)) return false;
        const expectedSize = Number(sizeText);
        if (!Number.isSafeInteger(expectedSize) || expectedSize !== operation.chargeBytes) return false;
        let fileName;
        try { fileName = decodeURIComponent(encodedName); }
        catch { return false; }
        if (!fileName || path.basename(fileName) !== fileName || /[\\/]/.test(fileName) || encodeURIComponent(fileName) !== encodedName) return false;

        const stagedStats = fs.lstatSync(filePath, { bigint: true });
        if (stagedStats.isSymbolicLink() || !stagedStats.isFile() || stagedStats.size !== BigInt(expectedSize) || (stagedStats.nlink !== 1n && stagedStats.nlink !== 2n)) return false;
        if (stagedStats.nlink === 2n) {
          const tempRoot = path.resolve("./temp");
          const destinationPath = path.resolve(getFolderStoragePath("./temp", segments[1]), fileName);
          if (!isSafeChildPath(tempRoot, destinationPath)) return false;
          let destinationStats;
          try { destinationStats = fs.lstatSync(destinationPath, { bigint: true }); }
          catch (error) { if (error.code === "ENOENT") return false; throw error; }
          if (destinationStats.isSymbolicLink() || !destinationStats.isFile() || destinationStats.nlink !== 2n ||
              destinationStats.dev !== stagedStats.dev || destinationStats.ino !== stagedStats.ino || destinationStats.size !== BigInt(expectedSize)) return false;
        }
        continue;
      }
      const identity = rememberFile(filePath);
      if ((operation.state === "part_committed" || (operation.state === "promoting" && backupMatch)) && identity.size !== BigInt(operation.chargeBytes)) {
        return false;
      }
      if (["reserved", "assembling", "assembled", "encrypting", "handoff_pending"].includes(operation.state) && identity.size > BigInt(operation.chargeBytes)) {
        return false;
      }
    }
    return true;
  };
  for (const entry of rootEntries) {
    if (knownFiles.has(entry.name)) {
      if (entry.name !== "incoming") {
        const ledgerPath = path.join(CHUNK_UPLOAD_DIR, entry.name);
        const stats = fs.lstatSync(ledgerPath, { bigint: true });
        if (entry.isSymbolicLink() || !entry.isFile() || stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1n) {
          throw new Error("Unsafe chunk quota ledger file");
        }
      }
      continue;
    }
    if (entry.isSymbolicLink() || !entry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(entry.name)) throw new Error("Untracked chunk staging entry");
    const folderPath = path.join(CHUNK_UPLOAD_DIR, entry.name);
    rememberDirectory(folderPath);
    const sessionEntries = fs.readdirSync(folderPath, { withFileTypes: true }).sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
    for (const sessionEntry of sessionEntries) {
      if (sessionEntry.isSymbolicLink() || !sessionEntry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(sessionEntry.name)) throw new Error("Untracked chunk session entry");
      const sessionPath = path.join(folderPath, sessionEntry.name);
      rememberDirectory(sessionPath);
      const entries = fs.readdirSync(sessionPath, { withFileTypes: true });
      const sessionKey = `${entry.name}/${sessionEntry.name}`;
      if (!entries.length) {
        const existingOperation = chunkUploadQuota?.operationsForSession(sessionKey)[0];
        sessions.set(sessionKey, {
          accountKey: existingOperation?.accountKey || CHUNK_UPLOAD_UNATTRIBUTED_ACCOUNT_KEY,
          accountKeyIsQuotaKey: Boolean(existingOperation),
          allowLegacySession: false,
        });
        continue;
      }
      const metadataPath = path.join(sessionPath, "metadata.json");
      const metadataFile = readChunkMetadataFile(metadataPath);
      if (!metadataFile || metadataFile.links !== 1n) throw new Error("Unsafe chunk session metadata");
      rememberFile(metadataPath, metadataFile.links, metadataFile);
      const metadata = JSON.parse(metadataFile.contents);
      if (isChunkSessionExpiredMarker(metadata)) {
        const existingOperation = chunkUploadQuota?.operationsForSession(sessionKey)[0];
        sessions.set(sessionKey, {
          accountKey: existingOperation?.accountKey || CHUNK_UPLOAD_UNATTRIBUTED_ACCOUNT_KEY,
          accountKeyIsQuotaKey: Boolean(existingOperation),
          allowLegacySession: false,
        });
        if (!chunkSessionEntriesAreSafe(entries)) throw new Error("Unsafe expired chunk tombstone contents");
        for (const part of entries) {
          if (part.name === "metadata.json") continue;
          const partPath = path.join(sessionPath, part.name);
          const stats = rememberFile(partPath);
          if (!Number.isSafeInteger(Number(stats.size))) throw new Error("Unsafe expired chunk tombstone part size");
          expiredPartsToRemove.set(path.resolve(partPath), { path: partPath, dev: stats.dev, ino: stats.ino });
        }
        continue;
      }
      const valid = isValidChunkSessionMetadata(metadata, sessionEntry.name, entry.name) || isValidLegacyChunkSessionMetadata(metadata, sessionEntry.name, entry.name);
      const safeEntries = includeOperations
        ? chunkSessionEntriesAreSafe(entries, metadata.totalChunks)
        : readyLedgerSessionEntriesAreSafe(entries, sessionPath, sessionKey, metadata.totalChunks, metadata);
      if (!valid || !safeEntries) throw new Error("Unattributable legacy chunk session");
      if (!metadata.uploadedBy || typeof metadata.uploadedBy !== "string") throw new Error("Unattributable legacy chunk owner");
      sessions.set(sessionKey, { accountKey: metadata.uploadedBy, allowLegacySession: true, allowLegacySessionCreation: true });
      if (!includeOperations) continue;
      for (const part of entries) {
        if (part.name === "metadata.json") continue;
        const partPath = path.join(sessionPath, part.name);
        const stats = fs.lstatSync(partPath, { bigint: true });
        if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1n || !Number.isSafeInteger(Number(stats.size)) || stats.size < 0n) throw new Error("Unsafe legacy chunk part");
        const identity = rememberFile(partPath, 1n, stats);
        if (identity.size !== stats.size) throw new Error("Legacy chunk part changed during validation");
        const relativePath = path.relative(CHUNK_UPLOAD_DIR, partPath);
        const operationId = crypto.createHash("sha256").update(`legacy:${relativePath}`).digest("hex");
        if (includeOperations) {
          rows.push({
            operationId,
            accountKey: metadata.uploadedBy,
            sessionKey: `${entry.name}/${sessionEntry.name}`,
            relativePath,
            state: "part_committed",
            chargeBytes: Number(stats.size),
          });
        }
      }
    }
  }
  if (includeOperations) {
    let incomingEntries;
    try {
      incomingEntries = fs.readdirSync(CHUNK_UPLOAD_INCOMING_DIR, { withFileTypes: true });
    } catch (error) {
      if (error.code !== "ENOENT" || chunkUploadQuota) throw error;
      incomingEntries = [];
    }
    if (incomingEntries.length) throw new Error("Untracked legacy incoming chunk files");
  }

  // Revalidate every deferred mutation target before changing any existing
  // session. An invalid later session must leave earlier sessions untouched.
  if (includeOperations) {
    for (const directory of directoriesToSecure.values()) {
      assertSafeChunkSessionDirectory(directory.path, { repairPermissions: false });
      const stats = fs.lstatSync(directory.path, { bigint: true });
      if (stats.isSymbolicLink() || !stats.isDirectory() || stats.dev !== directory.dev || stats.ino !== directory.ino) {
        throw new Error("Legacy chunk session directory changed before finalization");
      }
    }
    for (const file of filesToSecure.values()) {
      const stats = fs.lstatSync(file.path, { bigint: true });
      if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1n || stats.dev !== file.dev || stats.ino !== file.ino) {
        throw new Error("Legacy chunk session file changed before finalization");
      }
    }
    for (const part of expiredPartsToRemove.values()) {
      const stats = fs.lstatSync(part.path, { bigint: true });
      if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1n || stats.dev !== part.dev || stats.ino !== part.ino) {
        throw new Error("Expired legacy chunk part changed before cleanup");
      }
    }

    if (applyDeferredMutations) {
      for (const directory of directoriesToSecure.values()) assertSafeChunkSessionDirectory(directory.path);
      if (process.platform !== "win32") {
        for (const file of filesToSecure.values()) {
          const descriptor = fs.openSync(file.path, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
          try {
            const stats = fs.fstatSync(descriptor, { bigint: true });
            if (!stats.isFile() || stats.nlink !== 1n || stats.dev !== file.dev || stats.ino !== file.ino) {
              throw new Error("Legacy chunk session file changed before permission repair");
            }
            fs.fchmodSync(descriptor, 0o600);
          } finally {
            fs.closeSync(descriptor);
          }
        }
      }
      // Expired tombstones are durable cleanup intent. Delete their validated
      // numbered parts only after the complete legacy tree has passed validation.
      for (const part of expiredPartsToRemove.values()) {
        const stats = fs.lstatSync(part.path, { bigint: true });
        if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1n || stats.dev !== part.dev || stats.ino !== part.ino) {
          throw new Error("Expired legacy chunk part changed before cleanup");
        }
        fs.unlinkSync(part.path);
      }
    }
  }
  return { operations: rows, sessions: [...sessions].map(([sessionKey, owner]) => ({ sessionKey, ...owner })) };
}

function getChunkQuotaOperationFile(operation, { repairPermissions = true } = {}) {
  const relative = operation.relativePath.split(/[\\/]/);
  if (!relative.length || relative.some((part) => !part || part === "." || part === "..")) throw new Error("Unsafe chunk quota operation path");
  const absolute = path.resolve(CHUNK_UPLOAD_DIR, ...relative);
  if (!isSafeChildPath(CHUNK_UPLOAD_DIR, absolute)) throw new Error("Chunk quota operation escaped its root");
  if (relative[0] === "incoming") {
    if (relative.length !== 2 || relative[1] !== operation.operationId) throw new Error("Invalid incoming quota operation path");
  } else {
    if (relative.length !== 3 || !/^[a-zA-Z0-9_-]{1,80}$/.test(relative[0]) || !/^[a-zA-Z0-9_-]{1,80}$/.test(relative[1])) throw new Error("Invalid session quota operation path");
    assertSafeChunkSessionDirectory(path.dirname(absolute), { allowMissing: true, repairPermissions });
  }
  return absolute;
}

function validateChunkQuotaOperationsBeforeRecovery(operations) {
  const seenPaths = new Map();
  const sessionAccounts = new Map();
  const operationsById = new Map(operations.map((operation) => [operation?.operationId, operation]));
  const replacementBackups = [];
  const sessionOperations = new Map();
  for (const operation of operations) {
    if (!operation || !/^[a-zA-Z0-9_-]{1,120}$/.test(operation.operationId || "") ||
        !isValidQuotaAccountKey(operation.accountKey) ||
        !Number.isSafeInteger(operation.chargeBytes) || operation.chargeBytes < 0 ||
        typeof operation.ownerInstanceId !== "string" || !operation.ownerInstanceId ||
        !Number.isSafeInteger(operation.ownerPid) || operation.ownerPid <= 0) {
      throw new Error("Invalid chunk quota operation identity");
    }

    const segments = operation.relativePath.split(/[\\/]/);
    if (segments.some((segment) => !segment || segment === "." || segment === "..")) throw new Error("Invalid chunk quota operation path");
    const sessionParts = typeof operation.sessionKey === "string" ? operation.sessionKey.split("/") : null;
    const hasValidSession = sessionParts?.length === 2 && sessionParts.every((part) => /^[a-zA-Z0-9_-]{1,80}$/.test(part));
    if (operation.sessionKey !== null && !hasValidSession) throw new Error("Invalid chunk quota session identity");

    const isIncoming = ["reserved", "writing", "staged"].includes(operation.state) &&
      segments.length === 2 && segments[0] === "incoming" && segments[1] === operation.operationId;
    const isAssemblyReservation = operation.state === "reserved" && hasValidSession &&
      segments.length === 3 && segments[0] === sessionParts[0] && segments[1] === sessionParts[1] && segments[2] === "assembled.upload";

    if (isIncoming) {
      if (operation.sessionKey !== null || operation.chargeBytes > SINGLE_UPLOAD_MAX_BYTES ||
          (operation.state === "reserved" && operation.chargeBytes !== SINGLE_UPLOAD_MAX_BYTES)) {
        throw new Error("Invalid incoming chunk quota state");
      }
    } else if (isAssemblyReservation) {
      // A process may stop after reserving the assembly path and before its
      // first state transition; the recovery routine removes only this owned path.
    } else if (operation.state === "promoting" && hasValidSession &&
        segments.length === 3 && segments[0] === sessionParts[0] && segments[1] === sessionParts[1] &&
        (/^(0|[1-9]\d{0,3})\.part$/.test(segments[2]) || /^\.replacement-([a-zA-Z0-9_-]{1,120})\.part$/.test(segments[2]))) {
      const partName = /^(0|[1-9]\d{0,3})\.part$/.exec(segments[2]);
      if (operation.chargeBytes > SINGLE_UPLOAD_MAX_BYTES || (partName && Number(partName[1]) >= MAX_UPLOAD_CHUNKS)) {
        throw new Error("Invalid promoting chunk quota operation");
      }
      const backupName = /^\.replacement-([a-zA-Z0-9_-]{1,120})\.part$/.exec(segments[2]);
      if (backupName) replacementBackups.push({ operation, replacementOperationId: backupName[1] });
    } else if (operation.state === "part_committed" && hasValidSession &&
        segments.length === 3 && segments[0] === sessionParts[0] && segments[1] === sessionParts[1]) {
      const partName = /^(0|[1-9]\d{0,3})\.part$/.exec(segments[2]);
      if (!partName || Number(partName[1]) >= MAX_UPLOAD_CHUNKS || operation.chargeBytes > SINGLE_UPLOAD_MAX_BYTES) {
        throw new Error("Invalid committed chunk quota operation");
      }
    } else if (["assembling", "assembled", "encrypting"].includes(operation.state) && hasValidSession &&
        segments.length === 3 && segments[0] === sessionParts[0] && segments[1] === sessionParts[1] && segments[2] === "assembled.upload") {
      // The assembled payload is charged independently while source parts remain charged.
    } else if (["handoff_pending", "handoff_published", "handed_off"].includes(operation.state) && hasValidSession &&
        segments.length === 3 && segments[0] === "handoff" && segments[1] === sessionParts[0]) {
      const marker = segments[2].lastIndexOf("#");
      const encodedName = marker > 0 ? segments[2].slice(0, marker) : "";
      const parsed = parseChunkHandoffDestination(segments[2]);
      if (!parsed || parsed.encodedName !== encodedName) throw new Error("Invalid chunk handoff quota path");
      const expectedSize = parsed.expectedSize;
      if (!Number.isSafeInteger(expectedSize) ||
          (operation.state === "handed_off" ? operation.chargeBytes !== 0 : operation.chargeBytes !== expectedSize)) {
        throw new Error("Invalid chunk handoff quota charge");
      }
    } else {
      throw new Error("Chunk quota operation state does not match its owned path");
    }

    const filePath = getChunkQuotaOperationFile(operation, { repairPermissions: false });
    const pathKey = process.platform === "win32" ? filePath.toLowerCase() : filePath;
    const existingAtPath = seenPaths.get(pathKey) || [];
    if (existingAtPath.length) {
      const prior = existingAtPath[0];
      const isInterruptedReplacementRollback = existingAtPath.length === 1 && hasValidSession &&
        ((prior.state === "part_committed" && operation.state === "promoting") ||
          (prior.state === "promoting" && operation.state === "part_committed")) &&
        prior.sessionKey === operation.sessionKey && prior.accountKey === operation.accountKey;
      if (!isInterruptedReplacementRollback) throw new Error("Duplicate chunk quota operation path");
    }
    seenPaths.set(pathKey, [...existingAtPath, operation]);

    if (hasValidSession) {
      const sessionKey = sessionParts.join("/");
      const existingAccount = sessionAccounts.get(sessionKey);
      if (existingAccount && existingAccount !== operation.accountKey) throw new Error("Chunk quota session has conflicting owners");
      sessionAccounts.set(sessionKey, operation.accountKey);
      if (!sessionOperations.has(sessionKey)) sessionOperations.set(sessionKey, []);
      sessionOperations.get(sessionKey).push(operation);
    }
  }
  for (const backup of replacementBackups) {
    const replacement = operationsById.get(backup.replacementOperationId);
    const replacementPart = replacement?.relativePath.split(/[\\/]/);
    if (!replacement || replacement.state !== "promoting" || replacement.sessionKey !== backup.operation.sessionKey ||
        !replacementPart || replacementPart.length !== 3 || replacementPart[0] !== backup.operation.sessionKey.split("/")[0] ||
        replacementPart[1] !== backup.operation.sessionKey.split("/")[1] || !/^(0|[1-9]\d{0,3})\.part$/.test(replacementPart[2])) {
      throw new Error("Replacement backup has no matching promotion operation");
    }
  }
  for (const [sessionKey, sessionRows] of sessionOperations) {
    const handoffRows = sessionRows.filter((operation) => ["handoff_pending", "handoff_published", "handed_off"].includes(operation.state));
    const [folderId, uploadId] = sessionKey.split("/");
    const sessionDir = path.join(CHUNK_UPLOAD_DIR, folderId, uploadId);
    if (!isSafeChildPath(CHUNK_UPLOAD_DIR, sessionDir)) throw new Error("Invalid chunk quota session path");
    let sessionStats;
    try { sessionStats = fs.lstatSync(sessionDir); }
    catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    if (!sessionStats) {
      if (handoffRows.length === 1 && handoffRows[0].state === "handed_off" && sessionRows.length === 1) continue;
      throw new Error("Chunk quota session is missing before recovery");
    }
    if (sessionStats.isSymbolicLink() || !sessionStats.isDirectory()) throw new Error("Unsafe chunk quota session directory");
    assertSafeChunkSessionDirectory(sessionDir, { repairPermissions: false });
    const sessionEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
    const metadataFile = readChunkMetadataFile(path.join(sessionDir, "metadata.json"));
    if (!metadataFile) {
      if (!sessionEntries.length && handoffRows.length === 1 && handoffRows[0].state === "handed_off" && sessionRows.length === 1) continue;
      throw new Error("Chunk quota session metadata is missing or unsafe");
    }
    if (metadataFile.links !== 1n) throw new Error("Chunk quota session metadata is missing or unsafe");
    const metadata = JSON.parse(metadataFile.contents);
    if (isChunkSessionExpiredMarker(metadata)) {
      if (sessionRows.some((operation) => operation.state !== "part_committed")) {
        throw new Error("Expired chunk session has a recoverable non-part operation");
      }
      continue;
    }
    if (metadata?.[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true) {
      if (metadata.__chunkQuotaHandoffComplete === true) {
        const completedMetadata = { ...metadata };
        delete completedMetadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY];
        delete completedMetadata.__chunkQuotaHandoffComplete;
        if (!(isValidChunkSessionMetadata(completedMetadata, uploadId, folderId) || isValidLegacyChunkSessionMetadata(completedMetadata, uploadId, folderId)) ||
            typeof metadata.uploadedBy !== "string" || !quotaAccountKeyMayBelongToUsername(sessionAccounts.get(sessionKey), metadata.uploadedBy) ||
            handoffRows.length !== 1 || handoffRows[0].state !== "handed_off" ||
            sessionRows.some((operation) => operation.state !== "part_committed" && operation.state !== "handed_off")) {
          throw new Error("Completed chunk handoff metadata does not match its quota owner");
        }
        continue;
      }
      const unblockedMetadata = { ...metadata };
      delete unblockedMetadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY];
      if (!(isValidChunkSessionMetadata(unblockedMetadata, uploadId, folderId) || isValidLegacyChunkSessionMetadata(unblockedMetadata, uploadId, folderId)) ||
          typeof metadata.uploadedBy !== "string" || !quotaAccountKeyMayBelongToUsername(sessionAccounts.get(sessionKey), metadata.uploadedBy) ||
          sessionRows.some((operation) => operation.state !== "part_committed")) {
        throw new Error("Blocked chunk session owner cannot be verified before quota recovery");
      }
      continue;
    }
    if (!(isValidChunkSessionMetadata(metadata, uploadId, folderId) || isValidLegacyChunkSessionMetadata(metadata, uploadId, folderId)) ||
        typeof metadata.uploadedBy !== "string" || !quotaAccountKeyMayBelongToUsername(sessionAccounts.get(sessionKey), metadata.uploadedBy)) {
      throw new Error("Chunk quota ledger ownership does not match session metadata");
    }
    if (handoffRows.length && !isValidChunkSessionMetadata(metadata, uploadId, folderId)) {
      throw new Error("Chunk handoff metadata is invalid");
    }
  }
}

function inspectChunkQuotaFile(filePath) {
  try {
    const stats = fs.lstatSync(filePath);
    if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1 || !Number.isSafeInteger(stats.size) || stats.size < 0) throw new Error("Unsafe chunk quota file");
    if (process.platform !== "win32") fs.chmodSync(filePath, 0o600);
    return stats;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

function recoverDeadChunkQuotaOperations() {
  const operations = chunkUploadQuota.operations();
  const recoveredOperationIds = new Set();
  // Validate every ledger row before recovery performs any filesystem mutation.
  validateChunkQuotaOperationsBeforeRecovery(operations);
  for (const operation of operations) {
    if (recoveredOperationIds.has(operation.operationId)) continue;
    const ownerStatus = chunkUploadQuota.ownerStatus(operation);
    if (ownerStatus === "current" || ownerStatus === "live") continue;
    if (ownerStatus !== "dead") throw new Error("Chunk quota operation owner identity is ambiguous; recovery is blocked");
    if (!chunkUploadQuota.claim(operation)) continue;
    if (["handoff_pending", "handoff_published", "handed_off"].includes(operation.state)) {
      const sessionOperationIds = chunkUploadQuota.operationsForSession(operation.sessionKey).map((item) => item.operationId);
      recoverChunkUploadHandoff(operation);
      const remainingOperationIds = new Set(chunkUploadQuota.operationsForSession(operation.sessionKey).map((item) => item.operationId));
      for (const operationId of sessionOperationIds) {
        if (!remainingOperationIds.has(operationId)) recoveredOperationIds.add(operationId);
      }
      continue;
    }
    const filePath = getChunkQuotaOperationFile(operation);
    const stats = inspectChunkQuotaFile(filePath);
    if (["reserved", "writing", "staged"].includes(operation.state)) {
      if (stats) fs.unlinkSync(filePath);
      if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release recovered incoming operation");
      continue;
    }
    if (operation.state === "part_committed") {
      if (!stats) {
        const sessionDir = operation.sessionKey && getChunkSessionDir(...operation.sessionKey.split("/"));
        const metadataPath = sessionDir && path.join(sessionDir, "metadata.json");
        const metadataFile = metadataPath && readChunkMetadataFile(metadataPath);
        if (!metadataFile || metadataFile.links !== 1n) throw new Error("Committed chunk part is missing without a cleanup marker");
        const metadata = JSON.parse(metadataFile.contents);
        const handedOff = chunkUploadQuota.operations().some((item) => item.sessionKey === operation.sessionKey && item.state === "handed_off");
        if (!isChunkSessionExpiredMarker(metadata) && !(metadata.__chunkQuotaHandoffComplete === true && handedOff)) throw new Error("Committed chunk part is missing without a cleanup marker");
        if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release an expired missing part");
        continue;
      }
      if (stats.size !== operation.chargeBytes) throw new Error("Committed chunk part does not match its charge");
      continue;
    }
    if (["assembling", "assembled", "encrypting"].includes(operation.state)) {
      const parts = chunkUploadQuota.operations().filter((item) => item.sessionKey === operation.sessionKey && item.state === "part_committed");
      if (!parts.length) throw new Error("Chunk assembly recovery has no intact source parts");
      for (const part of parts) {
        const partStats = inspectChunkQuotaFile(getChunkQuotaOperationFile(part));
        if (!partStats || partStats.size !== part.chargeBytes) throw new Error("Chunk assembly source part is unavailable");
      }
      if (stats) fs.unlinkSync(filePath);
      if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release recovered assembly charge");
      continue;
    }
    if (operation.state === "promoting") {
      if (path.basename(operation.relativePath).startsWith(".replacement-")) continue;
      recoverChunkPartPromotion(operation);
      continue;
    }
    throw new Error("Unknown chunk quota recovery state");
  }
}

function recoverChunkUploadHandoff(operation) {
  const [folderId, uploadId] = String(operation.sessionKey || "").split("/");
  if (!/^[a-zA-Z0-9_-]{1,80}$/.test(folderId || "") || !/^[a-zA-Z0-9_-]{1,80}$/.test(uploadId || "")) throw new Error("Invalid handoff session identity");
  const handoffParts = operation.relativePath.split(/[\\/]/);
  const parsed = parseChunkHandoffDestination(handoffParts[2]);
  if (!parsed || handoffParts.length !== 3 || handoffParts[0] !== "handoff" || handoffParts[1] !== folderId) throw new Error("Invalid chunk handoff destination");
  const { fileName, expectedSize, ownerProof } = parsed;
  const sessionDir = getChunkSessionDir(folderId, uploadId);
  assertSafeChunkSessionDirectory(sessionDir, { allowMissing: true });
  let sessionExists = true;
  try { fs.lstatSync(sessionDir); }
  catch (error) {
    if (error.code !== "ENOENT") throw error;
    sessionExists = false;
  }
  const emptySessionAfterMetadataUnlink = sessionExists && fs.readdirSync(sessionDir).length === 0;
  if ((!sessionExists || emptySessionAfterMetadataUnlink) && operation.state === "handed_off") {
    const sessionOperations = chunkUploadQuota.operationsForSession(operation.sessionKey);
    if (sessionOperations.length !== 1 || sessionOperations[0].operationId !== operation.operationId) throw new Error("Completed chunk handoff has unexpected session operations");
    const completedFolder = getFolderById(folderId);
    if (!completedFolder || !isFolderAvailable(folderId)) throw new Error("Completed chunk handoff folder is unavailable");
    const completedPaths = ensureFolderDirectories(folderId);
    const completedDestination = path.join(completedPaths.tempDir, fileName);
    const completedStats = inspectChunkQuotaFile(completedDestination);
    const completedPending = loadPendingUploads()[getPendingKey(folderId, fileName)];
    // metadata.json can already be unlinked here. The normalized quota key
    // alone cannot identify case-distinct SQLite principals, including legacy
    // markers that never persisted the uploader's exact identity.
    if (!completedStats || completedStats.size !== expectedSize || !completedPending || completedPending.folderId !== folderId ||
      !matchesChunkHandoffOwnerProof(ownerProof, completedPending.uploadedBy) || !quotaAccountKeyMayBelongToUsername(operation.accountKey, completedPending.uploadedBy)) throw new Error("Completed chunk handoff cannot be confirmed");
    if (sessionExists) {
      fs.rmdirSync(sessionDir);
      if (fs.existsSync(sessionDir)) throw new Error("Empty chunk handoff session directory remains");
    }
    if (chunkUploadQuota.releaseSession(operation.sessionKey) !== 1) throw new Error("Unable to release completed handoff marker");
    return;
  }
  const metadataPath = path.join(sessionDir, "metadata.json");
  const metadataFile = readChunkMetadataFile(metadataPath);
  if (!metadataFile || metadataFile.links !== 1n) throw new Error("Chunk handoff metadata is missing or unsafe");
  const metadata = JSON.parse(metadataFile.contents);
  if (!isValidChunkSessionMetadata(metadata, uploadId, folderId)) throw new Error("Chunk handoff metadata is invalid");
  if (ownerProof !== null && !matchesChunkHandoffOwnerProof(ownerProof, metadata.uploadedBy)) throw new Error("Chunk handoff owner proof mismatches metadata");
  const parts = chunkUploadQuota.operations().filter((item) => item.sessionKey === operation.sessionKey && item.state === "part_committed");
  if (operation.state !== "handed_off" && parts.length !== metadata.totalChunks) throw new Error("Chunk handoff source parts are unavailable");
  for (const part of parts) {
    const stats = inspectChunkQuotaFile(getChunkQuotaOperationFile(part));
    if ((!stats && !(operation.state === "handed_off" && metadata.__chunkQuotaHandoffComplete === true)) || (stats && stats.size !== part.chargeBytes)) throw new Error("Chunk handoff source parts are inconsistent");
  }
  const folder = getFolderById(folderId);
  if (!folder || !isFolderAvailable(folderId)) throw new Error("Chunk handoff folder is unavailable");
  const folderPaths = ensureFolderDirectories(folderId);
  const destinationPath = path.join(folderPaths.tempDir, fileName);
  if (!isSafeChildPath(folderPaths.tempDir, destinationPath)) throw new Error("Chunk handoff destination escaped its root");
  if (operation.state === "handoff_pending") {
    let destinationIdentity = null;
    let sourceIdentity = null;
    try { destinationIdentity = fs.lstatSync(destinationPath, { bigint: true }); } catch (error) { if (error.code !== "ENOENT") throw error; }
    try { sourceIdentity = fs.lstatSync(path.join(sessionDir, "assembled.upload"), { bigint: true }); } catch (error) { if (error.code !== "ENOENT") throw error; }
    if (destinationIdentity && sourceIdentity && destinationIdentity.isFile() && sourceIdentity.isFile() && !destinationIdentity.isSymbolicLink() && !sourceIdentity.isSymbolicLink() && destinationIdentity.dev === sourceIdentity.dev && destinationIdentity.ino === sourceIdentity.ino && destinationIdentity.nlink === 2n && sourceIdentity.nlink === 2n && destinationIdentity.size === BigInt(expectedSize)) {
      fs.unlinkSync(destinationPath);
      fs.unlinkSync(path.join(sessionDir, "assembled.upload"));
      if (fs.existsSync(destinationPath) || fs.existsSync(path.join(sessionDir, "assembled.upload"))) throw new Error("Incomplete hard-link handoff cleanup");
      if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release interrupted hard-link handoff");
      return;
    }
  }
  const destinationStats = inspectChunkQuotaFile(destinationPath);
  const sourcePath = path.join(sessionDir, "assembled.upload");
  const sourceStats = inspectChunkQuotaFile(sourcePath);
  if (destinationStats && sourceStats) throw new Error("Chunk handoff has both source and destination files");
  const pending = loadPendingUploads()[getPendingKey(folderId, fileName)];
  // Legacy v4 quota buckets deliberately remain shared across case aliases because
  // their original username casing was irreversibly lost. The pending handoff must
  // still match the session metadata's exact authenticated owner before recovery.
  const pendingConfirmed = Boolean(pending && pending.folderId === folderId && pending.uploadedBy === metadata.uploadedBy);
  const encrypted = metadata.encryptionLevel && metadata.encryptionLevel !== "none";
  const encryptedIntent = loadEncryptedFiles()[getEncryptedFileKey(folderId, fileName)];
  const cloudIntent = cloudTempMutationQueue.getRecord(folderId, fileName);
  const encryptedConfirmed = !encrypted || Boolean(encryptedIntent);
  const cloudConfirmed = !isCloudStorageEnabled() || Boolean(cloudIntent);
  if (destinationStats && pendingConfirmed && encryptedConfirmed && cloudConfirmed && destinationStats.size === expectedSize) {
    if (operation.state !== "handed_off") chunkUploadQuota.transition({ operationId: operation.operationId, state: "handed_off", chargeBytes: 0 });
    if (metadata.__chunkQuotaHandoffComplete !== true) {
      replaceChunkMetadataFile(sessionDir, metadataPath, {
        ...metadata,
        [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY]: true,
        __chunkQuotaHandoffComplete: true,
      });
    }
    for (const part of parts) {
      const partPath = getChunkQuotaOperationFile(part);
      const partStats = inspectChunkQuotaFile(partPath);
      if (partStats && partStats.size !== part.chargeBytes) throw new Error("Chunk handoff source changed during cleanup");
      if (!partStats && metadata.__chunkQuotaHandoffComplete !== true) throw new Error("Chunk handoff source changed during cleanup");
      if (partStats) fs.unlinkSync(partPath);
      if (!chunkUploadQuota.release(part.operationId)) throw new Error("Unable to release handed-off part charge");
    }
    const currentEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
    if (currentEntries.some((entry) => entry.name !== "metadata.json" || entry.isSymbolicLink() || !entry.isFile())) throw new Error("Unexpected chunk handoff session content");
    fs.unlinkSync(metadataPath);
    fs.rmdirSync(sessionDir);
    if (chunkUploadQuota.releaseSession(operation.sessionKey) !== 1) throw new Error("Unable to release handed-off assembly charge");
    return;
  }
  if (["handoff_pending", "handoff_published"].includes(operation.state) && destinationStats && !pending && !encryptedIntent && !cloudIntent && !sourceStats && destinationStats.size === expectedSize) {
    fs.unlinkSync(destinationPath);
    if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release unregistered handoff charge");
    return;
  }
  if (operation.state === "handoff_pending" && !destinationStats && sourceStats) {
    if (sourceStats.size > operation.chargeBytes) throw new Error("Chunk handoff scratch exceeds its charge");
    fs.unlinkSync(sourcePath);
    if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release interrupted handoff charge");
    return;
  }
  throw new Error("Chunk handoff recovery is ambiguous");
}

function recoverChunkPartPromotion(operation) {
  if (!operation.sessionKey) throw new Error("Chunk promotion has no session identity");
  const [folderId, uploadId] = operation.sessionKey.split("/");
  if (!/^[a-zA-Z0-9_-]{1,80}$/.test(folderId || "") || !/^[a-zA-Z0-9_-]{1,80}$/.test(uploadId || "")) throw new Error("Invalid chunk promotion session");
  const sessionDir = getChunkSessionDir(folderId, uploadId);
  assertSafeChunkSessionDirectory(sessionDir);
  const targetPath = getChunkQuotaOperationFile(operation);
  const backupPath = path.join(sessionDir, `.replacement-${operation.operationId}.part`);
  const incomingPath = path.join(CHUNK_UPLOAD_INCOMING_DIR, operation.operationId);
  const targetStats = inspectChunkQuotaFile(targetPath);
  const backupStats = inspectChunkQuotaFile(backupPath);
  const incomingStats = inspectChunkQuotaFile(incomingPath);
  const backupOperation = chunkUploadQuota.operationForPath(path.relative(CHUNK_UPLOAD_DIR, backupPath));
  if (backupStats && targetStats && targetStats.size === operation.chargeBytes) {
    fs.unlinkSync(backupPath);
    if (!backupOperation || !chunkUploadQuota.release(backupOperation.operationId)) throw new Error("Unable to finalize recovered replacement");
    chunkUploadQuota.transition({ operationId: operation.operationId, state: "part_committed", chargeBytes: targetStats.size });
    return;
  }
  if (backupStats && !targetStats) {
    if (!backupOperation) throw new Error("Replacement backup is not charged");
    if (incomingStats && incomingStats.size === operation.chargeBytes) {
      try {
        fs.renameSync(incomingPath, targetPath);
      } catch (error) {
        const targetAfterFailure = inspectChunkQuotaFile(targetPath);
        if (targetAfterFailure || !inspectChunkQuotaFile(backupPath)) throw error;
        fs.renameSync(backupPath, targetPath);
        if (incomingStats) fs.unlinkSync(incomingPath);
        chunkUploadQuota.transition({ operationId: backupOperation.operationId, state: "part_committed", chargeBytes: backupStats.size, relativePath: path.relative(CHUNK_UPLOAD_DIR, targetPath) });
        if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release failed replacement after restoring its accepted part");
        return;
      }
      fs.unlinkSync(backupPath);
      if (!chunkUploadQuota.release(backupOperation.operationId)) throw new Error("Unable to release recovered replacement backup");
      chunkUploadQuota.transition({ operationId: operation.operationId, state: "part_committed", chargeBytes: incomingStats.size });
    } else {
      fs.renameSync(backupPath, targetPath);
      chunkUploadQuota.transition({ operationId: backupOperation.operationId, state: "part_committed", chargeBytes: backupStats.size, relativePath: path.relative(CHUNK_UPLOAD_DIR, targetPath) });
      if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release failed replacement");
    }
    return;
  }
  if (!backupStats && !targetStats && incomingStats && !backupOperation) {
    fs.renameSync(incomingPath, targetPath);
    chunkUploadQuota.transition({ operationId: operation.operationId, state: "part_committed", chargeBytes: incomingStats.size });
    return;
  }
  if (!backupStats && targetStats && incomingStats && backupOperation) {
    fs.unlinkSync(incomingPath);
    chunkUploadQuota.transition({ operationId: backupOperation.operationId, state: "part_committed", chargeBytes: targetStats.size, relativePath: path.relative(CHUNK_UPLOAD_DIR, targetPath) });
    if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release failed replacement");
    return;
  }
  if (!backupStats && targetStats && !incomingStats) {
    const acceptedPart = backupOperation?.state === "promoting"
      ? backupOperation
      : chunkUploadQuota.operationsForSession(operation.sessionKey).find((candidate) =>
        candidate.state === "part_committed" && candidate.relativePath === path.relative(CHUNK_UPLOAD_DIR, targetPath));
    if (acceptedPart) {
      if (targetStats.size !== acceptedPart.chargeBytes) throw new Error("Restored replacement part does not match its accepted charge");
      if (backupOperation?.state === "promoting") {
        chunkUploadQuota.transition({ operationId: backupOperation.operationId, state: "part_committed", chargeBytes: targetStats.size, relativePath: path.relative(CHUNK_UPLOAD_DIR, targetPath) });
      }
      if (!chunkUploadQuota.release(operation.operationId)) throw new Error("Unable to release failed replacement");
      return;
    }
    if (targetStats.size !== operation.chargeBytes) throw new Error("Promoted chunk size is ambiguous");
    if (backupOperation && !chunkUploadQuota.release(backupOperation.operationId)) throw new Error("Unable to release removed replacement backup");
    chunkUploadQuota.transition({ operationId: operation.operationId, state: "part_committed", chargeBytes: targetStats.size });
    return;
  }
  throw new Error("Chunk part promotion recovery is ambiguous");
}

function assertChunkQuotaFilesystemTracked() {
  const operations = chunkUploadQuota.operations();
  const sessions = new Map(chunkUploadQuota.sessions().map((session) => [session.sessionKey, session]));
  const tracked = new Map(operations.map((operation) => [path.resolve(CHUNK_UPLOAD_DIR, operation.relativePath), operation]));
  for (const operation of operations) {
    if (operation.state !== "part_committed") continue;
    const stats = inspectChunkQuotaFile(getChunkQuotaOperationFile(operation));
    if (!stats || stats.size !== operation.chargeBytes) throw new Error("Committed chunk part does not match its charge");
  }
  const rootEntries = fs.readdirSync(CHUNK_UPLOAD_DIR, { withFileTypes: true });
  for (const entry of rootEntries) {
    if ([".quota.sqlite", ".quota.sqlite-journal", ".quota.sqlite-wal", ".quota.sqlite-shm"].includes(entry.name)) continue;
    if (entry.name === "incoming") {
      for (const incoming of fs.readdirSync(CHUNK_UPLOAD_INCOMING_DIR, { withFileTypes: true })) {
        const incomingPath = path.join(CHUNK_UPLOAD_INCOMING_DIR, incoming.name);
        const operation = tracked.get(path.resolve(incomingPath));
        if (incoming.isSymbolicLink() || !incoming.isFile()) throw new Error("Untracked incoming chunk file");
        let stats;
        try { stats = fs.lstatSync(incomingPath); }
        catch (error) {
          if (error.code !== "ENOENT" || operation) throw error;
          const promotingOperation = operations.find((candidate) => candidate.operationId === incoming.name && candidate.state === "promoting");
          if (!promotingOperation || !["current", "live"].includes(chunkUploadQuota.ownerStatus(promotingOperation))) {
            throw new Error("Untracked incoming chunk file", { cause: error });
          }
          const promotedStats = inspectChunkQuotaFile(getChunkQuotaOperationFile(promotingOperation));
          if (!promotedStats || promotedStats.size !== promotingOperation.chargeBytes) {
            throw new Error("Live chunk promotion destination does not match its charge", { cause: error });
          }
          continue;
        }
        if (!operation) {
          const promotingOperation = operations.find((candidate) => candidate.operationId === incoming.name && candidate.state === "promoting");
          if (!promotingOperation || !["current", "live"].includes(chunkUploadQuota.ownerStatus(promotingOperation)) ||
              stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1 || stats.size !== promotingOperation.chargeBytes) {
            throw new Error("Untracked incoming chunk file");
          }
          continue;
        }
        if (stats.nlink !== 1 || stats.size > operation.chargeBytes || (operation.state === "staged" && stats.size !== operation.chargeBytes)) throw new Error("Incoming chunk file does not match its charge");
      }
      continue;
    }
    if (entry.isSymbolicLink() || !entry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(entry.name)) throw new Error("Unsafe chunk quota root entry");
    const folderPath = path.join(CHUNK_UPLOAD_DIR, entry.name);
    for (const sessionEntry of fs.readdirSync(folderPath, { withFileTypes: true })) {
      if (sessionEntry.isSymbolicLink() || !sessionEntry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(sessionEntry.name)) throw new Error("Unsafe chunk quota session entry");
      const sessionPath = path.join(folderPath, sessionEntry.name);
      if (!sessions.has(`${entry.name}/${sessionEntry.name}`)) throw new Error("Untracked chunk quota session directory");
      for (const fileEntry of fs.readdirSync(sessionPath, { withFileTypes: true })) {
        const filePath = path.join(sessionPath, fileEntry.name);
        if (fileEntry.name === "metadata.json") {
          const metadataStats = fs.lstatSync(filePath);
          if (fileEntry.isSymbolicLink() || !fileEntry.isFile() || metadataStats.isSymbolicLink() || !metadataStats.isFile() || metadataStats.nlink !== 1) {
            throw new Error("Unsafe chunk session metadata file");
          }
          if (process.platform !== "win32") fs.chmodSync(filePath, 0o600);
          continue;
        }
        const operation = tracked.get(path.resolve(filePath));
        if (fileEntry.isSymbolicLink() || !fileEntry.isFile() || !operation) throw new Error("Untracked chunk session file");
        const stats = fs.lstatSync(filePath);
        if (stats.nlink !== 1 || (operation.state === "part_committed" && stats.size !== operation.chargeBytes)) throw new Error("Chunk session file does not match its charge");
      }
    }
  }
}

function assertSafeChunkSessionDirectory(directory, { allowMissing = false, repairPermissions = true } = {}) {
  const resolvedDirectory = path.resolve(directory);
  if (!isSafeChildPath(CHUNK_UPLOAD_DIR, resolvedDirectory)) throw new Error("Chunk-upload session is outside its storage root");
  const relativePath = path.relative(CHUNK_UPLOAD_DIR, resolvedDirectory);
  const segments = relativePath.split(path.sep);
  if (segments.length < 1 || segments.length > 2 || segments.some((segment) => !/^[a-zA-Z0-9_-]{1,80}$/.test(segment))) {
    throw new Error("Invalid chunk-upload session path");
  }

  assertSafeChunkStorageRoot();
  const rootRealPath = fs.realpathSync.native(CHUNK_UPLOAD_DIR);
  let currentPath = CHUNK_UPLOAD_DIR;
  for (let index = 0; index < segments.length; index += 1) {
    currentPath = path.join(currentPath, segments[index]);
    let stats;
    try {
      stats = fs.lstatSync(currentPath);
    } catch (error) {
      if (allowMissing && error.code === "ENOENT") return true;
      throw error;
    }
    if (stats.isSymbolicLink() || !stats.isDirectory()) throw new Error("Unsafe chunk-upload session directory");
    if (repairPermissions && process.platform !== "win32") fs.chmodSync(currentPath, 0o700);
    const expectedPath = path.join(rootRealPath, ...segments.slice(0, index + 1));
    if (!sameChunkStoragePath(fs.realpathSync.native(currentPath), expectedPath)) {
      throw new Error("Chunk-upload session directory is aliased");
    }
  }
  return true;
}

function chunkSessionEntriesAreSafe(entries, totalChunks = MAX_UPLOAD_CHUNKS) {
  return entries.every((entry) => {
    if (entry.isSymbolicLink()) return false;
    if (entry.name === "metadata.json") return entry.isFile();
    const partMatch = /^(0|[1-9]\d{0,3})\.part$/.exec(entry.name);
    if (partMatch) return entry.isFile() && Number(partMatch[1]) < Math.min(totalChunks, MAX_UPLOAD_CHUNKS);
    return false;
  });
}

function readChunkMetadataFile(metadataPath) {
  let descriptor;
  try {
    descriptor = fs.openSync(metadataPath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }

  try {
    const descriptorStats = fs.fstatSync(descriptor, { bigint: true });
    const pathStats = fs.lstatSync(metadataPath, { bigint: true });
    if (
      !descriptorStats.isFile() ||
      pathStats.isSymbolicLink() ||
      !pathStats.isFile() ||
      descriptorStats.dev !== pathStats.dev ||
      descriptorStats.ino !== pathStats.ino
    ) {
      throw new Error("Chunk-upload metadata changed during read");
    }
    const contents = fs.readFileSync(descriptor, "utf8");
    const finalPathStats = fs.lstatSync(metadataPath, { bigint: true });
    if (
      finalPathStats.isSymbolicLink() ||
      !finalPathStats.isFile() ||
      descriptorStats.dev !== finalPathStats.dev ||
      descriptorStats.ino !== finalPathStats.ino
    ) {
      throw new Error("Chunk-upload metadata changed during read");
    }
    return {
      contents,
      links: descriptorStats.nlink,
      dev: descriptorStats.dev,
      ino: descriptorStats.ino,
    };
  } finally {
    fs.closeSync(descriptor);
  }
}

function replaceChunkMetadataFile(sessionDir, metadataPath, metadata, retryActivityRename = false) {
  assertSafeChunkSessionDirectory(sessionDir);
  const replacementPath = path.join(sessionDir, `.metadata-scrub-${crypto.randomUUID()}.tmp`);
  let originalStats = null;
  try {
    originalStats = fs.lstatSync(metadataPath, { bigint: true });
    if (originalStats.isDirectory() || originalStats.nlink > 1n) throw new Error("Chunk-upload metadata cannot be safely replaced");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  try {
    fs.writeFileSync(replacementPath, JSON.stringify(metadata, null, 2), { flag: "wx", mode: 0o600 });
    const retryActivityRenameOnWindows = retryActivityRename && process.platform === "win32";
    const renameAttempts = retryActivityRenameOnWindows ? CHUNK_ACTIVITY_RENAME_RETRY_DELAYS_MS.length + 1 : 1;
    for (let attempt = 0; attempt < renameAttempts; attempt += 1) {
      assertSafeChunkSessionDirectory(sessionDir);
      let currentStats = null;
      try {
        currentStats = fs.lstatSync(metadataPath, { bigint: true });
      } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
      if (
        (originalStats && (!currentStats || originalStats.dev !== currentStats.dev || originalStats.ino !== currentStats.ino)) ||
        (!originalStats && currentStats)
      ) {
        throw new Error("Chunk-upload metadata changed during replacement");
      }
      try {
        fs.renameSync(replacementPath, metadataPath);
        break;
      } catch (error) {
        if (!retryActivityRenameOnWindows || error.code !== "EPERM" || attempt === renameAttempts - 1) throw error;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, CHUNK_ACTIVITY_RENAME_RETRY_DELAYS_MS[attempt]);
      }
    }
    const installedStats = fs.lstatSync(metadataPath, { bigint: true });
    if (installedStats.isSymbolicLink() || !installedStats.isFile()) throw new Error("Chunk-upload metadata replacement is unsafe");
  } finally {
    fs.rmSync(replacementPath, { force: true });
  }
}

function migrateChunkSessionMetadata(sessionDir, metadata) {
  const migrated = { ...metadata };
  let changed = false;
  if (!Object.hasOwn(migrated, "lastActivityAt")) {
    migrated.lastActivityAt = new Date().toISOString();
    changed = true;
  }
  if (Object.hasOwn(migrated, "password")) {
    delete migrated.password;
    changed = true;
  }
  if (changed) replaceChunkMetadataFile(sessionDir, path.join(sessionDir, "metadata.json"), migrated);
  return migrated;
}

function touchChunkSessionActivity(sessionDir, metadata, now = Date.now()) {
  const updated = { ...metadata, lastActivityAt: new Date(now).toISOString() };
  replaceChunkMetadataFile(sessionDir, path.join(sessionDir, "metadata.json"), updated, true);
  return updated;
}

function isChunkSessionExpired(metadata, now = Date.now()) {
  const lastActivityAt = Date.parse(metadata?.lastActivityAt || "");
  return Number.isFinite(lastActivityAt) && now - lastActivityAt >= CHUNK_UPLOAD_SESSION_TTL_MS;
}

function isChunkSessionExpiredMarker(metadata) {
  return Boolean(
    metadata &&
    typeof metadata === "object" &&
    !Array.isArray(metadata) &&
    Object.keys(metadata).length === 1 &&
    typeof metadata[CHUNK_UPLOAD_EXPIRED_METADATA_KEY] === "string" &&
    Number.isFinite(Date.parse(metadata[CHUNK_UPLOAD_EXPIRED_METADATA_KEY]))
  );
}

function isExpiredChunkSessionMarker(metadata, now = Date.now()) {
  if (!isChunkSessionExpiredMarker(metadata)) return false;
  return now - Date.parse(metadata[CHUNK_UPLOAD_EXPIRED_METADATA_KEY]) >= CHUNK_UPLOAD_EXPIRED_TOMBSTONE_TTL_MS;
}

function auditChunkSessionExpiry(uploadId, folderId, result, source) {
  if (!/^[a-zA-Z0-9_-]{1,80}$/.test(uploadId || "") || !/^[a-zA-Z0-9_-]{1,80}$/.test(folderId || "")) return;
  auditLog(
    "upload.chunk_session.expired",
    { username: "system", role: "system" },
    { type: "chunk_session", id: uploadId, folderId },
    "expired",
    result,
    { source }
  );
}

async function readChunkExpiryCandidate(sessionDir, uploadId, folderId, now = Date.now()) {
  assertSafeChunkSessionDirectory(sessionDir);
  const entries = await fs.promises.readdir(sessionDir, { withFileTypes: true });
  if (!chunkSessionEntriesAreSafe(entries)) return null;
  const metadataPath = path.join(sessionDir, "metadata.json");
  const file = readChunkMetadataFile(metadataPath);
  if (!file || file.links !== 1n) return null;

  let metadata;
  try {
    metadata = JSON.parse(file.contents);
  } catch {
    return null;
  }
  if (isRetainedBlockedLegacyChunkMetadata(metadata, uploadId, folderId)) {
    return chunkSessionEntriesAreSafe(entries, metadata.totalChunks) ? metadata : null;
  }
  if (!isValidChunkSessionMetadata(metadata, uploadId, folderId)) return null;
  if (metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true) return null;
  if (isChunkSessionExpiredMarker(metadata)) return entries.length > 1 || isExpiredChunkSessionMarker(metadata, now) ? metadata : null;
  if (!chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) return null;
  return metadata;
}

function expireChunkSession(sessionDir, metadata, now = Date.now(), source = "sweeper") {
  const entries = fs.readdirSync(sessionDir, { withFileTypes: true });
  if (!chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) {
    auditChunkSessionExpiry(metadata.uploadId, metadata.folderId, "failure", source);
    return false;
  }
  try {
    const metadataPath = path.join(sessionDir, "metadata.json");
    replaceChunkMetadataFile(sessionDir, metadataPath, { [CHUNK_UPLOAD_EXPIRED_METADATA_KEY]: new Date(now).toISOString() });
    for (const entry of entries) {
      if (entry.name === "metadata.json") continue;
      fs.unlinkSync(path.join(sessionDir, entry.name));
    }
    if (chunkUploadQuota) chunkUploadQuota.releaseSessionOperations(`${metadata.folderId}/${metadata.uploadId}`);
    auditChunkSessionExpiry(metadata.uploadId, metadata.folderId, "success", source);
    return true;
  } catch (error) {
    auditChunkSessionExpiry(metadata.uploadId, metadata.folderId, "failure", source);
    throw error;
  }
}

function cleanupChunkSessionExpiredMarker(sessionDir, metadata, now = Date.now(), source = "sweeper", uploadId = path.basename(sessionDir), folderId = path.basename(path.dirname(sessionDir))) {
  const entries = fs.readdirSync(sessionDir, { withFileTypes: true });
  if (!chunkSessionEntriesAreSafe(entries)) return false;
  const hasLeftoverParts = entries.some((entry) => entry.name !== "metadata.json");
  for (const entry of entries) {
    if (entry.name !== "metadata.json") fs.unlinkSync(path.join(sessionDir, entry.name));
  }
  if (chunkUploadQuota) chunkUploadQuota.releaseSessionOperations(`${folderId}/${uploadId}`);
  if (hasLeftoverParts) auditChunkSessionExpiry(uploadId, folderId, "success", source);
  const expiredAt = Date.parse(metadata[CHUNK_UPLOAD_EXPIRED_METADATA_KEY]);
  if (now - expiredAt < CHUNK_UPLOAD_EXPIRED_TOMBSTONE_TTL_MS) return true;
  assertSafeChunkSessionDirectory(sessionDir);
  fs.rmSync(sessionDir, { recursive: true, force: false });
  if (chunkUploadQuota) chunkUploadQuota.releaseSession(`${folderId}/${uploadId}`);
  return true;
}

function blockChunkSessionResume(sessionDir) {
  const metadataPath = path.join(sessionDir, "metadata.json");
  replaceChunkMetadataFile(sessionDir, metadataPath, { [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY]: true });
  return { [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY]: true };
}

function isRetainedBlockedLegacyChunkMetadata(metadata, expectedUploadId = "", expectedFolderId = "") {
  const expectedKeys = [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY, "folderId", "lastActivityAt", "totalChunks", "uploadId"];
  return Boolean(
    metadata &&
    typeof metadata === "object" &&
    !Array.isArray(metadata) &&
    metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true &&
    !Object.hasOwn(metadata, "uploaderSessionVersion") &&
    Object.keys(metadata).length === expectedKeys.length &&
    expectedKeys.every((key) => Object.hasOwn(metadata, key)) &&
    /^[a-zA-Z0-9_-]{1,80}$/.test(metadata.uploadId) &&
    (!expectedUploadId || metadata.uploadId === expectedUploadId) &&
    typeof metadata.folderId === "string" &&
    /^[a-zA-Z0-9_-]{1,80}$/.test(metadata.folderId) &&
    (!expectedFolderId || metadata.folderId === expectedFolderId) &&
    Number.isInteger(metadata.totalChunks) &&
    metadata.totalChunks >= 1 &&
    metadata.totalChunks <= MAX_UPLOAD_CHUNKS &&
    typeof metadata.lastActivityAt === "string" &&
    Number.isFinite(Date.parse(metadata.lastActivityAt))
  );
}

function blockLegacyChunkSessionResume(sessionDir, metadata) {
  const blocked = {
    [CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY]: true,
    uploadId: metadata.uploadId,
    folderId: metadata.folderId,
    totalChunks: metadata.totalChunks,
    lastActivityAt: Object.hasOwn(metadata, "lastActivityAt") ? metadata.lastActivityAt : new Date().toISOString(),
  };
  replaceChunkMetadataFile(sessionDir, path.join(sessionDir, "metadata.json"), blocked);
  return blocked;
}

function isValidChunkSessionMetadata(metadata, expectedUploadId = "", expectedFolderId = "") {
  if (!metadata || typeof metadata !== "object" || Array.isArray(metadata)) return false;
  if (metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true) return true;
  if (isChunkSessionExpiredMarker(metadata)) return true;
  const encryptionLevel = metadata.encryptionLevel === undefined ? "none" : metadata.encryptionLevel;
  return (
    typeof metadata.uploadId === "string" &&
    /^[a-zA-Z0-9_-]{1,80}$/.test(metadata.uploadId) &&
    (!expectedUploadId || metadata.uploadId === expectedUploadId) &&
    typeof metadata.folderId === "string" &&
    (!expectedFolderId || metadata.folderId === expectedFolderId) &&
    typeof metadata.originalName === "string" &&
    Boolean(metadata.originalName) &&
    !/[\\/]/.test(metadata.originalName) &&
    path.basename(metadata.originalName) === metadata.originalName &&
    typeof metadata.fileName === "string" &&
    Boolean(metadata.fileName) &&
    !/[\\/]/.test(metadata.fileName) &&
    path.basename(metadata.fileName) === metadata.fileName &&
    typeof metadata.uploadedBy === "string" &&
    Boolean(metadata.uploadedBy) &&
    Number.isSafeInteger(metadata.uploaderSessionVersion) &&
    metadata.uploaderSessionVersion >= 0 &&
    typeof metadata.versionComment === "string" &&
    metadata.versionComment.length <= 500 &&
    typeof metadata.expiresInDays === "string" &&
    typeof metadata.createdAt === "string" &&
    Number.isFinite(Date.parse(metadata.createdAt)) &&
    (!Object.hasOwn(metadata, "lastActivityAt") || (typeof metadata.lastActivityAt === "string" && Number.isFinite(Date.parse(metadata.lastActivityAt)))) &&
    Number.isInteger(metadata.totalChunks) &&
    metadata.totalChunks >= 1 &&
    metadata.totalChunks <= MAX_UPLOAD_CHUNKS &&
    ["none", "server-key", "user-key", "password", "dual"].includes(encryptionLevel)
  );
}

function isValidLegacyChunkSessionMetadata(metadata, expectedUploadId = "", expectedFolderId = "") {
  if (
    !metadata ||
    typeof metadata !== "object" ||
    Array.isArray(metadata) ||
    Object.hasOwn(metadata, CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY) ||
    (Object.hasOwn(metadata, "lastActivityAt") && (typeof metadata.lastActivityAt !== "string" || !Number.isFinite(Date.parse(metadata.lastActivityAt))))
  ) return false;
  return isValidChunkSessionMetadata({ ...metadata, uploaderSessionVersion: 0 }, expectedUploadId, expectedFolderId);
}

function loadChunkMetadata(sessionDir, expectedUploadId, expectedFolderId) {
  const metadataPath = path.join(sessionDir, "metadata.json");
  assertSafeChunkSessionDirectory(sessionDir);
  const entries = fs.readdirSync(sessionDir, { withFileTypes: true });
  if (!chunkSessionEntriesAreSafe(entries)) return blockChunkSessionResume(sessionDir);

  let file;
  let metadata;
  try {
    file = readChunkMetadataFile(metadataPath);
    if (file) metadata = JSON.parse(file.contents);
  } catch {
    return blockChunkSessionResume(sessionDir);
  }
  if (!file) return null;

  if (
    isValidLegacyChunkSessionMetadata(metadata, expectedUploadId, expectedFolderId) &&
    !Object.hasOwn(metadata, "uploaderSessionVersion")
  ) {
    if (file.links !== 1n || !chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) return blockChunkSessionResume(sessionDir);
    return blockLegacyChunkSessionResume(sessionDir, metadata);
  }

  if (!isValidChunkSessionMetadata(metadata, expectedUploadId, expectedFolderId)) return blockChunkSessionResume(sessionDir);
  if (file.links !== 1n || !chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) return blockChunkSessionResume(sessionDir);
  if (metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true || isChunkSessionExpiredMarker(metadata)) return metadata;
  return migrateChunkSessionMetadata(sessionDir, metadata);
}

function scrubLegacyChunkPasswords() {
  assertSafeChunkStorageRoot();
  const folderEntries = fs.readdirSync(CHUNK_UPLOAD_DIR, { withFileTypes: true });
  for (const folderEntry of folderEntries) {
    if (folderEntry.name === "incoming") continue;
    if (folderEntry.isSymbolicLink()) throw new Error("Unsafe chunk-upload folder entry");
    if (!folderEntry.isDirectory()) continue;
    if (!/^[a-zA-Z0-9_-]{1,80}$/.test(folderEntry.name)) throw new Error("Invalid chunk-upload folder entry");
    const folderPath = path.join(CHUNK_UPLOAD_DIR, folderEntry.name);
    assertSafeChunkSessionDirectory(folderPath);
    const sessionEntries = fs.readdirSync(folderPath, { withFileTypes: true });
    for (const sessionEntry of sessionEntries) {
      if (sessionEntry.isSymbolicLink()) throw new Error("Unsafe chunk-upload session entry");
      if (!sessionEntry.isDirectory()) continue;
      if (!/^[a-zA-Z0-9_-]{1,80}$/.test(sessionEntry.name)) throw new Error("Invalid chunk-upload session entry");
      const sessionDir = path.join(folderPath, sessionEntry.name);
      assertSafeChunkSessionDirectory(sessionDir);
      const entries = fs.readdirSync(sessionDir, { withFileTypes: true });
      if (!entries.length) continue;
      const metadataPath = path.join(sessionDir, "metadata.json");
      if (!entries.some((entry) => entry.name === "metadata.json")) {
        blockChunkSessionResume(sessionDir);
        continue;
      }
      let file;
      let metadata;
      try {
        if (!chunkSessionEntriesAreSafe(entries)) throw new Error("Unsafe chunk-upload session contents");
        file = readChunkMetadataFile(metadataPath);
        if (!file) throw new Error("Missing chunk-upload metadata");
        metadata = JSON.parse(file.contents);
        if (
          !Object.hasOwn(metadata, "uploaderSessionVersion") &&
          isValidLegacyChunkSessionMetadata(metadata, sessionEntry.name, folderEntry.name)
        ) {
          if (file.links !== 1n || !chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) throw new Error("Unsafe chunk-upload session contents");
          blockLegacyChunkSessionResume(sessionDir, metadata);
          continue;
        }
        if (!isValidChunkSessionMetadata(metadata, sessionEntry.name, folderEntry.name)) throw new Error("Invalid chunk-upload metadata");
        if (file.links !== 1n || !chunkSessionEntriesAreSafe(entries, metadata.totalChunks)) throw new Error("Unsafe chunk-upload session contents");
      } catch {
        blockChunkSessionResume(sessionDir);
        continue;
      }
      if (metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true || isChunkSessionExpiredMarker(metadata)) continue;
      migrateChunkSessionMetadata(sessionDir, metadata);
    }
  }
}

async function cleanupExpiredChunkSessions(now = Date.now()) {
  if (chunkSessionExpirySweepRunning) return;
  chunkSessionExpirySweepRunning = true;

  try {
    let folderEntries;
    try {
      assertSafeChunkStorageRoot();
      if (!chunkUploadQuota && !chunkExpiryFallbackTreeValidated) {
        readLegacyChunkQuotaOperations({ includeOperations: true, applyDeferredMutations: false });
        chunkExpiryFallbackTreeValidated = true;
      }
      folderEntries = await fs.promises.readdir(CHUNK_UPLOAD_DIR, { withFileTypes: true });
    } catch (error) {
      console.error("[chunk-upload] expiry sweep skipped:", sanitizeLogValue(error.message));
      return;
    }

    let scannedEntries = 0;
    const yieldIfNeeded = async () => {
      scannedEntries += 1;
      if (scannedEntries % 32 === 0) await new Promise((resolve) => setImmediate(resolve));
    };
    const scannedSessionKeys = new Set();
    for (const folderEntry of folderEntries) {
      await yieldIfNeeded();
      if (folderEntry.name === "incoming" || folderEntry.isSymbolicLink() || !folderEntry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(folderEntry.name)) continue;
      const folderPath = path.join(CHUNK_UPLOAD_DIR, folderEntry.name);
      let sessionEntries;
      try {
        assertSafeChunkSessionDirectory(folderPath);
        sessionEntries = await fs.promises.readdir(folderPath, { withFileTypes: true });
      } catch (error) {
        console.error("[chunk-upload] expiry sweep preserved unsafe folder:", sanitizeLogValue(error.message));
        continue;
      }

      for (const sessionEntry of sessionEntries) {
        await yieldIfNeeded();
        if (sessionEntry.isSymbolicLink() || !sessionEntry.isDirectory() || !/^[a-zA-Z0-9_-]{1,80}$/.test(sessionEntry.name)) continue;
        const sessionDir = path.join(folderPath, sessionEntry.name);
        scannedSessionKeys.add(`${folderEntry.name}/${sessionEntry.name}`);
        try {
          const candidate = await readChunkExpiryCandidate(sessionDir, sessionEntry.name, folderEntry.name, now);
          if (!candidate) continue;
          if (!isChunkSessionExpired(candidate, now) && !isExpiredChunkSessionMarker(candidate, now) && !isChunkSessionExpiredMarker(candidate)) continue;
          await runChunkUploadCleanupSessionLock(sessionDir, () => {
            try {
              assertSafeChunkSessionDirectory(sessionDir);
              const metadata = loadChunkMetadata(sessionDir, sessionEntry.name, folderEntry.name);
              if (!metadata) return;
              if (metadata[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true) {
                if (!isRetainedBlockedLegacyChunkMetadata(metadata, sessionEntry.name, folderEntry.name) || !isChunkSessionExpired(metadata, now)) return;
                const currentEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
                if (!chunkSessionEntriesAreSafe(currentEntries, metadata.totalChunks)) return;
                assertSafeChunkSessionDirectory(sessionDir);
                expireChunkSession(sessionDir, metadata, now, "sweeper");
                return;
              }
              if (isChunkSessionExpiredMarker(metadata)) {
                const currentEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
                if (!chunkSessionEntriesAreSafe(currentEntries)) return;
                assertSafeChunkSessionDirectory(sessionDir);
                cleanupChunkSessionExpiredMarker(sessionDir, metadata, now, "sweeper", sessionEntry.name, folderEntry.name);
                return;
              }
              if (!isChunkSessionExpired(metadata, now)) return;
              const currentEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
              if (!chunkSessionEntriesAreSafe(currentEntries, metadata.totalChunks)) return;
              assertSafeChunkSessionDirectory(sessionDir);
              expireChunkSession(sessionDir, metadata, now, "sweeper");
            } catch (error) {
              console.error("[chunk-upload] expiry sweep preserved session:", sanitizeLogValue(error.message));
            }
          });
        } catch (error) {
          if (error.code !== "FILE_LIFECYCLE_LOCK_TIMEOUT") {
            console.error("[chunk-upload] expiry sweep could not lock session:", sanitizeLogValue(error.message));
          }
        }
      }
    }
    await releaseOrphanedChunkQuotaSessions(scannedSessionKeys);
  } finally {
    chunkSessionExpirySweepRunning = false;
  }
}

async function releaseOrphanedChunkQuotaSessions(existingSessionKeys) {
  if (!chunkUploadQuota) return;
  for (const session of chunkUploadQuota.sessions()) {
    if (existingSessionKeys.has(session.sessionKey)) continue;
    const [folderId, uploadId] = session.sessionKey.split("/");
    const sessionDir = getChunkSessionDir(folderId, uploadId);
    if (!sessionDir) continue;
    try {
      await runChunkUploadCleanupSessionLock(sessionDir, () => {
        try {
          fs.lstatSync(sessionDir);
          return;
        } catch (error) {
          if (error.code !== "ENOENT") throw error;
        }
        if (chunkUploadQuota.operationsForSession(session.sessionKey).length) return;
        chunkUploadQuota.releaseSession(session.sessionKey);
      });
    } catch (error) {
      if (error.code !== "FILE_LIFECYCLE_LOCK_TIMEOUT") {
        console.error("[chunk-upload] orphaned session entry retained:", sanitizeLogValue(error.message));
      }
    }
  }
}

function saveChunkMetadata(sessionDir, metadata) {
  const safeMetadata = { ...metadata };
  delete safeMetadata.password;
  assertSafeChunkSessionDirectory(sessionDir);
  fs.writeFileSync(path.join(sessionDir, "metadata.json"), JSON.stringify(safeMetadata, null, 2), { flag: "wx", mode: 0o600 });
}

function hasAllChunks(sessionDir, totalChunks) {
  let received = 0;
  for (const entry of fs.readdirSync(sessionDir, { withFileTypes: true })) {
    const match = /^(0|[1-9]\d{0,3})\.part$/.exec(entry.name);
    if (!match || Number(match[1]) >= totalChunks) continue;
    if (entry.isSymbolicLink()) {
      if (isExistingFile(path.join(sessionDir, entry.name))) received += 1;
    } else if (entry.isFile()) {
      received += 1;
    }
  }
  return received === totalChunks;
}

async function assembleChunkedUpload(sessionDir, destinationPath, totalChunks) {
  fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
  const output = fs.createWriteStream(destinationPath);

  try {
    for (let index = 0; index < totalChunks; index += 1) {
      const chunkPath = path.join(sessionDir, `${index}.part`);
      await new Promise((resolve, reject) => {
        const input = fs.createReadStream(chunkPath);
        input.on("error", reject);
        input.on("end", resolve);
        input.pipe(output, { end: false });
      });
    }

    await new Promise((resolve, reject) => {
      output.on("finish", resolve);
      output.on("error", reject);
      output.end();
    });
  } catch (error) {
    output.destroy();
    fs.rmSync(destinationPath, { force: true });
    throw error;
  }
}

app.post("/upload-chunk", authenticate, requirePermission("upload"), uploadChunkRateLimit, prepareUploadFolder, reserveChunkUploadBeforeMulter, handleChunkUploadSingle, withChunkUploadSessionLock(async (req, res) => {
  const folderId = req.uploadFolder?.id || ROOT_FOLDER_ID;
  const uploadId = String(req.body.uploadId || "");
  let chunkHandoffDurable = false;
  let chunkHandoffPublished = false;
  let chunkFolderLifecycleTimedOut = false;
  let chunkAuthorizationDenied = false;
  const originalName = path.basename(String(req.body.originalName || ""));
  const chunkIndex = Number(req.body.chunkIndex);
  const totalChunks = Number(req.body.totalChunks);

  if (!refreshAuthenticatedUser(req, res)) {
    removeAndReleaseChunkUploadIncoming(req);
    return;
  }
  const currentFolder = getFolderById(folderId);
  if (!currentFolder || !isFolderAvailable(folderId)) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(404).json({ error: "Pasta nao encontrada" });
  }
  if (!req.user?.permissions?.upload || !hasWritableFolderContent(req, currentFolder)) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(403).json({ error: "Permissao negada para upload nesta pasta" });
  }
  req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(folderId) };

  if (!req.file) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(400).json({ error: "Bloco obrigatorio" });
  }

  const incomingChunkPath = getChunkUploadIncomingFilePath(req.file);
  if (!incomingChunkPath) {
    return res.status(500).json({ error: "Arquivo temporario de upload invalido" });
  }

  if (
    !originalName ||
    isReservedWindowsDeviceName(originalName) ||
    !Number.isInteger(chunkIndex) ||
    !Number.isInteger(totalChunks) ||
    chunkIndex < 0 ||
    totalChunks < 1 ||
    totalChunks > MAX_UPLOAD_CHUNKS ||
    chunkIndex >= totalChunks
  ) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(400).json({ error: "Dados do upload em blocos invalidos" });
  }

  const requestedEncryptionLevel = typeof req.body.encryptionLevel === "string" ? req.body.encryptionLevel : "none";
  if (!["none", "server-key", "user-key", "password", "dual"].includes(requestedEncryptionLevel)) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(400).json({ error: "Nivel de criptografia invalido" });
  }

  const sessionDir = getChunkSessionDir(folderId, uploadId);
  if (!sessionDir) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(400).json({ error: "Sessao de upload invalida" });
  }
  if (chunkUploadQuota.hasActiveHandoff(`${folderId}/${uploadId}`)) {
    removeAndReleaseChunkUploadIncoming(req);
    return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
  }

  try {
    let sessionDirExists = true;
    try { fs.lstatSync(sessionDir); }
    catch (error) {
      if (error.code !== "ENOENT") throw error;
      sessionDirExists = false;
    }
    let metadata = null;
    let existingEntries = [];
    if (sessionDirExists) {
      assertSafeChunkSessionDirectory(sessionDir);
      metadata = loadChunkMetadata(sessionDir, uploadId, folderId);
      existingEntries = fs.readdirSync(sessionDir, { withFileTypes: true });
    }

    if (metadata?.[CHUNK_UPLOAD_RESUME_BLOCKED_METADATA_KEY] === true) {
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    if (isChunkSessionExpiredMarker(metadata)) {
      cleanupChunkSessionExpiredMarker(sessionDir, metadata, Date.now(), "request", uploadId, folderId);
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    if (metadata && (metadata.uploadedBy !== req.user?.username || metadata.uploaderSessionVersion !== req.user?.sessionVersion)) {
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    if (metadata && isChunkSessionExpired(metadata)) {
      expireChunkSession(sessionDir, metadata, Date.now(), "request");
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    if (!metadata && existingEntries.length) {
      blockChunkSessionResume(sessionDir);
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    try {
      chunkUploadQuota.registerSession({
        sessionKey: `${folderId}/${uploadId}`,
        accountKey: req.user.username,
        allowLegacySession: metadata !== null && req[CHUNK_UPLOAD_LEGACY_SESSION_AUTHORIZED] === true,
      });
    } catch (error) {
      removeAndReleaseChunkUploadIncoming(req);
      if (sessionDirExists && !metadata && !existingEntries.length) {
        try { fs.rmdirSync(sessionDir); } catch {}
      }
      if (error.code === "CHUNK_QUOTA_EXCEEDED") {
        return res.status(507).json({ error: "Espaco temporario de upload insuficiente. Tente novamente depois que outros envios forem concluídos.", code: "CHUNK_QUOTA_EXCEEDED" });
      }
      if (error.code === "CHUNK_QUOTA_SESSION_OWNER_MISMATCH") return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
      if (error.code === "CHUNK_QUOTA_LEGACY_ACCOUNT_QUARANTINED") {
        return res.status(409).json({ error: "Conclua ou remova as sessões antigas de upload antes de iniciar um novo envio.", code: error.code });
      }
      console.error("[chunk-upload] session reservation failed:", error.code || error.name || "operation_failed");
      return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
    }

    if (!sessionDirExists) {
      fs.mkdirSync(sessionDir, { recursive: true });
      assertSafeChunkSessionDirectory(sessionDir);
    }

    if (!metadata) {
      const fileName = getAvailableUploadFileName(originalName, folderId, req);
      const createdAt = new Date().toISOString();
      metadata = {
        uploadId,
        folderId,
        originalName,
        fileName,
        totalChunks,
        uploadedBy: req.user.username,
        uploaderSessionVersion: req.user.sessionVersion,
        versionComment: typeof req.body.versionComment === "string" ? req.body.versionComment.slice(0, 500) : "",
        encryptionLevel: requestedEncryptionLevel,
        expiresInDays: typeof req.body.expiresInDays === "string" ? req.body.expiresInDays : "",
        createdAt,
        lastActivityAt: createdAt,
      };
      saveChunkMetadata(sessionDir, metadata);
    }

    if (metadata.totalChunks !== totalChunks || metadata.originalName !== originalName) {
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload inconsistente" });
    }

    const finalPassword = typeof req.body.password === "string" ? req.body.password : "";
    const needsPassword = metadata.encryptionLevel === "password" || metadata.encryptionLevel === "dual";
    if (chunkIndex === totalChunks - 1 && needsPassword && finalPassword.length < 8) {
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(400).json({ error: "A senha de criptografia deve ter pelo menos 8 caracteres no bloco final. Reinicie o envio com o cliente atualizado." });
    }

    const chunkPath = path.join(sessionDir, CHUNK_PART_FILENAMES[chunkIndex]);
    const previousMetadata = metadata;
    let previousPartStats = null;
    try {
      previousPartStats = fs.lstatSync(chunkPath);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    if (previousPartStats && (previousPartStats.isSymbolicLink() || !previousPartStats.isFile() || previousPartStats.nlink !== 1)) {
      removeAndReleaseChunkUploadIncoming(req);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }
    if (previousPartStats) {
      const previousOperation = chunkUploadQuota.operationForPath(path.relative(CHUNK_UPLOAD_DIR, chunkPath));
      if (!previousOperation || !quotaAccountKeyMayBelongToUsername(previousOperation.accountKey, req.user.username) || previousOperation.chargeBytes !== previousPartStats.size) {
        removeAndReleaseChunkAssembly(req, sessionDir);
        removeAndReleaseChunkUploadIncoming(req);
        return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
      }
      req[CHUNK_UPLOAD_QUOTA_BACKUP_ID] = previousOperation.operationId;
      req[CHUNK_UPLOAD_QUOTA_BACKUP_PATH] = path.join(sessionDir, `.replacement-${req[CHUNK_UPLOAD_QUOTA_OPERATION_ID]}.part`);
    }
    const assemblySize = getChunkAssemblySizeIfCompleting(sessionDir, totalChunks, chunkIndex, req.file.size, req.user.username, `${folderId}/${uploadId}`);
    const assemblyChargeBytes = assemblySize === null ? null : assemblySize + (metadata.encryptionLevel === "none" ? 0 : metadata.encryptionLevel === "dual" ? 32 : 16);
    if (assemblySize !== null) {
      if (!Number.isSafeInteger(assemblyChargeBytes)) throw new Error("Chunk assembly reservation is unsafe");
      const assemblyOperationId = crypto.randomBytes(16).toString("hex");
      try {
        chunkUploadQuota.reserve({
          operationId: assemblyOperationId,
          accountKey: req.user.username,
          sessionKey: `${folderId}/${uploadId}`,
          allowLegacySession: req[CHUNK_UPLOAD_LEGACY_SESSION_AUTHORIZED] === true,
          relativePath: path.relative(CHUNK_UPLOAD_DIR, path.join(sessionDir, "assembled.upload")),
          reservedBytes: assemblyChargeBytes,
          allowZeroBytes: assemblyChargeBytes === 0,
        });
        req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID] = assemblyOperationId;
      } catch (error) {
        removeAndReleaseChunkUploadIncoming(req);
        if (error.code === "CHUNK_QUOTA_EXCEEDED") {
          return res.status(507).json({ error: "Espaco temporario de upload insuficiente. Tente novamente depois que outros envios forem concluídos.", code: "CHUNK_QUOTA_EXCEEDED" });
        }
        if (error.code === "CHUNK_QUOTA_LEGACY_ACCOUNT_QUARANTINED") {
          return res.status(409).json({ error: "Conclua ou remova as sessões antigas de upload antes de iniciar um novo envio.", code: error.code });
        }
        throw error;
      }
    }
    let previousPartBackedUp = false;
    let activityUpdated = false;
    try {
      chunkUploadQuota.transition({
        operationId: req[CHUNK_UPLOAD_QUOTA_OPERATION_ID],
        sessionKey: `${folderId}/${uploadId}`,
        relativePath: path.relative(CHUNK_UPLOAD_DIR, chunkPath),
        state: "promoting",
        chargeBytes: req.file.size,
      });
      metadata = touchChunkSessionActivity(sessionDir, metadata);
      activityUpdated = true;
      if (previousPartStats) {
        chunkUploadQuota.transition({
          operationId: req[CHUNK_UPLOAD_QUOTA_BACKUP_ID],
          state: "promoting",
          chargeBytes: previousPartStats.size,
          relativePath: path.relative(CHUNK_UPLOAD_DIR, req[CHUNK_UPLOAD_QUOTA_BACKUP_PATH]),
        });
        fs.renameSync(chunkPath, req[CHUNK_UPLOAD_QUOTA_BACKUP_PATH]);
        previousPartBackedUp = true;
      }
      fs.renameSync(incomingChunkPath, chunkPath);
      req.chunkPartCommitted = true;
    } catch (error) {
      if (req.chunkPartCommitted) {
        try {
          fs.unlinkSync(chunkPath);
          req.chunkPartCommitted = false;
        } catch {}
      }
      if (previousPartBackedUp) {
        try {
          fs.renameSync(req[CHUNK_UPLOAD_QUOTA_BACKUP_PATH], chunkPath);
          previousPartBackedUp = false;
        } catch {}
      }
      if (!previousPartBackedUp) {
        if (req[CHUNK_UPLOAD_QUOTA_BACKUP_ID]) {
          chunkUploadQuota.transition({
            operationId: req[CHUNK_UPLOAD_QUOTA_BACKUP_ID],
            state: "part_committed",
            chargeBytes: previousPartStats.size,
            relativePath: path.relative(CHUNK_UPLOAD_DIR, chunkPath),
          });
        }
        let incomingStats = null;
        try {
          incomingStats = fs.lstatSync(incomingChunkPath);
        } catch (incomingError) {
          if (incomingError.code !== "ENOENT") throw incomingError;
        }
        if (incomingStats && !incomingStats.isSymbolicLink() && incomingStats.isFile() && incomingStats.nlink === 1 && incomingStats.size === req.file.size) {
          chunkUploadQuota.transition({
            operationId: req[CHUNK_UPLOAD_QUOTA_OPERATION_ID],
            state: "staged",
            chargeBytes: incomingStats.size,
            relativePath: path.relative(CHUNK_UPLOAD_DIR, incomingChunkPath),
          });
        }
      }
      if (activityUpdated) {
        try {
          replaceChunkMetadataFile(sessionDir, path.join(sessionDir, "metadata.json"), previousMetadata, true);
          metadata = previousMetadata;
        } catch (rollbackError) {
          error.metadataRollbackError = rollbackError;
        }
      }
      throw error;
    }
    if (previousPartBackedUp) {
      fs.unlinkSync(req[CHUNK_UPLOAD_QUOTA_BACKUP_PATH]);
      chunkUploadQuota.release(req[CHUNK_UPLOAD_QUOTA_BACKUP_ID]);
    }
    chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_OPERATION_ID], state: "part_committed", chargeBytes: req.file.size });

    if (assemblySize === null || !hasAllChunks(sessionDir, totalChunks)) {
      return res.json({
        complete: false,
        received: chunkIndex + 1,
        totalChunks,
        fileName: metadata.fileName,
      });
    }

    if (!chunkSessionEntriesAreSafe(fs.readdirSync(sessionDir, { withFileTypes: true }), totalChunks)) {
      blockChunkSessionResume(sessionDir);
      return res.status(409).json({ error: "Sessao de upload indisponivel; inicie um novo envio" });
    }

    const stagedPath = path.join(sessionDir, "assembled.upload");
    if (!req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID]) {
      blockChunkSessionResume(sessionDir);
      return res.status(503).json({ error: "O armazenamento temporario de blocos esta indisponivel.", code: "CHUNK_QUOTA_UNAVAILABLE" });
    }
    chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "assembling", chargeBytes: assemblyChargeBytes });
    await assembleChunkedUpload(sessionDir, stagedPath, totalChunks);
    const stats = fs.lstatSync(stagedPath);
    if (stats.isSymbolicLink() || !stats.isFile() || stats.nlink !== 1 || stats.size !== assemblySize) throw new Error("Chunk assembly could not be verified");
    if (process.platform !== "win32") fs.chmodSync(stagedPath, 0o600);
    chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "assembled", chargeBytes: assemblyChargeBytes });
    const scan = await scanUploadBeforePending(req, {
      filePath: stagedPath,
      fileName: metadata.fileName,
      originalName: metadata.originalName,
      folderId,
      size: stats.size,
    });
    if (!scan.allowed) {
      fs.rmSync(stagedPath, { force: true });
      removeChunkSessionAndReleaseQuota(sessionDir, folderId, uploadId);
      return res.status(scan.status || 400).json({
        error: scan.error || "Upload bloqueado por seguranca",
        ...(scan.quarantine ? { quarantine: quarantineNotice(scan.quarantine) } : {}),
      });
    }

    let encryptionMetadata = null;
    let payload;
    let finalFileName = metadata.fileName;
    let publishedPath = null;
    let handoffChargeBytes = null;
    try {
      await chunkUploadQuota.withSessionLock(`handoff-folder/${folderId}`, () => runCloudFolderLifecycleMutation(folderId, async () => {
        if (!refreshAuthenticatedUser(req, res)) {
          chunkAuthorizationDenied = res.statusCode === 401 || res.statusCode === 403;
          return;
        }
        const currentFolder = getFolderById(folderId);
        if (!currentFolder || !isFolderAvailable(folderId)) return res.status(404).json({ error: "Pasta nao encontrada" });
        if (!req.user?.permissions?.upload || !hasWritableFolderContent(req, currentFolder)) {
          chunkAuthorizationDenied = true;
          return res.status(403).json({ error: "Permissao negada para upload nesta pasta" });
        }
        req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(folderId) };
        finalFileName = getAvailableUploadFileName(metadata.fileName, folderId, req);
        chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "encrypting", chargeBytes: assemblyChargeBytes });
        encryptionMetadata = await encryptFileInPlace(stagedPath, {
          req,
          fileName: finalFileName,
          originalName: metadata.originalName,
          folderId,
          originalSize: stats.size,
          mimeType: req.file.mimetype,
          encryptionLevel: metadata.encryptionLevel || "none",
          password: finalPassword,
          expiresInDays: metadata.expiresInDays || "",
          revalidateBeforeWrite: () => revalidateEncryptedUploadAuthorization(req, res, folderId),
        });
        if (!revalidateEncryptedUploadAuthorization(req, res, folderId)) {
          const error = new Error("Encrypted upload authorization changed before handoff");
          error.code = "ENCRYPTED_UPLOAD_AUTHORIZATION_CHANGED";
          throw error;
        }
        const encryptedStats = fs.lstatSync(stagedPath);
        if (encryptedStats.isSymbolicLink() || !encryptedStats.isFile() || encryptedStats.nlink !== 1 || encryptedStats.size > assemblyChargeBytes) {
          throw new Error("Chunk encryption output could not be verified");
        }
        handoffChargeBytes = encryptedStats.size;
        chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "encrypting", chargeBytes: encryptedStats.size });
        const finalPath = path.join(req.uploadFolder.tempDir, finalFileName);
        // Persist the exact case-sensitive uploader identity before the first
        // crash boundary that can unlink metadata.json, independently of any
        // ambiguous v4 legacy quota bucket shared by case aliases.
        const handoffOwnerProof = crypto.createHash("sha256").update(metadata.uploadedBy, "utf8").digest("hex");
        chunkUploadQuota.transition({
          operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID],
          state: "handoff_pending",
          chargeBytes: encryptedStats.size,
          relativePath: `handoff/${folderId}/${encodeURIComponent(finalFileName)}#${encryptedStats.size}@${handoffOwnerProof}`,
        });
        fs.linkSync(stagedPath, finalPath);
        chunkHandoffPublished = true;
        publishedPath = finalPath;
        fs.unlinkSync(stagedPath);
        chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "handoff_published", chargeBytes: encryptedStats.size });
        const publishedStats = fs.lstatSync(finalPath);
        if (publishedStats.isSymbolicLink() || !publishedStats.isFile() || publishedStats.nlink !== 1 || publishedStats.size !== encryptedStats.size) {
          throw new Error("Chunk handoff destination could not be verified");
        }
        payload = await registerPendingUpload(req, {
          fileName: finalFileName,
          originalName: metadata.originalName,
          versionComment: metadata.versionComment,
          size: stats.size,
          mimeType: req.file.mimetype,
          chunkedUpload: true,
          encryptionMetadata,
        });
        const pending = loadPendingUploads()[getPendingKey(folderId, finalFileName)];
        if (!pending || pending.folderId !== folderId || pending.uploadedBy !== req.user.username) throw new Error("Chunk pending upload registration could not be verified");
        if (encryptionMetadata && !loadEncryptedFiles()[getEncryptedFileKey(folderId, finalFileName)]) throw new Error("Chunk encryption metadata could not be verified");
        if (isCloudStorageEnabled() && !cloudTempMutationQueue.getRecord(folderId, finalFileName)) throw new Error("Chunk cloud intent could not be verified");
        chunkUploadQuota.transition({ operationId: req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID], state: "handed_off", chargeBytes: 0 });
        chunkHandoffDurable = true;
      }, res, () => {
        chunkFolderLifecycleTimedOut = true;
        if (chunkHandoffDurable || chunkHandoffPublished) return;
        fs.rmSync(stagedPath, { force: true });
        if (publishedPath) fs.rmSync(publishedPath, { force: true });
        removeAndReleaseChunkAssembly(req, sessionDir);
      }));
    } catch (error) {
      if (chunkHandoffDurable) return res.status(500).json({ error: "Upload em blocos aguarda reconciliacao segura" });
      if (chunkHandoffPublished) return res.status(503).json({ error: "Upload em blocos aguarda reconciliacao segura", code: "CHUNK_QUOTA_UNAVAILABLE" });
      const assembly = chunkUploadQuota.operations().find((operation) => operation.operationId === req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID]);
      if (assembly?.state === "handoff_pending") {
        chunkUploadQuota.transition({ operationId: assembly.operationId, state: "encrypting", chargeBytes: handoffChargeBytes ?? assembly.chargeBytes, relativePath: path.relative(CHUNK_UPLOAD_DIR, stagedPath) });
      }
      fs.rmSync(stagedPath, { force: true });
      if (publishedPath) fs.rmSync(publishedPath, { force: true });
      removeAndReleaseChunkAssembly(req, sessionDir);
      if (res.headersSent) return;
      if (error.code === "EEXIST") {
        return res.status(409).json({ error: "O nome de destino mudou durante o envio; reenvie o bloco final." });
      }
      return respondWithSafeError(res, error, { status: 400, message: "Falha ao criptografar arquivo", operation: "chunk-upload" });
    }
    if (res.headersSent) {
      if (chunkHandoffDurable || chunkHandoffPublished) return;
      if (chunkFolderLifecycleTimedOut) return;
      if (chunkAuthorizationDenied) {
        removeAndReleaseChunkAssembly(req, sessionDir);
        return;
      }
      fs.rmSync(stagedPath, { force: true });
      if (publishedPath) fs.rmSync(publishedPath, { force: true });
      removeChunkSessionAndReleaseQuota(sessionDir, folderId, uploadId);
      return;
    }
    if (chunkHandoffDurable) {
      removeChunkSessionAfterQuotaHandoff(sessionDir, folderId, uploadId, req[CHUNK_UPLOAD_QUOTA_ASSEMBLY_ID]);
      chunkHandoffDurable = false;
    } else {
      removeChunkSessionAndReleaseQuota(sessionDir, folderId, uploadId);
    }
    processCloudTempMutationAfterLifecycle(folderId, finalFileName);
    res.json({ ...payload, complete: true, totalChunks });
  } catch (error) {
    if (!chunkHandoffDurable) {
      removeAndReleaseChunkUploadIncoming(req);
      if (!chunkHandoffPublished) removeAndReleaseChunkAssembly(req, sessionDir);
    }
    console.error("Erro no upload em blocos:", error.code || error.name || "operation_failed");
    res.status(chunkHandoffPublished ? 503 : 500).json({ error: chunkHandoffPublished ? "Upload em blocos aguarda reconciliacao segura" : "Upload em blocos nao concluido", ...(chunkHandoffPublished ? { code: "CHUNK_QUOTA_UNAVAILABLE" } : {}) });
  }
}));

// An authenticated legacy client must negotiate support before sending any
// stateful sync request. Old servers without this endpoint fail the preflight.
app.get("/legacy-sync/capabilities", authenticate, (_req, res) => {
  res.json({ strictFilename: true });
});

const finalizeSimpleUpload = async (req, res) => {
  const originalName = path.basename(req.file?.originalname || "");
  const requestedFileName = path.basename(req.uploadFinalFileName || "");
  const incomingPath = getTrustedUploadStagingPath(req.file);

  if (!req.file || !requestedFileName || !incomingPath) {
    if (incomingPath) fs.rmSync(incomingPath, { force: true });
    return res.status(400).json({ error: "Arquivo obrigatorio" });
  }

  if (isReservedWindowsDeviceName(originalName) || isReservedWindowsDeviceName(requestedFileName)) {
    fs.rmSync(incomingPath, { force: true });
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  // Multipart fields can be sent before or after the file. Inspect the fully
  // parsed body, and reject malformed opt-ins instead of silently falling back
  // to the ordinary upload's automatic renaming behavior.
  const strictFieldProvided = Object.hasOwn(req.body || {}, "rootarkSyncStrictFilename");
  const strictFilename = strictFieldProvided && req.body.rootarkSyncStrictFilename === "true";
  if ((req.method === "PUT" && !strictFilename) || (strictFieldProvided && !strictFilename)) {
    fs.rmSync(incomingPath, { force: true });
    return res.status(400).json({
      code: "SYNC_STRICT_FILENAME_INVALID_FLAG",
      error: "Valor invalido para rootarkSyncStrictFilename",
    });
  }

  let uploadWasCompressed = false;
  try {
    uploadWasCompressed = await decompressUploadedFileIfNeeded(req);
  } catch (error) {
    fs.rmSync(incomingPath, { force: true });
    const status = error.code === "UPLOAD_EXPANDED_SIZE_LIMIT" ? 413 : 400;
    return respondWithSafeError(res, error, { status, message: "Upload compactado invalido", operation: "upload" });
  }

  const folderId = req.uploadFolder?.id || ROOT_FOLDER_ID;
  let finalTempPath = null;
  let fileName = requestedFileName;
  let payload;
  try {
    await runCloudFolderLifecycleMutation(folderId, async () => {
      if (!refreshAuthenticatedUser(req, res)) return;
      let currentFolder = getFolderById(folderId);
      if (!currentFolder || !isFolderAvailable(folderId)) return res.status(404).json({ error: "Pasta nao encontrada" });
      if (!req.user?.permissions?.upload || !hasWritableFolderContent(req, currentFolder)) return res.status(403).json({ error: "Permissao negada para upload nesta pasta" });
      req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(folderId) };
      fileName = getAvailableUploadFileName(originalName, folderId, req);
      // This is the authoritative, serialized filename decision. A sync client
      // owns only its requested basename; a suffix (-1), shortening or ADS
      // rewrite can instead target another source's already-approved file.
      // Refuse before scan, encryption, temp publication or pending metadata.
      // Normal browser uploads continue using their existing rename behavior.
      if (strictFilename && fileName !== originalName) {
        payload = {
          rejected: true,
          status: 409,
          code: "SYNC_STRICT_FILENAME_CONFLICT",
          error: "Nome remoto indisponivel para sincronizacao estrita",
        };
        return;
      }
      const scan = await scanUploadBeforePending(req, {
        filePath: incomingPath,
        fileName,
        originalName,
        folderId,
        size: req.file.size,
      });
      if (!scan.allowed) {
        payload = {
          rejected: true,
          status: scan.status || 400,
          error: scan.error || "Upload bloqueado por seguranca",
          ...(scan.quarantine ? { quarantine: quarantineNotice(scan.quarantine) } : {}),
        };
        return;
      }

      if (!refreshAuthenticatedUser(req, res)) return;
      currentFolder = getFolderById(folderId);
      if (!currentFolder || !isFolderAvailable(folderId)) return res.status(404).json({ error: "Pasta nao encontrada" });
      if (!req.user?.permissions?.upload || !hasWritableFolderContent(req, currentFolder)) return res.status(403).json({ error: "Permissao negada para upload nesta pasta" });
      req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(folderId) };

      let encryptionMetadata;
      try {
        encryptionMetadata = await encryptFileInPlace(incomingPath, {
          req,
          fileName,
          originalName,
          folderId,
          originalSize: req.file.size,
          mimeType: req.file.mimetype,
          encryptionLevel: req.body.encryptionLevel || "none",
          password: req.body.password || "",
          expiresInDays: req.body.expiresInDays || "",
          revalidateBeforeWrite: () => revalidateEncryptedUploadAuthorization(req, res, folderId),
        });
      } catch (error) {
        if (res.headersSent) return;
        payload = { rejected: true, status: 400, error: "Falha ao criptografar arquivo" };
        return;
      }
      if (!revalidateEncryptedUploadAuthorization(req, res, folderId)) return;
      finalTempPath = path.join(req.uploadFolder.tempDir, fileName);
      fs.renameSync(incomingPath, finalTempPath);
      req.file.path = finalTempPath;
      payload = await registerPendingUpload(req, {
        fileName,
        originalName,
        versionComment: req.body.versionComment,
        size: req.file.size,
        mimeType: req.file.mimetype,
        compressedUpload: uploadWasCompressed,
        encryptionMetadata,
      });
    }, res);
  } catch (error) {
    fs.rmSync(incomingPath, { force: true });
    if (finalTempPath) fs.rmSync(finalTempPath, { force: true });
    return respondWithSafeError(res, error, { status: 500, message: "Nao foi possivel finalizar o upload", operation: "upload" });
  }

  if (res.headersSent) {
    fs.rmSync(incomingPath, { force: true });
    if (finalTempPath) fs.rmSync(finalTempPath, { force: true });
    return;
  }

  if (payload?.rejected) {
    fs.rmSync(incomingPath, { force: true });
    return res.status(payload.status).json({
      error: payload.error,
      ...(payload.code ? { code: payload.code } : {}),
      ...(payload.quarantine ? { quarantine: payload.quarantine } : {}),
    });
  }
  processCloudTempMutationAfterLifecycle(folderId, fileName);
  res.json(payload);
};

// Browser uploads retain POST and their historical suffix behavior. Legacy
// sync uses a separately registered HTTP method, so older servers behind a
// mixed-version load balancer cannot ignore its strict-name flag and mutate a
// different remote basename after capability negotiation on a newer node.
app.post("/upload", authenticate, requirePermission("upload"), prepareUploadFolder, rejectLargeSingleUpload, handleUploadSingle, finalizeSimpleUpload);
app.put("/upload", authenticate, requirePermission("upload"), prepareUploadFolder, rejectLargeSingleUpload, handleUploadSingle, finalizeSimpleUpload);

app.put("/file-temporary", fileTemporaryRateLimit, authenticate, async (req, res) => {
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const folder = getAccessibleFolderRecordOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (!hasFileEditAccess(req, folder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }

  if (!consumeCloudMetadataRateLimit(req, res)) return;

  const expiresAt = getTemporaryExpirationFromBody(req.body);
  if (expiresAt === undefined) {
    return res.status(400).json({ error: "Expiracao temporaria invalida" });
  }

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
    const currentFolder = getFolderById(folder.id);
    if (!currentFolder || !isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, currentFolder) || !hasFileEditAccess(req, currentFolder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (!await getListedFileDetails({ ...currentFolder, ...ensureFolderDirectories(currentFolder.id) }, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!refreshAuthenticatedUser(req, res)) return;
    const revalidatedFolder = getFolderById(folder.id);
    if (!revalidatedFolder || !hasFileEditAccess(req, revalidatedFolder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    const expirations = loadFileExpirations();
    const key = getFileExpirationKey(folder.id, name);
    if (!expiresAt) {
      delete expirations[key];
    } else {
      expirations[key] = {
        folderId: folder.id,
        fileName: name,
        expiresAt,
        updatedAt: new Date().toISOString(),
        updatedBy: req.user.username,
      };
    }
    saveFileExpirations(expirations);
    addActionHistory("file_temporary_updated", name, req.user.username, {
      folderId: folder.id,
      folderName: currentFolder.name,
      expiresAt,
      temporary: Boolean(expiresAt),
    });
    return res.json({
      message: "Temporariedade do arquivo atualizada",
      folderId: folder.id,
      fileName: name,
      expiresAt,
      temporary: Boolean(expiresAt),
    });
  }, res);
});

function getFileListCaches() {
  return {
    filePermissions: loadFilePermissions(),
    fileExpirations: loadFileExpirations(),
    fileVersions: loadFileVersions(),
    encryptedFiles: loadEncryptedFiles(),
    publicLinks: loadPublicLinks(),
    restoreProviderOrphanSnapshot: restoreProviderOrphans.createSnapshot(),
  };
}

function hasPublicLinkForFile(folderId, fileName, publicLinks = {}) {
  return Object.values(publicLinks).some((link) => {
    if (!link || link.revokedAt) return false;
    return (link.folderId || ROOT_FOLDER_ID) === folderId && link.fileName === fileName;
  });
}

function buildVisibleFileEntry(req, folder, file, caches = getFileListCaches()) {
  if (isStoredVersionFile(folder.id, file.name, caches.fileVersions)) return null;
  if (isFileInTrash(folder.id, file.name)) return null;
  if (!hasFileAccess(req, folder, file.name, caches.filePermissions, caches.fileExpirations, caches.restoreProviderOrphanSnapshot)) return null;

  const encryption = getEncryptedFileMetadata(folder.id, file.name, caches.encryptedFiles);
  if (!canAccessEncryptedFile(req, encryption)) return null;

  const entry = getFilePermissionEntry(folder.id, file.name, caches.filePermissions);
  const normalizedEntry = normalizeFilePermissionEntry(entry);
  const expiration = getFileExpirationEntry(folder.id, file.name, caches.fileExpirations);
  const versions = getVersionHistory(folder.id, file.name, caches.fileVersions);
  const shared = hasSharing({ users: normalizedEntry.users, groupIds: entry?.groupIds })
    || hasSharing(getAccountShare(normalizedEntry.owner, caches.filePermissions))
    || (normalizedEntry.public && !folder.isRoot && folder.id !== ROOT_FOLDER_ID
      && hasSharing({ users: normalizeFolderAccessEntry(folder).users, groupIds: folder.groupIds }))
    || hasPublicLinkForFile(folder.id, file.name, caches.publicLinks);

  return {
    ...file,
    folderId: folder.id,
    folderName: folder.name,
    uploadedBy: normalizedEntry.owner || null,
    owner: normalizedEntry.owner || null,
    isShared: shared,
    isEncrypted: Boolean(encryption),
    expiresAt: expiration?.expiresAt || null,
    temporary: Boolean(expiration?.expiresAt),
    access: {
      public: normalizedEntry.public,
      owner: normalizedEntry.owner,
      users: normalizedEntry.users,
    },
    currentVersion: versions.currentVersion || 0,
    versionCount: versions.versions.length,
    encryption: getPublicEncryptionMetadata(encryption),
    canEdit: hasFileEditAccess(req, folder, file.name, caches.filePermissions, caches.restoreProviderOrphanSnapshot),
    canManageAccess: administersAccess(req, getRecordedOwner(folder.id, file.name, caches.filePermissions))
      && hasFileEditAccess(req, folder, file.name, caches.filePermissions, caches.restoreProviderOrphanSnapshot),
    canShare: hasPublicShareAccess(req, folder, file.name, caches.filePermissions, caches.fileExpirations, caches.restoreProviderOrphanSnapshot),
  };
}

async function listVisibleFilesForFolder(req, folder, caches = getFileListCaches()) {
  const files = await listFilesWithCloudDetails(folder.uploadDir, folder.id, "uploads");
  caches.fileExpirations = loadFileExpirations();
  return files
    .map((file) => buildVisibleFileEntry(req, folder, file, caches))
    .filter(Boolean);
}

async function getWebDavVisibleFiles(req, folder) {
  if (!getSafeWebDavFolderDirectory(folder)) return [];
  const visible = await listVisibleFilesForFolder(req, folder);
  return visible.filter((file) => !isWebDavEncryptedFile(folder.id, file.name)
    && !isWebDavInternalStoredFile(folder.id, file.name)
    && isSafeWebDavFilePath(folder, file.name, path.join(folder.uploadDir, file.name)));
}

function sameWebDavStoragePath(left, right) {
  const resolvedLeft = path.resolve(left);
  const resolvedRight = path.resolve(right);
  return process.platform === "win32"
    ? resolvedLeft.toLowerCase() === resolvedRight.toLowerCase()
    : resolvedLeft === resolvedRight;
}

function getSafeWebDavFolderDirectory(folder) {
  if (!folder || typeof folder.id !== "string" || !folder.id) return null;
  if (folder.id !== ROOT_FOLDER_ID && !/^[A-Za-z0-9_-]{1,80}$/.test(folder.id)) return null;
  const uploadRoot = path.resolve("./uploads");
  const expectedFolder = getFolderStoragePath("./uploads", folder.id);
  if (folder.id !== ROOT_FOLDER_ID && !isSafeFolderChildPath(uploadRoot, expectedFolder)) return null;
  if (folder.uploadDir && !sameWebDavStoragePath(folder.uploadDir, expectedFolder)) return null;

  try {
    const canonicalRoot = fs.realpathSync.native(uploadRoot);
    const expectedCanonicalFolder = folder.id === ROOT_FOLDER_ID
      ? canonicalRoot
      : path.resolve(canonicalRoot, folder.id);
    const canonicalFolder = fs.realpathSync.native(expectedFolder);
    if (!sameWebDavStoragePath(canonicalFolder, expectedCanonicalFolder)
      || !fs.statSync(canonicalFolder).isDirectory()) return null;
    return { uploadRoot: canonicalRoot, folderPath: canonicalFolder };
  } catch (error) {
    if (["ENOENT", "ENOTDIR", "ELOOP"].includes(error.code)) return null;
    throw error;
  }
}

function isSafeWebDavFilePath(folder, fileName, filePath) {
  const directory = getSafeWebDavFolderDirectory(folder);
  if (!directory || typeof fileName !== "string" || !fileName || path.basename(fileName) !== fileName) return false;
  const expectedPath = path.resolve(directory.folderPath, fileName);
  if (!isSafeFolderChildPath(directory.folderPath, expectedPath)
    || !sameWebDavStoragePath(filePath, path.join(folder.uploadDir, fileName))) return false;
  let localFile;
  try {
    localFile = fs.lstatSync(filePath);
  } catch (error) {
    // Provider-confirmed metadata is listable before its bytes are cached.
    if (error.code === "ENOENT") return true;
    if (["ENOTDIR", "ELOOP"].includes(error.code)) return false;
    throw error;
  }
  if (!localFile.isFile()) return false;

  try {
    const canonicalFile = fs.realpathSync.native(filePath);
    return sameWebDavStoragePath(canonicalFile, expectedPath) && fs.statSync(canonicalFile).isFile();
  } catch (error) {
    if (["ENOENT", "ENOTDIR", "ELOOP"].includes(error.code)) return false;
    throw error;
  }
}

async function resolveWebDavFile(req, res, folder, fileName) {
  const name = path.basename(String(fileName || ""));
  if (!name || name !== fileName) return null;
  if (!folder || !hasFolderAccess(req, folder)) return null;
  if (isWebDavInternalStoredFile(folder.id, name)) return null;
  if (isFileInTrash(folder.id, name)) return null;
  if (isWebDavFileExpired(folder.id, name)) return null;
  if (isWebDavEncryptedFile(folder.id, name)) {
    return { blocked: true, status: 403, message: "Arquivos criptografados nao estao disponiveis via WebDAV neste MVP" };
  }
  if (!hasFileAccess(req, folder, name)) return null;
  if (!getSafeWebDavFolderDirectory(folder)) return null;

  const filePath = path.join(folder.uploadDir, name);
  await ensureCloudFileCached(folder.id, name, filePath, "uploads", () => !isFileInTrash(folder.id, name));
  if (!refreshAuthenticatedUser(req, res)) return null;
  const currentFolder = getFolderById(folder.id);
  if (!req.user?.permissions?.listFiles || !currentFolder || !hasFolderAccess(req, currentFolder) || !hasFileAccess(req, currentFolder, name)) return null;
  if (isWebDavFileExpired(folder.id, name) || isWebDavEncryptedFile(folder.id, name) || isWebDavInternalStoredFile(folder.id, name)) return null;
  if (!isFolderAvailable(folder.id) || isFileInTrash(folder.id, name) || isFileExpired(folder.id, name)) return null;
  const webDavFolder = hydrateFolderForWebDav(currentFolder);
  if (!isExistingFile(filePath) || !isSafeWebDavFilePath(webDavFolder, name, filePath)) return null;

  return {
    type: "file",
    folder: webDavFolder,
    name,
    filePath,
    stats: fs.statSync(filePath),
  };
}

async function resolveWebDavTarget(req, res, segments) {
  const rootFolder = getWebDavRootFolder();

  if (!segments.length) {
    return { type: "root", folder: rootFolder };
  }

  if (segments.length === 1) {
    const folder = findWebDavFolderByName(req, segments[0]);
    if (folder) return { type: "folder", folder: hydrateFolderForWebDav(folder) };
    return resolveWebDavFile(req, res, rootFolder, segments[0]);
  }

  if (segments.length === 2) {
    const folder = findWebDavFolderByName(req, segments[0]);
    if (!folder) return null;
    return resolveWebDavFile(req, res, hydrateFolderForWebDav(folder), segments[1]);
  }

  return null;
}

function getWebDavUploadTarget(req, segments) {
  if (!Array.isArray(segments) || !segments.length || segments.length > 2) return null;

  let folder = getWebDavRootFolder();
  let fileName = segments[0];

  if (segments.length === 2) {
    const matchedFolder = findWebDavFolderByName(req, segments[0]);
    if (!matchedFolder) return null;
    folder = hydrateFolderForWebDav(matchedFolder);
    fileName = segments[1];
  } else if (findWebDavFolderByName(req, segments[0])) {
    return null;
  }

  if (!folder || !hasFolderAccess(req, folder)) return null;
  const safeName = path.basename(fileName);
  if (!safeName || safeName !== fileName || safeName === "." || safeName === "..") return null;
  return { folder, fileName: safeName };
}

function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function encodeWebDavHrefSegment(segment) {
  return encodeURIComponent(segment);
}

function getWebDavHref(segments = [], isCollection = false) {
  const suffix = segments.map(encodeWebDavHrefSegment).join("/");
  return `${WEBDAV_PATH}${suffix ? `/${suffix}` : ""}${isCollection ? "/" : ""}`;
}

function buildWebDavPropResponse({ href, displayName, isCollection, size = 0, modifiedAt = new Date(), contentType = "application/octet-stream" }) {
  const resourcetype = isCollection ? "<D:collection/>" : "";
  const fileProps = isCollection
    ? ""
    : `
          <D:getcontentlength>${Number(size) || 0}</D:getcontentlength>
          <D:getcontenttype>${escapeXml(contentType)}</D:getcontenttype>`;

  return `
      <D:response>
        <D:href>${escapeXml(href)}</D:href>
        <D:propstat>
          <D:prop>
            <D:displayname>${escapeXml(displayName)}</D:displayname>
            <D:resourcetype>${resourcetype}</D:resourcetype>
            <D:getlastmodified>${new Date(modifiedAt).toUTCString()}</D:getlastmodified>${fileProps}
          </D:prop>
          <D:status>HTTP/1.1 200 OK</D:status>
        </D:propstat>
      </D:response>`;
}

function rejectNonEmptyWebDavBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    let settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      if (error) reject(error); else resolve();
    };
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > 0) {
        const error = new Error("PROPFIND request body is not supported");
        error.code = "WEBDAV_BODY_UNSUPPORTED";
        finish(error);
        req.resume();
      }
    });
    req.once("end", () => finish(bytes > 0 ? Object.assign(new Error("PROPFIND request body is not supported"), { code: "WEBDAV_BODY_UNSUPPORTED" }) : null));
    req.once("aborted", () => finish(Object.assign(new Error("PROPFIND request aborted"), { code: "WEBDAV_BODY_ABORTED" })));
    req.once("error", (error) => finish(error));
  });
}

async function sendWebDavPropfind(req, res, segments) {
  try {
    await rejectNonEmptyWebDavBody(req);
  } catch (error) {
    return res.status(400).send(error.code === "WEBDAV_BODY_ABORTED" ? "Invalid WebDAV request body" : "Non-empty PROPFIND bodies are unsupported");
  }
  const depth = String(req.headers.depth || "1");
  if (!["0", "1"].includes(depth)) return res.status(400).send("Unsupported WebDAV depth");
  const target = await resolveWebDavTarget(req, res, segments);
  if (res.headersSent) return;
  if (!target || target.blocked) return res.status(target?.status || 404).send(target?.message || "Not found");
  if (target.type === "root" && !req.user?.permissions?.listFiles) {
    return res.status(403).send("List permission required");
  }

  const responses = [];

  if (target.type === "root") {
    responses.push(buildWebDavPropResponse({
      href: getWebDavHref([], true),
      displayName: "Root.ark",
      isCollection: true,
      modifiedAt: new Date(),
    }));

    if (depth !== "0") {
      for (const folder of getWebDavAccessibleFolders(req)) {
        responses.push(buildWebDavPropResponse({
          href: getWebDavHref([folder.name], true),
          displayName: folder.name,
          isCollection: true,
          modifiedAt: folder.updatedAt || folder.createdAt || new Date(),
        }));
      }

      const files = await getWebDavVisibleFiles(req, target.folder);
      for (const file of files) {
        responses.push(buildWebDavPropResponse({
          href: getWebDavHref([file.name]),
          displayName: file.name,
          isCollection: false,
          size: file.size,
          modifiedAt: file.modifiedAt || file.uploadedAt || new Date(),
          contentType: getMimeType(file.name),
        }));
      }
    }
  } else if (target.type === "folder") {
    responses.push(buildWebDavPropResponse({
      href: getWebDavHref([target.folder.name], true),
      displayName: target.folder.name,
      isCollection: true,
      modifiedAt: target.folder.updatedAt || target.folder.createdAt || new Date(),
    }));

    if (depth !== "0") {
      const files = await getWebDavVisibleFiles(req, target.folder);
      for (const file of files) {
        responses.push(buildWebDavPropResponse({
          href: getWebDavHref([target.folder.name, file.name]),
          displayName: file.name,
          isCollection: false,
          size: file.size,
          modifiedAt: file.modifiedAt || file.uploadedAt || new Date(),
          contentType: getMimeType(file.name),
        }));
      }
    }
  } else if (target.type === "file") {
    const parent = target.folder.id === ROOT_FOLDER_ID ? [] : [target.folder.name];
    responses.push(buildWebDavPropResponse({
      href: getWebDavHref([...parent, target.name]),
      displayName: target.name,
      isCollection: false,
      size: target.stats.size,
      modifiedAt: target.stats.mtime,
      contentType: getMimeType(target.name),
    }));
  }

  auditLog("webdav.list", getAuditActor(req), { type: "webdav", id: getSafeWebDavAuditPath(req) }, "list", "success", {
    depth,
    path: getSafeWebDavAuditPath(req),
  });
  return res
    .status(207)
    .set("Content-Type", "application/xml; charset=utf-8")
    .send(`<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${responses.join("")}</D:multistatus>`);
}

async function sendWebDavFile(req, res, segments, headOnly = false) {
  const target = await resolveWebDavTarget(req, res, segments);
  if (res.headersSent) return;
  if (!target || target.type !== "file") return res.status(target?.status || 404).send(target?.message || "Not found");

  if (!headOnly) {
    auditLog("webdav.download", getAuditActor(req), { type: "file", id: target.name }, "download", "success", {
      folderId: target.folder.id,
      method: req.method,
      path: getSafeWebDavAuditPath(req),
    });
  }

  if (headOnly) {
    res.setHeader("Content-Type", getMimeType(target.name));
    res.setHeader("Content-Length", target.stats.size);
    res.setHeader("Last-Modified", target.stats.mtime.toUTCString());
    return res.status(200).end();
  }

  return sendOptimizedFile(req, res, target.filePath, target.name, "attachment", { logDownload: false });
}

async function handleWebDavPut(req, res, segments) {
  if (!req.user?.permissions?.upload) return res.status(403).send("Upload permission required");

  const target = getWebDavUploadTarget(req, segments);
  if (!target) return res.status(409).send("Invalid upload target");

  const rawContentLength = req.headers["content-length"];
  const hasContentLength = rawContentLength !== undefined;
  const contentLength = hasContentLength && /^\d+$/.test(String(rawContentLength)) ? Number(rawContentLength) : null;
  if (hasContentLength && contentLength === null) {
    return res.status(400).send("Invalid Content-Length");
  }
  if (contentLength !== null && contentLength > SINGLE_UPLOAD_MAX_BYTES) {
    return res.status(413).send("File too large for WebDAV MVP upload");
  }

  const incomingPath = path.join(SIMPLE_UPLOAD_INCOMING_DIR, `${Date.now()}-${crypto.randomBytes(8).toString("hex")}.webdav`);
  fs.mkdirSync(SIMPLE_UPLOAD_INCOMING_DIR, { recursive: true });
  let finalPath = null;

  try {
    let receivedBytes = 0;
    const limiter = new Transform({
      transform(chunk, encoding, callback) {
        receivedBytes += chunk.length;
        if (receivedBytes > SINGLE_UPLOAD_MAX_BYTES) {
          const error = new Error("WebDAV upload exceeds the byte limit");
          error.code = "WEBDAV_UPLOAD_TOO_LARGE";
          callback(error);
          return;
        }
        callback(null, chunk);
      },
    });
    await pipeline(req, limiter, fs.createWriteStream(incomingPath));
    const written = fs.statSync(incomingPath).size;
    if (written > SINGLE_UPLOAD_MAX_BYTES || (contentLength !== null && written !== contentLength)) {
      fs.rmSync(incomingPath, { force: true });
      return res.status(written > SINGLE_UPLOAD_MAX_BYTES ? 413 : 400).send(written > SINGLE_UPLOAD_MAX_BYTES ? "File too large for WebDAV MVP upload" : "Content-Length mismatch");
    }

    req.uploadFolder = target.folder;
    let finalFileName;
    let scanFailure;
    await runCloudFolderLifecycleMutation(target.folder.id, async () => {
      if (!refreshAuthenticatedUser(req, res)) return;
      const currentFolder = getFolderById(target.folder.id);
      if (!currentFolder || !isFolderAvailable(currentFolder.id)) return res.status(404).send("Folder not found");
      if (!hasWritableFolderContent(req, currentFolder) || !req.user.permissions?.upload) return res.status(403).send("Upload permission required");
      req.uploadFolder = { ...currentFolder, ...ensureFolderDirectories(currentFolder.id) };
      finalFileName = getAvailableUploadFileName(target.fileName, target.folder.id, req);
      const scan = await scanUploadBeforePending(req, {
        filePath: incomingPath,
        fileName: finalFileName,
        originalName: target.fileName,
        folderId: target.folder.id,
        size: written,
      });
      if (!scan.allowed) {
        scanFailure = {
          status: scan.status || 400,
          error: scan.error || "Upload bloqueado por seguranca",
          quarantine: scan.quarantine,
        };
        return;
      }
      if (!refreshAuthenticatedUser(req, res)) return;
      const publishFolder = getFolderById(target.folder.id);
      if (!publishFolder || !isFolderAvailable(publishFolder.id)) return res.status(404).send("Folder not found");
      if (!hasWritableFolderContent(req, publishFolder) || !req.user.permissions?.upload) return res.status(403).send("Upload permission required");
      req.uploadFolder = { ...publishFolder, ...ensureFolderDirectories(publishFolder.id) };
      finalPath = path.join(req.uploadFolder.tempDir, finalFileName);
      fs.mkdirSync(req.uploadFolder.tempDir, { recursive: true });
      fs.renameSync(incomingPath, finalPath);
      await registerPendingUpload(req, {
        fileName: finalFileName,
        originalName: target.fileName,
        size: written,
        mimeType: getMimeType(target.fileName),
      });
    }, res, () => fs.rmSync(incomingPath, { force: true }));
    if (res.headersSent) {
      fs.rmSync(incomingPath, { force: true });
      return;
    }
    if (scanFailure) {
      fs.rmSync(incomingPath, { force: true });
      const notice = scanFailure.quarantine ? " Item mantido em quarentena." : "";
      return res.status(scanFailure.status).send(scanFailure.error + notice);
    }
    processCloudTempMutationAfterLifecycle(target.folder.id, finalFileName);

    auditLog("webdav.upload", getAuditActor(req), { type: "file", id: finalFileName }, "upload", "success", {
      folderId: target.folder.id,
      path: getSafeWebDavAuditPath(req),
      pendingApproval: true,
      originalName: target.fileName,
    });
    broadcastDataChanged("pending", { action: "webdav_upload", folderId: target.folder.id, fileName: finalFileName });
    return res.status(201).send("Created");
  } catch (error) {
    fs.rmSync(incomingPath, { force: true });
    if (typeof finalPath === "string") fs.rmSync(finalPath, { force: true });
    auditLog("webdav.error", getAuditActor(req), { type: "webdav", id: getSafeWebDavAuditPath(req) }, "upload", "failure", {
      error: error.message,
      path: getSafeWebDavAuditPath(req),
    });
    return res.status(error.code === "WEBDAV_UPLOAD_TOO_LARGE" ? 413 : error.code === "ABORT_ERR" ? 400 : 500).send(error.code === "WEBDAV_UPLOAD_TOO_LARGE" ? "File too large for WebDAV MVP upload" : "Upload failed");
  }
}

function handleWebDavMkcol(req, res, segments) {
  if (!canCreateFolders(req)) return res.status(403).send("Folder creation permission required");
  if (!Array.isArray(segments) || segments.length !== 1) return res.status(409).send("Nested WebDAV folders are not supported in this MVP");

  const name = sanitizeFolderName(segments[0]);
  if (!name || name !== segments[0]) return res.status(400).send("Invalid folder name");
  if (findWebDavFolderByName(req, name)) return res.status(405).send("Collection already exists");

  const folders = loadFolders();
  const folder = {
    id: createFolderId(),
    name,
    createdBy: req.user.username,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    users: {},
    allowedUsers: [],
    isRoot: false,
  };
  folders.push(folder);
  saveFolders(folders);
  ensureFolderDirectories(folder.id);
  auditLog("webdav.mkdir", getAuditActor(req), { type: "folder", id: folder.id }, "created", "success", {
    folderName: folder.name,
    path: getSafeWebDavAuditPath(req),
  });
  addActionHistory("folder_created_webdav", folder.name, req.user.username, { folderId: folder.id, folderName: folder.name });
  broadcastDataChanged("folders", { action: "webdav_mkdir", folderId: folder.id });
  return res.status(201).send("Created");
}

function getWebDavMoveDestination(req) {
  const destination = String(req.headers.destination || "");
  if (!destination) return null;
  let target;
  try {
    target = new URL(destination, getExpectedOrigin(req));
  } catch {
    return null;
  }
  if (target.origin !== getExpectedOrigin(req)) return null;
  return parseWebDavSegments({ originalUrl: target.pathname, url: target.pathname });
}

function snapshotWebDavMoveMetadata() {
  return Object.fromEntries(WEBDAV_MOVE_METADATA_FILES.map((file) => [file, fs.existsSync(file) ? fs.readFileSync(file) : null]));
}

function sha256Buffer(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function webDavMoveFileIdentity(filePath) {
  if (!fs.existsSync(filePath)) return { exists: false, size: 0, checksum: null };
  const contents = fs.readFileSync(filePath);
  return { exists: true, size: contents.length, checksum: sha256Buffer(contents) };
}

function beginWebDavMoveLocalIntent(journal, operation, phase) {
  journal.pendingOperation = operation;
  journal.phase = phase;
  writeWebDavMoveJournal(journal);
}

function webDavMoveIdentityMatches(filePath, identity) {
  if (!identity?.exists || !fs.existsSync(filePath)) return false;
  const current = webDavMoveFileIdentity(filePath);
  return current.size === identity.size && current.checksum === identity.checksum;
}

function writeWebDavMoveFileAtomically(filePath, contents) {
  const temporary = `${filePath}.${crypto.randomUUID()}.tmp`;
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const descriptor = fs.openSync(temporary, "w");
  try {
    fs.writeFileSync(descriptor, contents);
    fs.fsyncSync(descriptor);
  } finally {
    fs.closeSync(descriptor);
  }
  renameSyncWithWindowsEpermRetry(temporary, filePath);
}

function persistWebDavMoveMetadataSnapshot(transactionId, snapshot) {
  const directory = path.resolve(WEBDAV_MOVE_JOURNAL_DIR, `rootark-webdav-move-${transactionId}`, "metadata");
  if (!isSafeChildPath(WEBDAV_MOVE_JOURNAL_DIR, directory)) throw new Error("Invalid WebDAV metadata snapshot path");
  fs.mkdirSync(directory, { recursive: true });
  const files = {};
  for (const [file, contents] of Object.entries(snapshot || {})) {
    const snapshotPath = path.resolve(directory, `${Object.keys(files).length}-${path.basename(file)}.snapshot`);
    if (!isSafeChildPath(directory, snapshotPath)) throw new Error("Invalid WebDAV metadata snapshot path");
    if (contents === null) {
      files[file] = { present: false, path: snapshotPath, checksum: null };
    } else {
      if (!Buffer.isBuffer(contents) || contents.length > WEBDAV_MOVE_MAX_METADATA_SNAPSHOT_BYTES) {
        throw new Error("WebDAV metadata snapshot exceeds its size limit");
      }
      writeWebDavMoveFileAtomically(snapshotPath, contents);
      files[file] = { present: true, path: snapshotPath, checksum: sha256Buffer(contents) };
    }
  }
  return { directory, files };
}

function restoreWebDavMoveMetadata(snapshot) {
  const persisted = snapshot?.files ? snapshot : null;
  for (const [file, value] of Object.entries(persisted?.files || snapshot || {})) {
    const target = path.resolve(file);
    if (!WEBDAV_MOVE_METADATA_FILES.includes(file)) throw new Error("Unknown WebDAV metadata store");
    if (persisted) {
      const snapshotPath = path.resolve(String(value.path || ""));
      if (!isSafeChildPath(persisted.directory, snapshotPath)) throw new Error("Invalid WebDAV metadata snapshot path");
      if (!value.present) {
        fs.rmSync(target, { force: true });
        continue;
      }
      const { contents } = readBoundedRegularFile(snapshotPath, WEBDAV_MOVE_MAX_METADATA_SNAPSHOT_BYTES);
      if (sha256Buffer(contents) !== value.checksum) throw new Error("WebDAV metadata snapshot checksum mismatch");
      writeWebDavMoveFileAtomically(target, contents);
      continue;
    }
    if (value === null) fs.rmSync(target, { force: true });
    else writeWebDavMoveFileAtomically(target, value);
  }
}

function writeWebDavMoveJournal(journal) {
  fs.mkdirSync(WEBDAV_MOVE_JOURNAL_DIR, { recursive: true });
  const temporary = `${journal.journalPath}.${journal.transactionId}.tmp`;
  const descriptor = fs.openSync(temporary, "w");
  try {
    fs.writeFileSync(descriptor, `${JSON.stringify(journal)}\n`);
    fs.fsyncSync(descriptor);
  } finally {
    fs.closeSync(descriptor);
  }
  renameSyncWithWindowsEpermRetry(temporary, journal.journalPath);
}

function canonicalWebDavMoveTransactionId(value) {
  const transactionId = String(value || "").toLowerCase();
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(transactionId)
    ? transactionId
    : null;
}

function webDavMoveJournalPath(transactionId) {
  const canonicalId = canonicalWebDavMoveTransactionId(transactionId);
  if (!canonicalId) return null;
  return path.join(WEBDAV_MOVE_JOURNAL_DIR, path.basename(`rootark-webdav-move-${canonicalId}.json`));
}

function isSafeWebDavMoveJournal(journal) {
  if (!journal || journal.version !== 1) return false;
  const expectedJournal = webDavMoveJournalPath(journal.transactionId);
  if (!expectedJournal) return false;
  if (path.resolve(journal.journalPath || "") !== expectedJournal) return false;
  if ([journal.sourcePath, journal.destinationPath, journal.stagePath, journal.destinationBackupPath].some((target) => typeof target !== "string" || !isSafeChildPath(path.resolve("."), target))) return false;
  const sourceDir = path.dirname(path.resolve(journal.sourcePath));
  if (!journal.metadata?.directory || !isSafeChildPath(WEBDAV_MOVE_JOURNAL_DIR, journal.metadata.directory)) return false;
  if (!journal.metadata?.files || Object.keys(journal.metadata.files).some((file) => !WEBDAV_MOVE_METADATA_FILES.includes(file))) return false;
  if (Object.values(journal.metadata.files).some((entry) => !entry || !isSafeChildPath(journal.metadata.directory, entry.path))) return false;
  return path.dirname(path.resolve(journal.destinationPath)) === sourceDir &&
    path.dirname(path.resolve(journal.stagePath)) === sourceDir &&
    path.dirname(path.resolve(journal.destinationBackupPath)) === sourceDir &&
    isSafeChildPath(path.resolve("./uploads"), sourceDir);
}

function rollbackWebDavMoveJournal(journal) {
  if (!isSafeWebDavMoveJournal(journal)) throw new Error("Journal WebDAV invalido");
  const sourcePath = path.resolve(journal.sourcePath);
  const destinationPath = path.resolve(journal.destinationPath);
  const stagePath = path.resolve(journal.stagePath);
  const destinationBackupPath = path.resolve(journal.destinationBackupPath);
  if (journal.pendingOperation === "source.stage" && fs.existsSync(sourcePath) && fs.existsSync(stagePath)) {
    throw new Error("Ambiguous MOVE source/stage evidence");
  }
  if (journal.pendingOperation === "destination.preserve" && fs.existsSync(destinationPath) && fs.existsSync(destinationBackupPath)) {
    throw new Error("Ambiguous MOVE destination/backup evidence");
  }
  if (journal.pendingOperation === "replacement.install" && !fs.existsSync(stagePath) && webDavMoveIdentityMatches(destinationPath, journal.sourceIdentity)) {
    journal.replacementInstalled = true;
  }
  if (fs.existsSync(destinationPath) && (journal.replacementInstalled || journal.pendingOperation === "replacement.install" || journal.completedOperations.includes("replacement.install"))) {
    if (journal.sourceIdentity && !webDavMoveIdentityMatches(destinationPath, journal.sourceIdentity)) throw new Error("Conflicting MOVE replacement bytes");
    fs.renameSync(destinationPath, stagePath);
  }
  if (fs.existsSync(destinationBackupPath)) {
    if (journal.destinationIdentity && !webDavMoveIdentityMatches(destinationBackupPath, journal.destinationIdentity)) throw new Error("Conflicting MOVE destination backup bytes");
    fs.renameSync(destinationBackupPath, destinationPath);
  }
  if (fs.existsSync(stagePath)) {
    if (journal.sourceIdentity && !webDavMoveIdentityMatches(stagePath, journal.sourceIdentity)) throw new Error("Conflicting MOVE source stage bytes");
    fs.renameSync(stagePath, sourcePath);
  }
  fs.rmSync(journal.journalPath, { force: true });
  fs.rmSync(journal.metadata.directory, { recursive: true, force: true });
  fs.rmSync(path.dirname(journal.metadata.directory), { recursive: true, force: true });
}

function isDurablyCompletedWebDavMove(journal) {
  return ["committed", "cloud_complete", "completed", "cleanup_intent", "cleanup_completed"].includes(journal.phase) || journal.cloud?.state === "completed";
}

function webDavMoveProviderMatchesRuntime(journal) {
  const recordedProvider = String(journal?.cloud?.provider || "").toLowerCase();
  if (!journal?.cloud) return true;
  if (!recordedProvider || recordedProvider !== CLOUD_STORAGE_PROVIDER) return false;
  if (recordedProvider === "local") return true;
  return ["s3", "gdrive"].includes(recordedProvider) && isCloudStorageEnabled();
}

function shouldPreserveWebDavMoveForCloud(journal) {
  const states = [journal.phase, journal.cloud?.state];
  if (states.some((state) => WEBDAV_MOVE_PRESERVE_STATES.has(state))) return true;
  return states.includes("queued") && ["s3", "gdrive"].includes(String(journal.cloud?.provider || "").toLowerCase());
}

function finalizeWebDavMoveJournal(journal) {
  if (!isSafeWebDavMoveJournal(journal)) throw new Error("Journal WebDAV invalido");
  journal.phase = "committed";
  writeWebDavMoveJournal(journal);
  const cleanup = (operation, target, options = {}) => {
    journal.pendingOperation = operation;
    journal.phase = "cleanup_intent";
    writeWebDavMoveJournal(journal);
    fs.rmSync(target, { force: true, ...options });
    journal.pendingOperation = null;
    journal.completedOperations.push(operation);
    journal.phase = "cleanup_completed";
    writeWebDavMoveJournal(journal);
  };
  cleanup("cleanup.destination_backup", journal.destinationBackupPath);
  cleanup("cleanup.stage", journal.stagePath);
  cleanup("cleanup.metadata", journal.metadata.directory, { recursive: true });
  cleanup("cleanup.metadata_parent", path.dirname(journal.metadata.directory), { recursive: true });
  cleanup("cleanup.claim", webDavMoveLockPath(journal.transactionId));
  journal.pendingOperation = "cleanup.journal";
  journal.phase = "cleanup_intent";
  writeWebDavMoveJournal(journal);
  fs.rmSync(journal.journalPath, { force: true });
}

function cleanupOrphanWebDavMoveArtifacts() {
  if (!fs.existsSync(WEBDAV_MOVE_JOURNAL_DIR)) return;
  const transactionPattern = /^rootark-webdav-move-([a-f0-9-]{36})$/i;
  for (const name of fs.readdirSync(WEBDAV_MOVE_JOURNAL_DIR)) {
    const match = transactionPattern.exec(name);
    if (!match) continue;
    const directory = path.resolve(WEBDAV_MOVE_JOURNAL_DIR, name);
    const journalPath = path.resolve(WEBDAV_MOVE_JOURNAL_DIR, `rootark-webdav-move-${match[1]}.json`);
    if (fs.existsSync(journalPath) || !isSafeChildPath(WEBDAV_MOVE_JOURNAL_DIR, directory)) continue;
    fs.rmSync(directory, { recursive: true, force: true });
    fs.rmSync(webDavMoveLockPath(match[1]), { force: true });
  }
  for (const name of fs.readdirSync(WEBDAV_MOVE_JOURNAL_DIR).filter((entry) => /^rootark-webdav-move-[a-f0-9-]{36}\.lock$/i.test(entry))) {
    const transactionId = name.slice("rootark-webdav-move-".length, -".lock".length);
    const journalPath = path.resolve(WEBDAV_MOVE_JOURNAL_DIR, `rootark-webdav-move-${transactionId}.json`);
    if (!fs.existsSync(journalPath)) fs.rmSync(path.join(WEBDAV_MOVE_JOURNAL_DIR, name), { force: true });
  }
}

function recoverWebDavMoveJournals() {
  if (!fs.existsSync(WEBDAV_MOVE_JOURNAL_DIR)) return;
  const busyTakeovers = recoverWebDavMoveClaimTakeovers();
  for (const name of fs.readdirSync(WEBDAV_MOVE_JOURNAL_DIR).filter((entry) => /^rootark-webdav-move-[a-f0-9-]{36}\.json$/i.test(entry))) {
    const journalPath = path.join(WEBDAV_MOVE_JOURNAL_DIR, name);
    let journal;
    try { journal = readWebDavMoveJournal(journalPath, { retryAtomicReplacement: true }); } catch { throw new Error("Journal WebDAV invalido"); }
    if (!isSafeWebDavMoveJournal(journal)) throw new Error("Journal WebDAV ambiguo");
    if (busyTakeovers.has(journal.transactionId)) continue;
    if (isDurablyCompletedWebDavMove(journal)) {
      finalizeWebDavMoveJournal(journal);
      continue;
    }
    if (journal.phase === "terminal_reconciliation_failure" || journal.cloud?.state === "terminal_reconciliation_failure") continue;
    if (shouldPreserveWebDavMoveForCloud(journal)) continue;
    restoreWebDavMoveMetadata(journal.metadata);
    rollbackWebDavMoveJournal(journal);
  }
  cleanupOrphanWebDavMoveArtifacts();
}

function webDavCloudTransition(journal, state, at, details = {}) {
  journal.cloud = {
    ...journal.cloud,
    ...details,
    state,
    transitions: [...(Array.isArray(journal.cloud?.transitions) ? journal.cloud.transitions : []), { state, at }],
  };
  journal.phase = state === "completed" ? "cloud_complete" : state === "terminal_reconciliation_failure" ? "terminal_reconciliation_failure" : state === "retry_wait" ? "cloud_source_removal_pending" : state === "claimed" ? "cloud_reconciliation_claimed" : state === "destination_upload_intent" ? "cloud_destination_upload_intent" : state === "destination_upload_uncertain" ? "cloud_destination_upload_uncertain" : state === "destination_uploaded" ? "cloud_destination_uploaded" : state === "source_delete_intent" ? "cloud_source_delete_intent" : state === "source_delete_uncertain" ? "cloud_source_delete_uncertain" : journal.phase;
  return journal;
}

function webDavCloudFailureCategory(error) {
  const code = String(error?.code || "");
  if (["not_found", "NoSuchKey", "NotFound", "missing_object"].includes(code) || error?.missing === true) return "source_already_absent";
  if (["already_exists", "PreconditionFailed", "duplicate"].includes(code)) return "destination_already_uploaded";
  if (["configuration", "invalid_path", "unsupported_provider"].includes(code)) return code;
  return "provider_error";
}

function webDavMoveLockPath(transactionId) {
  return path.join(WEBDAV_MOVE_JOURNAL_DIR, `rootark-webdav-move-${transactionId}.lock`);
}

function webDavMoveClaimToken(contents) {
  try { return JSON.parse(contents).token || null; } catch { return String(contents || ""); }
}

function readWebDavMoveJournal(journalPath, { retryAtomicReplacement = false } = {}) {
  // Startup can overlap another worker's atomic journal rename. Never accept
  // the rejected descriptor or bypass the bounded regular-file checks. Only
  // restart the complete read for a replaced regular path, at most twice.
  for (let attempt = 0; ; attempt++) {
    let snapshot;
    try {
      snapshot = readBoundedRegularFile(journalPath, WEBDAV_MOVE_MAX_JOURNAL_BYTES);
    } catch (error) {
      if (!retryAtomicReplacement || attempt >= 2 || error.code !== "INVALID_INTERNAL_FILE" || error.reason !== "PATH_REPLACED") throw error;
      continue;
    }
    return JSON.parse(snapshot.contents.toString("utf8"));
  }
}

function readWebDavMoveClaimFile(lockPath) {
  const { contents, stat } = readBoundedRegularFile(lockPath, WEBDAV_MOVE_MAX_CLAIM_BYTES);
  return { contents: contents.toString("utf8"), stat };
}

function webDavMoveClaimRecord(token, transactionId, now) {
  return { version: 1, token, transactionId, pid: process.pid, processStartIdentity: webDavMoveProcessStartIdentity(process.pid), claimedAt: new Date(now).toISOString() };
}

function webDavMoveProcessStartIdentity(pid) {
  if (process.platform !== "linux") return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
    return stat.slice(stat.lastIndexOf(")") + 1).trim().split(/\s+/)[19] || null;
  } catch {
    return null;
  }
}

function webDavMoveOwnerIsLive(record) {
  if (!Number.isInteger(Number(record?.pid)) || Number(record.pid) <= 0) return false;
  try { process.kill(Number(record.pid), 0); } catch (error) { return error.code === "EPERM"; }
  if (record.processStartIdentity && webDavMoveProcessStartIdentity(Number(record.pid))) return record.processStartIdentity === webDavMoveProcessStartIdentity(Number(record.pid));
  return true;
}

function validWebDavMoveClaimRecord(record, transactionId) {
  return record && record.version === 1 && typeof record.token === "string" && record.token && record.transactionId === transactionId && Number.isInteger(Number(record.pid)) && Number(record.pid) > 0 && typeof record.claimedAt === "string" && Number.isFinite(Date.parse(record.claimedAt));
}

function webDavMoveExactFileId(value) {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "string" && /^(0|[1-9]\d*)$/.test(value)) return value;
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  return null;
}

function webDavMoveFileStatIdentity(stat) {
  if (!stat) return null;
  return {
    dev: typeof stat.dev === "bigint" ? stat.dev.toString() : stat.dev,
    ino: typeof stat.ino === "bigint" ? stat.ino.toString() : stat.ino,
    size: typeof stat.size === "bigint" ? Number(stat.size) : stat.size,
    mtimeMs: typeof stat.mtimeMs === "bigint" ? Number(stat.mtimeMs) : stat.mtimeMs,
    ctimeMs: typeof stat.ctimeMs === "bigint" ? Number(stat.ctimeMs) : stat.ctimeMs,
    birthtimeMs: typeof stat.birthtimeMs === "bigint" ? Number(stat.birthtimeMs) : stat.birthtimeMs,
  };
}

function webDavMoveSameFileIdentity(left, right) {
  if (!left || !right) return false;
  const leftDev = webDavMoveExactFileId(left.dev);
  const leftIno = webDavMoveExactFileId(left.ino);
  return leftDev !== null && leftIno !== null && leftDev === webDavMoveExactFileId(right.dev) && leftIno === webDavMoveExactFileId(right.ino);
}

function webDavMoveSameStatIdentity(left, right) {
  return Boolean(webDavMoveSameFileIdentity(left, right) && ["size", "mtimeMs", "ctimeMs", "birthtimeMs"].every((key) => left[key] === right[key]));
}

function webDavMoveSameRenamedIdentity(left, right) {
  return Boolean(webDavMoveSameFileIdentity(left, right) && ["size", "mtimeMs", "birthtimeMs"].every((key) => left[key] === right[key]));
}

function webDavMoveClaimObservation(contents, stat) {
  return { contents, stat };
}

function webDavMoveTakeoverDir(lockPath) {
  return `${lockPath}.takeover`;
}

function webDavMoveTakeoverMeta(lockPath) {
  return path.join(webDavMoveTakeoverDir(lockPath), "authority.json");
}

function webDavMoveTakeoverEvidence(lockPath) {
  return path.join(webDavMoveTakeoverDir(lockPath), "evidence");
}

function webDavMoveTakeoverObservation(observed) {
  return { sha256: sha256Buffer(Buffer.from(observed.contents)), size: Buffer.byteLength(observed.contents), stat: webDavMoveFileStatIdentity(observed.stat) };
}

function webDavMoveReadTakeoverAuthority(lockPath, transactionId) {
  const takeoverDir = webDavMoveTakeoverDir(lockPath);
  let stat;
  try {
    const link = fs.lstatSync(takeoverDir);
    if (!link.isDirectory() || link.isSymbolicLink() || !isSafeChildPath(WEBDAV_MOVE_JOURNAL_DIR, takeoverDir)) return { kind: "ambiguous" };
    stat = link;
  } catch (error) {
    if (error.code === "ENOENT") return { kind: "missing" };
    throw error;
  }
  let record;
  try { record = JSON.parse(readBoundedRegularFile(webDavMoveTakeoverMeta(lockPath), WEBDAV_MOVE_MAX_CLAIM_BYTES).contents.toString("utf8")); } catch { return { kind: "malformed", mtimeMs: stat.mtimeMs }; }
  const expectedLock = webDavMoveLockPath(transactionId);
  if (record?.version !== 1 || typeof record.token !== "string" || !record.token || record.transactionId !== transactionId || path.resolve(record.lockPath || "") !== path.resolve(expectedLock) || path.resolve(record.evidencePath || "") !== path.resolve(webDavMoveTakeoverEvidence(lockPath)) || !Number.isInteger(Number(record.pid)) || Number(record.pid) <= 0 || !Number.isFinite(Date.parse(record.claimedAt || "")) || !record.observed?.sha256 || !Number.isInteger(record.observed.size) || !record.observed.stat) return { kind: "mismatch", record };
  return { kind: "valid", record, live: webDavMoveOwnerIsLive(record), mtimeMs: stat.mtimeMs };
}

function webDavMoveEvidenceMatchesAuthority(lockPath, authority) {
  let evidence;
  try {
    evidence = readBoundedRegularFile(webDavMoveTakeoverEvidence(lockPath), WEBDAV_MOVE_MAX_CLAIM_BYTES);
  } catch (error) {
    return error.code === "ENOENT";
  }
  return sha256Buffer(evidence.contents) === authority.observed.sha256 && evidence.contents.length === authority.observed.size && webDavMoveSameRenamedIdentity(webDavMoveFileStatIdentity(evidence.stat), authority.observed.stat) && webDavMoveClaimToken(evidence.contents.toString()) === authority.previousToken;
}

function webDavMoveRemoveTakeoverAuthority(lockPath, transactionId, token) {
  const state = webDavMoveReadTakeoverAuthority(lockPath, transactionId);
  if (state.kind === "missing") return;
  if (state.kind !== "valid" || state.record.token !== token) throw Object.assign(new Error("WebDAV claim takeover evidence is ambiguous"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
  if (!webDavMoveEvidenceMatchesAuthority(lockPath, state.record)) throw Object.assign(new Error("WebDAV claim takeover evidence is ambiguous"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
  try { fs.rmSync(webDavMoveTakeoverEvidence(lockPath), { force: false }); } catch (error) { if (error.code !== "ENOENT") throw error; }
  try { fs.rmSync(webDavMoveTakeoverMeta(lockPath), { force: false }); } catch (error) { if (error.code !== "ENOENT") throw error; }
  try { fs.rmdirSync(webDavMoveTakeoverDir(lockPath)); } catch (error) { if (error.code !== "ENOENT") throw error; }
}

function webDavMoveRecoverTakeoverAuthority(lockPath, transactionId) {
  const state = webDavMoveReadTakeoverAuthority(lockPath, transactionId);
  if (state.kind === "missing") return;
  if (state.kind === "valid" && state.live) throw Object.assign(new Error("WebDAV MOVE claim takeover is still owned"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
  if (state.kind === "malformed") {
    if (Date.now() - state.mtimeMs <= WEBDAV_MOVE_RECONCILIATION_LEASE_MS) throw Object.assign(new Error("WebDAV claim takeover evidence is malformed"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
    if (fs.readdirSync(webDavMoveTakeoverDir(lockPath)).length) throw Object.assign(new Error("WebDAV claim takeover evidence is ambiguous"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
    fs.rmdirSync(webDavMoveTakeoverDir(lockPath));
    return;
  }
  if (state.kind !== "valid") throw Object.assign(new Error("WebDAV claim takeover evidence is ambiguous"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
  webDavMoveRemoveTakeoverAuthority(lockPath, transactionId, state.record.token);
}

function writeWebDavMoveClaimLock(lockPath, record) {
  let fd;
  try {
    fd = fs.openSync(lockPath, "wx");
    const contents = Buffer.from(JSON.stringify(record));
    fs.writeSync(fd, contents, 0, contents.length);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
  } catch (error) {
    try { if (fd !== undefined) fs.closeSync(fd); } catch {}
    throw error;
  }
}

function recoverWebDavMoveClaimTakeovers() {
  const busyTakeovers = new Set();
  if (!fs.existsSync(WEBDAV_MOVE_JOURNAL_DIR)) return busyTakeovers;
  const names = fs.readdirSync(WEBDAV_MOVE_JOURNAL_DIR).filter((entry) => /^rootark-webdav-move-[a-f0-9-]{36}\.lock\.takeover$/i.test(entry));
  for (const name of names) {
    const match = name.match(/^rootark-webdav-move-([a-f0-9-]{36})\.lock\.takeover$/i);
    if (!match) continue;
    const lockPath = webDavMoveLockPath(match[1]);
    const state = webDavMoveReadTakeoverAuthority(lockPath, match[1]);
    if ((state.kind === "valid" && state.live) || (state.kind === "malformed" && Date.now() - state.mtimeMs <= WEBDAV_MOVE_RECONCILIATION_LEASE_MS)) {
      busyTakeovers.add(match[1]);
      continue;
    }
    try { webDavMoveRecoverTakeoverAuthority(lockPath, match[1]); } catch (error) {
      if (error.code !== "WEBDAV_MOVE_CLAIM_BUSY") throw error;
      // Preserve ambiguous evidence and defer only this transaction.
      busyTakeovers.add(match[1]);
    }
  }
  return busyTakeovers;
}

function takeoverWebDavMoveClaim(lockPath, transactionId, previousToken, observed, now) {
  const ownerToken = `${crypto.randomUUID()}:${crypto.randomUUID()}`;
  const takeoverDir = webDavMoveTakeoverDir(lockPath);
  const authority = { version: 1, transactionId, lockPath, evidencePath: webDavMoveTakeoverEvidence(lockPath), token: ownerToken, previousToken, pid: process.pid, processStartIdentity: webDavMoveProcessStartIdentity(process.pid), claimedAt: new Date(now).toISOString(), observed: webDavMoveTakeoverObservation(observed) };
  try {
    webDavMoveRecoverTakeoverAuthority(lockPath, transactionId);
    fs.mkdirSync(takeoverDir, { recursive: false });
    writeWebDavMoveFileAtomically(webDavMoveTakeoverMeta(lockPath), JSON.stringify(authority));
    let currentStat;
    let currentContents;
    try {
      const current = readWebDavMoveClaimFile(lockPath);
      currentStat = current.stat;
      currentContents = current.contents;
    } catch (error) { if (error.code === "ENOENT") return null; throw error; }
    if (currentContents !== observed.contents || !webDavMoveSameStatIdentity(webDavMoveFileStatIdentity(currentStat), webDavMoveFileStatIdentity(observed.stat)) || webDavMoveClaimToken(currentContents) !== previousToken) { webDavMoveRemoveTakeoverAuthority(lockPath, transactionId, ownerToken); return null; }
    fs.renameSync(lockPath, webDavMoveTakeoverEvidence(lockPath));
    if (!webDavMoveEvidenceMatchesAuthority(lockPath, authority)) throw new Error("WebDAV claim evidence changed during takeover");
    writeWebDavMoveClaimLock(lockPath, webDavMoveClaimRecord(ownerToken, transactionId, now));
    if (webDavMoveClaimToken(readWebDavMoveClaimFile(lockPath).contents) !== ownerToken) throw new Error("WebDAV replacement claim was not confirmed");
    webDavMoveRemoveTakeoverAuthority(lockPath, transactionId, ownerToken);
    return ownerToken;
  } catch (error) {
    try { webDavMoveRemoveTakeoverAuthority(lockPath, transactionId, ownerToken); } catch {}
    if (error.code === "ENOENT") {
      return null;
    }
    throw error;
  }
}

function releaseWebDavMoveClaim(claim) {
  if (!claim?.path) return;
  try { if (webDavMoveClaimToken(readWebDavMoveClaimFile(claim.path).contents) === claim.token) fs.rmSync(claim.path, { force: true }); } catch {}
}

function claimWebDavMoveJournal(journal, now = Date.now(), workerId = crypto.randomUUID()) {
  const cloud = journal.cloud || {};
  if (!journal || !["queued", "destination_upload_intent", "destination_upload_uncertain", "source_delete_intent", "source_delete_uncertain", "retry_wait", "destination_uploaded", "claimed"].includes(cloud.state)) return null;
  if (!webDavMoveProviderMatchesRuntime(journal)) return null;
  if (cloud.nextAttemptAt && new Date(cloud.nextAttemptAt).getTime() > now) return null;
  if (cloud.leaseToken && new Date(cloud.leaseUntil || 0).getTime() > now) return null;
  const busyTakeovers = recoverWebDavMoveClaimTakeovers();
  if (busyTakeovers.has(journal.transactionId)) return null;
  const token = `${workerId}:${crypto.randomUUID()}`;
  const lockPath = webDavMoveLockPath(journal.transactionId);
  fs.mkdirSync(WEBDAV_MOVE_JOURNAL_DIR, { recursive: true });
  try {
    writeWebDavMoveClaimLock(lockPath, webDavMoveClaimRecord(token, journal.transactionId, now));
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    try {
      const existingRead = readWebDavMoveClaimFile(lockPath);
      const existingStat = existingRead.stat;
      const existing = existingRead.contents;
      const existingRecord = (() => { try { return JSON.parse(existing); } catch { return null; } })();
      if (!validWebDavMoveClaimRecord(existingRecord, journal.transactionId) || webDavMoveOwnerIsLive(existingRecord)) return null;
      const leaseExpired = existingRecord?.claimedAt ? Date.parse(existingRecord.claimedAt) + WEBDAV_MOVE_RECONCILIATION_LEASE_MS <= now : existingStat.mtimeMs + WEBDAV_MOVE_RECONCILIATION_LEASE_MS <= now;
      if (!leaseExpired) return null;
      const takeover = takeoverWebDavMoveClaim(lockPath, journal.transactionId, existingRecord.token, webDavMoveClaimObservation(existing, existingStat), now);
      if (!takeover) return null;
      return finalizeWebDavMoveClaim(journal, lockPath, takeover, workerId, now);
    } catch { return null; }
  }
  return finalizeWebDavMoveClaim(journal, lockPath, token, workerId, now);
}

function finalizeWebDavMoveClaim(journal, lockPath, ownerToken, workerId, now) {
  try {
    const current = readWebDavMoveJournal(journal.journalPath);
    if (current.cloud?.leaseToken && new Date(current.cloud.leaseUntil || 0).getTime() > now) { releaseWebDavMoveClaim({ path: lockPath, token: ownerToken }); return null; }
    const at = new Date(now).toISOString();
    const claimed = webDavCloudTransition(current, "claimed", at, {
      attempts: Math.min(Number(current.cloud.maxAttempts) || WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS, (Number(current.cloud.attempts) || 0) + 1),
      lastAttemptAt: at,
      nextAttemptAt: null,
      leaseToken: ownerToken,
      leaseUntil: new Date(now + WEBDAV_MOVE_RECONCILIATION_LEASE_MS).toISOString(),
      workerId,
    });
    writeWebDavMoveJournal(claimed);
    return { journal: claimed, token: ownerToken, path: lockPath };
  } catch (error) {
    releaseWebDavMoveClaim({ path: lockPath, token: ownerToken });
    throw error;
  }
}

function markWebDavMoveRetry(journal, error, now = Date.now()) {
  const attempts = Number(journal.cloud.attempts) || 0;
  const maxAttempts = Number(journal.cloud.maxAttempts) || WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS;
  const terminal = attempts >= maxAttempts;
  const at = new Date(now).toISOString();
  const nextAttemptAt = terminal ? null : new Date(now + Math.min(WEBDAV_MOVE_RECONCILIATION_MAX_BACKOFF_MS, 1000 * (2 ** Math.max(0, attempts - 1)))).toISOString();
  webDavCloudTransition(journal, terminal ? "terminal_reconciliation_failure" : "retry_wait", at, {
    maxAttempts,
    nextAttemptAt,
    leaseToken: null,
    leaseUntil: null,
    failureCategory: webDavCloudFailureCategory(error),
    terminalAt: terminal ? at : null,
  });
  writeWebDavMoveJournal(journal);
  return terminal;
}

async function reconcileWebDavMoveCloud(journal, { claimToken = null, now = Date.now() } = {}) {
  if (!journal.cloud) {
    webDavCloudTransition(journal, "completed", new Date(now).toISOString(), { completedAt: new Date(now).toISOString(), leaseToken: null, leaseUntil: null });
    writeWebDavMoveJournal(journal);
    return { pending: false };
  }
  if (!webDavMoveProviderMatchesRuntime(journal)) return { pending: true, providerMismatch: true };
  if (journal.cloud.provider === "local") {
    webDavCloudTransition(journal, "completed", new Date(now).toISOString(), { completedAt: new Date(now).toISOString(), leaseToken: null, leaseUntil: null });
    writeWebDavMoveJournal(journal);
    return { pending: false };
  }
  if (claimToken && journal.cloud.leaseToken !== claimToken) throw Object.assign(new Error("MOVE claim mismatch"), { code: "WEBDAV_MOVE_CLAIM_MISMATCH" });
  const { folderId, sourceName, destinationName } = journal.cloud;
  if (!journal.cloud.destinationUploaded) {
    webDavCloudTransition(journal, "destination_upload_intent", new Date(now).toISOString(), { failureCategory: null });
    writeWebDavMoveJournal(journal);
    webDavCloudTransition(journal, "destination_upload_uncertain", new Date(now).toISOString());
    writeWebDavMoveJournal(journal);
    try {
      await uploadFileToCloud(journal.destinationPath, folderId, destinationName, "uploads");
    } catch (error) {
      if (!['already_exists', 'PreconditionFailed', 'duplicate'].includes(String(error?.code || ""))) {
        const terminal = markWebDavMoveRetry(journal, error, now);
        return { pending: !terminal, terminal, error };
      }
    }
    journal.cloud.destinationUploaded = true;
    journal.completedOperations.push("cloud.destination.upload");
    webDavCloudTransition(journal, "destination_uploaded", new Date(now).toISOString(), { failureCategory: null });
    writeWebDavMoveJournal(journal);
  }
  if (!journal.cloud.lastAttemptAt) {
    journal.cloud.attempts = Math.max(1, Number(journal.cloud.attempts) || 0);
    journal.cloud.lastAttemptAt = new Date(now).toISOString();
    writeWebDavMoveJournal(journal);
  }
  if (!journal.cloud.sourceRemoved) {
    webDavCloudTransition(journal, "source_delete_intent", new Date(now).toISOString(), { failureCategory: null });
    writeWebDavMoveJournal(journal);
    webDavCloudTransition(journal, "source_delete_uncertain", new Date(now).toISOString());
    writeWebDavMoveJournal(journal);
    try {
      await deleteFileFromCloud(folderId, sourceName, "uploads");
    } catch (error) {
      if (webDavCloudFailureCategory(error) === "source_already_absent") {
        // Deleting an already-absent source is the idempotent success case.
      } else {
        const terminal = markWebDavMoveRetry(journal, error, now);
        return { pending: !terminal, terminal, error };
      }
    }
    journal.cloud.sourceRemoved = true;
    journal.completedOperations.push("cloud.source.remove");
    webDavCloudTransition(journal, "completed", new Date(now).toISOString(), { completedAt: new Date(now).toISOString(), nextAttemptAt: null, failureCategory: null, leaseToken: null, leaseUntil: null });
    writeWebDavMoveJournal(journal);
  }
  return { pending: false };
}

async function resumeWebDavMoveCloudJournals() {
  if (webDavReconciliationRunning || !fs.existsSync(WEBDAV_MOVE_JOURNAL_DIR)) return;
  webDavReconciliationRunning = true;
  try {
    for (const name of fs.readdirSync(WEBDAV_MOVE_JOURNAL_DIR).filter((entry) => /^rootark-webdav-move-[a-f0-9-]{36}\.json$/i.test(entry))) {
      const journalPath = path.join(WEBDAV_MOVE_JOURNAL_DIR, name);
      let journal;
      try { journal = readWebDavMoveJournal(journalPath); } catch { continue; }
      if (!isSafeWebDavMoveJournal(journal)) continue;
      const claim = claimWebDavMoveJournal(journal);
      if (!claim) continue;
      try {
        const result = await reconcileWebDavMoveCloud(claim.journal, { claimToken: claim.token });
        if (!result.pending && !result.terminal) {
          auditLog("webdav.move.reconciliation.completed", { username: "system", role: "system" }, { type: "webdav_move", id: claim.journal.transactionId }, "reconcile", "success", { attempts: claim.journal.cloud.attempts });
          finalizeWebDavMoveJournal(claim.journal);
        } else if (result.terminal) {
          auditLog("webdav.move.reconciliation.terminal", { username: "system", role: "system" }, { type: "webdav_move", id: claim.journal.transactionId }, "reconcile", "failure", { category: claim.journal.cloud.failureCategory, attempts: claim.journal.cloud.attempts });
        } else {
          auditLog("webdav.move.reconciliation.retry", { username: "system", role: "system" }, { type: "webdav_move", id: claim.journal.transactionId }, "reconcile", "pending", { category: claim.journal.cloud.failureCategory, attempts: claim.journal.cloud.attempts });
        }
      } catch (error) {
        try { markWebDavMoveRetry(readWebDavMoveJournal(journalPath), error); } catch {}
      } finally {
        releaseWebDavMoveClaim(claim);
      }
    }
  } finally {
    webDavReconciliationRunning = false;
  }
}

async function handleWebDavMove(req, res, segments, lockHeld = false) {
  if (!WEBDAV_ALLOW_MOVE) return res.status(405).send("MOVE is disabled for WebDAV MVP");
  if (!req.user?.permissions?.upload) return res.status(403).send("Upload permission required");
  const source = await resolveWebDavTarget(req, res, segments);
  if (res.headersSent) return;
  const destinationSegments = getWebDavMoveDestination(req);
  const destination = destinationSegments && getWebDavUploadTarget(req, destinationSegments);
  if (!source || source.type !== "file" || !destination) return res.status(409).send("Invalid MOVE target");
  if (!lockHeld) {
    return runCloudMoveLifecycleMutation(source.folder.id, destination.folder.id, source.name, async () => {
      if (res.headersSent) return;
      return handleWebDavMove(req, res, segments, true);
    }, res);
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentSource = getFolderById(source.folder.id);
  const currentDestination = getFolderById(destination.folder.id);
  if (!currentSource || !currentDestination || !hasFolderAccess(req, currentSource) || !hasFolderAccess(req, currentDestination) || !hasFileEditAccess(req, currentSource, source.name)) return res.status(403).send("Permission denied");
  if (!req.user.permissions?.upload || !isFolderAvailable(currentSource.id) || !isFolderAvailable(currentDestination.id) || isFileInTrash(currentSource.id, source.name)) return res.status(404).send("Not found");
  if (source.folder.id !== destination.folder.id) return res.status(403).send("Cross-folder MOVE is not supported");
  if (!hasFileEditAccess(req, source.folder, source.name)) return res.status(403).send("Permission denied");
  if (source.name === destination.fileName) return res.status(403).send("Source and destination are identical");
  const destinationPath = path.join(source.folder.uploadDir, destination.fileName);
  if (!isSafeChildPath(source.folder.uploadDir, source.filePath) || !isSafeChildPath(source.folder.uploadDir, destinationPath)) return res.status(409).send("Invalid MOVE target");
  const overwrite = String(req.headers.overwrite || "F").toUpperCase() === "T";
  const destinationExists = isExistingFile(destinationPath);
  if (destinationExists && !overwrite) return res.status(412).send("Destination exists");
  const transactionId = crypto.randomUUID();
  let journal = {
    version: 1,
    transactionId,
    phase: "prepared",
    journalPath: path.join(WEBDAV_MOVE_JOURNAL_DIR, `rootark-webdav-move-${transactionId}.json`),
    sourcePath: path.resolve(source.filePath),
    destinationPath: path.resolve(destinationPath),
    stagePath: path.resolve(source.folder.uploadDir, `.rootark-move-${transactionId}.source`),
    destinationBackupPath: path.resolve(source.folder.uploadDir, `.rootark-move-${transactionId}.destination`),
    destinationExisted: destinationExists,
    replacementInstalled: false,
    pendingOperation: null,
    sourceIdentity: webDavMoveFileIdentity(source.filePath),
    destinationIdentity: webDavMoveFileIdentity(destinationPath),
    completedOperations: [],
    startedAt: new Date().toISOString(),
  };
  const metadataSnapshot = persistWebDavMoveMetadataSnapshot(transactionId, snapshotWebDavMoveMetadata());
  journal.metadata = metadataSnapshot;
  journal.cloud = {
    operationId: transactionId,
    provider: CLOUD_STORAGE_PROVIDER,
    folderId: source.folder.id,
    sourceName: source.name,
    destinationName: destination.fileName,
    destinationUploaded: false,
    sourceRemoved: false,
    state: "queued",
    attempts: 0,
    maxAttempts: WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS,
    lastAttemptAt: null,
    nextAttemptAt: null,
    leaseToken: null,
    leaseUntil: null,
    failureCategory: null,
    completedAt: null,
    terminalAt: null,
    transitions: [{ state: "queued", at: new Date().toISOString() }],
  };
  if (!isSafeWebDavMoveJournal(journal)) return res.status(409).send("Invalid MOVE target");
  const requestedFailure = process.env.WEBDAV_MOVE_FAIL_AFTER;
  let stepNumber = 0;
  const step = (name, phase) => {
    stepNumber += 1;
    journal.pendingOperation = null;
    journal.phase = phase;
    journal.completedOperations.push(name);
    writeWebDavMoveJournal(journal);
    if (requestedFailure !== undefined && (String(requestedFailure) === name || Number(requestedFailure) === stepNumber)) {
      const error = new Error(`Falha injetada MOVE: ${name}`);
      error.code = "WEBDAV_MOVE_INJECTED_FAILURE";
      throw error;
    }
  };

  try {
    writeWebDavMoveJournal(journal);
    beginWebDavMoveLocalIntent(journal, "source.stage", "source_stage_intent");
    fs.renameSync(source.filePath, journal.stagePath);
    step("source.stage", "source_staged");
    if (destinationExists) {
      beginWebDavMoveLocalIntent(journal, "destination.preserve", "destination_preserve_intent");
      fs.renameSync(destinationPath, journal.destinationBackupPath);
      step("destination.preserve", "destination_preserved");
    }
    beginWebDavMoveLocalIntent(journal, "replacement.install", "replacement_install_intent");
    fs.renameSync(journal.stagePath, destinationPath);
    journal.replacementInstalled = true;
    step("replacement.install", "replacement_installed");
    beginWebDavMoveLocalIntent(journal, "metadata.public_links", "metadata_public_links_intent");
    renamePublicLinksForFile(source.name, destination.fileName, source.folder.id);
    step("metadata.public_links", "metadata_updating");
    beginWebDavMoveLocalIntent(journal, "metadata.permissions", "metadata_permissions_intent");
    renameFilePermission(source.folder.id, source.name, destination.fileName);
    step("metadata.permissions", "metadata_updating");
    beginWebDavMoveLocalIntent(journal, "metadata.expirations", "metadata_expirations_intent");
    renameFileExpiration(source.folder.id, source.name, destination.fileName);
    step("metadata.expirations", "metadata_updating");
    beginWebDavMoveLocalIntent(journal, "metadata.versions", "metadata_versions_intent");
    renameFileVersions(source.folder.id, source.name, destination.fileName);
    step("metadata.versions", "metadata_updating");
    beginWebDavMoveLocalIntent(journal, "metadata.encrypted", "metadata_encrypted_intent");
    renameEncryptedMetadata(source.folder.id, source.name, destination.fileName);
    step("metadata.encrypted", "metadata_updating");
    journal.phase = "metadata_installed";
    journal.completedOperations.push("metadata.commit");
    writeWebDavMoveJournal(journal);
    const cloudClaim = claimWebDavMoveJournal(journal, Date.now(), `initial:${transactionId}`);
    if (!cloudClaim) throw Object.assign(new Error("MOVE cloud reconciliation is already claimed"), { code: "WEBDAV_MOVE_CLAIM_BUSY" });
    journal = cloudClaim.journal;
    let cloudResult;
    try {
      cloudResult = await reconcileWebDavMoveCloud(journal, { claimToken: cloudClaim.token });
    } finally {
      releaseWebDavMoveClaim(cloudClaim);
    }
    if (cloudResult.pending) {
      auditLog("webdav.move.reconciliation.queued", getAuditActor(req), { type: "file", id: destination.fileName }, "move", "pending", { folderId: source.folder.id, overwrite, transactionId });
      return res.status(202).json({ status: "pending", transactionId, fileName: destination.fileName });
    }
    if (cloudResult.terminal) {
      auditLog("webdav.move.reconciliation.terminal", getAuditActor(req), { type: "file", id: destination.fileName }, "move", "failure", { transactionId, category: journal.cloud.failureCategory, attempts: journal.cloud.attempts });
      return res.status(503).json({ status: "terminal_reconciliation_failure", transactionId, fileName: destination.fileName });
    }
    journal.phase = "committed";
    journal.completedOperations.push("move.commit");
    finalizeWebDavMoveJournal(journal);
    auditLog("webdav.move", getAuditActor(req), { type: "file", id: destination.fileName }, "move", "success", { folderId: source.folder.id, overwrite });
    return res.status(destinationExists ? 204 : 201).end();
  } catch (error) {
    const cloudReconciliationPending = Boolean(journal.cloud?.destinationUploaded && !journal.cloud?.sourceRemoved) || shouldPreserveWebDavMoveForCloud(journal);
    if (!cloudReconciliationPending && !["committed", "cloud_source_removal_pending", "cloud_complete", "terminal_reconciliation_failure"].includes(journal.phase)) {
      try { journal.phase = "rolling_back"; writeWebDavMoveJournal(journal); } catch {}
      try { restoreWebDavMoveMetadata(metadataSnapshot); } catch {}
      try { rollbackWebDavMoveJournal(journal); } catch (rollbackError) {
        try { journal.phase = "terminal_reconciliation_failure"; journal.cloud.lastFailureCategory = "local_rollback_failed"; writeWebDavMoveJournal(journal); } catch {}
      }
    } else if (!cloudReconciliationPending && !["terminal_reconciliation_failure"].includes(journal.phase)) {
      try { finalizeWebDavMoveJournal(journal); } catch {}
    }
    auditLog("webdav.error", getAuditActor(req), { type: "webdav", id: getSafeWebDavAuditPath(req) }, "move", "failure", { error: error.message, path: getSafeWebDavAuditPath(req) });
    if (cloudReconciliationPending) return res.status(202).json({ status: journal.cloud.state || "retry_wait", transactionId, fileName: destination.fileName });
    return res.status(500).send("MOVE failed");
  }
}

function sendWebDavOptions(req, res) {
  const methods = ["OPTIONS", "PROPFIND", "GET", "HEAD", "PUT", "MKCOL", "LOCK", "UNLOCK"];
  if (WEBDAV_ALLOW_DELETE) methods.push("DELETE");
  if (WEBDAV_ALLOW_MOVE) methods.push("MOVE");
  res.setHeader("DAV", "1");
  res.setHeader("MS-Author-Via", "DAV");
  res.setHeader("Allow", methods.join(", "));
  return res.status(204).end();
}

function registerWebDavRoutes() {
  const requestedZk10Cutover = String(process.env.ROOTARK_ZK10_SYNC_CUTOVER_STRICT || "").trim();
  const strictZk10WebDav = requestedZk10Cutover !== "" && requestedZk10Cutover !== "0"
    && requestedZk10Cutover !== "off";
  // No production account-UUID + independently retained signed authority is
  // bootstrapped into server.js. A strict opt-in must block legacy WebDAV
  // until a real server-owned authority is attached; never trust Basic/JWT.
  const webDavLegacyFence = null;
  // Reconciliation can write/delete cloud objects without a request or a
  // verified owner lease. A strict cutover therefore suspends this entire
  // legacy background path pending an independently guarded job protocol.
  if (!strictZk10WebDav) {
    recoverWebDavMoveJournals();
    resumeWebDavMoveCloudJournals().catch((error) => console.error("[webdav] cloud reconciliation: ", sanitizeLogValue(error.message)));
    if (!webDavReconciliationTimer) {
      webDavReconciliationTimer = setInterval(() => resumeWebDavMoveCloudJournals().catch((error) => console.error("[webdav] cloud reconciliation: ", sanitizeLogValue(error.message))), WEBDAV_MOVE_RECONCILIATION_INTERVAL_MS);
      server.once("close", () => clearInterval(webDavReconciliationTimer));
    }
  }
  app.get("/webdav/moves/:transactionId/status", authenticate, requirePermission("upload"), (req, res) =>
    runZk10LegacyWebDavOperation({ req, res, strict: strictZk10WebDav,
      legacyCutoverFence: webDavLegacyFence, operation: "webdav:status" }, () => {
      const transactionId = canonicalWebDavMoveTransactionId(req.params.transactionId);
      if (!transactionId) return res.status(404).send("Not found");
      const journalPath = webDavMoveJournalPath(transactionId);
      if (!fs.existsSync(journalPath)) return res.status(404).send("Not found");
      let journal;
      try { journal = readWebDavMoveJournal(journalPath); } catch { return res.status(409).send("Status unavailable"); }
      if (!isSafeWebDavMoveJournal(journal)) return res.status(409).send("Status unavailable");
      const cloud = journal.cloud || {};
      return res.json({ transactionId: journal.transactionId, phase: journal.phase, state: cloud.state || journal.phase, provider: cloud.provider || null, attempts: cloud.attempts || 0, maxAttempts: cloud.maxAttempts || WEBDAV_MOVE_RECONCILIATION_MAX_ATTEMPTS, lastAttemptAt: cloud.lastAttemptAt || null, nextAttemptAt: cloud.nextAttemptAt || null, failureCategory: cloud.failureCategory || null, completedAt: cloud.completedAt || null, terminalAt: cloud.terminalAt || null, transitions: Array.isArray(cloud.transitions) ? cloud.transitions : [] });
    }));
  const handler = async (req, res) => {
    try {
      if (req.method === "OPTIONS") return sendWebDavOptions(req, res);
      if (req.headers.origin && req.headers.origin !== getExpectedOrigin(req)) return res.status(403).send("Origin denied");
      if (!await authenticateWebDavRequest(req, res)) return;

      return await runZk10LegacyWebDavOperation({ req, res,
        strict: strictZk10WebDav, legacyCutoverFence: webDavLegacyFence,
        operation: `webdav:${req.method.toLowerCase()}` }, async () => {
          const segments = parseWebDavSegments(req);
          if (!segments) return res.status(404).send("Not found");

          if (req.method === "PROPFIND") return webDavPropfindRateLimit(req, res, (error) => {
            const sendFailure = (failure) => {
              auditLog("webdav.error", getAuditActor(req), { type: "webdav", id: getSafeWebDavAuditPath(req) }, req.method, "failure", {
                error: failure.message,
                path: getSafeWebDavAuditPath(req),
              });
              return res.status(failure.message.includes("Caminho WebDAV") ? 400 : 500).send("WebDAV request failed");
            };
            if (error) return sendFailure(error);
            return sendWebDavPropfind(req, res, segments).catch(sendFailure);
          });
          if (req.method === "GET") return sendWebDavFile(req, res, segments, false);
          if (req.method === "HEAD") return sendWebDavFile(req, res, segments, true);
          if (req.method === "PUT") return handleWebDavPut(req, res, segments);
          if (req.method === "MKCOL") return handleWebDavMkcol(req, res, segments);

          if (req.method === "DELETE") {
            auditLog("webdav.delete", getAuditActor(req), { type: "webdav", id: getSafeWebDavAuditPath(req) }, "delete", "failure", {
              reason: WEBDAV_ALLOW_DELETE ? "not_implemented" : "disabled",
            });
            return res.status(405).send("DELETE is disabled for WebDAV MVP");
          }

          if (req.method === "MOVE") return handleWebDavMove(req, res, segments);
          if (req.method === "LOCK" || req.method === "UNLOCK") return res.status(501).send("WebDAV locking is not supported in this MVP");
          return res.status(405).send("Method not allowed");
      });
    } catch (error) {
      auditLog("webdav.error", getAuditActor(req, "anonymous"), { type: "webdav", id: getSafeWebDavAuditPath(req) }, req.method, "failure", {
        error: error.message,
        path: getSafeWebDavAuditPath(req),
      });
      return res.status(error.message.includes("Caminho WebDAV") ? 400 : 500).send("WebDAV request failed");
    }
  };

  app.all(WEBDAV_PATH, handler);
  app.all(`${WEBDAV_PATH}/*splat`, handler);
  if (Number(String(require("express/package.json").version).split(".")[0]) < 5) {
    app.all(`${WEBDAV_PATH}/*`, handler);
  }
  app.use((error, req, res, next) => {
    const requestPath = String(req.originalUrl || req.url || "").split("?", 1)[0];
    if (!(error instanceof URIError) || res.headersSent
      || (requestPath !== WEBDAV_PATH && !requestPath.startsWith(`${WEBDAV_PATH}/`))) {
      return next(error);
    }
    auditLog("webdav.error", getAuditActor(req, "anonymous"), { type: "webdav", id: WEBDAV_PATH },
      req.method, "failure", { error: "malformed_path_encoding" });
    return res.status(400).send("WebDAV request failed");
  });
}

function parseSearchBoolean(value) {
  if (value === undefined || value === null || value === "") return null;
  const normalized = String(value).trim().toLowerCase();
  if (["true", "1", "yes", "sim"].includes(normalized)) return true;
  if (["false", "0", "no", "nao", "não"].includes(normalized)) return false;
  return null;
}

function parseSearchNumber(value) {
  if (value === undefined || value === null || value === "") return null;
  const number = Number(value);
  return Number.isFinite(number) && number >= 0 ? number : null;
}

function parseSearchDate(value, endOfDay = false) {
  if (!value) return null;
  const raw = String(value).trim();
  if (!/^\d{4}-\d{2}-\d{2}$/.test(raw) && Number.isNaN(Date.parse(raw))) return null;
  const date = /^\d{4}-\d{2}-\d{2}$/.test(raw) ? new Date(`${raw}T${endOfDay ? "23:59:59.999" : "00:00:00.000"}`) : new Date(raw);
  return Number.isNaN(date.getTime()) ? null : date;
}

function normalizeSearchExtension(value) {
  if (!value) return "";
  const normalized = String(value).trim().toLowerCase().replace(/^\.+/, "");
  if (!normalized || !/^[a-z0-9]{1,16}$/.test(normalized)) return "";
  return `.${normalized}`;
}

function isDateWithinRange(file, startDate, endDate) {
  if (!startDate && !endDate) return true;
  const candidates = [file.uploadedAt, file.modifiedAt].filter(Boolean).map((date) => new Date(date)).filter((date) => !Number.isNaN(date.getTime()));
  if (!candidates.length) return false;
  return candidates.some((date) => (!startDate || date >= startDate) && (!endDate || date <= endDate));
}

function getSearchFolders(req, rawFolderId) {
  const folderId = String(rawFolderId || ROOT_FOLDER_ID);
  if (["all", "global", "*"].includes(folderId.toLowerCase())) {
    const entries = loadFilePermissions();
    return loadFolders()
      .filter((folder) => !folder.deletedAt && hasFolderAccess(req, folder, entries))
      .map((folder) => ({ ...folder, ...ensureFolderDirectories(folder.id) }));
  }

  const folder = getFolderById(folderId);
  return folder && !folder.deletedAt && hasFolderAccess(req, folder) ? [{ ...folder, ...ensureFolderDirectories(folder.id) }] : null;
}

function filterSearchResults(files, filters) {
  return files.filter((file) => {
    if (filters.q && !file.name.toLowerCase().includes(filters.q)) return false;
    if (filters.extension && path.extname(file.name).toLowerCase() !== filters.extension) return false;
    if (filters.minSize !== null && file.size < filters.minSize) return false;
    if (filters.maxSize !== null && file.size > filters.maxSize) return false;
    if (filters.owner && !String(file.owner || file.uploadedBy || "").toLowerCase().includes(filters.owner)) return false;
    if (filters.isShared !== null && Boolean(file.isShared) !== filters.isShared) return false;
    if (filters.isEncrypted !== null && Boolean(file.isEncrypted) !== filters.isEncrypted) return false;
    if (!isDateWithinRange(file, filters.startDate, filters.endDate)) return false;
    return true;
  });
}

function sortSearchResults(files, sortBy, sortOrder) {
  const direction = sortOrder === "desc" ? -1 : 1;
  const sorted = files.slice();
  sorted.sort((left, right) => {
    if (sortBy === "size") return ((left.size || 0) - (right.size || 0)) * direction;
    if (sortBy === "date") {
      const leftDate = new Date(left.modifiedAt || left.uploadedAt || 0).getTime() || 0;
      const rightDate = new Date(right.modifiedAt || right.uploadedAt || 0).getTime() || 0;
      return (leftDate - rightDate) * direction;
    }
    return left.name.localeCompare(right.name, "pt-BR", { sensitivity: "base" }) * direction;
  });
  return sorted;
}

app.get("/list", fileListRateLimit, authenticate, requirePermission("listFiles"), async (req, res) => {
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  try {
    const visibleFiles = await listVisibleFilesForFolder(req, folder);
    res.json(visibleFiles);
  } catch (error) {
    res.status(500).json({ error: "Erro ao listar" });
  }
});

// Issue #63: ordinary FTS contains only server-readable basenames. Protected
// filenames are searched by the authorized client and never matched by name here.
// Any index failure or zero FTS hits falls back to the ordinary visibility scan.
async function listSearchVisibleFiles(req, folder, caches, filters) {
  const q = filters.q;
  // Only a name predicate (query or extension) excludes protected names; a sort or
  // metadata filter compares no name, and /list already returns the same entries.
  const matchesName = Boolean(q || filters.extension);
  if (!q || !shouldUseDatabase() || !fileSearchIndexRepository.buildMatchQuery(q)) {
    const visible = await listVisibleFilesForFolder(req, folder, caches);
    return matchesName ? visible.filter((file) => file?.isEncrypted !== true) : visible;
  }

  const files = await listFilesWithCloudDetails(folder.uploadDir, folder.id, "uploads");
  const isProtected = (name) => Boolean(getEncryptedFileMetadata(folder.id, name, caches.encryptedFiles));
  let candidateNames = null;
  try {
    fileSearchIndexRepository.syncFolder(folder.id, files.map((file) => file.name), isProtected);
    const SEARCH_HIT_LIMIT = 50000;
    const hits = fileSearchIndexRepository.search(q, SEARCH_HIT_LIMIT, folder.id);
    // A truncated hit list could drop real matches, so fall back to the full scan.
    if (hits.length && hits.length < SEARCH_HIT_LIMIT) {
      candidateNames = new Set(hits.map((hit) => hit.fileName));
    }
  } catch {
    candidateNames = null;
  }

  const selected = candidateNames ? files.filter((file) => candidateNames.has(file.name)) : files;
  caches.fileExpirations = loadFileExpirations();
  return selected.filter((file) => !isProtected(file.name))
    .map((file) => buildVisibleFileEntry(req, folder, file, caches))
    .filter((file) => file && file.isEncrypted !== true);
}

async function handleFileSearch(req, res) {
  const foldersToSearch = getSearchFolders(req, req.query.folderId);
  if (!foldersToSearch) return res.status(403).json({ error: "Acesso negado a esta pasta" });

  const sortBy = ["name", "size", "date"].includes(String(req.query.sortBy || "").toLowerCase()) ? String(req.query.sortBy).toLowerCase() : "name";
  const sortOrder = String(req.query.sortOrder || "asc").toLowerCase() === "desc" ? "desc" : "asc";
  const filters = {
    q: String(req.query.q || "").trim().toLowerCase().slice(0, 120),
    extension: normalizeSearchExtension(req.query.extension),
    minSize: parseSearchNumber(req.query.minSize),
    maxSize: parseSearchNumber(req.query.maxSize),
    startDate: parseSearchDate(req.query.startDate),
    endDate: parseSearchDate(req.query.endDate, true),
    owner: String(req.query.owner || "").trim().toLowerCase().slice(0, 80),
    isShared: parseSearchBoolean(req.query.isShared),
    isEncrypted: parseSearchBoolean(req.query.isEncrypted),
  };

  try {
    const caches = getFileListCaches();
    const lists = await Promise.all(foldersToSearch.map((folder) => listSearchVisibleFiles(req, folder, caches, filters).catch(() => [])));
    const results = sortSearchResults(filterSearchResults(lists.flat(), filters), sortBy, sortOrder);
    res.json(results);
  } catch (error) {
    res.status(500).json({ error: "Erro ao buscar arquivos" });
  }
}

app.get("/versions/:filename", versionsRateLimit, authenticate, requirePermission("listFiles"), (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (isFileInTrash(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  const filePath = path.join(folder.uploadDir, name);
  if (!isExistingFile(filePath)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  if (!hasFileAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  const history = getVersionHistory(folder.id, name);
  const owner = normalizeFilePermissionEntry(getFilePermissionEntry(folder.id, name)).owner;
  res.json({
    folderId: folder.id,
    fileName: name,
    currentVersion: history.currentVersion,
    canDeleteVersions: Boolean(req.user?.permissions?.delete && (owner === req.user?.username || managesUnowned(req, owner))),
    canRestore: hasFileEditAccess(req, folder, name),
    versions: history.versions.slice().sort((a, b) => b.version - a.version),
    actionHistory: getActionHistoryForFile(folder.id, name),
  });
});


function denyStrictLegacyVersionMutation(res) {
  // JWT permissions do not establish an owner-signed account-wide cutover.
  // Recheck after every asynchronous boundary and before local/cloud writes.
  if (!isZk10LegacyBackupStrict()) return false;
  res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  });
  return true;
}
app.post("/versions/:filename/initialize", versionsRateLimit, authenticate, requirePermission("listFiles"), async (req, res) => {
  if (denyStrictLegacyVersionMutation(res)) return;
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;
  if (!rawName || name !== rawName) return res.status(400).json({ error: "Nome de arquivo invalido" });
  if (isFileInTrash(folder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (!hasFileAccess(req, folder, name)) return res.status(403).json({ error: "Acesso negado a este arquivo" });
  const filePath = path.join(folder.uploadDir, name);
  if (!isExistingFile(filePath)) {
    if (!isCloudStorageEnabled()) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!consumeCloudMetadataRateLimit(req, res)) return;
    await ensureCloudFileCached(folder.id, name, filePath, "uploads",
      () => !isFileInTrash(folder.id, name) && !isZk10LegacyBackupStrict());
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name)) return res.status(403).json({ error: "Acesso negado a este arquivo" });
  if (!isFolderAvailable(currentFolder.id) || isFileInTrash(currentFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (isFileExpired(currentFolder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (!isExistingFile(filePath)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (denyStrictLegacyVersionMutation(res)) return;
  const currentFolderWithPaths = { ...currentFolder, ...ensureFolderDirectories(currentFolder.id) };
  const { history } = ensureVersionHistory(currentFolderWithPaths, name, normalizeFilePermissionEntry(getFilePermissionEntry(currentFolder.id, name)).owner, "Versao inicial");
  return res.json({ folderId: folder.id, fileName: name, currentVersion: history.currentVersion });
});

app.get("/download/:filename/v/:version", authenticate, requirePermission("listFiles"), async (req, res) => {
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const versionNumber = Number(req.params.version);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName || !Number.isInteger(versionNumber) || versionNumber < 1) {
    return res.status(400).json({ error: "Versao invalida" });
  }

  if (isFileInTrash(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  if (!hasFileAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Download de versoes criptografadas exige a versao atual da rota segura" });
  }

  const target = getVersionFilePath(folder, name, versionNumber);
  // Deny a suppressed archive alias before reporting missing metadata, so
  // protected source existence cannot leak through a differing 409 response.
  if (target?.version?.storedAs
    && isRestoreProviderOrphanDenied(req, folder.id, target.version.storedAs)) {
    return res.status(403).json({ error: "Acesso negado a esta versao" });
  }
  // Cache rehydration can replace the local file timestamp. Only the pinned
  // historical upload date may become the Last-Modified response header.
  const storedUploadedAt = target?.version?.uploadedAt;
  if (target && (typeof storedUploadedAt !== "string"
    || !Number.isFinite(Date.parse(storedUploadedAt)))) {
    return res.status(409).json({ error: "Metadados historicos da versao indisponiveis" });
  }
  if (target?.version?.storedAs) {
    if (isRestoreProviderOrphanDenied(req, folder.id, target.version.storedAs)) return res.status(403).json({ error: "Acesso negado a esta versao" });
    await ensureCloudFileCached(folder.id, target.version.storedAs, target.filePath, "uploads", () => !isFileInTrash(folder.id, name), name);
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  if (target?.version?.storedAs && isRestoreProviderOrphanDenied(req, folder.id, target.version.storedAs)) return res.status(403).json({ error: "Acesso negado a esta versao" });
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name)) return res.status(403).json({ error: "Acesso negado a este arquivo" });
  if (getEncryptedFileMetadata(folder.id, name)) return res.status(403).json({ error: "Download de versoes criptografadas exige a versao atual da rota segura" });
  if (!isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (isFileInTrash(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!target || !isExistingFile(target.filePath)) {
    return res.status(404).json({ error: "Versao nao encontrada" });
  }

  sendOptimizedFile(req, res, target.filePath, name, "attachment", {
    includeLastModified: true, lastModified: new Date(storedUploadedAt).toUTCString(),
  });
});

app.post("/version-open-token", versionOpenTokenRateLimit, authenticate, requirePermission("listFiles"), async (req, res) => {
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const versionNumber = Number(req.body.version);
  const folder = getReadableFolderOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName || !Number.isInteger(versionNumber) || versionNumber < 1) {
    return res.status(400).json({ error: "Versao invalida" });
  }

  if (isFileInTrash(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }

  if (!hasFileAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Download de versoes criptografadas exige a versao atual da rota segura" });
  }

  const target = getVersionFilePath(folder, name, versionNumber);
  if (target?.version?.storedAs) {
    if (restoreProviderOrphans.isSuppressed(folder.id, target.version.storedAs) && !canManageAccess(req)) return res.status(403).json({ error: "Acesso negado a esta versao" });
    if (isCloudStorageEnabled() && !isExistingFile(target.filePath) && !consumeCloudMetadataRateLimit(req, res)) return;
    await ensureCloudFileCached(folder.id, target.version.storedAs, target.filePath, "uploads", () => !isFileInTrash(folder.id, name), name);
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  if (target?.version?.storedAs && restoreProviderOrphans.isSuppressed(folder.id, target.version.storedAs) && !canManageAccess(req)) return res.status(403).json({ error: "Acesso negado a esta versao" });
  const currentFolder = getFolderById(folder.id);
  if (!currentFolder || !hasFolderAccess(req, currentFolder)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (!req.user?.permissions?.listFiles || !hasFileAccess(req, currentFolder, name)) return res.status(403).json({ error: "Acesso negado a este arquivo" });
  if (getEncryptedFileMetadata(folder.id, name)) return res.status(403).json({ error: "Download de versoes criptografadas exige a versao atual da rota segura" });
  if (!isFolderAvailable(folder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
  if (isFileExpired(folder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
  if (isFileInTrash(folder.id, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!target || !isExistingFile(target.filePath)) {
    return res.status(404).json({ error: "Versao nao encontrada" });
  }

  const managerReviewUsername = target?.version?.storedAs && restoreProviderOrphans.isSuppressed(folder.id, target.version.storedAs)
    ? req.user.username
    : null;
  const openToken = createOpenFileToken(folder.id, name, {
    filePath: target.filePath,
    downloadName: name,
    cloudFileName: target.version.storedAs,
    managerReviewUsername,
  });

  res.json({
    downloadUrl: `/open-file/${openToken}/${encodeURIComponent(name)}?download=1`,
    expiresAt: new Date(Date.now() + OPEN_FILE_TOKEN_TTL_MS).toISOString(),
  });
});

app.post("/restore/:filename/v/:version", authenticate, async (req, res) => {
  if (denyStrictLegacyVersionMutation(res)) return;
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const versionNumber = Number(req.params.version);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName || !Number.isInteger(versionNumber) || versionNumber < 1) {
    return res.status(400).json({ error: "Versao invalida" });
  }

  if (isFileInTrash(folder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (!hasFileEditAccess(req, folder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
    if (denyStrictLegacyVersionMutation(res)) return;
    if (!refreshAuthenticatedUser(req, res)) return;
    let currentFolder = getReadableFolderOrRespond(req, res, folder.id);
    if (!currentFolder) return;
    if (isFileInTrash(currentFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (isFileExpired(currentFolder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
    if (!hasFileEditAccess(req, currentFolder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });

    const entries = loadFileVersions();
    const key = getFileVersionKey(currentFolder.id, name);
    const history = normalizeVersionHistory(entries[key]);
    const target = history.versions.find((item) => item.version === versionNumber);
    if (!target) return res.status(404).json({ error: "Versao nao encontrada" });
    if (versionNumber === history.currentVersion) return res.status(400).json({ error: "Esta versao ja e a atual" });
    if (isRestoreProviderOrphanDenied(req, currentFolder.id, target.storedAs)) return res.status(403).json({ error: "Acesso negado a esta versao" });
    if (isCloudStorageEnabled() && !consumeCloudMetadataRateLimit(req, res)) return;

    const currentPath = path.join(currentFolder.uploadDir, name);
    const targetPath = path.join(currentFolder.uploadDir, target.storedAs);
    await ensureCloudFileCached(currentFolder.id, name, currentPath, "uploads",
      () => !isFileInTrash(currentFolder.id, name) && !isZk10LegacyBackupStrict());
    if (isRestoreProviderOrphanDenied(req, currentFolder.id, target.storedAs)) return res.status(403).json({ error: "Acesso negado a esta versao" });
    await ensureCloudFileCached(currentFolder.id, target.storedAs, targetPath, "uploads",
      () => !isFileInTrash(currentFolder.id, name) && !isZk10LegacyBackupStrict(), name);
    if (isRestoreProviderOrphanDenied(req, currentFolder.id, target.storedAs)) return res.status(403).json({ error: "Acesso negado a esta versao" });
    if (!refreshAuthenticatedUser(req, res)) return;
    currentFolder = getReadableFolderOrRespond(req, res, currentFolder.id);
    if (!currentFolder) return;
    if (!req.user?.permissions?.listFiles || !hasFileEditAccess(req, currentFolder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (!isFolderAvailable(currentFolder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (isFileExpired(currentFolder.id, name)) return res.status(410).json({ error: "Arquivo expirado" });
    if (isFileInTrash(currentFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!isExistingFile(currentPath) || !isExistingFile(targetPath)) return res.status(404).json({ error: "Arquivo da versao nao encontrado" });
    if (denyStrictLegacyVersionMutation(res)) return;

    let restoreStagePath = null;
    let archivedPath = null;
    let currentArchived = false;
    let restoredCurrentInstalled = false;
    let localRestoreCommitted = false;
    let cloudMutationPreparation = null;
    let cloudPrunePreparation = null;
    try {
      const oldCurrentVersion = history.currentVersion;
      const archivedName = getStoredVersionName(name, oldCurrentVersion);
      archivedPath = path.join(currentFolder.uploadDir, archivedName);
      if (fs.existsSync(archivedPath)) return res.status(409).json({ error: "Arquivo de versao atual ja existe" });
      if (denyStrictLegacyVersionMutation(res)) return;
      const projectedNewVersion = oldCurrentVersion + 1;
      if (isCloudStorageEnabled()) {
        cloudMutationPreparation = prepareCloudUploadMutations(currentFolder.id, getRestoredVersionCloudMutationNames(
          currentFolder,
          name,
          key,
          history,
          archivedName,
          projectedNewVersion,
          fs.statSync(targetPath).size,
          fs.statSync(currentPath).size,
        ));
      }
      restoreStagePath = path.join(currentFolder.uploadDir, `.rootark-restore-${crypto.randomBytes(12).toString("hex")}.tmp`);
      fs.copyFileSync(targetPath, restoreStagePath, fs.constants.COPYFILE_EXCL);
      fs.renameSync(currentPath, archivedPath);
      currentArchived = true;
      fs.renameSync(restoreStagePath, currentPath);
      restoreStagePath = null;
      restoredCurrentInstalled = true;
      for (const version of history.versions) {
        if (version.version === oldCurrentVersion) {
          version.storedAs = archivedName;
          version.size = fs.statSync(archivedPath).size;
        }
      }
      const stats = fs.statSync(currentPath);
      const newVersion = projectedNewVersion;
      history.currentVersion = newVersion;
      history.versions.push({
        version: newVersion,
        storedAs: name,
        uploadedBy: req.user.username,
        uploadedAt: new Date().toISOString(),
        size: stats.size,
        comment: `Restaurado da versao ${versionNumber}`,
      });
      entries[key] = history;
      const prunedStoredNames = pruneFileVersions(entries, key);
      cloudPrunePreparation = prepareCloudUploadAbsenceMutations(currentFolder.id, name, prunedStoredNames);
      saveFileVersions(entries, { tolerateLegacyJsonMirrorFailure: true });
      localRestoreCommitted = true;
      deletePrunedFileVersions(currentFolder, key, prunedStoredNames, cloudPrunePreparation?.queued);
      if (cloudMutationPreparation?.queued) processCloudUploadMutationsLater();
      addActionHistory("version_restored", name, req.user.username, { folderId: currentFolder.id, folderName: currentFolder.name, restoredVersion: versionNumber, newVersion });
      logAnalyticsEvent("restore", { filename: name, restoredBy: req.user.username, restoredVersion: versionNumber, newVersion, folderId: currentFolder.id, folderName: currentFolder.name });
      auditLog("file.version.restore", getAuditActor(req), { type: "file", id: name }, "restored", "success", { folderId: currentFolder.id, restoredVersion: versionNumber, newVersion });
      return res.json({ message: "Versao restaurada", version: newVersion, restoredVersion: versionNumber });
    } catch (error) {
      if (!localRestoreCommitted && cloudMutationPreparation) cloudMutationPreparation.rollback();
      if (!localRestoreCommitted && cloudPrunePreparation) cloudPrunePreparation.rollback();
      if (!localRestoreCommitted && currentArchived) {
        try {
          if (restoredCurrentInstalled && isExistingFile(currentPath)) fs.rmSync(currentPath, { force: true });
          if (!isExistingFile(currentPath)) fs.renameSync(archivedPath, currentPath);
        } catch (rollbackError) {
          console.error("Erro ao restaurar arquivo apos falha de versao:", sanitizeLogValue(rollbackError.message));
        }
      }
      if (restoreStagePath) fs.rmSync(restoreStagePath, { force: true });
      console.error("Erro ao restaurar versao:", sanitizeLogValue(error.message));
      return res.status(500).json({ error: "Erro ao restaurar versao" });
    }
  }, res);
});

app.delete("/versions/:filename/v/:version", versionsRateLimit, authenticate, requirePermission("delete"), async (req, res) => {
  if (denyStrictLegacyVersionMutation(res)) return;
  const rawName = typeof req.params.filename === "string" ? req.params.filename.trim() : "";
  const name = path.basename(rawName);
  const versionNumber = Number(req.params.version);
  const folder = getReadableFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;

  if (!rawName || name !== rawName || !Number.isInteger(versionNumber) || versionNumber < 1) {
    return res.status(400).json({ error: "Versao invalida" });
  }

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
    if (denyStrictLegacyVersionMutation(res)) return;
    if (!refreshAuthenticatedUser(req, res)) return;
    if (!req.user?.permissions?.delete) return res.status(403).json({ error: "Permissao negada: delete" });
    const currentFolder = getReadableFolderOrRespond(req, res, folder.id);
    if (!currentFolder) return;
    if (isFileInTrash(currentFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    const owner = normalizeFilePermissionEntry(getFilePermissionEntry(currentFolder.id, name)).owner;
    if (owner !== req.user?.username && !managesUnowned(req, owner)) return res.status(403).json({ error: "Apenas o dono ou admin pode deletar versoes" });

    const entries = loadFileVersions();
    const key = getFileVersionKey(currentFolder.id, name);
    const history = normalizeVersionHistory(entries[key]);
    const target = history.versions.find((item) => item.version === versionNumber);
    if (!target) return res.status(404).json({ error: "Versao nao encontrada" });
    if (versionNumber === history.currentVersion) return res.status(400).json({ error: "A versao atual nao pode ser deletada" });

    if (denyStrictLegacyVersionMutation(res)) return;
    const cloudDeletePreparation = prepareCloudUploadAbsenceMutations(currentFolder.id, name, [target.storedAs]);
    try {
      fs.rmSync(path.join(currentFolder.uploadDir, target.storedAs), { force: true });
    } catch (error) {
      cloudDeletePreparation.rollback();
      throw error;
    }
    history.versions = history.versions.filter((item) => item.version !== versionNumber);
    entries[key] = history;
    saveFileVersions(entries);
    if (cloudDeletePreparation.queued) processCloudUploadMutationsLater();
    addActionHistory("version_deleted", name, req.user.username, { folderId: currentFolder.id, folderName: currentFolder.name, version: versionNumber });
    logAnalyticsEvent("versionDeletion", { filename: name, deletedBy: req.user.username, version: versionNumber, folderId: currentFolder.id, folderName: currentFolder.name });
    auditLog("file.version.delete", getAuditActor(req), { type: "file", id: name }, "deleted", "success", { folderId: currentFolder.id, version: versionNumber });
    return res.json({ message: "Versao deletada" });
  }, res);
});

function canViewActionHistoryEntry(req, entry, permissions = loadFilePermissions()) {
  if (entry?.actor === req.user?.username) return true;
  const details = entry?.details || {};
  const folderIds = [details.folderId, details.fromFolderId, details.toFolderId].filter((id) => typeof id === "string" && id);
  return folderIds.length > 0 && folderIds.every((id) => {
    const folder = getFolderById(id);
    return Boolean(folder) && isFolderAvailable(id) && getFolderGrant(req, folder, permissions).read;
  });
}

app.get("/history", authenticate, requirePermission("listFiles"), (req, res) => {
  try {
    const permissions = loadFilePermissions();
    res.json({ items: loadActionHistory().filter((entry) => canViewActionHistoryEntry(req, entry, permissions)).slice(0, 200) });
  } catch {
    res.status(500).json({ error: "Erro ao carregar historico" });
  }
});

registerAnalyticsRoutes(app, {
  authenticate,
  getActiveUsers,
  getAnalyticsSummary,
  getFileTypes,
  getMostDownloadedFiles,
  getRecentAnalyticsEvents,
  getUploadsByMonth,
  getUploadsByUser,
  requireAnalyticsAccess,
});

registerAuditRoutes(app, {
  auditLog,
  authenticate,
  convertAuditLogsToCSV,
  countBy,
  findSuspiciousIPs,
  getAuditActor,
  getFilteredAuditLogs,
  loadAuditLogs,
  redactAuditLog,
  requireAuditAccess,
});

registerBackupRoutes(app, {
  auditLog,
  authenticate,
  backupService,
  backupCreateRequestBudget: backupCreateRateLimit,
  getAuditActor,
  requireBackupAccess,
  revalidateBackupAccess,
  restoreRequestBudget: backupRestoreRateLimit,
  restoreService,
  waitForRequestQuiescence: (requestLeasePath) => restoreRequestGate.waitForQuiescence(requestLeasePath),
});

registerTrashRoutes(app, {
  addActionHistory,
  auditLog,
  authenticate,
  broadcastDataChanged,
  canManageTrash,
  canRestoreTrashItem,
  canSeeTrashItem,
  deleteCloudTrashItem,
  deleteCloudTrashItemLater,
  processCloudTrashDeletion,
  ensureFolderDirectories,
  getAuditActor,
  getCloudStorageStatus,
  getFolderById,
  getTrashLoaders,
  isTrashEnabled,
  isCloudStorageEnabled,
  requirePermission,
  requireTrashManageAccess,
  refreshAuthenticatedUser,
  revalidateTrashManageAccess,
  runCloudFileLifecycleMutation,
  runCloudFolderLifecycleMutation,
  rootFolderId: ROOT_FOLDER_ID,
  serializeTrashItemForUser,
  listCloudFiles,
  downloadFileFromCloud,
  prepareCloudUploadMutations,
  processCloudUploadMutationsLater,
  trashRepository,
  trashService,
});

const createPublicShare = async (req, res) => {
  const isCapability = req.route.path === "/share/capabilities";
  if (isCapability && !capabilityStoreAvailable()) {
    return res.status(503).json({ error: "Capacidades exigem armazenamento transacional" });
  }
  if (isCapability && !capabilityPublicOrigin(req)) {
    return res.status(503).json({ error: "Origem publica HTTPS de capacidades nao configurada" });
  }
  if (isCapability && !req.secure && !isDirectLoopbackTestRequest(req)) {
    return res.status(403).json({ error: "HTTPS obrigatorio para capacidades" });
  }
  // A capability must never silently ignore a requested broader operation,
  // recipient restriction, or client-provided decryption material.
  if (isCapability && (!req.body || typeof req.body !== "object" || Array.isArray(req.body)
    || !Object.hasOwn(req.body, "permissions")
    || Object.keys(req.body).some((key) => ![
      "name", "folderId", "expiresInMinutes", "maxViews", "maxDownloads", "password", "permissions",
    ].includes(key)))) {
    return res.status(400).json({ error: "Escopo de capacidade invalido" });
  }
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const expiresInMinutes = getShareExpirationMinutes(req.body.expiresInMinutes);
  const maxViews = isCapability
    ? getCapabilityShareLimit(req.body, "maxViews", MAX_SHARE_VIEWS)
    : getShareMaxViews(req.body.maxViews);
  const maxDownloads = isCapability
    ? getCapabilityShareLimit(req.body, "maxDownloads", MAX_SHARE_DOWNLOADS)
    : getShareMaxDownloads(req.body.maxDownloads);
  const sharePassword = getSharePassword(req.body.password);
  const sharePermissions = normalizeSharePermissionsInput(req.body.permissions);
  const folder = getReadableFolderOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawName) {
    return res.status(400).json({ error: "Nome do arquivo e obrigatorio" });
  }

  if (name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (!expiresInMinutes) {
    return res.status(400).json({
      error: `Expiracao invalida. Use entre 1 e ${MAX_SHARE_EXPIRATION_MINUTES} minutos.`,
    });
  }

  if (maxViews === null) {
    return res.status(400).json({
      error: `Limite de visualizacoes invalido. Use 0 para ilimitado ou ate ${MAX_SHARE_VIEWS}.`,
    });
  }

  if (maxDownloads === null) {
    return res.status(400).json({
      error: `Limite de downloads invalido. Use 0 para ilimitado ou ate ${MAX_SHARE_DOWNLOADS}.`,
    });
  }

  if (sharePassword === undefined) {
    return res.status(400).json({ error: "Senha do link deve ter entre 8 e 128 caracteres." });
  }

  if (!sharePermissions) {
    return res.status(400).json({ error: "Permissoes do link invalidas. Use uma lista sem repeticao de: view, preview, download." });
  }

  if (isCapability && isCloudStorageEnabled()) {
    return res.status(409).json({ error: "Capacidades de arquivo local indisponiveis para cache remoto" });
  }

  if (!hasPublicShareAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
  if (!hasPublicShareAccess(req, folder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }

  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Links publicos nao estao disponiveis para arquivos criptografados" });
  }
  if (!consumeCloudMetadataRateLimit(req, res)) return;
  if (!await getListedFileDetails(folder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const currentFolderRecord = getFolderById(folder.id);
  const currentFolder = currentFolderRecord && { ...currentFolderRecord, ...ensureFolderDirectories(currentFolderRecord.id) };
  if (!currentFolder || !req.user?.permissions?.listFiles || !hasPublicShareAccess(req, currentFolder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }
  if (getEncryptedFileMetadata(folder.id, name)) {
    return res.status(403).json({ error: "Links publicos nao estao disponiveis para arquivos criptografados" });
  }
  const passwordHash = sharePassword ? await bcrypt.hash(sharePassword, 10) : null;
  if (!await getListedFileDetails(currentFolder, name) || !hasPublicShareAccess(req, currentFolder, name)) {
    return res.status(404).json({ error: "Arquivo nao encontrado" });
  }
  if (!refreshAuthenticatedUser(req, res)) return;
  const finalFolderRecord = getFolderById(folder.id);
  const finalFolder = finalFolderRecord && { ...finalFolderRecord, ...ensureFolderDirectories(finalFolderRecord.id) };
  if (!finalFolder || !isFolderAvailable(finalFolder.id) || !req.user?.permissions?.listFiles || !hasPublicShareAccess(req, finalFolder, name)) {
    return res.status(403).json({ error: "Acesso negado a este arquivo" });
  }
  if (getEncryptedFileMetadata(finalFolder.id, name)) {
    return res.status(403).json({ error: "Links publicos nao estao disponiveis para arquivos criptografados" });
  }
  const capabilityInfo = isCapability ? (() => {
    const info = getShareFileInfo({ folderId: finalFolder.id, fileName: name });
    if (!info) return null;
    let handle;
    try {
      handle = openReadHandle(info.filePath);
      const identity = shareFileIdentity(info.filePath, handle.stats);
      return identity ? {
        size: handle.stats.size,
        resourceBinding: { version: 2, folderId: finalFolder.id, fileName: name, identity },
      } : null;
    } catch {
      return null;
    } finally {
      cleanupReadHandle(handle);
    }
  })() : null;
  if (isCapability && !capabilityInfo) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (isCapability && capabilityInfo.size > PRIVATE_SHARE_SNAPSHOT_MAX_BYTES) {
    return res.status(413).json({
      error: `Arquivo excede o limite de snapshot para capacidade (${PRIVATE_SHARE_SNAPSHOT_MAX_BYTES} bytes)`,
    });
  }
  const resourceBinding = capabilityInfo ? capabilityInfo.resourceBinding : null;
  const links = isCapability && shouldUseDatabase() ? null : cleanupExpiredPublicLinks();
  const shareToken = isCapability
    ? `C${crypto.randomBytes(24).toString("hex").slice(1)}`
    : crypto.randomBytes(24).toString("hex");
  const expiresAt = new Date(Date.now() + expiresInMinutes * 60 * 1000).toISOString();
  const newLink = {
    fileName: name,
    folderId: finalFolder.id,
    createdAt: new Date().toISOString(),
    expiresAt,
    createdBy: req.user.username,
    ...(!isCapability ? { managementId: publicShareManagementId(shareToken) } : {}),
    views: 0,
    maxViews,
    downloads: 0,
    maxDownloads,
    passwordHash,
    permissions: sharePermissions,
    ...(isCapability ? { shareKind: "capability-v1", resourceBinding } : {}),
    activeViewers: {},
  };
  if (isCapability && shouldUseDatabase()) {
    // Capability creation is one INSERT under SQLite's writer transaction.
    // Do not reconcile (and inadvertently revoke) other processes' links.
    const inserted = publicLinksRepository.createCapability(shareToken, newLink);
    if (inserted.status !== "ok") {
      return res.status(503).json({ error: "Criacao de capacidade indisponivel" });
    }
    broadcastDataChanged("shares");
  } else {
    links[shareToken] = newLink;
    savePublicLinks(links);
  }
  addActionHistory(isCapability ? "share_capability_created" : "share_created",
    isCapability ? "" : name, req.user.username, {
    expiresAt,
    ...(!isCapability ? { folderId: currentFolder.id, folderName: currentFolder.name } : {}),
    maxViews,
    maxDownloads,
    passwordProtected: Boolean(passwordHash),
    permissions: sharePermissions,
  });
  auditLog(isCapability ? "share.capability_created" : "share.created", getAuditActor(req),
    { type: "public_link", id: publicShareAuditId(shareToken) },
    "created", "success", {
    expiresAt,
    maxViews,
    maxDownloads,
    passwordProtected: Boolean(passwordHash),
    permissions: sharePermissions,
  });
  res.status(201).json({
    token: shareToken,
    url: isCapability ? buildPublicCapabilityUrl(req, shareToken)
      : buildPublicShareUrl(req, shareToken),
    fileName: name,
    expiresAt,
    views: 0,
    maxViews,
    downloads: 0,
    maxDownloads,
    passwordProtected: Boolean(passwordHash),
    permissions: sharePermissions,
    ...(isCapability
      ? { capability: true, scope: { type: "file", folderId: finalFolder.id, fileName: name } }
      : { managementId: publicShareManagementId(shareToken) }),
    ...(isCapability ? { managementId: publicShareManagementId(shareToken, newLink) } : {}),
    remainingViews: maxViews > 0 ? maxViews : null,
    remainingDownloads: maxDownloads > 0 ? maxDownloads : null,
  });
  }, res);
};

app.use("/share", (req, res, next) => {
  // Neither an access-URL fragment nor a resulting session/preview may be
  // cached or sent as a referrer. Apply before all share endpoints, including
  // streamed bytes and unsuccessful responses.
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Robots-Tag", "noindex, nofollow, noarchive");
  next();
});

app.get("/share/c", shareRateLimit, (req, res) => {
  if (!capabilityStoreAvailable()) return res.status(503).send("Capacidade indisponivel");
  if (!capabilityPublicOrigin(req)
    || capabilityPublicOrigin(req) !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
    return res.status(403).type("text/plain").send("Origem de capacidade negada");
  }
  if (!req.secure && !isDirectLoopbackTestRequest(req)) {
    return res.status(403).type("text/plain").send("HTTPS obrigatorio");
  }
  const nonce = crypto.randomBytes(16).toString("base64");
  res.setHeader("Content-Security-Policy", APP_CONTENT_SECURITY_POLICY.replace(
    "script-src 'self'", `script-src 'self' 'nonce-${nonce}'`));
  res.setHeader("Referrer-Policy", PUBLIC_SHARE_PAGE_REFERRER_POLICY);
  res.type("html").send(renderPublicSharePage("", nonce, true));
});

app.post("/share/c/exchange", shareRateLimit, requireSameOriginPublicShareMutation,
  async (req, res) => {
    if (!capabilityStoreAvailable()) {
      return res.status(503).json({ error: "Capacidades exigem armazenamento transacional" });
    }
    if (!capabilityPublicOrigin(req)
      || capabilityPublicOrigin(req) !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
      return res.status(403).json({ error: "Origem de capacidade negada" });
    }
    // The bearer is accepted *only* as a JSON body on this exchange endpoint;
    // it never becomes a request target, response URL, Cookie key or log field.
    if (!req.is("application/json") || !req.body
      || typeof req.body !== "object" || Array.isArray(req.body)
      || Object.keys(req.body).length !== 1
      || !/^C[a-f0-9]{47}$/.test(req.body.token || "")) {
      return res.status(404).json({ error: "Capacidade indisponivel" });
    }
    const fetchSite = String(req.headers["sec-fetch-site"] || "").toLowerCase();
    if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
      return res.status(403).json({ error: "Origem negada" });
    }
    if (!req.secure && !isDirectLoopbackTestRequest(req)) {
      return res.status(403).json({ error: "HTTPS obrigatorio" });
    }
    const token = req.body.token;
    const databaseBacked = shouldUseDatabase();
    let links = databaseBacked ? null : loadPublicLinks();
    let link = databaseBacked
      ? loadPublicLinkByToken(token)
      : publicLinkEntry(links, token);
    if (!link || link.shareKind !== "capability-v1"
      || new Date(link.expiresAt).getTime() <= Date.now()
      || !shareCapabilityPageAvailable(link, token)
      || !hasCurrentShareCreatorAccess(link)) {
      return res.status(404).json({ error: "Capacidade indisponivel" });
    }
    // File/provider checks can await; re-read the authoritative capability
    // and inode binding immediately before persisting the session.
    if (!await ensureShareFileAvailable(link)) {
      return res.status(404).json({ error: "Capacidade indisponivel" });
    }
    links = databaseBacked ? null : loadPublicLinks();
    link = databaseBacked
      ? loadPublicLinkByToken(token)
      : publicLinkEntry(links, token);
    const linkExpiry = new Date(link?.expiresAt).getTime();
    if (!link || link.shareKind !== "capability-v1"
      || !Number.isFinite(linkExpiry) || linkExpiry <= Date.now()
      || !shareCapabilityPageAvailable(link, token)
      || !hasCurrentShareCreatorAccess(link)) {
      return res.status(404).json({ error: "Capacidade indisponivel" });
    }
    const until = Math.min(Date.now() + CAPABILITY_SESSION_MS, linkExpiry);
    const alias = crypto.randomBytes(16).toString("hex");
    const cookie = crypto.randomBytes(32).toString("hex");
    // Deliberately pause after the authoritative token lookup in disposable
    // test mode, so another process can create/revoke a link before admission.
    await pauseShareAccessForTest("exchange-commit");
    const expiresAt = new Date(until).toISOString();
    if (databaseBacked) {
      const admission = publicLinksRepository.addCapabilitySession(token, {
        alias, hash: capabilitySessionHash(alias, cookie), expiresAt,
        expectedResourceBinding: link.resourceBinding,
        expectedFileName: link.fileName,
        expectedFolderId: link.folderId || ROOT_FOLDER_ID,
        maxSessions: MAX_CAPABILITY_SESSIONS,
      });
      if (admission.status !== "ok") {
        return res.status(404).json({ error: "Capacidade indisponivel" });
      }
    } else {
      // Isolated NODE_ENV=test JSON compatibility fixtures only. Production
      // never uses unversioned whole-map writes for capability sessions.
      const previous = Object.entries(link.capabilitySessions || {})
        .filter(([id, item]) => /^[a-f0-9]{32}$/.test(id)
          && /^[a-f0-9]{64}$/.test(item?.hash || "")
          && new Date(item.expiresAt).getTime() > Date.now())
        .sort((a, b) => new Date(b[1].expiresAt).getTime() - new Date(a[1].expiresAt).getTime())
        .slice(0, MAX_CAPABILITY_SESSIONS - 1);
      // Construct an own-property-only, prototype-less session dictionary.
      // Even legacy JSON with hostile keys must never turn a dynamic key into
      // a prototype setter; persisted session IDs are independently checked.
      // Object.fromEntries defines own data properties without interpreting
      // "__proto__" as a setter. Detach the resulting dictionary prototype
      // before persistence; no untrusted key is ever dynamically assigned.
      const sessions = Object.fromEntries([...previous, [
        alias, { hash: capabilitySessionHash(alias, cookie), expiresAt },
      ]]);
      Object.setPrototypeOf(sessions, null);
      // Never mutate an object selected through a bearer-controlled property
      // lookup. Build an independent own-property map for the JSON fallback.
      const nextLinks = { ...links };
      setPublicLinkEntry(nextLinks, token, { ...link, capabilitySessions: sessions });
      savePublicLinks(nextLinks);
    }
    res.cookie(`rootark_cap_${alias}`, cookie, {
      httpOnly: true, sameSite: "strict", secure: isShareCookieSecure(req),
      path: "/share", expires: new Date(until),
    });
    return res.status(200).json({ handle: alias });
  });

app.post("/share/c/qr", shareRateLimit, requireSameOriginPublicShareMutation,
  async (req, res) => {
    if (!capabilityStoreAvailable()) return res.status(503).send("Capacidade indisponivel");
    // A short-lived alias+cookie must NEVER be able to recover the original
    // long-lived bearer. Rendering a QR requires the raw fragment still kept
    // in the browser's volatile memory, transmitted only in a POST body.
    const token = req.body?.token;
    const link = /^C[a-f0-9]{47}$/.test(token || "")
      && req.is("application/json") && Object.keys(req.body).length === 1
      ? loadPublicLinkByToken(token) : null;
    if (!link || link.shareKind !== "capability-v1"
      || !Number.isFinite(new Date(link.expiresAt).getTime())
      || new Date(link.expiresAt).getTime() <= Date.now()
      || !shareCapabilityPageAvailable(link, token)
      || !hasCurrentShareCreatorAccess(link)
      || capabilityPublicOrigin(req) !== getExpectedOrigin(req, app.get("trust proxy fn"))) {
      return res.status(404).send("Capacidade indisponivel");
    }
    try {
      const png = await QRCode.toBuffer(buildPublicCapabilityUrl(req, token), {
        type: "png", margin: 1, width: 320,
        color: { dark: "#044879", light: "#ffffff" },
      });
      res.setHeader("Content-Type", "image/png");
      return res.status(200).send(png);
    } catch {
      return res.status(503).send("QR indisponivel");
    }
  });

app.post("/share", shareRateLimit, authenticate, requirePermission("listFiles"), createPublicShare);
app.post("/share/capabilities", shareRateLimit, authenticate, requirePermission("listFiles"), createPublicShare);

app.delete("/share/capabilities/revoke", shareRateLimit, authenticate, requirePermission("listFiles"), (req, res) => {
  const token = typeof req.body?.token === "string" && /^C[a-f0-9]{47}$/.test(req.body.token)
    && Object.keys(req.body).length === 1 ? req.body.token : "";
  if (!token) return res.status(404).json({ error: "Capacidade indisponivel" });
  if (shouldUseDatabase()) {
    // A transaction checks ownership and tombstones this ONE token. Neither
    // its read nor its write may revoke another concurrently inserted grant.
    const revoked = publicLinksRepository.revokeCapability(token, req.user.username);
    if (revoked.status === "forbidden") return res.status(403).json({ error: "Acesso negado" });
    if (revoked.status !== "ok") return res.status(404).json({ error: "Capacidade indisponivel" });
    broadcastDataChanged("shares");
    auditLog("share.capability_revoked", getAuditActor(req),
      { type: "public_link", id: publicShareAuditId(token) },
      "revoked", "success", { scope: "file" });
    return res.status(204).end();
  }
  const links = loadPublicLinks();
  const entryKey = publicLinkEntryKey(links, token);
  const link = entryKey ? links[entryKey] : null;
  if (!link || link.shareKind !== "capability-v1") {
    return res.status(404).json({ error: "Capacidade indisponivel" });
  }
  // The issuer must be the exact authenticated account. Case-folding here
  // lets a distinct case-colliding recipient revoke someone else's bearer.
  if (link.createdBy !== req.user.username) {
    return res.status(403).json({ error: "Acesso negado" });
  }
  delete links[entryKey];
  savePublicLinks(links);
  auditLog("share.capability_revoked", getAuditActor(req),
    { type: "public_link", id: publicShareAuditId(token) },
    "revoked", "success", { scope: "file" });
  return res.status(204).end();
});

app.delete("/share/capabilities/:token", shareRateLimit, (_req, res) =>
  res.status(404).json({ error: "Capacidade indisponivel" }));

app.get("/share/manage", shareRateLimit, authenticate, requirePermission("listFiles"), (req, res) => {
  const shares = Object.entries(loadPublicLinks()).flatMap(([tokenOrDigest, link]) => {
    if (!link || link.createdBy !== req.user.username) return [];
    const capability = link.shareKind === "capability-v1";
    const id = publicShareManagementId(tokenOrDigest, link);
    if (!id) return [];
    return [{
      id,
      capability,
      fileName: path.basename(String(link.fileName || "")),
      expiresAt: link.expiresAt || null,
      passwordProtected: hasSharePassword(link),
      permissions: getShareLinkPermissions(link),
      maxViews: Number(link.maxViews) || 0,
      views: Number(link.views) || 0,
      maxDownloads: Number(link.maxDownloads) || 0,
      downloads: Number(link.downloads) || 0,
    }];
  }).sort((left, right) => left.fileName.localeCompare(right.fileName) || left.id.localeCompare(right.id));
  return res.json({ shares });
});

app.delete("/share/manage/:id", shareRateLimit, authenticate, requirePermission("listFiles"), (req, res) => {
  const shareId = String(req.params.id || "");
  if (!/^[a-f0-9]{64}$/.test(shareId)) return res.status(404).json({ error: "Link indisponivel." });
  const entries = loadPublicLinks();
  const match = Object.entries(entries).find(([tokenOrDigest, link]) =>
    link?.createdBy === req.user.username
      && publicShareManagementId(tokenOrDigest, link) === shareId);
  if (!match) return res.status(404).json({ error: "Link indisponivel." });

  const [tokenOrDigest, link] = match;
  if (link.shareKind === "capability-v1") {
    if (shouldUseDatabase()) {
      const revoked = publicLinksRepository.revokeCapabilityByManagementId(shareId, req.user.username);
      if (revoked.status !== "ok") return res.status(404).json({ error: "Link indisponivel." });
      broadcastDataChanged("shares");
    } else {
      delete entries[tokenOrDigest];
      savePublicLinks(entries);
    }
    auditLog("share.capability_revoked", getAuditActor(req),
      { type: "public_link", id: publicShareAuditId(`C${shareId}`) },
      "revoked", "success", { scope: "file" });
    return res.status(204).end();
  }
  if (shouldUseDatabase() && /^[a-f0-9]{48}$/i.test(tokenOrDigest)) {
    const revoked = publicLinksRepository.revokePublicLink(tokenOrDigest, req.user.username, link);
    if (revoked.status !== "ok") return res.status(404).json({ error: "Link indisponivel." });
    broadcastDataChanged("shares");
  } else if (shouldUseDatabase()) {
    let fallbackLink = null;
    try {
      if (shouldReadJsonFallback() && fs.existsSync(PUBLIC_LINKS_FILE)) {
        const fallbackEntries = JSON.parse(fs.readFileSync(PUBLIC_LINKS_FILE, "utf-8"));
        if (fallbackEntries && typeof fallbackEntries === "object" && !Array.isArray(fallbackEntries)) {
          const fallbackKey = publicLinkEntryKey(fallbackEntries, tokenOrDigest);
          const candidate = fallbackKey ? fallbackEntries[fallbackKey] : null;
          if (candidate && candidate.shareKind !== "capability-v1"
            && candidate.createdBy === req.user.username
            && publicShareManagementId(fallbackKey, candidate) === shareId) {
            fallbackLink = candidate;
          }
        }
      }
    } catch {
      // The repository can revoke an active SQLite row without the fallback file.
    }
    const revoked = publicLinksRepository.revokePublicLink(shareId, req.user.username, fallbackLink, tokenOrDigest);
    if (revoked.status !== "ok") return res.status(404).json({ error: "Link indisponivel." });
    broadcastDataChanged("shares");
  } else {
    delete entries[tokenOrDigest];
    savePublicLinks(entries);
  }
  auditLog("share.revoked", getAuditActor(req),
    { type: "public_link", id: shareId }, "revoked", "success", { scope: "legacy_link" });
  return res.status(204).end();
});

app.get("/share/:token", shareRateLimit, (req, res) => {
  const shareToken = String(req.params.token || "");
  if (!/^[a-f0-9]{48}$/.test(shareToken)) {
    return res.status(404).type("html").send(getShareFailurePage("Este link nao esta disponivel."));
  }

  const link = loadPublicLinkByToken(shareToken);
  if (!link || !shareCapabilityPageAvailable(link, shareToken) || !hasCurrentShareCreatorAccess(link)) {
    return res.status(404).type("html").send(getShareFailurePage("Este link nao esta disponivel."));
  }

  const expiresAt = new Date(link.expiresAt).getTime();
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    return res.status(404).type("html").send(getShareFailurePage("Este link nao esta disponivel."));
  }

  const scriptNonce = crypto.randomBytes(16).toString("base64");
  res.setHeader("Content-Security-Policy", APP_CONTENT_SECURITY_POLICY.replace("script-src 'self'", `script-src 'self' 'nonce-${scriptNonce}'`));
  res.setHeader("Referrer-Policy", PUBLIC_SHARE_PAGE_REFERRER_POLICY);
  res.type("html").send(renderPublicSharePage(shareToken, scriptNonce));
});

app.post("/share/:token/password", shareRateLimit, requireSameOriginPublicShareMutation, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).json({ error: "Link indisponivel." });

  const access = await resolveShareAccess(req, res, shareToken, {
    password: req.body?.password || "",
    countView: true,
    requireAnyOperation: true,
  });

  if (access.error) {
    return res.status(access.status || 400).json({
      error: access.error,
      passwordRequired: Boolean(access.passwordRequired),
    });
  }

  res.json(getShareAccessPayload(access, { passwordAccepted: true }));
});

app.get("/share/:token/status", shareRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).type("text/plain").send("Metodo nao permitido"));

app.post("/share/:token/status", shareRateLimit, requireSameOriginPublicShareMutation, (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).json({ error: "Link indisponivel." });

  const link = !shouldUseDatabase() && req.capabilityAlias && /^C[a-f0-9]{64}$/.test(shareToken)
    ? publicLinkEntry(loadPublicLinks(), shareToken)
    : loadPublicLinkByToken(shareToken);
  if (!link || !shareCapabilityPageAvailable(link, shareToken) || !hasCurrentShareCreatorAccess(link)) {
    return res.status(404).json({ error: "Link indisponivel." });
  }

  const expiresAt = new Date(link.expiresAt).getTime();
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) {
    logShareAudit(req, "share.expired", shareToken, link, "expired", "failure");
    return res.status(404).json({ error: "Link indisponivel." });
  }

  const passwordHash = link.passwordHash || link.password_hash || null;
  if (passwordHash && !hasValidSharePasswordSession(req, shareToken, link)) {
    return res.status(401).json({ error: "Senha obrigatoria.", passwordRequired: true });
  }
  if (getShareAccessCookieRequired(link, true) && !getActiveShareViewer(req, shareToken, link)) {
    return res.status(403).json({ error: "Abra a pagina do compartilhamento novamente." });
  }

  const limits = getShareLimitState(link);
  return res.json({ remainingViews: limits.remainingViews, remainingDownloads: limits.remainingDownloads });
});

app.post("/share/:token/view", shareRateLimit, requireSameOriginPublicShareMutation, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).json({ error: "Link indisponivel." });

  const access = await resolveShareAccess(req, res, shareToken, { countView: true, requireAnyOperation: true });
  if (access.error) return res.status(access.status || 400).json({ error: access.error, passwordRequired: Boolean(access.passwordRequired) });

  if (!getShareLinkPermissions(access.link).includes("view")) {
    return res.json(getShareSessionPayload(access.link, access.fileInfo, access.limits));
  }

  res.json({
    ...getSharePublicPayload(access.link, access.fileInfo, access.limits),
    url: `/share/${shareRouteId(req, shareToken)}/file`,
    urlMethod: "POST",
  });
});

app.get("/share/:token/download", shareRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).type("text/plain").send("Metodo nao permitido"));

app.post("/share/:token/download", shareRateLimit, requireSameOriginPublicShareMutation, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).type("html").send(getShareFailurePage("Este link nao esta disponivel."));

  const access = await resolveShareAccess(req, res, shareToken, {
    requireViewer: true,
    countDownload: true,
    deferDownloadReservation: true,
    operation: "download",
  });
  if (access.error) return res.status(access.status || 400).type("html").send(getShareFailurePage(access.error));

  await sendOptimizedFile(req, res, access.fileInfo.filePath, access.fileInfo.fileName, "attachment", {
    cacheControl: "no-store",
    snapshotBeforeSend: access.link?.shareKind === "capability-v1",
    beforeSend: (readHandle) => {
      const rejection = access.reserveDownload(readHandle);
      if (!rejection) setShareDownloadReceiptCookie(req, res, shareToken);
      return rejection;
    },
    onBeforeSendReject: (failure) => res.status(failure.status || 400).type("html").send(getShareFailurePage(failure.error)),
  });
});

app.get("/share/:token/preview", shareRateLimit, requireSameOriginPublicSharePreview, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).send("Link indisponivel.");
  if (req.method === "HEAD") return res.setHeader("Allow", "GET, POST").status(405).type("text/plain").send("Metodo nao permitido");

  const access = await resolveShareAccess(req, res, shareToken, {
    requireViewer: true,
    requirePreview: true,
    countDownloadOncePerViewer: true,
    requireDownloadCountedViewer: true,
    operation: "preview",
  });
  if (access.error) return res.status(access.status || 400).send(access.error);

  await sendOptimizedFile(req, res, access.fileInfo.filePath, access.fileInfo.fileName, "inline", {
    cacheControl: "no-store",
    snapshotBeforeSend: access.link?.shareKind === "capability-v1",
    beforeSend: access.revalidateStreamAccess,
  });
});

app.post("/share/:token/preview", shareRateLimit, requireSameOriginPublicShareMutation, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).send("Link indisponivel.");

  const access = await resolveShareAccess(req, res, shareToken, {
    requireViewer: true,
    requirePreview: true,
    countDownload: true,
    countDownloadOncePerViewer: true,
    deferDownloadReservation: true,
    operation: "preview",
  });
  if (access.error) return res.status(access.status || 400).send(access.error);

  await sendOptimizedFile(req, res, access.fileInfo.filePath, access.fileInfo.fileName, "inline", {
    cacheControl: "no-store",
    snapshotBeforeSend: access.link?.shareKind === "capability-v1",
    beforeSend: access.reserveDownload,
  });
});

app.get("/share/:token/qr", shareRateLimit, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).send("Link indisponivel.");
  if (req.capabilityAlias) {
    return res.status(404).send("QR de capacidade requer fragmento original");
  }

  try {
    const png = await QRCode.toBuffer(req.capabilityAlias
      ? buildPublicCapabilityUrl(req, shareToken) : buildPublicShareUrl(req, shareToken), {
      type: "png",
      margin: 1,
      width: 320,
      color: { dark: "#044879", light: "#ffffff" },
    });
    res.setHeader("Content-Type", "image/png");
    res.setHeader("Cache-Control", "no-store");
    res.send(png);
  } catch (error) {
    res.status(500).send("Nao foi possivel gerar QR Code");
  }
});

app.get("/share/:token/file", shareRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).type("text/plain").send("Metodo nao permitido"));

app.post("/share/:token/file", shareRateLimit, requireSameOriginPublicShareMutation, async (req, res) => {
  const shareToken = validateShareToken(req.params.token, req);
  if (!shareToken) return res.status(404).send("Link indisponivel.");

  const access = await resolveShareAccess(req, res, shareToken, {
    requireViewer: true,
    countDownload: true,
    deferDownloadReservation: true,
    operation: "download",
  });
  if (access.error) return res.status(access.status || 400).send(access.error);

  await sendOptimizedFile(req, res, access.fileInfo.filePath, access.fileInfo.fileName, "inline", {
    cacheControl: "no-store",
    snapshotBeforeSend: access.link?.shareKind === "capability-v1",
    beforeSend: access.reserveDownload,
    onBeforeSendReject: (failure) => res.status(failure.status || 400).send(failure.error),
  });
});

app.post("/pending/repair", pendingRepairRateLimit, authenticate, async (req, res) => {
  if (!req.user?.permissions?.listPending && !req.user?.permissions?.upload) {
    return res.status(403).json({ error: "Permissao negada: listPending" });
  }
  const folder = getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;
  const repairOptions = { folderId: folder.id, owner: req.user.username };
  await repairCompressedTempUploads(folder.tempDir, repairOptions);
  return res.json({ message: "Uploads pendentes verificados" });
});

app.get("/pending", authenticate, async (req, res) => {
  if (!req.user?.permissions?.listPending && !req.user?.permissions?.upload) {
    return res.status(403).json({ error: "Permissao negada: listPending" });
  }

  const canListAllPending = req.user.permissions.listPending === true;
  const requestedFolder = canListAllPending ? null : getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!canListAllPending && !requestedFolder) return;

  let pendingUploads;
  let encryptedFiles;
  try {
    pendingUploads = ensurePendingApprovalIds(loadPendingUploads());
    encryptedFiles = loadEncryptedFiles();
  } catch {
    return res.status(503).set("Retry-After", "5").json({ error: "Pending files temporarily unavailable" });
  }

  const folders = (canListAllPending ? loadFolders() : [requestedFolder]).map((folder) => ({
    ...folder,
    tempDir: folder.tempDir || getFolderStoragePath("./temp", folder.id),
  }));
  if (canListAllPending && !folders.some((folder) => folder.id === ROOT_FOLDER_ID)) {
    const rootRecord = getFolderById(ROOT_FOLDER_ID);
    const root = rootRecord && {
      ...rootRecord,
      tempDir: rootRecord.tempDir || getFolderStoragePath("./temp", ROOT_FOLDER_ID),
    };
    if (root) folders.push(root);
  }
  const folderById = new Map(folders.map((folder) => [folder.id, folder]));
  const visibleFiles = [];
  for (const [key, entry] of Object.entries(pendingUploads)) {
    const { folderId, name } = pendingUploadIdentity(key, entry);
    const folder = folderById.get(folderId);
    if (!folder || !name) continue;
    if (!canListAllPending && !canAccessPendingFile(req, folder.id, name)) continue;
    let restoreOrphan;
    try {
      restoreOrphan = restoreProviderOrphans.isSuppressed(folder.id, name, "temp");
    } catch {
      return res.status(503).set("Retry-After", "5").json({ error: "Pending files temporarily unavailable" });
    }
    const pendingPath = path.join(folder.tempDir, name);
    let stats = null;
    try { stats = fs.lstatSync(pendingPath); }
    catch (error) { if (error.code !== "ENOENT") continue; }
    if ((!stats || stats.isSymbolicLink() || !stats.isFile()) && !restoreOrphan) continue;

    const canSeeName = canAccessPendingFile(req, folder.id, name);
    if (!canSeeName) {
      if (canListAllPending) visibleFiles.push({
        approvalId: entry.approvalId,
        ...(restoreOrphan ? { restoreOrphan: true, availability: "recovery_required" } : {}),
      });
      continue;
    }

    const owner = getPendingUploadOwner(folder.id, name);
    visibleFiles.push({
      name,
      folderId: folder.id,
      uploadedBy: owner,
      size: stats?.size || 0,
      modified: stats ? stats.mtime.toISOString() : null,
      approvalId: entry.approvalId,
      restoreOrphan,
      ...(restoreOrphan ? { availability: "recovery_required" } : {}),
      encryption: getPublicEncryptionMetadata(getEncryptedFileMetadata(folder.id, name, encryptedFiles)),
    });
  }
  return res.json(visibleFiles);
});

app.get("/preview/file/:scope/:name", authenticate, async (req, res) => {
  const target = await ensurePreviewAccess(req, res, req.params.scope, req.params.name, req.query.folderId);
  if (!target) return;

  if (!isInlinePreviewFile(target.name)) {
    return res.status(415).json({ error: "Preview inline indisponivel para este tipo de arquivo" });
  }

  sendOptimizedFile(req, res, target.filePath, target.name, "inline", {
    cacheControl: "private, max-age=600",
    contentType: getMimeType(target.name),
  });
});

app.get("/preview/text/:scope/:name", authenticate, async (req, res) => {
  const target = await ensurePreviewAccess(req, res, req.params.scope, req.params.name, req.query.folderId);
  if (!target) return;

  try {
    return res.json(await previewText(target.filePath, target.name));
  } catch (error) {
    if (error.message === "PREVIEW_TOO_LARGE") return res.status(413).json({ error: "Arquivo muito grande para preview textual. Use download." });
    if (error.message === "PREVIEW_UNSUPPORTED") return res.status(400).json({ error: "Tipo de arquivo sem preview textual" });
    res.status(500).json({ error: "Nao foi possivel gerar a previa" });
  }
});

app.get("/approve/:name", approveRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).json({ error: "Metodo nao permitido" }));
function denyStrictLegacyApproval(res) {
  // A JWT approver cannot revive legacy plaintext while owner/object cutover
  // lacks independently authenticated, account-wide admission.
  if (!isZk10LegacyBackupStrict()) return false;
  res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  });
  return true;
}
async function handleApprovePending(req, res, targetById = null) {
  if (denyStrictLegacyApproval(res)) return;
  const name = targetById?.name || path.basename(req.params.name || "");
  const requestedFolder = targetById?.folder || getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!requestedFolder) return;
  if (!refreshAuthenticatedUser(req, res)) return;
  if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
  const target = targetById || await findPendingApprovalTarget(req, requestedFolder, name, { allowRestoreOrphan: true });
  if (!target) return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  if (!targetById && !canAccessPendingFile(req, target.folder.id, name)) {
    return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  }
  if (target.restoreOrphan) return res.status(409).json({ error: "Payload pendente nao consta no backup restaurado; rejeite ou envie novamente" });

  try {
    return runCloudFileLifecycleMutation(target.folder.id, name, async () => {
      if (!refreshAuthenticatedUser(req, res)) return;
      if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
      let folder = getApprovalFolderById(target.folder.id);
      if (!folder || !isFolderAvailable(folder.id) || (!targetById && !canManageAccess(req) && !hasFolderAccess(req, folder))) {
        return res.status(403).json({ error: "Permissao negada para aprovar nesta pasta" });
      }

      const pendingUploads = ensurePendingApprovalIds(loadPendingUploads());
      const key = getPendingKey(folder.id, name);
      const pendingEntry = getPendingUploadEntry(folder.id, name, pendingUploads);
      if (!pendingEntry || targetById && pendingEntry.approvalId !== targetById.approvalId) {
        return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
      }
      if (restoreProviderOrphans.isSuppressed(folder.id, name, "temp")) {
        return res.status(409).json({ error: "Payload pendente nao consta no backup restaurado; rejeite ou envie novamente" });
      }
      const pendingPath = path.join(folder.tempDir, name);
      if (!isExistingFile(pendingPath)) await ensureCloudFileCached(folder.id, name, pendingPath, "temp");
      if (!refreshAuthenticatedUser(req, res)) return;
      if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
      folder = getApprovalFolderById(target.folder.id);
      if (!folder || !isFolderAvailable(folder.id) || (!targetById && !canManageAccess(req) && !hasFolderAccess(req, folder))) {
        return res.status(403).json({ error: "Permissao negada para aprovar nesta pasta" });
      }
      const refreshedPendingEntry = getPendingUploadEntry(folder.id, name);
      if (targetById && refreshedPendingEntry?.approvalId !== targetById.approvalId) {
        return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
      }
      if (restoreProviderOrphans.isSuppressed(folder.id, name, "temp")) {
        return res.status(409).json({ error: "Payload pendente nao consta no backup restaurado; rejeite ou envie novamente" });
      }
      if (!isExistingFile(path.join(folder.tempDir, name)) || !refreshedPendingEntry) {
        return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
      }

      const uploadedBy = refreshedPendingEntry.uploadedBy || null;
      const pendingTempPath = path.join(folder.tempDir, name);
      // Recheck immediately before committing the physical promotion, after
      // any asynchronous staging or authorization refresh has completed.
      if (denyStrictLegacyApproval(res)) return;
      const cloudMutations = isCloudStorageEnabled()
        ? prepareCloudUploadMutations(folder.id, getApprovedFileCloudMutationNames(folder, name, pendingTempPath))
        : { queued: false, rollback() {} };
      let versionInfo;
      try {
        versionInfo = recordApprovedFileVersion(
          folder,
          name,
          pendingTempPath,
          uploadedBy || req.user.username,
          refreshedPendingEntry.versionComment || ""
        );
      } catch (error) {
        cloudMutations.rollback();
        throw error;
      }
      let trashCancellationPending = false;
      for (const pendingDeletion of trashRepository.listPendingFileRemoteDeletions(folder.id, name)) {
        const remoteDeletion = pendingDeletion.metadata?.remoteDeletion;
        try {
          const retired = remoteDeletion?.state === "cancelled"
            ? trashRepository.saveTrashItem({ ...pendingDeletion, status: "permanently_deleted" })
            : trashService.cancelRemoteDeletion(pendingDeletion, "replacement_active", { status: "permanently_deleted" });
          if (retired.metadata?.remoteDeletion?.state === "cancelled") {
            auditLog("trash.remote_delete.cancelled", getAuditActor(req), { type: "trash", id: retired.id }, "remote_delete", "success", {
              reason: "replacement_active",
            });
          }
        } catch (error) {
          trashCancellationPending = true;
          auditLog("trash.remote_delete.cancellation_pending", getAuditActor(req), { type: "trash", id: pendingDeletion.id }, "remote_delete", "failure", {
            reason: "replacement_active",
            category: error.code || "persistence_error",
          });
          console.error("[cloud-trash] replacement cancellation remains pending:", error.code || "persistence_error");
        }
      }
      promoteEncryptedMetadataAfterApproval(folder.id, name, uploadedBy || req.user.username);
      const cloudSyncPending = cloudMutations.queued;
      if (cloudSyncPending) processCloudUploadMutationsLater();
      let cloudCleanupPending = false;
      try {
        await deleteCloudTempFile(folder.id, name);
      } catch (error) {
        cloudCleanupPending = true;
        console.error("[cloud-temp] approval cleanup pending:", sanitizeLogValue(error.message));
      }

      delete pendingUploads[key];
      if (folder.id === ROOT_FOLDER_ID && Object.hasOwn(pendingUploads, name)) delete pendingUploads[name];
      savePendingUploads(pendingUploads);
      setFileOwner(folder.id, name, uploadedBy);
      logAnalyticsEvent("approval", {
        approvalId: refreshedPendingEntry.approvalId,
        approvedBy: req.user.username,
      });
      auditLog("file.approve", getAuditActor(req), { type: "pending_upload", id: refreshedPendingEntry.approvalId }, "approved", "success", {
        version: versionInfo.currentVersion,
      });
      addActionHistory("approved", "Envio pendente", req.user.username, {
        version: versionInfo.currentVersion,
      });
      return res.status(cloudCleanupPending || cloudSyncPending || trashCancellationPending ? 202 : 200).json({
        message: "Aprovado",
        version: versionInfo.currentVersion,
        cloudCleanupPending,
        cloudSyncPending,
        trashCancellationPending,
      });
    });
  } catch (error) {
    console.error("Erro ao aprovar arquivo:", sanitizeLogValue(error.message));
    res.status(500).json({ error: "Erro ao aprovar" });
  }
}

app.post("/approve/:name", approveRateLimit, authenticate, requirePermission("approve"), (req, res) =>
  handleApprovePending(req, res));
app.post("/pending/:id/approve", approveRateLimit, authenticate, requirePermission("approve"), (req, res) => {
  const target = findPendingApprovalById(req, req.params.id);
  if (!target) return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  return handleApprovePending(req, res, target);
});

app.get("/reject/:name", rejectRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).json({ error: "Metodo nao permitido" }));
async function handleRejectPending(req, res, targetById = null) {
  const name = targetById?.name || path.basename(req.params.name || "");
  const requestedFolder = targetById?.folder || getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!requestedFolder) return;
  if (!refreshAuthenticatedUser(req, res)) return;
  if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
  const target = targetById || await findPendingApprovalTarget(req, requestedFolder, name, { allowRestoreOrphan: true });
  if (!target) return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  if (!targetById && !canAccessPendingFile(req, target.folder.id, name)) {
    return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  }

  return runCloudFileLifecycleMutation(target.folder.id, name, async () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
    let folder = getApprovalFolderById(target.folder.id);
    if (!folder || !isFolderAvailable(folder.id) || (!targetById && !canManageAccess(req) && !hasFolderAccess(req, folder))) {
      return res.status(403).json({ error: "Permissao negada para rejeitar nesta pasta" });
    }

    let pendingUploads = ensurePendingApprovalIds(loadPendingUploads());
    const key = getPendingKey(folder.id, name);
    let pendingEntry = getPendingUploadEntry(folder.id, name, pendingUploads);
    if (!pendingEntry || targetById && pendingEntry.approvalId !== targetById.approvalId) {
      return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
    }
    let pendingPath = path.join(folder.tempDir, name);
    let restoreOrphan = restoreProviderOrphans.isSuppressed(folder.id, name, "temp");
    if (!restoreOrphan && !isExistingFile(pendingPath)) await ensureCloudFileCached(folder.id, name, pendingPath, "temp");
    if (!refreshAuthenticatedUser(req, res)) return;
    if (!req.user.permissions?.approve) return res.status(403).json({ error: "Permissao negada: approve" });
    folder = getApprovalFolderById(target.folder.id);
    if (!folder || !isFolderAvailable(folder.id) || (!targetById && !canManageAccess(req) && !hasFolderAccess(req, folder))) {
      return res.status(403).json({ error: "Permissao negada para rejeitar nesta pasta" });
    }
    pendingPath = path.join(folder.tempDir, name);
    restoreOrphan = restoreProviderOrphans.isSuppressed(folder.id, name, "temp");
    pendingUploads = ensurePendingApprovalIds(loadPendingUploads());
    pendingEntry = getPendingUploadEntry(folder.id, name, pendingUploads);
    if ((!restoreOrphan && !isExistingFile(pendingPath)) || !pendingEntry
      || targetById && pendingEntry.approvalId !== targetById.approvalId) {
      return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
    }

    if (isExistingFile(pendingPath)) {
      try {
        await fs.promises.unlink(pendingPath);
      } catch {
        return res.status(500).json({ error: "Erro ao rejeitar" });
      }
    }

    delete pendingUploads[key];
    if (folder.id === ROOT_FOLDER_ID && Object.hasOwn(pendingUploads, name)) delete pendingUploads[name];
    savePendingUploads(pendingUploads);
    let cloudCleanupPending = false;
    try {
      await deleteCloudTempFile(folder.id, name);
      if (restoreOrphan) await restoreProviderOrphans.clear(folder.id, name, "temp", cloudStorage);
    } catch (error) {
      cloudCleanupPending = true;
      console.error("[cloud-temp] rejection cleanup pending:", sanitizeLogValue(error.message));
    }
    logAnalyticsEvent("rejection", {
      approvalId: pendingEntry.approvalId,
      rejectedBy: req.user.username,
    });
    auditLog("file.reject", getAuditActor(req), { type: "pending_upload", id: pendingEntry.approvalId }, "rejected", "success");
    addActionHistory("rejected", "Envio pendente", req.user.username, {});
    return res.status(cloudCleanupPending ? 202 : 200).json({ message: "Rejeitado", cloudCleanupPending });
  });
}

app.post("/reject/:name", rejectRateLimit, authenticate, requirePermission("approve"), (req, res) =>
  handleRejectPending(req, res));
app.post("/pending/:id/reject", rejectRateLimit, authenticate, requirePermission("approve"), (req, res) => {
  const target = findPendingApprovalById(req, req.params.id);
  if (!target) return res.status(404).json({ error: "Arquivo pendente nao encontrado" });
  return handleRejectPending(req, res, target);
});

app.get("/delete/:name", deleteRateLimit, (_req, res) => res.setHeader("Allow", "POST").status(405).json({ error: "Metodo nao permitido" }));
app.post("/delete/:name", deleteRateLimit, authenticate, async (req, res) => {
  if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
  const requestedName = path.basename(req.params.name);
  const folder = getAccessibleFolderOrRespond(req, res, req.query.folderId);
  if (!folder) return;
  if (!canMoveToTrash(req)) {
    return res.status(403).json({ error: "Permissao negada: delete" });
  }
  // Resolve the physical case before file-permission checks and lifecycle
  // locking: an NTFS URL alias must not bypass the protected metadata key.
  let name;
  try {
    name = trashService.resolvePhysicalFileName(
      ensureFolderDirectories(folder.id).uploadDir, requestedName);
  } catch (_error) {
    return res.status(409).json({ error: "Nome fisico ambiguo para exclusao" });
  }
  const physicalNameIsStable = (directory) => {
    try { return trashService.resolvePhysicalFileName(directory, name) === name; }
    catch (_error) { return false; }
  };

  if (!hasFileEditAccess(req, folder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }

  return runCloudFileLifecycleMutation(folder.id, name, async () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    const currentFolderRecord = getFolderById(folder.id);
    if (!currentFolderRecord || !isFolderAvailable(currentFolderRecord.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, currentFolderRecord)) return res.status(403).json({ error: "Acesso negado a esta pasta" });
    if (!canMoveToTrash(req)) return res.status(403).json({ error: "Permissao negada: delete" });
    if (!hasFileEditAccess(req, currentFolderRecord, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(currentFolderRecord.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    const currentFolder = { ...currentFolderRecord, ...ensureFolderDirectories(currentFolderRecord.id) };
    if (!physicalNameIsStable(currentFolder.uploadDir)) {
      return res.status(409).json({ error: "Arquivo mudou durante a exclusao" });
    }
    const filePath = path.join(currentFolder.uploadDir, name);
    await ensureCloudFileCached(folder.id, name, filePath, "uploads");
    if (isCloudStorageEnabled()) {
      try {
        await trashService.hydrateVersionsBeforeTrash({
          folder: currentFolder,
          fileName: name,
          loaders: getTrashLoaders(),
          list: (folderId) => listCloudFiles(folderId, "uploads"),
          download: (folderId, stored, target) => downloadFileFromCloud(folderId, stored, target, "uploads"),
        });
      } catch (error) {
        auditLog("trash.delete.failed", getAuditActor(req), { type: "file", id: name }, "move_to_trash", "failure", {
          folderId: folder.id,
          error: error.message,
        });
        return res.status(409).json({ error: "Exclusao recusada: uma versao deste arquivo nao pode ser obtida da nuvem. Tente novamente." });
      }
    }
    if (!refreshAuthenticatedUser(req, res)) return;
    const publishFolder = getFolderById(folder.id);
    if (!publishFolder || !isFolderAvailable(publishFolder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, publishFolder) || !canMoveToTrash(req) || !hasFileEditAccess(req, publishFolder, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(publishFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!physicalNameIsStable(currentFolder.uploadDir)) {
      return res.status(409).json({ error: "Arquivo mudou durante a exclusao" });
    }
    try {
    const trashItem = trashService.moveFileToTrash({
      folder: currentFolder,
      fileName: name,
      expectedCanonicalName: name,
      deletedBy: req.user.username,
      deleterSessionVersion: req.user.sessionVersion,
      loaders: getTrashLoaders(),
    });
    const fileSize = trashItem.sizeBytes;
    logAnalyticsEvent("deletion", {
      filename: name,
      deletedBy: req.user.username,
      size: fileSize,
      folderId: folder.id,
      folderName: folder.name,
      trashed: true,
    });
    auditLog("trash.file.moved", getAuditActor(req), { type: "trash", id: trashItem.id }, "moved", "success", {
      folderId: folder.id,
      folderName: folder.name,
      fileName: name,
      size: fileSize,
    });
    addActionHistory("deleted", name, req.user.username, { folderId: folder.id, folderName: folder.name, trashId: trashItem.id });
    broadcastDataChanged("trash", { folderId: folder.id, fileName: name, itemType: "file" });
    res.json({ message: "Movido para lixeira", trashItem: serializeTrashItemForUser(trashItem) });
    } catch (error) {
      if (error.code === "TRASH_SOURCE_MISSING") {
        return res.status(404).json({ error: "Arquivo nao encontrado" });
      }
      auditLog("trash.delete.failed", getAuditActor(req), { type: "file", id: name }, "move_to_trash", "failure", {
        folderId: folder.id,
        error: error.message,
      });
      res.status(500).json({ error: "Erro ao mover arquivo para lixeira" });
    }
  }, res);
});

function denyStrictLegacyRename(res) {
  // Legacy ACLs cannot establish an independently attested owner/object
  // cutover. Do not even issue a transient filesystem rename under STRICT.
  if (!isZk10LegacyBackupStrict()) return false;
  res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  });
  return true;
}
app.put("/rename", renameRateLimit, authenticate, async (req, res) => {
  if (denyStrictLegacyRename(res)) return;
  const rawOldName = typeof req.body.oldName === "string" ? req.body.oldName.trim() : "";
  const rawNewName = typeof req.body.newName === "string" ? req.body.newName.trim() : "";
  const oldName = path.basename(rawOldName);
  const newName = path.basename(rawNewName);
  const folder = getAccessibleFolderOrRespond(req, res, req.body.folderId);
  if (!folder) return;

  if (!rawOldName || !rawNewName) {
    return res.status(400).json({ error: "Nome atual e novo nome sao obrigatorios" });
  }

  if (oldName !== rawOldName || newName !== rawNewName || hasWindowsStreamSyntax(newName) || isReservedWindowsDeviceName(newName)) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (oldName === newName) {
    return res.status(400).json({ error: "O novo nome precisa ser diferente do atual" });
  }

  if (!isValidFileNameLength(newName)) {
    return res.status(400).json({ error: `O nome do arquivo deve ter no maximo ${MAX_FILE_NAME_LENGTH} caracteres` });
  }

  if (!hasFileEditAccess(req, folder, oldName)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }
  if (isFileInTrash(folder.id, oldName)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (isCloudStorageEnabled()) return res.status(503).json({ error: "Renomeacao em nuvem indisponivel ate a reconciliacao segura estar ativa" });
  return runCloudFileLifecycleMutation(folder.id, oldName, async () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    const currentFolderRecord = getFolderById(folder.id);
    if (!currentFolderRecord || !isFolderAvailable(currentFolderRecord.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, currentFolderRecord) || !hasFileEditAccess(req, currentFolderRecord, oldName)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(currentFolderRecord.id, oldName)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    const currentFolder = { ...currentFolderRecord, ...ensureFolderDirectories(currentFolderRecord.id) };
    const oldPath = path.join(currentFolder.uploadDir, oldName);
    const newPath = path.join(currentFolder.uploadDir, newName);
    await ensureCloudFileCached(folder.id, oldName, oldPath, "uploads");
    if (!refreshAuthenticatedUser(req, res)) return;
    const publishFolder = getFolderById(folder.id);
    if (!publishFolder || !isFolderAvailable(publishFolder.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, publishFolder) || !hasFileEditAccess(req, publishFolder, oldName)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(publishFolder.id, oldName)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!fs.existsSync(oldPath)) return res.status(404).json({ error: "Arquivo nao encontrado" });

    const oldStoredNames = getVersionHistory(currentFolder.id, oldName).versions
      .map((version) => path.basename(version.storedAs || ""))
      .filter(Boolean);
    if (fs.existsSync(newPath)) return res.status(409).json({ error: "Ja existe um arquivo com esse nome" });

    // The asynchronous file cache/ACL refresh above may outlive the original
    // request admission. Recheck immediately before dispatching native I/O.
    if (denyStrictLegacyRename(res)) return;
    try {
      await fs.promises.rename(oldPath, newPath);
    } catch {
      return res.status(500).json({ error: "Erro ao renomear arquivo" });
    }
    try {
      for (const storedName of new Set([oldName, ...oldStoredNames])) {
        await deleteFileFromCloud(folder.id, storedName, "uploads");
      }
    } catch {
      try { await fs.promises.rename(newPath, oldPath); } catch {}
      syncFileVersionsToCloud(folder.id, oldName);
      return res.status(500).json({ error: "Erro ao renomear arquivo" });
    }
    renamePublicLinksForFile(oldName, newName, currentFolder.id);
    renameFilePermission(currentFolder.id, oldName, newName);
    renameFileExpiration(currentFolder.id, oldName, newName);
    renameFileVersions(currentFolder.id, oldName, newName);
    renameEncryptedMetadata(currentFolder.id, oldName, newName);
    syncFileVersionsToCloud(currentFolder.id, newName);
    auditLog("file.rename", getAuditActor(req), { type: "file", id: newName }, "renamed", "success", {
      oldName,
      newName,
      folderId: currentFolder.id,
    });
    addActionHistory("renamed", newName, req.user.username, {
      oldName,
      newName,
      folderId: currentFolder.id,
      folderName: currentFolder.name,
    });
    res.json({ message: "Arquivo renomeado" });
  }, res);
});

function denyStrictLegacyMove(res) {
  // A legacy folder ACL cannot authorize a physical cross-folder move after
  // STRICT owner/object cutover. Do not rename first and roll it back later.
  if (!isZk10LegacyBackupStrict()) return false;
  res.status(503).set("Cache-Control", "no-store").json({
    error: "ZK10 external owner/object authority unavailable",
    code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
  });
  return true;
}
app.put("/move", moveRateLimit, authenticate, async (req, res) => {
  if (denyStrictLegacyMove(res)) return;
  const rawName = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const name = path.basename(rawName);
  const fromFolder = getAccessibleFolderRecordOrRespond(req, res, req.body.fromFolderId);
  if (!fromFolder) return;
  const toFolder = getAccessibleFolderRecordOrRespond(req, res, req.body.toFolderId);
  if (!toFolder) return;

  if (!rawName || name !== rawName) {
    return res.status(400).json({ error: "Nome de arquivo invalido" });
  }

  if (fromFolder.id === toFolder.id) {
    return res.status(400).json({ error: "Escolha uma pasta diferente da atual" });
  }

  if (!hasFileEditAccess(req, fromFolder, name)) {
    return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
  }
  if (!hasWritableFolderContent(req, toFolder)) {
    return res.status(403).json({ error: "Permissao negada para editar esta pasta" });
  }
  if (isFileInTrash(fromFolder.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
  if (isCloudStorageEnabled()) return res.status(503).json({ error: "Movimentacao em nuvem indisponivel ate a reconciliacao segura estar ativa" });
  return runCloudMoveLifecycleMutation(fromFolder.id, toFolder.id, name, async () => {
    if (!refreshAuthenticatedUser(req, res)) return;
    const currentSource = getFolderById(fromFolder.id);
    const currentDestination = getFolderById(toFolder.id);
    if (!currentSource || !currentDestination || !isFolderAvailable(currentSource.id) || !isFolderAvailable(currentDestination.id)) {
      return res.status(404).json({ error: "Pasta nao encontrada" });
    }
    if (!hasFolderAccess(req, currentSource) || !hasWritableFolderContent(req, currentDestination)) return res.status(403).json({ error: "Acesso negado a esta pasta" });
    if (!hasFileEditAccess(req, currentSource, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(currentSource.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    const sourceFolder = { ...currentSource, ...ensureFolderDirectories(currentSource.id) };
    const destinationFolder = { ...currentDestination, ...ensureFolderDirectories(currentDestination.id) };
    const sourcePath = path.join(sourceFolder.uploadDir, name);
    await ensureCloudFileCached(sourceFolder.id, name, sourcePath, "uploads");
    if (!refreshAuthenticatedUser(req, res)) return;
    const publishSource = getFolderById(fromFolder.id);
    const publishDestination = getFolderById(toFolder.id);
    if (!publishSource || !publishDestination || !isFolderAvailable(publishSource.id) || !isFolderAvailable(publishDestination.id)) return res.status(404).json({ error: "Pasta nao encontrada" });
    if (!hasFolderAccess(req, publishSource) || !hasWritableFolderContent(req, publishDestination) || !hasFileEditAccess(req, publishSource, name)) return res.status(403).json({ error: "Permissao negada para editar este arquivo" });
    if (isFileInTrash(publishSource.id, name)) return res.status(404).json({ error: "Arquivo nao encontrado" });
    if (!isExistingFile(sourcePath)) return res.status(404).json({ error: "Arquivo nao encontrado" });

    const finalName = getAvailableUploadFileName(name, destinationFolder.id);
    const destinationPath = path.join(destinationFolder.uploadDir, finalName);
    const oldStoredNames = getVersionHistory(sourceFolder.id, name).versions
      .map((version) => path.basename(version.storedAs || ""))
      .filter(Boolean);
    // A mode change can happen during the awaited cache/authorization work.
    // Recheck at the physical sink before issuing even a transient rename.
    if (denyStrictLegacyMove(res)) return;
    try {
      await fs.promises.rename(sourcePath, destinationPath);
    } catch {
      return res.status(500).json({ error: "Erro ao mover arquivo" });
    }
    try {
      for (const storedName of new Set([name, ...oldStoredNames])) {
        await deleteFileFromCloud(sourceFolder.id, storedName, "uploads");
      }
    } catch {
      try { await fs.promises.rename(destinationPath, sourcePath); } catch {}
      syncFileVersionsToCloud(sourceFolder.id, name);
      return res.status(500).json({ error: "Erro ao mover arquivo" });
    }

    movePublicLinksForFile(name, finalName, sourceFolder.id, destinationFolder.id);
    const fileOwner = getRecordedOwner(sourceFolder.id, name);
    const inheritsDestinationSharing = Boolean(fileOwner && fileOwner === destinationFolder.createdBy);
    moveFilePermission(sourceFolder.id, name, destinationFolder.id, finalName, inheritsDestinationSharing);
    moveFileExpiration(sourceFolder.id, name, destinationFolder.id, finalName);
    moveFileVersions(sourceFolder.id, name, destinationFolder.id, finalName);
    moveEncryptedMetadata(sourceFolder.id, name, destinationFolder.id, finalName);
    syncFileVersionsToCloud(destinationFolder.id, finalName);
    auditLog("file.move", getAuditActor(req), { type: "file", id: finalName }, "moved", "success", {
      oldName: name,
      newName: finalName,
      fromFolderId: sourceFolder.id,
      toFolderId: destinationFolder.id,
    });
    addActionHistory("moved", finalName, req.user.username, {
      oldName: name,
      newName: finalName,
      fromFolderId: fromFolder.id,
      fromFolderName: sourceFolder.name,
      toFolderId: destinationFolder.id,
      toFolderName: destinationFolder.name,
    });
    res.json({ message: "Arquivo movido", fileName: finalName, folderId: destinationFolder.id });
  }, res);
});

app.use((error, _req, res, next) => {
  if (res.headersSent) return next(error);
  const status = Number.isInteger(error?.statusCode) ? error.statusCode : error?.status;
  const responseStatus = Number.isInteger(status) && status >= 400 && status <= 599 ? status : 500;
  if (responseStatus >= 500) {
    const code = typeof error?.code === "string" && /^[A-Z0-9_]{1,64}$/.test(error.code)
      ? error.code
      : "REQUEST_FAILED";
    console.error(`[http] request failed (${code})`);
  }
  return res.status(responseStatus).json({ error: responseStatus >= 500 ? "Internal server error" : "Invalid request" });
});

app.use((_req, res) => res.status(404).json({ error: "Not found" }));

initData();
if (!startupRestoreState.restartRequired) {
  trashService.reconcilePendingTrashMoves(getTrashLoaders());
}
if (!fs.existsSync(QUARANTINE_FILE)) saveQuarantine(getDefaultQuarantine());
const startupRestoreCoordinator = startupRestoreState.restartRequired
  ? restoreService.prepareWholeRestoreStartup()
  : null;
if (!startupRestoreCoordinator) {
  cleanupExpiredPublicLinks();
  void cleanupExpiredTemporaryItems().catch((error) => {
    console.error("Falha ao limpar expiracoes temporarias:", sanitizeLogValue(error.message));
  });
  void cleanupExpiredTrashItems().catch((error) => {
    console.error("Falha ao limpar lixeira expirada:", sanitizeLogValue(error.message));
  });
  restoreRequestGate.run(() => repairCompressedTempUploads()).catch((error) => {
    console.error("Falha ao reparar uploads temporarios:", sanitizeLogValue(error.message));
  });
  cleanupOrphanTempUploads();
  cleanupIncomingUploads();
}
// A crashed process can leave private egress snapshots in the service-owned
// directory. The process-instance component also distinguishes stale files
// when the operating system reuses a PID.
const orphanedPrivateShareSnapshotsRemoved = cleanupOrphanPrivateShareSnapshots();
if (orphanedPrivateShareSnapshotsRemoved > 0) {
  console.info("Snapshots privados órfãos removidos na inicialização:", orphanedPrivateShareSnapshotsRemoved);
}
let lastPrivateShareSnapshotCleanupTelemetry = "";
let lastPrivateShareSnapshotCleanupTelemetryAt = 0;
const privateShareSnapshotCleanupRetryInterval = setInterval(() => {
  retryPendingPrivateShareSnapshotCleanup();
  const state = { ...getPrivateShareSnapshotCleanupState(), budget: privateShareSnapshotBudget.getState() };
  const signature = JSON.stringify(state);
  const now = Date.now();
  if (state.pending > 0 && (signature !== lastPrivateShareSnapshotCleanupTelemetry
    || now - lastPrivateShareSnapshotCleanupTelemetryAt >= 5 * 60_000)) {
    const message = state.identityUnrecoverable > 0
      ? "Limpeza de snapshots privados exige reinício controlado para recuperar identidades não comprováveis:"
      : "Limpeza de snapshots privados pendente:";
    console.warn(message, state);
    lastPrivateShareSnapshotCleanupTelemetryAt = now;
  }
  lastPrivateShareSnapshotCleanupTelemetry = state.pending > 0 ? signature : "";
  if (state.pending === 0) lastPrivateShareSnapshotCleanupTelemetryAt = 0;
}, 30_000);
privateShareSnapshotCleanupRetryInterval.unref();
// Build the SQLite capability alias index once during startup. Subsequent
// unauthenticated handle probes use the alias map and token primary-key read,
// never a full scan of every public_links row.
if (shouldUseDatabase()) publicLinksRepository.initializeCapabilitySessionIndex();
scheduleAutomaticBackups({
  cron,
  createBackup: (...args) => {
    if (restoreService.isWholeRestoreBlocked()) {
      return Promise.reject(Object.assign(new Error("Backup pausado durante recuperacao de restore"), {
        code: "BACKUP_PAUSED_DURING_RESTORE",
      }));
    }
    return backupService.createBackup(...args);
  },
  auditLog,
  onInvalid: console.error,
});
void processPendingCloudTrashItems();
const cloudTempReconciliationIntervalMs = parseBoundedNumber("CLOUD_TEMP_RECONCILIATION_INTERVAL_MS", 30_000, 1_000, 60 * 60 * 1000);
const recoverCloudTempMutations = () => restoreRequestGate.run(async () => {
  if (isZk10LegacyBackupStrict()) return;
  if (!isCloudStorageEnabled()) return;
  let pendingUploads = {};
  try { pendingUploads = loadPendingUploads(); }
  catch (error) { console.error("[cloud-temp] pending registry unavailable:", sanitizeLogValue(error.message)); }
  for (const [key, entry] of Object.entries(pendingUploads)) {
    const fileName = path.basename(entry?.fileName || key);
    const folderId = entry?.folderId || (String(key).includes("/") ? String(key).split("/")[0] : ROOT_FOLDER_ID);
    const localPath = path.join(getFolderStoragePath("./temp", folderId), fileName);
    if (fileName && isExistingFile(localPath) && !cloudTempMutationQueue.hasPending(folderId, fileName)) {
      try { await cloudTempMutationQueue.enqueue(folderId, fileName, "present"); }
      catch (error) { console.error("[cloud-temp] pending upload reconciliation failed:", sanitizeLogValue(error.message)); }
    }
  }
  await cloudTempMutationQueue.processAll();
}).catch((error) => {
  console.error("[cloud-temp] startup reconciliation failed:", sanitizeLogValue(error.message));
});
const retryCloudTempMutations = () => restoreRequestGate.run(() => {
  if (isZk10LegacyBackupStrict()) return;
  return cloudTempMutationQueue.processAll();
}).catch((error) => {
  console.error("[cloud-temp] retry reconciliation failed:", sanitizeLogValue(error.message));
});
setTimeout(() => { void recoverCloudTempMutations(); }, 0);
setInterval(() => { void retryCloudTempMutations(); }, cloudTempReconciliationIntervalMs);
const cloudUploadReconciliationIntervalMs = parseBoundedNumber("CLOUD_UPLOAD_RECONCILIATION_INTERVAL_MS", 30_000, 1_000, 60 * 60 * 1000);
const recoverCloudUploadMutations = () => requestCloudUploadMutationDrain("startup reconciliation");
const retryCloudUploadMutations = () => requestCloudUploadMutationDrain("retry reconciliation");
setTimeout(() => { void recoverCloudUploadMutations(); }, 0);
setInterval(() => { void retryCloudUploadMutations(); }, cloudUploadReconciliationIntervalMs);
setInterval(() => {
  void restoreRequestGate.run(() => cleanupExpiredTemporaryItems()).catch((error) => {
    console.error("Falha ao limpar expiracoes temporarias:", sanitizeLogValue(error.message));
  });
}, 60 * 1000);
setInterval(() => { void restoreRequestGate.run(() => cleanupExpiredPublicLinks()); }, 60 * 1000);
setInterval(() => {
  void restoreRequestGate.run(() => cleanupExpiredTrashItems()).catch((error) => {
    console.error("Falha ao limpar lixeira expirada:", sanitizeLogValue(error.message));
  });
}, 60 * 60 * 1000);
setInterval(() => { void processPendingCloudTrashItems(); }, 60 * 1000);
setInterval(() => { void processPendingCloudRestoreSync().catch(() => {}); }, 60 * 1000);
setInterval(() => {
  void restoreRequestGate.run(() => cleanupExpiredChunkSessions()).catch((error) => {
    console.error("[chunk-upload] expiry sweep failed:", sanitizeLogValue(error.message));
  });
}, CHUNK_UPLOAD_SESSION_SWEEP_INTERVAL_MS);
setInterval(() => {
  void restoreRequestGate.run(() => cleanupOrphanTempUploads()).catch((error) => {
    console.error("Falha ao limpar uploads temporarios orfaos:", sanitizeLogValue(error.message));
  });
}, 60 * 1000);
setInterval(() => { void restoreRequestGate.run(() => cleanupIncomingUploads()); }, 60 * 1000);
app.use(createHttpNotFoundHandler());
app.use(createHttpErrorHandler());

const listenForRequests = () => {
  const onListening = () => {
    void (async () => {
      try {
        if (startupRestoreCoordinator) {
          const acknowledgement = restoreService.acknowledgeWholeRestoreInstance(undefined, { deferCompletion: true });
          console.log(`[restore] startup acknowledgement ${acknowledgement.acknowledgedInstances}/${acknowledgement.requiredInstances}`);
          if (acknowledgement.allAcknowledged) {
            await restoreService.reconcileUnknownProviderInventory();
            // Keep the restore barrier in place until the account-share import is durable.
            if (shouldUseDatabase()) {
              runMigrations({ backup: false });
              importAccountSharesOnStartup(path.resolve(path.dirname(ACCOUNT_SHARES_FILE)), { allowCoordinator: true });
            }
            const completed = restoreService.acknowledgeWholeRestoreInstance();
            if (!completed.complete) throw new Error("Whole-restore startup acknowledgement did not complete");
            trashService.reconcilePendingTrashMoves(getTrashLoaders());
          }
        }
      } catch (error) {
        console.error("[restore] startup acknowledgement or provider inventory initialization failed; startup blocked:", sanitizeLogValue(error.message));
        server.close();
        // Node 24 on Windows can abort in libuv when exiting before async handles finish closing.
        setTimeout(() => process.exit(1), 100);
        return;
      }
      startupRestoreLease();
      const address = server.address();
      const host = address && typeof address === "object" ? address.address : "localhost";
      const port = address && typeof address === "object" ? address.port : PORT;
      const displayHost = host.includes(":") ? `[${host}]` : host;
      console.log(`Servidor rodando em http://${displayHost}:${port}`);
    })();
  };

  // Test fixture credentials stay local even after the bootstrap opt-in is removed.
  if (publishedSampleCredentialsPresent) {
    server.listen(PORT, "127.0.0.1", onListening);
    return;
  }

  server.listen(PORT, onListening);
};
void (async () => {
  await backupService.recoverRetentionAtStartup();
  restoreService.recoverQuarantineRestore();
  if (typeof cloudStorage.resolveInventoryContext === "function") await cloudStorage.resolveInventoryContext();
  if (!startupRestoreCoordinator) {
    await restoreService.reconcileUnknownProviderInventory();
    await cleanupExpiredChunkSessions();
    void processPendingCloudRestoreSync().catch(() => {});
  }
  // The store's first durable write must not be in flight when requests arrive. A failed
  // open still listens: the sync routes answer 503 on their own.
  await syncRoutes.ready.catch(() => {});
  listenForRequests();
})().catch((error) => {
  startupRestoreLease();
  console.error("[restore] backup history recovery or provider inventory initialization failed; startup blocked:", sanitizeLogValue(error.message));
  process.exit(1);
});
