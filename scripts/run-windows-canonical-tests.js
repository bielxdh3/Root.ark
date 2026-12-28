"use strict";

const { spawn } = require("node:child_process");
const { createHash } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { StringDecoder } = require("node:string_decoder");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");
const { getNpmInvocation } = require("./release-gate-environment");
const { parseAclFailureDiagnostic } = require("./acl-test-failure-diagnostic");
const { parseEdgeFailureDiagnostic } = require("./edge-test-failure-diagnostic");
const { backupRestoreChildOutput } = require("./release-gate-child-diagnostics");

// Hosted Windows can terminate a process before Node exit/close callbacks run.
// Small, synchronous and secret-safe progress breadcrumbs preserve the last
// observed state even when the final TAP summary cannot be emitted.
const HEARTBEAT_MS = 15_000;
const IDLE_LIMIT_MS = 15 * 60_000;
// Stay below the 90-minute Actions job limit so setup and final reporting fit.
const TOTAL_LIMIT_MS = 80 * 60_000;
const SAFE_CODES = new Set(["ERR_ASSERTION", "ERR_TEST_FAILURE", "SQLITE_BUSY", "SQLITE_IOERR_LOCK",
  "SQLITE_LOCKED", "ENOENT", "EACCES", "EPERM", "EADDRINUSE", "ETIMEDOUT",
  "ECONNRESET", "ERR_DLOPEN_FAILED", "MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND"]);
const SAFE_FAILURE_TYPES = new Set(["testCodeFailure", "hookFailed", "cancelledByParent",
  "uncaughtException", "unhandledRejection", "subtestsFailed"]);
const SAFE_AUDIT_READ_ERROR_TYPES = new Set(["NONE", "OTHER", "Error", "AggregateError", "AssertionError",
  "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError"]);
const SAFE_AUDIT_READ_ERROR_CODES = new Set(["NONE", "OTHER", "ERR_ASSERTION", "ERR_TEST_FAILURE", "SQLITE_BUSY",
  "SQLITE_LOCKED", "SQLITE_IOERR_LOCK", "ENOENT", "EACCES", "EPERM", "ETIMEDOUT", "ECONNRESET", "ERR_DLOPEN_FAILED",
  "MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND", "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE", "AUDIT_INTEGRITY_FAILED",
  "AUDIT_HMAC_KEY_INVALID"]);
function isSafeAuditReadErrorCode(code) {
  return SAFE_AUDIT_READ_ERROR_CODES.has(code)
    || /^(?:SQLITE_[A-Z0-9_]{1,40}|ERR_[A-Z0-9_]{2,40}|E[A-Z0-9_]{2,20})$/.test(code);
}
const SAFE_AUDIT_READ_ERROR_HINTS = new Set(["NONE", "OTHER", "SQLITE_BUSY", "WINDOWS_ACL_TIMEOUT", "WINDOWS_ACL_REJECTED",
  "WINDOWS_ACL_UNTRUSTED_PATH", "AUDIT_JOURNAL_MISSING", "AUDIT_JOURNAL_DURABILITY", "AUDIT_JOURNAL_FILE_INVALID",
  "AUDIT_RESTORE_GUARD", "AUDIT_LEGACY_READ", "AUDIT_FILE_VERIFY", "WINDOWS_ACL_CHECK", "AUDIT_SCHEMA_VERIFY",
  "AUDIT_JOURNAL_OPEN", "AUDIT_DEFER", "MAIN_DATABASE_OPEN"]);
const SAFE_AUDIT_READ_PHASES = new Set(["UNKNOWN", "STARTUP", "LOAD_DATABASE", "ENSURE_PENDING_JOURNAL",
  "WRITE_STARTED_MARKER", "WAIT_FOR_GO", "DEFER_AUDIT", "WRITE_DEFER_RETURNED", "WRITE_BLOCKED_MARKER",
  "WAIT_FOR_READER", "RETRY_DEFER", "APPEND_AUDIT", "WRITE_DONE_MARKER", "CLOSE_DATABASE"]);
const SAFE_AUDIT_READ_FILE_STATES = new Set(["NONE", "SAFE", "UNKNOWN", "DB_NOT_FILE", "DB_SYMLINK", "DB_LINK_COUNT",
  "RECORD_UNAVAILABLE", "WAL_NOT_FILE", "WAL_SYMLINK", "WAL_LINK_COUNT", "SHM_NOT_FILE", "SHM_SYMLINK", "SHM_LINK_COUNT"]);
const hash = (value) => createHash("sha256").update(value).digest("hex").slice(0, 24);
const ISSUE65_FIXTURE_TITLE = "strict ZK10 rejects authenticated legacy POST, PUT and chunk multipart before any disk or cloud intent";
const ISSUE65_FIXTURE_PATH = "test/issue-65-zk10-strict-legacy-upload-ingress.test.js";
const ISSUE65_FIXTURE_TITLE_HASH = hash(ISSUE65_FIXTURE_TITLE);
const ISSUE65_FIXTURE_PATH_HASH = hash(ISSUE65_FIXTURE_PATH);
const BACKUP_RESTORE_TEST_PATH_HASH = hash("test/backup-restore-transaction-boundary.test.js");
const ISSUE65_FIXTURE_DIAGNOSTIC = /^# ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_FILE_OPEN code=ENOENT fixtureId=([a-f0-9]{16})$/;
const ISSUE65_FIXTURE_DIFF_DIAGNOSTIC = /^# ROOTARK_FIXTURE_V1 case=ZK10_STRICT_INGRESS stage=SNAPSHOT_DIFF kind=(added|removed|modified) paths=([A-Za-z0-9._/,-]{1,1200}) more=(0|[1-9]\d{0,3})$/;
const ISSUE392_AUDIT_TEMP_TITLE_HASH = hash("issue 392 audit fixture does not reuse an existing temp directory");
const ISSUE392_AUDIT_TEMP_PATH_HASH = hash("test/issue-392-audit-temp-directory.test.js");
const ISSUE67_AUDIT_FENCE_TITLE_HASH = hash("issue 67 route: recovery audit batches drain outside the SQLite account fence");
const ISSUE67_AUDIT_FENCE_PATH_HASH = hash("test/issue-67-recovery-audit-account-fence.test.js");
const ISSUE67_AUDIT_FENCE_CODES = new Set(["ERR_ASSERTION", "SYNC_RECOVERY_AUDIT_UNAVAILABLE",
  "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE", "SYNC_ATOMIC_ACCOUNT_AUTH_REJECTED", "SYNC_ATOMIC_REGISTRY_STORAGE_UNSAFE",
  "SQLITE_BUSY", "SQLITE_LOCKED",
  "SQLITE_BUSY_SNAPSHOT", "SQLITE_IOERR_LOCK", "ETIMEDOUT", "EACCES", "EPERM", "ENOENT",
  "AUDIT_INTEGRITY_FAILED", "AUDIT_HMAC_KEY_INVALID", "SYNC_RECOVERY_AUDIT_OUTBOX_FULL",
  "SYNC_COMMIT_INDETERMINATE", "OTHER", "NONE"]);
const ISSUE67_AUDIT_FENCE_MESSAGE_CLASSES = new Set(["atomic-registry-storage-unsafe", "windows-acl-untrusted-ancestor", "private-journal-permissions",
  "private-journal-inode", "private-journal-unavailable", "audit-schema", "sqlite-configuration", "sqlite-lock",
  "filesystem-missing", "timeout", "audit-integrity", "other"]);
const ISSUE67_AUDIT_FENCE_ASSERT_VALUES = /^(?:null|undefined|boolean:(?:true|false)|number:-?(?:0|[1-9][0-9]{0,18})|string-length:(?:0|[1-9][0-9]{0,5})|array-length:(?:0|[1-9][0-9]{0,5})|object|number-list:(?:empty|(?:0|[1-9][0-9]{0,8})(?:,(?:0|[1-9][0-9]{0,8})){0,7}))$/;
const ISSUE67_AUDIT_FENCE_PROCESS_DIAGNOSTIC = /^    ROOTARK_ISSUE67_AUDIT_FENCE_PROCESS_V1 exit=(none|0|[1-9][0-9]{0,9}) signal=(none|other|SIGABRT|SIGINT|SIGKILL|SIGQUIT|SIGSEGV|SIGTERM|SIGBREAK) spawn=(none|other|ETIMEDOUT|ENOENT|EACCES|EPERM|EPIPE|EAGAIN|EINTR|EMFILE|ENOBUFS|ENOMEM) stderrBytes=(0|[1-9][0-9]{0,7})$/;
const ISSUE67_AUDIT_FENCE_STDERR_DIAGNOSTIC = /^    ROOTARK_ISSUE67_AUDIT_FENCE_STDERR_V1 code=([A-Z0-9_]{1,64}) causeCode=([A-Z0-9_]{1,64}) deferredAuditCalls=(0|[1-9][0-9]{0,6}) appendedAuditCalls=(0|[1-9][0-9]{0,6}) causeClass=(none|journal-permissions|audit-integrity|journal-capacity|other) messageClass=(capacity|writer|journal|other)$/;
const ISSUE67_AUDIT_FENCE_ASSERT_DIAGNOSTIC = /^    ROOTARK_ISSUE67_AUDIT_FENCE_ASSERT_V1 type=(AssertionError|Error|TypeError|RangeError|ReferenceError|SyntaxError|TimeoutError|other) code=([A-Z0-9_]{1,64}) operator=(none|strictEqual|deepStrictEqual|throws|rejects|match|ok|notStrictEqual) expected=([^ ]{1,64}) actual=([^ ]{1,64}) messageClass=([a-z-]{1,80}) frame=(none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6})$/;
const BACKUP_POLICY_RENAME_TITLE_HASH = hash("abrupt exit after provider-orphan policy rename restores the prior pair before provider work and listener resume");
const BACKUP_POLICY_RENAME_PATH_HASH = hash("test/backup-restore-transaction-boundary.test.js");
const ISSUE392_AUDIT_TEMP_CHILD_TAIL = /^    CHILD_TAIL_HASH_V1 observed=(0|[1-9][0-9]{0,6}) subtests=(0|[1-9][0-9]{0,6}) lastResultSha256=([a-f0-9]{24}|none) lastSubtestSha256=([a-f0-9]{24}|none) hintOnly=1$/;
const ISSUE392_AUDIT_TEMP_CHILD_DIAGNOSTIC = new RegExp([
  "^    CHILD_DIAG_V1",
  "exit=(unknown|0|[1-9][0-9]{0,2})",
  "signal=(none|other|SIGABRT|SIGINT|SIGKILL|SIGQUIT|SIGSEGV|SIGTERM|SIGBREAK)",
  "spawn=(none|other|EACCES|EAGAIN|EINTR|EMFILE|ENOBUFS|ENOENT|ENOMEM|EPERM|ETIMEDOUT|EPIPE)",
  "footer=(valid|invalid|missing)",
  "progress=(none|[1-9][0-9]{0,6}:[1-9][0-9]{0,6})",
  "reporter=(tap|spec|none)",
  "hint=(node_trace|node_exception|none)",
  "failCount=(unknown|0|[1-9][0-9]{0,6})",
  "failTop=(none|[1-9][0-9]{0,6}(?:,[1-9][0-9]{0,6}){0,5}[+]?)",
  "failNested=(none|(?:4|8|12|16|20|24):[1-9][0-9]{0,6}(?:,(?:4|8|12|16|20|24):[1-9][0-9]{0,6}){0,5}[+]?)",
  "window=(sampled|complete)$",
].join(" "));
const ISSUE394_ACCOUNT_RECREATE_TITLE = "deleting and recreating an account does not restore its retained group authorization";
const ISSUE394_ACCOUNT_RECREATE_PATH = "test/auth-security.test.js";
const ISSUE394_ACCOUNT_RECREATE_STAGES = new Set(["FIXTURE_SETUP", "PORT_ALLOCATION", "SERVER_START",
  "SERVER_READY", "AGENT_LOGIN", "BASELINE_GROUP_ACCESS", "BASELINE_GROUP_ACCESS_STATUS",
  "ADMIN_LOGIN", "ACCOUNT_DELETE", "ACCOUNT_DELETE_STATUS", "ACCOUNT_RECREATE",
  "ACCOUNT_RECREATE_STATUS", "RECREATED_LOGIN", "SESSION_VERSION_ADVANCED",
  "RECREATED_GROUP_ACCESS", "RECREATED_GROUP_ACCESS_STATUS", "PERSISTED_GROUP_STATE",
  "GROUP_MEMBERSHIP_CLEARED", "GROUP_KEY_EPOCH_ADVANCED", "GROUP_KEY_MANIFEST_INVALIDATED"]);
const ISSUE394_ACCOUNT_RECREATE_CODES = new Set(["ASSERTION", "NETWORK", "FILESYSTEM", "RUNTIME"]);
const ISSUE394_ACCOUNT_RECREATE_DIAGNOSTIC = /^# ROOTARK_ISSUE394_ACCOUNT_RECREATE_V1 stage=([A-Z_]{1,40}) code=([A-Z_]{1,16})$/;
const ISSUE394_STARTUP_ERROR_TYPES = new Set(["Error", "AggregateError", "AssertionError", "EvalError",
  "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError"]);
const ISSUE394_STARTUP_STDERR_CODES = new Set(["EADDRINUSE", "EACCES", "ECONNREFUSED", "ECONNRESET", "EEXIST", "EIO",
  "EMFILE", "ENFILE", "ENOENT", "ENOTDIR", "EPERM", "ETIMEDOUT", "ERR_DLOPEN_FAILED", "ERR_INVALID_ARG_TYPE",
  "ERR_INVALID_ARG_VALUE", "ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND", "RESTORE_ACK_GATE", "RESTORE_INIT_GATE",
  "CHUNK_ACL_UNTRUSTED_PRINCIPAL", "CHUNK_ACL_VALIDATION_FAILED", "CHUNK_ACL_EXEC_TIMEOUT"]);
const ISSUE394_ACCOUNT_RECREATE_CHILD_DIAGNOSTIC = new RegExp([
  "^# ROOTARK_ISSUE394_ACCOUNT_RECREATE_CHILD_V1",
  "spawn=(not_started|spawned|error)",
  "exitCode=(none|0|[1-9][0-9]{0,9})",
  "signal=(none|other|SIGABRT|SIGBREAK|SIGFPE|SIGILL|SIGINT|SIGKILL|SIGQUIT|SIGSEGV|SIGTERM)",
  "close=(open|closed)",
  "alive=(yes|no)",
  "stderrCode=(NONE|OTHER|EADDRINUSE|EACCES|ECONNREFUSED|ECONNRESET|EEXIST|EIO|EMFILE|ENFILE|ENOENT|ENOTDIR|EPERM|ETIMEDOUT|ERR_DLOPEN_FAILED|ERR_INVALID_ARG_TYPE|ERR_INVALID_ARG_VALUE|ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND|RESTORE_ACK_GATE|RESTORE_INIT_GATE|CHUNK_ACL_UNTRUSTED_PRINCIPAL|CHUNK_ACL_VALIDATION_FAILED|CHUNK_ACL_EXEC_TIMEOUT)",
  "stderrType=(NONE|Error|AggregateError|AssertionError|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError)",
  "stderrFrame=(none|[A-Za-z0-9_.-]{1,80}\\.js:[1-9][0-9]{0,6})",
  "stderrCallerFrame=(none|[A-Za-z0-9_.-]{1,80}\\.js:[1-9][0-9]{0,6})$",
].join(" "));
const ISSUE394_ACCOUNT_RECREATE_TITLE_HASH = hash(ISSUE394_ACCOUNT_RECREATE_TITLE);
const ISSUE394_ACCOUNT_RECREATE_PATH_HASH = hash(ISSUE394_ACCOUNT_RECREATE_PATH);

function parseIssue394AccountRecreateDiagnostic(line, pending) {
  if (!pending || typeof line !== "string" || line.length > 160) return null;
  const match = ISSUE394_ACCOUNT_RECREATE_DIAGNOSTIC.exec(line);
  if (!match) return null;
  const [, stage, code] = match;
  if (!ISSUE394_ACCOUNT_RECREATE_STAGES.has(stage) || !ISSUE394_ACCOUNT_RECREATE_CODES.has(code)
    || pending.nameHash !== ISSUE394_ACCOUNT_RECREATE_TITLE_HASH
    || pending.pathHash !== ISSUE394_ACCOUNT_RECREATE_PATH_HASH) return null;
  return { stage, code };
}

function classifyIssue394StartupStderr(stderr) {
  if (typeof stderr !== "string" || stderr.length === 0) return "NONE";
  if (/^\[restore\] startup acknowledgement or provider inventory initialization failed; startup blocked:/m.test(stderr)) return "RESTORE_ACK_GATE";
  if (/^\[restore\] backup history recovery or provider inventory initialization failed; startup blocked:/m.test(stderr)) return "RESTORE_INIT_GATE";
  if (/\bUntrusted principal can replace chunk staging path\b/.test(stderr)) return "CHUNK_ACL_UNTRUSTED_PRINCIPAL";
  if (/\bWindows chunk staging ACL validation timed out\b/.test(stderr)) return "CHUNK_ACL_EXEC_TIMEOUT";
  if (/\bWindows chunk staging ACL validation failed\b/.test(stderr)) return "CHUNK_ACL_VALIDATION_FAILED";
  if (/\bCannot find module\b/.test(stderr)) return "MODULE_NOT_FOUND";
  const codes = stderr.match(/\b(?:ERR_[A-Z0-9_]{1,48}|[A-Z][A-Z0-9_]{1,40})\b/g) || [];
  return codes.find((code) => ISSUE394_STARTUP_STDERR_CODES.has(code)) || "OTHER";
}

function issue394StartupStderrDetails(stderr) {
  if (typeof stderr !== "string" || stderr.length === 0)
    return { errorType: "NONE", frame: "none", callerFrame: "none" };
  const typeMatch = stderr.match(/\b(AggregateError|AssertionError|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError|Error):/);
  let frame = "none";
  let callerFrame = "none";
  let sawChunkAclFrame = false;
  for (const line of stderr.split(/\r?\n/)) {
    const match = /^\s*at\s+(?:.*[\\/])?([A-Za-z0-9_.-]{1,80}\.js):(\d{1,7}):\d{1,7}\)?$/.exec(line);
    if (match) {
      const currentFrame = `${match[1]}:${match[2]}`;
      if (frame === "none") frame = currentFrame;
      if (match[1] === "chunkUploadWindowsAcl.js") {
        sawChunkAclFrame = true;
        continue;
      }
      if (sawChunkAclFrame) {
        callerFrame = currentFrame;
        break;
      }
    }
  }
  return { errorType: typeMatch && ISSUE394_STARTUP_ERROR_TYPES.has(typeMatch[1]) ? typeMatch[1] : "NONE", frame, callerFrame };
}

function parseIssue394AccountRecreateChildDiagnostic(line, pending) {
  if (!pending || typeof line !== "string" || line.length > 440
    || pending.nameHash !== ISSUE394_ACCOUNT_RECREATE_TITLE_HASH
    || pending.pathHash !== ISSUE394_ACCOUNT_RECREATE_PATH_HASH
    || pending.accountRecreation?.stage !== "SERVER_READY"
    || pending.accountRecreation?.code !== "NETWORK") return null;
  const match = ISSUE394_ACCOUNT_RECREATE_CHILD_DIAGNOSTIC.exec(line);
  if (!match) return null;
  const exitCode = match[2] === "none" ? null : Number(match[2]);
  if (exitCode !== null && (!Number.isSafeInteger(exitCode) || exitCode > 0xffffffff)) return null;
  return { spawn: match[1], exitCode, signal: match[3], close: match[4], alive: match[5] === "yes",
    stderrCode: match[6], stderrType: match[7], stderrFrame: match[8], stderrCallerFrame: match[9] };
}

function parseIssue65FixtureEntryDiagnostic(line, pending) {
  if (!pending || pending.nameHash !== ISSUE65_FIXTURE_TITLE_HASH
    || pending.pathHash !== ISSUE65_FIXTURE_PATH_HASH) return null;
  const match = typeof line === "string" && line.length <= 150
    ? ISSUE65_FIXTURE_DIAGNOSTIC.exec(line) : null;
  return match ? { stage: "SNAPSHOT_FILE_OPEN", code: "ENOENT", fixtureId: match[1] } : null;
}

function parseIssue65FixtureSnapshotDiffDiagnostic(line, pending) {
  if (!pending || pending.nameHash !== ISSUE65_FIXTURE_TITLE_HASH
    || pending.pathHash !== ISSUE65_FIXTURE_PATH_HASH) return null;
  const match = typeof line === "string" && line.length <= 1400
    ? ISSUE65_FIXTURE_DIFF_DIAGNOSTIC.exec(line) : null;
  if (!match) return null;
  const paths = match[2].split(",");
  if (paths.length === 1 && paths[0] === "unclassified")
    return { kind: match[1], paths, more: Number(match[3]) };
  if (paths.length > 8 || paths.some((value) => {
    const parts = value.split("/");
    return !/^(?:uploads|temp|data)$/.test(parts[0]) || parts.length > 9
      || parts.slice(1).some((part) => !/^[A-Za-z0-9._-]{1,160}$/.test(part)
        || part === "." || part === "..");
  })) return null;
  return { kind: match[1], paths, more: Number(match[3]) };
}
// Only a complete, trailing TAP directive token excuses "not ok". Node's
// TAP emitter preserves whitespace-only reasons (todo: " " -> "# TODO  ").
// Keep rejecting a single stray trailing blank and malformed tokens.
function tapExemption(title) {
  const directive = / # (TODO|SKIP)(?:[ \t]+\S.*|[ \t]{2,})?$/i.exec(title);
  return directive ? directive[1].toUpperCase() : null;
}
function categoryFor(code) {
  if (code === "ERR_ASSERTION") return "assertion";
  if (["SQLITE_BUSY", "SQLITE_LOCKED"].includes(code)) return "sqlite_busy";
  if (["ENOENT", "EACCES", "EPERM", "EADDRINUSE"].includes(code)) return "filesystem";
  if (["ETIMEDOUT", "ECONNRESET"].includes(code)) return "network_timeout";
  if (["ERR_DLOPEN_FAILED", "MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND"].includes(code)) return "dependency";
  if (code === "ERR_TEST_FAILURE") return "runtime";
  return "unknown";
}

function canonicalWindowsTestEnvironment(environment = process.env,
  platform = process.platform, tempDirectory = os.tmpdir()) {
  if (platform !== "win32") return environment;
  // Hosted Windows runners can expose TEMP through an administrator-managed
  // junction. ZK SQLite fixtures must use the actual directory so their
  // strict ancestor-junction guard still rejects untrusted paths.
  const canonicalTemp = fs.realpathSync.native(tempDirectory);
  if (!fs.statSync(canonicalTemp).isDirectory()) {
    throw Error("Windows canonical suite requires a real temporary directory");
  }
  // NODE_OPTIONS treats Windows backslashes as escapes, so use a forward-slash absolute preload path.
  const preloadPath = path.resolve(__dirname, "windows-test-stdout-workaround.js").replaceAll("\\", "/");
  const existingNodeOptions = typeof environment.NODE_OPTIONS === "string" ? environment.NODE_OPTIONS.trim() : "";
  const nodeOptions = existingNodeOptions.includes(preloadPath)
    ? existingNodeOptions : [existingNodeOptions, `--require="${preloadPath}"`].filter(Boolean).join(" ");
  return { ...environment, TEMP: canonicalTemp, TMP: canonicalTemp, NODE_OPTIONS: nodeOptions };
}

function createTapProgressRecorder(write) {
  const state = { results: 0, failures: 0, plan: false, tests: null,
    reportedFailures: null, reportedPasses: null,
    lastResultHash: "none", lastSubtestHash: "none", subtests: 0,
    observedFailures: 0, topLevelTodos: 0, topLevelSkips: 0,
    nestedResults: 0, nestedObservedFailures: 0, nestedFailures: 0,
    nestedTodos: 0, nestedSkips: 0, lastNestedFailureHash: "none",
    fileBoundaries: 0, lastFileHash: "none" };
  const categories = { assertion: 0, sqlite_busy: 0, filesystem: 0,
    network_timeout: 0, dependency: 0, runtime: 0, unknown: 0 };
  const failurePaths = new Map();
  const moduleExits = new Map();
  let moduleExitTotal = 0;
  const nestedFailurePaths = new Map();
  const nestedFailureDepths = { 2: 0, 4: 0, 6: 0, 8: 0, other: 0 };
  let pending = null;
  let nestedPending = null;
  let backupRestoreChildDiagnostic = "";
  let backupRestoreModuleFailure = false;
  let backupRestoreDiagnosticEmitted = false;
  let detailed = 0;
  // Preserve one bounded diagnostic per failed top-level test. A single
  // cascading fixture failure can exceed the old twelve-detail limit.
  const MAX_FAILURE_DETAILS = 64;
  let nestedDetailed = 0;
  let verifiedAclOverflowDetails = 0;
  const fileLocation = (location) => {
    const file = /(?:^|[\\/]+)test[\\/]+([A-Za-z0-9._-]{1,160}\.test\.js):\d+:\d+$/.exec(location);
    return file ? hash(`test/${file[1]}`) : "none";
  };
  const fileLocationLine = (location) => {
    const file = /(?:^|[\\/]+)test[\\/]+[A-Za-z0-9._-]{1,160}\.test\.js:(\d+):\d+$/.exec(location);
    return file ? Number(file[1]) : null;
  };
  const fileStackLocationLine = (frame, expectedPathHash) => {
    const file = /(?:^|[\\/]+)test[\\/]+([A-Za-z0-9._-]{1,160}\.test\.js):(\d+):\d+\)?$/.exec(frame.trim());
    if (!file || hash(`test/${file[1]}`) !== expectedPathHash) return null;
    return Number(file[2]);
  };
  // Node TAP quotes Windows locations with doubled backslashes, but prints
  // stack frames with ordinary separators. Match the complete source path
  // in memory, not merely its basename. Do not guess case or resolve aliases.
  const sourcePathHash = (source) => {
    if (/^[A-Za-z]:[\\/]/.test(source)) return hash(source.replace(/[\\/]+/g, "/"));
    if (source.startsWith("/") && !source.includes("\\")) return hash(source);
    return null;
  };
  const finishNested = () => {
    if (!nestedPending) return;
    if (nestedPending.pathHash !== "none" && (nestedFailurePaths.size < 32 || nestedFailurePaths.has(nestedPending.pathHash))) {
      nestedFailurePaths.set(nestedPending.pathHash, (nestedFailurePaths.get(nestedPending.pathHash) || 0) + 1);
    }
    if (nestedDetailed < 8) {
      const location = nestedPending.locationLine === null ? "" : ` locationLine=${nestedPending.locationLine}`;
      const assertion = nestedPending.assertionLine === null ? "" : ` assertionLine=${nestedPending.assertionLine}`;
      const statusComparison = nestedPending.operator === "strictEqual"
        && nestedPending.expectedStatus !== null && nestedPending.actualStatus !== null
        ? ` expectedStatus=${nestedPending.expectedStatus} actualStatus=${nestedPending.actualStatus}` : "";
      write(`FAIL nested detail depth=${nestedPending.depth} index=${nestedPending.index} nameSha256=${nestedPending.nameHash} testPathSha256=${nestedPending.pathHash} failureType=${nestedPending.failureType} code=${nestedPending.code}${location}${assertion}${statusComparison}`);
      nestedDetailed++;
    }
    nestedPending = null;
  };
  const finish = () => {
    finishNested();
    if (!pending) return;
    const category = categoryFor(pending.code);
    categories[category]++;
    if (pending.pathHash !== "none") {
      failurePaths.set(pending.pathHash, (failurePaths.get(pending.pathHash) || 0) + 1);
    }
    // Retain aggregate process evidence even after the individual detail cap.
    // Use the existing bounded module-exit contract, not arbitrary TAP text.
    const hasModuleExit = pending.fileProcessFailed && pending.failureType === "testCodeFailure"
      && pending.code === "ERR_TEST_FAILURE" && pending.moduleExitCode !== null;
    const hasVerifiedModuleExit = hasModuleExit && pending.moduleYamlComplete && !pending.moduleYamlAmbiguous
      && pending.modulePathHash !== "none" && pending.modulePathHash === pending.pathHash;
    const failedBackupRestoreModule = hasVerifiedModuleExit
      && pending.pathHash === BACKUP_RESTORE_TEST_PATH_HASH && pending.moduleExitCode !== 0;
    if (hasModuleExit) {
      const exit = pending.moduleExitCode;
      moduleExits.set(exit, (moduleExits.get(exit) || 0) + 1);
      moduleExitTotal++;
    }
    if (failedBackupRestoreModule) {
      backupRestoreModuleFailure = true;
      if (backupRestoreChildDiagnostic && !backupRestoreDiagnosticEmitted) {
        write(backupRestoreChildDiagnostic);
        backupRestoreDiagnosticEmitted = true;
      }
    }
    if (detailed < MAX_FAILURE_DETAILS) {
      const acl = pending.acl
        ? ` aclStage=${pending.acl.stage} aclError=${pending.acl.code} aclTrust=${pending.acl.trust}` : "";
      const edge = pending.edge
        ? ` edgeStage=${pending.edge.stage} edgeError=${pending.edge.code}` : "";
      const fixture = pending.fixtureEntry
        ? ` fixtureStage=${pending.fixtureEntry.stage} fixtureError=${pending.fixtureEntry.code} fixtureId=${pending.fixtureEntry.fixtureId}` : "";
      const fixtureDiff = pending.fixtureDiff
        ? ` fixtureDiffKind=${pending.fixtureDiff.kind} fixtureDiffPaths=${pending.fixtureDiff.paths.join(",")}`
          + ` fixtureDiffMore=${pending.fixtureDiff.more}` : "";
      const accountRecreation = pending.accountRecreation
        ? ` groupRecreationStage=${pending.accountRecreation.stage} groupRecreationError=${pending.accountRecreation.code}` : "";
      const accountRecreationChild = pending.accountRecreationChild
        ? ` groupRecreationChildSpawn=${pending.accountRecreationChild.spawn}`
          + ` groupRecreationChildExitCode=${pending.accountRecreationChild.exitCode ?? "none"}`
          + ` groupRecreationChildSignal=${pending.accountRecreationChild.signal}`
          + ` groupRecreationChildClose=${pending.accountRecreationChild.close}`
          + ` groupRecreationChildAlive=${pending.accountRecreationChild.alive ? "yes" : "no"}`
          + ` groupRecreationStderrCode=${pending.accountRecreationChild.stderrCode}`
          + ` groupRecreationStderrType=${pending.accountRecreationChild.stderrType}`
          + ` groupRecreationStderrFrame=${pending.accountRecreationChild.stderrFrame}`
          + ` groupRecreationStderrCallerFrame=${pending.accountRecreationChild.stderrCallerFrame}` : "";
      // Node 22 reports a failed test-file process as an ERR_TEST_FAILURE
      // under the file's escaped TAP label. Its numeric exit status is the
      // only safe additional clue about this aggregate failure.
      const moduleExit = hasVerifiedModuleExit
        ? ` moduleExitCode=${pending.moduleExitCode}` : "";
      const location = pending.locationLine === null ? "" : ` locationLine=${pending.locationLine}`;
      const assertion = pending.assertionLine === null ? "" : ` assertionLine=${pending.assertionLine}`;
      const message = pending.messageHash ? ` errorSha256=${pending.messageHash}` : "";
      const operator = pending.operator ? ` operator=${pending.operator}` : "";
      write(`FAIL detail index=${pending.index} nameSha256=${pending.nameHash} testPathSha256=${pending.pathHash} failureType=${pending.failureType} code=${pending.code} category=${category}${moduleExit}${location}${assertion}${message}${operator}${acl}${edge}${fixture}${fixtureDiff}${accountRecreation}${accountRecreationChild}`);
      detailed++;
    } else if (pending.acl && verifiedAclOverflowDetails < 4) {
      // Numerous unrelated failed tests must not suppress the bounded, strictly
      // allowlisted ACL diagnostics needed to investigate hosted security gates.
      // parseAclFailureDiagnostic already verified case, test title and path hashes.
      write(`FAIL verified ACL detail index=${pending.index} nameSha256=${pending.nameHash} testPathSha256=${pending.pathHash} aclStage=${pending.acl.stage} aclError=${pending.acl.code} aclTrust=${pending.acl.trust}`);
      verifiedAclOverflowDetails++;
    }
    if (pending.auditChildSummary) {
      write("FAIL audit child summary observed=" + pending.auditChildSummary.observed
        + " hints=" + pending.auditChildSummary.hints
        + " incomplete=" + pending.auditChildSummary.incomplete);
    }
    if (pending.auditChildTail) {
      write("FAIL audit child tail observed=" + pending.auditChildTail.observed
        + " subtests=" + pending.auditChildTail.subtests
        + " lastResultSha256=" + pending.auditChildTail.lastResultSha256
        + " lastSubtestSha256=" + pending.auditChildTail.lastSubtestSha256
        + " hintOnly=1");
    }
    if (pending.auditChildDiagnostic) {
      const detail = pending.auditChildDiagnostic;
      write("FAIL audit child process exit=" + detail.exit + " signal=" + detail.signal
        + " spawn=" + detail.spawn + " footer=" + detail.footer + " progress=" + detail.progress
        + " reporter=" + detail.reporter + " hint=" + detail.hint + " failCount=" + detail.failCount
        + " failTop=" + detail.failTop + " failNested=" + detail.failNested + " window=" + detail.window);
    }
    for (const result of pending.auditChildResults || []) {
      write("FAIL audit child result index=" + result.index + " nameSha256=" + result.nameHash);
    }
    for (const detail of pending.auditChildDetails || []) {
      let message = "FAIL audit child detail index=" + detail.index
        + " nameSha256=" + detail.nameHash + " testPathSha256=" + detail.pathHash
        + " failureType=" + detail.failureType + " code=" + detail.code + " category=" + detail.category;
      if (detail.locationLine) message += " locationLine=" + detail.locationLine;
      if (detail.assertionLine) message += " assertionLine=" + detail.assertionLine;
      if (detail.errorHash) message += " errorSha256=" + detail.errorHash;
      if (detail.operator) message += " operator=" + detail.operator;
      write(message);
    }
    for (const detail of pending.auditReadDiagnostics || []) {
      write(`FAIL audit read child stage=${detail.stage} child=${detail.child} exit=${detail.exit}`
        + ` signal=${detail.signal} errorType=${detail.errorType} errorCode=${detail.errorCode}`
        + ` errorHint=${detail.errorHint} fileState=${detail.fileState} fileLinks=${detail.fileLinks}`
        + ` stateReads=${detail.stateReads} paused=${detail.paused} phase=${detail.phase} frame=${detail.frame}`);
    }
    if (pending.backupFixtureChildDiagnostic) {
      const detail = pending.backupFixtureChildDiagnostic;
      write(`FAIL backup fixture child status=${detail.status} signal=${detail.signal}`
        + ` spawn=${detail.spawn} timeout=${detail.timeout}`);
    }
    if (pending.issue67AuditFenceDiagnostic?.process && !pending.issue67AuditFenceDiagnostic.ambiguous) {
      const detail = pending.issue67AuditFenceDiagnostic;
      const stderrFields = detail.stderr
        ? ` stderrCode=${detail.stderr.code} stderrCauseCode=${detail.stderr.causeCode}`
          + ` deferredAuditCalls=${detail.stderr.deferredAuditCalls}`
          + ` appendedAuditCalls=${detail.stderr.appendedAuditCalls}`
          + ` causeClass=${detail.stderr.causeClass} messageClass=${detail.stderr.messageClass}` : "";
      write(`FAIL issue67 account-fence child process exit=${detail.process.exit}`
        + ` signal=${detail.process.signal} spawn=${detail.process.spawn}`
        + ` stderrBytes=${detail.process.stderrBytes}${stderrFields}`);
      if (detail.assertion) {
        write(`FAIL issue67 account-fence child assertion type=${detail.assertion.type}`
          + ` code=${detail.assertion.code} operator=${detail.assertion.operator}`
          + ` expected=${detail.assertion.expected} actual=${detail.assertion.actual}`
          + ` messageClass=${detail.assertion.messageClass} frame=${detail.assertion.frame}`);
      }
    }
    pending = null;
  };
  return {
    state,
    finish,
    observeBackupRestoreChildOutput(line) {
      if (backupRestoreDiagnosticEmitted) return;
      const diagnostic = backupRestoreChildOutput({ stdout: line, stderr: "" });
      if (!diagnostic) return;
      backupRestoreChildDiagnostic = diagnostic;
      if (backupRestoreModuleFailure) {
        write(diagnostic);
        backupRestoreDiagnosticEmitted = true;
      }
    },
    safeSummary() {
      const topFailurePaths = [...failurePaths].sort((a, b) => b[1] - a[1]
        || a[0].localeCompare(b[0])).slice(0, 4)
        .map(([pathHash, count]) => `${pathHash}:${count}`).join(",") || "none";
      const topNestedFailurePaths = [...nestedFailurePaths].sort((a, b) => b[1] - a[1]
        || a[0].localeCompare(b[0])).slice(0, 4)
        .map(([pathHash, count]) => `${pathHash}:${count}`).join(",") || "none";
      const topModuleExits = [...moduleExits].sort((a, b) => b[1] - a[1]
        || a[0] - b[0]).slice(0, 4)
        .map(([code, count]) => `${code}:${count}`).join(",") || "none";
      return `failureCategories=${Object.entries(categories).map(([name, count]) => `${name}=${count}`).join(",")} pending=${pending ? 1 : 0} details=${detailed} failurePathGroups=${failurePaths.size} topFailurePaths=${topFailurePaths} subtests=${state.subtests} lastSubtestSha256=${state.lastSubtestHash} lastResultSha256=${state.lastResultHash} observedFailures=${state.observedFailures} topLevelTodos=${state.topLevelTodos} topLevelSkips=${state.topLevelSkips} nestedResults=${state.nestedResults} nestedObservedFailures=${state.nestedObservedFailures} nestedFailures=${state.nestedFailures} nestedTodos=${state.nestedTodos} nestedSkips=${state.nestedSkips} nestedPending=${nestedPending ? 1 : 0} nestedFailureDepths=${Object.entries(nestedFailureDepths).map(([depth, count]) => `${depth}:${count}`).join(",")} nestedDetails=${nestedDetailed} nestedFailurePathGroups=${nestedFailurePaths.size} topNestedFailurePaths=${topNestedFailurePaths} lastNestedFailureSha256=${state.lastNestedFailureHash} fileBoundaries=${state.fileBoundaries} lastFileSha256=${state.lastFileHash} moduleExitGroups=${moduleExits.size} moduleExitTotal=${moduleExitTotal} moduleExitTop=${topModuleExits}`;
    },
    accept(line) {
      this.observeBackupRestoreChildOutput(line);
      const subtest = /^\s{0,8}# Subtest: (.{1,4096})$/.exec(line);
      if (subtest) {
        state.lastSubtestHash = hash(subtest[1]);
        state.subtests += 1;
      }
      // Keep existing top-level TAP counters stable. Nested failures are
      // separate evidence, since a later enclosing failure may repeat them.
      const nestedResult = /^( {1,64})(ok|not ok) ([1-9]\d{0,8}) - (.{1,4096})$/.exec(line);
      if (nestedResult) {
        finishNested();
        state.nestedResults++;
        if (nestedResult[2] === "not ok") {
          state.nestedObservedFailures++;
          const exemption = tapExemption(nestedResult[4]);
          if (exemption === "TODO") state.nestedTodos++;
          else if (exemption === "SKIP") state.nestedSkips++;
          else {
            const depth = nestedResult[1].length;
            const bucket = Object.hasOwn(nestedFailureDepths, depth) ? depth : "other";
            nestedFailureDepths[bucket]++;
            state.nestedFailures++;
            state.lastNestedFailureHash = hash(nestedResult[4]);
            nestedPending = { depth, index: nestedResult[3], nameHash: state.lastNestedFailureHash,
              pathHash: "none", locationLine: null, assertionLine: null, stackOpen: false,
              failureType: "unknown", code: "unknown", operator: null,
              expectedStatus: null, actualStatus: null };
          }
        }
      }
      const result = /^(ok|not ok) ([1-9]\d{0,8}) - (.{1,4096})$/.exec(line);
      if (result) {
        finish();
        state.results += 1;
        state.lastResultHash = hash(result[3]);
        const fileBoundary = /^(?:[A-Za-z]:[\\/]|\/)?(?:.*[\\/])?test[\\/]+([A-Za-z0-9._-]{1,160}\.test\.js)$/.exec(result[3]);
        if (fileBoundary) {
          state.fileBoundaries++;
          state.lastFileHash = hash(`test/${fileBoundary[1]}`);
        }
        if (result[1] === "not ok") {
          state.observedFailures++;
          const exemption = tapExemption(result[3]);
          if (exemption === "TODO") state.topLevelTodos++;
          else if (exemption === "SKIP") state.topLevelSkips++;
          else {
            state.failures += 1;
            const nameHash = hash(result[3]);
            write(`FAIL test result index=${result[2]} nameSha256=${nameHash}`);
            pending = { index: result[2], nameHash, pathHash: "none",
              failureType: "unknown", code: "unknown", moduleExitCode: null,
              fileProcessFailed: false, moduleYamlSeen: false, moduleYamlOpen: false,
              moduleYamlComplete: false, moduleYamlAmbiguous: false, moduleFields: new Set(),
              modulePathHash: fileBoundary ? hash(`test/${fileBoundary[1]}`) : "none",
              locationLine: null, assertionLine: null, stackOpen: false, sourceHash: null, messageHash: null, operator: null };
          }
        } else if (state.results % 25 === 0) {
          write(`Windows canonical progress: ${state.results} TAP results, ${state.failures} failed`);
        }
      }
      if (nestedPending && !nestedResult) {
        const detail = line.slice(nestedPending.depth + 2);
        const detailIndent = line.length - line.trimStart().length;
        const detailBaseIndent = nestedPending.depth + 2;
        if (nestedPending.stackOpen && detailIndent <= detailBaseIndent) nestedPending.stackOpen = false;
        if (nestedPending.stackOpen && detailIndent > detailBaseIndent && nestedPending.assertionLine === null) {
          nestedPending.assertionLine = fileStackLocationLine(line, nestedPending.pathHash);
        }
        if (line.startsWith(" ".repeat(nestedPending.depth + 2))) {
          const location = /^location: ['"](.{1,2048})['"]$/.exec(detail);
          if (location) {
            nestedPending.pathHash = fileLocation(location[1]);
            if (nestedPending.pathHash !== "none") nestedPending.locationLine = fileLocationLine(location[1]);
          }
          if (/^stack: \|[-+]?$/.test(detail) && nestedPending.pathHash !== "none") nestedPending.stackOpen = true;
          const kind = /^failureType: '([A-Za-z]{1,40})'$/.exec(detail);
          if (kind && SAFE_FAILURE_TYPES.has(kind[1])) nestedPending.failureType = kind[1];
          const code = /^code: '([A-Z0-9_]{1,40})'$/.exec(detail);
          if (code && SAFE_CODES.has(code[1])) nestedPending.code = code[1];
          const operator = /^operator: '([A-Za-z]{1,40})'$/.exec(detail);
          if (operator && operator[1] === "strictEqual") nestedPending.operator = operator[1];
          const expectedStatus = /^expected: ([1-5]\d{2})$/.exec(detail);
          if (expectedStatus) nestedPending.expectedStatus = Number(expectedStatus[1]);
          const actualStatus = /^actual: ([1-5]\d{2})$/.exec(detail);
          if (actualStatus) nestedPending.actualStatus = Number(actualStatus[1]);
        }
      }
      if (pending) {
        // The failed test's YAML can end before unrelated output is emitted.
        // An exitCode after "  ..." is NOT evidence about that test module.
        // Never reopen an already consumed YAML block for the same result.
        if (line === "  ---") {
          if (pending.moduleYamlSeen) {
            pending.moduleYamlAmbiguous = true;
            pending.moduleYamlOpen = false;
          } else {
            pending.moduleYamlSeen = true;
            pending.moduleYamlOpen = true;
            pending.code = "unknown"; // Discard pre-YAML code before collecting module evidence.
          }
        } else if (line === "  ...") {
          if (pending.moduleYamlOpen) pending.moduleYamlComplete = true;
          pending.moduleYamlOpen = false;
        }
        // Treat module status, failure type, code, and location as ONE YAML
        // record. Accepting type/code/path outside that record lets later
        // untrusted TAP output combine with an earlier exitCode, forging an
        // apparent failed test-file process. Do not reopen a consumed block.
        if (pending.moduleYamlOpen) {
          // A single complete record must bind unique process-identifying fields.
          const moduleField = /^  (location|failureType|code|error|exitCode):/.exec(line);
          if (moduleField) {
            if (pending.moduleFields.has(moduleField[1])) pending.moduleYamlAmbiguous = true;
            pending.moduleFields.add(moduleField[1]);
          }
          const location = /^  location: ['"](.{1,2048})['"]$/.exec(line);
          if (location) {
            pending.pathHash = fileLocation(location[1]);
            pending.sourceHash = null;
            pending.locationLine = null;
            pending.assertionLine = null;
            const match = /^(.{1,2048}):(\d{1,7}):\d{1,7}$/.exec(location[1]);
            if (pending.pathHash !== "none" && match) {
              pending.locationLine = Number(match[2]);
              pending.sourceHash = sourcePathHash(match[1]);
            }
          }
          const kind = /^  failureType: '([A-Za-z]{1,40})'$/.exec(line);
          if (kind && SAFE_FAILURE_TYPES.has(kind[1])) pending.failureType = kind[1];
          const code = /^  code: '([A-Z0-9_]{1,40})'$/.exec(line);
          if (code && SAFE_CODES.has(code[1])) pending.code = code[1];
          const error = /^  error: '(.{0,2048})'$/.exec(line);
          if (error && pending.pathHash !== "none") pending.messageHash = hash(error[1]);
          const operator = /^  operator: '([a-zA-Z]{1,40})'$/.exec(line);
          if (operator && ["strictEqual", "deepStrictEqual", "throws", "rejects", "match", "ok", "notStrictEqual"].includes(operator[1])) pending.operator = operator[1];
          // Never log or retain a stack trace. Only its first numeric line
          // in the already verified test file is actionable and non-secret.
          // The YAML `location:` field identifies the test declaration, not
          // the assertion that failed. Only a verified stack frame may supply
          // assertionLine; otherwise a genuine later frame is shadowed by
          // the earlier location (and the hosted diagnostic points to the
          // wrong statement).
          // Node's TAP serializer strips the leading "at " from frames.
          // Scope these hints to stack YAML, not multiline error text.
          if (/^  stack: \|[-+]?$/.test(line)) pending.stackOpen = true;
          else if (!/^ {4}\S/.test(line)) pending.stackOpen = false;
          if (pending.stackOpen && pending.sourceHash !== null && pending.assertionLine === null
            && /^ {4}\S/.test(line)) {
            const entry = line.slice(4).replace(/^at /, "");
            const wrapped = / \((.{1,2048})\)$/.exec(entry);
            const frame = /^(.{1,2048}):(\d{1,7}):\d{1,7}$/.exec(wrapped ? wrapped[1] : entry);
            if (frame && sourcePathHash(frame[1]) === pending.sourceHash)
              pending.assertionLine = Number(frame[2]);
          }
          // The audit-temp wrapper embeds a hash-only child summary in its
          // multiline assertion; forward only allowlisted hashes and codes.
          if (pending.nameHash === ISSUE392_AUDIT_TEMP_TITLE_HASH
            && pending.pathHash === ISSUE392_AUDIT_TEMP_PATH_HASH) {
            if (/^  error: \|[-+]?$/.test(line)) {
              pending.auditChildErrorOpen = true;
              pending.auditChildResults ||= [];
              pending.auditChildDetails ||= [];
            } else if (pending.auditChildErrorOpen) {
              if (!line.startsWith("    ")) {
                pending.auditChildErrorOpen = false;
              } else {
                const summary = /^    CHILD_FAIL_HASH_V1 observed=(0|[1-9][0-9]{0,6}) hints=(0|[1-9][0-9]{0,2}) incomplete=([01])$/.exec(line);
                if (summary) {
                  const observed = Number(summary[1]);
                  const hints = Number(summary[2]);
                  if (observed <= 9999999 && hints <= 12) {
                    pending.auditChildSummary = { observed, hints, incomplete: summary[3] };
                  }
                }
                const tail = ISSUE392_AUDIT_TEMP_CHILD_TAIL.exec(line);
                if (tail && Number(tail[1]) <= 9999999 && Number(tail[2]) <= 9999999) {
                  pending.auditChildTail = {
                    observed: Number(tail[1]), subtests: Number(tail[2]),
                    lastResultSha256: tail[3], lastSubtestSha256: tail[4],
                  };
                }
                const childDiagnostic = ISSUE392_AUDIT_TEMP_CHILD_DIAGNOSTIC.exec(line);
                if (childDiagnostic && (childDiagnostic[1] === "unknown" || Number(childDiagnostic[1]) <= 255)) {
                  pending.auditChildDiagnostic = {
                    exit: childDiagnostic[1], signal: childDiagnostic[2], spawn: childDiagnostic[3],
                    footer: childDiagnostic[4], progress: childDiagnostic[5], reporter: childDiagnostic[6],
                    hint: childDiagnostic[7], failCount: childDiagnostic[8], failTop: childDiagnostic[9],
                    failNested: childDiagnostic[10], window: childDiagnostic[11],
                  };
                }
                const result = /^    FAIL test result index=([1-9][0-9]{0,6}) nameSha256=([a-f0-9]{24})$/.exec(line);
                if (result && Number(result[1]) <= 9999999 && pending.auditChildResults.length < 6) {
                  pending.auditChildResults.push({ index: Number(result[1]), nameHash: result[2] });
                }
                const childDetail = /^    FAIL detail index=([1-9][0-9]{0,6}) nameSha256=([a-f0-9]{24}) testPathSha256=([a-f0-9]{24}|none) failureType=([A-Za-z]{1,40}) code=([A-Z0-9_]{1,40}) category=(assertion|sqlite_busy|filesystem|network_timeout|dependency|runtime|unknown)(?: locationLine=(\d{1,7}))?(?: assertionLine=(\d{1,7}))?(?: errorSha256=([a-f0-9]{24}))?(?: operator=(strictEqual|deepStrictEqual|throws|rejects|match|ok|notStrictEqual))?$/.exec(line);
                if (childDetail && Number(childDetail[1]) <= 9999999
                  && SAFE_FAILURE_TYPES.has(childDetail[4]) && SAFE_CODES.has(childDetail[5])
                  && categoryFor(childDetail[5]) === childDetail[6]
                  && pending.auditChildDetails.length < 6) {
                  pending.auditChildDetails.push({
                    index: Number(childDetail[1]), nameHash: childDetail[2], pathHash: childDetail[3],
                    failureType: childDetail[4], code: childDetail[5], category: childDetail[6],
                    locationLine: childDetail[7] || null, assertionLine: childDetail[8] || null,
                    errorHash: childDetail[9] || null, operator: childDetail[10] || null,
                  });
                }
                const auditRead = /^    AUDIT_READ_CHILD_V1 stage=(writer_startup|reader_ready|writer_outcome) child=(writer|reader) exit=(none|0|[1-9][0-9]{0,9}) signal=(none|present) errorType=(NONE|OTHER|Error|AggregateError|AssertionError|EvalError|RangeError|ReferenceError|SyntaxError|TypeError|URIError) errorCode=(NONE|OTHER|[A-Z0-9_]{1,40}) errorHint=(NONE|OTHER|[A-Z0-9_]{1,40}) fileState=(NONE|SAFE|UNKNOWN|RECORD_UNAVAILABLE|DB_NOT_FILE|DB_SYMLINK|DB_LINK_COUNT|WAL_NOT_FILE|WAL_SYMLINK|WAL_LINK_COUNT|SHM_NOT_FILE|SHM_SYMLINK|SHM_LINK_COUNT) fileLinks=(none|0|[1-9][0-9]{0,5}) stateReads=(none|0|[1-9][0-9]{0,6}) paused=(none|0|1) phase=(UNKNOWN|STARTUP|LOAD_DATABASE|ENSURE_PENDING_JOURNAL|WRITE_STARTED_MARKER|WAIT_FOR_GO|DEFER_AUDIT|WRITE_DEFER_RETURNED|WRITE_BLOCKED_MARKER|WAIT_FOR_READER|RETRY_DEFER|APPEND_AUDIT|WRITE_DONE_MARKER|CLOSE_DATABASE) frame=(none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6}|eval:[1-9][0-9]{0,6})$/.exec(line);
                if (auditRead && ((auditRead[1] === "writer_startup" && auditRead[2] === "writer")
                  || (auditRead[1] === "reader_ready" && auditRead[2] === "reader")
                  || (auditRead[1] === "writer_outcome" && auditRead[2] === "writer"))
                  && Number(auditRead[3] === "none" ? 0 : auditRead[3]) <= 0xffffffff
                  && Number(auditRead[9] === "none" ? 0 : auditRead[9]) <= 999999
                  && Number(auditRead[10] === "none" ? 0 : auditRead[10]) <= 999999
                  && SAFE_AUDIT_READ_ERROR_TYPES.has(auditRead[5])
                  && isSafeAuditReadErrorCode(auditRead[6])
                  && SAFE_AUDIT_READ_ERROR_HINTS.has(auditRead[7])
                  && SAFE_AUDIT_READ_FILE_STATES.has(auditRead[8])
                  && SAFE_AUDIT_READ_PHASES.has(auditRead[12])
                  && (pending.auditReadDiagnostics?.length || 0) < 2) {
                  pending.auditReadDiagnostics ||= [];
                  pending.auditReadDiagnostics.push({
                    stage: auditRead[1], child: auditRead[2], exit: auditRead[3], signal: auditRead[4],
                    errorType: auditRead[5], errorCode: auditRead[6], errorHint: auditRead[7],
                    fileState: auditRead[8], fileLinks: auditRead[9], stateReads: auditRead[10], paused: auditRead[11],
                    phase: auditRead[12], frame: auditRead[13],
                  });
                }
              }
            }
          }
          if (pending.nameHash === ISSUE67_AUDIT_FENCE_TITLE_HASH
            && pending.pathHash === ISSUE67_AUDIT_FENCE_PATH_HASH) {
            if (/^  error: \|[-+]?$/.test(line)) {
              pending.issue67AuditFenceErrorOpen = true;
              pending.issue67AuditFenceDiagnostic = { process: null, stderr: null, assertion: null, ambiguous: false };
            } else if (pending.issue67AuditFenceErrorOpen) {
              if (!line.startsWith("    ")) {
                pending.issue67AuditFenceErrorOpen = false;
              } else if (pending.issue67AuditFenceDiagnostic) {
                const process = ISSUE67_AUDIT_FENCE_PROCESS_DIAGNOSTIC.exec(line);
                const stderr = ISSUE67_AUDIT_FENCE_STDERR_DIAGNOSTIC.exec(line);
                const assertion = ISSUE67_AUDIT_FENCE_ASSERT_DIAGNOSTIC.exec(line);
                if (process) {
                  if (pending.issue67AuditFenceDiagnostic.process
                    || process[1] !== "none" && Number(process[1]) > 0xffffffff
                    || Number(process[4]) > 10_000_000
                    || !["none", "other", "ETIMEDOUT", "ENOENT", "EACCES", "EPERM", "EPIPE",
                      "EAGAIN", "EINTR", "EMFILE", "ENOBUFS", "ENOMEM"].includes(process[3])) {
                    pending.issue67AuditFenceDiagnostic.ambiguous = true;
                  } else {
                    pending.issue67AuditFenceDiagnostic.process = {
                      exit: process[1], signal: process[2], spawn: process[3], stderrBytes: Number(process[4]),
                    };
                  }
                } else if (stderr) {
                  if (pending.issue67AuditFenceDiagnostic.stderr
                    || !ISSUE67_AUDIT_FENCE_CODES.has(stderr[1])
                    || !ISSUE67_AUDIT_FENCE_CODES.has(stderr[2])
                    || Number(stderr[3]) > 1_000_000 || Number(stderr[4]) > 1_000_000) {
                    pending.issue67AuditFenceDiagnostic.ambiguous = true;
                  } else {
                    pending.issue67AuditFenceDiagnostic.stderr = {
                      code: stderr[1], causeCode: stderr[2],
                      deferredAuditCalls: Number(stderr[3]), appendedAuditCalls: Number(stderr[4]),
                      causeClass: stderr[5], messageClass: stderr[6],
                    };
                  }
                } else if (assertion) {
                  if (pending.issue67AuditFenceDiagnostic.assertion
                    || !ISSUE67_AUDIT_FENCE_CODES.has(assertion[2])
                    || !ISSUE67_AUDIT_FENCE_ASSERT_VALUES.test(assertion[4])
                    || !ISSUE67_AUDIT_FENCE_ASSERT_VALUES.test(assertion[5])
                    || !ISSUE67_AUDIT_FENCE_MESSAGE_CLASSES.has(assertion[6])) {
                    pending.issue67AuditFenceDiagnostic.ambiguous = true;
                  } else {
                    pending.issue67AuditFenceDiagnostic.assertion = {
                      type: assertion[1], code: assertion[2], operator: assertion[3],
                      expected: assertion[4], actual: assertion[5], messageClass: assertion[6], frame: assertion[7],
                    };
                  }
                }
              }
            }
          }
          // Keep only bounded, allowlisted process evidence; never print
          // raw YAML, paths, stack traces, or failure text.
          if (line === "  error: 'test failed'") pending.fileProcessFailed = true;
          // Windows reports the full unsigned 32-bit process exit status.
          if (line.startsWith("  exitCode:")) {
            const moduleExit = /^  exitCode: (0|[1-9][0-9]{0,9})$/.exec(line);
            pending.moduleExitCode = moduleExit && Number(moduleExit[1]) <= 0xffffffff
              ? Number(moduleExit[1]) : null;
          }
        }
        if (pending.nameHash === BACKUP_POLICY_RENAME_TITLE_HASH
          && pending.pathHash === BACKUP_POLICY_RENAME_PATH_HASH) {
          const child = /^    ROOTARK_BACKUP_FIXTURE_CHILD_V1 status=(none|0|[1-9][0-9]{0,2}) signal=(none|SIGABRT|SIGINT|SIGKILL|SIGQUIT|SIGSEGV|SIGTERM|SIGBREAK|other) spawn=(none|EACCES|EAGAIN|EINTR|EMFILE|ENOBUFS|ENOENT|ENOMEM|EPERM|ETIMEDOUT|EPIPE|other) timeout=([01])$/.exec(line);
          if (child && (child[1] === "none" || Number(child[1]) <= 255)
            && !pending.backupFixtureChildDiagnostic) {
            pending.backupFixtureChildDiagnostic = {
              status: child[1], signal: child[2], spawn: child[3], timeout: child[4],
            };
          }
        }
        // Legacy bounded TAP code breadcrumbs can occur without YAML; they
        // never establish test-file process identity or a module exit code.
        if (!pending.moduleYamlSeen) {
          const standaloneCode = /^  code: '([A-Z0-9_]{1,40})'$/.exec(line);
          if (standaloneCode && SAFE_CODES.has(standaloneCode[1])) pending.code = standaloneCode[1];
        }
        const acl = parseAclFailureDiagnostic(line, pending);
        if (acl) pending.acl = acl;
        const edge = parseEdgeFailureDiagnostic(line, pending);
        if (edge && !(pending.edge?.caseId === "REPLACEMENT_CONSENT"
          && edge.caseId === "ISSUE63_REPLACEMENT")) pending.edge = edge;
        const fixtureEntry = parseIssue65FixtureEntryDiagnostic(line, pending);
        if (fixtureEntry) pending.fixtureEntry = fixtureEntry;
        const fixtureDiff = parseIssue65FixtureSnapshotDiffDiagnostic(line, pending);
        if (fixtureDiff) pending.fixtureDiff = fixtureDiff;
        const accountRecreation = parseIssue394AccountRecreateDiagnostic(line, pending);
        if (accountRecreation) pending.accountRecreation = accountRecreation;
        const accountRecreationChild = parseIssue394AccountRecreateChildDiagnostic(line, pending);
        if (accountRecreationChild) pending.accountRecreationChild = accountRecreationChild;
      }
      if (/^1\.\.\d+$/.test(line)) state.plan = true;
      const tests = /^# tests (\d+)$/.exec(line);
      if (tests) state.tests = Number(tests[1]);
      const failures = /^# fail (\d+)$/.exec(line);
      if (failures) state.reportedFailures = Number(failures[1]);
      const passes = /^# pass (\d+)$/.exec(line);
      if (passes) state.reportedPasses = Number(passes[1]);
    },
  };
}

// Fixed-shape, bounded process evidence: never retain or print child output.
function createChildProcessProgress() {
  const state = { stdoutBytes: 0, stderrBytes: 0, stdoutEof: false, stderrEof: false,
    stdoutClosed: false, stderrClosed: false, stdoutCloseError: false, stderrCloseError: false,
    stdoutError: "none", stderrError: "none", childExit: false, childClose: false,
    childExitCode: "unknown", childSignal: "none" };
  const named = (stream) => stream === "stdout" ? "stdout" : "stderr";
  return {
    state,
    bytes(stream, count) {
      const key = `${named(stream)}Bytes`;
      if (Number.isSafeInteger(count) && count > 0) state[key] = Math.min(Number.MAX_SAFE_INTEGER, state[key] + count);
    },
    ended(stream) { state[`${named(stream)}Eof`] = true; },
    closed(stream, hadError) {
      const key = named(stream);
      state[`${key}Closed`] = true;
      state[`${key}CloseError`] = Boolean(hadError);
    },
    errored(stream, error) {
      state[`${named(stream)}Error`] = SAFE_CODES.has(error?.code) ? error.code : "unknown";
    },
    exited(code, signal) {
      state.childExit = true;
      state.childExitCode = Number.isSafeInteger(code) ? code : "unknown";
      state.childSignal = signal ? "present" : "none";
    },
    finished(code, signal) {
      state.childClose = true;
      if (!state.childExit) {
        state.childExitCode = Number.isSafeInteger(code) ? code : "unknown";
        state.childSignal = signal ? "present" : "none";
      }
    },
    safeSummary() {
      const closeState = !state.childClose ? "pending"
        : !state.childExit ? "close_without_exit"
          : state.childSignal === "present" ? "signaled"
            : state.childExitCode !== 0 ? "nonzero_exit"
              : !state.stdoutEof || !state.stderrEof ? "stream_eof_missing" : "complete";
      const bit = (value) => value ? 1 : 0;
      return `stdoutBytes=${state.stdoutBytes} stderrBytes=${state.stderrBytes} stdoutEof=${bit(state.stdoutEof)} stderrEof=${bit(state.stderrEof)} stdoutClosed=${bit(state.stdoutClosed)} stderrClosed=${bit(state.stderrClosed)} stdoutCloseError=${bit(state.stdoutCloseError)} stderrCloseError=${bit(state.stderrCloseError)} stdoutError=${state.stdoutError} stderrError=${state.stderrError} childExit=${bit(state.childExit)} childClose=${bit(state.childClose)} childExitCode=${state.childExitCode} childSignal=${state.childSignal} childCloseState=${closeState}`;
    },
  };
}

// Only the canonical test reporter's stdout may establish TAP success.
// Diagnostic stderr is untrusted: accepting synthetic `1..N` and `# fail 0`
// there would let a child that produced no TAP stdout pass the release gate.
function createCanonicalTapLineAcceptor(tracker, fromStderr) {
  return (line) => {
    if (!fromStderr) tracker.accept(line);
    else tracker.observeBackupRestoreChildOutput(line);
  };
}

function canonicalTestArgs(argv) {
  const args = ["test", "--", "--test-reporter=tap", "--test-concurrency=2"];
  if (argv.length === 0) return args;
  if (argv.length !== 1 || !["--shard=1/2", "--shard=2/2"].includes(argv[0])) {
    throw new Error("Invalid canonical test shard");
  }
  return [...args, `--test-shard=${argv[0].slice("--shard=".length)}`];
}

function resolveWindowsTempRoot(environment = process.env, platform = process.platform) {
  if (platform !== "win32") return { tempDir: os.tmpdir(), cleanup: () => {} };
  const probeParent = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), "rootark-acl-probe-"));
  let tempOk = false;
  try {
    ensureWindowsChunkUploadRoot(path.join(probeParent, "uploads"));
    tempOk = true;
  } catch {
    tempOk = false;
  } finally {
    fs.rmSync(probeParent, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  }
  if (tempOk || !environment.LOCALAPPDATA) return { tempDir: os.tmpdir(), cleanup: () => {} };
  const isolated = fs.mkdtempSync(path.join(fs.realpathSync.native(environment.LOCALAPPDATA), "rootark-canonical-tmp-"));
  ensureWindowsChunkUploadRoot(isolated);
  return {
    tempDir: isolated,
    cleanup: () => fs.rmSync(isolated, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
  };
}

function run() {
  // Without a shard, run the full suite exactly as before. Each CI matrix job
  // passes one validated shard; both cover the same immutable SHA.
  const invocation = getNpmInvocation(canonicalTestArgs(process.argv.slice(2)));
  const tempRoot = resolveWindowsTempRoot();
  const started = Date.now();
  let lastOutput = started;
  let timedOut = false;
  let spawnFailed = false;
  let reportedSuite = false;
  function writeProgressDiagnostic(message) {
    try { fs.writeSync(1, `${message}\n`); }
    catch { console.log(message); }
  }
  const tracker = createTapProgressRecorder(writeProgressDiagnostic);
  const childProgress = createChildProcessProgress();
  // PowerShell/CI can lose the last asynchronous console line when npm or its
  // parent exits during a buffered write. Emit failures synchronously instead.
  function writeFailureDiagnostic(message) {
    try { fs.writeSync(2, `${message}\n`); }
    catch { console.error(message); }
  }
  const child = spawn(invocation.executable, invocation.args, {
    cwd: path.resolve(__dirname, ".."),
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
    env: canonicalWindowsTestEnvironment(process.env, process.platform, tempRoot.tempDir),
  });

  function consume(stream, streamName) {
    const decoder = new StringDecoder("utf8");
    let pending = "";
    const acceptLine = createCanonicalTapLineAcceptor(tracker, streamName === "stderr");
    stream.on("data", (chunk) => {
      lastOutput = Date.now();
      childProgress.bytes(streamName, chunk.length);
      pending += decoder.write(chunk);
      let newline;
      while ((newline = pending.indexOf("\n")) >= 0) {
        acceptLine(pending.slice(0, newline).replace(/\r$/, ""));
        pending = pending.slice(newline + 1);
      }
      // Untrusted test output is never forwarded verbatim or retained without a bound.
      if (pending.length > 8192) pending = "";
    });
    stream.on("end", () => {
      childProgress.ended(streamName);
      pending += decoder.end();
      if (pending) acceptLine(pending);
    });
    stream.on("error", (error) => childProgress.errored(streamName, error));
    stream.on("close", (hadError) => childProgress.closed(streamName, hadError));
  }

  consume(child.stdout, "stdout");
  consume(child.stderr, "stderr");
  process.on("uncaughtExceptionMonitor", (error, origin) => {
    const code = SAFE_CODES.has(error?.code) ? error.code : "unknown";
    writeFailureDiagnostic(`FAIL Windows canonical runner uncaught error: code=${code} origin=${origin === "unhandledRejection" ? "rejection" : "exception"} TAPresults=${tracker.state.results} failures=${tracker.state.failures} ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
  });
  process.on("exit", (exitCode) => {
    if (!reportedSuite) {
      tracker.finish();
      process.exitCode = 1;
      writeFailureDiagnostic(`FAIL Windows canonical runner exited before child close: exit=${exitCode} TAPresults=${tracker.state.results} failures=${tracker.state.failures} ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
    } else if (exitCode !== 0) {
      writeFailureDiagnostic(`FAIL Windows canonical runner final exit code=${exitCode} suiteReported=1 ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
    }
  });

  function terminate(reason) {
    if (timedOut) return;
    timedOut = true;
    tracker.finish();
    writeFailureDiagnostic(`FAIL Windows canonical test ${reason}; TAP results=${tracker.state.results}, failures=${tracker.state.failures}; ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
    if (process.platform === "win32" && child.pid) {
      const killer = spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
      killer.on("error", () => child.kill());
      killer.on("close", (code) => { if (code !== 0) child.kill(); });
    } else {
      child.kill();
    }
  }

  const heartbeat = setInterval(() => {
    const elapsed = Math.floor((Date.now() - started) / 1000);
    const idle = Math.floor((Date.now() - lastOutput) / 1000);
    writeProgressDiagnostic(`Windows canonical heartbeat: elapsedSeconds=${elapsed} idleSeconds=${idle} TAPresults=${tracker.state.results} failures=${tracker.state.failures} ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
    if (idle * 1000 >= IDLE_LIMIT_MS) terminate("idle timeout (15 minutes without child output)");
    else if (elapsed * 1000 >= TOTAL_LIMIT_MS) terminate("total timeout (80 minutes)");
  }, HEARTBEAT_MS);

  child.on("error", (error) => {
    spawnFailed = true;
    writeFailureDiagnostic(`FAIL Windows canonical child spawn error: code=${SAFE_CODES.has(error?.code) ? error.code : "unknown"} ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
  });
  child.on("exit", (code, signal) => {
    childProgress.exited(code, signal);
    if (code !== 0 || signal) writeFailureDiagnostic(`FAIL Windows canonical child exit: code=${Number.isSafeInteger(code) ? code : "unknown"} signal=${signal ? "present" : "none"} TAPresults=${tracker.state.results} failures=${tracker.state.failures} ${tracker.safeSummary()} ${childProgress.safeSummary()}`);
  });
  child.on("close", (code, signal) => {
    childProgress.finished(code, signal);
    clearInterval(heartbeat);
    tempRoot.cleanup();
    tracker.finish();
    const { results, failures, plan, tests, reportedFailures, reportedPasses } = tracker.state;
    // A child that exits 0 with TAP "1..0 / # tests 0 / # fail 0", or only
    // TODO/SKIP, has NOT run a positive canonical test. Never certify it.
    const passed = !timedOut && !spawnFailed && code === 0 && !signal && plan
      && tests > 0 && results > 0 && reportedPasses > 0
      && reportedFailures === 0 && failures === 0 && tracker.state.nestedFailures === 0
      && childProgress.state.childExit && childProgress.state.stdoutEof && childProgress.state.stderrEof;
    const summary = `${passed ? "PASS" : "FAIL"} Windows canonical suite: exit=${code ?? "unknown"} signal=${signal ? "present" : "none"} TAPresults=${results} tests=${tests ?? "unknown"} passed=${reportedPasses ?? "unknown"} failures=${failures} ${tracker.safeSummary()} ${childProgress.safeSummary()}`;
    reportedSuite = true;
    if (passed) console.log(summary);
    else writeFailureDiagnostic(summary);
    if (!passed) process.exitCode = 1;
  });
}

if (require.main === module) run();

module.exports = { createTapProgressRecorder, createCanonicalTapLineAcceptor, parseIssue394AccountRecreateDiagnostic,
  parseIssue394AccountRecreateChildDiagnostic, classifyIssue394StartupStderr, issue394StartupStderrDetails,
  createChildProcessProgress, canonicalWindowsTestEnvironment, resolveWindowsTempRoot,
  canonicalTestArgs };
