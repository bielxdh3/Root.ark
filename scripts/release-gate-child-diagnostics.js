"use strict";

// Failure-only, non-authoritative observability for a failed child.
// Parse stdout ONLY: stderr, exception text,
// test titles, paths, hostnames and secrets must never enter hosted logs.
// The fixed categories and numeric ordinals are HINTS, never a passing gate.
const MAX_ORDINAL = 9999999;
const SCAN_WINDOW = 256 * 1024;
const MAX_FAILED_ORDINALS = 6;
const EXIT = (status) => Number.isInteger(status) && status >= 0 && status <= 255
  ? String(status) : "unknown";
const SIGNALS = new Set(["SIGABRT", "SIGINT", "SIGKILL", "SIGQUIT", "SIGSEGV", "SIGTERM", "SIGBREAK"]);
const SPAWN_ERRORS = new Set(["EACCES", "EAGAIN", "EINTR", "EMFILE", "ENOBUFS", "ENOENT", "ENOMEM", "EPERM", "ETIMEDOUT", "EPIPE"]);
const AUDIT_READ_ERROR_TYPES = new Set(["NONE", "OTHER", "Error", "AggregateError", "AssertionError",
  "EvalError", "RangeError", "ReferenceError", "SyntaxError", "TypeError", "URIError"]);
const AUDIT_READ_ERROR_CODES = new Set(["NONE", "OTHER", "ERR_ASSERTION", "ERR_TEST_FAILURE", "SQLITE_BUSY",
  "SQLITE_LOCKED", "ENOENT", "EACCES", "EPERM", "ETIMEDOUT", "ECONNRESET", "ERR_DLOPEN_FAILED",
  "MODULE_NOT_FOUND", "ERR_MODULE_NOT_FOUND", "SYNC_ATOMIC_ACCOUNT_UNAVAILABLE", "AUDIT_INTEGRITY_FAILED",
  "AUDIT_HMAC_KEY_INVALID"]);
function isSafeAuditReadErrorCode(code) {
  return AUDIT_READ_ERROR_CODES.has(code)
    || /^(?:SQLITE_[A-Z0-9_]{1,40}|ERR_[A-Z0-9_]{2,40}|E[A-Z0-9_]{2,20})$/.test(code);
}
const AUDIT_READ_ERROR_HINTS = new Set(["NONE", "OTHER", "SQLITE_BUSY", "WINDOWS_ACL_TIMEOUT", "WINDOWS_ACL_REJECTED",
  "WINDOWS_ACL_UNTRUSTED_PATH", "AUDIT_JOURNAL_MISSING", "AUDIT_JOURNAL_DURABILITY", "AUDIT_JOURNAL_FILE_INVALID",
  "AUDIT_RESTORE_GUARD", "AUDIT_LEGACY_READ", "AUDIT_FILE_VERIFY", "WINDOWS_ACL_CHECK", "AUDIT_SCHEMA_VERIFY",
  "AUDIT_JOURNAL_OPEN", "AUDIT_DEFER", "MAIN_DATABASE_OPEN"]);
const AUDIT_READ_PHASES = new Set(["UNKNOWN", "STARTUP", "LOAD_DATABASE", "ENSURE_PENDING_JOURNAL",
  "WRITE_STARTED_MARKER", "WAIT_FOR_GO", "DEFER_AUDIT", "WRITE_DEFER_RETURNED", "WRITE_BLOCKED_MARKER",
  "WAIT_FOR_READER", "RETRY_DEFER", "APPEND_AUDIT", "WRITE_DONE_MARKER", "CLOSE_DATABASE"]);
const AUDIT_READ_FILE_STATES = new Set(["NONE", "SAFE", "UNKNOWN", "DB_NOT_FILE", "DB_SYMLINK", "DB_LINK_COUNT",
  "RECORD_UNAVAILABLE", "WAL_NOT_FILE", "WAL_SYMLINK", "WAL_LINK_COUNT", "SHM_NOT_FILE", "SHM_SYMLINK", "SHM_LINK_COUNT"]);
const FOOTER_COUNT = /^# (tests|pass|fail|cancelled|skipped|todo) (0|[1-9][0-9]{0,6})$/;
const PLAN = /^1\.\.(0|[1-9][0-9]{0,6})$/;
const PROGRESS = /^(?:ok|not ok) ([1-9][0-9]{0,6}) - /;
const BACKUP_RESTORE_TEST_NAME_HASH = "7d6ecd6038974ed13d344ed6";
const BACKUP_RESTORE_TEST_PATH_HASH = "6cd12cfa4f2cd9a055e49821";
const BACKUP_RESTORE_CRASH_STEPS = new Set([
  "restore.quarantine.journal.persisted",
  "restore.quarantine.old-payload.moved",
  "restore.quarantine.new-payload.installed",
  "restore.quarantine.metadata.installed",
  "restore.quarantine.committed-marker.persisted",
]);
const BACKUP_RESTORE_SPAWN_ERRORS = new Set(["EACCES", "EAGAIN", "EINTR", "EMFILE", "ENOBUFS", "ENOENT",
  "ENOMEM", "EPERM", "ETIMEDOUT", "EPIPE"]);
const BACKUP_RESTORE_SIGNALS = new Set(["SIGABRT", "SIGBREAK", "SIGINT", "SIGKILL", "SIGQUIT", "SIGSEGV", "SIGTERM"]);
const BACKUP_RESTORE_SECRET_ASSIGNMENT = /\b(?:password|token|cookie|authorization|jwt_secret|secret|api[_-]?key)\s*[:=]\s*[^\s,;]+/i;
const BACKUP_RESTORE_ABSOLUTE_PATH = /(?:^|[\s("'=])(?:[A-Za-z]:[\\/]|\/(?:[^/\s]+\/)+)[^\s)'"`]*/m;
// Read only indentation and a bounded decimal, never the remaining TAP name.
// A full linear scan is needed: the failing case may be between both sampled
// windows. The caller's spawnSync already limits total stdout to 16 MiB.
const FAILURE_ORDINAL = /^( {0,24})not ok ([1-9][0-9]{0,6}) - /gm;

function boundedOrdinals(values) {
  return values.length ? `${values.slice(0, MAX_FAILED_ORDINALS).join(",")}${values.length > MAX_FAILED_ORDINALS ? "+" : ""}` : "none";
}

function backupRestoreChildOutput(child) {
  const marker = "ROOTARK_BACKUP_RESTORE_CHILD_OUTPUT_V1 ";
  const streams = [child.stderr, child.stdout].filter((value) => typeof value === "string");
  for (const stream of streams) {
    for (const line of stream.split(/\r?\n/)) {
      const candidate = line.startsWith("# ") ? line.slice(2) : line;
      if (!candidate.startsWith(marker) || candidate.length > 10_000) continue;
      let detail;
      try { detail = JSON.parse(candidate.slice(marker.length)); } catch { continue; }
      if (detail?.version !== 1 || !BACKUP_RESTORE_CRASH_STEPS.has(detail.stage)
        || !Number.isInteger(detail.status) || detail.status < 1 || detail.status > 255
        || (detail.signal !== null && !BACKUP_RESTORE_SIGNALS.has(detail.signal))
        || (detail.spawnErrorCode !== null && !BACKUP_RESTORE_SPAWN_ERRORS.has(detail.spawnErrorCode))
        || typeof detail.stderr !== "string" || detail.stderr.length > 4_000
        || typeof detail.stdout !== "string" || detail.stdout.length > 4_000
        || BACKUP_RESTORE_SECRET_ASSIGNMENT.test(detail.stderr)
        || BACKUP_RESTORE_SECRET_ASSIGNMENT.test(detail.stdout)
        || BACKUP_RESTORE_ABSOLUTE_PATH.test(detail.stderr)
        || BACKUP_RESTORE_ABSOLUTE_PATH.test(detail.stdout)) continue;
      return [
        `BACKUP_RESTORE_CHILD_OUTPUT_V1 stage=${detail.stage} status=${detail.status}`
          + ` signal=${detail.signal || "none"} spawn=${detail.spawnErrorCode || "none"}`,
        "BACKUP_RESTORE_CHILD_STDERR_BEGIN",
        detail.stderr || "(empty)",
        "BACKUP_RESTORE_CHILD_STDERR_END",
        "BACKUP_RESTORE_CHILD_STDOUT_BEGIN",
        detail.stdout || "(empty)",
        "BACKUP_RESTORE_CHILD_STDOUT_END",
      ].join("\n");
    }
  }
  return "";
}

function summarizeUnrecognizedChild(child = {}) {
  const stdout = typeof child.stdout === "string" ? child.stdout : "";
  // spawnSync itself caps stdout at 16 MiB, but splitting a deliberately
  // newline-saturated 16 MiB buffer could allocate millions of JS strings.
  // Scan only bounded complete-line windows around the beginning and end.
  const sampled = stdout.length > 2 * SCAN_WINDOW;
  const firstWindow = stdout.slice(0, SCAN_WINDOW);
  const lastWindow = stdout.slice(-SCAN_WINDOW);
  const boundary = firstWindow.lastIndexOf("\n");
  const start = sampled ? firstWindow.slice(0, boundary + 1) : stdout;
  const end = sampled ? lastWindow.slice(lastWindow.indexOf("\n") + 1) : "";
  const observed = sampled ? `${start}\n${end}` : stdout;
  // Numeric status and known OS error/signal symbols originate from spawnSync,
  // not freeform child stdout/stderr. Anything unknown is collapsed to 'other'.
  const exit = EXIT(child.status);
  const signal = child.signal == null ? "none"
    : SIGNALS.has(child.signal) ? child.signal : "other";
  const code = child.error?.code;
  const spawn = code == null ? "none" : SPAWN_ERRORS.has(code) ? code : "other";
  let tap = false;
  let spec = false;
  let trace = false;
  let exception = false;
  let first = null;
  let last = null;
  let plan = null;
  const failedTop = [];
  const failedNested = [];
  const counters = Object.create(null);
  let footerStarted = false;
  for (const raw of observed.split(/\r?\n/)) {
    // Do not print raw, quoted, or redacted lines. Report only allowlisted
    // fixed marker names and bounded decimal ordinals.
    const line = raw.replace(/\x1b\[[\d;]*m/g, "");
    if (/^TAP version 13$/.test(line)) tap = true;
    if (/^[✔✖✗×] /.test(line)) spec = true;
    if (/^node:internal\//.test(line)) trace = true;
    if (/^(?:Error|TypeError|SyntaxError|RangeError|ReferenceError|AssertionError)(?:\s*\[|:)/.test(line)) exception = true;
    if (!tap) continue;
    const match = PROGRESS.exec(line);
    if (!footerStarted && match) {
      const number = Number(match[1]);
      if (number >= 1 && number <= MAX_ORDINAL) {
        if (first === null) first = number;
        last = number;
      }
    }
    const foundPlan = PLAN.exec(line);
    if (foundPlan) {
      footerStarted = true;
      plan = Number(foundPlan[1]);
      for (const key of Object.keys(counters)) delete counters[key];
      continue;
    }
    if (!footerStarted) continue;
    const counter = FOOTER_COUNT.exec(line);
    if (counter) counters[counter[1]] = Number(counter[2]);
  }
  if (tap) {
    for (const found of stdout.matchAll(FAILURE_ORDINAL)) {
      const indent = found[1].length;
      const ordinal = Number(found[2]);
      if (indent === 0 && failedTop.length <= MAX_FAILED_ORDINALS) {
        failedTop.push(ordinal);
      } else if (indent >= 4 && indent % 4 === 0 && failedNested.length <= MAX_FAILED_ORDINALS) {
        failedNested.push(`${indent}:${ordinal}`);
      }
    }
  }
  const required = ["tests", "pass", "fail", "cancelled", "skipped", "todo"];
  const hasFullCounters = required.every((name) => Object.hasOwn(counters, name));
  const footer = !tap || plan === null || !hasFullCounters ? "missing"
    // Node --test counts nested cases in #tests, while the plan counts only
    // top-level cases (e.g. 1..1661 with # tests 2286). Never equate them.
    : plan <= counters.tests && (last === null ? plan === 0 : last === plan)
      && required.slice(1).reduce((sum, name) => sum + counters[name], 0) === counters.tests
      ? "valid" : "invalid";
  const progress = first === null ? "none" : `${first}:${last}`;
  const reporter = tap ? "tap" : spec ? "spec" : "none";
  const hint = trace ? "node_trace" : exception ? "node_exception" : "none";
  const failCount = Object.hasOwn(counters, "fail") ? counters.fail : "unknown";
  return `CHILD_DIAG_V1 exit=${exit} signal=${signal} spawn=${spawn} footer=${footer} progress=${progress} reporter=${reporter} hint=${hint} failCount=${failCount} failTop=${boundedOrdinals(failedTop)} failNested=${boundedOrdinals(failedNested)} window=${sampled ? "sampled" : "complete"}`;
}

function summarizeIssue392AuditReadDiagnostic(child = {}) {
  const stdout = typeof child.stdout === "string" ? child.stdout : "";
  if (child.status === 0 || stdout.length > 16 * 1024 * 1024) return "";
  const marker = /(?:^|\r?\n)[ \t]*#?[ \t]*ROOTARK_ISSUE392_AUDIT_READ_V1 stage=(writer_startup|reader_ready|writer_outcome) child=(writer|reader) exit=(none|0|[1-9][0-9]{0,9}) signal=(none|present) errorType=([A-Za-z]+) errorCode=([A-Z0-9_]+) errorHint=([A-Z0-9_]+) fileState=(NONE|SAFE|UNKNOWN|RECORD_UNAVAILABLE|DB_NOT_FILE|DB_SYMLINK|DB_LINK_COUNT|WAL_NOT_FILE|WAL_SYMLINK|WAL_LINK_COUNT|SHM_NOT_FILE|SHM_SYMLINK|SHM_LINK_COUNT) fileLinks=(none|0|[1-9][0-9]{0,5}) stateReads=(none|0|[1-9][0-9]{0,6}) paused=(none|0|1) phase=(UNKNOWN|STARTUP|LOAD_DATABASE|ENSURE_PENDING_JOURNAL|WRITE_STARTED_MARKER|WAIT_FOR_GO|DEFER_AUDIT|WRITE_DEFER_RETURNED|WRITE_BLOCKED_MARKER|WAIT_FOR_READER|RETRY_DEFER|APPEND_AUDIT|WRITE_DONE_MARKER|CLOSE_DATABASE) frame=(none|[A-Za-z0-9_.-]{1,80}\.js:[1-9][0-9]{0,6}|eval:[1-9][0-9]{0,6})(?=\r?\n|$)/.exec(stdout);
  if (!marker) return "";
  const [, stage, childName, rawExit, signal, rawErrorType, rawErrorCode, rawErrorHint, rawFileState, rawFileLinks, rawStateReads, paused, phase, frame] = marker;
  if (((stage === "writer_startup" || stage === "writer_outcome") && childName !== "writer")
    || (stage === "reader_ready" && childName !== "reader")) return "";
  const exitCode = rawExit === "none" ? "none" : Number(rawExit);
  const fileLinks = rawFileLinks === "none" ? "none" : Number(rawFileLinks);
  const stateReads = rawStateReads === "none" ? "none" : Number(rawStateReads);
  if ((exitCode !== "none" && (!Number.isSafeInteger(exitCode) || exitCode > 0xffffffff))
    || (fileLinks !== "none" && (!Number.isSafeInteger(fileLinks) || fileLinks > 999999))
    || (stateReads !== "none" && (!Number.isSafeInteger(stateReads) || stateReads > 999999))) return "";
  const errorType = AUDIT_READ_ERROR_TYPES.has(rawErrorType) ? rawErrorType : "OTHER";
  const errorCode = isSafeAuditReadErrorCode(rawErrorCode) ? rawErrorCode : "OTHER";
  const errorHint = AUDIT_READ_ERROR_HINTS.has(rawErrorHint) ? rawErrorHint : "OTHER";
  const fileState = AUDIT_READ_FILE_STATES.has(rawFileState) ? rawFileState : "UNKNOWN";
  const safePhase = AUDIT_READ_PHASES.has(phase) ? phase : "UNKNOWN";
  return `AUDIT_READ_CHILD_V1 stage=${stage} child=${childName} exit=${exitCode} signal=${signal} errorType=${errorType} errorCode=${errorCode} errorHint=${errorHint} fileState=${fileState} fileLinks=${fileLinks} stateReads=${stateReads} paused=${paused} phase=${safePhase} frame=${frame}`;
}

// Optional failed-child identity hints. Reuse the canonical Windows recorder's
// existing 96-bit SHA-256 name/path digests and finite error categories, but
// NEVER forward untrusted TAP titles, paths, exception text, stdout or stderr.
// This only observes an already-failed child; it cannot affect test execution,
// concurrency, status, timeouts or the mandatory release gate's verdict.
function summarizeFailedChildTests(child = {}) {
  const stdout = typeof child.stdout === "string" ? child.stdout : "";
  if (child.status === 0 || stdout.length > 16 * 1024 * 1024) return "";
  // npm writes a short script header ahead of TAP. Require the exact TAP
  // marker near the beginning; arbitrary non-TAP stdout gets no identity hint.
  const marker = /^TAP version 13\r?$/m.exec(stdout.slice(0, 8192));
  if (!marker) return "";
  const { createTapProgressRecorder } = require("./run-windows-canonical-tests");
  const safe = [];
  const tracker = createTapProgressRecorder((line) => {
    if (safe.length < 12 && /^(?:FAIL test result index=|FAIL detail index=)/.test(line))
      safe.push(line);
  });
  let cursor = marker.index;
  let lines = 0;
  let incomplete = false;
  const auditReadDiagnostic = summarizeIssue392AuditReadDiagnostic(child);
  while (cursor < stdout.length && lines < 200000) {
    const newline = stdout.indexOf("\n", cursor);
    const end = newline < 0 ? stdout.length : newline;
    const raw = stdout.slice(cursor, end);
    // Do not let one hostile megabyte-long title or a huge number of blank
    // lines exhaust the diagnostic parser. Both conditions lose only hints.
    if (raw.length <= 8192) tracker.accept(raw.replace(/\r$/, ""));
    else incomplete = true;
    cursor = newline < 0 ? stdout.length : newline + 1;
    lines++;
  }
  if (cursor < stdout.length) incomplete = true;
  tracker.finish();
  if (!tracker.state.failures) {
    // An abruptly terminated npm TAP child can exit 1 before emitting either
    // a `not ok` record or aggregate footer. Existing failure-only telemetry
    // then gives only a numeric progress ordinal. Preserve hashes of the last
    // OBSERVED subtest/result (not a claim of the culprit) for safe comparison
    // against the same repository revision. Never print child names/paths.
    if (tracker.state.results > 0 && !tracker.state.plan) {
      return (`CHILD_TAIL_HASH_V1 observed=${tracker.state.results}`
        + ` subtests=${tracker.state.subtests}`
        + ` lastResultSha256=${tracker.state.lastResultHash}`
        + ` lastSubtestSha256=${tracker.state.lastSubtestHash}`
        + " hintOnly=1" + (auditReadDiagnostic ? `\n${auditReadDiagnostic}` : "")).slice(0, 3000);
    }
    return auditReadDiagnostic;
  }
  const backupRestoreFailure = safe.some((line) =>
    line.includes(`nameSha256=${BACKUP_RESTORE_TEST_NAME_HASH}`)
      && line.includes(`testPathSha256=${BACKUP_RESTORE_TEST_PATH_HASH}`));
  const backupRestoreOutput = backupRestoreFailure ? backupRestoreChildOutput(child) : "";
  return (`CHILD_FAIL_HASH_V1 observed=${tracker.state.failures}`
    + ` hints=${safe.length} incomplete=${incomplete ? 1 : 0}\n`
    + safe.join("\n")
    + (auditReadDiagnostic ? `\n${auditReadDiagnostic}` : "")
    + (backupRestoreOutput ? `\n${backupRestoreOutput}` : "")).slice(0, backupRestoreOutput ? 10_000 : 3000);
}

module.exports = { backupRestoreChildOutput, summarizeUnrecognizedChild, summarizeFailedChildTests };
