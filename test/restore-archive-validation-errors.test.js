const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");

const ROOT = path.resolve(__dirname, "..");

test("malformed extracted JSON audit data is a deterministic backup validation refusal", () => {
  const runtime = createPrivateAuthorityFixture("rootark-restore-archive-validation-");
  const script = `
    const assert = require("node:assert/strict");
    const fs = require("node:fs");
    const path = require("node:path");
    const extractedRoot = path.join(process.cwd(), "extracted");
    fs.mkdirSync(path.join(extractedRoot, "data"), { recursive: true });
    fs.writeFileSync(path.join(extractedRoot, "data", "audit-logs.json"), "{");
    const archiveStore = require(${JSON.stringify(path.join(ROOT, "repositories", "jsonAuditArchiveStore"))});
    assert.throws(() => archiveStore.assertJsonRestoreCompatible(extractedRoot), { code: "BACKUP_ARCHIVE_INVALID" });
    console.log(JSON.stringify({ ok: true }));
  `;
  try {
    const result = spawnSync(process.execPath, ["-e", script], {
      cwd: runtime,
      env: {
        PATH: process.env.PATH,
        SystemRoot: process.env.SystemRoot,
        TEMP: runtime,
        TMP: runtime,
        DB_ENABLED: "false",
      },
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(result.status, 0, [result.error?.message || "", result.stderr || "", result.stdout || ""].join("\n"));
    assert.deepEqual(JSON.parse(result.stdout.trim()), { ok: true });
  } finally { fs.rmSync(runtime, { recursive: true, force: true }); }
});

test("malformed quarantine metadata is classified as deterministic data validation", () => {
  const runtime = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-quarantine-metadata-validation-"));
  const metadataPath = path.join(runtime, "quarantine.json");
  try {
    fs.writeFileSync(metadataPath, "{");
    const { readQuarantineMetadata } = require("../src/quarantine-paths");
    assert.throws(() => readQuarantineMetadata(metadataPath), { code: "QUARANTINE_METADATA_INVALID" });
    fs.writeFileSync(metadataPath, JSON.stringify({ items: [] }));
    const originalReadFileSync = fs.readFileSync;
    fs.readFileSync = function (pathname, ...args) {
      if (typeof pathname === "number") throw Object.assign(new Error("injected metadata read failure"), { code: "EIO" });
      return originalReadFileSync.call(this, pathname, ...args);
    };
    try {
      assert.throws(() => readQuarantineMetadata(metadataPath), { code: "EIO" });
    } finally { fs.readFileSync = originalReadFileSync; }
  } finally { fs.rmSync(runtime, { recursive: true, force: true }); }
});
