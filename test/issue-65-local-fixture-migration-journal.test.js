"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync, execFileSync } = require("node:child_process");
const {
  runLocalFixtureCiphertextMigration,
  verifyLocalFixtureCiphertextMigration,
  rollbackLocalFixtureCiphertextMigration,
} = require("../src/services/zk1LocalFixtureMigrationJournal");
const { withInodeGrowthAfterFstat } = require("./support/issue-65-inode-growth-race");
const { canonicalTestTempEnvironment } = require("./support/issue-65-canonical-temp-fixture");
const { writeExistingFixtureFileSync } = require("./support/pinned-fixture-file");
const { ensureWindowsChunkUploadRoot } = require("../services/chunkUploadWindowsAcl");
const { createAclFailureDiagnostic } = require("../scripts/acl-test-failure-diagnostic");

const digest = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const bytes = Buffer.from("synthetic encrypted ciphertext, never plaintext/user material\x00", "utf8");
const REFERENCE_KINDS = ["versions", "backups", "trash", "links", "derived", "retention"];

function fixture(t) {
  const temporary = canonicalTestTempEnvironment(t);
  let dir;
  if (process.platform === "win32") {
    // In CI, normal %TEMP% may inherit other sandbox SIDs with Modify and
    // DELETE_CHILD. It cannot safely host a fixture that writes by pathname.
    // Keep the exact os.tmpdir()-child contract but use a truly private native
    // DACL from birth, never an inherited-then-fixed ACL.
    const privateParent = fs.realpathSync.native(process.env.LOCALAPPDATA);
    process.env.TEMP = privateParent;
    process.env.TMP = privateParent;
    dir = path.join(privateParent,
      "rootark-zk-local-fixture-" + crypto.randomBytes(12).toString("hex"));
    ensureWindowsChunkUploadRoot(dir);
  } else {
    dir = fs.mkdtempSync(path.join(temporary, "rootark-zk-local-fixture-"));
  }
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  for (const sub of ["source", "target", "journal",
    ...REFERENCE_KINDS.map((kind) => "references/" + kind)])
    fs.mkdirSync(path.join(dir, sub), { recursive: true });
  fs.writeFileSync(path.join(dir, ".rootark-disposable-fixture"), "rootark-zk-local-fixture-v1\n");
  fs.writeFileSync(path.join(dir, "source", "object1.ct"), bytes);
  const references = {};
  for (const kind of REFERENCE_KINDS) {
    const id = kind === "versions" ? "version1"
      : kind === "backups" ? "backup1" : kind === "trash" ? "trash1" : kind + "1";
    const snapshot = Buffer.from(`${kind}-distinct-encrypted-reference`);
    fs.writeFileSync(path.join(dir, "references", kind, `${id}.ct`), snapshot);
    references[kind] = [{ id, digest: digest(snapshot) }];
  }
  const plan = {
    fixtureDir: dir,
    fixtureMode: "rootark-zk-local-fixture-only/v1",
    operationId: "operation1",
    objectId: "object1",
    sourceDigest: digest(bytes),
    sourceProvenance: { role: "source", provider: "fixture-source", identity: "source-1" },
    targetProvenance: { role: "target", provider: "fixture-target", identity: "target-1" },
    references,
  };
  return { dir, plan, source: path.join(dir, "source", "object1.ct"),
    target: path.join(dir, "target", "object1.ct"), journal: path.join(dir, "journal", "operation1.json") };
}

test("opt-in disposable migration verifies independent ciphertext copy while preserving original and opaque report", (t) => {
  const f = fixture(t);
  const first = runLocalFixtureCiphertextMigration(f.plan);
  assert.equal(first.state, "committed");
  assert.equal(first.canMigrate, false);
  assert.equal(first.localVerified, true);
  assert.equal(first.rollbackScope, "local-fixture-only");
  assert.deepEqual(fs.readFileSync(f.source), bytes);
  assert.deepEqual(fs.readFileSync(f.target), bytes);
  assert.equal(verifyLocalFixtureCiphertextMigration(f.plan).localVerified, true);
  assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
  assert.equal(JSON.stringify(first).includes(f.dir), false);
  assert.equal(rollbackLocalFixtureCiphertextMigration(f.plan).state, "rolled-back");
  assert.equal(fs.existsSync(f.target), false);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
  assert.equal(rollbackLocalFixtureCiphertextMigration(f.plan).state, "rolled-back");
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
});

test("migration stops if its private fixture becomes writable to another POSIX principal during a checkpoint", {
  skip: process.platform === "win32",
}, (t) => {
  const f = fixture(t);
  let permissionChanged = false;
  try {
    assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
      onCheckpoint(phase) {
        if (phase !== "journal-created") return;
        fs.chmodSync(f.dir, 0o777);
        permissionChanged = true;
      },
    }), /LOCAL_FIXTURE_MIGRATION_REFUSED/,
    "changing only permissions preserves inode/dev yet must invalidate write authority");
    assert.equal(permissionChanged, true, "adversary must widen the real fixture permissions");
    assert.equal(fs.existsSync(f.target), false,
      "no target ciphertext must be published after ownership boundary is revoked");
    assert.equal(fs.existsSync(path.join(f.dir, "target", ".operation1.stage")), false);
  } finally {
    fs.chmodSync(f.dir, 0o700);
  }
});

test("migration refuses a private POSIX fixture exposed as 0755 after journal creation", {
  skip: process.platform === "win32",
}, (t) => {
  const f = fixture(t);
  let widenedToReadable = false;
  try {
    assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
      onCheckpoint(phase) {
        if (phase !== "journal-created") return;
        fs.chmodSync(f.dir, 0o755);
        widenedToReadable = true;
      },
    }), /LOCAL_FIXTURE_MIGRATION_REFUSED/,
    "a 0700 -> 0755 owner-directory transition preserves inode but violates private fixture admission");
    assert.equal(widenedToReadable, true, "the chmod must occur after journal creation");
    assert.equal(fs.statSync(f.dir).mode & 0o777, 0o755);
    assert.equal(fs.existsSync(f.target), false,
      "no target ciphertext may be published after privacy is lost");
    assert.equal(fs.existsSync(path.join(f.dir, "target", ".operation1.stage")), false);
  } finally {
    fs.chmodSync(f.dir, 0o700);
  }
});

test("disposable migration source never allocates bytes appended after descriptor fstat", async (t) => {
  const f = fixture(t);
  const outcome = await withInodeGrowthAfterFstat({
    target: f.source, extraBytes: 17 * 1024 * 1024,
    run: () => assert.throws(() => runLocalFixtureCiphertextMigration(f.plan),
      /LOCAL_FIXTURE_MIGRATION_REFUSED/),
  });
  assert.equal(outcome.attacked, true, "must race the actual source descriptor");
  assert.deepEqual(outcome.numericFdReadLengths, [],
    "a growable fixture source must never be consumed by unbounded readFileSync(fd)");
  assert.equal(fs.existsSync(f.journal), false);
  assert.equal(fs.existsSync(f.target), false);
});

for (const checkpoint of ["journal-created", "staging-synced", "target-published", "target-verified", "commit-recorded"]) {
  test(`durable crash replay after ${checkpoint} finishes with identical bytes`, (t) => {
    const f = fixture(t);
    assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
      onCheckpoint(phase) { if (phase === checkpoint) throw new Error("simulated interrupted process"); },
    }), /simulated interrupted process/);
    assert.deepEqual(fs.readFileSync(f.source), bytes);
    assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
    assert.deepEqual(fs.readFileSync(f.target), bytes);
    assert.equal(rollbackLocalFixtureCiphertextMigration(f.plan).state, "rolled-back");
    assert.deepEqual(fs.readFileSync(f.source), bytes);
  });
}

for (const checkpoint of ["rollback-intent-recorded", "target-unlinked"]) {
  test(`rollback resumes crash after ${checkpoint}`, (t) => {
    const f = fixture(t);
    runLocalFixtureCiphertextMigration(f.plan);
    assert.throws(() => rollbackLocalFixtureCiphertextMigration({ ...f.plan,
      onCheckpoint(phase) { if (phase === checkpoint) throw new Error("simulated interruption"); },
    }), /simulated interruption/);
    assert.equal(rollbackLocalFixtureCiphertextMigration(f.plan).state, "rolled-back");
    assert.deepEqual(fs.readFileSync(f.source), bytes);
    assert.equal(fs.existsSync(f.target), false);
  });
}

test("missing or stale version, backup, trash, link, derived and retention references block before journal", (t) => {
  for (const kind of REFERENCE_KINDS) {
    const f = fixture(t);
    fs.rmSync(path.join(f.dir, "references", kind, `${f.plan.references[kind][0].id}.ct`));
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
    assert.equal(fs.existsSync(f.target), false);
    assert.equal(fs.existsSync(f.journal), false);
    const stale = fixture(t);
    fs.writeFileSync(path.join(stale.dir, "references", kind,
      `${stale.plan.references[kind][0].id}.ct`), "stale provider copy");
    assert.throws(() => runLocalFixtureCiphertextMigration(stale.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
    assert.equal(fs.existsSync(stale.journal), false);
  }
  const f = fixture(t);
  fs.rmSync(f.source);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
});

test("unlisted reference payloads in every closed-world class block commit, verify and rollback", (t) => {
  for (const kind of REFERENCE_KINDS) {
    const f = fixture(t);
    const extra = path.join(f.dir, "references", kind, "unlisted.ct");
    fs.writeFileSync(extra, Buffer.from("independent synthetic unlisted ciphertext"));
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan),
      /LOCAL_FIXTURE_MIGRATION_REFUSED/,
      "an omitted " + kind + " entry must deny even when declared references are valid");
    assert.equal(fs.existsSync(f.target), false);
    assert.equal(fs.existsSync(f.journal), false);
    fs.rmSync(extra);
    assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
    fs.writeFileSync(extra, Buffer.from("unexpected new synthetic reference"));
    assert.throws(() => verifyLocalFixtureCiphertextMigration(f.plan),
      /LOCAL_FIXTURE_MIGRATION_REFUSED/,
      "post-commit discovery of unlisted " + kind + " must invalidate localVerified");
    assert.throws(() => rollbackLocalFixtureCiphertextMigration(f.plan),
      /LOCAL_FIXTURE_MIGRATION_REFUSED/,
      "unlisted " + kind + " must not be silently skipped during rollback");
    assert.equal(fs.existsSync(f.target), true,
      "a blocked rollback must not destroy the validated target copy");
  }
});

test("no missing or unknown class may be called reference-complete despite valid ciphertext", (t) => {
  for (const kind of REFERENCE_KINDS) {
    const f = fixture(t);
    const omitted = { ...f.plan.references };
    delete omitted[kind];
    assert.throws(() => runLocalFixtureCiphertextMigration({
      ...f.plan, references: omitted,
    }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
    assert.equal(fs.existsSync(f.target), false);
    assert.equal(fs.existsSync(f.journal), false);
  }
  const f = fixture(t);
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
    references: { ...f.plan.references, unknown: [{ id: "unknown1", digest: digest(bytes) }] },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.target), false);
  const extra = path.join(f.dir, "references", "unmodeled");
  fs.mkdirSync(extra);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/, "unknown on-disk reference class must deny");
  assert.equal(fs.existsSync(f.journal), false);
});

test("adulterated destination, source or journal blocks replay and rollback without destroying evidence", (t) => {
  const f = fixture(t);
  runLocalFixtureCiphertextMigration(f.plan);
  writeExistingFixtureFileSync(f.target, "malicious ciphertext substitution");
  assert.throws(() => verifyLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.throws(() => rollbackLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.target), true);
  writeExistingFixtureFileSync(f.target, bytes);
  writeExistingFixtureFileSync(f.source, "source changed since plan");
  assert.throws(() => rollbackLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.target), true);
  writeExistingFixtureFileSync(f.source, bytes);
  const journal = JSON.parse(fs.readFileSync(f.journal, "utf8"));
  journal.phase = "rolled-back";
  writeExistingFixtureFileSync(f.journal, JSON.stringify(journal));
  assert.throws(() => rollbackLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.target), true);
});

test("replay with changed scope, provenance or digest fails closed and preserves committed bytes", (t) => {
  const f = fixture(t);
  runLocalFixtureCiphertextMigration(f.plan);
  const changes = [
    { sourceDigest: "0".repeat(64) },
    { targetProvenance: { role: "target", provider: "fixture-target", identity: "other" } },
    { objectId: "object2" },
    { references: { ...f.plan.references, trash: [{ id: "trash1", digest: "0".repeat(64) }] } },
  ];
  for (const change of changes) assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan, ...change }),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.deepEqual(fs.readFileSync(f.target), bytes);
});

test("changing object ID through a getter cannot redirect an already validated migration", (t) => {
  const f = fixture(t);
  const secondSource = path.join(f.dir, "source", "foreignobject.ct");
  const secondTarget = path.join(f.dir, "target", "foreignobject.ct");
  fs.writeFileSync(secondSource, bytes);
  let reads = 0;
  const hostile = { ...f.plan };
  Object.defineProperty(hostile, "objectId", {
    enumerable: true,
    get() { return ++reads === 1 ? "object1" : "foreignobject"; },
  });
  assert.throws(() => runLocalFixtureCiphertextMigration(hostile),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/,
    "validated object1 must not be retargeted to a second source and destination");
  assert.equal(fs.existsSync(secondTarget), false);
  assert.equal(fs.existsSync(f.target), false);
  assert.equal(fs.existsSync(f.journal), false);
  assert.deepEqual(fs.readFileSync(secondSource), bytes);
});

test("accessor-based provenance and reference digest cannot change after validation", (t) => {
  const f = fixture(t);
  const sourceProvenance = { ...f.plan.sourceProvenance };
  Object.defineProperty(sourceProvenance, "identity", {
    enumerable: true,
    get() { return "target-1"; },
  });
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan, sourceProvenance }),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/);

  const reference = { ...f.plan.references.versions[0] };
  const referenceDigest = reference.digest;
  let digestReads = 0;
  Object.defineProperty(reference, "digest", {
    enumerable: true,
    get() { return ++digestReads === 1 ? referenceDigest : "0".repeat(64); },
  });
  const references = { ...f.plan.references, versions: [reference] };
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan, references }),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.target), false);
  assert.equal(fs.existsSync(f.journal), false);
});

test("rejects traversal, symlinks, hardlinks, reused target and non-disposable paths", (t) => {
  const f = fixture(t);
  for (const objectId of ["../object1", "..", "bad/name", "bad\\name", ".stage"])
    assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan, objectId }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan, fixtureDir: os.tmpdir() }),
    /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  fs.writeFileSync(f.target, bytes);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  fs.rmSync(f.target);
  const alias = path.join(f.dir, "source", "other.ct");
  fs.linkSync(f.source, alias);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  fs.rmSync(alias);
  const link = path.join(f.dir, "references", "versions", "version1.ct");
  fs.rmSync(link);
  try { fs.symlinkSync(f.source, link, "file"); } catch (error) {
    if (["EPERM", "EACCES"].includes(error.code)) return;
    throw error;
  }
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
});

test("real child-process termination at publish and rollback intent replays durably", (t) => {
  const f = fixture(t);
  function stopAt(method, checkpoint) {
    const script = `const api = require('./src/services/zk1LocalFixtureMigrationJournal');
      const plan = JSON.parse(process.env.ROOTARK_SYNTHETIC_PLAN);
      api[${JSON.stringify(method)}]({ ...plan,
        onCheckpoint(phase) { if (phase === ${JSON.stringify(checkpoint)}) process.exit(71); }
      });`;
    return spawnSync(process.execPath, ["-e", script], {
      cwd: path.resolve(__dirname, ".."),
      env: { ...process.env, ROOTARK_SYNTHETIC_PLAN: JSON.stringify(f.plan) },
      windowsHide: true, encoding: "utf8",
    });
  }
  const first = stopAt("runLocalFixtureCiphertextMigration", "target-published");
  assert.equal(first.status, 71, first.stderr);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
  assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
  const second = stopAt("rollbackLocalFixtureCiphertextMigration", "rollback-intent-recorded");
  assert.equal(second.status, 71, second.stderr);
  assert.equal(rollbackLocalFixtureCiphertextMigration(f.plan).state, "rolled-back");
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("process death between exclusive initial journal link and temp unlink recovers only owned inode", (t) => {
  const f = fixture(t);
  const script = `const fs = require("node:fs");
    const originalLink = fs.linkSync;
    fs.linkSync = (...args) => { originalLink(...args); process.exit(71); };
    const api = require("./src/services/zk1LocalFixtureMigrationJournal");
    api.runLocalFixtureCiphertextMigration(JSON.parse(process.env.ROOTARK_SYNTHETIC_PLAN));`;
  const child = spawnSync(process.execPath, ["-e", script], {
    cwd: path.resolve(__dirname, ".."),
    env: { ...process.env, ROOTARK_SYNTHETIC_PLAN: JSON.stringify(f.plan) },
    windowsHide: true, encoding: "utf8",
  });
  assert.equal(child.status, 71, child.stderr);
  const files = fs.readdirSync(path.join(f.dir, "journal"));
  const orphan = files.find((name) => /^\.operation1\.json\.[a-f0-9]{24}\.tmp$/.test(name));
  assert.ok(orphan, "interruption leaves one temporary hard link to the published journal");
  assert.equal(fs.statSync(f.journal).nlink, 2);
  assert.equal(fs.statSync(path.join(f.dir, "journal", orphan)).ino, fs.statSync(f.journal).ino);
  assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
  assert.equal(fs.statSync(f.journal).nlink, 1);
  assert.equal(fs.existsSync(path.join(f.dir, "journal", orphan)), false);
  assert.deepEqual(fs.readFileSync(f.target), bytes);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("unexpected hardlink to initial journal fails closed rather than removing foreign evidence", (t) => {
  const f = fixture(t);
  runLocalFixtureCiphertextMigration(f.plan);
  const unexpected = path.join(f.dir, "journal", "untrusted-hardlink");
  fs.linkSync(f.journal, unexpected);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(unexpected), true);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
  assert.deepEqual(fs.readFileSync(f.target), bytes);
});

test("repeated crashes before and after initial journal link ignore unrelated pre-link orphan", (t) => {
  const diagnostic = createAclFailureDiagnostic(t, "LOCAL_FIXTURE_CRASH");
  return diagnostic.run(() => {
    const f = fixture(t);
    diagnostic.stage("FIXTURE_READY");
    function crash(afterLink, code) {
      diagnostic.stage(afterLink ? "POSTLINK_CHILD_EXIT" : "PRELINK_CHILD_EXIT");
      const script = `const fs = require("node:fs");
        const link = fs.linkSync;
        fs.linkSync = (...args) => { if (${afterLink}) link(...args); process.exit(${code}); };
        const api = require("./src/services/zk1LocalFixtureMigrationJournal");
        api.runLocalFixtureCiphertextMigration(JSON.parse(process.env.ROOTARK_SYNTHETIC_PLAN));`;
      const child = spawnSync(process.execPath, ["-e", script], {
        cwd: path.resolve(__dirname, ".."),
        env: { ...process.env, ROOTARK_SYNTHETIC_PLAN: JSON.stringify(f.plan) },
        windowsHide: true, encoding: "utf8",
      });
      assert.equal(child.status, code, "crash child must reach the injected publication phase");
    }
    crash(false, 72);
    diagnostic.stage("PRELINK_JOURNAL");
    const dir = path.join(f.dir, "journal");
    const old = fs.readdirSync(dir);
    assert.equal(old.length, 1, "first failed publication left an inert pre-link temp");
    assert.equal(fs.existsSync(f.journal), false);
    crash(true, 71);
    diagnostic.stage("POSTLINK_JOURNAL");
    const current = fs.readdirSync(dir);
    assert.equal(current.length, 3, "published journal, its own temp link and an unrelated prior orphan");
    assert.equal(fs.statSync(f.journal).nlink, 2);
    diagnostic.stage("RECOVERY");
    assert.equal(runLocalFixtureCiphertextMigration(f.plan).state, "committed");
    assert.equal(fs.statSync(f.journal).nlink, 1);
    assert.equal(fs.existsSync(path.join(dir, old[0])), true,
      "recovery must not delete the unrelated orphan or other evidence");
    diagnostic.stage("FINAL_BYTES");
    assert.deepEqual(fs.readFileSync(f.target), bytes);
    assert.deepEqual(fs.readFileSync(f.source), bytes);
  });
});

test("orphan and replacement symlinks and unexpected stage after commit block without deleting data", (t) => {
  const f = fixture(t);
  try { fs.symlinkSync(f.source, f.target, "file"); }
  catch (error) { if (["EPERM", "EACCES"].includes(error.code)) return; throw error; }
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(f.journal), false);
  fs.unlinkSync(f.target);
  runLocalFixtureCiphertextMigration(f.plan);
  fs.writeFileSync(path.join(f.dir, "target", ".operation1.stage"), bytes);
  assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.throws(() => verifyLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("switching a validated target directory to a junction cannot publish outside the fixture", (t) => {
  const f = fixture(t);
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-fixture-journal-outside-"));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
    onCheckpoint(phase) {
      if (phase !== "journal-created") return;
      fs.renameSync(path.join(f.dir, "target"), path.join(f.dir, "target-original"));
      fs.symlinkSync(outside, path.join(f.dir, "target"), process.platform === "win32" ? "junction" : "dir");
    },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.existsSync(path.join(outside, "object1.ct")), false);
  assert.equal(fs.existsSync(path.join(outside, ".operation1.stage")), false);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("switching target to an external junction during rollback cannot delete its copy", (t) => {
  const f = fixture(t);
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-fixture-rollback-outside-"));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  runLocalFixtureCiphertextMigration(f.plan);
  const foreign = path.join(outside, "object1.ct");
  fs.writeFileSync(foreign, bytes);
  assert.throws(() => rollbackLocalFixtureCiphertextMigration({ ...f.plan,
    onCheckpoint(phase) {
      if (phase !== "rollback-intent-recorded") return;
      fs.renameSync(path.join(f.dir, "target"), path.join(f.dir, "target-original"));
      fs.symlinkSync(outside, path.join(f.dir, "target"), process.platform === "win32" ? "junction" : "dir");
    },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.deepEqual(fs.readFileSync(foreign), bytes);
  assert.deepEqual(fs.readFileSync(path.join(f.dir, "target-original", "object1.ct")), bytes);
});

test("exclusive target publication keeps a racing EEXIST collision without overwriting", (t) => {
  const f = fixture(t);
  const originalLink = fs.linkSync;
  let collision = false;
  fs.linkSync = (from, to) => {
    if (to === f.target) {
      collision = true;
      fs.writeFileSync(f.target, "synthetic foreign target");
    }
    return originalLink(from, to);
  };
  try {
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /EEXIST/);
  } finally { fs.linkSync = originalLink; }
  assert.equal(collision, true);
  assert.equal(fs.readFileSync(f.target, "utf8"), "synthetic foreign target");
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("journal update refuses a replaced destination instead of overwriting it", (t) => {
  const f = fixture(t);
  const original = `${f.journal}.original`;
  let originalJournal;
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
    onCheckpoint(phase) {
      if (phase !== "target-verified") return;
      originalJournal = fs.readFileSync(f.journal);
      fs.renameSync(f.journal, original);
      fs.writeFileSync(f.journal, "synthetic foreign journal");
    },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.equal(fs.readFileSync(f.journal, "utf8"), "synthetic foreign journal");
  assert.equal(fs.existsSync(original), true);
  assert.deepEqual(fs.readFileSync(original), originalJournal);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("journal temp replacement with an aliased file identity preserves foreign evidence", (t) => {
  const f = fixture(t);
  const originalLink = fs.linkSync;
  const originalLstat = fs.lstatSync;
  let publishedIdentity;
  let replacedTemp;
  fs.linkSync = (from, to) => {
    originalLink(from, to);
    if (to === f.journal) {
      publishedIdentity = originalLstat(to);
      fs.rmSync(from, { force: true });
      fs.writeFileSync(from, "synthetic foreign temp");
      replacedTemp = from;
      fs.lstatSync = (filename, ...args) => {
        const current = originalLstat(filename, ...args);
        if (filename === replacedTemp) {
          current.dev = publishedIdentity.dev;
          current.ino = publishedIdentity.ino;
          current.birthtimeMs = publishedIdentity.birthtimeMs + 1;
        }
        return current;
      };
    }
  };
  try {
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  } finally {
    fs.linkSync = originalLink;
    fs.lstatSync = originalLstat;
  }
  assert.ok(replacedTemp);
  assert.equal(fs.readFileSync(replacedTemp, "utf8"), "synthetic foreign temp");
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("journal temp cleanup preserves a replacement when file identity aliases", (t) => {
  const f = fixture(t);
  const originalLink = fs.linkSync;
  const originalOpen = fs.openSync;
  const originalClose = fs.closeSync;
  const originalLstat = fs.lstatSync;
  let replacedTemp;
  let publishedTempIdentity;
  fs.linkSync = (from, to) => {
    originalLink(from, to);
    if (to !== f.journal) return;
    publishedTempIdentity = originalLstat(to);
    fs.rmSync(from, { force: true });
    const replacementFd = originalOpen(from, "wx", 0o600);
    try { fs.writeFileSync(replacementFd, "synthetic aliased foreign temp"); }
    finally { originalClose(replacementFd); }
    replacedTemp = from;
    fs.lstatSync = (filename, ...options) => {
      const stat = originalLstat(filename, ...options);
      if (filename !== replacedTemp) return stat;
      return new Proxy(stat, {
        get(target, property) {
          if (property === "dev" || property === "ino") return publishedTempIdentity[property];
          const value = Reflect.get(target, property, target);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
    };
  };
  try {
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  } finally {
    fs.linkSync = originalLink;
    fs.lstatSync = originalLstat;
  }
  assert.ok(replacedTemp);
  assert.equal(fs.readFileSync(replacedTemp, "utf8"), "synthetic aliased foreign temp");
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("truncated staged ciphertext cannot be recorded as committed or rolled back destructively", (t) => {
  const f = fixture(t);
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
    onCheckpoint(phase) {
      if (phase === "staging-synced") fs.truncateSync(path.join(f.dir, "target", ".operation1.stage"), 3);
    },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.throws(() => verifyLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.throws(() => rollbackLocalFixtureCiphertextMigration(f.plan), /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  assert.deepEqual(fs.readFileSync(f.source), bytes);
});

test("Windows foreign-MODIFY fixture target cannot redirect the stage write after its last guard", {
  skip: process.platform !== "win32",
}, (t) => {
  const f = fixture(t);
  const targetDir = path.join(f.dir, "target");
  const parkedDir = path.join(f.dir, "target-parked");
  const outside = fs.mkdtempSync(path.join(os.tmpdir(), "rootark-w78-stage-outside-"));
  t.after(() => fs.rmSync(outside, { recursive: true, force: true }));
  const outsideStage = path.join(outside, ".operation1.stage");
  // Give the foreign Users SID Modify on the ACTUAL fixture root, so a less
  // privileged process can both rename target and install a junction there.
  // The same-UID hook only schedules the adversarial interleaving precisely.
  execFileSync("C:\\Windows\\System32\\icacls.exe",
    [f.dir, "/grant", "*S-1-5-32-545:(OI)(CI)M"],
    { windowsHide: true, stdio: "ignore" });
  const nativeOpen = fs.openSync;
  let attemptedSwap = false;
  try {
    fs.openSync = (filename, ...args) => {
      if (filename === path.join(targetDir, ".operation1.stage")) {
        attemptedSwap = true;
        fs.renameSync(targetDir, parkedDir);
        fs.symlinkSync(outside, targetDir, "junction");
      }
      return nativeOpen(filename, ...args);
    };
    assert.throws(() => runLocalFixtureCiphertextMigration(f.plan),
      /LOCAL_FIXTURE_MIGRATION_REFUSED/);
  } finally {
    fs.openSync = nativeOpen;
    if (attemptedSwap) {
      fs.unlinkSync(targetDir);
      fs.renameSync(parkedDir, targetDir);
    }
  }
  assert.equal(attemptedSwap, false,
    "foreign-modifiable fixture must be denied before any attempted stage open");
  assert.equal(fs.existsSync(f.journal), false,
    "untrusted fixture must not create even a local journal before denial");
  assert.equal(fs.existsSync(path.join(targetDir, ".operation1.stage")), false);
  assert.equal(fs.existsSync(outsideStage), false,
    "foreign-modifiable target must never redirect even a failed stage write outside the fixture");
});

test("Windows fixture refuses post-admission foreign Modify DACL granted at a migration checkpoint", {
  skip: process.platform !== "win32",
}, (t) => {
  const f = fixture(t);
  let widened = false;
  assert.throws(() => runLocalFixtureCiphertextMigration({ ...f.plan,
    onCheckpoint(phase) {
      if (phase !== "journal-created") return;
      // The original full-tree native check has already accepted this private
      // fixture. Widen permissions without changing any directory inode.
      execFileSync("C:\\Windows\\System32\\icacls.exe",
        [f.dir, "/grant", "*S-1-5-32-545:(OI)(CI)M"],
        { windowsHide: true, stdio: "ignore", timeout: 12000 });
      widened = true;
    },
  }), /LOCAL_FIXTURE_MIGRATION_REFUSED/,
  "a live foreign Modify ACE must revoke fixture write authority after initial admission");
  assert.equal(widened, true, "test must change real NTFS DACL after journal creation");
  assert.equal(fs.existsSync(f.target), false,
    "ciphertext target must not be published after DACL widening");
  assert.equal(fs.existsSync(path.join(f.dir, "target", ".operation1.stage")), false);
});
