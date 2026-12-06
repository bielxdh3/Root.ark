"use strict";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");

const {
  ROOT_SESSION_CONTRACT,
  openNativeRootSession,
  openCompiledNativeRootSession,
  isVerifiedNativeRootSession,
} = require("../sync-client/rootark-sync-native-root-session-contract");
const { SyncEngine } = require("../sync-client/rootark-sync-engine");
const protocol = require("../sync-client/rootark-sync-protocol");
const { createAuthorizationProof, verifyAuthorizationProof } =
  require("../sync-client/rootark-sync-authorization");
const { createPrivateAuthorityFixture } = require("./support/issue-65-private-authority-fixture");

test("issue 66 native addon: implements all 13 REQUIRED_OPERATIONS and rejects JS forgery", async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-addon-");
  const rootDir = path.join(scratch, "vault");
  await fsp.mkdir(rootDir, { recursive: true });

  const session = openCompiledNativeRootSession(rootDir);
  t.after(async () => {
    try { session.close(); } finally {
      await fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  assert.equal(isVerifiedNativeRootSession(session), true);
  const forged = Object.fromEntries(ROOT_SESSION_CONTRACT.requiredOperations.map((k) => [k, () => true]));
  assert.equal(isVerifiedNativeRootSession(forged), false, "plain JS object cannot impersonate RootSession");
  assert.throws(() => openNativeRootSession(true, forged), { code: "root_session_native_unavailable" });

  for (const op of ROOT_SESSION_CONTRACT.requiredOperations) {
    if (op === "openRootFromTrustedParent") continue;
    assert.equal(typeof session[op], "function", `missing native method ${op}`);
  }

  assert.equal(session.openChildDirectory("docs/sub"), true);
  assert.throws(() => session.openChildDirectory("../escape"), /Unsafe|traversal/i);

  const payload = Buffer.from("native-root-session-bytes-v1");
  assert.equal(session.createExclusiveFile("docs/sub/a.tmp", payload), true);
  assert.throws(() => session.createExclusiveFile("docs/sub/a.tmp", payload), /Exclusive create failed/);

  assert.equal(session.renameNoReplace("docs/sub/a.tmp", "docs/sub/a.txt"), true);
  assert.equal(session.createExclusiveFile("docs/sub/b.tmp", Buffer.from("rival")), true);
  assert.throws(() => session.renameNoReplace("docs/sub/b.tmp", "docs/sub/a.txt"), /No-replace|RENAME_NOREPLACE/);

  const opened = session.openContainedFile("docs/sub/a.txt");
  assert.equal(opened.size, payload.length);
  if (process.platform !== "win32") {
    await fsp.rename(path.join(rootDir, "docs/sub/a.txt"), path.join(rootDir, "docs/sub/a.opened.txt"));
    await fsp.writeFile(path.join(rootDir, "docs/sub/a.txt"), Buffer.from("replacement"));
  } else {
    await assert.rejects(fsp.rename(path.join(rootDir, "docs/sub/a.txt"), path.join(rootDir, "docs/sub/a.opened.txt")));
  }
  if (process.platform === "win32") {
    assert.deepEqual(session.readOpenedFile(opened.file), payload);
  } else {
    assert.throws(() => session.readOpenedFile(opened.file), {
      code: "root_session_native_unavailable",
    });
  }
  assert.deepEqual(session.enumerateDirectory("docs/sub").sort(), process.platform === "win32"
    ? ["a.txt", "b.tmp"]
    : ["a.opened.txt", "a.txt", "b.tmp"]);

  assert.equal(session.syncOpenedFile(opened.file), true);
  assert.equal(session.syncDirectory("docs/sub"), true);
  assert.equal(session.reacquireRoot(), true);
  assert.equal(session.commitDurableRecovery(), true);

  assert.equal(session.removeEntry("docs/sub/b.tmp"), true);
  if (process.platform !== "win32") assert.equal(session.removeEntry("docs/sub/a.opened.txt"), true);
  assert.deepEqual(session.enumerateDirectory("docs/sub"), ["a.txt"]);
  assert.equal(session.close(), true);
  assert.equal(isVerifiedNativeRootSession(session), false, "closed session is no longer verified");
});

test("issue 66 native addon: POSIX retained-file reads fail closed without writer isolation", {
  skip: process.platform === "win32",
}, async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-posix-read-");
  const rootDir = path.join(scratch, "vault");
  await fsp.mkdir(rootDir, { recursive: true });
  await fsp.writeFile(path.join(rootDir, "payload.txt"), Buffer.from("retained payload"));

  const session = openCompiledNativeRootSession(rootDir);
  t.after(async () => {
    try { session.close(); } finally {
      await fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  const opened = session.openContainedFile("payload.txt");
  assert.throws(() => session.readOpenedFile(opened.file), {
    code: "root_session_native_unavailable",
  });
});

test("issue 66 native SyncEngine: hydrates with nativeRootSession while default FOD stays fail-closed", async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-engine-");
  const rootDir = path.join(scratch, "root");
  t.after(() => fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

  const key = crypto.randomBytes(32);
  const signer = crypto.generateKeyPairSync("ed25519");
  const publicKey = signer.publicKey.export({ format: "der", type: "spki" }).toString("base64url");
  const trusted = { username: "alice", trustedDevicePublicKeys: { "device-a": publicKey }, revokedDeviceIds: [] };
  const plaintext = Buffer.from("verified native RootSession hydration payload");
  const op = protocol.createOperation({
    operation: "create", objectId: "obj-native-1", fileId: "file-native-1",
    versionId: crypto.randomUUID(), operationId: crypto.randomUUID(),
    deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    revision: { counter: 1, deviceId: "device-a" },
    metadata: { path: "docs/native.txt", size: plaintext.length },
    plaintext, fileKey: key,
  });
  op.authorization = await createAuthorizationProof(op, {
    username: "alice", privateKey: signer.privateKey, publicKey, expiresAt: Date.now() + 60_000,
  });
  const { authorization, ciphertext, nonce, tag, aad, ...inv } = op;
  const adapter = {
    async listInventory() { return { protocolVersion: 2, view: "metadata", objects: [inv], nextCursor: null }; },
    async list() { return [op]; },
    async push() { return []; },
  };
  const baseOpts = {
    rootDir, adapter, deviceId: "device-a", keyEpoch: "epoch-1", compartmentId: "private",
    selectedPaths: ["docs"], filesOnDemand: true, fileKeyResolver: () => key,
    requireAuthorization: true,
    verifyIncoming: (o) => verifyAuthorizationProof(o.authorization, o, trusted),
    authorizationFactory: (o) => createAuthorizationProof(o, {
      username: "alice", privateKey: signer.privateKey, publicKey, expiresAt: Date.now() + 60_000,
    }),
  };

  const failClosed = await new SyncEngine(baseOpts).open();
  await assert.rejects(failClosed.materializeRemote("docs/native.txt"), { code: "root_session_native_unavailable" });
  assert.equal(fs.existsSync(path.join(rootDir, "docs", "native.txt")), false);

  const nativeEngine = await new SyncEngine({ ...baseOpts, nativeRootSession: true }).open();
  try {
    assert.equal(await nativeEngine.materializeRemote("docs/native.txt"), true);
    assert.deepEqual(await fsp.readFile(path.join(rootDir, "docs", "native.txt")), plaintext);
    await assert.rejects(nativeEngine.evictLocal("docs/native.txt"), { code: "root_session_native_unavailable" });
    const roEngine = await new SyncEngine({ ...baseOpts, nativeRootSession: true }).open({ readOnly: true });
    await roEngine.close();
  } finally {
    await nativeEngine.close();
  }
});

test("issue 66 native addon: a missing file cannot be reported as durably synced", async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-sync-missing-");
  const rootDir = path.join(scratch, "vault");
  await fsp.mkdir(rootDir, { recursive: true });
  const session = openCompiledNativeRootSession(rootDir);
  t.after(async () => {
    try { session.close(); } finally {
      await fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });
  assert.throws(() => session.openContainedFile("missing.txt"), {
    code: "root_session_native_unavailable",
  });
  assert.throws(() => session.syncDirectory("missing.txt"), {
    code: "root_session_durability_indeterminate",
  });
  assert.throws(() => session.syncOpenedFile("missing.txt"), {
    code: "root_session_unverified_authority",
  });
});

test("issue 66 native addon: Windows read-only files stay readable and sync fails closed without write access", {
  skip: process.platform !== "win32",
}, async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-readonly-");
  const rootDir = path.join(scratch, "vault");
  const filePath = path.join(rootDir, "read-only.txt");
  await fsp.mkdir(rootDir, { recursive: true });
  await fsp.writeFile(filePath, Buffer.from("read-only payload"));
  await fsp.chmod(filePath, 0o444);

  const session = openCompiledNativeRootSession(rootDir);
  t.after(async () => {
    try { session.close(); } finally {
      await fsp.chmod(filePath, 0o644).catch(() => {});
      await fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    }
  });

  const opened = session.openContainedFile("read-only.txt");
  assert.deepEqual(session.readOpenedFile(opened.file), Buffer.from("read-only payload"));
  assert.throws(() => session.syncOpenedFile(opened.file), {
    code: "root_session_durability_indeterminate",
  });
});

test("issue 66 native addon: rejects displaced root namespace on POSIX and validates durability barriers", async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-custody-");
  const rootDir = path.join(scratch, "vault");
  const movedDir = path.join(scratch, "vault-moved");
  await fsp.mkdir(rootDir, { recursive: true });
  t.after(() => fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

  const session = openCompiledNativeRootSession(rootDir);
  t.after(() => { try { session.close(); } catch { /* already closed */ } });
  assert.equal(session.syncDirectory(""), true);
  assert.equal(session.commitDurableRecovery(), true);

  if (process.platform !== "win32") {
    await fsp.rename(rootDir, movedDir);
    await fsp.mkdir(rootDir, { recursive: true });
    assert.throws(() => session.reacquireRoot(), { code: "root_session_cold_reopen_unverified" });
    assert.throws(() => session.createExclusiveFile("docs/evil.txt", Buffer.from("x")),
      { code: /^(root_session_root_identity_changed|root_session_unsafe_traversal)$/ });
  }
  session.close();
});

test("issue 66 native addon: POSIX custody is revoked when the admitted root stops being private", {
  skip: process.platform === "win32",
}, async (t) => {
  const scratch = createPrivateAuthorityFixture("rootark-native-private-root-");
  const rootDir = path.join(scratch, "vault");
  await fsp.mkdir(rootDir, { recursive: true, mode: 0o700 });
  await fsp.chmod(rootDir, 0o700);
  t.after(() => fsp.rm(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));

  const session = openCompiledNativeRootSession(rootDir);
  t.after(() => { try { session.close(); } catch { /* already closed */ } });
  assert.equal(session.createExclusiveFile("a.tmp", Buffer.from("x")), true);
  assert.equal((await fsp.stat(path.join(rootDir, "a.tmp"))).mode & 0o777, 0o600);

  assert.equal(session.openChildDirectory("empty"), true);
  assert.equal(session.removeEntry("empty"), true);
  assert.equal(session.createExclusiveFile("gone.tmp", Buffer.from("z")), true);
  assert.equal(session.removeEntry("gone.tmp"), true);
  assert.deepEqual(await fsp.readdir(rootDir), ["a.tmp"], "remove leaves no quarantine entry");

  await fsp.chmod(rootDir, 0o777);
  assert.throws(() => session.createExclusiveFile("b.tmp", Buffer.from("y")),
    { code: /^(root_session_root_identity_changed|root_session_unsafe_traversal)$/ });
  assert.throws(() => session.syncDirectory(""), { code: "root_session_root_identity_changed" });
  await fsp.chmod(rootDir, 0o700);
  assert.deepEqual(await fsp.readdir(rootDir), ["a.tmp"]);
});
