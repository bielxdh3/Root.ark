const {
  assert,
  Database,
  test,
  fs,
  path,
  FOLDER_ID,
  createHarness,
  login,
  request,
  multipartParts,
  uploadChunk,
  filesUnder,
} = require("./support/upload-security-harness");

function assertNoChunkArtifacts(harness, uploadId) {
  assert.equal(fs.existsSync(path.join(harness.chunkRoot, FOLDER_ID, uploadId)), false);
  assert.deepEqual(filesUnder(path.join(harness.chunkRoot, "incoming")), []);
  const database = new Database(path.join(harness.chunkRoot, ".quota.sqlite"), { readonly: true });
  try {
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM quota_operations").get().count, 0);
    assert.equal(database.prepare("SELECT value FROM quota_meta WHERE key = 'system_charge_bytes'").get().value, "0");
  } finally {
    database.close();
  }
}

test("unauthenticated, permission-denied, and folder-denied chunk requests create no staging or quota artifacts", { timeout: 60_000 }, async (t) => {
  const harness = await createHarness(t);

  const unauthenticatedId = "issue-94-unauthenticated";
  const payload = multipartParts([
    { field: "uploadId", bytes: unauthenticatedId },
    { field: "originalName", bytes: "unauthenticated.txt" },
    { field: "chunkIndex", bytes: "0" },
    { field: "totalChunks", bytes: "1" },
    { field: "chunk", filename: "unauthenticated.txt", bytes: "must not be staged" },
  ]);
  const unauthenticated = await request(harness.port, `/upload-chunk?folderId=${FOLDER_ID}`, {
    method: "POST",
    headers: {
      "x-rootark-upload-id": unauthenticatedId,
      "content-type": payload.contentType,
      "content-length": payload.body.length,
    },
    body: payload.body,
  });
  assert.equal(unauthenticated.status, 401, unauthenticated.body);
  assertNoChunkArtifacts(harness, unauthenticatedId);

  const viewerSession = await login(harness.port, "viewer", harness.password);
  const permissionDeniedId = "issue-94-permission-denied";
  const permissionDenied = await uploadChunk(harness.port, viewerSession, {
    uploadId: permissionDeniedId,
    originalName: "permission-denied.txt",
    chunkIndex: 0,
    totalChunks: 1,
    bytes: "must not be staged",
  });
  assert.equal(permissionDenied.status, 403, permissionDenied.body);
  assert.deepEqual(JSON.parse(permissionDenied.body), { error: "Permissao negada: upload" });
  assertNoChunkArtifacts(harness, permissionDeniedId);

  await harness.stopServer();
  const folderDeniedHarness = await createHarness(t, {
    preloadSource: `
      const fs = require("node:fs");
      const path = require("node:path");
      const usersPath = path.join(process.cwd(), "data", "users.json");
      const users = JSON.parse(fs.readFileSync(usersPath, "utf8"));
      users.find((user) => user.username === "viewer").permissions.upload = true;
      fs.writeFileSync(usersPath, JSON.stringify(users));
    `,
  });
  const folderDeniedSession = await login(folderDeniedHarness.port, "viewer", folderDeniedHarness.password);
  const folderDeniedId = "issue-94-folder-denied";
  const folderDenied = await uploadChunk(folderDeniedHarness.port, folderDeniedSession, {
    uploadId: folderDeniedId,
    originalName: "folder-denied.txt",
    chunkIndex: 0,
    totalChunks: 1,
    bytes: "must not be staged",
  });
  assert.equal(folderDenied.status, 403, folderDenied.body);
  assert.deepEqual(JSON.parse(folderDenied.body), { error: "Acesso negado a esta pasta" });
  assertNoChunkArtifacts(folderDeniedHarness, folderDeniedId);
});
