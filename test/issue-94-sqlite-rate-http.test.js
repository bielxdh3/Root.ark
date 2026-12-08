"use strict";

const {
  assert,
  Database,
  fs,
  path,
  FOLDER_ID,
  createHarness,
  login,
  uploadChunk,
  filesUnder,
  test,
} = require("./support/upload-security-harness");

test("SQLite chunk limiter handles ordinary same-host HTTP requests across upload IDs", { timeout: 60_000 }, async (t) => {
  const harness = await createHarness(t, {
    appDataMode: "sqlite",
    envOverrides: {
      UPLOAD_CHUNK_RATE_LIMIT_STORE: "sqlite",
      UPLOAD_CHUNK_RATE_LIMIT_MAX: "1",
    },
  });
  const session = await login(harness.port, "uploader", harness.password);

  const acceptedId = "issue-94-sqlite-http-accepted";
  const accepted = await uploadChunk(harness.port, session, {
    uploadId: acceptedId,
    originalName: "ordinary-first-part.txt",
    chunkIndex: 0,
    totalChunks: 2,
    bytes: "first part",
  });
  assert.equal(accepted.status, 200, accepted.body);
  assert.equal(JSON.parse(accepted.body).complete, false);

  const rejectedId = "issue-94-sqlite-http-limited";
  const rejected = await uploadChunk(harness.port, session, {
    uploadId: rejectedId,
    originalName: "ordinary-second-part.txt",
    chunkIndex: 0,
    totalChunks: 1,
    bytes: "second upload",
  });
  assert.equal(rejected.status, 429, rejected.body);
  assert.ok(Number(rejected.headers["retry-after"]) >= 1);

  const storePath = path.join(harness.chunkRoot, ".rate-limit.sqlite");
  assert.equal(fs.existsSync(storePath), true);
  const database = new Database(storePath, { readonly: true, fileMustExist: true });
  try {
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM upload_chunk_rate_hits").get().count, 1);
    assert.equal(database.prepare("SELECT COUNT(*) AS count FROM upload_chunk_rate_hits WHERE key = ?").get("uploader").count, 1);
  } finally {
    database.close();
  }

  assert.equal(fs.existsSync(path.join(harness.chunkRoot, FOLDER_ID, rejectedId)), false);
  assert.deepEqual(filesUnder(path.join(harness.chunkRoot, "incoming")), []);
});
