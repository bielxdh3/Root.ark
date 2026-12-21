const { gzipSync } = require("node:zlib");
const {
  assert,
  fs,
  path,
  test,
  createHarness,
  login,
  multipartParts,
  uploadPayload,
  postJson,
  FOLDER_ID,
} = require("./support/upload-security-harness");

const MAX_UPLOAD_BYTES = 8 * 1024 * 1024;

function ordinaryBase64Export(length) {
  const source = Buffer.alloc(Math.ceil(length * 3 / 4));
  let state = 0x6d2b79f5;
  for (let index = 0; index < source.length; index += 1) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    source[index] = state >>> 24;
  }
  return Buffer.from(source.toString("base64").slice(0, length));
}

function gzipUploadPayload(filename, bytes) {
  return multipartParts([
    { field: "rootarkCompression", bytes: "gzip" },
    { field: "file", filename, bytes: gzipSync(bytes) },
  ]);
}

test("authenticated gzip uploads enforce the expanded upload size limit", { timeout: 90_000 }, async (t) => {
  const harness = await createHarness(t);
  const session = await login(harness.port, "uploader", harness.password);
  const folder = path.join(harness.dir, "temp", FOLDER_ID);
  const ordinary = Buffer.from("An ordinary compressed upload through the supported route.\n");

  const normal = await uploadPayload(harness.port, session, gzipUploadPayload("ordinary.txt", ordinary));
  assert.equal(normal.status, 200, normal.body);
  assert.deepEqual(fs.readFileSync(path.join(folder, "ordinary.txt")), ordinary);

  const overLimit = ordinaryBase64Export(MAX_UPLOAD_BYTES + 1);
  const atLimit = overLimit.subarray(0, MAX_UPLOAD_BYTES);
  const atLimitGzip = gzipSync(atLimit);
  assert.ok(atLimitGzip.length < MAX_UPLOAD_BYTES, "compressed fixture fits the existing input limit");
  assert.ok(atLimitGzip.length > atLimit.length * 0.7, "fixture uses ordinary low-compression text, not a bomb");

  const accepted = await uploadPayload(harness.port, session, gzipUploadPayload("at-limit.txt", atLimit));
  assert.equal(accepted.status, 200, accepted.body);
  assert.deepEqual(fs.readFileSync(path.join(folder, "at-limit.txt")), atLimit);

  const rejected = await uploadPayload(harness.port, session, gzipUploadPayload("over-limit.txt", overLimit));
  assert.equal(rejected.status, 413, rejected.body);
  assert.equal(fs.existsSync(path.join(folder, "over-limit.txt")), false);
  assert.deepEqual(fs.readdirSync(path.join(harness.dir, "temp", ".incoming")), [], "rejected gzip uploads leave no staging files");
});

test("legacy gzip repair processes normal files and preserves an over-limit source", { timeout: 90_000 }, async (t) => {
  const harness = await createHarness(t);
  const session = await login(harness.port, "uploader", harness.password);
  const temp = path.join(harness.dir, "temp");
  const ordinary = Buffer.from("An ordinary legacy pending upload repair.\n");
  const ordinaryPath = path.join(temp, "ordinary-repair.txt");
  fs.writeFileSync(ordinaryPath, gzipSync(ordinary));

  const overLimit = ordinaryBase64Export(MAX_UPLOAD_BYTES + 1);
  const overLimitPath = path.join(temp, "over-limit-repair.txt");
  const compressedOverLimit = gzipSync(overLimit);
  fs.writeFileSync(overLimitPath, compressedOverLimit);
  fs.writeFileSync(path.join(harness.dir, "data", "pending-uploads.json"), JSON.stringify({
    "root/ordinary-repair.txt": { folderId: "root", fileName: "ordinary-repair.txt", uploadedBy: "uploader" },
    "root/over-limit-repair.txt": { folderId: "root", fileName: "over-limit-repair.txt", uploadedBy: "uploader" },
  }));

  const repaired = await postJson(harness.port, session, "/pending/repair?folderId=root", {});
  assert.equal(repaired.status, 200, repaired.body);
  assert.deepEqual(fs.readFileSync(ordinaryPath), ordinary);
  assert.deepEqual(fs.readFileSync(overLimitPath), compressedOverLimit);
  assert.equal(fs.existsSync(`${overLimitPath}.repair`), false);
});
