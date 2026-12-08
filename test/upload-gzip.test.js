const assert = require("node:assert/strict");
const { Readable, Writable } = require("node:stream");
const { test } = require("node:test");
const { gzipSync } = require("node:zlib");
const { gunzipUpload } = require("../src/upload-gzip");

test("gzip uploads accept the byte limit and stop before writing over it", async () => {
  const fixture = gzipSync("ordinary text");
  const chunks = [];
  const destination = () => new Writable({
    write(chunk, _encoding, callback) {
      chunks.push(chunk);
      callback();
    },
  });

  await gunzipUpload(Readable.from([fixture]), destination(), 13);
  assert.equal(Buffer.concat(chunks).toString(), "ordinary text");

  chunks.length = 0;
  await assert.rejects(
    gunzipUpload(Readable.from([fixture]), destination(), 12),
    { code: "UPLOAD_EXPANDED_SIZE_LIMIT" },
  );
  assert.equal(Buffer.concat(chunks).length, 0);
});
