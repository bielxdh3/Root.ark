const { Transform } = require("node:stream");
const { pipeline } = require("node:stream/promises");
const { createGunzip } = require("node:zlib");

function gunzipUpload(source, destination, maxBytes) {
  let expandedBytes = 0;
  const limiter = new Transform({
    transform(chunk, _encoding, callback) {
      expandedBytes += chunk.length;
      if (expandedBytes > maxBytes) {
        return callback(Object.assign(new Error("Upload descompactado excede o limite de tamanho"), {
          code: "UPLOAD_EXPANDED_SIZE_LIMIT",
        }));
      }
      callback(null, chunk);
    },
  });
  return pipeline(source, createGunzip(), limiter, destination);
}

module.exports = { gunzipUpload };
