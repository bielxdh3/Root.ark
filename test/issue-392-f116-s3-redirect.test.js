const assert = require("node:assert/strict");
const test = require("node:test");
const { defaultS3Client } = require("../services/cloudStorage");

test("issue 392 F116 leaves S3 region redirects disabled explicitly", async () => {
  const createClient = defaultS3Client({ region: "us-east-1" });
  const client = await createClient();
  try {
    assert.equal(client.config.followRegionRedirects, false);
  } finally {
    client.destroy();
  }
});
