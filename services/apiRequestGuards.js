function shouldSkipApiRequestRateLimit(req) {
  return req.method === "POST" && req.path === "/upload-chunk";
}

module.exports = { shouldSkipApiRequestRateLimit };
