function shouldSkipApiRequestRateLimit(req) {
  // Both routes have dedicated guards; logout must keep its revocation budget independent.
  return req.method === "POST" && (req.path === "/upload-chunk" || req.path === "/auth/logout");
}

module.exports = { shouldSkipApiRequestRateLimit };
