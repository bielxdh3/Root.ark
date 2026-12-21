function shouldSkipApiRequestRateLimit(req) {
  return req.method === "POST" && req.path === "/upload-chunk";
}

function mountApiRequestGuards(app, { apiRequestRateLimit, restoreRequestGate }) {
  if (!app || typeof app.use !== "function"
    || typeof apiRequestRateLimit !== "function"
    || typeof restoreRequestGate?.middleware !== "function") {
    throw new TypeError("API request guards require an app, a rate limiter, and a restore gate");
  }
  app.use(apiRequestRateLimit);
  app.use(restoreRequestGate.middleware);
}

module.exports = { mountApiRequestGuards, shouldSkipApiRequestRateLimit };
