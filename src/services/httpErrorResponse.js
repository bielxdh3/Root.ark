const SAFE_ERROR_CODE_PATTERN = /^[A-Z0-9_]{1,64}$/;

function safeErrorCode(error) {
  return typeof error?.code === "string" && SAFE_ERROR_CODE_PATTERN.test(error.code)
    ? error.code
    : "REQUEST_FAILED";
}

function logRequestFailure(error, operation, logger) {
  logger(`[${operation}] failed (${safeErrorCode(error)})`);
}

function respondWithSafeError(res, error, options = {}) {
  const operation = typeof options.operation === "string" && /^[a-z0-9-]{1,32}$/.test(options.operation)
    ? options.operation
    : "request";
  const logger = typeof options.logger === "function" ? options.logger : console.error;
  logRequestFailure(error, operation, logger);
  if (res.headersSent) return false;
  const status = Number.isInteger(options.status) && options.status >= 400 && options.status <= 599
    ? options.status
    : 500;
  const message = typeof options.message === "string" && options.message.length <= 160
    ? options.message
    : "Erro interno.";
  res.status(status).json({ error: message });
  return true;
}

function createHttpNotFoundHandler() {
  return (_req, res) => res.status(404).json({ error: "Recurso nao encontrado." });
}

function createHttpErrorHandler(options = {}) {
  const logger = typeof options.logger === "function" ? options.logger : console.error;
  return (error, _req, res, next) => {
    if (res.headersSent) return next(error);
    const candidateStatus = Number(error?.statusCode || error?.status);
    const status = Number.isInteger(candidateStatus) && candidateStatus >= 400 && candidateStatus <= 599
      ? candidateStatus
      : 500;
    return respondWithSafeError(res, error, {
      status,
      message: status >= 500 ? "Erro interno." : "Solicitacao invalida.",
      logger,
    });
  };
}

module.exports = {
  createHttpErrorHandler,
  createHttpNotFoundHandler,
  respondWithSafeError,
  safeErrorCode,
};
