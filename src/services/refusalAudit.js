"use strict";

// Recording a refusal must never change the response or replace the original error. Records with
// any other result keep failing loudly, so callers that depend on them behave as before.
// Returns false when the record was not persisted: only mark a refusal as audited otherwise.
function guardRefusalAudit(auditLog) {
  return (...args) => {
    try {
      return auditLog(...args) !== false;
    } catch (error) {
      if (args[4] !== "failure") throw error;
      // Event name and error code only: messages may carry request data or paths.
      console.error("[audit] refusal record not persisted:", args[0], error?.code || "operation_failed");
      return false;
    }
  };
}

module.exports = { guardRefusalAudit };
