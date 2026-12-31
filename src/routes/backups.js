const { isZk10LegacyBackupStrict } = require("../services/zk10LegacyBackupDeny");

const SAFE_BACKUP_CLIENT_MESSAGES = Object.freeze({
  BACKUP_ID_INVALID: "Backup ID is invalid",
  BACKUP_NOT_FOUND: "Backup nao encontrado",
  BACKUP_ARCHIVE_NOT_FOUND: "Arquivo de backup nao encontrado",
  BACKUP_LOCKED: "Ja existe uma operacao de backup ou restauracao em andamento. Tente novamente.",
  RESTORE_CONFIRMATION_INVALID: "Confirmacao invalida. Digite RESTORE para restaurar.",
  RESTORE_RESTART_REQUIRED: "Reinicie todas as instancias do servidor antes de iniciar outro restore",
  RESTORE_CAPACITY_EXCEEDED: "Espaco livre insuficiente para restaurar este backup.",
  PROVIDER_INVENTORY_UNKNOWN: "Cloud provider inventory is unknown after restore; reconciliation is required",
  BACKUP_PROVIDER_BASELINE_UNRESOLVED: "Backup is the unresolved provider inventory baseline and cannot be deleted",
});
const SAFE_RESTORE_AUTHORIZATION_MESSAGES = new Set([
  "Sessao invalida ou expirada",
  "Permissao negada: manageBackups",
  "Autorizacao indisponivel",
  "Autorizacao revogada; a limpeza do backup temporario esta pendente",
]);

function safeBackupErrorCode(error, fallback = "BACKUP_OPERATION_FAILED") {
  return typeof error?.code === "string" && /^[A-Z0-9_]{1,64}$/.test(error.code) ? error.code : fallback;
}

function logBackupFailure(operation, error) {
  console.error(`[backup] ${operation} failed (${safeBackupErrorCode(error)})`);
}

function respondBackupFailure(res, error, operation, message, clientStatuses = {}, clientMessages = {}) {
  const clientStatus = Object.hasOwn(clientStatuses, error?.code) ? clientStatuses[error.code] : null;
  if (clientStatus) {
    const publicMessage = clientMessages[error.code] || SAFE_BACKUP_CLIENT_MESSAGES[error.code] || "Operacao de backup invalida.";
    return res.status(clientStatus).json({ error: publicMessage });
  }

  logBackupFailure(operation, error);
  const status = Number.isInteger(error?.statusCode) && error.statusCode >= 400 && error.statusCode <= 599
    ? error.statusCode
    : 500;
  return res.status(status).json({ error: message });
}

// Issue #472: backup responses carry operational status only. Stored metadata
// includes archive paths and pending restore entries with other accounts' names.
function backupResponseView(backup) {
  if (!backup || typeof backup !== "object") return backup || null;
  return Object.fromEntries([
    "id", "filename", "type", "status", "createdBy", "createdAt", "finishedAt",
    "sizeBytes", "checksum", "exists",
  ].filter((key) => Object.hasOwn(backup, key)).map((key) => [key, backup[key]]));
}

function registerBackupRoutes(app, context) {
  const {
    auditLog,
    authenticate,
    backupService,
    backupCreateRequestBudget,
    getAuditActor,
    requireBackupAccess,
    revalidateBackupAccess,
    restoreRequestBudget,
    restoreService,
    waitForRequestQuiescence,
  } = context;
  const backupCreationBudget = backupCreateRequestBudget || restoreRequestBudget;

  // These are whole-instance archives: an authenticated manager is not an
  // externally attested owner of every account, object, or historic ZIP.
  // Deny even metadata and mutations on this route module while experimental
  // STRICT is requested without an external account-wide authority.
  const denyStrictZk10Backup = (_req, res, next) => {
    if (!isZk10LegacyBackupStrict()) return next();
    return res.status(503).set("Cache-Control", "no-store").json({
      error: "ZK10 external account-wide backup authority unavailable",
      code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE",
    });
  };
  const access = [authenticate, requireBackupAccess, denyStrictZk10Backup];

  app.get("/backups", ...access, (req, res) => {
    res.json({ backups: backupService.listBackups().map(backupResponseView) });
  });

  app.get("/backups/latest-status", ...access, (req, res) => {
    res.json({ latest: backupResponseView(backupService.latestStatus()) });
  });

  app.post("/backups", ...access, backupCreationBudget, async (req, res) => {
    try {
      const backup = await backupService.createBackup({
        type: "manual",
        createdBy: req.user.username,
        notes: typeof req.body?.notes === "string" ? req.body.notes.slice(0, 500) : "",
      });
      auditLog("backup.created", getAuditActor(req), { type: "backup", id: backup.id }, "created", "success", {
        filename: backup.filename,
        sizeBytes: backup.sizeBytes,
        checksum: backup.checksum,
      });
      res.status(201).json({ backup: backupResponseView(backup) });
    } catch (error) {
      if (error.backupOperationState && error.backup) {
        const warning = error.backupOperationState === "created-history-durability-uncertain"
          ? "Backup criado e mantido, mas a gravação durável do histórico não foi confirmada. Confira a lista e a auditoria antes de repetir a operação."
          : "Backup criado, mas uma etapa de manutenção automática falhou. Confira a lista e a auditoria antes de repetir a operação.";
        auditLog("backup.created", getAuditActor(req), { type: "backup", id: error.backup.id }, "created", "partial", {
          filename: error.backup.filename,
          sizeBytes: error.backup.sizeBytes,
          checksum: error.backup.checksum,
          postCreateState: error.backupOperationState,
          errorCode: error.code || null,
        });
        res.status(201).json({
          backup: backupResponseView(error.backup),
          backupOperationState: error.backupOperationState,
          warning,
        });
        return;
      }
      const errorCode = safeBackupErrorCode(error, "BACKUP_CREATE_FAILED");
      const locked = errorCode === "BACKUP_LOCKED";
      if (!locked) logBackupFailure("create", error);
      auditLog("backup.failed", getAuditActor(req), { type: "backup", id: error.backup?.id || null }, "created", "failure", {
        errorCode,
      });
      const status = locked ? 409 : Number.isInteger(error.statusCode) && error.statusCode >= 500 && error.statusCode <= 599 ? error.statusCode : 500;
      res.status(status).json({
        error: locked ? "Já existe uma operação de backup em andamento. Tente novamente." : "Não foi possível criar o backup.",
      });
    }
  });

  app.get("/backups/:id/download", ...access, (req, res) => {
    // Whole-instance archives contain every account's file bytes. Keep the
    // server-side backup and restore paths, but never export the archive via
    // an application session that can administer accounts.
    auditLog("backup.download.blocked", getAuditActor(req), { type: "backup", id: req.params.id }, "download", "failure", {
      reason: "whole_instance_archive_contains_other_accounts",
    });
    return res.status(403).set("Cache-Control", "no-store").json({
      error: "Download de backup integral indisponivel pelo aplicativo.",
    });
  });

  app.get("/backups/:id/manifest", ...access, async (req, res) => {
    try {
      const manifest = await restoreService.getBackupManifest(req.params.id);
      auditLog("backup.manifest.viewed", getAuditActor(req), { type: "backup", id: req.params.id }, "viewed", "success");
      // The manifest lists every account's files: send how many, never which.
      const { included_files: files, ...summary } = manifest;
      res.json({ ...summary, included_file_count: files?.length || 0 });
    } catch (error) {
      respondBackupFailure(res, error, "manifest", "Nao foi possivel carregar o manifesto do backup.", {
        BACKUP_ID_INVALID: 400,
        BACKUP_NOT_FOUND: 400,
        BACKUP_ARCHIVE_NOT_FOUND: 400,
        BACKUP_ARCHIVE_INVALID: 400,
        SYNC_ATTESTATION_FAILED: 400,
      }, {
        BACKUP_ARCHIVE_INVALID: "Nao foi possivel validar o arquivo do backup.",
        SYNC_ATTESTATION_FAILED: "Nao foi possivel validar o arquivo do backup.",
      });
    }
  });

  app.post("/backups/:id/restore", ...access, restoreRequestBudget, async (req, res) => {
    auditLog("backup.restore.started", getAuditActor(req), { type: "backup", id: req.params.id }, "restore", "partial", {});
    try {
      const result = await restoreService.restoreBackup(req.params.id, {
        confirmation: req.body?.confirmation,
        username: req.user.username,
        auditActor: getAuditActor(req),
        waitForRequestQuiescence: () => waitForRequestQuiescence(req.rootarkRestoreRequestLease),
        revalidateAuthorization: async () => {
          const authorizationFailure = await revalidateBackupAccess(req);
          if (authorizationFailure) {
            throw Object.assign(new Error(authorizationFailure.error), {
              code: "RESTORE_AUTHORIZATION_REVOKED",
              statusCode: authorizationFailure.status,
            });
          }
        },
      });
      // In strict SQLite the service has durably recorded the terminal event
      // in the private sidecar under its coordinator before returning. The
      // regular audit writer must stay blocked until all instances restart.
      if (!result.restoreOutcomeRecorded) {
        auditLog("backup.restore.completed", getAuditActor(req), { type: "backup", id: result.backup.id }, "restore", "success", {
          preRestoreBackupId: result.preRestore.id,
          restartRecommended: result.restartRecommended,
        });
      }
      res.json({
        message: "Backup restaurado",
        backup: backupResponseView(result.backup),
        preRestoreBackup: backupResponseView(result.preRestore),
        restartRecommended: result.restartRecommended,
      });
    } catch (error) {
      const restorePhase = restoreService.getWholeRestorePhase?.() || null;
      // A pending whole-restore marker also fences all ordinary audit writes.
      // Failed outcomes survive in that coordinator and are committed only
      // AFTER rollback restores the original sidecar. Never emit a false
      // failed event for a restore already committed as restart_required.
      if (!restorePhase && !error.restoreOutcomeRecorded) {
        auditLog("backup.restore.failed", getAuditActor(req), { type: "backup", id: req.params.id }, "restore", "failure", {
          error: safeBackupErrorCode(error, "BACKUP_RESTORE_FAILED"),
          cleanupPending: Boolean(error.authorizationCleanupPending),
        });
      }
      if (restorePhase === "restart_required") {
        logBackupFailure("restore", error);
        res.status(503).json({
          error: "Backup restaurado, mas a limpeza temporária falhou. Reinicie todas as instâncias; o serviço tentará remover a área temporária antes de aceitar novas solicitações.",
          restartRequired: true,
          cleanupPending: true,
        });
      } else if (restorePhase) {
        logBackupFailure("restore", error);
        res.status(503).json({
          error: "A restauração permanece bloqueada para recuperação. Reinicie todas as instâncias e revise o estado antes de tentar novamente.",
          recoveryRequired: true,
        });
      } else if (error.code === "RESTORE_AUTHORIZATION_REVOKED") {
        if (error.statusCode >= 500) logBackupFailure("restore-authorization", error);
        res.status(error.statusCode).json({
          error: SAFE_RESTORE_AUTHORIZATION_MESSAGES.has(error.message)
            ? error.message : "Autorizacao de restauracao revogada.",
          ...(error.authorizationCleanupPending ? { cleanupPending: true } : {}),
        });
      } else {
        respondBackupFailure(res, error, "restore", "Nao foi possivel restaurar o backup.", {
          BACKUP_LOCKED: 409,
          BACKUP_ID_INVALID: 400,
          BACKUP_NOT_FOUND: 400,
          BACKUP_ARCHIVE_NOT_FOUND: 400,
          BACKUP_ARCHIVE_INVALID: 400,
          SYNC_ATTESTATION_FAILED: 400,
          PROVIDER_INVENTORY_UNKNOWN: 400,
          RESTORE_CONFIRMATION_INVALID: 400,
          RESTORE_RESTART_REQUIRED: 400,
          RESTORE_CAPACITY_EXCEEDED: 507,
        }, {
          BACKUP_ARCHIVE_INVALID: "Nao foi possivel validar o arquivo do backup.",
          SYNC_ATTESTATION_FAILED: "Nao foi possivel validar o arquivo do backup.",
        });
      }
    }
  });

  app.delete("/backups/:id", ...access, async (req, res) => {
    try {
      const backup = await backupService.deleteBackup(req.params.id);
      auditLog("backup.deleted", getAuditActor(req), { type: "backup", id: backup.id }, "deleted", "success", {
        filename: backup.filename,
      });
      res.json({ message: "Backup excluido", backup: backupResponseView(backup) });
    } catch (error) {
      respondBackupFailure(res, error, "delete", "Nao foi possivel excluir o backup.", {
        BACKUP_LOCKED: 409,
        BACKUP_ID_INVALID: 400,
        BACKUP_NOT_FOUND: 400,
        BACKUP_ARCHIVE_NOT_FOUND: 400,
        BACKUP_PROVIDER_BASELINE_UNRESOLVED: 400,
      });
    }
  });
}

module.exports = registerBackupRoutes;
