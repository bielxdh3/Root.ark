const { isZk10LegacyBackupStrict } = require("../services/zk10LegacyBackupDeny");

function registerTrashRoutes(app, context) {
  const {
    addActionHistory,
    auditLog,
    authenticate,
    broadcastDataChanged,
    canManageTrash,
    canRestoreTrashItem,
    canSeeTrashItem,
    deleteCloudTrashItem,
    deleteCloudTrashItemLater,
    processCloudTrashDeletion,
    ensureFolderDirectories,
    getAuditActor,
    getCloudStorageStatus,
    getFolderById,
    getTrashLoaders,
    isTrashEnabled,
    isCloudStorageEnabled,
    requirePermission,
    requireTrashManageAccess,
    refreshAuthenticatedUser,
    revalidateTrashManageAccess,
    runCloudFileLifecycleMutation,
    runCloudFolderLifecycleMutation,
    rootFolderId,
    serializeTrashItemForUser,
    trashRepository,
    trashService,
    listCloudFiles,
    downloadFileFromCloud,
    prepareCloudUploadMutations,
    processCloudUploadMutationsLater,
  } = context;

  const listVisibleItems = () => trashRepository.listTrashItems({ status: "*" })
    .filter((item) => ["trashed", "remote_delete_pending"].includes(item.status));
  const canSeeItem = canSeeTrashItem;
  const remoteStatus = (item) => item.metadata?.remoteDeletion?.state || "pending";
  const loadPersistedItem = (id) => {
    const persisted = trashRepository.getTrashItem(id);
    if (!persisted) throw Object.assign(new Error("Trash item persistence is unavailable"), { code: "persistence_unavailable" });
    return persisted;
  };
  const recordPersistenceFailure = (req, id, error) => {
    auditLog("trash.delete.persistence_failed", getAuditActor(req), { type: "trash", id }, "persistence", "failure", {
      category: error?.code === "persistence_unavailable" ? "reload_failed" : "persistence_error",
    });
  };
  const persistenceFailure = (req, id, error, res) => {
    recordPersistenceFailure(req, id, error);
    return res.status(500).json({ error: "Erro de persistencia da lixeira" });
  };

  app.get("/trash", authenticate, requirePermission("listFiles"), (req, res) => {
    if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
    const items = listVisibleItems()
      .filter((item) => canSeeItem(req, item))
      .map(serializeTrashItemForUser);
    res.json({ items, canManageTrash: canManageTrash(req) });
  });

  app.get("/trash/summary", authenticate, requirePermission("listFiles"), (req, res) => {
    if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
    const items = listVisibleItems().filter((item) => canSeeItem(req, item));
    res.json({
      count: items.length,
      sizeBytes: items.reduce((sum, item) => sum + (Number(item.sizeBytes) || 0), 0),
      canManageTrash: canManageTrash(req),
    });
  });

  app.post("/trash/:id/restore", authenticate, requirePermission("listFiles"), (req, res) => {
    if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
    const id = String(req.params.id || "");
    if (!/^[a-f0-9-]{36}$/i.test(id)) return res.status(400).json({ error: "Item de lixeira invalido" });
    const item = trashRepository.getTrashItem(id);
    if (item?.status === "remote_delete_pending" && canSeeItem(req, item)) return res.status(409).json({ error: "Exclusao remota pendente", remoteDeletion: remoteStatus(item) });
    if (!item || item.status !== "trashed") return res.status(404).json({ error: "Item nao encontrado na lixeira" });
    if (!canRestoreTrashItem(req, item)) return res.status(403).json({ error: "Permissao negada para restaurar" });

    // Returns the reloaded item only while the session may still restore it.
    // Otherwise the refusal has been sent. Repeat after every await.
    const authorizeRestore = () => {
      if (!refreshAuthenticatedUser(req, res)) return null;
      const refuse = (status, body) => { res.status(status).json(body); return null; };
      if (!req.user?.permissions?.listFiles) return refuse(403, { error: "Permissao negada: listFiles" });
      let currentItem;
      try {
        currentItem = trashRepository.getTrashItem(id);
      } catch (error) {
        auditLog("trash.restore.failed", getAuditActor(req), { type: "trash", id }, "restore", "failure", { error: error.message });
        return refuse(500, { error: "Erro ao restaurar item" });
      }
      if (currentItem?.status === "remote_delete_pending" && canSeeItem(req, currentItem)) return refuse(409, { error: "Exclusao remota pendente", remoteDeletion: remoteStatus(currentItem) });
      if (!currentItem || currentItem.status !== "trashed" || currentItem.itemType !== item.itemType || currentItem.originalFolderId !== item.originalFolderId || currentItem.originalFileName !== item.originalFileName || currentItem.trashPath !== item.trashPath) return refuse(404, { error: "Item nao encontrado na lixeira" });
      if (!canRestoreTrashItem(req, currentItem)) return refuse(403, { error: "Permissao negada para restaurar" });
      if (currentItem.metadata?.permanentDeletion?.state === "pending") return refuse(409, { error: "Exclusao permanente pendente" });
      return currentItem;
    };

    const restoreTrashItem = async () => {
    let currentItem = authorizeRestore();
    if (!currentItem) return;

    try {
      let restored;
      let cloudCopy;
      if (currentItem.itemType === "file") {
        const folder = getFolderById(currentItem.originalFolderId) || getFolderById(rootFolderId);
        const paths = ensureFolderDirectories(folder.id);
        let destination = { ...folder, ...paths };
        let remoteNames = null;
        if (isCloudStorageEnabled()) {
          await trashService.hydrateTrashedVersions(currentItem, getTrashLoaders(), {
            list: (folderId) => listCloudFiles(folderId, "uploads"),
            download: (folderId, name, target) => downloadFileFromCloud(folderId, name, target, "uploads"),
          });
          remoteNames = new Set((await listCloudFiles(destination.id, "uploads")).map((file) => file.name));
          // The provider calls yield: session, item and folder may have changed.
          currentItem = authorizeRestore();
          if (!currentItem) return;
          const currentFolder = getFolderById(currentItem.originalFolderId) || getFolderById(rootFolderId);
          if (currentFolder?.id !== destination.id) return res.status(409).json({ error: "A pasta de destino mudou. Tente novamente." });
          destination = { ...currentFolder, ...paths };
        }
        restored = trashService.restoreFile({
          item: currentItem,
          folder: destination,
          restoredBy: req.user.username,
          loaders: getTrashLoaders(),
          remoteNames,
          publish: isCloudStorageEnabled() ? (folderId, names) => {
            const publication = prepareCloudUploadMutations(folderId, names);
            cloudCopy = "pending";
            return publication;
          } : null,
        });
        if (cloudCopy) processCloudUploadMutationsLater();
        auditLog("trash.file.restored", getAuditActor(req), { type: "trash", id }, "restored", "success", {
          originalFolderId: currentItem.originalFolderId,
          fileName: currentItem.originalFileName,
        });
      } else {
        restored = trashService.restoreFolder({
          item: currentItem,
          restoredBy: req.user.username,
          loaders: getTrashLoaders(),
        });
        auditLog("trash.folder.restored", getAuditActor(req), { type: "trash", id }, "restored", "success", {
          originalFolderId: currentItem.originalFolderId,
          folderName: currentItem.originalFolderName,
        });
      }
      addActionHistory(currentItem.itemType === "file" ? "trash_file_restored" : "trash_folder_restored", currentItem.originalFileName || currentItem.originalFolderName, req.user.username, { trashId: id });
      broadcastDataChanged("trash", { id, action: "restored" });
      res.json({ message: "Item restaurado", item: serializeTrashItemForUser(restored), ...(cloudCopy ? { cloudCopy } : {}) });
    } catch (error) {
      auditLog("trash.restore.failed", getAuditActor(req), { type: "trash", id }, "restore", "failure", {
        itemType: item.itemType,
        error: error.message,
      });
      if (error.code === "TRASH_VERSION_UNAVAILABLE") {
        return res.status(409).json({ error: "Restauracao recusada: uma versao deste arquivo nao esta disponivel. O item continua na lixeira." });
      }
      res.status(500).json({ error: "Erro ao restaurar item" });
    }
    };
    if (item.itemType === "file") return runCloudFileLifecycleMutation(item.originalFolderId, item.originalFileName, restoreTrashItem, res);
    if (item.itemType === "folder") return runCloudFolderLifecycleMutation(item.originalFolderId, restoreTrashItem, res);
    return restoreTrashItem();
  });

  app.delete("/trash/:id", authenticate, requireTrashManageAccess, async (req, res) => {
    if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
    if (isZk10LegacyBackupStrict()) return res.status(503).set("Cache-Control", "no-store")
      .json({ code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE", error: "ZK10 external account-wide trash authority unavailable" });
    const id = String(req.params.id || "");
    if (!/^[a-f0-9-]{36}$/i.test(id)) return res.status(400).json({ error: "Item de lixeira invalido" });
    const item = trashRepository.getTrashItem(id);
    if (!item || item.status !== "trashed" || !canSeeItem(req, item)) return res.status(404).json({ error: "Item nao encontrado na lixeira" });

    const permanentlyDeleteItem = async () => {
    if (!revalidateTrashManageAccess(req, res)) return;
    let currentItem;
    try {
      currentItem = trashRepository.getTrashItem(id);
    } catch (error) {
      return persistenceFailure(req, id, error, res);
    }
    if (!currentItem || currentItem.status !== "trashed" || currentItem.itemType !== item.itemType || currentItem.originalFolderId !== item.originalFolderId || currentItem.originalFileName !== item.originalFileName || currentItem.trashPath !== item.trashPath) {
      return res.status(404).json({ error: "Item nao encontrado na lixeira" });
    }
    try {
      const remoteRequired = isCloudStorageEnabled();
      let operationError = null;
      try {
        let deleted = remoteRequired
          ? trashService.queueRemoteDeletion({ item: currentItem, deletedBy: req.user.username, loaders: getTrashLoaders(), provider: getCloudStorageStatus?.().provider })
          : trashService.permanentlyDelete({ item: currentItem, deletedBy: req.user.username, loaders: getTrashLoaders() });
        if (remoteRequired) await (processCloudTrashDeletion ? processCloudTrashDeletion(deleted) : trashService.processRemoteDeletion({ item: deleted, provider: deleteCloudTrashItem }));
      } catch (error) {
        operationError = error;
      }
      let deleted;
      try {
        deleted = loadPersistedItem(id);
      } catch (error) {
        return persistenceFailure(req, id, error, res);
      }
      const persistedRemoteState = deleted.metadata?.remoteDeletion?.state;
      if (operationError && (!remoteRequired || !["pending", "retry_wait", "completed", "cancelled", "terminal_failure"].includes(persistedRemoteState))) {
        if (!remoteRequired && deleted.status === "trashed") {
          auditLog("trash.delete.failed", getAuditActor(req), { type: "trash", id }, "permanently_delete", "failure", {
            category: operationError.code || "operational_failure",
          });
          return res.status(500).json({ error: "Erro ao excluir permanentemente" });
        }
        return persistenceFailure(req, id, operationError, res);
      }
      const remoteDeletion = remoteRequired ? remoteStatus(deleted) : "not_required";
      if (remoteRequired && persistedRemoteState === "pending") {
        auditLog("trash.remote_delete.queued", getAuditActor(req), { type: "trash", id }, "remote_delete", "success", {});
      } else if (remoteDeletion === "completed") {
        auditLog("trash.remote_delete.completed", getAuditActor(req), { type: "trash", id }, "remote_delete", "success", {});
      } else if (remoteDeletion === "cancelled") {
        auditLog("trash.remote_delete.cancelled", getAuditActor(req), { type: "trash", id }, "remote_delete", "success", { reason: deleted.metadata.remoteDeletion.cancellationReason });
      } else if (remoteDeletion === "terminal_failure") {
        auditLog("trash.remote_delete.failed", getAuditActor(req), { type: "trash", id }, "remote_delete", "failure", { category: deleted.metadata.remoteDeletion.failureCategory });
      }
      if (["completed", "cancelled", "not_required"].includes(remoteDeletion)) {
        auditLog(
          currentItem.itemType === "file" ? "trash.file.permanently_deleted" : "trash.folder.permanently_deleted",
          getAuditActor(req),
          { type: "trash", id },
          "permanently_deleted",
          "success",
          { itemType: currentItem.itemType, originalFolderId: currentItem.originalFolderId, name: currentItem.originalFileName }
        );
      }
      broadcastDataChanged("trash", { id, action: ["completed", "cancelled", "not_required"].includes(remoteDeletion) ? "permanently_deleted" : "remote_delete_pending" });
      res.json({ message: ["completed", "cancelled", "not_required"].includes(remoteDeletion) ? "Item excluido permanentemente" : remoteDeletion === "terminal_failure" ? "Falha terminal na exclusao remota" : "Exclusao remota pendente", remoteDeletion, item: serializeTrashItemForUser(deleted) });
    } catch (error) {
      auditLog("trash.delete.failed", getAuditActor(req), { type: "trash", id }, "permanently_delete", "failure", {
        error: error.message,
      });
      res.status(500).json({ error: "Erro ao excluir permanentemente" });
    }
    };
    if (item.itemType === "file") return runCloudFileLifecycleMutation(item.originalFolderId, item.originalFileName, permanentlyDeleteItem, res);
    if (item.itemType === "folder") return runCloudFolderLifecycleMutation(item.originalFolderId, permanentlyDeleteItem, res);
    return permanentlyDeleteItem();
  });

  app.delete("/trash", authenticate, requireTrashManageAccess, async (req, res) => {
    if (!isTrashEnabled()) return res.status(503).json({ error: "Lixeira desativada" });
    if (isZk10LegacyBackupStrict()) return res.status(503).set("Cache-Control", "no-store")
      .json({ code: "ZK10_EXTERNAL_AUTHORITY_UNAVAILABLE", error: "ZK10 external account-wide trash authority unavailable" });
    if (req.body?.confirmation !== "DELETE") {
      return res.status(400).json({ error: "Confirmacao invalida. Digite DELETE." });
    }
    const items = listVisibleItems().filter((item) => canSeeItem(req, item));
    let deletedCount = 0;
    let pendingCount = 0;
    let terminalCount = 0;
    let persistenceFailed = false;
    for (const item of items) {
      const deleteTrashItem = async () => {
      if (!revalidateTrashManageAccess(req, res)) return;
      let currentItem;
      try {
        currentItem = trashRepository.getTrashItem(item.id);
      } catch (error) {
        persistenceFailed = true;
        recordPersistenceFailure(req, item.id, error);
        return;
      }
      if (!currentItem || !["trashed", "remote_delete_pending"].includes(currentItem.status)) return;
      if (currentItem.itemType !== item.itemType || currentItem.originalFolderId !== item.originalFolderId || currentItem.originalFileName !== item.originalFileName || currentItem.trashPath !== item.trashPath) return;
      if (!canSeeItem(req, currentItem)) return;
      try {
        let operationError = null;
        if (!isCloudStorageEnabled()) {
          try { trashService.permanentlyDelete({ item: currentItem, deletedBy: req.user.username, loaders: getTrashLoaders() }); } catch (error) { operationError = error; }
        } else {
          try {
            const queued = trashService.queueRemoteDeletion({ item: currentItem, deletedBy: req.user.username, loaders: getTrashLoaders(), provider: getCloudStorageStatus?.().provider });
            await (processCloudTrashDeletion ? processCloudTrashDeletion(queued) : trashService.processRemoteDeletion({ item: queued, provider: deleteCloudTrashItem }));
          } catch (error) { operationError = error; }
        }
        let persisted;
        try { persisted = loadPersistedItem(item.id); } catch (error) {
          persistenceFailed = true;
          recordPersistenceFailure(req, item.id, error);
          return;
        }
        const state = isCloudStorageEnabled() ? remoteStatus(persisted) : "not_required";
        if (operationError && isCloudStorageEnabled() && !["pending", "retry_wait", "completed", "terminal_failure"].includes(state)) {
          persistenceFailed = true;
          recordPersistenceFailure(req, item.id, operationError);
          return;
        }
        if (operationError && !isCloudStorageEnabled()) return;
        if (state === "completed" || state === "cancelled" || state === "not_required") deletedCount += 1;
        else if (state === "terminal_failure") terminalCount += 1;
        else pendingCount += 1;
      } catch (error) {
        auditLog("trash.delete.failed", getAuditActor(req), { type: "trash", id: item.id }, "empty_trash", "failure", {
          category: error.code || "operational_failure",
        });
      }
      };
      if (item.itemType === "file") await runCloudFileLifecycleMutation(item.originalFolderId, item.originalFileName, deleteTrashItem, res);
      else if (item.itemType === "folder") await runCloudFolderLifecycleMutation(item.originalFolderId, deleteTrashItem, res);
      else await deleteTrashItem();
      if (res.headersSent) return;
    }
    const persistedItems = listVisibleItems();
    terminalCount = persistedItems.filter((entry) => remoteStatus(entry) === "terminal_failure").length;
    if (persistenceFailed) return res.status(500).json({ error: "Erro de persistencia da lixeira" });
    auditLog("trash.emptied", getAuditActor(req), { type: "trash", id: "all" }, "emptied", "success", { deletedCount });
    broadcastDataChanged("trash", { action: "emptied" });
    res.json({ message: "Lixeira esvaziada", deletedCount, pendingCount, terminalCount });
  });
}

module.exports = registerTrashRoutes;
