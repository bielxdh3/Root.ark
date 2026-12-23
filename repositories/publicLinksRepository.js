const crypto = require("node:crypto");
const { getDb } = require("../db");
const { ensureFolderId, ensureRootFolder, jsonStringify, nowIso, parseRowObject, safeJsonParse, basename } = require("./repositoryUtils");
const { CAPABILITY_STORAGE_KEY_PATTERN, isStoredCapabilityToken, publicLinkStorageKey } = require("../db/capabilityTokenStorage");

function isPublicLinkViewerId(viewerId) {
  return typeof viewerId === "string" && /^[a-f0-9]{32}$/.test(viewerId);
}

const SHARE_OPERATIONS = ["view", "preview", "download"];
const CAPABILITY_ALIAS_PATTERN = /^[a-f0-9]{32}$/;
const CAPABILITY_SESSION_HASH_PATTERN = /^[a-f0-9]{64}$/;

// The server is deliberately single-instance (authentication and lifecycle
// coordination are process-local). Keep an in-memory alias -> token index so
// an unauthenticated capability probe never scans every public_links row.
// The database row remains authoritative and is re-read by its primary key
// for every hit; this map is only a lookup accelerator.
let capabilitySessionIndexDb = null;
let capabilitySessionIndex = null;
let capabilityAliasesByToken = null;

// Only a link with no permissions field at all (pre-migration legacy) maps to NULL, which reads back as all operations.
// Every other non-array value is stored as an empty list and fails closed.
function permissionsToColumn(permissions) {
  if (permissions === undefined) return null;
  if (!Array.isArray(permissions)) return "[]";
  return JSON.stringify(SHARE_OPERATIONS.filter((operation) => permissions.includes(operation)));
}

// NULL column = legacy link (no permissions field, all operations). Malformed stored values and NULL rows that carry
// permissions metadata fail closed to no operations.
function rowPermissions(row, metadata) {
  if (row.permissions_json === null || row.permissions_json === undefined) {
    return Object.prototype.hasOwnProperty.call(metadata, "permissions") ? [] : undefined;
  }
  const parsed = safeJsonParse(row.permissions_json, null);
  return Array.isArray(parsed) ? parsed : [];
}

function linkAllowsOperation(link, operation) {
  if (link.permissions === undefined) return SHARE_OPERATIONS.includes(operation);
  return Array.isArray(link.permissions) && link.permissions.includes(operation);
}

function publicLinkManagementId(token, link = null) {
  if (/^[a-f0-9]{48}$/i.test(token || "")) {
    return crypto.createHash("sha256").update(token, "utf8").digest("hex");
  }
  if (/^L[a-f0-9]{64}$/.test(token || "")) {
    return /^[a-f0-9]{64}$/.test(link?.managementId || "") ? link.managementId : token.slice(1);
  }
  return /^[a-f0-9]{64}$/.test(token || "") ? token : null;
}

function publicLinkRepositoryStorageKey(token) {
  return /^[a-f0-9]{64}$/.test(token || "") ? token : publicLinkStorageKey(token);
}

function publicLinkRevocationIdentity(token, link = null) {
  return publicLinkManagementId(token, link) || publicLinkRepositoryStorageKey(token);
}

function rowToLink(row, { strict = false } = {}) {
  // Legacy rows name their owner only in metadata; strict readers cannot lose it.
  const metadata = parseRowObject(row.metadata_json, { strict: strict && !row.created_by });
  const permissions = rowPermissions(row, metadata);
  return {
    ...metadata,
    fileName: row.file_name,
    folderId: row.folder_id || "root",
    createdBy: row.created_by || metadata.createdBy || null,
    createdAt: row.created_at,
    expiresAt: row.expires_at,
    maxViews: Number(row.max_views) || 0,
    views: Number(row.views) || 0,
    passwordHash: row.password_hash || metadata.passwordHash || null,
    ...(permissions === undefined ? {} : { permissions }),
  };
}

function loadPublicLinks({ strict = false } = {}) {
  const rows = getDb().prepare(`
    SELECT token, folder_id, file_name, created_by, created_at, expires_at, max_views, views, password_hash, metadata_json, permissions_json
    FROM public_links
    WHERE revoked_at IS NULL
  `).all();
  const revokedJsonKeys = getRevokedPublicLinkJsonKeys();
  return Object.fromEntries(rows.flatMap((row) => {
    const link = rowToLink(row, { strict });
    const revocationIdentity = publicLinkRevocationIdentity(row.token, link);
    return revocationIdentity && revokedJsonKeys.has(revocationIdentity) ? [] : [[row.token, link]];
  }));
}

function addCapabilityLinkToIndex(token, link) {
  if (!CAPABILITY_STORAGE_KEY_PATTERN.test(token || "") || link?.shareKind !== "capability-v1"
    || link?.resourceBinding?.version !== 2) return;
  const linkExpiresAt = new Date(link.expiresAt).getTime();
  const now = Date.now();
  if (!Number.isFinite(linkExpiresAt) || linkExpiresAt <= now) return;
  const sessions = link.capabilitySessions;
  if (!sessions || typeof sessions !== "object" || Array.isArray(sessions)) return;

  const aliases = new Set();
  for (const [alias, session] of Object.entries(sessions)) {
    const sessionExpiresAt = new Date(session?.expiresAt).getTime();
    if (!CAPABILITY_ALIAS_PATTERN.test(alias)
      || !CAPABILITY_SESSION_HASH_PATTERN.test(session?.hash || "")
      || !Number.isFinite(sessionExpiresAt) || sessionExpiresAt <= now
      || sessionExpiresAt > linkExpiresAt) continue;
    let tokens = capabilitySessionIndex.get(alias);
    if (!tokens) {
      tokens = new Set();
      capabilitySessionIndex.set(alias, tokens);
    }
    tokens.add(token);
    aliases.add(alias);
  }
  if (aliases.size) capabilityAliasesByToken.set(token, aliases);
}

function removeCapabilityLinkFromIndex(token) {
  if (!capabilitySessionIndex || !capabilityAliasesByToken) return;
  for (const alias of capabilityAliasesByToken.get(token) || []) {
    const tokens = capabilitySessionIndex.get(alias);
    if (!tokens) continue;
    tokens.delete(token);
    if (tokens.size === 0) capabilitySessionIndex.delete(alias);
  }
  capabilityAliasesByToken.delete(token);
}

function invalidateCapabilitySessionIndex() {
  capabilitySessionIndexDb = null;
  capabilitySessionIndex = null;
  capabilityAliasesByToken = null;
}

function ensureCapabilitySessionIndex() {
  const db = getDb();
  if (capabilitySessionIndex && capabilitySessionIndexDb === db) return;
  capabilitySessionIndex = new Map();
  capabilityAliasesByToken = new Map();
  for (const [token, link] of Object.entries(loadPublicLinks())) {
    addCapabilityLinkToIndex(token, link);
  }
  capabilitySessionIndexDb = db;
}

function initializeCapabilitySessionIndex() {
  ensureCapabilitySessionIndex();
  return capabilitySessionIndex.size;
}

function getPublicLinkByToken(token) {
  const storageToken = publicLinkRepositoryStorageKey(token);
  if (!storageToken) return null;
  const managementId = publicLinkManagementId(token);
  const row = getDb().prepare(`
    SELECT token, folder_id, file_name, created_by, created_at, expires_at,
      max_views, views, password_hash, metadata_json, permissions_json
    FROM public_links AS active
    WHERE active.token IN (?, ?) AND active.revoked_at IS NULL
      AND NOT EXISTS (
        SELECT 1 FROM public_links AS tombstone
        WHERE tombstone.token IN (?, ?) AND tombstone.revoked_at IS NOT NULL
      )
    ORDER BY CASE WHEN active.token = ? THEN 0 ELSE 1 END
    LIMIT 1
  `).get(storageToken, managementId, storageToken, managementId, storageToken);
  return row ? rowToLink(row) : null;
}

function refreshCapabilityLinkInIndex(token) {
  if (!capabilitySessionIndex) return;
  removeCapabilityLinkFromIndex(token);
  const link = getPublicLinkByToken(token);
  if (link) addCapabilityLinkToIndex(token, link);
}

function findCapabilitySessionByAlias(alias) {
  if (!CAPABILITY_ALIAS_PATTERN.test(alias || "")) return null;
  ensureCapabilitySessionIndex();
  const tokens = capabilitySessionIndex.get(alias);
  if (!tokens?.size) return null;
  let resolved = null;
  // Legacy snapshots can contain duplicate aliases. Revalidate each indexed
  // candidate and prune revoked/expired rows before deciding whether the
  // remaining live mapping is unique. Multiple live matches still fail closed.
  for (const token of [...tokens]) {
    const link = getPublicLinkByToken(token);
    const session = link?.capabilitySessions?.[alias];
    const now = Date.now();
    const linkExpiry = new Date(link?.expiresAt).getTime();
    const sessionExpiry = new Date(session?.expiresAt).getTime();
    if (!link || link.shareKind !== "capability-v1" || link.resourceBinding?.version !== 2
      || !session || !CAPABILITY_SESSION_HASH_PATTERN.test(session.hash || "")
      || !Number.isFinite(linkExpiry) || linkExpiry <= now
      || !Number.isFinite(sessionExpiry) || sessionExpiry <= now || sessionExpiry > linkExpiry) {
      refreshCapabilityLinkInIndex(token);
      continue;
    }
    if (resolved) return null;
    resolved = { token, link, session };
  }
  return resolved;
}

function getRecordedPublicLinkTokens(tokens = []) {
  const db = getDb();
  const recorded = new Set();
  const inputTokens = [...new Set((tokens || []).filter((input) => publicLinkRepositoryStorageKey(input)))];
  const inputByStorageToken = new Map();
  for (const token of inputTokens) {
    const storageTokens = new Set([publicLinkRepositoryStorageKey(token), publicLinkManagementId(token)].filter(Boolean));
    for (const storageToken of storageTokens) {
      const inputs = inputByStorageToken.get(storageToken) || [];
      inputs.push(token);
      inputByStorageToken.set(storageToken, inputs);
    }
  }
  const storageTokens = [...inputByStorageToken.keys()];
  for (let index = 0; index < storageTokens.length; index += 500) {
    const batch = storageTokens.slice(index, index + 500);
    const placeholders = batch.map(() => "?").join(", ");
    const rows = db.prepare(`SELECT token FROM public_links WHERE token IN (${placeholders})`).all(...batch);
    for (const row of rows) {
      for (const inputToken of inputByStorageToken.get(row.token) || []) recorded.add(inputToken);
    }
  }
  const revokedJsonKeys = getRevokedPublicLinkJsonKeys();
  for (const token of inputTokens) {
    const managementId = publicLinkManagementId(token);
    if (managementId && revokedJsonKeys.has(managementId)) recorded.add(token);
  }
  return recorded;
}

function getRevokedPublicLinkJsonKeys() {
  const rows = getDb().prepare("SELECT token, metadata_json FROM public_links WHERE revoked_at IS NOT NULL").all();
  return new Set(rows.flatMap(({ token, metadata_json }) => {
    if (/^[a-f0-9]{48}$/i.test(token || "")) {
      return [crypto.createHash("sha256").update(token, "utf8").digest("hex")];
    }
    if (/^L[a-f0-9]{64}$/.test(token || "")) {
      const metadata = safeJsonParse(metadata_json, {});
      return [token, metadata.managementId].filter((value) => /^L[a-f0-9]{64}$/.test(value || "") || /^[a-f0-9]{64}$/.test(value || ""));
    }
    return /^[a-f0-9]{64}$/.test(token || "") || /^C[a-f0-9]{64}$/.test(token || "")
      ? [token] : [];
  }));
}

function savePublicLinks(entries = {}, options = {}) {
  const db = getDb();
  const now = nowIso();
  // A stale legacy snapshot is never evidence of capability revocation. An
  // explicit trash lifecycle supplies the affected resource separately; the
  // SQLite transaction revokes ALL matching C-tokens, including grants added
  // after the caller loaded its snapshot.
  const revocation = options.capabilityRevocation;
  if (revocation !== undefined && (!revocation || typeof revocation !== "object"
    || !/^[A-Za-z0-9._:-]{1,160}$/.test(revocation.folderId || "")
    || (revocation.fileName !== undefined
      && (!basename(revocation.fileName) || basename(revocation.fileName) !== revocation.fileName))
    || (revocation.aliases !== undefined
      && (revocation.fileName === undefined || !Array.isArray(revocation.aliases)
        || revocation.aliases.some((name) => !basename(name) || basename(name) !== name))))) {
    throw new Error("Invalid explicit capability trash revocation scope");
  }
  db.transaction(() => {
    ensureRootFolder(db);
    const existingRows = db.prepare(`
      SELECT token, folder_id, file_name, created_by, created_at, expires_at,
        max_views, views, password_hash, metadata_json, permissions_json
      FROM public_links
      WHERE revoked_at IS NULL
    `).all();
    const existingByToken = new Map(existingRows.map((row) => [row.token, row]));
    const existingByManagementId = new Map(existingRows.flatMap((row) => {
      const managementId = publicLinkManagementId(row.token, rowToLink(row));
      return managementId ? [[managementId, row]] : [];
    }));
    const revokedJsonKeys = getRevokedPublicLinkJsonKeys();
    const activeTokens = new Set();
    const insert = db.prepare(`
      INSERT INTO public_links (token, folder_id, file_name, created_by, created_at, expires_at, max_views, views, password_hash, metadata_json, permissions_json, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
      ON CONFLICT(token) DO UPDATE SET
        folder_id = excluded.folder_id,
        file_name = excluded.file_name,
        created_by = excluded.created_by,
        expires_at = excluded.expires_at,
        max_views = excluded.max_views,
        views = excluded.views,
        password_hash = excluded.password_hash,
        metadata_json = excluded.metadata_json,
        permissions_json = excluded.permissions_json,
        revoked_at = NULL
      WHERE public_links.revoked_at IS NULL
    `);
    for (const [token, inputLink] of Object.entries(entries || {})) {
      const managementId = publicLinkManagementId(token, inputLink);
      const link = managementId && !inputLink?.managementId
        ? { ...inputLink, managementId } : inputLink;
      const fileName = basename(link?.fileName);
      let storageToken = publicLinkRepositoryStorageKey(token);
      if (!storageToken || !fileName) continue;
      const existingById = managementId && existingByManagementId.get(managementId);
      if (existingById) storageToken = existingById.token;
      const revocationIdentity = publicLinkRevocationIdentity(token, link);
      if (revocationIdentity && revokedJsonKeys.has(revocationIdentity)) continue;
      ensureFolderId(db, link.folderId || "root");
      const existing = existingByToken.get(storageToken);
      const existingLink = existing ? rowToLink(existing) : null;
      // The stored capability policy is immutable under legacy whole-map
      // reconciliation. A stale or malformed JSON snapshot cannot replace
      // the binding or silently downgrade an active C-prefixed grant.
      if (isStoredCapabilityToken(storageToken) && existing
        && (link.shareKind !== "capability-v1"
          || JSON.stringify(existingLink.resourceBinding) !== JSON.stringify(link.resourceBinding)
          || existingLink.fileName !== fileName
          || existingLink.folderId !== (link.folderId || "root"))) {
        activeTokens.add(storageToken);
        continue;
      }
      const views = Math.max(Number(link.views) || 0, Number(existing?.views) || 0);
      const downloads = Math.max(Number(link.downloads) || 0, Number(existingLink?.downloads) || 0);
      const activeViewers = {};
      for (const viewers of [existingLink?.activeViewers, link.activeViewers]) {
        if (!viewers || typeof viewers !== "object") continue;
        for (const [viewerId, viewer] of Object.entries(viewers)) {
          if (!isPublicLinkViewerId(viewerId)) continue;
          const viewerExpiresAt = new Date(viewer?.expiresAt).getTime();
          if (Number.isFinite(viewerExpiresAt) && viewerExpiresAt > Date.now()) {
            const previous = activeViewers[viewerId];
            activeViewers[viewerId] = {
              ...previous,
              ...viewer,
              ...(previous?.downloadCounted === true || viewer?.downloadCounted === true ? { downloadCounted: true } : {}),
            };
          }
        }
      }
      const mergedLink = {
        ...link,
        views,
        downloads,
        activeViewers,
        ...(existingLink?.lastViewedAt && (!link.lastViewedAt || existingLink.lastViewedAt > link.lastViewedAt)
          ? { lastViewedAt: existingLink.lastViewedAt }
          : {}),
        ...(existingLink?.lastDownloadedAt && (!link.lastDownloadedAt || existingLink.lastDownloadedAt > link.lastDownloadedAt)
          ? { lastDownloadedAt: existingLink.lastDownloadedAt }
          : {}),
        // Capability aliases are managed by addCapabilitySession under a
        // dedicated IMMEDIATE transaction. Always preserve the newest DB
        // session set rather than replacing it with a stale legacy snapshot.
        ...(link.shareKind === "capability-v1"
          ? { capabilitySessions: existingLink?.shareKind === "capability-v1"
            ? (existingLink.capabilitySessions || {}) : {} }
          : {}),
      };
      activeTokens.add(storageToken);
      insert.run(
        storageToken,
        link.folderId || "root",
        fileName,
        link.createdBy || null,
        link.createdAt || now,
        link.expiresAt || now,
        Number(link.maxViews) || 0,
        views,
        link.passwordHash || link.password_hash || null,
        jsonStringify(mergedLink),
        permissionsToColumn(Object.prototype.hasOwnProperty.call(link, "permissions") ? link.permissions : existingLink?.permissions)
      );
    }

    const revoke = db.prepare("UPDATE public_links SET revoked_at = ? WHERE token = ? AND revoked_at IS NULL");
    for (const row of existingRows) {
      if (activeTokens.has(row.token)) continue;
      // Only the explicit single-token revokeCapability operation can revoke
      // an UNEXPIRED C-prefixed capability. Absence from a legacy snapshot
      // may mean another process created it after our read. Expired rows can
      // still be tombstoned by routine cleanup to bound metadata retention.
      if (isStoredCapabilityToken(row.token)
        && new Date(row.expires_at).getTime() > Date.now()) continue;
      revoke.run(now, row.token);
    }

    if (revocation) {
      if (revocation.fileName !== undefined) {
        // Aliases are explicit directory-entry identities verified against the
        // live file BEFORE trash rename, never guessed using Unicode casefold.
        const revokeNamed = db.prepare(`UPDATE public_links SET revoked_at = ?
          WHERE revoked_at IS NULL AND folder_id = ?
            AND token GLOB 'C*' AND LENGTH(token) IN (48, 65) AND file_name = ?`);
        for (const fileName of new Set([revocation.fileName, ...(revocation.aliases || [])])) {
          revokeNamed.run(now, revocation.folderId, fileName);
        }
      } else {
        db.prepare(`UPDATE public_links SET revoked_at = ?
          WHERE revoked_at IS NULL AND folder_id = ?
            AND token GLOB 'C*' AND LENGTH(token) IN (48, 65)`).run(now, revocation.folderId);
      }
    }

    const insertRevoked = db.prepare(`
      INSERT OR IGNORE INTO public_links (token, folder_id, file_name, created_by, created_at, expires_at, max_views, views, password_hash, metadata_json, permissions_json, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const [token, link] of Object.entries(options.removedEntries || {})) {
      const fileName = basename(link?.fileName);
      let storageToken = publicLinkRepositoryStorageKey(token);
      const managementId = publicLinkManagementId(token);
      const existingById = managementId && existingByManagementId.get(managementId);
      if (existingById) storageToken = existingById.token;
      if (!storageToken || activeTokens.has(storageToken) || !fileName) continue;
      ensureFolderId(db, link.folderId || "root");
      insertRevoked.run(
        storageToken,
        link.folderId || "root",
        fileName,
        link.createdBy || null,
        link.createdAt || now,
        link.expiresAt || now,
        Number(link.maxViews) || 0,
        Number(link.views) || 0,
        link.passwordHash || link.password_hash || null,
        jsonStringify(link),
        permissionsToColumn(link.permissions),
        now
      );
    }
  }).immediate();
  // Whole-map reconciliation may change or revoke capability metadata. Rebuild
  // once on the next lookup rather than trusting a stale process-local index.
  invalidateCapabilitySessionIndex();
}

function createCapability(token, link) {
  if (!/^C[a-f0-9]{47}$/.test(token || "") || link?.shareKind !== "capability-v1"
    || link?.resourceBinding?.version !== 2
    || !/^[a-f0-9]{64}$/.test(link.resourceBinding.identity || "")
    || !basename(link.fileName) || basename(link.fileName) !== link.fileName
    || !link.createdBy || new Date(link.expiresAt).getTime() <= Date.now()) {
    return { status: "invalid" };
  }
  const storageToken = publicLinkStorageKey(token);
  const db = getDb();
  return db.transaction(() => {
    ensureRootFolder(db);
    ensureFolderId(db, link.folderId || "root");
    const result = db.prepare(`INSERT OR IGNORE INTO public_links
      (token, folder_id, file_name, created_by, created_at, expires_at,
       max_views, views, password_hash, metadata_json, permissions_json, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`).run(
      storageToken, link.folderId || "root", link.fileName, link.createdBy,
      link.createdAt || nowIso(), link.expiresAt, Number(link.maxViews) || 0,
      0, link.passwordHash || null,
      jsonStringify({ ...link, capabilitySessions: {} }), permissionsToColumn(link.permissions));
    return { status: result.changes === 1 ? "ok" : "collision" };
  }).immediate();
}

function revokePublicLink(token, username, fallbackLink = null, fallbackTokenOrDigest = null) {
  const managementId = /^[a-f0-9]{64}$/.test(token || "") ? token : null;
  const legacyToken = /^[a-f0-9]{48}$/i.test(token || "") ? token : null;
  if (!managementId && !legacyToken) return { status: "missing" };
  const storageToken = legacyToken ? publicLinkStorageKey(legacyToken) : null;
  const db = getDb();
  return db.transaction(() => {
    if (managementId) {
      const matchingRows = db.prepare(`SELECT token, created_by, metadata_json, revoked_at
        FROM public_links
        WHERE token = ? OR token = ? OR json_extract(metadata_json, '$.managementId') = ?`)
        .all(managementId, `L${managementId}`, managementId);
      if (matchingRows.length) {
        const activeRows = matchingRows.filter((row) => !row.revoked_at);
        if (!activeRows.length) return { status: "missing" };
        for (const existing of activeRows) {
          const metadata = safeJsonParse(existing.metadata_json, {});
          if (metadata.shareKind === "capability-v1") return { status: "missing" };
          const owner = existing.created_by || metadata.createdBy;
          if (typeof owner !== "string" || !owner || owner !== username) return { status: "forbidden" };
        }
        const revoke = db.prepare(`UPDATE public_links SET revoked_at = ?
          WHERE token = ? AND revoked_at IS NULL`);
        const now = nowIso();
        let changed = 0;
        for (const row of activeRows) changed += revoke.run(now, row.token).changes;
        return { status: changed > 0 ? "ok" : "missing" };
      }
      if (!fallbackLink || fallbackLink.shareKind === "capability-v1") return { status: "missing" };
      if (typeof fallbackLink.createdBy !== "string" || fallbackLink.createdBy !== username) {
        return { status: "forbidden" };
      }
      const fileName = basename(fallbackLink.fileName);
      if (!fileName || !fallbackLink.expiresAt) return { status: "missing" };
      const fallbackStorageToken = publicLinkRepositoryStorageKey(fallbackTokenOrDigest) || managementId;
      const fallbackManagementId = publicLinkManagementId(fallbackTokenOrDigest, fallbackLink) || managementId;
      const tombstone = fallbackLink.managementId === fallbackManagementId
        ? fallbackLink : { ...fallbackLink, managementId: fallbackManagementId };
      ensureFolderId(db, fallbackLink.folderId || "root");
      const result = db.prepare(`INSERT OR IGNORE INTO public_links
        (token, folder_id, file_name, created_by, created_at, expires_at, max_views, views,
         password_hash, metadata_json, permissions_json, revoked_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
        .run(fallbackStorageToken, fallbackLink.folderId || "root", fileName, username,
          fallbackLink.createdAt || nowIso(), fallbackLink.expiresAt,
          Number(fallbackLink.maxViews) || 0, Number(fallbackLink.views) || 0,
          fallbackLink.passwordHash || fallbackLink.password_hash || null,
          jsonStringify(tombstone), permissionsToColumn(fallbackLink.permissions), nowIso());
      return { status: result.changes === 1 ? "ok" : "missing" };
    }

    const row = db.prepare(`SELECT token, folder_id, file_name, created_by, created_at,
      expires_at, max_views, views, password_hash, metadata_json, permissions_json, revoked_at
      FROM public_links WHERE token = ?`).get(storageToken);
    if (row) {
      if (row.revoked_at) return { status: "missing" };
      const metadata = safeJsonParse(row.metadata_json, {});
      if (metadata.shareKind === "capability-v1") return { status: "missing" };
      const owner = row.created_by || metadata.createdBy;
      if (typeof owner !== "string" || !owner || owner !== username) return { status: "forbidden" };
      const managementId = publicLinkManagementId(legacyToken, metadata);
      if (managementId && !metadata.managementId) metadata.managementId = managementId;
      const result = db.prepare(`UPDATE public_links SET revoked_at = ?, metadata_json = ?
        WHERE token = ? AND revoked_at IS NULL`).run(nowIso(), jsonStringify(metadata), storageToken);
      return { status: result.changes === 1 ? "ok" : "missing" };
    }

    if (!fallbackLink || fallbackLink.shareKind === "capability-v1") return { status: "missing" };
    if (typeof fallbackLink.createdBy !== "string" || fallbackLink.createdBy !== username) {
      return { status: "forbidden" };
    }
    const fileName = basename(fallbackLink.fileName);
    if (!fileName || !fallbackLink.expiresAt) return { status: "missing" };
    const fallbackManagementId = publicLinkManagementId(legacyToken, fallbackLink);
    const tombstone = fallbackManagementId && !fallbackLink.managementId
      ? { ...fallbackLink, managementId: fallbackManagementId } : fallbackLink;
    ensureFolderId(db, fallbackLink.folderId || "root");
    const result = db.prepare(`INSERT OR IGNORE INTO public_links
      (token, folder_id, file_name, created_by, created_at, expires_at, max_views, views,
       password_hash, metadata_json, permissions_json, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(storageToken, fallbackLink.folderId || "root", fileName, username,
        fallbackLink.createdAt || nowIso(), fallbackLink.expiresAt,
        Number(fallbackLink.maxViews) || 0, Number(fallbackLink.views) || 0,
        fallbackLink.passwordHash || fallbackLink.password_hash || null,
        jsonStringify(tombstone), permissionsToColumn(fallbackLink.permissions), nowIso());
    return { status: result.changes === 1 ? "ok" : "missing" };
  }).immediate();
}

function revokeCapability(token, username) {
  if (!/^C[a-f0-9]{47}$/.test(token || "")) return { status: "missing" };
  const storageToken = publicLinkStorageKey(token);
  const db = getDb();
  const result = db.transaction(() => {
    const row = db.prepare(`SELECT created_by, metadata_json FROM public_links
      WHERE token = ? AND revoked_at IS NULL`).get(storageToken);
    if (!row) return { status: "missing" };
    const metadata = safeJsonParse(row.metadata_json, {});
    if (metadata.shareKind !== "capability-v1") return { status: "missing" };
    // SQLite account identifiers are case-sensitive. Distinct case-colliding
    // principals must never revoke one another's capability tokens.
    const owner = row.created_by || metadata.createdBy;
    if (typeof owner !== "string" || !owner || owner !== username) {
      return { status: "forbidden" };
    }
    const outcome = db.prepare(`UPDATE public_links SET revoked_at = ?
      WHERE token = ? AND revoked_at IS NULL`).run(nowIso(), storageToken);
    return { status: outcome.changes === 1 ? "ok" : "missing" };
  }).immediate();
  if (result.status === "ok") removeCapabilityLinkFromIndex(storageToken);
  return result;
}

function revokeCapabilityByManagementId(managementId, username) {
  if (!/^[a-f0-9]{64}$/.test(managementId || "")) return { status: "missing" };
  const storageToken = `C${managementId}`;
  const db = getDb();
  const result = db.transaction(() => {
    const row = db.prepare(`SELECT created_by, metadata_json FROM public_links
      WHERE token = ? AND revoked_at IS NULL`).get(storageToken);
    if (!row) return { status: "missing" };
    const metadata = safeJsonParse(row.metadata_json, {});
    if (metadata.shareKind !== "capability-v1") return { status: "missing" };
    const owner = row.created_by || metadata.createdBy;
    if (typeof owner !== "string" || !owner || owner !== username) {
      return { status: "forbidden" };
    }
    const outcome = db.prepare(`UPDATE public_links SET revoked_at = ?
      WHERE token = ? AND revoked_at IS NULL`).run(nowIso(), storageToken);
    return { status: outcome.changes === 1 ? "ok" : "missing" };
  }).immediate();
  if (result.status === "ok") removeCapabilityLinkFromIndex(storageToken);
  return result;
}

function incrementPublicLinkViews(token, link) {
  const storageToken = publicLinkRepositoryStorageKey(token);
  if (!storageToken) return null;
  const managementId = publicLinkManagementId(token);
  const db = getDb();
  const update = () => {
    const row = db.prepare(`SELECT token, views FROM public_links AS active
      WHERE active.token IN (?, ?) AND active.revoked_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM public_links AS tombstone
          WHERE tombstone.token IN (?, ?) AND tombstone.revoked_at IS NOT NULL)
      ORDER BY CASE WHEN active.token = ? THEN 0 ELSE 1 END
      LIMIT 1`)
      .get(storageToken, managementId, storageToken, managementId, storageToken);
    if (!row) return null;

    const result = db.prepare(`
      UPDATE public_links
      SET views = views + 1,
          metadata_json = ?
      WHERE token = ? AND revoked_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM public_links AS tombstone
          WHERE tombstone.token IN (?, ?) AND tombstone.revoked_at IS NOT NULL)
    `).run(jsonStringify(link), row.token, storageToken, managementId);
    if (result.changes !== 1) return null;

    return (Number(row.views) || 0) + 1;
  };
  const updated = db.inTransaction ? update() : db.transaction(update)();

  return updated;
}

// Mutate precisely ONE capability under SQLite's cross-process writer lock.
// savePublicLinks() intentionally reconciles an entire legacy snapshot and
// would revoke unrelated shares or overwrite another exchange's sessions if
// used after awaiting a filesystem/provider read.
function addCapabilitySession(token, options = {}) {
  const { alias, hash, expiresAt, expectedResourceBinding, maxSessions = 8 } = options;
  if (!/^C[a-f0-9]{47}$/.test(token || "") || !/^[a-f0-9]{32}$/.test(alias || "")
    || !/^[a-f0-9]{64}$/.test(hash || "") || !Number.isSafeInteger(maxSessions)
    || maxSessions < 1 || maxSessions > 64) return { status: "invalid" };
  const storageToken = publicLinkStorageKey(token);

  const db = getDb();
  ensureCapabilitySessionIndex();
  const existingAliasTokens = capabilitySessionIndex.get(alias);
  if (existingAliasTokens && [...existingAliasTokens].some((existingToken) => existingToken !== storageToken)) {
    return { status: "collision" };
  }
  const result = db.transaction(() => {
    const row = db.prepare(`
      SELECT token, folder_id, file_name, created_by, created_at, expires_at,
        max_views, views, password_hash, metadata_json, permissions_json
      FROM public_links WHERE token = ? AND revoked_at IS NULL
    `).get(storageToken);
    if (!row) return { status: "missing" };
    const link = rowToLink(row);
    const expiry = new Date(row.expires_at).getTime();
    const sessionExpiry = new Date(expiresAt).getTime();
    const now = Date.now();
    if (link.shareKind !== "capability-v1" || link.resourceBinding?.version !== 2
      || JSON.stringify(link.resourceBinding) !== JSON.stringify(expectedResourceBinding)
      || (options.expectedFileName !== undefined && link.fileName !== options.expectedFileName)
      || (options.expectedFolderId !== undefined && link.folderId !== options.expectedFolderId)
      || !Number.isFinite(expiry) || expiry <= now
      || !Number.isFinite(sessionExpiry) || sessionExpiry <= now || sessionExpiry > expiry
      || sessionExpiry > now + 5 * 60_000) return { status: "changed" };

    const sessions = Object.entries(link.capabilitySessions || {})
      .filter(([id, item]) => /^[a-f0-9]{32}$/.test(id)
        && /^[a-f0-9]{64}$/.test(item?.hash || "")
        && Number.isFinite(new Date(item.expiresAt).getTime())
        && new Date(item.expiresAt).getTime() > now
        && new Date(item.expiresAt).getTime() <= expiry)
      .sort((a, b) => new Date(b[1].expiresAt).getTime() - new Date(a[1].expiresAt).getTime())
      .slice(0, maxSessions - 1);
    if (sessions.some(([id]) => id === alias)) return { status: "collision" };
    link.capabilitySessions = Object.fromEntries([...sessions, [alias, { hash, expiresAt }]]);
    const updated = db.prepare(`UPDATE public_links SET metadata_json = ?
      WHERE token = ? AND revoked_at IS NULL`).run(jsonStringify(link), storageToken);
    if (updated.changes !== 1) return { status: "missing" };
    return { status: "ok", expiresAt };
  }).immediate();
  if (result.status === "ok") refreshCapabilityLinkInIndex(storageToken);
  return result;
}

function consumePublicLinkQuota(token, options = {}) {
  const db = getDb();
  const kind = options.kind;
  if (kind !== "view" && kind !== "download" && kind !== "session") throw new TypeError("Invalid public link quota kind");
  const storageToken = publicLinkRepositoryStorageKey(token);
  if (!storageToken) return { status: "missing" };
  const managementId = publicLinkManagementId(token);

  return db.transaction(() => {
    const hasManagementTombstone = db.prepare(`
      SELECT 1 FROM public_links WHERE token IN (?, ?) AND revoked_at IS NOT NULL
    `);
    if (hasManagementTombstone.get(storageToken, managementId)) return { status: "missing" };
    const fallbackLinks = options.fallbackLinks && typeof options.fallbackLinks === "object" ? options.fallbackLinks : {};
    const insertFallback = db.prepare(`
      INSERT OR IGNORE INTO public_links (token, folder_id, file_name, created_by, created_at, expires_at, max_views, views, password_hash, metadata_json, permissions_json, revoked_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
    `);
    const hasRecordedFallback = db.prepare("SELECT 1 FROM public_links WHERE token IN (?, ?)");
    const now = nowIso();
    for (const [fallbackToken, fallbackLink] of Object.entries(fallbackLinks)) {
      const fileName = basename(fallbackLink?.fileName);
      const fallbackStorageToken = publicLinkRepositoryStorageKey(fallbackToken);
      if (!fallbackStorageToken || !fileName) continue;
      const fallbackManagementId = publicLinkManagementId(fallbackToken);
      if (hasManagementTombstone.get(fallbackStorageToken, fallbackManagementId)) continue;
      if (hasRecordedFallback.get(fallbackStorageToken, fallbackManagementId)) continue;
      ensureFolderId(db, fallbackLink.folderId || "root");
      insertFallback.run(
        fallbackStorageToken,
        fallbackLink.folderId || "root",
        fileName,
        fallbackLink.createdBy || null,
        fallbackLink.createdAt || now,
        fallbackLink.expiresAt || now,
        Number(fallbackLink.maxViews) || 0,
        Number(fallbackLink.views) || 0,
        fallbackLink.passwordHash || fallbackLink.password_hash || null,
        jsonStringify(fallbackLink),
        permissionsToColumn(fallbackLink.permissions)
      );
    }

    const row = db.prepare(`
      SELECT token, folder_id, file_name, created_by, created_at, expires_at,
        max_views, views, password_hash, metadata_json, permissions_json
      FROM public_links AS active
      WHERE active.token IN (?, ?) AND active.revoked_at IS NULL
        AND NOT EXISTS (
          SELECT 1 FROM public_links AS tombstone
          WHERE tombstone.token IN (?, ?) AND tombstone.revoked_at IS NOT NULL
        )
      ORDER BY CASE WHEN active.token = ? THEN 0 ELSE 1 END
      LIMIT 1
    `).get(storageToken, managementId, storageToken, managementId, storageToken);
    if (!row) return { status: "missing" };

    const link = rowToLink(row);
    if (options.expectedFileName !== undefined && link.fileName !== options.expectedFileName) {
      return { status: "changed" };
    }
    if (options.expectedFolderId !== undefined && link.folderId !== options.expectedFolderId) {
      return { status: "changed" };
    }
    if (Object.prototype.hasOwnProperty.call(options, "expectedPasswordHash")
      && (link.passwordHash || null) !== (options.expectedPasswordHash || null)) {
      return { status: "password_changed" };
    }
    const expiresAt = new Date(link.expiresAt).getTime();
    if (!Number.isFinite(expiresAt) || expiresAt <= Date.now()) return { status: "expired" };
    if (options.requiredOperation && !linkAllowsOperation(link, options.requiredOperation)) return { status: "operation_denied" };

    if (kind === "view" || kind === "session") {
      const views = Number(row.views) || 0;
      const maxViews = Number(row.max_views) || 0;
      if (process.env.NODE_ENV === "test" && typeof options.afterQuotaRead === "function") options.afterQuotaRead();
      if (kind === "view" && maxViews > 0 && views >= maxViews) return { status: "limit", limit: "views" };

      link.views = kind === "view" ? views + 1 : views;
      if (kind === "view") link.lastViewedAt = now;
      if (isPublicLinkViewerId(options.viewer?.id) && options.viewer?.expiresAt) {
        const viewers = link.activeViewers && typeof link.activeViewers === "object" ? link.activeViewers : {};
        for (const [viewerId, viewer] of Object.entries(viewers)) {
          if (!isPublicLinkViewerId(viewerId)) {
            delete viewers[viewerId];
            continue;
          }
          const viewerExpiresAt = new Date(viewer?.expiresAt).getTime();
          if (!Number.isFinite(viewerExpiresAt) || viewerExpiresAt <= Date.now()) delete viewers[viewerId];
        }
        viewers[options.viewer.id] = {
          createdAt: options.viewer.createdAt || now,
          expiresAt: options.viewer.expiresAt,
        };
        link.activeViewers = viewers;
      }
      db.prepare("UPDATE public_links SET views = ?, metadata_json = ? WHERE token = ? AND revoked_at IS NULL")
        .run(link.views, jsonStringify(link), row.token);
    } else {
      const downloads = Number(link.downloads) || 0;
      const maxDownloads = Number(link.maxDownloads) || 0;
      const downloadViewerId = isPublicLinkViewerId(options.downloadViewerId) ? options.downloadViewerId : "";
      const viewers = link.activeViewers && typeof link.activeViewers === "object" ? link.activeViewers : {};
      const downloadViewer = downloadViewerId && Object.prototype.hasOwnProperty.call(viewers, downloadViewerId)
        ? viewers[downloadViewerId]
        : null;
      const viewerExpiresAt = new Date(downloadViewer?.expiresAt).getTime();
      const activeDownloadViewer = downloadViewerId && Number.isFinite(viewerExpiresAt) && viewerExpiresAt > Date.now()
        ? downloadViewer
        : null;
      if (activeDownloadViewer?.downloadCounted) {
        return { status: "ok", link, alreadyConsumed: true };
      }
      if (process.env.NODE_ENV === "test" && typeof options.afterQuotaRead === "function") options.afterQuotaRead();
      if (maxDownloads > 0 && downloads >= maxDownloads) return { status: "limit", limit: "downloads" };

      link.downloads = downloads + 1;
      link.lastDownloadedAt = now;
      if (activeDownloadViewer) {
        activeDownloadViewer.downloadCounted = true;
        link.activeViewers = viewers;
      }
      db.prepare("UPDATE public_links SET metadata_json = ? WHERE token = ? AND revoked_at IS NULL")
        .run(jsonStringify(link), row.token);
    }

    return { status: "ok", link };
  }).immediate();
}

module.exports = {
  addCapabilitySession,
  createCapability,
  consumePublicLinkQuota,
  findCapabilitySessionByAlias,
  getRecordedPublicLinkTokens,
  getRevokedPublicLinkJsonKeys,
  getPublicLinkByToken,
  initializeCapabilitySessionIndex,
  incrementPublicLinkViews,
  loadPublicLinks,
  revokeCapability,
  revokeCapabilityByManagementId,
  revokePublicLink,
  savePublicLinks,
};
