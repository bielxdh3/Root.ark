# Sync recovery protection contract

Status: implementation contract for approved roadmap issue #67. The repository now has metadata-only burst detection, durable device pauses, bounded protected per-object history, signed per-object restore, a read-only pause review path, and explicit retention-window status. This document records the conservative defaults used by the implementation and separates source-level evidence from external custody and deployment claims.

Related decisions: issue #67, the Zero-Knowledge baseline in `zero-knowledge-migration-contract.md`, and product decisions D-008 and D-009 in `../product-discovery.md`.

## Current evidence and boundary

The repository has ordinary file version history, trash, and instance backup/restore. Those systems do not by themselves prove that an authorized sync client cannot remove every useful recovery point through ordinary overwrite or delete operations. The sync route has metadata-only burst detection and a durable per-device pause; the client has a signed per-object historical restore flow; and per-object history rejects writes that would shorten the configured retention window or exceed its 32-version bound. The API now provides a bounded read-only pause review summary and content-free restore-operation audit event.

The implementation is designed with the Zero-Knowledge protocol, existing versioning/trash, backup restore, storage adapters, audit, and device authorization. Protected history extends the existing sync version store; ordinary client operations cannot edit retained versions.

Pause and recovery audit records carry the server-authenticated `sessionVersion` epoch alongside the opaque device ID. This is the account revocation epoch already exposed by authentication, not a unique per-login identifier; tokens and cookies are never recorded.

## Security invariants

1. Protected file bytes, names, paths, previews, and recovery keys stay opaque to the server. A recovery point preserves the exact encrypted payload plus the crypto metadata and key-envelope relationships required by an authorized client to verify and decrypt it.
2. Before an accepted overwrite or delete can replace current state, the prior recoverable ciphertext and its required envelope metadata are committed to protected history. The client’s ordinary overwrite/delete API cannot edit, shorten, or erase that history.
3. Protected retention is controlled by service policy, is visible as an explicit state, and cannot be reduced by a normal client. The service reports when the minimum window elapses; expired versions may remain as a checkpoint until capacity requires pruning. Capacity pressure must not silently shorten the protected window or discard the only recoverable copy. If safe capacity is unavailable, reject the mutation before it can destroy the last protected state.
4. Detection uses bounded operation and provenance metadata, not server-side plaintext inspection. A service may observe opaque object/compartment identifiers, operation kind, authorized device/session, operation count, and timestamps only after the precise metadata leakage is reviewed against the Zero-Knowledge contract.
5. A pause is enforced at the server mutation boundary for the affected device across supported sync entry points; a client-side warning alone is not a protection boundary. Replayed requests cannot bypass or reset the pause.
6. A false positive retains both the current state and protected history. Resume/review must not require an implicit restore or discard. Every pause, resume, protected restore, and policy-driven expiry has an attributable, content-free audit event.
7. Restore is a new authorized, auditable operation. It validates stored ciphertext and crypto metadata, preserves the current state as another recovery point, and proves decryption with an authorized client after restoration. A server-side checksum alone is not proof that a user can recover plaintext.

## Proposed bounded architecture

### 1. Immutable recovery records

Extend the existing version and encrypted-object lifecycle rather than maintaining an independent content namespace. For each protected sync mutation, create a recovery record referencing an immutable ciphertext generation and the corresponding versioned crypto metadata/envelopes. The record uses opaque IDs and a content digest, records actor/device/session and server time, and has a server-enforced `protectUntil` value. The content digest detects storage corruption; it is not treated as authorization or proof of successful decryption.

Commit the new recovery record, the new current generation or tombstone, and the detection counters as one idempotent server mutation. A retry with the same operation ID cannot create multiple quota-consuming snapshots or bypass detection. A partial storage or metadata write fails closed before reporting the mutation as accepted.

Do not reuse ordinary trash deletion or ordinary version deletion to expire protected records. After the minimum window and any applicable hold, the service may prune expired history when the per-object capacity is reached; it emits a content-free audit event for that transition. Keep the existing backup rules independent: backups remain a separate copy and expiry boundary, not a substitute for sync recovery history.

### 2. Bounded anomaly state

Maintain a bounded rolling window per approved protection scope. Feed it operation classes that are observable without decrypting content, including delete/tombstone, overwrite/update, move/rename, and repeated key/envelope replacement where protocol metadata exposes those events. Never infer that an encrypted payload is ransomware by examining its content on the server.

If server metadata remains insufficient to distinguish an authorized bulk edit from a destructive burst, pause the affected scope and preserve history; do not auto-resume by deleting old history. Thresholds, window duration, scope boundaries (account, compartment, or device), and the user-visible review path require an explicit product and threat-model decision before the detector is enabled.

The pause state and idempotency/provenance data must be authoritative on the server, bounded in storage, and recoverable across restart. Quota exhaustion and malformed or replayed operations must not erase this state or protected records.

### 3. Retention and capacity behavior

Each protected generation has a service-computed expiry. Clients may request a protected mutation but cannot set or shorten the expiry. The 24-hour expiry ends the minimum protection guarantee; the service may retain the newest pre-window checkpoint longer and reports expiry outside the attested record. Paused-device history is retained as a hold until authenticated resume.

The implementation uses a per-object cap of 32 retained versions as its bounded capacity control. Near that cap, expired unpaused history can be pruned; if the service cannot make room without dropping in-window or paused-device history, it rejects the mutation with HTTP 507 and preserves the current object. Each service pruning operation emits a content-free audit event with the opaque object ID and number of versions pruned. Retained ciphertext is also capped per account: `SYNC_RECOVERY_MAX_BYTES`, default 268435456 (256 MiB), measured as the UTF-8 bytes of the serialized records as stored (ciphertext, metadata, and authorization envelope): every retained version, plus the current copy of each object. Deletes with the default empty tombstone envelope length (3 base64url ciphertext characters) may use a fixed 16 MiB reserve; the blind server can verify only that length, not the encrypted plaintext.

### 4. Review, resume, and restore

An authorized client must be able to review an opaque change summary and identify files locally using keys it already controls. `GET /sync/v1/devices/:deviceId/pause-review` returns only the pause reason, bounded counts, and up to 32 opaque object IDs; the `review-pause` CLI command reads that summary from a separate configured device. The response contains no paths, names, ciphertext, or keys. Resuming normal writes and restoring an earlier encrypted generation are separate actions. Resume requires account re-authentication (and 2FA when configured), clears the pause and burst counters only, and leaves current objects and history unchanged. Restore creates a new current generation and retains the displaced current state.

Pause review and restore remain a CLI workflow; only the administrator recovery and pause policy settings appear in the existing admin screen. Do not let an ordinary sync operation clear its server pause or delete the only recovery path.

## Required source-level proof for issue #67

- An exact-head test proves every supported ordinary overwrite/delete entry point preserves the prior ciphertext and crypto metadata before changing current state.
- A destructive burst causes a server-enforced pause for the affected device, survives restart, is idempotent under replay, and does not expose file plaintext or names to the server.
- A safe false-positive review/resume preserves current files and all protected records; it does not depend on destructive rollback.
- Capacity exhaustion and interrupted writes fail before the only recoverable generation is lost.
- An authorized client verifies and decrypts a restored protected generation in focused tests; the server emits a content-free audit event for a committed restore operation.
- Tests cover legitimate change review, compromised authorized devices, replay, the selected per-device scope, delete storms, quota exhaustion, retention-window expiry, and paused-device holds.
- This implementation keeps the existing defaults: a 24-hour minimum protected window, at most 32 versions per object, 200 destructive operations per device in 10 minutes, 16 per object in that window, and per-device pause scope. In-window history is never evicted to accept a write; the service returns HTTP 507 when safe capacity is unavailable. An administrator may override the recovery window and pause thresholds in the admin UI; only role `admin` can read or change them. Lowering the recovery window never shortens protection already stored for existing versions, and raising it extends protection for versions that still exist.

## Explicit non-claims

`sessionVersion` is a revocation epoch, not a unique login-session ID; adding unique per-login correlation would require a separate token-contract change.

The pause summary is a review aid, not proof that a burst is malicious or benign. The restore audit event records opaque object, operation, new-version, and device identifiers; it does not prove which source version the client selected or that plaintext was recovered. There is no independently controlled off-host archive, monotonic anti-rollback floor, physical power-loss proof, or production-provider certification in this task. The implementation does not inspect plaintext, prove plaintext recovery from a server checksum, establish cryptographic erasure, or certify external backup coverage. These are validation limits, not claims established by local code tests.

## Implementation status: bounded foundations for issue #67

The following records the implementation contracts and defaults for issue #67. Exact-head validation evidence is kept in [`docs/validation/2026-12-07-issue-67-acceptance-evidence.md`](../validation/2026-12-07-issue-67-acceptance-evidence.md).

### Burst counters and pause

- `src/routes/sync.js` performs route burst accounting in `SyncObjectStore.recordDurableBurst`. It mutates `users[username].burstCounters` inside the sync-store transaction; accepted destructive operations and the attempt that trips a limit are written through the durable transaction. The sticky pause is stored at `users[username].pausedDevices` in that same sync store, separate from the application account store used for resume proof.
- `src/services/syncBurstGuard.js` also exposes a Map-backed `recordDestructive` helper for in-memory counting. The route reads its configuration and calls its reset method on resume, but does not call its Map-backed `recordDestructive` method. Those helper maps are not the route's persistence mechanism and do not carry the route's counter window across restart.
- Route thresholds default to `SYNC_BURST_MAX_DESTRUCTIVE=200` per device and `SYNC_BURST_MAX_PER_OBJECT=16` per (device, object), within `SYNC_BURST_WINDOW_MS=600000` (10 minutes). `SYNC_BURST_MAX_KEYS` defaults to 5000 for each bounded key set; route state stores at most limit+1 timestamps per key and prunes expired entries before admitting new keys. Invalid environment values fall back to defaults. An administrator can persist overrides for the two burst limits, the pause window, and the recovery window through `GET/PUT /admin/sync-recovery`; the route requires role `admin`, validates bounded integer values server-side, emits content-free `sync.recovery.policy_changed` audit events, and stores the policy in the sync store's top-level `recoveryPolicy`. Changed limits govern future burst evaluation without clearing existing pauses; the paused-device list remains sticky until explicit resume.
- Detection sees the account name, supplied opaque device and object IDs, and operation class; it does not inspect ciphertext or filenames. Destructive operations include delete/tombstone and non-create operations replacing an existing object, including move. A limit-exceeding mutation is refused; subsequent destructive mutations from the paused device return HTTP 423 (`sync_burst_paused`). Reads and creates remain allowed. Replay does not clear a pause.
- Pause scope is per account and client-supplied device ID, not account-wide. The device ID is only an authenticated boundary when device authorization is enabled. `GET /sync/v1/devices/:deviceId/pause-review` exposes the pause reason and bounded counts plus up to 32 opaque affected object IDs; it does not return names, paths, ciphertext, or keys. The pause record and audit event also retain the authenticated account `sessionVersion` that triggered the pause.
- `POST /sync/v1/devices/:deviceId/resume` requires the account password and, when configured, a valid TOTP or unused recovery code. Resume clears the persisted pause and that device's persisted burst counters after proof acceptance. Review, pause, resume, and failed re-authentication emit content-free audit events. Failed-attempt throttling is in-memory (five failures per user in 15 minutes). The request-body device-ID self-resume check is a convenience, not a security boundary.
- `test/issue-67-sync-burst-guard.test.js` verifies that the pause survives restart with a fresh helper and that refused writes leave object/history state unchanged. It does not directly assert that the persisted counter window continues across restart; the counter-persistence description above follows the route's transactional call path. The helper's separate Map behavior has unit coverage.

### Protected retention and expiry

- Retention defaults to `SYNC_RECOVERY_RETENTION_MS=86400000` (24 hours) and can be overridden by an administrator within 1 hour to 365 days; `MAX_HISTORY_PER_OBJECT` is 32. History responses expose the service-computed `nominalExpiresAt` and `retentionExpired` state outside the attested operation. The status marks the end of the minimum protection window; it is not a promise that the version is immediately deleted. Client-supplied `retentionMs` and `nominalExpiresAt` fields are rejected by the strict operation schema. Each stored version pins its own protection deadline in `versionProtectUntil` beside `versionTimes`; policy changes backfill existing versions to the greater of their existing deadline and the window in effect, so lowering the window never shortens already-stored recovery protection while raising it extends protection for versions that still exist (including across a later reduction), and new versions pin the active window.
- When adding a version would exceed 32 entries, pruning keeps the newest 31 versions and the newest earlier checkpoint outside the configured window, or the oldest version if none is outside it. It also preserves versions created by a currently paused device. If pruning would drop any in-window version, or the retained paused/checkpoint set would still exceed 32, the mutation is rejected with HTTP 507 and `SYNC_RECOVERY_CAPACITY` before object, history, revision, or replay state changes. Burst-attempt counters may still advance as server-side protection state.
- The 32-version cap is strict for admitted writes. Expired unpaused history can be pruned to make room; in-window and paused-device history cannot be silently shortened. The newest pre-window checkpoint remains where capacity allows. If capacity cannot be made available without dropping protected history, the write is rejected with HTTP 507. `versionTimes` is stored alongside history, outside the attested version records. Pruning emits `sync.recovery.expired` with the affected opaque object ID and count, without paths or content. Focused tests cover in-window overflow and retry after expiry, safe checkpoint pruning, paused-device capacity rejection and cleanup after resume, explicit retention status, and the audit event.

### Remaining policy and custody gaps

- `SYNC_RECOVERY_MAX_BYTES` bounds each account's retained history; creates count against it. When a write would pass it, only versions superseded before the retention cutoff, including those of the object being written, are reclaimed (each object keeps its newest pre-window checkpoint, and paused-device versions stay); otherwise the write is rejected with HTTP 507. A delete with the default empty tombstone envelope length (3 base64url ciphertext characters) may use a fixed 16 MiB reserve above the limit; once the reserve is used, further writes receive HTTP 507 until versions expire or the limit is raised. The server cannot distinguish a different plaintext of the same encrypted length. An account already above a lowered limit loses nothing in-window.
- The selected defaults do not establish a deployment-wide byte quota (all accounts still share one store file), account-wide pause scope, or protection against a compromised host/operator. Slow destructive activity spread across devices can remain below each device's threshold. The task retains the current per-device scope; review reports only the affected device and opaque object identifiers.
- A signed client-side historical restore flow exists for per-object operations with durable partial outcomes and conservative resume. It is not an atomic batch/global rollback, does not create an immutable protected archive, and does not prove an authorized client's decryption after an external-provider round trip.
- The route's durable counters, pause, and versions remain in the application sync store. No independently controlled off-host R1 custody, anti-rollback floor, physical durability, or production-provider certification is established. A local pause/checkpoint does not protect against host loss or a party able to replace the local store.
- Resume requires account re-authentication, with 2FA when configured. The body device-ID check is only a convenience; the account proof is the authorization boundary. Password-attempt reservations remain in-memory, and the resume route duplicates TOTP proof logic from `src/routes/auth.js`.
- Account-store concurrent-write coordination remains a separate limitation from the sync-store transaction.
