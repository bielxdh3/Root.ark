# Sync recovery protection contract

Status: architecture proposal for approved roadmap issue #67. The goal is approved and bounded sync foundations now exist, but this document does not establish unresolved protected-retention, quota, detection, restore-authority, or metadata-leakage policy. See the implementation status below for the narrower behavior currently present.

Related decisions: issue #67, the Zero-Knowledge baseline in `zero-knowledge-migration-contract.md`, and product decisions D-008 and D-009 in `../product-discovery.md`.

## Current evidence and boundary

The repository has ordinary file version history, trash, and instance backup/restore. Those systems do not by themselves prove that an authorized sync client cannot remove every useful recovery point through ordinary overwrite or delete operations. The sync route has metadata-only burst detection and a durable per-device pause, the client has a signed per-object historical restore flow, and per-object history now rejects writes that would shorten the configured retention window or exceed its 32-version bound. These are partial foundations: they do not provide an immutable off-host recovery archive, an approved protected-retention policy, or complete issue #67 acceptance evidence.

The implementation must be designed with the Zero-Knowledge protocol, existing versioning/trash, backup restore, storage adapters, audit, and device authorization. It must not create a second incompatible content store or silently change normal retention/deletion behavior.

## Security invariants

1. Protected file bytes, names, paths, previews, and recovery keys stay opaque to the server. A recovery point preserves the exact encrypted payload plus the crypto metadata and key-envelope relationships required by an authorized client to verify and decrypt it.
2. Before an accepted overwrite or delete can replace current state, the prior recoverable ciphertext and its required envelope metadata are committed to protected history. The client’s ordinary overwrite/delete API cannot edit, shorten, or erase that history.
3. Protected retention is controlled by service policy, is visible as an explicit state, and cannot be reduced by a normal client. Capacity pressure must not silently shorten protection or discard the only recoverable copy. If safe capacity is unavailable, reject or pause the mutation before it can destroy the last protected state.
4. Detection uses bounded operation and provenance metadata, not server-side plaintext inspection. A service may observe opaque object/compartment identifiers, operation kind, authorized device/session, operation count, and timestamps only after the precise metadata leakage is reviewed against the Zero-Knowledge contract.
5. A pause is enforced at the server mutation boundary for all devices and protocol entry points in the affected scope; a client-side warning alone is not a protection boundary. Replayed requests cannot bypass or reset the pause.
6. A false positive retains both the current state and protected history. Resume/review must not require an implicit restore or discard. Every pause, resume, protected restore, and policy-driven expiry has an attributable, content-free audit event.
7. Restore is a new authorized, auditable operation. It validates stored ciphertext and crypto metadata, preserves the current state as another recovery point, and proves decryption with an authorized client after restoration. A server-side checksum alone is not proof that a user can recover plaintext.

## Proposed bounded architecture

### 1. Immutable recovery records

Extend the existing version and encrypted-object lifecycle rather than maintaining an independent content namespace. For each protected sync mutation, create a recovery record referencing an immutable ciphertext generation and the corresponding versioned crypto metadata/envelopes. The record uses opaque IDs and a content digest, records actor/device/session and server time, and has a server-enforced `protectUntil` value. The content digest detects storage corruption; it is not treated as authorization or proof of successful decryption.

Commit the new recovery record, the new current generation or tombstone, and the detection counters as one idempotent server mutation. A retry with the same operation ID cannot create multiple quota-consuming snapshots or bypass detection. A partial storage or metadata write fails closed before reporting the mutation as accepted.

Do not reuse ordinary trash deletion or ordinary version deletion to expire protected records. Expiry is a separate service-controlled transition after the protected window and any applicable hold. Keep the existing backup rules independent: backups remain a separate copy and expiry boundary, not a substitute for sync recovery history.

### 2. Bounded anomaly state

Maintain a bounded rolling window per approved protection scope. Feed it operation classes that are observable without decrypting content, including delete/tombstone, overwrite/update, move/rename, and repeated key/envelope replacement where protocol metadata exposes those events. Never infer that an encrypted payload is ransomware by examining its content on the server.

If server metadata remains insufficient to distinguish an authorized bulk edit from a destructive burst, pause the affected scope and preserve history; do not auto-resume by deleting old history. Thresholds, window duration, scope boundaries (account, compartment, or device), and the user-visible review path require an explicit product and threat-model decision before the detector is enabled.

The pause state and idempotency/provenance data must be authoritative on the server, bounded in storage, and recoverable across restart. Quota exhaustion and malformed or replayed operations must not erase this state or protected records.

### 3. Retention and capacity behavior

Each protected generation has a service-computed expiry and policy version. Clients may request a protected mutation but cannot set or shorten the expiry. The expiry is not silently extended forever: approved policy may show pending expiry and a clear reason when a hold prevents expiration.

Define both a minimum protected horizon and a hard storage budget before rollout. Near the budget, stop accepting destructive mutations that would require an unretainable prior generation; report a recoverable quota/pause state and preserve the latest current bytes. Do not silently evict the oldest protected generation to make room. The numerical horizon and quota are open: D-008 specifies ordinary trash and backup defaults but does not, by itself, approve the protected-sync retention and capacity values for issue #67.

### 4. Review, resume, and restore

An authorized client must be able to review an opaque change summary and identify files locally using keys it already controls. The server must not return protected names or plaintext previews to an unkeyed operator. Resuming normal writes and restoring an earlier encrypted generation are separate actions. Resume keeps the current generation and every unexpired protected generation; restore creates a new current generation and retains the displaced current state.

The identity permitted to resume a paused scope or select a restore generation, and the recovery UX for devices without keys, are not defined by this document. Do not let a compromised device unilaterally clear its own server pause or delete the only recovery path.

## Required proof before issue #67 can be called complete

- An exact-head test proves every supported ordinary overwrite/delete entry point preserves the prior ciphertext and crypto metadata before changing current state.
- A destructive burst causes one server-enforced pause across devices, survives restart, is idempotent under replay, and does not expose file plaintext or names to the server.
- A safe false-positive resume preserves current files and all protected records; it does not depend on destructive rollback.
- Capacity exhaustion and interrupted writes fail before the only recoverable generation is lost.
- An authorized client verifies and decrypts a restored protected generation after restart and storage-provider round trip; restore and expiry events are audited without content or keys.
- Tests cover legitimate bulk rename/edit, compromised authorized device, replay, cross-device continuation, delete storms, quota exhaustion, interrupted storage, retention expiry, and holds.
- Exact retention horizon, capacity, pause thresholds/window/scope, resume/restore authority, audit fields, storage-provider coverage, and Zero-Knowledge metadata leakage are approved and recorded before enabling production behavior.

## Explicit non-claims

This proposal describes the complete target architecture, not the complete product implementation. The current route detects bounded metadata bursts and pauses a device, applies a fail-closed per-object retention/capacity guard, and the client has a signed per-object restore workflow. There is still no immutable archive, owner-approved protected-retention policy, integrated review UI, or atomic batch/global rollback. The current implementation does not provide server-side content scanning, prove plaintext recovery from server checksums, establish cryptographic erasure, certify external backup coverage, or prove production provider behavior. Those claims require implementation, approved policy, and exact-head evidence.

## Implementation status: bounded foundations for issue #67

The following describes the sync-route and history behavior at `Root/main` baseline `2c8ec1c048a2ad1ff318597709f6109ea5ba9d7c` (2026-12-11), plus the fail-closed retention correction on the #67 task branch. It is partial implementation, not issue completion or a change to approved product policy.

### Burst counters and pause

- `src/routes/sync.js` performs route burst accounting in `SyncObjectStore.recordDurableBurst`. It mutates `users[username].burstCounters` inside the sync-store transaction; accepted destructive operations and the attempt that trips a limit are written through the durable transaction. The sticky pause is stored at `users[username].pausedDevices` in that same sync store, separate from the application account store used for resume proof.
- `src/services/syncBurstGuard.js` also exposes a Map-backed `recordDestructive` helper for in-memory counting. The route reads its configuration and calls its reset method on resume, but does not call its Map-backed `recordDestructive` method. Those helper maps are not the route's persistence mechanism and do not carry the route's counter window across restart.
- Route thresholds default to `SYNC_BURST_MAX_DESTRUCTIVE=200` per device and `SYNC_BURST_MAX_PER_OBJECT=16` per (device, object), within `SYNC_BURST_WINDOW_MS=600000` (10 minutes). `SYNC_BURST_MAX_KEYS` defaults to 5000 for each bounded key set; route state stores at most limit+1 timestamps per key and prunes expired entries before admitting new keys. Invalid environment values fall back to defaults. These implementation defaults are not owner approval of production thresholds or policy.
- Detection sees the account name, supplied opaque device and object IDs, and operation class; it does not inspect ciphertext or filenames. Destructive operations include delete/tombstone and non-create operations replacing an existing object, including move. A limit-exceeding mutation is refused; subsequent destructive mutations from the paused device return HTTP 423 (`sync_burst_paused`). Reads and creates remain allowed. Replay does not clear a pause.
- Pause scope is per account and client-supplied device ID, not account-wide. The device ID is only an authenticated boundary when device authorization is enabled. No sync-device listing route exposes a `paused` field; the device registry is external (`SYNC_DEVICE_REGISTRY`).
- `POST /sync/v1/devices/:deviceId/resume` requires the account password and, when configured, a valid TOTP or unused recovery code. Resume clears the persisted pause and that device's persisted burst counters after proof acceptance. Pause/resume and failed re-authentication emit content-free audit events. Failed-attempt throttling is in-memory (five failures per user in 15 minutes). The request-body device-ID self-resume check is a convenience, not a security boundary.
- `test/issue-67-sync-burst-guard.test.js` verifies that the pause survives restart with a fresh helper and that refused writes leave object/history state unchanged. It does not directly assert that the persisted counter window continues across restart; the counter-persistence description above follows the route's transactional call path. The helper's separate Map behavior has unit coverage.

### Nominal retention and pruning

- `SYNC_RECOVERY_RETENTION_MS` defaults to 86400000 (24 hours), and `MAX_HISTORY_PER_OBJECT` is 32. `nominalExpiresAt` in history responses remains advisory metadata; an expired record may remain when history has not overflowed.
- When adding a version would exceed 32 entries, pruning keeps the newest 31 versions and the newest earlier checkpoint outside the configured window, or the oldest version if none is outside it. It also preserves versions created by a currently paused device. If pruning would drop any in-window version, or the retained paused/checkpoint set would still exceed 32, the mutation is rejected with HTTP 507 and `SYNC_RECOVERY_CAPACITY` before object, history, revision, or replay state changes. Burst-attempt counters may still advance as server-side protection state.
- The 32-version cap is strict for admitted writes. Expired unpaused history can be pruned to make room; in-window and paused-device history cannot be silently shortened. `versionTimes` is stored alongside history, outside the attested version records. Focused tests cover in-window overflow and retry after expiry, safe checkpoint pruning, paused-device capacity rejection and cleanup after resume, and nominal-expiry metadata.

### Remaining policy and custody gaps

- The owner-approved issue goal does not settle production thresholds/window/scope, a minimum protected horizon, quota/capacity behavior, holds/expiry rules, resume and restore authority, audit fields, or supported-provider acceptance. These remain policy decisions; this document does not choose values.
- A signed client-side historical restore flow exists for per-object operations with durable partial outcomes and conservative resume. It is not an atomic batch/global rollback, does not create an immutable protected archive, and does not prove an authorized client's decryption after an external-provider round trip.
- The route's durable counters, pause, and versions are in the sync store on the application host. No independently controlled off-host R1 custody, anti-rollback floor, physical durability, or production-provider certification is established. A local pause/checkpoint is not a ransomware shield against host loss or a party able to replace the local store.
- Slow attacks spread across multiple windows or many devices can avoid a single per-device threshold. Resume requires account re-authentication, with 2FA when configured, but there is no integrated false-positive review UX or account-wide pause. A device able to authenticate the account may resume its own pause; the body device-ID check does not prevent that.
- The resume route duplicates the TOTP proof logic rather than reusing `consumeTotpProof` from `src/routes/auth.js`; the copies require maintenance together. Password-attempt reservations are in-memory. Account-store concurrent-write coordination remains a separate limitation from the sync-store transaction.
