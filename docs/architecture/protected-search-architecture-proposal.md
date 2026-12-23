# Protected search architecture: approved v1 and future extensions (Issue #63)

**Status (2026-12-16):** The owner approved the first version in the [2026-12-14 Issue #63 decision](https://github.com/bielxdh3/Root.ark/issues/63#issuecomment-7696130961). Its implementation was merged in [PR #425](https://github.com/bielxdh3/Root.ark/pull/425). This document records that bounded v1 and the design context for later extensions; it does not authorize fuzzy matching, content search, offline search, cross-device index transfer, or a wider corpus.

**Review baseline:** `Root/main` at `2676775af084f62aac2b3aa17774e2a3c92b289c` (2026-12-16, after PR #425).

## Intent and boundaries

Define a bounded path for searching protected content without giving the service plaintext, search terms, or result names. Keep the existing server-side SQLite FTS5 path limited to fields the product explicitly permits the server to read. Protected search runs on an authorized client using an authenticated encrypted index and locally available keys.

This proposal complements `docs/security/issue-63-verified-catalog-local-filter.md`, which records the bounded verified-catalog, encrypted filename index, selected-version preview, and user-selected text-search slices. It also follows the derived-artifact and versioned-envelope rules in `docs/architecture/zero-knowledge-migration-contract.md`. Those earlier slices alone did not settle the searchable corpus or acceptance for Issue #63; the owner decision and v1 scope below now settle the filename-only online version, while broader corpus and offline policy remain deferred.

The current `repositories/fileSearchIndexRepository.js` stores server-readable basenames and excludes protected names from its folder reconciliation. `public/client/rootark-zk1-protected-local-search.js` implements the approved device-local filename index with an authenticated encrypted snapshot; `public/client/rootark-zk1-opaque-device-delta-sync.js` verifies and opens the signed catalog locally in bounded batches. The existing FTS index and protected local index are separate trust domains. PR #351 also fixes deletion of stale unprotected FTS rows on an encryption update. The v1 implementation and its evidence are summarized below; later proposals do not expand its approved corpus.

## Owner-approved v1 scope (2026-12-14)

- Search only filenames for current, freshly verified, non-trashed files in the active compartment on the authorized device. Metadata-marked encrypted names are protected by default.
- Keep the protected query, decrypted names, result identifiers, and keys on the client. Server-side SQLite FTS5 remains limited to server-readable filenames, and `/files/search` never matches them by name: a request with a query or an extension excludes them from both FTS and fallback results. A sort, scope, or other metadata filter compares no name and keeps them listed, as `/list` does.
- Match literal text after NFC normalization and lowercase conversion, with a 120 UTF-16-code-unit query limit. Fuzzy matching, content fields, history, trash, quarantine, unsupported formats, offline search, and cross-device index transfer are outside v1.
- Use the approved bounds: 128 signed revisions per batch, eight revisions per progress/cancellation window, at most 4 MiB of serialized index JSON before AES-GCM, and one source read and one plaintext/CEK at a time. The stored ciphertext can include the AEAD tag in addition to that payload. A failed verification or cancellation returns no partial results.
- The accepted filename-query target is p95 below 500 ms on the minimum supported browser/device. That browser/device has not yet been specified, so its p95 remains unmeasured and is recorded as a validation limitation.

The v1 acceptance evidence and exact test results are maintained in [`docs/validation/issue-63-protected-search-design-validation.md`](../validation/issue-63-protected-search-design-validation.md). The separate comparison of typo tolerance and content search is in [`protected-search-advanced-modes-study.md`](protected-search-advanced-modes-study.md).

## Goals and non-goals

Goals:

- Search only material the current user and device are authorized to decrypt.
- Keep protected index plaintext and protected query/result text on the client.
- Bind every index generation to one compartment, device/key scope, source generation, and schema version.
- Make stale, incomplete, corrupt, wrong-key, revoked, or cross-compartment state fail closed.
- Bound indexing work, storage, memory, and query cost; make cancellation and incomplete status visible.
- Preserve the existing non-protected FTS behavior and all current authorization, retention, trash, version, and audit rules.

Non-goals:

- Server-side decryption, indexing, preview generation, or query evaluation for protected content.
- Search across trash, quarantined or unverified uploads, deleted data, backup archives, or history by default.
- Searchable-encryption, homomorphic search, ORAM, federated search, administrator recovery, or an implicit cross-compartment index.
- A promise that deleting an index erases previously downloaded plaintext or copies on an offline or compromised device.

## Approaches considered

1. **Server FTS over decrypted protected material — reject.** It would expose names, content or queries to the service and violate the approved zero-knowledge boundary.
2. **Client-side encrypted per-device index — recommend.** The client builds an authenticated index from independently verified sources, persists only ciphertext locally, and searches after local authorization. It fits the existing client index/store boundary and avoids sending protected queries to the server. Its costs are local storage, rebuild work, and incomplete results when the device lacks a source version.
3. **Server-hosted searchable encryption — defer.** Searchable encryption can reveal access, equality, frequency, or result patterns even without direct plaintext. It needs a separate cryptographic leakage analysis and protocol decision; it is not a shortcut to ordinary FTS5.

## Searchable corpus and future extensions

Use two explicitly separate search scopes:

- **Non-protected:** retain current SQLite FTS5 filename search over file basenames in server-readable folders; do not add other fields. The server must remove stale entries when a file becomes protected, is renamed, moved, trashed, deleted, or otherwise leaves the searchable state.
- **Protected:** one local index per compartment and authorized device. The v1 corpus is current, non-trashed filenames whose signed catalog identity, version, ciphertext digest, authorization epoch, and device grant have been freshly verified. Filename-only is the approved v1 field projection; exclude other protected metadata and file content unless a later issue names each approved field and records a separate owner decision. Full-text fields may be considered only for a documented allow-list of formats that the client can safely parse within owner-approved byte and time limits.

The existing `rootark-protected-index.search` helper recursively searches string and number values in the metadata object it receives. A future caller must first construct the approved field projection and must not pass a raw catalog or metadata object to that helper. This proposal does not authorize changing or widening the current helper's behavior.

Do not index historical versions, trash, quarantine, unknown formats, archives, executable content, or data from another compartment by default. A future request to search history or trash needs a separate retention and deletion decision. A client that has not downloaded or cannot decrypt a source version cannot claim it is indexed. A global UI must not send one ambiguous query to server FTS and protected local search; protected search is a distinct scope, or the client must prove that protected query text never enters a server request.

The encrypted index payload may contain opaque object/version identifiers, normalized values from the approved field projection or tokens derived from them, source digests, and the parser/normalizer version. Plaintext names and content must not appear in clear index keys, record identifiers, filenames, diagnostic events, or URLs.

## Index encryption, AAD, and versioning

Use the accepted Root.ark envelope and AEAD registry from `docs/architecture/zero-knowledge-migration-contract.md`; do not add a custom cryptographic format. Treat the index as a derived artifact and use a fresh artifact CEK. Wrap that key only for the authorized device using the approved device/key mechanism. Never store a raw CEK, compartment key, or recovery secret in IndexedDB, localStorage, logs, or a server-readable record.

Each snapshot has an explicit `artifactType`, `envelopeVersion`, `indexSchemaVersion`, and `normalizerVersion`; a content index also records the approved parser/format-set version. AAD uses the canonical deterministic encoding already required by the zero-knowledge contract and binds at least the suite, artifact type, envelope and schema versions, opaque compartment and device scope, key epoch, index generation, and digest of the verified source manifest plus extraction parameters. Each encrypted entry also carries its opaque source object ID, source version, and source epoch. AAD and public routing fields must contain no plaintext filename, query, or content. Unknown or downgraded versions, a mismatched source digest, key epoch, compartment, device scope, or authentication tag reject the whole snapshot.

Search decrypts only after current authorization and source-head checks. Decrypted entries and query text remain transient in process memory and are cleared on search completion, cancellation, scope change, logout, expiry, and revocation where the platform permits. Because JavaScript strings and storage media cannot promise deterministic erasure, documentation must describe this as best-effort local clearing, not guaranteed physical deletion.

A schema, tokenizer, normalizer, parser, or crypto-version change creates a new generation. Rebuild from verified sources, validate it, then atomically replace the old generation. Do not rewrite an old ciphertext in place or accept an unknown schema as a best-effort result.

## Device, online, offline, and rebuild behavior

Keep indexes device-local in the first general release. A newly authorized device rebuilds from sources it is allowed to fetch and decrypt; it does not copy another device's plaintext or index key. Cross-device transfer or server backup of encrypted index artifacts is a separate design because it adds recipient wrapping, revocation, retention, and restore behavior.

Before an online search returns results, revalidate the device grant, compartment epoch, authoritative signed catalog/head, and the index generation's source digest. Deltas and notifications may prompt a refresh but are hints, not authority. If IndexedDB or storage quota prevents persistence, the client may offer a bounded ephemeral search only after the same verification; it must not claim that an incomplete or old snapshot is complete.

Offline protected search is **disabled by default until the owner approves the offline authorization lease and cache policy**. The current zero-knowledge client contract leaves offline protected unlock as an owner decision. If that decision later permits offline search, results must be labelled as based on the last verified generation and time, the local key must remain device-bound, and the client must stop after the approved lease expires. No client can promise to learn about a revocation while disconnected; previously decrypted copies are outside server control.

Rebuild or invalidate on source-version change, rename, move, trash/delete, restore, compartment membership change, device revoke, key-epoch rotation, authorization expiry, source-manifest rollback, tamper, schema/parser change, or explicit user clear. Build in bounded windows and publish a generation atomically only when all included records pass verification. An interrupted or rejected build leaves no partially searchable new generation. A rebuild may retain an old generation only if its authority and freshness checks still pass; otherwise search fails closed until rebuild completes.

## Query privacy and leakage budget

Protected queries are evaluated locally and must not appear in request paths, query parameters, request bodies, server logs, audit events, analytics, notifications, clipboard telemetry, crash reports, or serialized catalog/index snapshots. Do not use query text as an index identifier. The approved v1 policy is NFC normalization, case-insensitive literal matching, a maximum of 120 UTF-16 code units, and no regex, SQL/FTS operators, or implicit fuzzy search. Any additional token or fuzzy mode must have explicit syntax, owner approval, and separate tests.

The service may still observe ordinary authenticated source-catalog or ciphertext fetches, their timing and byte counts, device/session routing, and the minimum opaque operational metadata already allowed by the base protocol. If encrypted index upload is proposed later, its ciphertext size and update timing are additional leakage and require owner review. The service must never receive protected result identifiers or names merely to render a result list.

The endpoint device remains a trust boundary: a running process, malicious same-origin script, browser extension, rooted device, or person with an unlocked device may observe plaintext. Encryption at rest does not protect against an authorized client that is compromised while unlocked.

## Migration, invalidation, and deletion

Do not convert the server's plaintext FTS rows into an encrypted index on the server. For a protected migration, an authorized client verifies and decrypts the source locally, builds a new encrypted generation, and the server removes any clear search rows in the same authoritative state transition that marks the object protected. A failed client build cannot restore a server plaintext index. Reconcile this flow with the existing encryption-update cleanup fixed by PR #351.

Index entries follow the source version, trash, retention, backup, and deletion state; the index must not extend a source's approved retention. A trash operation removes the source from default search promptly; restore makes it eligible only after fresh verification and rebuild. Permanent deletion removes the active encrypted generation and makes its artifact key unusable where the approved key hierarchy supports it. It cannot promise physical erasure of flash cells, offline devices, recipient copies, prior backups, or plaintext already observed. Exact purge timing must follow the approved retention/deletion contract, not a new search-specific exception.

## Resource bounds and measurements

The approved v1 limits are at most 128 signed revisions per batch, at most 4 MiB of serialized filename-index JSON before AES-GCM (the stored ciphertext may be 16 bytes larger for the authentication tag), eight revisions per progress/cancellation window, one source read and one plaintext/CEK at a time, and a 120 UTF-16-code-unit query limit. The earlier 64 KiB extracted-text value was only a content-search candidate; it is not approved and content search is outside v1. Reject excess input before additional network or decryption work and report an incomplete index rather than silently dropping records.

These limits do not prove performance on every device. The owner-approved p95 filename-query target is below 500 ms, but the minimum browser/device has not been selected, so the target has not been measured. Record p50/p95 build and query duration, peak memory, storage bytes, and cancellation latency when that baseline is selected. If an approved bound fails, reduce the admitted scope or defer the larger corpus; do not raise limits without evidence and approval. Record only aggregate counts and durations, never terms, filenames, excerpts, keys, or content.

## Threat model and failure handling

Protect against a curious or compromised service observing protected names, content, terms, or results; a different account/compartment/device reading an index; tampered, replayed, rolled-back, stale, truncated, malformed, or wrong-key artifacts; stale version or epoch references; revocation races; partial rebuilds; storage-write denial; parser bombs and hostile files; and plaintext leakage through logs or UI error paths. The server remains authoritative for access grants and catalog state but never receives content keys. The authorized device, its unlocked process, and already-exported plaintext are not protected from their local operator or endpoint compromise.

On any authentication, signature, AAD, epoch, source-head, authorization, parser-safety, or storage-integrity failure, return no results from the affected generation, preserve no partial results, and emit only a generic error plus non-sensitive diagnostic code. Storage failure may permit an explicitly labelled ephemeral result set; it must not bypass a failed authorization, signature, or integrity check.

## Acceptance and regression gates for any extension beyond v1

Before a broader implementation is authorized, its issue must map each test to a named criterion. The v1 approval and its current code/tests do not authorize a wider corpus or any of the deferred modes. At minimum, require:

1. Positive and negative corpus tests for current versions, allowed formats, other compartments, trash, history, quarantine, unsupported formats, and inaccessible sources.
2. Real AEAD/AAD tests for correct scope and version, plus wrong key, changed object/version/epoch/device/compartment, altered tag, unknown schema, downgrade, replay, rollback, and truncated snapshot; no partial results on any invalid member.
3. Network capture proving protected query, result names/IDs, content, and keys never leave the client; log, analytics, notification, and crash-fixture scans for the same sensitive fields.
4. Device lifecycle tests for new-device rebuild, expired/revoked grants, key rotation, logout, scope switch, offline lease expiry if approved, and the honest stale/offline result label.
5. Rebuild and deletion regressions for update, rename, move, trash, restore, permanent delete, interrupted generation swap, concurrent clear, and migration from server-readable FTS. For a protection or unprotection transition on one file with same-folder siblings, verify reconciliation after success, restart, and failed or interrupted transitions: server FTS must match authoritative state, protected items must be absent, eligible unprotected siblings must remain searchable, and no partial protected generation may be published.
6. Resource tests at each owner-approved cap and one unit above it, parser-bomb/oversize rejection, cancellation, storage-quota failure, query bound, and the accepted p95 build/search/memory measurements.
7. Compatibility tests proving non-protected FTS behavior, authorization, audit, sync, backup/restore, and current bounded protected-search flows remain intact.

Manual acceptance must use disposable accounts, compartments, devices, and data. A document, unit test, local emulator, or hosted CI run alone does not establish production key custody, offline revocation behavior, or physical secure deletion.

## Decisions reserved for extensions beyond v1

For any extension, the owner must separately approve its searchable fields and format allow-list; query behavior and leakage; any offline lease; any cross-device index transfer; retention and purge semantics; and its minimum browser/device, resource caps, and performance target. The v1 issue comment records the completed decisions for the filename-only corpus, query, device-local online behavior, current-version state, and index limits.

Issue #63 remains open for the owner to close. The v1 implementation is recorded in PR #425 and its acceptance evidence in the linked validation map. This document does not claim an unmeasured p95 result or authorize product code, database changes, migrations, UI changes, deployments, or issue closure for any feature beyond v1.
