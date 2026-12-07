# Proposed architecture: protected search (Issue #63)

**Status:** Proposal only. This document is not architecture approval, implementation authorization, or evidence that general protected search is complete. Issue #63 remains open until its owner approves the unresolved choices below and a separate implementation issue defines its scope and validation.

**Review baseline:** published `Root/main` at `3f6382baac2aad0c056d30e8040676e9cfd4d1cb` (2026-12-07).

## Intent and boundaries

Define a bounded path for searching protected content without giving the service plaintext, search terms, or result names. Keep the existing server-side SQLite FTS5 path limited to fields the product explicitly permits the server to read. Protected search runs on an authorized client using an authenticated encrypted index and locally available keys.

This proposal complements `docs/security/issue-63-verified-catalog-local-filter.md`, which records the bounded verified-catalog, encrypted filename index, selected-version preview, and user-selected text-search slices. It also follows the derived-artifact and versioned-envelope rules in `docs/architecture/zero-knowledge-migration-contract.md`. Those existing slices do not settle the general searchable corpus, offline policy, broad indexing lifecycle, or final acceptance for Issue #63.

The current `repositories/fileSearchIndexRepository.js` stores unprotected basenames and excludes protected names from its folder reconciliation. `public/client/rootark-protected-index.js` seals metadata entries with the protected-index v2 context and identity fields for object, version, compartment, and key epoch; `public/client/rootark-protected-store.js` stores encrypted envelopes in IndexedDB and requires a caller-supplied key to read or write. The existing FTS index and protected local index are separate trust domains. PR #351 also fixes deletion of stale unprotected FTS rows on an encryption update. These are implementation facts, not proof of the broader proposal below.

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

## Proposed searchable corpus

Use two explicitly separate search scopes:

- **Non-protected:** retain current SQLite FTS5 filename search over file basenames in server-readable folders; do not add other fields. The server must remove stale entries when a file becomes protected, is renamed, moved, trashed, deleted, or otherwise leaves the searchable state.
- **Protected:** one local index per compartment and authorized device. The initial general corpus is current, non-trashed file versions whose signed catalog identity, version, ciphertext digest, authorization epoch, and device grant have been freshly verified. Filename-only is a candidate field projection, not an owner-approved decision; exclude all other protected metadata and file content unless a later issue names each approved field and records the owner's decision. Full-text fields may be added only for a documented allow-list of formats that the client can safely parse within owner-approved byte and time limits.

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

Protected queries are evaluated locally and must not appear in request paths, query parameters, request bodies, server logs, audit events, analytics, notifications, clipboard telemetry, crash reports, or serialized catalog/index snapshots. Do not use query text as an index identifier. Candidate query policy for owner review: NFC normalization, case-insensitive literal matching, a maximum of 120 UTF-16 code units, and no regex, SQL/FTS operators, or implicit fuzzy search. These choices are not approved requirements for a general index. Any additional token mode must have explicit syntax and separate tests.

The service may still observe ordinary authenticated source-catalog or ciphertext fetches, their timing and byte counts, device/session routing, and the minimum opaque operational metadata already allowed by the base protocol. If encrypted index upload is proposed later, its ciphertext size and update timing are additional leakage and require owner review. The service must never receive protected result identifiers or names merely to render a result list.

The endpoint device remains a trust boundary: a running process, malicious same-origin script, browser extension, rooted device, or person with an unlocked device may observe plaintext. Encryption at rest does not protect against an authorized client that is compromised while unlocked.

## Migration, invalidation, and deletion

Do not convert the server's plaintext FTS rows into an encrypted index on the server. For a protected migration, an authorized client verifies and decrypts the source locally, builds a new encrypted generation, and the server removes any clear search rows in the same authoritative state transition that marks the object protected. A failed client build cannot restore a server plaintext index. Reconcile this flow with the existing encryption-update cleanup fixed by PR #351.

Index entries follow the source version, trash, retention, backup, and deletion state; the index must not extend a source's approved retention. A trash operation removes the source from default search promptly; restore makes it eligible only after fresh verification and rebuild. Permanent deletion removes the active encrypted generation and makes its artifact key unusable where the approved key hierarchy supports it. It cannot promise physical erasure of flash cells, offline devices, recipient copies, prior backups, or plaintext already observed. Exact purge timing must follow the approved retention/deletion contract, not a new search-specific exception.

## Candidate resource bounds and measurements

The following values are candidates from existing bounded local-operation slices, not approved limits or acceptance criteria for a general index: at most 128 selected revisions per batch, at most 64 KiB of extracted text per revision, at most 4 MiB serialized index state, at most eight revisions per progress/cancellation window, one active GET and one source CEK/plaintext at a time, and a 120 UTF-16 code-unit query limit. Before implementation, the owner must approve the searchable field projection, these limits, and the benchmark conditions for the minimum supported browser/device. If adopted, process one source at a time for plaintext and CEK lifetime; support cancellation between windows. Reject excess input before additional network or decryption work and report that the index is incomplete rather than silently dropping records.

These candidates do not establish that an all-files index will fit. Before widening the corpus, measure index-build time, query latency, peak plaintext memory, ciphertext/storage bytes, and cancellation latency on the minimum supported browser/device. The proposed p95 local-query target of under 500 ms for the maximum admitted index is also unapproved until the owner selects the baseline device and network conditions. Record p50/p95 rebuild duration, peak memory, and cancellation latency for the admitted batch. If an approved bound fails, reduce the admitted scope or defer the larger corpus; do not raise limits without evidence and approval. Record only aggregate counts and durations, never terms, filenames, excerpts, keys, or content.

## Threat model and failure handling

Protect against a curious or compromised service observing protected names, content, terms, or results; a different account/compartment/device reading an index; tampered, replayed, rolled-back, stale, truncated, malformed, or wrong-key artifacts; stale version or epoch references; revocation races; partial rebuilds; storage-write denial; parser bombs and hostile files; and plaintext leakage through logs or UI error paths. The server remains authoritative for access grants and catalog state but never receives content keys. The authorized device, its unlocked process, and already-exported plaintext are not protected from their local operator or endpoint compromise.

On any authentication, signature, AAD, epoch, source-head, authorization, parser-safety, or storage-integrity failure, return no results from the affected generation, preserve no partial results, and emit only a generic error plus non-sensitive diagnostic code. Storage failure may permit an explicitly labelled ephemeral result set; it must not bypass a failed authorization, signature, or integrity check.

## Acceptance and regression gates for a future implementation

Before implementation is authorized, an issue must map each test to a named criterion. At minimum, require:

1. Positive and negative corpus tests for current versions, allowed formats, other compartments, trash, history, quarantine, unsupported formats, and inaccessible sources.
2. Real AEAD/AAD tests for correct scope and version, plus wrong key, changed object/version/epoch/device/compartment, altered tag, unknown schema, downgrade, replay, rollback, and truncated snapshot; no partial results on any invalid member.
3. Network capture proving protected query, result names/IDs, content, and keys never leave the client; log, analytics, notification, and crash-fixture scans for the same sensitive fields.
4. Device lifecycle tests for new-device rebuild, expired/revoked grants, key rotation, logout, scope switch, offline lease expiry if approved, and the honest stale/offline result label.
5. Rebuild and deletion regressions for update, rename, move, trash, restore, permanent delete, interrupted generation swap, concurrent clear, and migration from server-readable FTS. For a protection or unprotection transition on one file with same-folder siblings, verify reconciliation after success, restart, and failed or interrupted transitions: server FTS must match authoritative state, protected items must be absent, eligible unprotected siblings must remain searchable, and no partial protected generation may be published.
6. Resource tests at each owner-approved cap and one unit above it, parser-bomb/oversize rejection, cancellation, storage-quota failure, query bound, and the accepted p95 build/search/memory measurements.
7. Compatibility tests proving non-protected FTS behavior, authorization, audit, sync, backup/restore, and current bounded protected-search flows remain intact.

Manual acceptance must use disposable accounts, compartments, devices, and data. A document, unit test, local emulator, or hosted CI run alone does not establish production key custody, offline revocation behavior, or physical secure deletion.

## Decisions required before implementation

The owner must approve: the exact initial searchable fields and format allow-list; query normalization, matching, and size limits; whether current-version-only search is sufficient; whether any offline search is permitted and its lease; whether any encrypted index may ever sync between devices; retention and purge timing for derived indexes; the minimum supported device/browser and benchmark fixture; resource caps and p95 targets; and the acceptable leakage from ordinary catalog fetches and encrypted artifact sizes/timing.

Until those decisions are recorded and the acceptance issue is split into a bounded implementation task, Issue #63 remains an architecture/product gate. This proposal authorizes no product code, database change, migration, UI change, deployment, or issue closure.
