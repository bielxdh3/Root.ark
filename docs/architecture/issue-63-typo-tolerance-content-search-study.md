# Issue #63: typo tolerance and protected-content search study

**Status:** Study only. This note compares future options; it does not change the approved search behavior or authorize product implementation.

**Baseline:** `Root/main` at `6402a6724772cc166bac20a148660f041f6c8704` (2026-12-14). See the [owner decision](https://github.com/bielxdh3/Root.ark/issues/63#issuecomment-7696130961), the [protected-search architecture proposal](protected-search-architecture-proposal.md), and the [verified catalog search slice](../security/issue-63-verified-catalog-local-filter.md).

## Approved boundary

The first approved release searches protected **filenames only**, online, on the authorized device. Its index is encrypted per device and covers current, verified, non-trashed files in the active compartment. Encrypted-name markers are protected by default. Query text, decrypted names, protected results, and keys stay on the client. Offline search and cross-device index transfer are not approved. Server-side SQLite FTS5 remains limited to names readable by the server.

The approved name query is literal, case-insensitive, NFC-normalized, and limited to 120 UTF-16 code units. Approved name-search bounds are 128 revisions per batch, a 4 MiB serialized index, progress and cancellation every eight revisions, one active source lookup and one plaintext/CEK at a time, and a p95 local search target below 500 ms. The minimum device/browser is still to be specified. **Typo tolerance, content search, and content-extraction limits are outside this release.** These name-search bounds do not establish content-search limits.

## Relevant existing slices

- `docs/architecture/protected-search-architecture-proposal.md` separates server-readable FTS from the client index and describes index encryption, freshness, lifecycle, and acceptance gates.
- [The protected metadata-index primitive](../../public/client/rootark-protected-index.js) recursively checks string and number metadata values; it is not a tokenizer or full-text engine and must not be handed an unreviewed catalog or content object.
- [The protected IndexedDB store](../../public/client/rootark-protected-store.js) encrypts records, but its list path loads all records and decrypts them together. That pattern does not establish that an all-files content index will fit device memory.
- A separate [development text-search flow](../../public/client/rootark-zk1-protected-text-batch.js) searches only explicitly selected, signed revisions. It processes at most eight at a time, uses a fresh verified ciphertext read and one CEK/plaintext at a time, and returns local excerpts. Its optional revision snapshot is encrypted locally and bounded by the existing implementation's 128-row, 64 KiB per-text, and 4 MiB serialized limits. This limited development flow is evidence for an approach, not general content-search approval or production acceptance.

At the development slice's individual maxima, 128 texts of 64 KiB each total 8 MiB before JSON and metadata overhead. A 4 MiB serialized snapshot therefore cannot hold every maximum-sized combination. A future general index needs its own measured corpus and limits; it cannot infer capacity from the revision count alone.

## Typo tolerance for protected filenames

| Approach | Effect on the device-local boundary | Resource and engineering tradeoff |
| --- | --- | --- |
| Keep literal matching (approved baseline) | Query and matches remain local; no additional spelling-derived state or exposure. | Lowest cost and deterministic behavior. It does not find misspellings. |
| Bounded edit-distance scan over freshly verified names | Runs after the same authorization, freshness, and compartment checks; adds no server query and can avoid a new persistent index. | Query work grows with candidate count and string length. Define the edit unit, distance threshold, Unicode/case-fold behavior, and ranking before implementation. Short, already bounded name lists may make this the least costly fuzzy option, but that must be measured. |
| Local character n-gram index | Candidate generation remains on-device if postings and query terms never leave it; at-rest postings must be encrypted and scoped to the authorized device and compartment. | Faster candidate lookup on larger corpora, with more postings, build/update work, storage, and schema lifecycle. It carries more derived lexical structure into the unlocked client's process and may create false positives. |
| On-device spell-correction model | Avoids sending protected names or queries to a remote service only if the model and all inference remain local. | Model size, RAM, CPU/battery, language coverage, nondeterminism, and update effort are disproportionate for the current bounded filename scope. Remote correction is incompatible with the approved boundary. |

If typo tolerance is considered later, a bounded local edit-distance pass is the simplest first candidate to benchmark; retain exact matches ahead of approximate results and label approximate matches clearly. The current literal rule remains the only approved behavior. Any fuzzy mode needs explicit decisions for transpositions, accents, scripts, short names, false positives, and whether matching applies to filename tokens or the entire basename.

## Protected-content search approaches

| Approach | Boundary and freshness | Performance, memory, storage, and effort |
| --- | --- | --- |
| On-demand scan of an explicit selection | The authorized client fetches only user-selected, current revisions after the signed grant/catalog checks, decrypts locally, extracts an approved text format, searches transiently, then clears what it can. It adds no persistent content index and leaves the query, content, results, and keys local. | Smallest persistent footprint and simplest lifecycle. Repeating searches repeats source reads, decrypt, and extraction; latency and network use scale with bytes and selected files. Parsing hostile or oversized files still needs strict format, time, and byte limits. |
| Per-device encrypted snapshot of extracted text | The client builds a local encrypted generation from freshly verified eligible files. Search decrypts only on the authorized device; the service receives no terms or results. Each entry must bind to source identity/version/digest, compartment, device/key epoch, and parser/index version using the approved envelope/AAD contract. | Reduces repeated extraction but adds a full initial read, rebuild/update work, persistent sensitive derived data, quota handling, generation swaps, and deletion/revocation lifecycle. Decrypting a large snapshot at once can cause high heap use; bounded segments and atomic publication would need design and validation. |
| Per-device encrypted token or posting index | Tokenization and query evaluation remain local; postings and term statistics are encrypted at rest and never uploaded. | Can reduce query work versus scanning stored text, but postings can exceed source text size and reveal term frequency/relationships to a compromised unlocked client. Tokenization, phrase behavior, fuzzy lookup, Unicode, version migration, and incremental deletion add substantial complexity. |

The first approach is the lowest-cost future experiment if a separate issue authorizes content search over a small format allow-list. A persistent snapshot or posting index is justified only if measurements show repeated on-demand scans miss an approved latency target and the owner approves the additional at-rest data and lifecycle. This recommendation is not approval to add content search.

Server-side plaintext FTS or a service that receives protected content, terms, or result identifiers is not a viable option under the approved zero-knowledge boundary. Searchable encryption hosted by the service is also outside this approval: even without plaintext, query, access, equality, frequency, and result patterns need a separate leakage analysis and conflict with the current client-only query/result decision.

## Security and privacy constraints for any later proposal

- Reuse the existing authenticated device, signed source, compartment, key-epoch, and envelope/AAD contracts; do not treat a local index hit as authorization. Revalidate the source head and grant before presenting or acting on a result.
- Index only explicitly approved current, verified, non-trashed material in the active compartment. Exclude history, trash, quarantine, archives, unsupported formats, and other compartments unless a later owner decision names them.
- Keep terms, extracted plaintext, snippets, result identifiers, and keys out of requests, URLs, telemetry, analytics, logs, clipboard reporting, crash reporting, and server-readable storage. Clear result views on cancellation, scope change, logout, revocation, and source invalidation where the platform permits.
- Treat encryption at rest as protection for stored bytes only. An unlocked browser process, malicious same-origin script, extension, compromised device, or person viewing the screen can access plaintext while search runs. JavaScript strings and flash storage cannot promise deterministic physical erasure.
- A content parser is a new attack surface. Any future format allow-list must prohibit remote resource fetches and active execution, and bound decompression, bytes, pages/records, CPU time, and memory. Unsupported, malformed, stale, or partially verified sources must not yield partial results.
- Keep server FTS limited to permitted server-readable basenames. Do not widen the generic metadata search helper by passing it raw content or unreviewed metadata.

## Measurement requirements

No benchmarks or real-content extraction were performed for this study. A future implementation issue should require the following on a named minimum supported browser/device, using synthetic, disposable fixtures rather than user files:

1. **Corpus:** file counts and size distribution; approved content formats; languages and scripts; Unicode and normalization cases; query lengths; representative exact, misspelled, phrase, and multi-term queries. Include typo categories such as insertion, deletion, substitution, and transposition, with measured precision/recall and false-positive rates.
2. **Latency:** p50/p95 query latency after unlock; source fetch, verification, decrypt, parse, initial index-build, incremental update, and full rebuild time measured separately. The approved `<500 ms` target is for the name-search baseline only; content requires its own owner-approved target and conditions.
3. **Resource use:** peak JS heap during build and query, maximum concurrent plaintext/CEK, encrypted and serialized index bytes, browser storage quota failures, CPU/battery cost, cancellation latency, and cost of source churn. Measure one unit below, at, and above every proposed cap.
4. **Privacy and lifecycle:** capture network requests and inspect diagnostics to prove terms, content, keys, excerpts, and protected result identifiers stay local. Exercise source changes, rename/move, protection changes, trash/restore/delete, revocation, logout, scope switching, stale/corrupt indexes, quota failure, interrupted rebuild, parser refusal, and cancellation with synthetic data.
5. **Comparisons:** run the same fixtures against literal filename search, bounded edit-distance, and any proposed n-gram method; for content, compare on-demand extraction with any encrypted snapshot/posting design. Record completeness as well as latency so an over-limit corpus is not silently reported as fully indexed.

## Open questions and uncertainty

- The minimum browser/device and representative corpus distribution are not named, so no local latency or memory claim is supportable yet.
- The 4 MiB and 128-revision name-search bounds are approved for the filename release; a general content corpus, extraction formats, per-file text limit, total stored-text limit, and rebuild policy are not approved.
- The development selected-revision flow does not establish broad source discovery, automatic key provisioning, production parser safety, cross-device transfer, offline search, or operational acceptance.
- The tradeoffs above are architectural estimates, not benchmark results. Search semantics for typos, supported content formats, retention/deletion timing, and the acceptable residual local-device risk require a separately scoped owner-approved decision before implementation.

## Study conclusion

Preserve the approved literal, online, device-local filename search as-is. If a later task authorizes typo tolerance, benchmark a bounded edit-distance scan before adding a second persistent index. If a later task authorizes general content search, first measure a bounded on-demand client scan against an owner-approved format allow-list; adopt persistent encrypted postings only if measured performance requires them and the owner approves the extra sensitive derived state and lifecycle. No implementation, flag, prototype, data extraction, or implementation-lane edit is authorized by this note.
