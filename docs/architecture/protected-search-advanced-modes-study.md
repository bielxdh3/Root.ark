# Protected search: typo tolerance and content search study

**Status:** Design study only. It does not change or extend the owner-approved filename-only v1.

**Decision source:** [Issue #63 owner decision, 2026-12-14](https://github.com/bielxdh3/Root.ark/issues/63#issuecomment-7696130961). The approved v1 remains online, device-local search over current verified protected filenames in the active compartment. Protected queries, names, results, and keys stay on the authorized client.

## Scope

This study compares only two possible later search modes: typo-tolerant filename matching and searching inside file content. Neither mode is implemented or approved by the v1 decision. The existing v1 behavior is a case-insensitive literal substring match, not whole-filename equality: the query and filename are each normalized to NFC and lowercased, then the query is tested with `filename.includes(query)`. Punctuation and whitespace are matched literally.

## Typo-tolerant filename search

### Options and cost

| Approach | Security and privacy | Performance, memory, and storage | Implementation effort |
| --- | --- | --- | --- |
| Bounded edit-distance scan over the decrypted local filename set | Query, names, and scores remain on the authorized device. No new server-visible data is needed. | A cutoff-banded distance check can avoid most work after the allowed edit threshold is exceeded. Cost still grows with the number and length of filenames; working memory is small and no persistent index expansion is required. | Medium. Define the edit unit, threshold, short-query behavior, and deterministic result order. |
| Encrypted local n-gram candidate index | Keeps derived tokens local if the index remains device-bound and encrypted. Clear tokens, query terms, and result names must never enter server logs, telemetry, or request fields. | Can reduce the number of distance checks, but adds per-device index bytes, rebuild work, and more invalidation state. Very short queries have few useful n-grams and need a separate bounded fallback. | Medium to high. Adds token generation, versioning, lifecycle, quota, and rollback cases. |
| Server-side fuzzy matching | Rejected for protected names. It would require protected query text or names to cross the existing server-blind boundary. | Server indexing would add a second copy of sensitive derived data. | Not compatible with v1's trust boundary. |

Before a future implementation, the owner must choose an explicit query mode and decide the maximum edit distance, the minimum useful query length, whether accents and punctuation are significant, the Unicode comparison unit, result ordering, and how ties are handled. Keep the v1 120 UTF-16-code-unit query cap unless a separately approved limit replaces it. Do not silently apply typo tolerance on top of v1 literal matching.

The matching algorithm must operate only on the approved current filename projection after fresh grant, compartment, epoch, signed-head, and device checks. It must return no partial or stale results after revocation, index corruption, or a failed rebuild. Tests should include composed and decomposed Unicode, punctuation, short queries, edits at the threshold and one over it, deterministic ties, cancellation, and an assertion that no query or protected result leaves the client.

## Content search

### Storage and execution choices

| Approach | Security and privacy | Performance, memory, and storage | Implementation effort |
| --- | --- | --- | --- |
| Ephemeral local scan | Fetch and decrypt only current authorized files on the client. Do not send extracted text, query terms, snippets, or result identifiers to the service. | Avoids persistent content-index storage, but repeats fetch, decryption, and parsing work for later searches. Stream or process one file at a time and stop promptly on cancellation. | High. Requires a format allow-list, safe parsers, source verification, and bounded extraction for every supported format. |
| Encrypted per-device content index | Can preserve the server-blind boundary when built only from freshly verified sources and stored under a device-bound authenticated envelope. Clear extracted text and terms remain transient. | Makes repeated searches cheaper but adds ciphertext storage, rebuild and invalidation work, quota behavior, and retention/deletion requirements. Content size can exceed the v1 filename-index budget by a large factor. | High. Adds parser-versioning, source-digest binding, index migration, lifecycle, and corruption/replay cases. |
| Server-side content extraction or search | Rejected for protected content. It would expose plaintext content, query terms, or result data to the service. | Server-side indexes would retain sensitive derivatives outside the authorized device. | Not compatible with the approved trust boundary. |

Any later content-search issue must name supported formats and a byte allow-list, choose whether the index is ephemeral or encrypted per device, define parsing and decompression limits, and set build, query, memory, storage, and cancellation targets. Parsers must not execute document scripts or follow embedded external references. Reject malformed, oversized, encrypted-unsupported, archive, or otherwise unapproved inputs without returning partial matches.

Keep one source plaintext and key in active use at a time. Clear owned byte buffers on success, failure, and cancellation where the platform permits; JavaScript strings and browser storage do not support a guarantee of physical erasure. Do not persist plaintext excerpts, terms, or filenames. If snippets are ever approved, specify their lifetime and clear them on logout, compartment switch, revocation, and source invalidation.

The 4 MiB cap approved for the v1 filename index does not establish a content-index cap. The earlier 64 KiB extraction value was a proposal for content search and remains unapproved. Measure parse/build time, query p50/p95, peak memory, encrypted storage, and cancellation latency on an owner-named minimum browser/device before setting limits. The v1 target of p95 below 500 ms applies to filename search only; the minimum device/browser is not yet specified, so that measurement remains outstanding.

## Recommendation

Keep v1 literal, case-insensitive substring matching on filenames only. Defer typo tolerance and content search until the owner approves the individual behavior and its resource limits in a separately scoped issue. Do not change the v1 server route, corpus, encrypted index format, or query semantics to prepare for either mode.

This is a design comparison, not implementation evidence. No fuzzy-search benchmark, content parser, minimum-device performance measurement, or physical-device acceptance was run for this study.
