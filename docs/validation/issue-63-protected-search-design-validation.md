# Issue #63 protected-search design validation

Date: 2026-12-07

## Reviewed state

- Proposal reviewed read-only at PR #353 head `2eed7879f4444fc6c06c21c2e294b4e784d5b38e`, file `docs/architecture/protected-search-architecture-proposal.md`; PR base SHA reported by GitHub: `cdde98f82cb6cd81573d0aca90d0355db9ce7ba5`.
- Validation checkout: branch `bielxdh3/gptelson-63-validation-owner-1207`, HEAD `3f6382baac2aad0c056d30e8040676e9cfd4d1cb`. Current `origin/Root/main` was `d19617615e92dc3c2a6ada24736fbf63cb28d8b6`; the reviewed search implementation, security contract, and selected tests were byte-identical between these SHAs.
- No changes were made to PR #353 or existing architecture/acceptance-criteria files. This report is evidence only; it does not approve implementation or satisfy Issue #63's owner decisions.

## PR #365 publication snapshot

- At PR #365 HEAD `fad642f382db6e509fb5f563d7c5f7cb1e99941a`, GitHub reported base `Root/main` at `9d1f9a6b90748a665b25dd2370eea75030e3e823`; the live remote branch and assigned worktree head matched those refs when checked. The commit adds only this report, and the reviewed search source and focused-test files are unchanged from its parent `3f6382baa2c2aad0c056d30e8040676e9cfd4d1cb`.
- No formal PR reviews or inline review threads were recorded at that check. Exact-head hosted `CodeQL` (run `47893726102`) and `Dependency Review` (run `47893726081`) succeeded. `Security Regression` (run `47893726336`) was still in progress, including Windows mandatory release gates, Ubuntu full validation, and both Windows canonical shards; hosted validation was therefore incomplete.
- This publication check does not satisfy the owner decisions or manual and operational gates listed below. Issue #63 remains open, and implementation remains deferred pending the required product decisions.

## Verdict

**Approved with reservations** as a proposal for continued owner review. The proposal keeps protected search client-side, treats resource values as candidates, records missing owner choices, and explicitly grants no implementation authority. The open reservations below must be resolved before an implementation issue or a broader product claim.

## Confirmed evidence

- `repositories/fileSearchIndexRepository.js` stores basename strings in SQLite FTS5, quotes query text as a literal phrase, and excludes entries marked protected during `syncFolder`. `repositories/encryptedFilesRepository.js` clears affected folder index rows in the same database write transaction when encrypted-file metadata is replaced. The `/files/search` server path applies normal permission, trash, expiry, and visibility checks after candidate selection.
- The protected index helper in `public/client/rootark-protected-index.js` encrypts metadata with AES-GCM and binds object, version, key epoch, and compartment identity. Its `searchableValues()` recursively considers all string and number leaves; the proposal correctly warns future callers to build an approved field projection and never pass raw catalog metadata.
- Focused tests passed: **26/26** across `test/issue-63-protected-local-search.test.js`, `test/issue-63-fts-search.test.js`, and `test/issue-63-encrypted-index-invalidation.test.js`. Coverage includes local encrypted persistence and no plaintext outbound search, stale signed-head denial, protected-name FTS exclusion, literal FTS queries, and transactional index invalidation/rollback.
- The focused test run initially could not load `better-sqlite3` because the worktree had no dependencies. One lockfile-based `npm ci` completed (284 packages, 0 reported vulnerabilities), after which the same focused test command passed. No package-lock changes resulted.

## Reservations

1. **Clarify which encrypted filename class is server-readable.** In `server.js`, `/files/search` receives `q` as a GET query parameter; `listSearchVisibleFiles()` excludes entries with encrypted-file metadata from FTS but then deliberately retains their stored basenames as candidates; `filterSearchResults()` still compares `q` with every returned `file.name`, and `buildVisibleFileEntry()` includes that name in the response. This is confirmed behavior for the existing generic route, but the source does not establish whether those legacy encrypted-file records belong to Issue #63's protected corpus. The proposal should make that classification explicit. If they are protected under #63, FTS exclusion alone does not protect query or filename privacy; if they remain server-readable legacy data, the new protected search UI and query must remain isolated from `/files/search`.
2. **Refresh the proposal's review baseline when next authorized.** The proposal text names `Root/main` `3f6382ba`, while the PR currently targets `Root/main` at `cdde98f8` and the local remote-tracking `Root/main` has advanced to `d1961761`. This does not change the design analysis, but the baseline label is stale for the current review state.

## Validations and limits

- Source and test-path review at the SHAs above; selected protected-search tests passed 26/26.
- No application build, live server, browser/Edge, manual account/device, or production test was run. Hosted CI was not independently queried during this review; PR #353 remains governed by its own exact-head checks and review gate.
- No implementation, owner-policy, offline, cross-device, deletion, performance, or production custody decision was validated. Keep Issue #63 open and implementation deferred until those decisions are recorded in a separate authorized task.

## Next step

Resolve the legacy encrypted-filename classification and refresh the design baseline in a later authorized documentation update. Then create a separately scoped implementation issue only after the owner approves the corpus, query/privacy, lifecycle, offline/device policy, and resource bounds.
