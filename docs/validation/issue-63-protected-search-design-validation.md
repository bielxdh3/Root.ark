# Issue #63 protected-search design validation

Date: 2026-12-07

## 2026-12-11 exact-head regression check

- The published checkpoint branch `bielxdh3/gptelson-root63-ready-backlog` was at `5224d0c258868995fbc7364dc1adda5e7f096efd`; PR #409 merged it through `4df7f47b63239ba2fb20f5832397d02b1852e572`. Its only checkpoint commit records this validation map, and the checkpoint is already contained in published `Root/main` at `2c8ec1c048a2ad1ff318597709f6109ea5ba9d7c`. This worker branch began at local `28747c6ebdac873650e2d5a3c6193824e7cc9985` and was fast-forwarded to that published base before validation.
- On Windows Node `v24.14.1`, `test/issue-63-protected-local-search.test.js` and `test/issue-63-local-content-batch.test.js` passed **32/32**. This includes the empty server-side search-term assertion and protected content search using local matching.
- After `npm rebuild better-sqlite3` succeeded, `test/issue-63-fts-search.test.js` and `test/issue-63-encrypted-index-invalidation.test.js` passed **12/12**. These exercise the existing ordinary-name trigram index, protected-row exclusion, hostile literal queries, reconciliation, and metadata-update invalidation.
- `test/issue-63-ordinary-search-http.test.js` seeded its disposable SQLite fixture but failed before issuing requests because its disposable server did not listen. The HTTP route's match, miss, and anonymous-denial assertions therefore remain unverified on this worktree. The two real Edge browser tests, `test/issue-63-browser-result-select.test.js` and `test/issue-63-browser-catalog-refresh.test.js`, each timed out at 40 seconds.

No product code, search policy, or FTS/advanced-filter behavior changed in this checkpoint. Remote CI and current-owner browser/device/operational acceptance remain unconfirmed. The unresolved owner decision about whether legacy encrypted-file names on `/files/search` are server-readable or protected remains as described below; this check does not change that route or claim broader protected-search acceptance.

## 2026-12-10 acceptance map

This current checkpoint supersedes the branch and `Root/main` snapshots in the historical sections below. The task branch and published `Root/main` were both `5978eb7a252f4f35db7193ebed0770f0b410a228` when checked. Issue #63 remains open. PR #353 (architecture proposal) and PR #397 (search and related regression tests) are merged; both are evidence for the boundaries below, not authorization for general protected search. The repository had no open pull requests at this check, so no equivalent open #63 PR was present.

### Boundary and evidence map

| Surface | Current behavior and evidence | Acceptance state |
| --- | --- | --- |
| Ordinary filename search | The SQLite FTS5 index covers server-readable basenames. Search still runs the existing visibility checks and literal substring filter. `test/issue-63-fts-search.test.js` covers FTS matching, folder scope, literal hostile input, protected-row exclusion, and reconciliation; `test/issue-63-ordinary-search-http.test.js` covers authenticated match/miss and anonymous denial. | Existing behavior only. FTS and HTTP tests were not rerun on this checkpoint because the native `better-sqlite3` module is absent from this checkout. |
| Legacy encrypted-file names on `/files/search` | `listSearchVisibleFiles()` excludes metadata-marked encrypted names from FTS rows, then deliberately retains those files as candidates; `handleFileSearch()` receives `q` in the ordinary GET route and filters candidate names. This is existing generic-search behavior. | Owner must classify these legacy records as server-readable names or part of the protected corpus before changing this route or claiming it satisfies protected-query privacy. This PR leaves it unchanged. |
| Protected local index and query | Protected local search authenticates the signed listing, opens only locally with the supplied key, and compares the term locally. The listing reader is called with an empty search term. After correcting the isolated source copy to include the batch search's imported preview helper, the focused run of `test/issue-63-protected-local-search.test.js` and `test/issue-63-local-content-batch.test.js` passed **32/32** on Node 22.23.5 in a network-isolated container with a read-only source mount and bounded temporary storage/resources; the initial incomplete copy failed before that file reached its assertions. | Existing local boundary has focused regression evidence. This does not approve a broader searchable corpus or offline behavior. |
| Browser result flow and actual HTTP/FTS integration | Repository tests cover browser selection and the ordinary HTTP path, but neither browser execution nor the FTS HTTP test was run for this checkpoint. | Current-owner browser/device acceptance and exact-head FTS/HTTP validation remain open. |

The protected-query checks above prove local behavior for the covered client paths; they do not resolve the legacy encrypted-name classification or establish a policy for every route. Do not send protected query text to `/files/search`, and do not widen its encrypted-name behavior as part of this acceptance update.

### Owner decisions required before a broader implementation issue

These remain explicit owner choices, not defaults supplied by this report:

1. Protected corpus: searchable fields and file-format allow-list, including whether legacy encrypted-file names belong to the protected corpus.
2. Query policy: supported matching modes, normalization, length bounds, and the accepted query/result leakage budget.
3. Offline authorization: whether offline search is permitted, its lease/freshness rules, and what cached results may remain visible.
4. Device behavior: whether indexes remain device-local or may transfer, and the authorization and revocation rules for any transfer.
5. Index lifecycle: key/envelope and version binding, rebuild and invalidation events, deletion/retention semantics, and treatment of history, trash, and revoked devices.
6. Resource and acceptance bounds: maximum index size, work/time and memory limits, performance targets, and owner-run browser/device/operational checks.
7. Separate implementation authorization with a scoped issue, threat model, acceptance criteria, and regression plan.

No product policy or route behavior is changed by this map. Keep Issue #63 open until its owner decisions and the implementation and manual acceptance gates are recorded. The next eligible step is owner resolution of the numbered choices; the validation evidence alone does not close the plan-tree item.

## Reviewed state

- Proposal reviewed read-only at PR #353 head `2eed7879f4444fc6c06c21c2e294b4e784d5b38e`, file `docs/architecture/protected-search-architecture-proposal.md`; PR base SHA reported by GitHub: `cdde98f82cb6cd81573d0aca90d0355db9ce7ba5`.
- Validation checkout: branch `bielxdh3/gptelson-63-validation-owner-1207`, HEAD `3f6382baac2aad0c056d30e8040676e9cfd4d1cb`. Current `origin/Root/main` was `d19617615e92dc3c2a6ada24736fbf63cb28d8b6`; the reviewed search implementation, security contract, and selected tests were byte-identical between these SHAs.
- No changes were made to PR #353 or existing architecture/acceptance-criteria files. This report is evidence only; it does not approve implementation or satisfy Issue #63's owner decisions.

## PR #365 publication snapshot

- At PR #365 HEAD `fad642f382db6e509fb5f563d7c5f7cb1e99941a`, GitHub reported base `Root/main` at `9d1f9a6b90748a665b25dd2370eea75030e3e823`; the live remote branch and assigned worktree head matched those refs when checked. The commit adds only this report, and the reviewed search source and focused-test files are unchanged from its parent `3f6382baac2aad0c056d30e8040676e9cfd4d1cb`.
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
