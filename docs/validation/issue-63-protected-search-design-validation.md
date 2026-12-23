# Issue #63 protected-search design validation

Historical report started: 2026-12-07

## 2026-12-22 ordinary search filter regression

PR #425 excluded metadata-marked encrypted files from every `/files/search` response. The workspace calls that route for any sort or filter, so ordering a folder by date hid its encrypted files, and the "Criptografados" filter always returned nothing. The exclusion now applies only when the request carries a name predicate (query or extension), and the search form says so.

- `test/issue-63-ordinary-search-http.test.js`: RED on `sortBy=date` before the change; GREEN after it, together with `test/issue-63-fts-search.test.js` (11/11, Node `v24.14.1`, Windows).
- `test/issue-63-protected-local-search.test.js`: added one-above-the-limit coverage for the 4096-row catalog cap and the 4 MiB index cap (behavior already held).
- The p95 target remains unmeasured because the minimum browser/device is not specified.

## 2026-12-16 owner-approved v1 reconciliation

The owner approved the bounded first version in the [2026-12-14 decision](https://github.com/bielxdh3/Root.ark/issues/63#issuecomment-7696130961). Its implementation was merged in [PR #425](https://github.com/bielxdh3/Root.ark/pull/425), present at `Root/main` commit `2676775af084f62aac2b3aa17774e2a3c92b289c`. This section supersedes earlier statements below that the filename-only v1 decisions or implementation authorization were still pending; the dated records remain as history.

| Approved criterion | Current implementation and regression evidence |
| --- | --- |
| Current, verified, non-trashed filenames in the active compartment; metadata-marked encrypted names are protected by default. | `rootark-zk1-opaque-device-delta-sync.js` selects the latest signed revision and preserves logical-trash tombstones for exclusion. `rootark-zk1-protected-local-search.js` checks the grant, device, compartment, epoch, and signed catalog head. Regressions cover a corrupt row past the display cap, multi-revision rename/trash behavior, wrong scope/device, and revoked/stale grants. |
| Protected terms, names, result identifiers, and keys remain local. | `readPrivateListing` receives an empty term from the protected-search caller; the query filters only after local verification. Tests cover literal special characters, a local cache reload, encrypted-only storage, no partial results, and the ordinary HTTP route's exclusion of encrypted-marked names from FTS and fallback search. |
| Literal, case-insensitive NFC matching, maximum 120 UTF-16 code units. | The local search applies NFC normalization and lowercase comparison. Regressions cover decomposed source text, literal punctuation, significant leading whitespace, and the 120/121 UTF-16 boundary. |
| 128 revisions per batch, windows of eight, serialized filename-index JSON capped at 4 MiB before AES-GCM, one plaintext metadata open at a time. | The signed reader processes 128-revision batches with eight-revision progress/cancellation windows. Tests exercise 129 revisions, progress across both batches, cancellation after the first window, rejection of a corrupt row beyond the result cap, and an encrypted 4096-row cache within the 4 MiB payload cap. |
| No results from failed, stale, corrupt, revoked, or cancelled operations. | AES-GCM snapshots bind device/scope/grant/head/generation; signed heads and stored generations are rechecked before results and each page. Regressions cover tampering, wrong keys, epoch/CAS changes, concurrent clear, replaced callbacks, cancellation, and no partial publication. |
| Typo tolerance and content search remain outside v1. | [`docs/architecture/protected-search-advanced-modes-study.md`](../architecture/protected-search-advanced-modes-study.md) compares their security, performance, memory, storage, and engineering costs without implementing either mode. |

The approved p95 filename-query target is below 500 ms on the minimum supported browser/device. That device/browser has not been specified, so p95 performance is **not validated**. No staging, VM, or infrastructure-specific operational acceptance was needed for this evidence checkpoint; the missing device measurement is recorded as a limitation. No live production data, deployment, or issue edit/closure is part of this work.

### Local validation

Product behavior checks use the unchanged application code at `2676775af084f62aac2b3aa17774e2a3c92b289c`; this follow-up updates documentation and adds a regression test for the v1 literal substring contract. No product runtime code changed.

- `node --test test/issue-63-protected-local-search.test.js` — **20 passed, 0 failed**. The new decomposed-Unicode substring and documentation-contract regression was **RED (19 passed, 1 failed)** before the wording correction, then GREEN after it.
- Previously recorded on `c7dd5deb`: `node --test --test-name-pattern='local filename filter caps display|cached local search requires fresh signed catalog' test/issue-65-opaque-device-delta-sync.test.js` — **2 passed, 0 failed**; `node --test test/issue-63-ordinary-search-http.test.js` — **1 passed, 0 failed**; `node --test test/issue-63-browser-result-select.test.js` — **1 passed, 0 failed** in real Edge with the test's loopback CSP fixture. These three checks were not rerun for this documentation-and-test follow-up.
- The HTTP fixture used disposable directories and credentials and cleaned them on completion.

The full project test suite, a full authenticated live-server UI journey, physical-device acceptance, and the p95 measurement were not run in this local checkpoint. Hosted checks for the follow-up PR are reported against that PR's exact head separately; these local results do not substitute for hosted CI.

The earlier dated sections below remain useful only for their named historical baselines and validation gaps.

## 2026-12-12 fixture hardening (consolidation candidates 2 and 3)

- Branch `bielxdh3/gptelson-63-resume-1211` continues the 2026-12-11 follow-up (`8e107ee5`) merged with `Root/main@45c62081`. Test fixtures only: no server route, auth, CI workflow, search policy or FTS5 behavior changed.
- `test/issue-63-real-edge-revision-index.test.js` now bounds the `/json/list` fetch, the WebSocket open and every CDP command (10 seconds each), and rejects pending commands when the socket closes. A silent browser can therefore no longer hold an await past the test timeout and skip the `finally` cleanup that stops Edge and removes the profile.
- OrcAuditor P2 on PR #419: per-step 10-second limits could still add up past the 85-second test timeout. `test/support/edge-cdp-budget.js` now gives every browser wait one shared 60-second deadline (each wait also capped by its own limit and stopped on test abort), leaving room for cleanup. Mocked-clock regressions in `test/issue-63-search-fixture-hardening.test.js` cover cumulative stages, the last poll of a wait, and abort.
- `test/issue-63-ordinary-search-http.test.js` now reports the seeding child's output and the server's exit status plus a bounded output tail when startup fails. The shared helper `test/support/disposable-server-output.js` redacts fixture passwords, the JWT secret, the sandbox and repository paths, including their JSON-escaped forms.
- `test/issue-63-search-fixture-hardening.test.js` adds one regression test per change. With `test/issue-65-edge-devtools-port-readiness.test.js`, 7/7 passed on Windows Node `v24.14.1`; the pre-change fixtures lack the asserted patterns.
- The new diagnostics showed the ordinary HTTP fixture failing at seeding because this worktree has no built `better-sqlite3` binding. This explains the earlier undiagnosed "did not listen" result for this environment. `npm rebuild better-sqlite3` compiled from source and was stopped after 280 seconds while the machine was low on memory. The HTTP, FTS and real Edge runs were therefore not repeated here, and their route and browser acceptance is not claimed.

## 2026-12-11 follow-up: ordinary HTTP and Edge fixtures

- Starting branch and published `Root/main` were both `2c8ec1c048a2ad1ff318597709f6109ea5ba9d7c`; this is after merged PR #409. The task branch was clean before this follow-up.
- The current `test/issue-63-real-edge-revision-index.test.js` reproduced a Windows `EBUSY` opening Edge's `DevToolsActivePort`: it checked for the file and then opened it directly. The existing shared `readEdgeDevToolsPort()` treats `EBUSY` as a transient not-ready state. The fixture now uses that reader, and `test/issue-65-edge-devtools-port-readiness.test.js` has a regression asserting the Issue 63 fixture keeps using it. That assertion failed before the fixture edit and passed after it; all five readiness tests passed.
- The corrected real revision-index Edge run advanced beyond port discovery but timed out at the CDP navigation stage after 85 seconds; the test runner only finished canceling the still-pending test after about 194 seconds. The current replacement-consent Edge run separately timed out during Edge startup before exposing a usable DevTools port (53 seconds). Edge is installed on this Windows machine, but neither run produced browser acceptance. The earlier report's `issue-63-browser-result-select` and `issue-63-browser-catalog-refresh` paths are absent on this current `Root/main`; the current real-browser fixtures are the revision-index and replacement-consent tests.
- The ordinary HTTP test was not rerun. Orca's setup runner's `npm install` remained active in this worktree, and `better-sqlite3` was unavailable, so the disposable HTTP fixture could not be seeded. Its earlier “did not listen” result remains undiagnosed; no route assertion or auth behavior is claimed from this follow-up.
- No server route, auth code, CI workflow, search policy, or FTS5/advanced-filter implementation changed. Issue #63 remains open and its implementation gate remains in force. Remote CI and manual browser/device acceptance were not run.

### Consolidation candidates

1. Route every real Edge fixture through the shared transient-read-safe DevTools port helper; this follow-up fixed the revision-index fixture, and the replacement-consent fixture already uses it.
2. Add bounded CDP command waits and guaranteed cleanup to the revision-index fixture; its current page-control await can outlive the test timeout and delay suite exit.
3. Add sanitized startup/exit diagnostics to the ordinary HTTP fixture so a future run distinguishes a child startup failure from a listener timeout without exposing fixture credentials or environment values.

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
