# Root.ark Plan Tree

Last reconstructed: 2026-07-25 (historical baseline)
Latest application-code snapshot for this closure: 2026-10-16 after PR #201 merged at `341804fa2bfd02dcd50f2d1bde560cb677fc27fd`. The [2026-10-16 pre-publication snapshot](validation/2026-10-16-rootark-prepublication-closure.md) records GitHub state and validation evidence queried after PR #199; it is historical and does not describe PR #201 or later commits. Track the final exact `Root/main` SHA and local validation for the documentation-only closure publication in the [final closure PR #202](https://github.com/bielxdh3/Root.ark/pull/202).

Repository: bielxdh3/root.ark

## 2026-12-28 Issue #472 account-private file and folder candidate

- **[IMPLEMENTATION / HOSTED CI VERIFIED]** PR #473 adds cross-account privacy gates for admins and `manageUsers`, opaque pending-approval identifiers, denial of cross-account password/2FA resets, a retained-owner guard for deleted-name recreation, a whole-instance backup-download denial, and sharing-safe file moves. Shared-group membership can no longer expand after an owner references the group in a file, folder, or account-wide share. Empty-trash management now processes only items visible to the caller and rechecks visibility before mutation. Ownerless records retain the current account-manager policy.
- **[ROUTE INVENTORY]** [`issue-472-personal-space-privacy-inventory.md`](validation/issue-472-personal-space-privacy-inventory.md) maps file, folder, pending, trash, WebDAV, share, group, audit, analytics, quarantine, backup, and account-administration surfaces to their current service and route gates.
- **[FOCUSED LOCAL VALIDATION]** The isolated group-membership route regression passed 1/1; the issue #472 UI regressions passed 4/4; JavaScript syntax checks and `git diff --check` passed. The issue integration test and focused trash-route test both hit the Windows chunk-staging ACL preflight before their assertions; no local server assertions are claimed and no broad local suite was run.
- **[EXACT-HEAD HOSTED VALIDATION]** At application code head `94b2e2fe5571f21dc23a1cf85878e37331bacea3`, Security Regression run [52332368635](https://github.com/bielxdh3/Root.ark/actions/runs/52332368635) passed Ubuntu full validation, both Windows canonical shards, Windows mandatory release gates, and both Windows aggregators. Dependency Review, CodeQL, ZK-1 Disposable PostgreSQL 18, ZK65 Provider and Android, and Issue 242 WebRTC also passed on that head. The Windows privacy assertions had been rate-limited with HTTP 429 after sharing tests reused one loopback IP; the disposable #472 fixture now sets `ROUTE_RATE_LIMIT_MAX=10000`. No application rate-limit configuration or privacy assertion changed.
- **[PR #477 IMPLEMENTATION / EXACT-HEAD HOSTED CI VERIFIED]** PR #477 extends #473 with SQLite persistence for account-wide shares and folder group grants. Legacy account shares import once during SQLite startup after schema migrations and successful user bootstrap, before requests are accepted. If an empty SQLite install rejects startup because no user is configured, the account-share marker is not written and `db:migrate-json` remains available; whole-restore startup defers the import until its final acknowledgement. After the marker exists, SQLite remains authoritative and stale JSON cannot reintroduce a revoked share. Empty account stores write an empty marker without acquiring the Windows ACL-protected JSON audit lock, and the startup regression waits for the listener before checking imported or revoked state. Migration 14 remains forward-only: existing folder rows receive no group grant and nothing is backfilled from `folders.json`, so stale data cannot resurrect a revoked folder share. Owners must re-share only when access is still intended; negative regressions verify both default denial and recovery through the JSON migration script after a rejected startup. At application-code/test head `61427f885da450c43778fd4aa1eda440aebb51e0`, Security Regression run [52759393884](https://github.com/bielxdh3/Root.ark/actions/runs/52759393884) passed Ubuntu full validation, both Windows canonical shards, Windows mandatory release gates, and the complete canonical-tests aggregator. Dependency Review [52759393880](https://github.com/bielxdh3/Root.ark/actions/runs/52759393880), CodeQL [52759393852](https://github.com/bielxdh3/Root.ark/actions/runs/52759393852), ZK-1 Disposable PostgreSQL 18 [52759393887](https://github.com/bielxdh3/Root.ark/actions/runs/52759393887), and Issue 242 disposable WebRTC [52759393954](https://github.com/bielxdh3/Root.ark/actions/runs/52759393954) also passed.
- **[LIMITATIONS]** Approvers can still see the number of opaque pending entries; administrative quarantine metadata on the earlier PR #473 branch still included uploader, folder ID, size, reason, scan result, and timestamp until PR #483; manager operations on ownerless records and instance backup restore remain. Duplicate-name existence behavior still requires separate exact-head validation.

- **[PR #483 IMPLEMENTATION / EXACT-HEAD HOSTED CI VERIFIED]** PR #483 implements the 31/12 owner decision for quarantine administration: administrators and managers receive only quarantine ID, reason, size, and timestamp for other accounts' items, while the uploader keeps the safe own-item view and receives a hold notice on rejected simple, chunked, and WebDAV uploads. Quarantine/scan/deletion audit reads redact uploader, target, filename, folder, extension, and free-text details for non-uploaders, including filtered logs, summaries, and exports. The admin quarantine table and delete dialog expose only held status, reason, date, size, and delete, and admin-screen filler/help/normal-status copy and nested fieldset/table borders were removed. New real-server privacy regressions, upload-notice assertions, and a real-Edge 1280/375 screenshot test were added. At application/test head `8faddd1b7348c9af849e9de999db1c7ad08ef588`, Security Regression run [53126649202](https://github.com/bielxdh3/Root.ark/actions/runs/53126649202) passed Ubuntu full validation, both Windows canonical shards, complete canonical tests, Windows syntax/tests, Windows mandatory release gates, and app/WebRTC checks; Dependency Review [53126649285](https://github.com/bielxdh3/Root.ark/actions/runs/53126649285), CodeQL [53126649231](https://github.com/bielxdh3/Root.ark/actions/runs/53126649231), and Issue 242 WebRTC [53126649177](https://github.com/bielxdh3/Root.ark/actions/runs/53126649177) also passed, and the four `rootark-issue-472-admin-quarantine-ui` captures were uploaded. No local tests, builds, or dependency installation were run in this worker.

- **[PR #477 MERGED / FOLLOW-UP]** PR #477 is on `Root/main` as `44bc12c9`. A follow-up PR extends the same issue: backup responses (`GET /backups`, `/backups/latest-status`, creation, restore, and deletion) omit stored metadata such as archive paths and pending restore entries, and the workspace offers a folder's access control only to the account that may change its sharing. Regressions cover the backup response view and the folder access visibility; exact-head CI and OrcAuditor review remain external gates for the new head.

**NEXT:** Verify exact-head CI for the follow-up PR and request `/orcauditor review`. Do not close Issue #472; the owner decides on the remaining documented limitations.

## 2026-12-23 Android CodeQL alerts #627–#630 (related to Issue #400)

- **[IMPLEMENTATION CANDIDATE]** The Android owner-package import now rejects non-content, app-owned, private-path, and traversal URIs before `ContentResolver` access. Picker results produce one login transition regardless of the returned status; the document result does not authenticate the account. The owner-floor process guard uses an explicitly closable single permit and its close is idempotent.
- **[REGRESSION COVERAGE ADDED]** JVM tests cover unsafe URI forms, picker cancel/success/read-failure outcomes, and owner-floor permit release. Local Android execution is unavailable in this worker because the checkout has no Gradle wrapper or installed Gradle/Android SDK; no local test result is claimed.
- **[HOSTED VALIDATION PENDING]** The Android focused JVM workflow and CodeQL analysis must confirm the exact PR head. Alerts #627–#630 remain open on `Root/main` until a verified fix reaches the default branch; none was dismissed or edited here.
- Issue #400 was read as related security-audit context and was not edited or closed.

**NEXT:** record exact-head Android JVM and CodeQL results after the PR checks complete; mark this candidate complete only after both are verified.

## 2026-12-16 Issue #63 owner-approved protected-search v1

The owner approved the bounded filename-only v1 in the [2026-12-14 Issue #63 decision](https://github.com/bielxdh3/Root.ark/issues/63#issuecomment-7696130961). Its implementation is present on published `Root/main` at `2676775af084f62aac2b3aa17774e2a3c92b289c`, merged through [PR #425](https://github.com/bielxdh3/Root.ark/pull/425). This supersedes earlier historical entries that described v1 owner decisions or implementation authorization as pending.

- **[V1 IMPLEMENTED / TESTED]** Protected filename queries remain on the authorized client, with a device-bound AES-GCM index, signed-head revalidation, current/latest non-trashed entries, literal NFC matching, and the approved 128-revision batches, eight-revision windows, and 4 MiB serialized JSON payload cap before encryption. Server FTS remains limited to server-readable names; encrypted-marked names are excluded from `/files/search`.
- **[DOCUMENTED]** [`protected-search-architecture-proposal.md`](architecture/protected-search-architecture-proposal.md) records the accepted v1 and its evidence. [`protected-search-advanced-modes-study.md`](architecture/protected-search-advanced-modes-study.md) studies typo tolerance and content search without implementing them. [`issue-63-protected-search-design-validation.md`](validation/issue-63-protected-search-design-validation.md) maps the approved criteria to current code and tests.
- **[LOCAL VALIDATION]** Protected-index tests: 19/19; signed-reader batch/cache subset: 2/2; ordinary-search HTTP/FTS route: 1/1; real-Edge protected-result selection under CSP: 1/1. These ran on the unchanged `2676775` application code.
- **[NOT VALIDATED]** The approved filename-query p95 target is below 500 ms, but the owner has not specified the minimum browser/device. No real-device measurement or manual device acceptance is claimed; these remain recorded limitations, not extra staging/VM/production gates for this task.
- Issue #63 remains open for the owner to close; this checkpoint does not edit or close it. Any future typo-tolerant or content-search implementation needs its own owner-approved scope and acceptance issue.

**NEXT:** finish hosted CI and OrcAuditor review for the v1 evidence update, then the owner decides whether to close Issue #63. Keep fuzzy matching and content search deferred until a separately scoped decision.

## 2026-12-06 Issue #66 CFAPI callback checkpoint

- `cfapiConnect` now registers the shared `FETCH_DATA` and `CANCEL_FETCH_DATA` callbacks instead of an empty callback table. `FETCH_DATA` returns a failed `TRANSFER_DATA` completion with a null buffer; this is fail-closed wiring and does not implement hydration.
- The disposable callback ABI fixture now exercises the same callback implementation. `git diff --check` passed. The C++ fixture was not run because the available Docker engine is Linux and no MSVC/Windows SDK is installed; no native sync root was registered.
- Issue #66 remains incomplete. `cfapiConnect` still has no product runtime call site; Windows 10 CFAPI acceptance, independent operator/root enrollment and R1 custody, durable cold recovery, pin/eviction lifecycle, and physical power-loss validation remain open.

## 2026-12-16 Issue #67 protected-recovery implementation candidate

- Implementation commit `9cc0241a4b212bfcfd7cea29b62aaefe16336aa6` on `bielxdh3/deb-root67` adds the bounded pause-review CLI/API, explicit service-computed retention status, expiry/pruning audit, and restore-operation audit assertions. Test-hygiene follow-up `7eb3407778dafc340f21b5de1ddd96fe70c7c12f` removes a credential literal from a test assertion. The branch is based on `Root/main` `2676775af084f62aac2b3aa17774e2a3c92b289c`; issue #67 remains open.
- All six issue acceptance criteria have source-level coverage in the candidate, as mapped in [`2026-12-07-issue-67-acceptance-evidence.md`](validation/2026-12-07-issue-67-acceptance-evidence.md). The four focused suites passed at the exact implementation/test tree (180 pass, two Windows-only skips); syntax checks and `git diff --check` passed. The full hosted matrix at code head `5e27fc37` passed, including Windows mandatory release gates (21 passed, 0 blocked, 0 failed), both Windows canonical shards, Windows syntax/tests, Ubuntu full validation, CodeQL, and dependency review.
- PR #429's OrcAuditor P2 follow-up stores a bounded pause-review summary or explicit unavailable marker in the same durable transaction as each new pause, reports `evidenceAvailable: false` when legacy pauses have no remaining evidence, and clears the summary when resume removes the pause. The regression was reproduced first (0 reported events after pruning instead of 2); the current regression and related local suites pass (80 pass, two Windows-only skips), with syntax and diff checks clean. The historical-restore suite was not run locally because it invokes SQLite.
- PR #429's Windows release-gate failure was a real disposable-fixture journal replacement bug: the stat-identity check allowed changed journal bytes to be overwritten. Code commit `5e27fc37` also binds each journal update to the exact prior record; the regression confirms the foreign replacement and original journal bytes are preserved. The focused local fixture suites passed (32 passed, 2 Windows-only skips, 0 failed).
- PR #429's lower-limit pause-review follow-ups preserve the complete live device event window (`599ed0fa`) and mark legacy evidence unavailable when persisted per-object counts exceed the device total (`c761c4d`). The regression covers reopening after lowering the threshold and reading an older paused store with a clipped event list through the `review-pause` CLI. At exact code head `c761c4d`, hosted run [49956651222](https://github.com/bielxdh3/Root.ark/actions/runs/49956651222) passed Ubuntu full validation, Windows syntax/tests, both Windows canonical shards, complete canonical tests, and mandatory release gates (21 passed, 0 blocked, 0 failed); signed-history on both platforms, WebDAV, Kotlin, PostgreSQL, CodeQL, and dependency review also passed. Conditional P2P and dependency-review checks were skipped. The focused local test could not load because this worktree lacks `express`; `node --check` for both changed JavaScript files and `git diff --check` passed.
- PR #429's per-object limit follow-up is code commit `f83648cea1242fbda1c2dbe9bdc8bb3e717d5fea`, on top of merge commit `4e725070075fead32e51e817c1a0d826cb28b213` bringing in `Root/main` `1ac624c4e703d611886b6bb32e966263cb3c1d77`. Reopening with a lower `maxPerObject` now preserves the full active per-object event window for the pause summary. The route-to-CLI regression failed first on the prior code (device total 5, object count 3) and passed after the fix (both 5). The full local suite was not run; a related-file run with the redirected disposable fixture root stopped at the ACL preflight (`Untrusted principal can replace chunk staging path`) before those fixture tests reached assertions. Hosted CI for code head `f83648ce` was queued at this checkpoint; no green result is claimed here.
- Recovery state is still on the application sync store; per-device thresholds, no aggregate byte quota, no independent off-host copy, no anti-rollback floor, and no physical power-loss evidence remain explicit limits. Under the owner task's evidence rule, these are recorded limitations rather than staging, VM, infrastructure, or operational-acceptance blockers.

## 2026-12-21 Issue #67 session provenance follow-up

- Pause state and recovery audit records now preserve the server-authenticated `sessionVersion` epoch with the originating device. The value is non-secret account revocation metadata; the current authentication contract does not issue a unique per-login session ID.
- RED/GREEN unit validation passed 4/4 in `test/issue-67-session-provenance.test.js`; `node --check` and `git diff --check` passed. Route regressions were added for pause state and restore audit persistence, but local route validation is pending because offline `npm ci` could not find cached `zip-stream@7.0.5`. No Docker or database test was run.
- Existing defaults remain 24 hours / 32 versions per object / 200 operations per device / 16 per object per 10 minutes. Ordinary sync clients cannot erase protected history; this does not add independent off-host custody, anti-rollback, or physical durability evidence.
- **NEXT:** complete exact-head hosted CI and one OrcAuditor review for the current source change; retain off-host custody, anti-rollback, and physical durability as separate operational acceptance work.

PRs #195–#201 are merged. This milestone includes the aggregate chunk-upload quota follow-up test (#199), the Windows WebDAV journal rename retry (#200), and the closure ledger/evidence reconciliation (#201). The [pre-publication snapshot](validation/2026-10-16-rootark-prepublication-closure.md) contains exact branch-head release-gate results and the remote Windows-job outcomes for #199–#200; those results do not transfer to later SHAs. PR #97 is merged as partial selective-sync work; issue #66 remains open. Use the [final closure PR #202](https://github.com/bielxdh3/Root.ark/pull/202) as the durable record for the exact final default-branch SHA and local validation.

Historical sections below preserve their original evidence and claims; they are not current live status. Validation statements are tied to their named SHA and do not transfer to later commits.

## 2026-12-14 Issues #67/#68 current-main evidence reconciliation

Reconciled against exact published `Root/main` `6402a6724772cc166bac20a148660f041f6c8704`. This is a historical checkpoint; the newer unmerged #67 candidate is recorded in the 2026-12-16 section above. The previously observed #67 audit candidate `bielxdh3/root-audit-68-1213` at `3c689f9554e149b0c3086d9675a61458f46c14f2` is an ancestor of this head; merged #67 PRs #271, #262, #288, #355, #401, #412, and #415 are present. The criterion maps are [#67](validation/2026-12-07-issue-67-acceptance-evidence.md) and [#68](validation/issue-68-criterion-map.md).

- **#67 — partial.** Metadata-only burst detection is implemented without server-side decryption. Full protected recovery, false-positive review, protected-snapshot recovery/audit, service-controlled expiry, and complete threat-model proof remain missing. Owner retention/recovery policy, independent off-host R1 custody, anti-rollback, physical durability, and deployment acceptance remain open.
- **#67 client 507 regression.** The test file from commit `396a1e7c58df4cab6330bf7cbdf8c9f4b67ce7c0` is already byte-identical on this `Root/main` head (blob `6e9b6c745eefd4cff70b70bb07ef3df2c7390d11`); the original commit itself is not an ancestor. Historical local validation records a 1/1 pass on exact main after clean lockfile install. No duplicate test is added by this evidence group. The merged #415 hosted workflows are historical server/batch validation, not hosted validation of the separate client test.
- **#68 — partial.** Local bearer scope remains one unencrypted local file with explicit `view`, `preview`, and `download` operations. Merged #348, #363, #397/#398, #414, #416, and #417 cover verifier migration, restart/quota/revocation persistence, anonymous exchange privacy/rate limiting, parent expiry, and sessions already exchanged before revocation. Merged #270/#276/#282 cover protected ciphertext and the DEV-OFF local open path; #290/#294/#296 cover owner-issued offers, the owner-to-recipient CLI, and fixed object-set redemption.
- **#68 validation:** #414 exact-head Ubuntu/Windows canonical, Edge E2E, CodeQL and Dependency Review results passed. #417 exact-head Security Regression, CodeQL and Dependency Review passed; its local route setup did not reach assertions. A prior task-worktree Windows run passed 11/13 selected cases; two route fixtures timed out before assertions. No equivalent rerun or ACL weakening was performed.
- **Shared owner/deployment gates:** the owner selected open bearer links for current local-file capabilities; recipient-bound links remain a later option after Virki-powered sign-in. Protected metadata retention and finite lifetime/use policy remain undecided. Independent owner/recipient custody, physical device acceptance, production HTTPS/proxy/rate-limit/log evidence, and operational recovery remain absent. Both issues stay open.

**NEXT:** resolve the remaining owner policy inputs, then gather exact-SHA independent custody, physical durability, and deployment evidence for the relevant issue criteria. Do not infer those gates from local tests or historical hosted CI.

2026-11-12 UTC — **newest execution checkpoint (source/local tests, not release):**
`Root/main` remains `202146bb73ca8577a0a4017c4556cb8b1e9588a6`.
Published OPEN/Draft HEADs: #298 `e209a6ee`, #300 `c928d894`,
#301 `e1ca644b`, #302 `e0af8397`; #306 is OPEN/non-Draft
`b13b29f9` without formal APPROVED review. #298 CodeQL workflow
`43126620790` succeeded while distinct GitHub CodeQL check-run
`130881048062` FAILED; #300 CodeQL workflow/check-run on `c928` succeeded.
These are not all-platform product or release validations.

Unpublished #300 native lab child `7a4fdc1b` from `c928` has two independent
SOURCE GO **only for experimental C#/C++ held-HANDLE/dirfd no-replace**;
Windows NTFS/Node22 2 PASS, 1 Linux-only SKIP, 0 FAIL. Parent already PASS:
the two FileShare.Delete read updates are defensive, not RED→GREEN. No exact
child WSL, product RootSession, independent root-A custody or positive FOD.
#301 has divergent local native-crypto candidates `a4220c4f` and `91ef9b81`,
still requiring reconciliation; #301 published `e1ca` Security Regression
failed its stale issuer Proxy oracle. #302 local DEV-OFF integrated
`67b3d5dc` (parent `72211129`) reproduced **two genuine physical Windows
signed-A/SQLite-B RED**: GENESIS sequence 1 persisted 2 and UPDATE sequence
2 persisted 3 under mutated iterator; patched explicit SQL scalar binding,
83 total Windows tests / 79 PASS / 4 POSIX SKIP / 0 FAIL. Exact-child WSL
and independent SOURCE pair were not yet complete at this checkpoint.
`3c68d325` is a separate preserved
lineage, not proof that all cumulative patches were merged.

**Four distinct all-required gates** remain LAB, NATIVE PRODUCT, independent
self-hosted off-process/operator custody, and MERGE/RELEASE. Product still
lacks original physical A and **all ancestor** independent pre-first-pin
enrollment, protected UID/SID writer isolation, native rooted transactional
no-replace stage/cleanup, signed durable cold PREPARE/COMMIT and `required-v2`
reopen, positive CFAPI hydration/pin/picker, and signed ingress/egress fences.
External gates require Windows **10** CFAPI physical tests, off-host operator
and real powercut; WSL currently unavailable. Prior #300 positive FOD/pin/
picker hosted failures (**49 Windows / 59 Ubuntu** on older `a598eb47`) remain
unresolved by S0 refusal. Do not turn them into expected-denial positives.
**ISSUE #66 INCOMPLETE · RootSession OFF · MERGE NO-GO · RELEASE NO-GO.**

2026-11-11 late continuation — **newest execution checkpoint**: confirmed
`Root/main` `202146bb73ca8577a0a4017c4556cb8b1e9588a6` unchanged. PR #298
was advanced by ordinary FF to `73c2be30` after **two independent SOURCE GO
limited to 11 LAB experiments**; OPEN/Draft, with held-HANDLE Windows11/NTFS
and Linux/WSL/ext4 no-replace experiments 7/7 per OS. On published #298,
the CodeQL Action workflow `43118997507` and Analyze job `130854325688`
are **SUCCESS**, but the SEPARATE GitHub Advanced Security `CodeQL` PR
check-run `130855351016` is **FAILURE** with 20 new high-severity
`js/file-system-race` alerts (19 in lab experiments, 1 in a historical test).
The scanner running successfully is not the security-alert gate passing;
other mandatory jobs must be examined, and **no native product implementation**
was released. PR #300 remains OPEN/Draft `984a62ef` (prior docs-only FF);
PR #301 remote remains OPEN/Draft `e1ca644b`; PR #302 remains OPEN/Draft
`e0af8397`; PR #306 remains OPEN/non-Draft `b13b29f9`, without APPROVED.

PR #301 has **unpublished** local child `7da07252` (parent `25b2649c`):
two physically RED Windows P2 regressions, fake Hash facade via mutable
`Object.freeze` and inherited numeric array setter signed A / applied B,
now Windows targeted 2/2 and related 34/34 GREEN; **exact-SHA WSL and two
independent SOURCE GO pending**. PR #302 has **unpublished** local child
`be3170e3` (parent `34b4d39e`): callback-poisoned WeakMap ticket relookup
unsigned B and Set nonce replay physically RED Windows on parent, patched
with early native methods; full Windows Node22 70 tests / 66 PASS / 4 SKIP.
**Exact-child WSL and two independent SOURCE GO pending.** Current WSL
process launches are stalled; do not silently inherit prior successful WSL
results. PR #301 published `e1ca` Security Regression 1 old issuer Proxy
oracle FAIL; PR #300 published earlier `a598` had 49 Windows and 59 Ubuntu
positive FOD/pin/picker failures. All #298 native file linkage results are
**LAB ONLY**; writable `RootSession` still unconditionally denies product
recovery. First-pin original-A independent root+ALL ancestors, real
same-UID/SID writer isolation, no-replace PREPARE/COMMIT, owner-signed
off-host CURRENT, CFAPI physical Windows **10** and real powercut remain
unproven. Four evidence planes in latest
`docs/roadmap/issue-66-pr300-native-custody-gates.md` are conjunctive.
**ISSUE #66 INCOMPLETE · MERGE NO-GO · RELEASE NO-GO · RootSession OFF.**

2026-11-11 continuation — **newest live CI checkpoint**: all published HEADs
remain #298 `ce393b75`, #300 `a598eb47`, #301 `e1ca644b`, #302 `e0af8397`,
#306 `b13b29f9`, with unchanged `Root/main` `202146bb`. #300 exact Security
Regression `43094656916` is now completed FAILURE: **59 Ubuntu positive
FOD/pin failures and 49 Windows positive FOD/pin/picker failures**; CodeQL
SUCCESS is insufficient. #301 new published checks CodeQL, PG18, dependency,
provider/Android SUCCESS, but Security Regression `43100369644` remained
in_progress at this check. #298/#302 Security Regression `startup_failure`
with zero jobs is neither passing nor failing code coverage; other workflows
are queued. Four isolated unpublished children remain protected: #298
`67c850c` evidence RED, #300 `30657c46` docs, #301 `afde2432` native crypto
intrinsics fix, #302 `47c95899` DEV-OFF crypto fix; exact-child SOURCE pairs
are still required before any FF. **Native positive FOD/root original-A,
independent custodian, Win10 CFAPI and real powercut remain unproven.**
**RootSession OFF · MERGE NO-GO · RELEASE NO-GO.** See latest roadmap section.

2026-11-11 ~21:00Z — **newer verified cross-PR checkpoint** (supersedes
subsequent older "current" notes): PR #298 `ce393b75` OPEN/Draft,
#300 `a598eb47` OPEN/Draft, #301 `e1ca644b` OPEN/Draft (two exact-SHA
SOURCE GO for narrow crypto split-read fix, 40/40 local Win22 and 40/40
WSL22 ext4, FF published), #302 `e0af8397` OPEN/Draft, #306 `b13b29f9`
OPEN/non-Draft with 0 GitHub APPROVED reviews. `Root/main` remains
`202146bb73ca8577a0a4017c4556cb8b1e9588a6`. #300 exact CodeQL
`43094498755` succeeded but Ubuntu canonical still reports 59 positive
FOD/pin failures on run `43094656916`, Windows result pending. #298
`43097069140` and #302 `43096175973` Security Regression completed
`startup_failure` with **no jobs**, not a code-test verdict; their CodeQL
and PG18 runs still queued. Fresh #301 e1ca hosted checks are pending,
not inherited from green 50d. Three real pathname-dependent #298 RED
reproductions were isolated in **unpublished evidence commit** `67c850c`;
PR #302 also has two local dynamic crypto factory / `Symbol(kHandle)`
P2 RED scenarios requiring remediation. The four separate laboratory,
native product, off-host self-hosted custody and release gates remain
conjunctively unmet. No positive native root-session FOD path, independent
original-A/ancestor ownership, Windows 10 CFAPI or physical powercut
proof. **MERGE NO-GO · RELEASE NO-GO · RootSession OFF.** See the
`docs/roadmap/issue-66-pr300-native-custody-gates.md` top checkpoint.

2026-11-11 — **latest verified PR HEADs, authoritative over older
"current" entries below:** #300 `b774ce13398e2486fd08e3ff7b47d53d66c046c2`
(OPEN/Draft), #301 `50d76c686f7d47799344ea8994fd0b8adb3293cc`
(OPEN/Draft), #302 `9096cfa75598f23cd640242febe4118e0df64acd`
(OPEN/Draft); `Root/main` unchanged at
`202146bb73ca8577a0a4017c4556cb8b1e9588a6`. PR #300 exact HEAD
CodeQL `43058440999` SUCCESS, Security Regression `43058657386`
FAIL (FOD/native-positive CI remains unimplemented); S0 deny-before-inbound
is fail-closed **not** functioning native hydration. PR #301 exact HEAD
CodeQL/Ubuntu22/Windows22 canonical/mandatory/PG18/dependency/provider
checks SUCCESS, but logical owner CURRENT mapping is not independent
off-host/physical FileId custody. PR #302 exact HEAD CodeQL/Ubuntu22/
Windows mandatory/PG18/dependency SUCCESS, but Windows canonical single
`ERR_ASSERTION` in a partial-clock-rollback owner-lease test and aggregator
FAIL. DEV-OFF same-host SQLite does not authorize production. Native no-replace
publication, original-A pre-first-pin enrollment, separate UID/SID custodian,
PREPARE/COMMIT and signed floor cold replay, real Windows 10 CFAPI and
physical powercut remain unproven. See
`docs/roadmap/issue-66-pr300-native-custody-gates.md` for full conjunctive
gate/CI table. No merge or deploy; **MERGE/RELEASE NO-GO**.

2026-11-11 — **live PR #300 #66 checkpoint, not release authorization:**
published HEAD `23cc31b69c5efb6f218eb74e556b49e297e79297` remains
OPEN/Draft; `Root/main` stayed `202146bb73ca8577a0a4017c4556cb8b1e9588a6`.
Two exact-SHA SOURCE GO reviews approved advisory-inventory boundary
sanitization; Windows Node22 and WSL Node22 inventory tests each passed
13/13. CodeQL run `43048299591` succeeded on the published SHA;
Security Regression `43048466075` was still running and must be checked
separately. The product FOD inbound `fsp.rename` destination-collision
P2 remains confirmed physical RED on Windows NTFS and WSL ext4; its
non-destructive attack fixture is preserved unpublished. `RootSession`
remains OFF. Independent original-A enrollment, native no-replace
publication, owner-signed monotonic cold floor, crash/powercut and real
Windows 10 CFAPI remain unproven. PR #302 exact `dcd65b6b` hosted
Security Regression is green but its custodian is DEV-OFF, not external
authority; PR #301 cryptographic signer-role changes require their own
exact-SHA review/CI, not reuse of PR #300 checks. **MERGE/RELEASE NO-GO.**

2026-11-11 — **S0 denial is not a native FOD implementation:** local composed
PR #300 candidate `226652ff8504477c2fba2b7d4d2d35de0886528b` includes
the private fail-closed `SyncEngine._apply` native-required signed inbound
guard before journal/payload mutations. A hostile same-principal second
process inserts an exclusive `fsync`ed foreign inode after authentic Ed25519
verification; four focused negative tests each passed on Windows Node22/NTFS
and WSL Node22/ext4 in the composed tree, with retained original FD and no
rename/link/temp, journal admission, snapshot change or remote push. Browse
and signed non-FOD legacy CREATE remain operational; other native-required
operations are intentionally unavailable. Linux/Windows product native
publisher, independently enrolled original-A and ancestors, owner-signed
off-host floor, real Windows 10 CFAPI and physical powercut are **still
missing**. CodeQL/hosted CI on this local SHA have **not** been run;
predecessor `23cc31b6` had CodeQL SUCCESS but Ubuntu 18 positive FOD FAIL.
The legacy JS rename remains overwrite-capable outside S0. **No merge,
deploy, RootSession activation or release authorization.**

2026-11-11 — Issue #66 / PR #300 W26 integration status: current bounded
native NTFS evidence is recorded in
`docs/roadmap/issue-66-pr300-native-custody-gates.md`. Four post-native-pin
W26 test/lab commits were integrated without conflicts above published
`057241e0`; local tree `e1e8b548` received two narrow independent SOURCE
GO reviews, Windows 11 NTFS/Node22 completed two **22/22** repeat runs
after one unclassified 21/22 result, and WSL/ext4 W3 remains **38 PASS /
3 SKIP**. Root/main is untouched; PR300 remains Draft. Formal CodeQL
**0 alerts** applies to the prior published `057241e0`, **not** to the
new candidate. The initial original-A identity prior to first native
pin, independent cold custodian and signed floor, Win10 CFAPI and real
powercut remain release blockers; the post-pin lab never authorizes
RootSession, merge or deploy.

2026-11-11 — laboratório W26 de aquisição fria pré-pin, ainda não
publicado: uma alteração opt-in testa A→B antes do primeiro HANDLE nativo,
para B comum ou junction, e exige recusa sem escrever no diretório
estrangeiro enquanto inexiste FileId original atestado por custodiador
independente. A primeira revisão SOURCE detectou falso verde por ausência
de `READ_CONTROL` no HANDLE usado por `GetSecurityInfo`; contraprova RED
0/2, correção exigindo leitura real do SID no B comum, e suíte Windows
Node22/NTFS 25/25 PASS. O modo NORMAL permanece vulnerável à substituição
pré-pin: isso não é prova positiva de identidade A, nem autoriza merge,
RootSession ou release. A nova revisão SOURCE/CI pertence ao novo SHA.

2026-11-11 — Issue #66 / PR #300, W22 inert remote-only source:
pre-rename `EIO` em checkpoint da snapshot ou ACK do journal deixa
um `.tmp-<pid>-<uuid>` físico não autorizador. O temporário deve ser
preservado: excluir por pathname depois da falha poderia apagar um inode
estrangeiro substituído por escritor do mesmo UID/SID. O classificador W22
de raiz vazia **rejeita** esse nome com `unsafe_path` antes de qualquer
ACK/replay; não existe prova nativa independente que autorize o descarte.
Os dois testes legados que prometiam retry automático foram alterados para
provar os mesmos inodes/bytes originais por descritores retidos, journal
observed/seen, snapshot anterior, nenhum push/DELETE e ausência de
autorização fria. Testes físicos RED anteriores: 2 falhas no WSL22;
GREEN WSL22/ext4: **15 PASS / 0 FAIL** no arquivo W22 completo, incluindo
recuperação legítima sem órfão após saída abrupta de processo. Não é
recuperação operacional de órfão hostil: requer custódia nativa protegida
para reconciliação independente. Os testes não ativam `RootSession` nem
transferem resultado à CI hospedada de outro SHA. **MERGE/RELEASE NO-GO**.

2026-11-06 — Issue #66, etapa parcial em revisao: inventario de metadados
autenticado, paginado e limitado por resposta, com cursores invalidaveis por
mudanca na biblioteca e isolamento por conta. Adapter e SyncEngine expõem
navegacao apenas informativa e leitura completa por objeto permanece a fronteira
de verificacao assinada. 13/13 testes focados de inventario e sync seletivo
passaram localmente em Windows, antes da publicacao da PR. A implementacao
normal de `syncOnce` ainda usa LIST completo. A issue continua aberta para
integracao de sync paginado, placeholders nativos e garantia de eviction com
escritor externo.

Revisao de escala da PR draft #255 (2026-11-06): o custo de uma leitura,
attestation, ordenacao e hash completos por pagina era concreto (10 mil
objetos; as primeiras 10 paginas custaram 23,595 s, 78,29 MiB de estado).
Um cache somente de metadados, para uma conta, inicialmente limitado a 16 MiB, com
invalidação por identidade do arquivo persistido e lock de escritores,
passou teste adversarial de segunda instancia de armazenamento e trava
externa. No mesmo fixture, o conjunto completo de 157 paginas levou
2,625 s, sendo 2,337 s no primeiro acesso. Esta otimizacao continua
sem usar metadados para admissao criptografica.

Revisao independente adicional da #255 confirmou caso adversarial
de biblioteca com 10 mil objetos e metadados longos: indice de
20,50 MiB superava o teto de 16 MiB e fazia a rota reler todo o
estado a cada pagina. O teto passa a 32 MiB **serializados** por
conta/instancia; excedê-lo gera 507 `metadata_index_too_large` com
marcador de erro invalidado por mudanca do arquivo, nunca fallback
O(N²). Um teste RED→GREEN com teto artificialmente baixo verifica
erro estavel, ausencia de releituras em retries, isolamento entre
contas e invalidação por outra instancia. Benchmark 10 mil objetos,
indice 20,50 MiB, JSON 149,62 MiB: 167 paginas, 4,288 s total,
sendo 3,586 s no primeiro acesso. Bibliotecas acima do teto exigem
indice persistido em trabalho separado; #66 continua parcial.

Revisao final adicional da PR #255: um unico slot de cache era
compartilhado entre indice positivo e marcador de excesso. No fluxo
A (indice grande, 507), A (507), B (indice pequeno, 200), A (507), a
ultima chamada relia o estado completo sem nova escrita. Marcadores
negativos agora ficam num LRU independente de ate 32 contas, por
identidade duravel e teto vigente. Teste adversarial RED→GREEN: na sequencia A→B→A, a contagem
de readSnapshot caiu de 3 para 2; escrita da instancia irma ainda
invalida o marcador. Revalidar no HEAD da PR antes de qualquer GO.

Revisao posterior da #255: a retencao de apenas um indice **positivo**
fazia A(200)→B(200)→A(200)→B(200) ler novamente todo o JSON a cada
pagina, apesar de ambos terem metadados validos. O cache positivo agora
usa LRU de **ate duas contas e 64 MiB serializados no total**, com
**32 MiB no maximo por conta**; o LRU negativo de 32 contas permanece
separado. Teste HTTP RED 4 leituras completas em A/B/A/B; GREEN 2
leituras, uma por conta. Troca duravel por escritor externo continua
invalidando ambos os indices; expiracao por terceira conta e limitada
e documentada. Sem alterar a admissao criptografica nem o fluxo
`syncOnce`.

## 2026-12-07 Issue #67 sync persistence and retention reconciliation

Reviewed against published `Root/main` `5e2a6542114ce9b0df77e822d1941a727a0cc7d3` and the sync route/tests. This documentation update does not change runtime behavior or issue policy.

- Route burst counters (`users[username].burstCounters`) and sticky pauses (`users[username].pausedDevices`) are written through the durable sync-store transaction. `src/services/syncBurstGuard.js` also has Map-backed helper state, but the route does not call that helper's `recordDestructive` method. The existing restart test proves pause persistence with a fresh helper, not counter-window continuity directly.
- Sync history uses a nominal 24-hour retention value and prunes when an object exceeds 32 versions, retaining the newest 31 plus one checkpoint. This can prune intermediate versions inside 24 hours; paused-device versions are exempt and can make history exceed 32. Nominal expiry metadata is not a hard deletion deadline.
- Issue #67 remains open. Owner decisions for production thresholds/window/scope, minimum protected horizon, quota/capacity and hold/expiry behavior, recovery authority, audit fields and provider coverage remain open. No independently controlled off-host R1 custody, anti-rollback floor, or physical durability proof is established.
- The signed client-side per-object restore flow exists, but it does not provide atomic batch/global rollback or independent off-host recovery custody.
- The [issue #67 acceptance-evidence map](validation/2026-12-07-issue-67-acceptance-evidence.md) evaluates each issue criterion against `Root/main` `063615dc903ef63cbadd608b9ce2eb39f86a5f88`; it records partial foundations separately from unmet protected-retention and external-custody gates. This is documentation only and does not close the issue.

## 2026-12-10 Issue #67 SQLite recovery-spend parity checkpoint

- `[PARTIAL TEST EVIDENCE]` Disposable integration test `test/issue-67-sqlite-resume-migration-restart.test.js` passed **1/1** on Windows Node 24.14.1. It migrates a disposable SQLite database from schema version 7 through versions 8–10, compares the recovery-factor update with the JSON account-proof helper, then reopens SQLite and retries a staged JSON resume after a simulated final JSON write failure; the SQLite grant returns `already` and the recovery factor remains consumed once. The Node 22 container attempt timed out without a test verdict; Node 22 local validation remains open.
- This is one bounded parity/restart case, not full JSON/SQLite parity or production SQLite approval. Issue [#67](https://github.com/bielxdh3/Root.ark/issues/67) remains open; protected retention policy, recovery authority, off-host custody, anti-rollback, and operational durability acceptance remain unresolved.

## Current execution overlay — 2026-11-06 (unmerged drafts)

The July–October closure history below is preserved for provenance, not as the active roadmap. The [ongoing main mission](rootark-main-execution-mission.md) and [exact-HEAD evidence matrix](validation/2026-11-06-rootark-wave-execution-status.md) now track the functional drafts and their remaining acceptance gates:

- **#67 recovery:** signed restore [#262](https://github.com/bielxdh3/Root.ark/pull/262), burst-pause resume [#271](https://github.com/bielxdh3/Root.ark/pull/271), preview [#279](https://github.com/bielxdh3/Root.ark/pull/279) `d4bd3937` and 1–32-object plan [#283](https://github.com/bielxdh3/Root.ark/pull/283) `eb33ee2a` have independent GO/hosted checks. Real per-object restore execution [#288](https://github.com/bielxdh3/Root.ark/pull/288) `737304bf` uses fresh authority, durable partial results, conservative resume with three P2 crash/unsent fixes, WSL signed 54/54, **independent GO and hosted 6/6 SUCCESS**. No atomic batch/global rollback or off-host R1 custody certified.
- **#66 Files On-Demand:** metadata inventory [#255](https://github.com/bielxdh3/Root.ark/pull/255), verified hydration [#263](https://github.com/bielxdh3/Root.ark/pull/263), per-device pin policy [#278](https://github.com/bielxdh3/Root.ark/pull/278) `5e1c79b2` (four P2 fixed, independent GO, hosted 4/4), and manual Windows picker/verified hydration [#286](https://github.com/bielxdh3/Root.ark/pull/286) `df87638a` (two PS5.1 path P2 fixed, independent GO, same-SHA Security Regression 4/4 SUCCESS). Further out-of-scope pinned MOVE and journal-observation protection is **local-only** `df59cd1c` after RED/GREEN, waiting peer review before a draft; no CFAPI native provider or off-host R1 durability, and Windows 10 CFAPI runtime still unavailable for certification.
- **#68 capability sharing:** scoped capabilities [#265](https://github.com/bielxdh3/Root.ark/pull/265), owner-signed grants [#270](https://github.com/bielxdh3/Root.ark/pull/270), recipient ciphertext [#276](https://github.com/bielxdh3/Root.ark/pull/276), local HPKE CEK/AEAD open [#282](https://github.com/bielxdh3/Root.ark/pull/282), and portable owner-held offer [#290](https://github.com/bielxdh3/Root.ark/pull/290) `a724d379`. #290 two reproduced P2 fixed, independent GO, PG18 PASS, focused retry 3/3 and full Security Regression **4/4 SUCCESS**. Independent owner/recipient key custody, real issuance ACK, enrollment, post-egress revocation and operational R1 remain open.
- **#63 protected search:** browser encrypted index [#264](https://github.com/bielxdh3/Root.ark/pull/264), selection [#274](https://github.com/bielxdh3/Root.ark/pull/274), signed GET [#280](https://github.com/bielxdh3/Root.ark/pull/280), owner-pinned CEK text preview [#285](https://github.com/bielxdh3/Root.ark/pull/285), and **1–8-revision local protected text content search** [#289](https://github.com/bielxdh3/Root.ark/pull/289) `e9328efc` with independent GO, signed HTTP/Edge PASS, PG18 PASS, same-SHA full Security Regression **4/4 SUCCESS**. No server plaintext/query/CEK egress; automatic key trust/enrollment, general persistent secure index and release are not done.
- **#64 Android:** strict HTTPS/JSON [#272](https://github.com/bielxdh3/Root.ark/pull/272), paged metadata [#273](https://github.com/bielxdh3/Root.ark/pull/273), locked viewer [#275](https://github.com/bielxdh3/Root.ark/pull/275), combined Kotlin app [#281](https://github.com/bielxdh3/Root.ark/pull/281) (independent GO, hosted 3/3), session-only offline metadata [#287](https://github.com/bielxdh3/Root.ark/pull/287) `ac033fa9` (independent GO, 3/3), and a new **branch-only** one-object Android Keystore AES-GCM encrypted ciphertext cache `453d5ffb` (Node/signed HTTP PASS, hosted SDK35/JDK17, Windows/Ubuntu 3/3; independent review pending). Never opens plaintext offline, no owner-trusted CEK/device enrollment or real physical Android proof; not yet a PR.
- **#242 P2P:** research and signed-session experimental app [#254](https://github.com/bielxdh3/Root.ark/pull/254)–[#277](https://github.com/bielxdh3/Root.ark/pull/277) passed scoped review. New ciphertext-bound ACL/consent-aware application rooms [#284](https://github.com/bielxdh3/Root.ark/pull/284) `cceb6aaf` repaired earlier text/hash/stale-WS P2 with Node/Edge RED/GREEN and hosted 4/4, but independent review is **NO-GO** for two additional async races: pending text SHA crosses unbound→bound room, and stale concurrent `createRoom` result overrides new intent. Further forward fixes/re-review pending. No production TURN, owner-signed ZK object grant or Android release.

All these feature issues remain open. No draft is merged, deployed, made Ready for Review, or used as a fabricated production/R1 certificate.

**2026-11-07 correction to the provisional statuses above:** #242 [#284](https://github.com/bielxdh3/Root.ark/pull/284) now has exact `9c96babeb6085168dbc15c9522041d8b22c3fe22`, independent GO and hosted Edge/session 4/4, closing the two previously blocking async P2 races in experimental mode. #64 [#291](https://github.com/bielxdh3/Root.ark/pull/291) is OPEN/DRAFT on #287 at `453d5ffb54ca27eddd7839b0e8b23b286bfbc7d8`, independent GO and exact hosted 3/3 for local encrypted ciphertext staging only. #66 [#292](https://github.com/bielxdh3/Root.ark/pull/292) is OPEN/DRAFT on #278 at `df59cd1c901a71834bb464b04e8c691520dad7b6`, independent GO, focused 4/4 hosted and a separate full Security Regression still pending at this checkpoint. Owner-signed cross-protocol bridge, R1, Android CEK/device proof, native Windows CFAPI and production P2P remain unverified.

**2026-11-07 subsequent exact-HEAD update (supersedes the older GO labels only where new defects were reproduced):** #242 [#284](https://github.com/bielxdh3/Root.ark/pull/284) `859adf0b0c234d5cafb71dff5c87e4588fbca2b7` fixed another independently reproduced old-room text/file transfer leak after protected room intent, Node 21/21 + real Edge, independent GO and same-SHA hosted [WebRTC 42328826882](https://github.com/bielxdh3/Root.ark/actions/runs/42328826882) **4/4 SUCCESS**. #64 [#291](https://github.com/bielxdh3/Root.ark/pull/291) `453d5ffb` had a *later* confirmed NO-GO: re-capturing an unchanged ciphertext could wipe a valid cache and Keystore; published forward fix `68a3fc0a54a1e014876a86fa00e0977ff83f9dd3` has Node 12/12 and Kotlin JUnit 17/17 plus independent strict P1/P2 **GO**, with [hosted focused 42329455067](https://github.com/bielxdh3/Root.ark/actions/runs/42329455067) **3/3 SUCCESS** on that exact SHA; original `453d5ffb` green checks do not transfer. #66 [#292](https://github.com/bielxdh3/Root.ark/pull/292) `df59cd1c` independently GO, PG18/focused hosted SUCCESS; full [Security Regression 42326795784](https://github.com/bielxdh3/Root.ark/actions/runs/42326795784) separate. New #63 [#293](https://github.com/bielxdh3/Root.ark/pull/293) `4ea7f7cd4430af9967a39410065f73259ed9ef87` adds bounded 64-revision local search with independent GO, signed HTTP/Edge Node 9/9 + preview 3/3, [PG18 42328498934](https://github.com/bielxdh3/Root.ark/actions/runs/42328498934) SUCCESS; full [Security Regression 42328562537](https://github.com/bielxdh3/Root.ark/actions/runs/42328562537) separate. New #68 [#294](https://github.com/bielxdh3/Root.ark/pull/294) `d2cc72ec76a05180c0d1b421ec4559b6b4d077d7` adds tested owner→recipient offer CLI, independent GO, signed SQLite/HTTP and CLI guards, [PG18 42328695433](https://github.com/bielxdh3/Root.ark/actions/runs/42328695433) SUCCESS; full [Security Regression 42328729476](https://github.com/bielxdh3/Root.ark/actions/runs/42328729476) separate. None authorizes release, issue closure or native CFAPI/TURN claims.

Historical canonical baseline HEAD at the 2026-10-01 reconciliation start: `d2ae0eb1c2fc87c1131a73c2a324c695b71664c1` (`refs/heads/Root/main`). It is not the current default-branch SHA.

Historical reconstruction baseline retained for provenance: `4062f4c67bfda9d144aceb6dbbed539b8a917e4a` (2026-07-25).

## Historical live GitHub reconciliation — 2026-10-01

This dated section superseded older statements at the time it was written. Its issue, branch, and PR states are historical; use the current snapshot linked above for live state. Historical phase reports below retain their original dates and evidence boundaries.

- The live default branch was `Root/main` at `d2ae0eb1c2fc87c1131a73c2a324c695b71664c1`. At that snapshot GitHub had seven open issues (#63–68 and #94) and one open PR (#95).
- Issue #83 is closed. Its sensitive-name policy remains active: `.env`, credential/service-account names, and private-key/certificate extensions remain excluded from backup content and quarantine payload references. PRs #86 and #90 contain its completion evidence.
- PR #96 is merged at `d2ae0eb1c2fc87c1131a73c2a324c695b71664c1`; its exact-head CodeQL analysis, dependency review, Ubuntu validation, Windows validation, and GHAS scan passed. This does not authorize a release.
- Issue #94 is represented by PR #95, which remains open. Exact head `95d99e4a934384fcfa2101dfc210741cd791a3d1` passes CodeQL, Analyze JavaScript / TypeScript, dependency review, Ubuntu Node 22 full validation, and Windows Node 22 syntax/tests. The focused upload-security suite passes 26/26, and targeted independent reviews approve parser ordering and server-generated staging-path identity/cleanup. Production replica topology is still unknown; the in-memory limiter and local-disk staging need shared/edge enforcement or confirmed single-process deployment before #94 can close.
- Issue #63 is an approved future feature tracker, not implementation authorization. The protected-index primitive exists, but the UI does not populate it; FTS5 and advanced search remain deferred until the searchable corpus, encrypted-index lifecycle, privacy leakage, and acceptance criteria are defined.
- Issue #64 is a future Android-client tracker, not implementation authorization. There is no Android/Gradle project or Android CI. A native implementation remains gated on a separate architecture/threat-model and protocol-compatibility test plan.
- Issue #65 approves the Zero-Knowledge direction and bounded cryptographic foundation; it does not establish a Zero-Knowledge runtime. Current uploads and server-side operations can still expose plaintext. Migration inventory, client authorization, recovery authority, mixed-mode window, and exact-head runtime/backup acceptance remain open.
- Issue #66 is approved but not complete. PR #97 implements selected-path reconciliation, remote-only state, and guarded cache/materialization flows. Metadata-only remote listing and pagination, a Files On-Demand native provider/UI, and a portable guarantee that eviction cannot race an external writer with an open handle remain missing.
- Issue #67 is approved but not complete: existing backups and sync revisions are recovery prerequisites, not a ransomware shield. Burst detection, a recoverable pause/review barrier, protected per-object recovery history, and authorized restore are absent.
- Issue #68 is approved but not complete: existing public links are single-file bearer links with expiry/limits, not operation-scoped capabilities. Protected-link delivery remains gated on least-privilege capability enforcement and owner choices for link UX, expiry, and recipient recovery.

## Historical reconciliation work after the live baseline — 2026-10-01

This addendum records the published work after the live GitHub baseline above. PR #97 remains open and unmerged; PR #98 was merged into `Root/main` at `1df5e4640d4aea7dc700f2088059f489c2e51af0`. Neither PR changes issue state or marks an issue complete. PR #95 remains open after all exact-head checks passed because production replica topology is still unverified.

- Issue #64 has a native-client architecture and threat-model document only. No Android application, Gradle project, build, or CI exists.
- Issue #65 has a Zero-Knowledge migration contract and a read-only inventory prototype limited to explicitly selected fixture files under an operating-system temporary directory. The prototype reports recognized legacy encryption modes using run-scoped opaque references; it does not inspect live application storage or establish migration readiness. Its four focused tests pass. Runtime migration, authorization, recovery authority, mixed-mode window, backup/restore acceptance, and the remaining owner decisions are still open.
- Issue #66 has a selective-sync implementation in PR #97 at `a6a33a92cd6902f303254e60031da4bdc04cec04`, including selected-path tracking, remote-only state, move-out reconciliation, and guarded cache/materialization flows. The focused `test/phase16-sync-engine.test.js` run records 31 passing tests and one platform-skipped test. The current list API still transfers complete remote records including ciphertext before local path filtering, so network payload transfer is not selective. Exact-head CodeQL, Analyze JavaScript / TypeScript, dependency review, and Ubuntu/Windows CI pass; an independent targeted review of the move-out change found no actionable findings. There is no Windows Files On-Demand provider/UI, metadata-only catalog, or paginated remote listing, and portable open-handle quiescence for eviction is unresolved. PR #97 and the issue remain open.
- Issue #67 has architecture/acceptance contracts and partial later implementation under separate PRs. Issue #68 has an operation-scoped legacy local-file capability and a separate DEV-only, authenticated protected-ciphertext sharing slice bound to a trusted V2 device and exact object/version; public protected links, recipient key delivery, owner UX decisions and production acceptance remain unresolved.
- PR #98 merged the previous documentation reconciliation. This update records the later #95/#97 checks and open acceptance gates above.

## Status labels

- `[DONE]`: implemented and supported by relevant validation evidence.
- `[ACCEPTED-LOCAL]`: reviewed and accepted for the bounded local engineering scope; environment, production, or publication acceptance may remain open.
- `[IMPLEMENTED-UNVERIFIED]`: code/documentation exists, but operational or regression proof is incomplete.
- `[CURRENT]`: active phase. New execution should stay within this phase.
- `[NEXT]`: next approved phase after the current gate.
- `[PARALLEL-DISCOVERY]`: product questions may proceed without runtime implementation.
- `[LATER]`: valid future work after prerequisites.
- `[BLOCKED]`: must not start until named prerequisites are complete.
- `[DECISION REQUIRED]`: requires an explicit product or architecture decision.
- `[DO NOT IMPLEMENT YET]`: recorded idea, not approved execution work.

A feature is not `[DONE]` merely because files, routes, UI, or documentation exist. Completion requires relevant tests, disposable-data validation, or an explicit manual validation record.

## Source-of-truth order

1. Current code and tests on the actual branch.
2. `docs/issue-ledger.md` for the latest verified live GitHub issue, PR, and default-branch snapshot.
3. This plan tree for phase order and historical acceptance evidence.
4. Dedicated security, architecture, operations, and validation documents.
5. GitHub issues for executable scope.
6. Historical chat context only as input, never as proof.

The issue ledger begins with the post-#174 GitHub snapshot and labels later changes as point-in-time evidence. Re-query GitHub for live state after that snapshot; older dated reconciliations below remain historical evidence.

Master Phase 0-16 ledger and independent local blocker taxonomy: `docs/issue-ledger.md`. The governing continuation supplies the original meanings for all phases; local statuses and evidence are reconciled there without converting design or historical evidence into acceptance.

## 0. Historical product snapshot

This product inventory was reconstructed before the 2026-10-07 live-state snapshot above. Treat its implementation labels as dated evidence rather than current release acceptance.

### Application identity

- `[IMPLEMENTED-UNVERIFIED]` Independent Node.js/Express file-management application currently exists in this repository.
- `[DECIDED]` D-001 keeps this repository actively developed as Root.ark while allowing only a future, explicitly designed and approved migration or selective reuse into BielOS. Track remaining relationship consequences in issue #10.
- `[HISTORICAL DECISION REQUIRED AS OF 2026-08-13; RESOLVED 2026-08-17]` Issue #4 later resolved the final product name as `Root.ark`; any future visual rebrand remains a separate owner/product decision.
- `[RECONCILED — historical 2026-08-13]` At that local reconciliation, GitHub reported `Root/main` and `origin/HEAD` resolved to `28747c6ebdac873650e2d5a3c6193824e7cc9985`. That SHA is historical; the current default-branch SHA is recorded in `docs/issue-ledger.md`. The `codex/folders-acl` references remain historical provenance. Issue #14 was locally closure-ready at that time; remote issue closure was not claimed.

### Verified code-level capabilities

The following are present in code or project documentation, but several require operational validation:

- `[IMPLEMENTED-UNVERIFIED]` User login with bcrypt and JWT.
- `[IMPLEMENTED-UNVERIFIED]` Login rate limiting, progressive delay, IP/username blocking, generic errors, analytics, and audit events.
- `[IMPLEMENTED-UNVERIFIED]` Role and granular permission handling.
- `[IMPLEMENTED-UNVERIFIED]` Logical folders and file-level permissions.
- `[IMPLEMENTED-UNVERIFIED]` Simple and chunked upload flows with pending approval.
- `[IMPLEMENTED-UNVERIFIED]` File versions, expiration, previews, downloads, public links, and access limits.
- `[IMPLEMENTED-UNVERIFIED]` Encryption modes and encrypted-file metadata.
- `[IMPLEMENTED-UNVERIFIED]` Analytics, dashboard, audit logs, CSV export, and WebSocket refresh.
- `[IMPLEMENTED-UNVERIFIED]` Local, S3, and Google Drive storage compatibility.
- `[IMPLEMENTED-UNVERIFIED]` SQLite repositories and JSON-to-SQLite migration with legacy fallback.
- `[IMPLEMENTED-UNVERIFIED]` Backup, automatic backup, restore validation, and pre-restore backup.
- `[IMPLEMENTED-UNVERIFIED]` Trash for files and folders with restore and permanent deletion.
- `[IMPLEMENTED-UNVERIFIED]` Suspicious extension blocking, optional ClamAV integration, and quarantine.
- `[IMPLEMENTED-UNVERIFIED]` WebDAV MVP.
- `[IMPLEMENTED-UNVERIFIED]` One-way local-to-server synchronization CLI MVP.
- `[IMPLEMENTED-UNVERIFIED]` Partial modularization into repositories, services, routes, middleware, and database modules.

### Known architectural condition

- `[IMPLEMENTED-UNVERIFIED]` `server.js` remains the central integration file and is several thousand lines long.
- `[BLOCKED]` Broad modularization is blocked until critical security fixes and automated regression coverage exist. Track in issue #5.
- `[IMPLEMENTED-UNVERIFIED]` JSON and SQLite modes coexist; rollback flexibility exists, but behavioral parity and drift require proof.
- `[IMPLEMENTED-UNVERIFIED]` The main README does not accurately describe the current product surface.

## 1. Governance recovery

### Phase 1.0: Repository control layer

- `[CURRENT]` Create a short root `AGENTS.md` defining scope, safety, token economy, reasoning, validation, Git, and output rules. Issue #8.
- `[CURRENT]` Create this `docs/plan-tree.md` as the phase source of truth. Issue #8.
- `[CURRENT]` Create `docs/codex-workflow.md` with planner, executor, reviewer, and orchestrator boundaries. Issues #8 and #12.
- `[CURRENT]` Create `docs/product-discovery.md` for explicit future product decisions. Issues #4 and #8.
- `[CURRENT]` Create an initial code-backed security findings record. Issue #11.
- `[NEXT]` Open and review the governance PR.
- `[NEXT]` Merge only after confirming the documents do not claim unverified runtime behavior as completed.
- `[NEXT]` Close issue #8 after the governance PR merges.

### Phase 1.1: Release discipline

- `[NEXT]` Require one coherent goal per branch and PR. Issue #12.
- `[NEXT]` Require starting/final SHA, changed files, validations, unvalidated items, and remaining limitations in completion reports.
- `[NEXT]` Require plan-tree updates only after evidence.
- `[NEXT]` Prohibit force-pushes, history rewrites, and accidental removal of newer user work.
- `[NEXT]` Record CI status for the exact final SHA once CI exists.

## 2. Security stabilization

No new product feature should begin before the minimum security gate in phases 2.0 through 2.3 is completed.

### Phase 2.0: Bounded security inventory

Issue: #11

- `[NEXT]` Confirm the exact current code paths for the known findings below.
- `[NEXT]` Inspect only adjacent auth, realtime, and rendering helpers for equivalent defects.
- `[NEXT]` Assign severity, preconditions, impact, remediation issue, and validation requirement.
- `[NEXT]` Do not change runtime code during the inventory.
- `[NEXT]` Update `docs/security/current-findings.md` with confirmed evidence.

Known starting findings:

- hard-coded fallback for `JWT_SECRET`;
- bearer token and permission metadata in browser `localStorage`;
- user-controlled dashboard event text rendered through `innerHTML`;
- JWT passed in the WebSocket URL query string;
- role and permission claims embedded for an eight-hour token lifetime;
- no confirmed functional 2FA despite the QR dependency;
- dependency and regression-test baseline incomplete.

### Phase 2.1: Critical configuration and XSS fixes

Issue: #1

Prerequisite: phase 2.0 inventory confirms exact surfaces.

- `[DONE]` Remove the hard-coded JWT secret fallback and replace dashboard user-controlled activity/error rendering with text DOM nodes; startup, login/dashboard, adjacent-surface, and malicious-payload browser evidence are recorded.
- `[DONE]` Fail startup safely when a required production secret is absent or unacceptably weak; the disposable startup acceptance harness verifies non-zero exit and sanitized configuration output for missing and weak secrets.
- `[DONE]` Preserve a safe local-development setup with an ignored `.env` pattern, trackable invalid-placeholder template, and explicit process-environment startup instructions using a fresh Node `crypto` secret.
- `[DONE]` Replace unsafe dashboard activity rendering with DOM/text rendering; the real analytics-to-dashboard malicious-payload browser proof confirms literal rendering and no execution.
- `[DONE]` Review only directly adjacent changed dashboard surfaces for equivalent injection sinks.
- `[DONE]` Add focused startup and rendering regression tests; rendering, session-bootstrap, direct startup acceptance, and malicious-payload browser validation are recorded.
- `[DONE]` Verify login and dashboard behavior after the fixes with the recorded disposable browser validation.

Completion evidence:

- missing/unsafe production secret prevents startup;
- explicit safe configuration starts correctly;
- malicious event fields display as text;
- no real secret is committed or logged;
- relevant tests or manual validation are recorded.

### Phase 2.2: Session, token transport, and authorization freshness

Issue: #2

Prerequisites: phase 2.1 complete and initial auth tests available.

- `[DONE]` Stop placing JWTs in WebSocket query strings; cookie-authenticated upgrades validate Origin and the current session user before events are sent. Focused checks and recorded disposable browser/WebSocket validation passed.
- `[DONE]` Design and implement one bounded cookie-authenticated WebSocket handshake.
- `[DONE]` Revalidate the current user and permissions on the server rather than trusting stale permission claims for the full token lifetime. Every authenticated HTTP request reloads the active identity and derives current permissions; active WebSockets recheck expiry, current identity, disabled state, and `sessionVersion` before the next authenticated message or send. The Phase 2.2 closure audit reconciled the representative permission-removal and expiry regressions.
- `[DONE]` Implement token/session revocation or versioning for password, role, permission, disable, and deletion changes. The shared `PUT /users/:username` decision increments persisted `sessionVersion`; JSON preserves a Git-ignored per-username generation ledger across restart, and SQLite retains/increments a soft-deleted row generation atomically on recreation. Old HTTP and active-WebSocket credentials remain revoked.
- `[DONE]` Browser sessions use secure HttpOnly cookies (`SameSite=Lax`) with CSRF checks for cookie-authenticated writes; the transport decision and browser-session threat model are documented in `docs/security/browser-session-threat-model.md`. Issue #2 is ready to close after the Phase 2.2 closure-audit PR merges.
- `[DONE]` Add representative tests for disabled users, removed permissions, expiry, revocation, and realtime authentication. `test/auth-security.test.js` proves permission removal, JWT expiry, JSON delete/recreate rejection of old HTTP and active-WebSocket sessions, and new-session success; `test/users-repository.test.js` proves repeated SQLite recreation advances generation. Shared update-path analysis establishes the same protection for password, role, permissions, and disabled-state changes without redundant per-field integration tests.

Completion evidence:

- no bearer token in realtime URLs;
- removed access stops within the approved bound;
- disabled/deleted users cannot retain indefinite access;
- existing authorized HTTP and realtime behavior still works.

Closure audit: `docs/security/phase-2-2-closure-audit.md` reconciles source, regressions, merged PRs #17/#19/#20/#21/#22/#23, and successful `Security Regression` runs through #23 (`30650435892`). Issue #2 is ready to close after this documentation-only audit PR merges.

### Phase 2.3: Engineering and dependency baseline

Issue: #3

- `[DONE]` Add repeatable `test` and static-validation scripts. A clean checkout runs `npm ci` then `npm run validate`; reusable package scripts perform complete first-party JavaScript syntax validation, `npm test`, and the locked high-severity dependency audit. CI invokes the same scripts in separate steps.
- `[DONE]` Establish one meaningful vertical slice of automated security regression tests; eight focused tests now cover session, browser-token, WebSocket, WebDAV, rendering, and Archiver compatibility boundaries.
- `[IMPLEMENTED-UNVERIFIED]` Add tests for authentication, authorization, path handling, upload safety, trash, and backup/restore boundaries in small steps; authentication, backup compatibility, disposable real-server simple-upload authorization, suspicious-extension quarantine, filename containment, file-trash lifecycle, and JSON-mode backup/restore coverage are covered. The backup regression proves representative `manageBackups` denial before archive/history/lock side effects, runtime-only JSON/upload inclusion, backup-recursion exclusion (`data/backups`), no absolute/traversal archive entry names, child runtime-root archive/history/restore confinement, module-checkout non-modification, binary download checksum equality, invalid-confirmation non-mutation, pre-restore backup, and a disposable JSON round trip; existing sensitive-path filters remain source-reviewed, while dedicated hostile/sensitive archive fixtures remain the next task. A focused SQLite test preserves a configured external database path. Cloud backup, scheduler behavior, retention pressure, hostile ZIP corpus expansion, and full production SQLite recovery remain unverified.
- `[IMPLEMENTED-UNVERIFIED]` Upgrade Multer and Express through compatibility-preserving changes; Express is upgraded and validated, while Multer remains a separate bounded follow-up.
- `[IMPLEMENTED-UNVERIFIED]` Review remaining dependencies in bounded groups rather than one mass upgrade; the current lockfile audit is clean, while continuing dependency review remains open.
- `[DONE]` Add GitHub Actions CI for clean install, syntax checks, automated tests, and dependency audit; `Security Regression` run `30600354792` succeeded against `666fcbe5aee30710b20a01e13b1a24c8c6313206`.
- `[DONE]` Ensure this validation baseline and CI never include or upload real databases, uploads, backups, quarantine contents, tokens, credentials, or generated runtime ledgers; tests use disposable fixtures only.

Completion evidence:

- clean checkout has a documented validation command;
- tests fail when protected behavior is intentionally broken;
- CI reports against the exact commit;
- dependency changes preserve existing behavior.

Next bounded issue #3 task: add focused hostile-archive restore fixtures that exercise the existing traversal, symlink, sensitive-entry, and checksum rejection paths without changing restore behavior.

### Phase 2.4: 2FA design and implementation

Issue: #9

Prerequisites: phases 2.1 through 2.3 and a product decision about 2FA scope.

- `[DONE]` Implement the bounded all-user-compatible TOTP mechanism in `src/services/totp.js` and `src/routes/auth.js`: authenticated enrollment/confirmation, RFC 6238 login challenge, recovery-code consumption, secure disable, and privileged reset.
- `[DONE]` Encrypt seeds with the existing application master-key boundary, hash recovery codes with scrypt, fail closed on missing/invalid key material, and avoid secret-bearing audit/response paths.
- `[DONE]` Preserve session-version revocation, cookie/CSRF checks, enrollment-only route fencing, realtime freshness, and JSON/SQLite user persistence through migration 5.
- `[DONE]` Add optional, role-required, and global-required policy modes without implicit all-user activation; default behavior for existing users remains optional/inactive.
- `[ACCEPTED-LOCAL]` `PHASE_10_TOTP_IMPLEMENTED_AND_SECURITY_REVIEW_APPROVED`: independent evidence records 52/52 focused auth/TOTP/security tests, 616/616 broad `npm.cmd test` in 38.2 seconds, syntax 88/88, runtime artifacts, `npm ci --dry-run`, `git diff --check`, targeted secret scan, and bounded disposable HTTP evidence passing. The subsequent fail-closed policy-configuration correction passed the broader auth/TOTP/security regression matrix at 51/51, including startup and dynamic HTTP/realtime invalid-configuration rejection. `npm audit` remains non-clean only for the pre-existing high `brace-expansion` advisory. The +301s→+600s future-iat change was test-only and production behavior was unchanged. Shared live policy re-evaluation, HKDF seed-key derivation, and no-store sensitive responses are covered. Browser automation, providers, production, remote CI, release, and publication acceptance remain open; see `docs/security/phase-10-totp.md`.

Phase 9 bounded foundation closeout: `PHASE_9_BOUNDED_FOUNDATION_ACCEPTED` for the reviewed `rootark-zk-1` foundation at the starting SHA, with local crypto vectors now passing after dependency installation. This does not accept zero-knowledge migration/runtime/release behavior. Residual Phase 9 handoffs remain dependency provenance/reproducibility, integration/runtime migration, provider/browser/CI/production evidence, and independent review.

### Phase 9 runtime protocol compatibility — Issue #65

- `[IN PROGRESS]` Add a separately versioned authorization-manifest profile for HPKE sender setup: v2 `info` binds every static core field before setup, `hpke_enc` is bound by the HPKE KEM context, and v2 AAD binds the digest of the complete core after setup. Preserve exact v1 group-wrap bytes and reject unsupported manifest versions.
- Acceptance requires deterministic v2 manifest/info/AAD vectors; public RFC 9180 context setup followed by AAD-dependent sealing/opening; signature, scope, expiry, and replay checks; v2 replay may be claimed only by the compound opener after HPKE authentication; a tampered HPKE ciphertext must not consume a replay ID; plaintext may be returned only after an atomic replay claim; unchanged v1 group-sharing behavior; independent crypto/security review; and exact-head CI. This local step does not claim full ZK runtime migration or release acceptance.

## 3. Operational validation of existing features

Issue: #7

Prerequisites: critical security fixes complete and disposable local workspace available.

### Phase 3.0: SQLite migration and persistence

- `[BLOCKED]` Run migrations in a disposable workspace.
- `[BLOCKED]` Run JSON-to-SQLite import twice and prove idempotence.
- `[BLOCKED]` Verify users, permissions, folders, links, versions, audit, analytics, pending uploads, and encrypted metadata.
- `[BLOCKED]` Restart and confirm persistence.
- `[BLOCKED]` Record JSON fallback and dual-write limitations.

### Phase 3.1: Backup and restore

- `[BLOCKED]` Create a disposable backup containing controlled metadata and files.
- `[BLOCKED]` Verify manifest, checksum, exclusion of secrets, and retention behavior.
- `[BLOCKED]` Execute a restore only against disposable data.
- `[BLOCKED]` Verify pre-restore backup and restart requirements.
- `[BLOCKED]` Test traversal, absolute-path, and symlink rejection with safe fixtures.

### Phase 3.2: Trash and file lifecycle

- `[BLOCKED]` Verify file and folder move to trash.
- `[IMPLEMENTED-UNVERIFIED]` Issue #394 now persists a `move_pending` intent before file or folder staging and reconciles it at startup only when recorded filesystem identities, metadata, and original paths agree; ambiguous states retain their journal and artifacts. JSON registry updates use flushed temporary files and atomic replacement, and malformed registries fail closed. Focused local tests pass for restart recovery, ambiguous collisions, persistence rollback, and trash route behavior; `test/trash-runtime-root.test.js` timed out twice, hosted CI is pending, and legacy cross-generation owner recovery remains owner-dependent.
- `[BLOCKED]` Verify restore conflicts and metadata preservation.
- `[BLOCKED]` Verify permanent-delete authorization.
- `[BLOCKED]` Verify public links, preview, download, versions, and cloud references do not bypass trash state.
- `[BLOCKED]` Verify cleanup behavior and restart persistence.

### Phase 3.3: Upload scanning and quarantine

- `[BLOCKED]` Verify safe file upload.
- `[BLOCKED]` Verify suspicious extension handling.
- `[BLOCKED]` Verify quarantine invisibility and access denial.
- `[DONE]` Verify unavailable ClamAV fails closed by default: simple, final-chunk, and WebDAV PUT uploads are quarantined with 503 before pending registration or approval; unknown providers fail startup; production rejects disabled or fail-open scanner configuration. Focused disposable regressions passed 4/4 in the follow-up worktree based on `dec7ef02f86adc07c7f17f7d834c7bed92026ca4`.
- `[BLOCKED]` Run live ClamAV validation only when the daemon is actually available.
- `[BLOCKED]` Verify simple, chunked, pending, preview, download, share, cloud-sync, and audit boundaries.

### Phase 3.4: WebDAV MVP

- `[BLOCKED]` Verify OPTIONS, PROPFIND, GET, HEAD, PUT, and MKCOL.
- `[BLOCKED]` Verify authorization and permission filtering.
- `[BLOCKED]` Verify expired, trashed, encrypted, version-internal, and unauthorized files remain hidden.
- `[BLOCKED]` Verify traversal rejection.
- `[BLOCKED]` Verify DELETE, MOVE, LOCK, and UNLOCK remain blocked as documented.
- `[BLOCKED]` Test an actual Windows mount where feasible.

### Phase 3.5: Synchronization MVP

- `[BLOCKED]` Verify initialization without saving passwords.
- `[BLOCKED]` Verify state, hash, mtime, and ignored-file handling.
- `[BLOCKED]` Verify new and changed uploads, pending approval, optional auto-approval, and token renewal.
- `[BLOCKED]` Verify the documented 8 MB limit.
- `[BLOCKED]` Confirm that download, deletion sync, conflict resolution, background service, and bidirectional sync remain unsupported.

### Phase 3.6: Validation report

- `[BLOCKED]` Create a dated report under `docs/validation/`.
- `[BLOCKED]` Mark each claim passed, failed, blocked, or not tested.
- `[BLOCKED]` Convert confirmed defects into separate scoped issues.
- `[BLOCKED]` Do not repair unrelated defects opportunistically inside the validation run.

### Phase 3 status reconciliation (2026-08-13)

The committed Issue #7 report at `docs/validation/2026-08-02-operational-validation.md` is the current historical evidence for Phase 3: it records 21 `PASS`, 0 `FAIL`, and 2 environmental `BLOCKED` claims for live ClamAV and an actual OS WebDAV mount, with no product failure. The existing `[BLOCKED]` lines in Phases 3.0–3.6 are preserved as a derived reproduction checklist, not a claim that the validated historical run never occurred. A fresh rerun remains environment-dependent and is not claimed by this continuation.

## 4. Architecture stabilization

Issue: #5

Prerequisites: phases 2.1 through 2.3 complete and relevant tests covering each extraction target.

### Phase 4.0: Responsibility map

- `[DONE]` Map routes, repositories, services, persistence paths, and shared helpers in `docs/architecture/current-server-responsibility-map.md` at the current default SHA.
- `[DONE]` Identify concrete duplicated authorization, path, JSON/SQLite, audit, and storage logic with classifications and locations.
- `[DONE]` Define an evidence-backed extraction order and select realtime authentication/notifications as the first bounded candidate.
- `[DONE]` Complete the mapping task without moving runtime code.

### Phase 4.0.1: Realtime transport contract coverage

- `[DONE]` Add focused public-contract coverage for rejected upgrades, connected-first ordering, exact event envelopes, notification source/timestamps, message-rate reset, heartbeat/idle termination, and child-process shutdown cleanup in `test/realtime-transport-boundaries.test.js`.
- `[DONE]` Validate the focused realtime suite twice at 7/7, the auth-security suite at 13/13, and the combined auth/realtime run at 20/20; syntax and `git diff --check` also passed at local HEAD `28747c6ebdac873650e2d5a3c6193824e7cc9985`.
- `[IMPLEMENTED-UNVERIFIED]` Buffered-client close remains not directly covered because a deterministic public fixture would require brittle backpressure forcing or runtime changes; browser, CI, provider, and production behavior remain outside this phase.

### Phase 4.1: Bounded extractions

- `[DONE]` Extract the realtime transport and notification fan-out boundary into `src/realtime/server.js`; retain thin compatibility adapters in `server.js`, preserve the shared `parseBoundedNumber` helper used by WebDAV, and leave producer call sites and public contracts unchanged.
- `[DONE]` Validate the extracted working tree with realtime transport 7/7 twice, auth-security 13/13, realtime/WebDAV meta-remediation 62/62, combined realtime/auth 20/20, syntax checks, and `git diff --check` at local base `28747c6ebdac873650e2d5a3c6193824e7cc9985`.
- `[IMPLEMENTED-UNVERIFIED]` Buffered-client close is not directly covered; browser, CI, provider, production, and remote-closure behavior remain outside this local phase.
- `[HISTORICAL]` Earlier disposable upload-scanning coverage included ClamAV-unavailable fail-open, fail-closed quarantine, clean INSTREAM parsing, infected INSTREAM quarantine, suspicious extensions, and path containment; the recorded focused suite passed 16/16 twice in that earlier working tree. The fail-open expectation is not the current safe default.
- `[IMPLEMENTED-UNVERIFIED]` Live ClamAV daemon/provider behavior and zero-knowledge client-side scanning remain unverified; current route regressions cover unavailable-scanner fail-closed behavior across simple, final-chunk, and WebDAV PUT entry points.
- `[HISTORICAL]` An earlier working-tree note recorded extraction to `src/upload-scanning.js` at local base `28747c6ebdac873650e2d5a3c6193824e7cc9985`. That module is absent at current base `dec7ef02f86adc07c7f17f7d834c7bed92026ca4`; upload scanning and quarantine are inline in `server.js` here.
- `[HISTORICAL]` The earlier extraction validation record remains attached to its local base `28747c6ebdac873650e2d5a3c6193824e7cc9985`; it is not evidence for the current implementation.
- `[DONE]` Validate the existing `services/cloudStorage.js` boundary with mock-only inventory contracts for S3/Drive prefix, parent, metadata, and duplicate-identity containment; `test/cloud-storage.test.js` passed 27/27 twice without provider credentials.
- `[IMPLEMENTED-UNVERIFIED]` No redundant cloud runtime extraction was made; external provider behavior and D-003/D-009 compatibility remain unverified.
- `[DONE]` Validate the existing direct-protocol WebDAV boundary with executable/oversize/abort, completed-journal recovery, crash-consistency, and meta-remediation suites (90/90 combined); no OS mount or runtime extraction was claimed.
- `[IMPLEMENTED-UNVERIFIED]` WebDAV remains inline because metadata journaling, cloud intent, and D-009 local-bridge requirements make a safe bounded extraction larger than this phase; mount/provider/production behavior remains gated.
- `[NEXT]` Execute the missing disposable JSON/SQLite parity, migration, and restart probes described in `docs/validation/2026-08-13-json-sqlite-parity-matrix.md`; native binding availability, full parity, and the final SQLite production policy remain environment- and owner-gated.
- `[BLOCKED]` Prefer existing partial boundaries rather than inventing a new framework.
- `[BLOCKED]` Preserve CommonJS, route names, response shapes, storage behavior, and UI contracts.
- `[BLOCKED]` Use one coherent commit per extraction.
- `[BLOCKED]` Compare behavior before and after with focused tests.

Potential extraction order after coverage exists:

1. realtime authentication and notifications;
2. upload scanning and quarantine;
3. cloud storage;
4. WebDAV;
5. file versions and lifecycle;
6. encryption;
7. remaining route families;
8. persistence-mode simplification.

### Phase 4.2: Persistence convergence

- `[DONE]` Validate focused SQLite recovery, migration-generation, trash-persistence, and archive/staging safety contracts: the disposable combined run passed 70/70 after rebuilding the native `better-sqlite3` binding.
- `[DONE]` Add the source-backed JSON/SQLite parity matrix at `docs/validation/2026-08-13-json-sqlite-parity-matrix.md`; it records the bounded 70/70 evidence and the remaining probes without claiming full parity.
- `[IMPLEMENTED-UNVERIFIED]` Targeted recovery/generation/transaction evidence does not establish complete JSON/SQLite parity, migration/restart coverage across every entity, or long-running production migration safety.
- `[DECISION REQUIRED]` Decide whether SQLite becomes mandatory for production; the parity matrix recommends it only after parity and migration acceptance and owner approval.
- `[DONE]` Record bounded migration, rollback, restart, and production-policy limitations in the JSON/SQLite parity matrix; implementation and full parity remain open.
- `[BLOCKED]` Remove legacy paths only after data migration and rollback strategy are proven.

## 5. Product discovery track

Issues: #4 and #10

This track may proceed conversationally in parallel with stabilization. Runtime implementation remains blocked until decisions are recorded and approved.

### Phase 5.0: Product identity and repository relationship

- `[DECIDED]` The final product name is `Root.ark`; any future visual rebrand or broader branding direction requires a separate owner/product decision.
- `[DECIDED]` D-001 keeps Root.ark active in this repository; future migration or selective reuse into BielOS requires a dedicated architecture, security, and contract phase.
- `[DECIDED]` Root.ark runtime, data, sessions, and authentication remain independent until an explicit integration is designed and approved.
- `[DONE]` Document the current independent Root.ark/BielOS boundary in `docs/architecture/rootark-bielos-relationship-contract.md`; Issue #10 was closed on 2026-08-17. Future integration, migration, identity, and key relationships remain owner-dependent and require separate approval.
- `[PARALLEL-DISCOVERY]` Existing features to preserve, redesign, or retire.

### Phase 5.1: Users and trust model

- `[DECIDED]` Private administrator-controlled storage and transfer service; accounts, compartments, and access are created or approved by an administrator, with no normal public registration.
- `[DECIDED]` Unrelated users may coexist only in rigorously isolated compartments; external links or keys do not create normal users.
- `[DECIDED]` D-004 defines bounded administrator powers, explicit time-limited audited support impersonation, and minimum metadata visibility without plaintext access.
- `[DECIDED]` D-003 selects client-side zero-knowledge protection for user content; the server and administrator do not normally receive plaintext.
- `[DECIDED]` D-005 defines direct administrator account creation, revocable expiring invitations, user-controlled recovery, default retention, and audited permanent deletion.
- `[DECIDED]` D-006 defines trusted-device and recovery-package authorization, compartment-isolated keys, future-content rotation, and authorized offline access.
- `[DECIDED]` Public account registration is not part of the approved model; isolated request or sharing surfaces require separate design and approval.

### Phase 5.2: File and storage behavior

- `[DECIDED]` Backups may preserve encrypted blobs and required metadata, but must not create an administrator plaintext-recovery path.
- `[DECIDED]` D-006 requires client-side key generation, compartment-isolated key sets, rotation for new content after access loss, and protected offline material on authorized devices.
- `[DECIDED]` D-007 requires per-file keys, isolated compartment hierarchies, mandatory recovery-package verification, explicit historical re-encryption, and future-authorization rotation after package compromise; the frozen Phase 8 technical profile records the accepted implementation parameters, while executable proof and product policy remain separate.
- `[DECIDED]` D-008 sets 30-day normal deletion and backup retention, immediate access revocation, and backup-aware cryptographic erasure that cannot be declared complete while service-controlled decryption material remains usable.
- `[DECIDED]` D-009 requires encrypted client-generated previews and indexes, server-blind sharing, local-bridge-only zero-knowledge WebDAV, and eventual mandatory bidirectional synchronization; the accepted architecture/migration contract is documented, while Phase 9 implementation and acceptance remain separate.
- `[DONE]` Record the accepted zero-knowledge architecture and migration contract at `docs/architecture/zero-knowledge-migration-contract.md`; the bounded Phase 9 foundation closeout is recorded below and full zero-knowledge migration remains separate.
- `[DONE]` Complete the independent Phase 8 security closure in `docs/validation/2026-08-14-rootark-phase8-independent-security-closure.md`; the verdict is `PHASE_8_ACCEPTED_FOR_BOUNDED_PHASE_9_FOUNDATION`, with the exact HPKE tuple, sender manifest, deterministic encoding, one-shot wrap construction, candidate policy, and residual risks frozen.
- `[DONE]` Close the bounded Phase 9 foundation as `PHASE_9_BOUNDED_FOUNDATION_ACCEPTED`: the reviewed `rootark-zk-1` implementation and vectors pass locally after reproducible dependency installation; full zero-knowledge migration/runtime/provider/browser/CI/production/release acceptance remains open.
- `[DECISION REQUIRED]` Resolve only the genuine owner decisions: sharing/public-link UX, recovery authority, migration window/UX, and sync conflict UX. Primitive, envelope, nonce, library, vector, parser, and bounded 2FA policy choices are recorded technical/security decisions.
- `[IMPLEMENTED-UNVERIFIED]` Current server-readable encryption, metadata, previews/search, ClamAV, server-native WebDAV, sync MVP, and backup behavior remain legacy/current behavior and are not a claim that Root.ark is zero-knowledge today.
- `[PARALLEL-DISCOVERY]` Local, S3, Google Drive, or hybrid canonical storage.
- `[PARALLEL-DISCOVERY]` Approval workflow and intended purpose.
- `[PARALLEL-DISCOVERY]` Define the remaining sharing recipient, public-link, expiration, and limit details under D-009.
- `[PARALLEL-DISCOVERY]` Define the remaining version, restore, backup-key invalidation, and permanent-deletion mechanics under D-008.
- `[PARALLEL-DISCOVERY]` Define the remaining synchronization, conflict, offline, local-bridge, desktop, mobile, and PWA architecture under D-009.

### Phase 5.3: Privacy and operations

- `[DECIDED]` D-004 permits auditable security and operational logs with actor, IP, device, time, and action, without content, keys, decrypted names, or unnecessary sensitive data.
- `[DECIDED]` D-005 separates immediate access revocation from retained permanent deletion and requires reinforced confirmation for immediate destruction.
- `[DECIDED]` D-008 sets 30-day operational logs, 180-day security/audit logs, immediate access revocation, and truthful pending/completed states for backup-aware cryptographic erasure; detailed access, export, deletion, and privacy rules remain `[OPEN]`.
- `[DECIDED]` D-009 requires quarantine for unverified external uploads and preserves the zero-knowledge boundary for scanning, derived data, sharing, WebDAV, synchronization, and restore.
- `[DONE]` Public-link audit events correlate a link with a one-way SHA-256 token digest and do not persist the bearer token; route-level regression coverage is in `test/public-share-audit-security.test.js`. This closes the audit-secret exposure only; Issue #68 capability and zero-knowledge acceptance remains open.
- `[PARALLEL-DISCOVERY]` Define the remaining audit access, export, deletion, privacy, investigation-extension, quarantine, and operational ownership details.
- `[PARALLEL-DISCOVERY]` Data export and portability.
- `[PARALLEL-DISCOVERY]` Operational ownership, deployment, updates, and recovery.
- `[PARALLEL-DISCOVERY]` Features explicitly rejected or deferred.

### Phase 5.4: Approved product brief

The Round 1–3 status notes below preserve the local decision state at those checkpoints. Issues #4 and #10 were later closed in GitHub on 2026-08-17; the current issue status and remaining implementation gates are recorded in section 8.

- `[DONE]` Record approved Round 1 decisions D-001 through D-003 with consequences and follow-up dependencies; this checkpoint kept Issue #4 open pending final closeout.
- `[DONE]` Record approved Round 2 decisions D-004 through D-006 with consequences and explicitly open deferred details; this checkpoint kept Issue #4 open, while Issue #10's independent relationship was closure-ready locally and future integration remained owner-dependent.
- `[DONE]` Record approved Round 3 decisions D-007 through D-009 with consequences and explicitly open expert architecture and implementation details; this checkpoint kept Issue #4 open, while Issue #10's independent relationship was closure-ready locally and future integration remained owner-dependent.
- `[DONE]` Add `docs/architecture/rootark-bielos-relationship-contract.md` and `docs/architecture/zero-knowledge-migration-contract.md` for the high-risk relationship and zero-knowledge boundaries; these are architecture/threat-model deliverables, not runtime implementation or product acceptance.
- `[DONE]` Synchronize this plan tree with the accepted relationship, zero-knowledge, and parity documents while preserving owner-dependent choices, current implementation limitations, and dated local decision states as historical evidence.
- `[BLOCKED]` Do not silently reinterpret old implementation as the final product contract.

## 6. Feature backlog

Issue: #6

All items below are candidates, not commitments.

### Phase 11 backlog reconciliation — 2026-08-16

- `[ACCEPTED-LOCAL]` `PHASE_11_BACKLOG_RECONCILED` is recorded in `docs/roadmap/phase-11-backlog-reconciliation.md` for the exact accepted Phase 10 starting SHA `76f2a02cf6e3872ab2d7b61ff617021daf893c61`.
- `[DO NOT IMPLEMENT YET]` The canonical nine-item matrix maps current evidence, status, prerequisites, security boundaries, owner decisions, implementation boundaries, acceptance, validation, dependencies, and the required separate future issue for every candidate.
- `[DO NOT IMPLEMENT YET]` TOTP is reconciled to accepted Phase 10; bidirectional sync and WebDAV mutations target Phase 12; search, previews, PWA/clients, groups, and admin UX target Phase 13; deployment prerequisites target Phase 14. At the 2026-08-16 reconciliation, naming and branding remained an owner decision; Issue #4 resolved the product name as `Root.ark` on 2026-08-17, and any future visual rebrand remains a separate owner/product decision.
- `[HISTORICAL SCOPE]` No Phase 12+ source, test, migration, UI, dependency, synchronization, WebDAV, deployment, or product implementation was authorized by that reconciliation turn; later phase-specific authorizations and evidence are recorded below.

### Phase 12: ZK sync and local WebDAV bridge — 2026-08-16

- `[ACCEPTED-LOCAL]` Add the versioned client protocol with stable IDs, deterministic allow-listed metadata, AES-256-GCM/AAD envelopes, key epoch/compartment/device context, Lamport revisions, create/update/move/delete tombstones, and base-revision conflict semantics.
- `[ACCEPTED-LOCAL]` Add an atomic durable pending/seen journal with restart recovery.
- `[ACCEPTED-LOCAL]` Add the loopback-only bearer-protected local WebDAV bridge with containment/symlink/traversal checks, safe PROPFIND/GET/PUT/MKCOL/MOVE/DELETE, journal callbacks, and DELETE-to-trash behavior.
- `[ACCEPTED-LOCAL]` Add the authenticated, bounded, opaque `/sync/v1/objects` routes, including DELETE tombstone persistence, with per-user authorization, atomic persistence, conflict/replay/stale rejection, and no decryption/key handling; existing public WebDAV routes remain unchanged.
- `[ACCEPTED-LOCAL]` Record the independent 65/65 Phase 12 focused gate; the local executable slice passes 4/4. Broader dependency/provider/browser/production validation remains separate.
- `[BLOCKED]` Provider/browser/production validation, deployment hardening, release acceptance, and remote/owner review remain external to this local implementation.

### Phase 14: Deployment/adapters/resilience — 2026-08-16

- `[IMPLEMENTED-UNVERIFIED]` Add standard-library `/health` and fail-closed `/ready` adapters for JWT, explicit TOTP policy, master-key, and provider-critical configuration; responses are unauthenticated and sanitized.
- `[IMPLEMENTED-UNVERIFIED]` Normalize provider errors, cap retry/backoff and cancellation, provide idempotency helpers, and redact secret-bearing log/metric values.
- `[IMPLEMENTED-UNVERIFIED]` Attest protected sync records during sync-store restart, backup creation, and restore archive validation without decrypting ciphertext or accepting plaintext/key fields; preserve backup, trash, version, and route contracts.
- `[IMPLEMENTED-UNVERIFIED]` Focused failure-mode coverage is recorded in `test/phase14-deployment-resilience.test.js`; provider, dependency, native-binding, TLS, production, remote CI, and release gates remain open.

### Phase 15: Local release gate — 2026-08-16

- `[ACCEPTED-LOCAL]` Add `scripts/validate-release-gate.js` and preserve the exact Phase 14 starting SHA `bcf0861e3c6987331228816cb479ade525b3b555`.
- `[ACCEPTED-LOCAL]` Repair only the transitive `brace-expansion` lock resolution from 5.0.8 to the reviewed 5.0.9 registry tarball and integrity; package manifest parity and audit threshold remain unchanged.
- `[ACCEPTED-LOCAL]` The controlled pre-commit matrix records 13 passed, 0 failed, and 1 expected clean-worktree block. It covers lock/provenance, syntax, artifacts, diff, secret-material patterns, Phase 9 crypto, Phase 10 auth/TOTP, Phase 12 sync/WebDAV, Phase 13 client/groups, Phase 14 readiness/attestation, backup/restore, high-severity audit, and ciphertext-only evidence.
- `[BLOCKED]` Provider credentials/interoperability, browser/device behavior, live production/TLS/rollback, remote CI for the final commit, product approval, publication, and independent Phase 16 review remain external gates.

### Phase 16: Final security/quality review — 2026-08-16

- `[ACCEPTED-LOCAL]` Protocol v2 metadata AAD/schema enforcement, recoverable WebDAV overwrite journaling, bidirectional encrypted sync, strict client/offline boundaries, protected index/preview identity binding, and approved `rootark-zk-1` opaque group wraps are implemented and locally reviewed.
- `[ACCEPTED-LOCAL]` The controlled final-head cross-phase matrix recorded 66/66 tests passed, with separate realtime transport 4/4 and upload-security 12/12 boundary runs; syntax validation recorded 116/116 passed. WebDAV PUT has a distinct durable mutation event and explicit protocol-v2 translation, and the browser protected store now has an in-memory session hook.
- `[BLOCKED]` Canonical full `npm test` was attempted but remains blocked by the unavailable `better-sqlite3` native binding in the disposable install; remote CI, browser/provider/live-production/TLS, owner approval, and release evidence remain external.
- `[RECONCILED — 2026-10-06]` The previously unnamed Draft-PR statement cannot be mapped to a current live PR. PR #96 is merged; PR #95 remains open with its current CodeQL and Security Regression checks passing, while Issue #94's multi-process/replica enforcement gate remains unresolved. Merge state is not release authorization; no Phase 17 item is created or inferred.

### Authentication and administration

- `[ACCEPTED-LOCAL]` 2FA/TOTP Issue #9 is implemented and security-reviewed within the bounded local scope; final independent evidence is 52/52 focused and 616/616 broad tests, with remote/publication/release acceptance remaining separate.
- `[DO NOT IMPLEMENT YET]` Recovery and session-management UI.
- `[ACCEPTED-LOCAL]` Phase 13 adds authenticated group CRUD/membership with an atomic JSON store; `manageUsers` is required and folder `groupIds` add membership access without changing individual sharing.
- `[IMPLEMENTED-UNVERIFIED]` Issue #394 removes a deleted account's persisted group memberships and invalidates affected key manifests by advancing their epochs before deleting the user record. `test/auth-security.test.js` and `test/issue-394-group-membership-deletion.test.js` cover account recreation and store persistence; local green verification remains blocked by the isolated HTTP harness connection refusal and Docker runner availability.
- `[IMPLEMENTED-UNVERIFIED]` Issue #394: user creation refuses a username that still owns folders, files, encrypted-file access, public links or pending uploads and belonged to a deleted account. The request answers 503 when any of those stores, or the deletion history, cannot be read or has an unexpected shape. `test/issue-394-retained-ownership.test.js` covers each store on Linux (WSL, Node 22.22.1); manual delete/recreate acceptance remains.
- `[IMPLEMENTED-UNVERIFIED]` Issues #394/#400: a deleted username that still has synced objects or history cannot be recreated, so the new account cannot read them; an unreadable or malformed sync store answers 503. Covered by `test/issue-394-retained-ownership.test.js` (Windows, Node local). Manual delete/recreate acceptance remains.

### Search and previews

- `[DO NOT IMPLEMENT YET]` SQLite FTS5 content indexing.
- `[DO NOT IMPLEMENT YET]` Advanced filters.
- `[ACCEPTED-LOCAL]` Protected client index and preview services use browser AES-256-GCM and local decrypt-before-search/render; server search/preview behavior remains unchanged.
- `[DO NOT IMPLEMENT YET]` Thumbnail generation and lifecycle.

### Clients and protocols

- `[ACCEPTED-LOCAL]` Installable public-shell PWA, service-worker cache exclusions, encrypted client-local offline queue boundary, and opaque Phase 12 browser protocol adapter are present.
- `[ACCEPTED-LOCAL]` Bidirectional encrypted synchronization is implemented by the protocol-v2 `SyncEngine`; provider/browser/production acceptance remains external.
- `[ACCEPTED-LOCAL]` Deterministic remote-wins conflict handling, tombstones, retry, and deletion sync are covered by focused engine tests.
- `[ACCEPTED-LOCAL]` The protocol-v2 `sync:start` entrypoint runs the bidirectional engine; the legacy uploader requires an explicit development-only opt-in.
- `[ACCEPTED-LOCAL]` WebDAV PUT/MOVE/DELETE mutation events translate into strict protocol-v2 journal operations with trash/rollback protection.
- `[DO NOT IMPLEMENT YET]` Mobile client or mobile-specific strategy.

### Product and interface

- `[DO NOT IMPLEMENT YET]` Future visual rebrand or route/branding migration; none is authorized by the product-name decision alone.
- `[ACCEPTED-LOCAL]` Minimal groups admin section and protected-search/offline status panel are wired into the existing UI; no redesign was performed.
- `[DO NOT IMPLEMENT YET]` New product features proposed casually in chat without discovery and issue creation.

## 7. Documentation and release readiness

### Phase 7.0: Documentation synchronization

- `[LATER]` Rewrite README to match the actual stack and capabilities.
- `[LATER]` Add safe setup and environment-variable documentation.
- `[LATER]` Link backup, migration, trash, WebDAV, sync, scanning, and security documents.
- `[LATER]` Clearly label MVP limitations and unvalidated claims.
- `[LATER]` Remove references to dependencies or architecture that no longer exist.

### Phase 7.1: Release gate

- `[ACCEPTED]` Phase 8 independent security verdict is `PHASE_8_ACCEPTED_FOR_BOUNDED_PHASE_9_FOUNDATION`; the bounded Phase 9 foundation is now `PHASE_9_BOUNDED_FOUNDATION_ACCEPTED`, while Phase 15 remains `RELEASE_GATE_BLOCKED_ENVIRONMENT`.
- `[BLOCKED]` Critical security findings closed or explicitly accepted.
- `[BLOCKED]` Repeatable tests and CI pass for the exact release SHA.
- `[BLOCKED]` Disposable operational validation completed.
- `[BLOCKED]` Backup and restore procedure proven.
- `[BLOCKED]` Secrets and generated data excluded.
- `[BLOCKED]` Deployment exposure and TLS/reverse-proxy configuration documented and verified.
- `[BLOCKED]` Product trust model and intended audience explicitly approved.
- `[BLOCKED]` Known limitations published honestly.

## 8. Immediate execution order

Issues #1, #2, #3, #4, #6, #7, #9, #10, and #11 were closed in the live repository state by 2026-08-17; their dated checkpoint notes remain historical evidence and do not imply that separately tracked future features are implemented.

1. `[PR VALIDATION]` Issue #67's bounded source-level completion candidate is implementation commit `9cc0241a4b212bfcfd7cea29b62aaefe16336aa6` plus test-only commit `7eb3407778dafc340f21b5de1ddd96fe70c7c12f` on `bielxdh3/deb-root67`; it adds pause review, explicit retention expiry status/audit, and restore-operation audit coverage. The six acceptance criteria are mapped in the [#67 evidence ledger](validation/2026-12-07-issue-67-acceptance-evidence.md). Exact latest-tree local validation passed 180 tests with two Windows-only skips plus syntax and diff checks; hosted checks are rerunning and independent review is pending. See the 2026-12-16 checkpoint above for retained limitations and the older 2026-12-10 notes for historical evidence.
2. `[DONE]` Structured product discovery Rounds 1 through 3 and decision D-010 are recorded; Issues #4 and #10 were closed on 2026-08-17. Future implementation still requires a separate approved issue and its prerequisites; Issues #63 and #64 do not authorize implementation.
3. `[BLOCKED]` Approve individual future features only after stabilization and discovery. Issues #6 and #9 were closed on 2026-08-17; any remaining or new feature work still requires its prerequisites, owner decisions, and a separate approved issue.

## 9. Plan-tree update rule

When completing a task:

1. verify the actual final commit and branch;
2. record the exact validations performed;
3. distinguish passed, failed, blocked, and not run;
4. update only the affected plan-tree items;
5. do not erase historical limitations;
6. link the PR, issue, validation report, or architecture decision;
7. select the next item based on remaining risk, not novelty;
8. stop instead of inventing filler phases.

## 2026-11-11 late Issue #66 four-plane execution checkpoint

1. `[LAB PARTIAL]` PR #300 W31 unpublished `16ea2e919b1b` retains Windows volume-root, every ancestor, and source HANDLEs; NTFS lab 18 PASS/1 expected SKIP reported. Separate same-SID lab issuer is not an independently operated self-hosted custodian; WSL unavailable for this SHA.
2. `[LAB REVIEWED / NOT PUBLISHED]` PR #298 `5eca8be765c2` (parent published `e209a6ee`) received two independent narrow SOURCE GO for CodeQL lab-only scope and foreign-FD test. Windows full suite 18 PASS / 1 expected SKIP / 0 FAIL; WSL evidence remains outstanding; exact-child hosted CodeQL/GHAS unavailable.
3. `[SECURITY BLOCKED]` PR #301 child `1b608915` has worker-reported RED-to-GREEN repairs but two new independent SOURCE NO-GO on postcallback crypto.verify/timingSafeEqual, revocation push/includes, and mutable compartments; needs a new tested child, two fresh SOURCE GO and Windows/WSL full gates; PR #302 cryptographic/DEV-OFF candidates still require closure of remaining P2 findings and same-SHA independent review; no DEV-OFF result authorizes production IO.
4. `[PRODUCT BLOCKED]` Implement real protected original-A/all-ancestor native `RootSession`, signed durable PREPARE/COMMIT and positive CFAPI/FOD pin/picker without changing success tests into expected denials.
5. `[EXTERNAL GATES]` Provision distinct self-hosted operator/monotonic custody, prove Windows 10 CFAPI and physical powercut, then rerun both-platform tests and hosted CI before considering Draft change/merge/release. Current decision: NO-GO.

### Subsequent exact-SHA reconciliation (unpublished, not a release verdict)

- `[LAB / CODEQL PARTIAL]` PR #298 remote remains `e209a6ee`; local `5eca8be` has two independent narrow SOURCE GO (workers 33 and 42). The Windows Node 22 `issue-67-controlled-restore.test.js` completed **18 PASS, 0 FAIL, 1 SKIP** on the exact child, and the swapped-foreign-inode targeted test passed separately. No WSL/ext4 result or child-hosted CodeQL/GHAS check is available; do not publish or call the product ready on these facts alone.
- `[SECURITY NO-GO]` PR #301 published `e1ca644b`; local `bba41b9f` and sibling `72d65e4b` have identical trees, not sequential patches. Independent SOURCE NO-GO identified post-KeyObject `Date.now`/nonce replay and authorization-crypto concerns, post-getter `Array.prototype[Symbol.iterator]` omission in owner/CURRENT role-key separation, and late capture of expected account scope/operation/minimumHead/nonce in inventory/physical proof verification (including anti-rollback). Corrections and genuine Ed25519 RED-to-GREEN evidence are not yet validated at a final SHA. No publication.
- `[DEV-OFF REVIEW PARTIAL]` PR #302 remote remains `e0af8397`; local descendant `7baea943` (parent `cadf2789`) passed Windows Node22 **62 PASS, 0 FAIL, 4 SKIP** in a detached verification worktree. One independent SOURCE GO for this exact child was received; second review and WSL/ext4 validation remain necessary. Local dual-SQLite floor state is **not** independent operator custody or permission for production I/O.
- `[PRODUCT STILL BLOCKED]` PR #300 remote `c928d894` has only two returned successful checks in the latest compact query, not evidence of an entire passing canonical matrix. RootSession is unconditionally unavailable; original physical A, all ancestors, same-SID/UID write exclusion, native ingress no-replace, complete FOD positive behavior, cold PREPARE/COMMIT and separately administered self-hosted witness are still unproven. #306 is tracked separately and is not a release authority.
- `[RELEASE GATES]` Windows 11 does not prove Windows 10 CFAPI and process-exit testing is not physical powercut. Keep all PRs in their current state, do not change `Root/main`, and do not merge, deploy, or release. The four planes remain LAB / native product / independent custody / release.

### Later local code checkpoints — still not publish/release approvals

- `[LAB POSITIVE / PRODUCT NO-GO]` PR #300 local `fc837826998f7fb9ac93d9b4a43df94a79d7fae9` descends directly from published `c928d894` (not from this documentation lineage). It exercises a genuinely signed Sync v2 Ed25519 operation, selection, AES-GCM decryption and native Windows NTFS HANDLE-relative no-replace publication. The parent lacked this mode (RED); the child passed **6/6 Windows Node22 tests** in a separate worktree. A subsequent full W26 run returned **24 PASS / 1 FAIL**, then a full rerun returned **25 PASS / 0 FAIL**; do not erase the initial failure. It remains LAB only: no registered CFAPI callbacks, independent enrolled original-A/ancestor custody, RootSession, durability proof or production authorization. Exact-SHA source reviews and Linux remain outstanding at this checkpoint.
- `[CRYPTO CANDIDATE / NO MERGE]` PR #301 local `f5b666e292f3f23c9efd0a9b7038333af1e93ab4` is a direct child of `bba41b9f`, addressing post-KeyObject clock/RNG/authorization/owner-key iterator hazards and late expected scope/operation/nonce/inventory-floor snapshots. Implementer reports genuine Ed25519 A/B **13 RED parent → 13 GREEN child** and 122 selected ZK green tests. An independent Windows Node22 run passed **44/44** focused tests and **9/9** issuer bridge tests. A broader run had three Windows ACL-bootstrap failures also reproduced on the parent; do not suppress. Exact-SHA SOURCE, WSL/ext4 and hosted CI remain outstanding. Capturing Date.now does not prove a monotonic external clock.
- `[DEV-OFF SOURCE REVIEWED]` PR #302 local `7baea943` now has **two** independent exact-SHA SOURCE GO (workers 41 and 42) for its bounded SQLite/owner-signature patch, and separately run Windows22 **62 PASS / 4 SKIP**. WSL and independent operator proof are absent. No production I/O authority is granted.

### Latest same-SID FOD race / CodeQL verification (local, not published)

- `[LAB POSITIVE / NO PRODUCT AUTHORITY]` #300 new child `fbc503a70a2f907984c89ef05be35d86e42c8434` from `fc837826` adds a real **second same-SID Node process** that waits for native retained-directory rendezvous, creates and fsyncs a competing destination, holds its descriptor during native atomic no-replace, and leaves the exact foreign bytes/FileId intact. Native code now also reopens the surviving stage relative to the held directory HANDLE and compares identity/actual bytes to the original source HANDLE. Newly introduced feature test RED on parent (parent returned `FOD_POSITIVE`), then **1/1 GREEN** on child; full isolated child signed FOD suite **7 PASS / 0 FAIL**. This is a capability RED, **not** a demonstrated parent security exploit. Concurrent execution of signed FOD + W26 yielded **31 PASS / 1 FAIL** in `PRECREATE_SCRATCH_DIRECTORY` (invalid/timed-out precreate signal); that test subsequently passed alone **1/1**. Preexisting W26 on `fc837826` was observed **24 PASS / 1 FAIL**, then **25/25** twice. Do not infer stable canonical CI from these runs. WSL absent, no second independent SOURCE GO for child, no push.
- `[CODEQL / GHAS PARTIAL]` #298 published `e209a6ee` has a failed GHAS CodeQL check with **25 HIGH annotations**: 24 located in four disposable Issue #67 laboratory scripts and 1 historical test alert at `test/issue-67-controlled-restore.test.js:541`. The local `5eca8be` excludes only the experimental lab directory and replaces the test's mutable-path read with its held foreign FD. It has two narrow SOURCE GO and Windows **18 PASS / 1 SKIP**, but the prospective exact-child hosted GHAS outcome is unknown; the repo-wide open code-scanning API returned zero, which does not invalidate the historical PR-specific failed check.
- `[RELEASE NO-GO]` #306 remains OPEN/non-Draft with eight applicable checks green at its published head, without a recorded approving review. #65 is CLOSED; #66 and #67 remain OPEN. This is monitoring information, not permission to merge. Windows 10 physical CFAPI, independent 100% self-hosted operator, original-A/ancestor custody, durable recovery, powercut and both-platform signoff are still absent.

- `[INTEGRATED LOCAL LAB / NO PUSH]` #300 integrated candidate `f5cd2e63`
  combines the earlier held-file and ancestor W21/W31 tests with signed
  FOD publication and external same-SID collision. The actor now retains
  its foreign file descriptor until a post-kernel completion signal, not an
  arbitrary sleep. Windows Node22 combined physical LAB tests **17 PASS,
  0 FAIL, 1 SKIP**. RootSession remains OFF; no independent root-A custody,
  positive CFAPI product operation, Windows10 proof or powercut.
## 10. Earlier mission dependencies — 2026-11-07 GitHub checkpoint

**Snapshot only; historical phases above remain unchanged.** The current [mission dependency graph](rootark-main-execution-mission.md#2026-11-07-live-dependency-graph) and [exact PR/CI status matrix](validation/2026-11-06-rootark-wave-execution-status.md#2026-11-07-live-github-status) distinguish implemented feature code, reviewed **Ready for review** PRs, Draft integration stacks, and blocked operational gates.

- [IMPLEMENTED / READY] #63 protected 64-revision search (#293 4ea7f7cd); #64 Android ciphertext staging (#291 68a3fc0a); #67 non-atomic signed historical 1–32-object restore (#288 737304bf); #242 experimental session-bound WebRTC (#284 859adf0b); and #68 portable owner-issued offer CLI (#294 d2cc72ec). Ready is GitHub reviewer state, not release certification.
- [IMPLEMENTED / DRAFT] #66 real manual verified picker combined with prior pin/journal safeguards in #295 0b395611; #68 fixed 1–8 pre-issued object offer redemption in #296 23124120, DEV-OFF only. Previous reviewed #292 df59cd1c pin guard and #294 d2cc72ec remain unchanged.
- [VIRTUAL / UNVERIFIED] #288 + #295 cross-composition exists only as Git tree 677e4d4c; current combined RED/GREEN/CI and owner-signed SyncV2↔ZK1 account/object/revision/digest/epoch authority mapping are not certified. Never publish the tree as a real merged branch.
- [CI / INCOMPLETE] #293 [42328562537 attempt 2](https://github.com/bielxdh3/Root.ark/actions/runs/42328562537) and #294 [42328729476 attempt 2](https://github.com/bielxdh3/Root.ark/actions/runs/42328729476) passed. #295 [42368335353 attempt 1](https://github.com/bielxdh3/Root.ark/actions/runs/42368335353) completed FAILURE (mandatory Windows FAIL, canonical Windows and Ubuntu PASS); #296 [42370102210](https://github.com/bielxdh3/Root.ark/actions/runs/42370102210) Windows jobs running; #251 [42329893711 attempt 2](https://github.com/bielxdh3/Root.ark/actions/runs/42329893711) Windows canonical running.
- [BLOCKED / EXTERNAL] R1 independent custody/TLS/provider durability/cutover; real Windows 10 CFAPI placeholder provider; physical Android owner-pinned device enrollment and CEK; production TURN/cross-NAT. #63/#64/#66/#67/#68/#94/#203/#242 remain OPEN; Root/main baseline remains ea0445df8ccd8f17da2c70572786d298491fd2c2. GitHub refreshed to 30 Ready/16 Draft (original 28 Ready untouched; #293/#294 newly Ready). No Ready PR was modified by this documentation change.

**NEXT:** resolve the exact Windows CI exceptions; obtain verified scratch cross-composition evidence and owner-signed bridge design before claiming integrated release; keep external R1/platform acceptance separate. Do not merge, deploy, activate cutover or close issues based on this checkpoint.

## 11. 2026-11-07 13:02 UTC follow-up — updated, still non-production

The preceding section remains a **historical checkpoint**. The later [dependency graph](rootark-main-execution-mission.md#2026-11-07-1302-utc-dependency-update) and [status matrix](validation/2026-11-06-rootark-wave-execution-status.md#2026-11-07-1302-utc-follow-up) record **49 OPEN, 30 Ready for review, 19 Draft**, according to GitHub at this time; Ready is a review state only. The original 28 Ready were not changed by the documentation task, but #294 reverted to Draft due to a concrete zero-byte CLI P2, while newly opened #299 was Ready.

- [INTEGRATED SOURCE / DRAFT] #66 picker/pin [#295](https://github.com/bielxdh3/Root.ark/pull/295) advanced to `5bac9e8e`; combined #66+#67 [#298](https://github.com/bielxdh3/Root.ark/pull/298) has commit `c47d2dbb` with tree **677e4d4c**. That tree was **virtual in the preceding checkpoint** and is now the real commit tree, but #298 stays Draft, unmerged and uncertified for deployment or external custody.
- [CURRENT #68 / REVIEW BLOCKER] [#294](https://github.com/bielxdh3/Root.ark/pull/294) at `d2cc72ec` is Draft because of independently identified zero-byte CLI P2; child [#296](https://github.com/bielxdh3/Root.ark/pull/296) is Draft at `14f7dc6e`. A separate #63+#68 scratch composition tree `d327552b` has cross-suite validation **in progress**, not a reviewed merged release.
- [ADDITIONAL PRS / PLATFORM] [#299](https://github.com/bielxdh3/Root.ark/pull/299) `71784ed0` was Ready for review for experimental P2P; [#300](https://github.com/bielxdh3/Root.ark/pull/300) `9f3e3ffa` was Draft for a read-only CFAPI probe. Physical Windows 10 provider, TURN/cross-NAT production and Android device trust remain unproved; local Android candidate `4a3db203` has two independent P2 findings and is unpublished.
- [CI / GATES] [#251](https://github.com/bielxdh3/Root.ark/pull/251) exact `a4f327f2` [Security Regression 42329893711 attempt 2](https://github.com/bielxdh3/Root.ark/actions/runs/42329893711) is **SUCCESS**. [#295](https://github.com/bielxdh3/Root.ark/pull/295) exact `5bac9e8e` [42374437851](https://github.com/bielxdh3/Root.ark/actions/runs/42374437851) was **IN PROGRESS** at verification; no all-green claim. Local signed SyncV2↔ZK10 mapping candidate `dddee9b8` has two independent P2 findings, remains unpublished and supplies no R1.

**NEXT:** close the independent P2 findings and verify source/CI on each new exact SHA; separately obtain owner-provisioned external monotonic custody, verified physical Android and Windows 10 CFAPI, and production TURN before any operational acceptance. No merge, deploy, cutover, branch rewrite or issue closure follows from these entries.

## 12. 2026-11-07 13:06 UTC — new upstream review blockers

The 13:02 UTC **30 Ready / 19 Draft** count above remains a dated historical observation. The refreshed [GitHub review state](rootark-main-execution-mission.md#2026-11-07-1306-utc-review-blocker-update) was **49 OPEN / 26 Ready / 23 Draft**. Four changed review states were confirmed: [#278](https://github.com/bielxdh3/Root.ark/pull/278), [#288](https://github.com/bielxdh3/Root.ark/pull/288), [#284](https://github.com/bielxdh3/Root.ark/pull/284), [#299](https://github.com/bielxdh3/Root.ark/pull/299) all **Draft**; #294 was already Draft. Peer-reported findings awaiting remediation: #278 **P1+3 P2**, #288 **P1+2 P2**, #284 **3 P2**, #294 **1 P2** (zero-byte CLI). Dependent #299 returned to Draft on #284's unresolved findings. These counts are neither reproduced exploits nor release certifications.

**REVIEW ORDER:** repair/review #278, #288, #284 and #294 on their own exact SHAs; then re-evaluate dependent #295/#298, #299 and #296 respectively. Existing bounded GO for #298 cannot dismiss its #288 ancestor P1. #251 previous full CI remains scoped to `a4f327f2`; this local documentation update still needs review. Continue the R1, physical Windows 10 CFAPI, Android and TURN NO-GO boundaries.

## 13. 2026-12-03 #333 dependency remediation checkpoint

**[IMPLEMENTED / DRAFT]** PR [#333](https://github.com/bielxdh3/Root.ark/pull/333) dependency remediation commit `4925e0ecd48adaafd406c54ef72419e13c232621` remains based on `Root/main` at `dbca6e913d060a10d8740228fac1e93a8281d66c`. The change is limited to the `minimatch` override and its two lockfile package records. It uses the `^11.0.10` floor from published #331 commit `7304361d64da3c4fa8e7d0863d9fccfcbce20659`; the lockfile matches the published #331/#330 lock bytes, resolving `minimatch` 11.0.10 and `@isaacs/nonrecursive-glob-match` 1.1.0 with their registry integrity hashes.

- **Local checks:** `npm run validate:dependencies` found 0 vulnerabilities; `npm ci --ignore-scripts --dry-run` completed; `git diff --check` passed.
- **Hosted evidence on dependency commit `4925e0e`:** `dependency-review` passed in run [47229847108](https://github.com/bielxdh3/Root.ark/actions/runs/47229847108); Ubuntu full validation, Windows mandatory release gates, and Windows canonical tests were still in progress at the first exact-head snapshot. No exact-head review was recorded; the PR remained Draft.
- **Prior exact-head failures on `2ebf676e`:** the Ubuntu audit and Windows mandatory gate failed on one high-severity `minimatch` advisory (locked 11.0.4; affected 7.4.0–11.0.7). Windows canonical tests reached 3,031 TAP results with zero reported failures but timed out at 57 minutes. The task did not change that timeout.

**NEXT:** Complete all required checks on the final PR head and obtain an exact-head review before considering review readiness; keep #333 in Draft meanwhile. The broader plan-tree `[NEXT]` item remains JSON/SQLite parity and migration/restart validation with disposable fixtures.

## 2026-12-06 issue #68 capability-token storage checkpoint

- [PR #348](https://github.com/bielxdh3/Root.ark/pull/348) adds a forward-only, collision-checked SQLite migration for uppercase-`C` local capability keys, preserves lowercase legacy keys and existing URL lookup, and records the issue's criterion evidence in [`docs/validation/issue-68-criterion-map.md`](validation/issue-68-criterion-map.md). Local filesystem generation binding documentation now includes `ctimeMs`; protected ZK grants remain explicitly distinct from local bearer quotas.
- Disposable SQLite migration and selective-write validation passed **14/14**; `npm run validate:syntax` checked **952** files with **0 failures**. The scoped HTTP suite could not reach assertions because the Windows protected-fixture ancestry failed its ACL preflight (`Untrusted principal can replace chunk staging path`); no ACL or fixture custody state was changed. No live data migration was run.
- At this checkpoint PR #348 was Draft with exact-head hosted checks and review pending. Independent owner/recipient custody, production deployment, real recipient-device enrollment and acceptance, post-egress receipt/revocation acceptance, and physical acceptance remain open; issue #68 remains open. Migration 10 does not rewrite separate pre-existing SQLite backups, WAL/SHM or filesystem snapshots, JSON compatibility files, exports, proxy logs, or recipient copies; downgrade requires restoring a pre-migration SQLite backup before using an older binary.

## 2026-12-16 legacy public-share hardening candidate

- [CANDIDATE] Add exact-issuer listing and revocation for legacy links, opaque management identifiers and cookie names, current creator-access checks, consistent unavailable responses for expired links, token-digest JSON keys, uniform share-audit metadata, and operation-specific rate-limit buckets in a same-host SQLite store. Existing public URL shape and declared operations stay in place.
- [LOCAL VALIDATION] JavaScript syntax checks and `git diff --check` passed. The SQLite rate-limit store and public-link repository tests passed. Focused HTTP tests stopped at the Windows disposable-fixture ACL preflight before reaching assertions; no ACL checks were weakened. Exact-head hosted checks and review remain pending.
- [NOT A CLOSURE] The issue remains open. This candidate does not establish multi-host rate-limit coordination, production proxy/log handling, recipient-bound sharing, or deployment acceptance.

**NEXT:** confirm the focused HTTP regressions and exact-head review on the published candidate before treating this code slice as review-ready.

### 2026-12-17 review follow-up — PR #434

- [TRANSITION COMPATIBILITY] Pages rendered after this update use the existing `/status` request to refresh quotas when the opaque download-receipt cookie is not observed. A tab that already loaded older HTML keeps its old cookie-name lookup; reload it to receive the status-query fallback before another download attempt.
- [IMPLEMENTED / LOCAL VALIDATION] Digest-only legacy-link revocation now records an SQLite management-digest tombstone. Reads, quota imports, and stale whole-map saves honor it. `node --test test/public-links-repository.test.js` passed, and the owner HTTP revocation/tombstone regression passed 1/1.
- [IMPLEMENTED / LOCAL VALIDATION] Capability password sessions now use the stable alias identity for new cookies and preserve still-valid prior cookies across JSON key rekeying with authenticated encryption. Audit events use a stable non-authorizing identifier across raw and stored token forms. The duplicate-link manager shows a matching identifier during creation, selection, and confirmation. `node --test test/public-share-review-regressions.test.js` passed 10/10.
- [HOSTED VALIDATION PENDING] Exact-head CI and OrcAuditor review remain pending for the pushed follow-up. The PR and Issue #68 remain open; this checkpoint does not claim production, multi-host, or recipient-bound acceptance.

**NEXT:** finish exact-head CI and the requested OrcAuditor review; preserve the remaining Issue #68 gates below.

### 2026-12-18 OrcAuditor P2 — PR #434 dialog cancellation

- **[CONFIRMED P2 / RED-GREEN]** A close request for the revocation dialog reused `#app-dialog.returnValue = "confirm"` from link selection and could reach `DELETE /share/manage/:id`. `RootarkUI.dialog` now clears `returnValue` for each opening. `test/public-share-dialog-return-value.test.js` failed on the prior behavior and passed after the fix.
- **[BROWSER REGRESSION]** Added `test/public-share-management-escape-browser.test.js` with the real workspace and dialog. It is **skipped locally** because Playwright is unavailable; Orca browser use is disabled, loopback binding was denied, and the bounded headless fixture did not mount. No real-browser result is claimed.
- **[LOCAL VALIDATION]** The focused public-share suites reported **18 passed, 0 failed, 1 skipped** (the browser test). `node --check` passed for the changed UI file and both new tests. Final staged `git diff --check` passed. Exact-head hosted CI is pending.
- **[LIMITS]** Issue #68 remains open and partial. No server route, other share behavior, issue state, or `experiments/issue242-webrtc` content changed. No merge or deployment was performed.

**NEXT:** the follow-up below supersedes this checkpoint.

### 2026-12-19 OrcAuditor P2 — PR #434 shared-dialog concurrency

- **[CONFIRMED P2 / RED-GREEN]** A delayed `GET /share/manage` could replace an open folder-deletion confirmation. Submitting the replacement link-selection form invoked both close handlers and sent `DELETE /folders/:id`. `RootarkUI.dialog` now serializes requests that use the shared `#app-dialog`; a queued list appears only after the current dialog closes. The regression exercises the real `managePublicShares` and `removeFolder` handlers and records API deletes; against the prior code it reproduced `DELETE /folders/folder-1`.
- **[LOCAL VALIDATION]** `node --test test/public-share-dialog-return-value.test.js` passed **2/2**; the same file failed against the prior UI implementation with the unexpected folder DELETE. Targeted `node --check` and `git diff --check` passed.
- **[HOSTED VALIDATION PENDING]** The local broad suite did not complete because the checkout lacks several installed dependencies. No dependencies were installed or changed. Confirm exact-head CI after push. Issue #68 remains open; no issue edit, merge, or deployment was performed, and no files in `experiments/issue242-webrtc` changed.

**NEXT:** the P3 follow-up below supersedes this checkpoint.

### 2026-12-19 OrcAuditor P3 — bounded public-download receipt wait

- **[CONFIRMED P3 / RED-GREEN]** After the status refresh, a download with no receipt kept scheduling polls indefinitely. The client now ends the follow-up polling window after 20 attempts, keeps the download button disabled, and focuses an explicit action to reopen the original link. The regression failed against the fetched `af5948f1` source because a timer remained scheduled, then passed with the change.
- **[LOCAL VALIDATION]** `node --test test/public-share-review-regressions.test.js` passed 19/19. `node --check` passed for `server.js` and the regression file; `git diff --check` passed. The repository-wide `npm test -- --test-reporter=dot` run had not returned a summary at this checkpoint.
- **[HOSTED VALIDATION PENDING]** Exact-head CI and the follow-up OrcAuditor review remain pending for the correction commit. No merge or deployment was performed; Issue #68 remains open.

**NEXT:** confirm exact-head CI, reply to and resolve the P3 thread with the correction commit, then request `/orcauditor review` only when CI is green.

## 2026-12-16 issue #68 conservative quota-default candidate

- [CANDIDATE] New local-file capabilities now default omitted `maxViews` and `maxDownloads` to one each. Explicit integer `0` opts into unlimited use; malformed, fractional, negative, or out-of-range counts fail before creating a capability. The legacy `/share` route keeps its existing omitted-limit behavior. JSON and SQLite HTTP regression cases cover these defaults, explicit unlimited values, malformed counts, and legacy compatibility.
- [LOCAL VALIDATION] `npm run validate:syntax` checked 982 JavaScript files with 0 failures; targeted `node --check` and `git diff --check` passed. The focused Windows HTTP test did not reach route assertions because its disposable authority fixture rejected the existing ACL ancestry; no ACL checks were weakened. This is an unvalidated local execution path, not a requirement for extra infrastructure or operational acceptance.
- [NOT A CLOSURE] Issue #68 remains open and partial. This candidate does not add folder/object sets, `list`/`add`/`upload`, cloud or encrypted-file bearer links, anonymous protected-ZK links, or recipient-bound local links. Independent custody, physical-device acceptance, and production proxy/log behavior were not validated in this task and are not treated as barriers to this code change.

**NEXT:** confirm the candidate route tests on the PR's hosted checks and review the remaining unsupported scopes and policy boundaries before any issue-closure decision.

## 2026-12-17 Issue #392 PR #433 F169 audit-retention race

- **[CONFIRMED P2]** The PR review found that saveAuditLogsImpl read archived IDs from the sidecar before obtaining the primary SQLite writer reservation. An overlapping archive could commit and prune that ID before the stale snapshot wrote it back.
- **[IMPLEMENTED / RED-GREEN]** Audit saves and archival now reserve the primary writer before consulting or updating the sidecar. A disposable cross-process regression pauses a stale snapshot after its archive lookup, overlaps an archive attempt, and verifies the archived ID remains out of the primary table and present in the durable sidecar. It failed on the prior implementation and passes with the fix.
- **[LOCAL VALIDATION]** The issue #392 audit regression file passed **3/3**. The related strict audit, collision, backup, restore, and migrated-pending cleanup files passed **31/31** sequentially. An earlier parallel run timed out two 50-second restore subprocesses; both tests passed individually and in the sequential run.
- **[CONFIRMED P2 / RED-GREEN — writer contention]** The latest inline review found that `archiveAuditLogs` can fail its primary `BEGIN IMMEDIATE` after the initial writer probe, before the current event reaches `deferAuditLog`. Retention and the main-table save now share the existing contention handler: a busy primary writer defers the current event to the durable sidecar path, while integrity and other non-contention errors still propagate. The production-path regression failed with the wrapped `SQLITE_BUSY` before the change and passes afterward.
- **[LOCAL VALIDATION — contention follow-up]** The audit production-path file passed **6/6**, including the contention regression; `npm run validate:syntax` checked **995** JavaScript files with **0 failures**; `git diff --check` passed. The real SQLite contention integration test was not run locally because the disposable Windows path did not pass the repository's trusted-ancestor ACL check.
- **[LIMITS]** This checkpoint changes no UI and does not close Issue #392 or authorize merge, deployment, or release.

## 2026-12-17 Issue #392 PR #433 migration CLI configuration

- **[CONFIRMED P3 / RED-GREEN]** `db:migrate` now loads the local `.env` before importing database modules and enforcing `DB_ENABLED`. The README setup step explicitly enables SQLite with `DB_ENABLED=true`; a disposable CLI regression failed before the fix with `DATABASE_DISABLED` and passes afterward.
- **[LOCAL VALIDATION]** The migration CLI regression and existing disabled-storage/import guards passed **3/3**; `npm run validate:syntax` checked **995** JavaScript files with **0 failures**; `git diff --check` passed. A full `npm test` run did not complete: after 20 reported failing tests it produced no new output for over seven minutes and was stopped without a final summary. Exact-head hosted CI remains the complete-suite gate.
- **[LIMITS]** No UI or user data was changed. Issue #392 remains open; this work does not authorize PR merge, deployment, or release.

## 2026-12-17 Issue #392 PR #433 master-key readiness parity

- **[CONFIRMED P2 / RED-GREEN]** `/ready` accepted a legacy persisted master key with POSIX mode `0644`, an invalid environment value when a valid file existed, and a non-canonical Base64 value that runtime rejects.
- **[IMPLEMENTED]** Readiness now uses the runtime key reader with `createIfMissing: false`, sharing environment precedence, key formats, canonical Base64 validation, persisted-file validation, and POSIX `0600` enforcement without creating a key. README documents changing an existing key's permissions in place while preserving its bytes.
- **[LOCAL VALIDATION]** `node --test test/phase14-deployment-resilience.test.js test/server-master-key.test.js` passed **18/18** with **1 Windows-only skip**; `npm run validate:syntax` checked **995** files with **0 failures**; `git diff --check` passed. The readiness mode regression uses a disposable file and a controlled POSIX platform value on Windows.
- **[LIMITS]** Native POSIX CI remains the check for platform file-mode behavior. No UI, user data, deployment, or issue state was changed.

## 2026-12-17 Issue #392 PR #433 bounded WebSocket heartbeat revalidation

- **[CONFIRMED P2 / RED-GREEN]** Unsolicited and repeated WebSocket control `pong` frames could each trigger a synchronous full user-list read outside the message-rate budget. The server now accepts one pong for each outstanding heartbeat before revalidating the session; the regression still rejects revoked sessions on an expected pong.
- **[LOCAL VALIDATION]** The regression failed on the prior code (`1 !== 0`) and passed after the fix; the focused session-revocation file passed **4/4**. `npm run validate:syntax` checked **995** JavaScript files with **0 failures**.
- **[LIMITS]** Local Windows server-backed auth/realtime tests could not reach their assertions because the disposable fixture failed its chunk-staging ACL preflight (`Untrusted principal can replace chunk staging path`). Hosted CI on the pushed head remains the completion gate. No UI, user data, deployment, or issue state was changed.

## 2026-12-19 Issue #392 PR #432 audit read reservation and restore crash test

- **[CONFIRMED CI FAILURE]** At PR #432 HEAD `4fe02f029dd91e9ba425e23e5ac881c37a921f0e`, the Windows mandatory release gate failed in the final `npm test` at `test/backup-restore-transaction-boundary.test.js`, test `restart rolls back crashes inside quarantine journal and commit boundaries`, through its child-process status assertion. The separate Windows syntax-and-tests check only reflected that release-gate failure.
- **[CONFIRMED P2 / RED-GREEN]** A verified audit read now reserves the primary database and durable sidecar in the same main-then-sidecar order as append and retention. A real two-process regression attempts a sidecar deferral during the paused chain read; it failed before the reservation fix and passes after the writer retries and promotes the event.
- **[RESTORE TEST BUDGET]** The existing test has a 60-second overall limit and two nested child operations each bounded at 20 seconds, while its outer fixture limit was 30 seconds. The fixture limit is now 50 seconds, below the existing 60-second test limit; the recovery assertions and overall test bound remain unchanged.
- **[LOCAL VALIDATION]** The sidecar regression passed **1/1** after a demonstrated RED; the temp-directory collision regression passed **1/1**; `node --check` passed for the changed JavaScript files and `git diff --check` passed. `npm run validate:syntax` produced no summary within 60 seconds and was stopped. The audit repository chain test could not pass its Windows temporary-path ACL preflight locally.
- **[LIMITS]** Exact-head hosted CI and a fresh OrcAuditor review remain pending. No UI, issue state, merge, deployment, or release changed.
- **[FOLLOW-UP CI TRIAGE]** PR #432 at `c044b32b4b5e07d4341ce49bba34cdb31398869b` failed both Windows canonical shards. Shard 1 maps to `test/issue-63-ordinary-search-http.test.js` and a sanitized `request timed out` from the 10-second HTTP helper; the route is not present in the CI evidence. Shard 2 maps to `test/issue-392-audit-temp-directory.test.js`, whose nested consistent-read test failed its child status assertion.
- **[DETERMINISTIC REGRESSION]** The consistent-read fixture now prepares the writer before starting the reader, then releases it through a marker only after the reader holds its reservation. It checks an explicit writer outcome instead of relying on a 2-second observation window. On this Windows workspace the direct concurrency regression and temp-directory wrapper each passed **1/1** after that change.
- **[HTTP LIMIT]** The local ordinary-search HTTP fixture failed to announce readiness within its existing 15-second bound before issuing requests. The CI failure is separately known to be a request timeout, and the exact route remains unavailable in sanitized logs. The timeout budget is unchanged; the request helper now includes method and path in a future timeout error. Root cause and exact-head hosted validation remain pending.
- **[2026-12-19 FOLLOW-UP — PR #432 HEAD `82b7f8076a404b436a00c8a6b884a9636601f65b`]** The next Windows canonical run failed `test/issue-63-ordinary-search-http.test.js`; its privacy-filtered error digest matches `request timed out: POST /auth/login` at the 20-second request cap. Shard 2 failed the child-status assertion in `test/issue-392-audit-temp-directory.test.js`; the existing hosted summary did not identify the nested failure. The candidate keeps all HTTP assertions, raises only the demonstrated login budget to 30 seconds and its enclosing Windows test budget to 60 seconds, and replaces raw nested TAP output with existing hash-only child diagnostics. Exact Node 22 hosted validation remains pending.
- **[LOCAL VALIDATION / LIMITS]** `node --check` passed for both changed JavaScript tests, the child-diagnostics suite passed **17/17**, and the audit temp-directory wrapper passed **1/1** under local Node `24.14.1`. The ordinary-search fixture failed before reaching its assertions because the disposable server did not become ready within its existing 15-second startup bound; local Node `24.14.1` is below the repository's supported `^24.22.1` range. Do not treat those local results as exact-head Node 22 CI evidence.

## 2026-12-20 Issue #392 PR #432 dev/test rate limiter

- **[CONFIRMED P3 / RED-GREEN]** The development/test ZK1 lab route was excluded by the shared API rate-limit `skip` predicate and also installed the same limiter a second time. The predicate now exempts only `POST /upload-chunk`; the lab route relies on the global guard mounted after public static files, so each request is counted once.
- **[LOCAL VALIDATION]** The new HTTP regression failed before the fix (`200` instead of the expected `429`) and the focused file passed **2/2** after the fix. `node --check` passed for the changed JavaScript files and `git diff --check` passed.
- **[LIMITS]** Local Node `24.14.1` is below the supported `^24.22.1` range. The full suite and exact-head hosted CI are not yet confirmed. No PR merge, deployment, or release occurred.

## 2026-12-21 Issue #68 capability sharing owner controls

- **[IMPLEMENTED CANDIDATE]** The workspace now issues scoped local-file capabilities with explicit operation choices, one-hour and single-use defaults, and a separate confirmation before a remote file falls back to a legacy URL. The owner manager lists opaque capability identifiers and revokes them without sending the bearer in a URL; capability QR generation sends its bearer only in a same-origin POST body.
- **[LOCAL VALIDATION]** `node --test test/public-share-review-regressions.test.js test/public-share-dialog-return-value.test.js` passed **29/29**. The 413 fallback and modal permission-feedback regressions each failed on parent `b404268f` and passed after correction; `node --check` passed for the changed JavaScript files and `git diff --check` passed. The server route suite could not load because `bcryptjs` is absent from this checkout; the SQLite repository test was not run under the host's no-database test restriction.
- **[LIMITS]** Exact-head hosted CI, browser interaction/visual checks, and the requested OrcAuditor review remain pending. This candidate does not close Issue #68 or claim provider parity, anonymous protected-ZK sharing, recipient binding, or production proxy/log validation.

**NEXT:** verify the pushed candidate with exact-head CI, request one `/orcauditor review` after CI is green, and resolve any findings before marking this plan item complete.

## 2026-12-22 Issue #68 browser acceptance fixes

- **[CONFIRMED / RED-GREEN]** Public download answered 403 in a real browser because `no-referrer` made the form POST carry `Origin: null`; the two share pages now use `strict-origin`. The share controls never reached browsers with the cached shell (cache bumped to v28, then v29 after merging the base, which had also shipped a v28). The link manager radio was stretched across the dialog, and a long unbroken file name made it scroll sideways.
- **[LOCAL VALIDATION]** Ubuntu (WSL) Node 22.22.1: issue-68 capability, permission and public-share files 125 passed, 0 failed, 9 skipped; `test/phase13-client-ux.test.js` 22/22. Headless Edge against a disposable server: create, download once, exhaustion, list, revoke, revoked link unavailable, at 1280 and 375 px.
- **[LIMITS]** The same route tests stop at the Windows fixture ACL check on this host. No screen reader pass, production proxy, physical recipient device or custody evidence. Issue #68 stays open.
