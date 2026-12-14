# Issue #67 protected-recovery acceptance evidence

Updated 2026-12-14 against exact published `Root/main` `6402a6724772cc166bac20a148660f041f6c8704`. The previously observed audit candidate `bielxdh3/root-audit-68-1213` at `3c689f9554e149b0c3086d9675a61458f46c14f2` is an ancestor of this main head. Relevant merged PR commits #271, #262, #288, #355, #401, #412, and #415 are also ancestors. The issue remains open; this reconciliation does not approve policy values or claim operational acceptance.

## Acceptance criteria

“Missing” means the complete issue criterion is not established. Existing foundations are recorded as evidence, not promoted to acceptance.

| Issue criterion | Status | Exact-main evidence and remaining gate |
| --- | --- | --- |
| A compromised authorized client cannot immediately erase every historical recovery point through ordinary sync operations. | **Missing** | Merged PR #415 preserves in-window per-object versions when capacity permits and refuses overflow with HTTP 507 `SYNC_RECOVERY_CAPACITY` before object, history, revision, or replay state changes. A paused-device exception also fails closed at the 32-version bound. The configured 24-hour default is not an approved protected horizon, and the history still resides on the application host. No immutable, independently controlled off-host copy or anti-rollback evidence exists. See [sync recovery protection contract](../architecture/sync-recovery-protection-contract.md#nominal-retention-and-pruning). |
| Detection can operate without decrypting protected content on the server. | **Achieved for the implemented metadata-only detector** | `src/routes/sync.js` accounts for operation class, device, object, and burst-window metadata; it does not inspect ciphertext or filenames. `test/issue-67-sync-burst-guard.test.js` exercises burst pause behavior. Owner approval of production thresholds, window, scope, and slow cross-device attack coverage remains separate. |
| False positives can be reviewed and resumed safely without data loss. | **Missing** | Merged PR #271 provides re-authenticated resume; #355 adds audit assertions for actor, role, target device, action, and result. The focused tests preserve current object/history data when a write is refused and exercise resume. The architecture contract records that no integrated false-positive review path or unique caller-session correlation is established. |
| Recovery from a protected snapshot is testable and auditable. | **Missing** | Merged #262 and #288 provide signed per-object historical restore, durable partial outcomes, and conservative resume. `test/issue-67-controlled-restore.test.js` and `test/issue-67-historical-restore.test.js` cover those flows. They do not implement a protected immutable archive, atomic batch/global rollback, off-host custody, or a protected-snapshot restore/expiry audit event. Decryption after restart and an external-provider round trip is not evidenced. |
| Retention expiry is explicit and cannot be silently shortened by a normal client. | **Missing** | PR #415 prevents an accepted write from shortening the configured retention window when capacity allows and rejects overflow safely. `nominalExpiresAt` remains advisory; expired records may remain until pruning, and there is no service-controlled expiry transition. The protected horizon, holds, capacity budget, and expiry rules require owner decisions. |
| The threat model covers legitimate bulk edits, compromised devices, replay, quota exhaustion, and malicious delete storms. | **Missing: documented, proof incomplete** | The [architecture contract](../architecture/sync-recovery-protection-contract.md) names the threats. Merged tests cover burst pause, capacity rejection, atomic signed-batch refusal, and restart-related state. The focused client regression now verifies that HTTP 507 leaves one operation pending and unacknowledged, then retries the exact same envelope and acknowledges once after success. Evidence is still missing for legitimate bulk-edit review, slow or cross-device continuation, holds/expiry, interrupted protected writes, and provider round-trip recovery. |

## Owner-dependent retention and recovery policy

The approved issue goal does not choose production detector thresholds, window, or scope; a minimum protected horizon; quota/capacity, hold, and service-driven expiry rules; resume and restore authority; required audit/session fields; supported storage providers; or allowed Zero-Knowledge metadata leakage. These decisions must be recorded by the owner before they can become acceptance criteria or implementation defaults.

## Independent custody

No independently operated off-host R1 archive, monotonic anti-rollback floor, physical durability evidence, or recovery from that independently controlled copy is established. The current counters, pauses, and history remain in the application sync store; local tests and same-host state do not prove custody against host loss or replacement.

## Deployment and owner acceptance

No production deployment or real operational recovery was performed or evidenced in this task. The owner has approved the broad issue goal, but has not accepted the unresolved retention/recovery policy or independent custody. Local tests and hosted CI do not substitute for deployment, operational, or owner acceptance evidence.

## Validation boundary

- **Local client regression:** On exact `Root/main` `6402a6724772cc166bac20a148660f041f6c8704`, a clean `npm ci --no-audit --no-fund` from the committed lockfile installed 284 packages with Node 24.14.1 / npm 11.11.0. The locked direct dependencies included `@hpke/core` 1.10.1, `@hpke/dhkem-x25519` 1.8.1, and `libsodium-wrappers-sumo` 0.8.4. `node --test test/issue-67-recovery-capacity-client.test.js` passed **1/1**. The test verifies no immediate retry or acknowledgement on 507, durable pending state, identical-envelope retry, and one acknowledgement on success.
- **Initial local attempt:** The pre-existing shared install lacked `libsodium-wrappers-sumo`; the test failed before assertions. The clean lockfile install in a disposable linked worktree supplied the missing locked dependency and the one focused rerun passed. No production files or dependencies were changed.
- **Published CI:** PR #415 is merged at `79a9c4216c9cfe5a7779ffa6dc6e2a42a0239eae`, an ancestor of current main. GitHub returned five completed successful workflow runs associated with its source head `fb1c94a90eb7d93968bbd6dcfc64bb63f0d8e4fa` (Security Regression, CodeQL, provider/Android, PostgreSQL 18, and Dependency Review). Those workflows validate the merged server/batch work; they are not a hosted result for the separate client regression.
- **Earlier evidence:** The PR #415 record reports 64/64 local Node 24.14.1 tests across the burst-guard and signed-batch server suites and exact-head hosted validation. Earlier 46/46 and original standalone-client results remain tied to their recorded SHAs; they are not current-main local reruns.

Keep issue #67 open. The next step is an owner decision on protected-retention and recovery policy, followed by separate independent-custody, physical-durability, and real deployment evidence.
