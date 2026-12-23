# Issue #67 protected-recovery acceptance evidence

Implementation candidate: branch `bielxdh3/deb-root67`, implementation commit `9cc0241a4b212bfcfd7cea29b62aaefe16336aa6` plus test-hygiene follow-up `7eb3407778dafc340f21b5de1ddd96fe70c7c12f`, based on `Root/main` at `2676775af084f62aac2b3aa17774e2a3c92b289c`. Issue #67 remains open. The statuses below describe the source-level behavior and automated evidence in this candidate; they do not claim independent custody or production operation.

## Acceptance criteria

| Issue criterion | Status | Evidence and limits |
| --- | --- | --- |
| A compromised authorized client cannot immediately erase every historical recovery point through ordinary sync operations. | **Met at the sync API boundary** | Overwrite/delete operations preserve prior encrypted versions and crypto metadata. Ordinary clients cannot shorten retention or remove protected versions. The service keeps up to 32 versions per object, protects the configured 24-hour minimum window and paused-device versions, and refuses an unsafe write with HTTP 507 before object/history/revision/replay mutation. This is per-object history on the application sync store; expired versions can later be pruned, and host compromise or replacement is outside this boundary. |
| Detection operates without decrypting protected content on the server. | **Met** | Route detection uses operation kind, device ID, opaque object ID, and time/count metadata. It does not inspect plaintext, ciphertext contents, filenames, or keys. `test/issue-67-sync-burst-guard.test.js` exercises the route behavior. |
| False positives can be reviewed and resumed safely without data loss. | **Met for the authenticated CLI workflow** | `GET /sync/v1/devices/:deviceId/pause-review` returns a bounded reason/count summary and up to 32 opaque object IDs. The `review-pause` CLI uses a separate configured device and prints canonical JSON; it rejects malformed or path-bearing responses. Existing password/2FA resume authorization is preserved. Tests assert review does not mutate current objects/history and resume leaves them intact. There is no browser review screen. |
| Recovery from a protected snapshot is testable and auditable. | **Met for signed per-object encrypted-history restore** | Existing signed restore/partial-resume tests verify the client-side restore path. Accepted restore-shaped operations now emit `sync.recovery.restore_operation` with opaque IDs; a route regression asserts the event. The server recognizes the client-visible operation marker and does not prove which source version was selected or that plaintext was recovered. This is not an immutable archive, atomic multi-object rollback, or off-host recovery. |
| Retention expiry is explicit and cannot be silently shortened by a normal client. | **Met for the configured minimum window and pruning transition** | History responses expose service-computed `nominalExpiresAt` and `retentionExpired`; strict operation validation rejects client-provided retention fields. Service pruning emits content-free `sync.recovery.expired` with opaque object ID and count. Expiry means the minimum protection window has ended; it does not promise immediate deletion. Tests cover explicit expiry, client-field rejection, and pruning audit. |
| Threat model covers legitimate bulk changes, compromised devices, replay, quota exhaustion, and malicious delete storms. | **Met as a documented and tested per-device model** | The architecture contract names legitimate bulk changes, compromised authorized devices, replay, bounded-capacity exhaustion, and delete storms. Route/client tests cover burst pause, replay-safe refusal, HTTP 507, review, resume, and retained history. Cross-device slow attacks can remain below per-device thresholds, and there is no aggregate byte quota; both limits are explicit in the contract. |

## Conservative implementation defaults

The implementation preserves the repository's existing configurable defaults: a 24-hour minimum window, 32 versions per object, and pause thresholds of 200 destructive operations per device or 16 per object in 10 minutes. Pause scope remains per device. These are conservative source defaults, not owner-approved production policy. At capacity, the service fails closed instead of shortening an in-window or paused-device history record.

The pause review summary is an aid, not a determination that activity is malicious or benign. Resume clears only the target device pause and counters; restore is a separate signed operation that preserves the displaced current state. Audit details omit file paths, names, plaintext, ciphertext, and keys.

## Validation on the implementation commits

On Node `v22.24.0` / npm `9.2.0`, after a disposable lockfile install (`npm ci --ignore-scripts --no-audit --no-fund`), this TAP run passed against the exact implementation tree in commit `9cc0241a4b212bfcfd7cea29b62aaefe16336aa6`:

```text
node --test test/issue-67-sync-burst-guard.test.js test/issue-67-resume-client.test.js test/issue-67-controlled-restore.test.js test/issue-67-historical-restore.test.js
182 tests: 180 passed, 2 skipped (Windows-only cases), 0 failed
```

After the test-only secret-literal assertion was tightened, the same four suites were rerun at exact tree `7eb3407778dafc340f21b5de1ddd96fe70c7c12f` using `node --test --test-reporter=dot`; the command exited 0. The changed client test also passed independently, 4/4.

`node --check` passed for `src/routes/sync.js`, `public/client/rootark-sync-adapter.js`, and `sync-client/rootark-sync-v2.js`. `git diff --check` passed. No database-backed, Docker, service, deployment, or physical durability test was run. Hosted PR checks and `/orcauditor review` are recorded by the PR after they complete.

## Explicit non-claims

Recovery history and pause/counter state are stored in the application sync store. This candidate does not provide independent off-host R1 custody, a monotonic anti-rollback floor, an aggregate byte quota, an account-wide pause, protection from a compromised host/operator, provider certification, or physical power-loss evidence. Slow activity spread across devices can evade per-device thresholds. These boundaries are recorded for review; they do not block source-level completion of issue #67 under the task's stated evidence rule.

## 2026-12-21 authenticated session provenance follow-up

Pause state and content-free recovery audit events now retain the authenticated `sessionVersion` epoch alongside the device ID. The epoch is copied from the server-authenticated user context, validated as a non-negative safe integer, and written in both the audit actor and audit details so it survives the repository's structured audit projection. No token, cookie, or key is recorded. The available value is an account revocation epoch, not a unique per-login session ID.

`node --test test/issue-67-session-provenance.test.js` passed 4/4 after a RED/GREEN cycle. `node --check` passed for the changed JavaScript files and `git diff --check` was clean. Route regressions in `test/issue-67-sync-burst-guard.test.js` assert that pause state and restore audit retain the epoch, but were not run locally: `npm ci --ignore-scripts --no-audit --no-fund --offline` stopped before installing dependencies because `zip-stream@7.0.5` was absent from the local npm cache. No network install, Docker test, or database-backed test was attempted.

## 2026-12-22 per-account byte limit follow-up

Creates are not destructive and the 32-version cap is per object, so one authorized device could grow the shared sync store without bound. Retained ciphertext is now capped per account (`SYNC_RECOVERY_MAX_BYTES`, default 256 MiB) on single and signed-batch writes, with fail-closed HTTP 507. `test/issue-67-recovery-byte-quota.test.js` and the route case in `test/issue-67-sync-burst-guard.test.js` cover refusal, retained history, tombstones at the limit, audited reclaim of expired versions, and batch atomicity. This is not a deployment-wide quota. A review follow-up made the limit count whole stored records (empty files and metadata included) and reclaim the written object's own expired versions; both have regression cases that failed first. A second follow-up measures UTF-8 bytes instead of UTF-16 units and counts the current copy of each object, which the store writes beside its history; both cases failed first. A delete carrying a payload no longer uses the tombstone exemption (also failed first). A third follow-up removes the exemption: every delete's stored record is measured, and deletes without content may only use a fixed 16 MiB reserve above the limit (boundary case with long delete metadata failed first).
