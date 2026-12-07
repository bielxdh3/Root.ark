# Root.ark issue #68 post-#363 evidence review

Status: partial. This independent review checked the delivery and scope of PR #363 against the published `Root/main` tree and recorded the acceptance boundaries that remain. It does not certify production readiness or close issue #68.

## Delivery and scope

- Live `Root/main` at review time: merge commit `9d1f9a6b90748a665b25dd2370eea75030e3e823` (verified with `git ls-remote`). Its parents are prior main `063615dc903ef63cbadd608b9ce2eb39f86a5f88` and PR head `0ffd443fd40abaf762ff460ad584739f40aac587`; the PR metadata also reports merged=true and merge SHA `9d1f9a6b90748a665b25dd2370eea75030e3e823`.
- Comparing the two merge parents shows only two changed files: `docs/validation/issue-68-criterion-map.md` (2 additions, 2 deletions) and `test/issue-68-capability-token-storage.test.js` (48 additions). No application runtime file changed.
- The new disposable SQLite regression closes the parent connection, starts a child Node process against the same test database, consumes one download and revokes the capability, then reopens SQLite in the parent and checks the persisted download count, revocation tombstone, and now-unresolvable bearer. Local rerun at PR head: `node --test --test-reporter=spec test/issue-68-capability-token-storage.test.js` - **5 passed, 0 failed**.
- GitHub Actions on the exact PR-head `pull_request` event reported Security Regression run `47866390358`, CodeQL run `47866390488`, and Dependency Review run `47866390286` as successful. The PR body reports the remaining required hosted checks passed, but the combined-status endpoint returned no contexts, so this review did not independently retrieve every required check. On the merge commit's separate `push` event, CodeQL and Dependency Review succeeded while Security Regression run `47892333382` was still in progress at lookup time.

## Acceptance gaps against the published tree

The issue's current acceptance criteria and the published [capability-sharing contract](../architecture/capability-sharing-contract.md) remain broader than PR #363. The PR validates one persistence property for local SQLite bearer capabilities only.

| Gap | Evidence in published main | Still needed |
| --- | --- | --- |
| Recipient identity and forwarding | Local bearer possession remains transferable within the already-granted single-file scope. Protected ZK grants bind an exact recipient account and enrolled device. | Owner decision on whether each sharing mode permits anonymous forwarding or requires a named recipient; recipient enrollment and acceptance against the exact candidate. |
| Supported operation and resource scope | Local capabilities allow `view`, `preview`, and `download` for one local, unencrypted file generation. The contract excludes folder/object sets, `add`, `upload`, and `list`; cloud-backed and encrypted files are unsupported. | Owner-approved operation/resource matrix before claiming the broader issue goal is met. Validate every allowed and denied operation at its service/route boundary. |
| Lifetime and quota policy | Local `maxViews` and `maxDownloads` are optional; `0` means unlimited. Protected ZK grants have a 24-hour maximum and no per-use quota or multi-host ledger. PR #363 adds persistence evidence across process restart for one local download quota and revocation. | Owner decision on finite limits, charge units and failure/partial-operation charging; define whether exact distributed counts are required. Add evidence for the chosen behavior. |
| Brute-force throttling | `server.js` contains high-entropy local tokens and share-route rate limiting. The published map identifies no direct issue #68 assertion for threshold, rejection behavior, or cross-process enforcement. | A focused regression assertion and, for deployment claims, evidence of the effective limiter configuration. This is an engineering evidence gap, not a demonstrated vulnerability. |
| Protected metadata and logs | Application tests cover selected redaction properties. The contract notes protected grant rows intentionally retain ciphertext-identifying metadata and account names; external proxy/access logs are outside application tests. | Owner approval of allowed metadata and retention, plus operator evidence that deployed proxy, access, and analytics logs handle secrets and protected metadata as intended. |
| Independent custody and physical recipient acceptance | Protected sharing is documented as DEV-only for already trusted devices; existing fixtures do not establish independent trust-material or device-history custody, production rollout, or real recipient acceptance. | Independent owner/recipient custody evidence and physical acceptance against the exact candidate SHA. This gate is separate from CI and local tests. |

## Verdict and closure evidence

PR #363 delivery is verified, with the limitation that not every required hosted check was independently retrievable in this review. Its scope is a regression test plus evidence-map update; no product behavior changed. Issue #68 remains open until owner policy is approved, the applicable engineering evidence is complete, deployment logging is validated, and required independent custody and recipient acceptance are recorded. No live migration, deployment, or physical recipient test was performed here.
