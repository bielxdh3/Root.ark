# Android physical-device acceptance

Status: **incomplete.** Round 1 records a verified APK installation, but Round 2
found no trusted HTTPS certificate path and no launchable app under the
`dev.rootark.android` package on the Fossibot. No authenticated list, TOTP
login, protected viewer, screenshot/task switcher, or backup-transfer result is
claimed. JVM tests and the debug APK build do not replace these checks.

## Prerequisites

- A physical device on Android 13 / API 33 or newer.
- For this run, do not request or set a PIN. Mark checks requiring device
  credential as `aguarda bloqueio de tela` and do not attempt them.
- A disposable test server over trusted HTTPS, a disposable account, and
  generated files. Never use real user data.
- A debug APK and an owner-approved V2 enrollment package for checks that open
  protected content.
- Explicit approval from the device owner before anything is installed or run.

## Run record

- Device: Fossibot F101 Pro; Android 13; security
  patch `2024-05-05`.
- APK: existing artifact `16840148478` from [workflow run
  49456356740](https://github.com/bielxdh3/Root.ark/actions/runs/49456356740),
  completed with conclusion `success`. Run head / build source SHA:
  `a7c0f21569126af963e116d313fe35296399cd00`. The artifact's provenance file
  records the same run ID, source SHA, and APK hash. APK SHA-256:
  `1cbd024b0145bac7c2a4534d158069845867530c0c0f1dd1b85cc99e538f7a08`.
- Procedure source: closed, unmerged PR #370 head
  `5bc824652e53fcfe1a90e00c7e1e879ebf805cde`, based on
  `Root/main@9d1f9a6b90748a665b25dd2370eea75030e3e823`. The deleted branch was
  unavailable; the PR head ref was fetched and checked against the PR metadata
  before this file was recovered.
- Source divergence: the APK source is a later descendant of the same base
  (`9d1f9a6b...`). Between the PR head and APK source, `android/` differs only by
  this unmerged acceptance document; the Android app source files are unchanged.
  The APK source contains the TOTP route (`POST /auth/login/2fa`) and paged
  metadata route (`GET /sync/v1/objects?view=metadata`) in server source, while
  the task branch's starting SHA `28747c6ebdac873650e2d5a3c6193824e7cc9985`
  lacks those routes. No backend result is claimed from that starting branch.
- Synthetic test setup: the local contract server was bound to loopback and its
  `/health` endpoint returned 200. It loaded the checked-in Android pagination
  fixture (64 + 64 + 2 synthetic rows) and was configured to accept only synthetic credentials.
  Host-side probes of two Cloudflare Quick Tunnel attempts returned HTTP 404 from the edge over
  QUIC and HTTP/2; the local request log shows no device API request. Tailscale Serve required admin enablement; certificate issuance was unavailable. No CA was installed and no PIN was entered.
- Device access: the app package was absent before this run. After installation,
  Android reported `mInputRestricted=true`; waking the display and one upward
  swipe left the device on the keyguard/notification shade. No credential was
  requested or entered.

### Round 2 run record — 2026-12-15

- Starting checkpoint: branch `bielxdh3/root-64-fossibot-acceptance`, SHA
  `ae6c246075b313b067884cfe9a31dcc389d2d2ef`; the worktree was clean before
  device work.
- Keyguard: `dumpsys trust` reported `secure=false` and `deviceLocked=0`.
  After wake and `wm dismiss-keyguard`, WindowManager reported
  `isKeyguardShowing=false`. No PIN was requested or entered.
- Display power: `stay_on_while_plugged_in` was `7` before the run. It was set
  to stay on over USB for the round, then set to off (`0`) afterward; the
  recorded starting value `7` was not restored.
- App availability: package-specific PackageManager lookup reported
  `Unable to find package: dev.rootark.android`; a launch attempt reported
  `No activities found to run`. No APK was installed.
- HTTPS fallback: Tailscale `1.106.5` was running and the device peer was
  online. `tailscale serve status` had no Serve configuration. Tailscale
  certificate issuance was unavailable for the configured account. No
  currently valid matching
  certificate was found in the Windows user or machine personal stores, and
  the worktree search found no PEM/CRT/CER/PFX/P12 certificate. No server or Serve
  route was created, no existing route was changed, and no CA or trust bypass
  was used.
- Because no trusted HTTPS path was available, this round did not send login,
  TOTP, or metadata requests. The fallback checks 3, 7, and 12 could not start:
  the app package was absent, so there was no authenticated inventory row or
  viewer for check 3, no MainActivity for screenshot/task-switcher inspection
  in check 7, and no app-private directory or backup operation for check 12.

### Round 2 no-PIN acceptance summary

The no-PIN keyguard check **passed**: Android reported a non-secure, unlocked
keyguard; dismissal succeeded without a credential prompt, and no PIN was
requested or entered. The detailed run is recorded at [commit
`48a518aa`](https://github.com/bielxdh3/Root.ark/commit/48a518aac4299a2f45de57308994f42191fc35b4)
and the contemporaneous handoff is `notes/rootark-issue64-fossibot-round2-20261215.md`.

- **Sanitized evidence:** the app package was absent and trusted HTTPS was
  unavailable. The loopback contract fixture used synthetic pagination data
  and received no device request. No APK, CA, trust bypass, Tailscale Serve
  route, or device-facing server was created or changed.
- **Cleanup:** the display-awake setting ended at `0` (off); the run record says
  it started at `7`, so the starting value was not restored. The handoff records
  an empty disposable staging directory whose removal was rejected; artifact
  cleanup is unconfirmed. No device access or settings changes were made for
  this summary.
- **Limitations:** login, TOTP, metadata, protected-viewer,
  screenshot/task-switcher, private-storage, and backup checks were not run.
  This is partial no-PIN evidence, not Android app acceptance.
- **Repeatable pass/fail:** pass the no-PIN gate only when the keyguard is
  non-secure and dismisses without a credential prompt, with no PIN requested
  or entered. Fail and stop if any credential prompt appears. Pass settings
  cleanup only when each temporary setting matches its recorded starting value
  and disposable artifacts are accounted for; otherwise mark cleanup
  unverified. Keep app checks blocked until an approved launchable build and a
  trusted HTTPS endpoint are available.

## Checklist

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | HTTPS login and TOTP on a real network | Succeeds; cleartext and invalid certificates are refused | **Blocked in rounds 1 and 2:** no trusted HTTPS origin reached the device. Round 2 Tailscale certificate issuance failed because the account does not support TLS certificates; no matching alternate certificate was available. No login or TOTP request was sent. |
| 2 | Paged metadata list | Pages load; 401, 403 and 409 behave as documented | **Blocked in rounds 1 and 2:** no trusted HTTPS app session; 401/403/409 were not exercised on the handset. No metadata request was sent in Round 2. |
| 3 | Protected content without enrollment | Blocked screen, no plaintext | **Blocked:** no authenticated inventory row was available to select. Round 2 also found the app package absent, so no protected viewer was opened. Prior source review says `showProtectedObject` uses the blocked state when `VerifiedTextPreview.isAvailable` is false. |
| 4 | Keystore key security level (`KeyInfo`) | Hardware-backed, user authentication required, bounded validity window | **aguarda bloqueio de tela**: `AndroidKeySecurityPolicy` requires TEE or StrongBox, hardware-enforced device credential, and a 30-second validity window. No key was created or inspected on device. |
| 5 | Protected read after the validity window | Asks for PIN or biometric again | **aguarda bloqueio de tela**: the key is configured for device-credential authentication with a 30-second window; no credential prompt was triggered. |
| 6 | Protected read with valid enrollment | Verified text preview of at most 64 KiB | **aguarda bloqueio de tela**: requires device credential and an owner-approved V2 enrollment package; no package was imported. |
| 7 | Screenshot and task switcher | Content hidden (`FLAG_SECURE`) | **Partial:** the prior WindowManager observation reported `SECURE` on `MainActivity`; screenshot and task-switcher preview were not visually checked. Round 2 could not launch the app because its package was absent. |
| 8 | Background, logout, restart | Session, preview and ciphertext cache are gone | **Session portion blocked:** no authenticated session was established. Preview/cache/restart remainder: **aguarda bloqueio de tela**. Source review confirms `onStop` calls `clearSensitiveState`, which clears session, preview, offline inventory, and ciphertext cache. |
| 9 | Owner floor after reboot | Persists; a stale or revoked grant is refused | **aguarda bloqueio de tela**: no owner floor was provisioned or tested across reboot. |
| 10 | Floor file removed or replaced | Access denied, no silent re-enrollment | **aguarda bloqueio de tela**: no floor file was modified. |
| 11 | Floor lock via `Os.open` and `fstat` | Descriptor identity matches; no descriptor leak over repeated reads | **aguarda bloqueio de tela**: source uses `O_NOFOLLOW` / `O_CLOEXEC`, `fstat`, and explicit descriptor close; repeated device reads were not run. |
| 12 | App-private storage and backup | Not readable by other apps, excluded from backup | **Partial:** the prior shell UID check received `Permission denied` for the app-private directory; PackageManager flags omitted `ALLOW_BACKUP`. Source manifest sets `allowBackup=false` and excludes app data in backup/device-transfer rules. No second-app probe or backup transfer was run; Round 2 found the app package absent and performed no private-storage or backup operation. |

## Source checks for screen-lock-dependent cases

- `AndroidKeySecurityPolicy` requires TEE/StrongBox, hardware-enforced user
  authentication, `AUTH_DEVICE_CREDENTIAL`, a 30-second validity window, the
  expected key purposes, and generated origin.
- `OwnerOfflineHardwareFloor` generates an AES-256-GCM Keystore key with device
  credential authentication; its file-lock adapter uses `Os.open`, `Os.fstat`,
  no-follow flags, and explicit close handling.
- The protected viewer remains blocked without a separately provisioned V2
  enrollment package and verified owner grant. This source check does not replace
  physical hardware evidence.

## Not covered

Passing this list does not prove hardware rollback resistance: restoring a whole
Keystore or OS snapshot stays outside the local guarantee. A real backup transfer
and visual task-switcher inspection also remain unverified in this run.
