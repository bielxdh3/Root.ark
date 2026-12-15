# Android physical-device acceptance

Status: **incomplete.** The supplied APK was verified and installed on the
Fossibot, but a trusted HTTPS endpoint could not be made reachable and the app
remained behind Android keyguard. No authenticated list, TOTP login, or protected
viewer result is claimed. JVM tests and the debug APK build do not replace these
checks (see [README](README.md#verification-and-remaining-gaps)).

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

- Device: Fossibot F101 Pro, serial `F101Pro240600198`; Android 13; security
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

## Checklist

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | HTTPS login and TOTP on a real network | Succeeds; cleartext and invalid certificates are refused | **Blocked:** no trusted HTTPS origin reached the device, and keyguard prevented app interaction. No login or TOTP request was sent. |
| 2 | Paged metadata list | Pages load; 401, 403 and 409 behave as documented | **Blocked:** no authenticated app session or device list request; 401/403/409 were not exercised on the handset. The available fixture is synthetic and the local service received only its health check. |
| 3 | Protected content without enrollment | Blocked screen, no plaintext | **Blocked:** no authenticated inventory row was available to select. Source review confirms `showProtectedObject` uses the blocked state when `VerifiedTextPreview.isAvailable` is false. |
| 4 | Keystore key security level (`KeyInfo`) | Hardware-backed, user authentication required, bounded validity window | **aguarda bloqueio de tela**: `AndroidKeySecurityPolicy` requires TEE or StrongBox, hardware-enforced device credential, and a 30-second validity window. No key was created or inspected on device. |
| 5 | Protected read after the validity window | Asks for PIN or biometric again | **aguarda bloqueio de tela**: the key is configured for device-credential authentication with a 30-second window; no credential prompt was triggered. |
| 6 | Protected read with valid enrollment | Verified text preview of at most 64 KiB | **aguarda bloqueio de tela**: requires device credential and an owner-approved V2 enrollment package; no package was imported. |
| 7 | Screenshot and task switcher | Content hidden (`FLAG_SECURE`) | **Partial:** WindowManager reported `SECURE` on `MainActivity`. Screenshot and task-switcher preview were not visually checked while keyguard remained active. |
| 8 | Background, logout, restart | Session, preview and ciphertext cache are gone | **Session portion blocked:** no authenticated session was established. Preview/cache/restart remainder: **aguarda bloqueio de tela**. Source review confirms `onStop` calls `clearSensitiveState`, which clears session, preview, offline inventory, and ciphertext cache. |
| 9 | Owner floor after reboot | Persists; a stale or revoked grant is refused | **aguarda bloqueio de tela**: no owner floor was provisioned or tested across reboot. |
| 10 | Floor file removed or replaced | Access denied, no silent re-enrollment | **aguarda bloqueio de tela**: no floor file was modified. |
| 11 | Floor lock via `Os.open` and `fstat` | Descriptor identity matches; no descriptor leak over repeated reads | **aguarda bloqueio de tela**: source uses `O_NOFOLLOW` / `O_CLOEXEC`, `fstat`, and explicit descriptor close; repeated device reads were not run. |
| 12 | App-private storage and backup | Not readable by other apps, excluded from backup | **Partial:** shell UID received `Permission denied` for the app-private directory; PackageManager flags omitted `ALLOW_BACKUP`. Source manifest sets `allowBackup=false` and excludes app data in backup/device-transfer rules. No second-app probe or backup transfer was run. |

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
