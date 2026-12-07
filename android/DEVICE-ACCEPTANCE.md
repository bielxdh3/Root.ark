# Android physical-device acceptance

Status: **not run.** No result below has been measured on real hardware. The JVM
tests and the debug APK build do not replace these checks (see
[README](README.md#verification-and-remaining-gaps)).

## Prerequisites

- A physical device on Android 13 / API 33 or newer, with a screen lock (PIN or
  biometric) configured.
- A disposable test server over HTTPS, a disposable account and generated files.
  Never real user data.
- A debug APK built with `gradle --no-daemon :app:assembleDebug`, and an
  owner-approved V2 enrollment package for this installation.
- Explicit approval from the device owner before anything is installed or run.

Record with the results: device model, Android version, security patch level,
commit tested.

## Checklist

| # | Check | Expected | Result |
|---|---|---|---|
| 1 | HTTPS login and TOTP on a real network | Succeeds; cleartext and invalid certificates are refused | |
| 2 | Paged metadata list | Pages load; 401, 403 and 409 behave as documented | |
| 3 | Protected content without enrollment | Blocked screen, no plaintext | |
| 4 | Keystore key security level (`KeyInfo`) | Hardware-backed, user authentication required, bounded validity window | |
| 5 | Protected read after the validity window | Asks for PIN or biometric again | |
| 6 | Protected read with valid enrollment | Verified text preview of at most 64 KiB | |
| 7 | Screenshot and task switcher | Content hidden (`FLAG_SECURE`) | |
| 8 | Background, logout, restart | Session, preview and ciphertext cache are gone | |
| 9 | Owner floor after reboot | Persists; a stale or revoked grant is refused | |
| 10 | Floor file removed or replaced | Access denied, no silent re-enrollment | |
| 11 | Floor lock via `Os.open` and `fstat` | Descriptor identity matches; no descriptor leak over repeated reads | |
| 12 | App-private storage and backup | Not readable by other apps, excluded from backup | |

## Not covered

Passing this list does not prove hardware rollback resistance: restoring a whole
Keystore or OS snapshot stays outside the local guarantee.
