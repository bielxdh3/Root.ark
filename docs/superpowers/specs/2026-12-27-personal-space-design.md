# Personal space per account (issue #472)

## Rule
Deny unless one of these applies: you own it, it (or its folder, or everything of
its owner) was shared with you or your group, or `seesOtherAccountsContent`
says so. That function is the single place for the open owner decision about
administrators; today it keeps the previous behaviour (admin or `manageUsers`).

## Model (no migration)
- File entry `public` now means "inherits its folder's sharing". The root has no
  sharing, so a root file is private. Existing `public: true` rows become private.
- Files with no recorded owner are reached only through the administrator rule.
- Folder sharing: creator, `users`, `groupIds`. Covers the files that inherit.
- File sharing: `users`, `groupIds` on the file entry; a file grant also opens the
  folder for navigation, without exposing its other files.
- Everything sharing: one permissions entry `root/\0all:<owner>`. A NUL byte can
  never be a file name. Covers current and future files and folders of the owner.

## Access paths
| Path | Gate |
|---|---|
| list, search, preview, download, versions, open-file token, encrypted download, P2P | `hasFileAccess` |
| rename, move, delete, restore version, file ACL, WebDAV MOVE | `hasFileEditAccess` |
| folder list, WebDAV PROPFIND/GET, search folders | `hasFolderAccess` + `hasFileAccess` |
| folder rename, ACL, delete | `hasFolderEditAccess` |
| public links | owner only (unchanged) |
| same-name upload (HTTP, chunk, WebDAV) | reuses a name only with edit access |
| approval | keeps the recorded owner of a replaced file |
| action history | own entries, or folders shared with you |
| trash | owner or `manageTrash` (unchanged) |
| sync v1 | already per account (unchanged) |
| batch download, mobile and native clients | use the routes above |

## Delegated permissions (unchanged, open with the owner)
`listPending`/`approve`, `manageTrash`, `manageBackups`, `viewAnalytics`,
`viewAuditLogs` still reveal other accounts' file names or bytes.
