# Personal space per account (issue #472)

## Rule
Deny unless one of these applies: you own it, or it (or its folder, or everything
of its owner) was shared with you or your group. Administrators and `manageUsers`
get no exception for another account's files: no list, open, download, search,
preview or name (owner decision recorded on the issue). Files and folders with no
recorded owner stay with whoever manages access.

## Model (no migration)
- File entry `public` now means "inherits its folder's sharing". The root has no
  sharing, so a root file is private. Existing `public: true` rows become private.
- Folder sharing: `users`, `groupIds`. Covers the files that inherit.
- File sharing: `users`, `groupIds` on the file entry; a file grant also opens the
  folder for navigation, without exposing its other files.
- Everything sharing: `data/account-shares.json`, keyed by owner, part of backup
  and restore. Covers current and future files and folders of the owner.
- Only the file owner (or folder creator) changes sharing. An edit grant does not
  let the editor share, so nothing outlives the owner's revocation.
- Deleting a group removes it from folders, files and account shares.

## Access paths
| Path | Gate |
|---|---|
| list, search, preview, download, versions, open-file token, encrypted download, P2P | `hasFileAccess` |
| rename, move, delete, restore version, WebDAV MOVE | `hasFileEditAccess` |
| file and folder ACL | owner or creator |
| folder list, WebDAV PROPFIND/GET, search folders | `hasFolderAccess` + `hasFileAccess` |
| folder rename, delete | `hasFolderEditAccess` |
| public links | owner only (unchanged) |
| same-name upload (HTTP, chunk, WebDAV) | reuses a name only with edit access |
| approval | keeps the recorded owner of a replaced file; only accounts with `approve` reach a folder that has uploads waiting |
| action history | own entries, or folders shared with you |
| trash | owned items: owner (or the account that deleted the file); ownerless: `manageTrash` |
| analytics, audit, quarantine | counts and events stay; a name shows only to the account that did the action |
| backup manifest response | file count, no paths |
| sync v1 | already per account (unchanged) |

## Remaining operational behavior

Approvers can still see the number of opaque pending entries. Managers can still read operational backup fields and the aggregate manifest count, inspect the administrative quarantine metadata, restore an instance backup, and manage ownerless records under the existing rules. Backup responses omit stored metadata such as archive paths and pending restore entries. These are operational surfaces; this candidate does not expose private file bytes or file/folder names through them except where the quarantine uploader is the viewer.

See the [route inventory](../../validation/issue-472-personal-space-privacy-inventory.md#remaining-behavior-and-validation) for the corresponding surface-by-surface gates.
