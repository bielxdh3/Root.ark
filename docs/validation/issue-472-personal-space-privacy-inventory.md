# Issue #472 personal-space privacy inventory

Status: implementation candidate for PR #473, based on the `bielxdh3/espaco-pessoal` branch. The inventory covers account managers as well as ordinary accounts. It records route families and their object-level gates, not just the presence of a route permission such as `listFiles` or `manageUsers`.

## Privacy rule and shared gates

An account can read a file when it owns the file or receives a direct, folder, account-wide, group, or explicit public-link grant. The root folder does not grant access. `hasFolderAccess` gates folder navigation, and `hasFileAccess` gates the file itself; edit predicates add owner or edit-grant checks for mutations. Managers do not receive another account's direct or inherited grants, even when their username or group appears in a share. The existing manager fallback for ownerless records remains.

## Route and service inventory

| Surface | Routes or service boundary | Privacy gate and result |
|---|---|---|
| List and search | `GET /list`, `GET /files/search` | Resolve only readable folders, then filter every result through file access and expiry checks. Search does not search another account's private names. |
| File bytes and previews | `GET /files/:name`, `/preview/file/*`, `/preview/text/*`, `/file-open-token`, `/open-file/*`, encrypted metadata/download, P2P object reads | Session routes use the readable-folder and file-access predicates. Open tokens are scoped to an authorized file. P2P reads also require file access and the encrypted object ACL. |
| Versions and history | `/versions/*`, `/download/:filename/v/:version`, `/version-open-token`, `/restore/:filename/v/:version`, `/history` | Version list/download requires file access; restore requires edit access; version deletion also requires owner or manager-of-ownerless authorization. History is filtered to the actor's entries or folders the viewer can currently read. |
| Folder list and mutation | `/folders`, `/folders/:id/access`, `/folders/:id/name`, `/folders/:id/temporary`, `DELETE /folders/:id` | Folder navigation and metadata require folder access. Sharing changes require the folder creator; rename/delete recheck edit access in the lifecycle. The final delete check is inside the lifecycle. |
| Upload and file mutation | `/upload`, `/upload-chunk`, `/file-temporary`, `/rename`, `/move`, `/delete/:name`, version restore/delete, WebDAV writes | Upload targets must be writable. Rename/delete and source-side move require file edit access; move destinations must be writable. A move preserves inherited destination sharing only when the file owner is also the destination folder owner. |
| WebDAV | `/dav/*` dispatcher | GET, HEAD, and PROPFIND use the same readable folder/file checks; PUT/MKCOL and file lifecycle changes use write checks. Cross-folder WebDAV MOVE is disabled. |
| Sharing | `/file-access`, `/account-access`, `/folders/:id/access`, `/share*` | File/folder/account sharing changes are owner controlled. Public links remain a separate owner-created capability, with expiry/password/rate limits handled by their existing flow. |
| Group membership | `/groups`, `/groups/:id`, `/groups/:id/members*` | Managers can maintain unshared groups. Once a group is referenced by a file, folder, or account-wide share, manager routes may remove members but may not add them through any of the three membership update routes. This prevents an admin from granting a new account access through an already-approved group share. Deleting a group still removes its references and revokes the share. |
| Pending uploads | `GET /pending`, pending previews, named `/approve/:name` and `/reject/:name`, opaque `/pending/:id/approve|reject` | Owners and recipients authorized at the folder level see pending names/previews. A file-only grant does not expose the names or previews of other pending uploads in that folder. Other approvers receive only random approval IDs and recovery state; they can act by ID without the filename appearing in responses or activity records. Legacy name-based actions return not-found for an unshared item. |
| Trash | `/trash`, `/trash/summary`, `/trash/:id/*`, `DELETE /trash` | Listing, summary, restore, and per-item deletion filter through `canSeeTrashItem`. Empty-all now enumerates only items visible to that manager and rechecks visibility before each mutation; owned accounts' private trash is not purged by another manager. Ownerless items retain the existing `manageTrash` rule. |
| Audit and analytics | `/history`, `/audit/*`, `/analytics/*` | File and folder names are redacted for another account's events. Aggregate analytics remain available to authorized viewers. Action history also requires actor ownership or current folder access. |
| Quarantine | `GET /quarantine`, `DELETE /quarantine/:id` | The original filename is visible only to its uploader; the administrative view still returns uploader, folder ID, size, reason, scan result, and timestamp. Quarantine bytes are not served by these routes. Deletion is by opaque quarantine ID. |
| Backup and restore | `/backups`, `/backups/latest-status`, `/backups/:id/manifest`, `/backups/:id/download`, `/backups/:id/restore` | Administrative backup creation, listing, status, deletion, and restore remain. Backup responses carry operational fields only (`id`, filename, type, status, creator, timestamps, size, checksum, availability), not stored metadata such as archive paths or pending restore entries. The manifest response reports a file count without paths. Application-session download of the whole-instance archive returns 403 because it contains every account's bytes. |
| Account administration | `/users*`, password/2FA reset | Managers retain account administration. Cross-account password changes and 2FA resets are denied so a manager cannot impersonate an owner. Account-start markers prevent a deleted username from inheriting its prior owner's live files or trash. |
| Sync and storage | Sync repositories, cloud storage adapters, backup/restore services | Sync state remains keyed by account. File reads at the route and object service boundaries retain their object-level checks; no storage path is exposed directly through static `/public` serving. |

## Findings addressed in this candidate

- Administrators and `manageUsers` accounts are omitted from file, folder, and account-wide recipient lists, and direct grant requests return 400. Group grants still work for eligible members and do not confer content access on managers.
- Shared-group membership expansion is denied after a group is used by an owner-approved file, folder, or account-wide share. Group removal still revokes access.
- Pending names and previews are removed from the global approver view; opaque IDs support approvals and rejections without returning or recording the name.
- Cross-account password and 2FA reset are denied. Recreated account names do not inherit a prior account's retained files.
- Whole-instance backup archive download is denied; manifest paths are omitted, and backup responses omit stored metadata that could contain another account's file names or archive paths.
- The folder access control is offered only to the folder owner (or manager of an ownerless folder), matching the server's sharing authorization.
- Moving an editable file into another account's folder cannot leave a destination grant that survives the source owner's revocation.
- Global trash emptying no longer deletes another account's visible private items.

## Remaining behavior and validation

Approvers can still see the number of opaque pending entries. Managers can still read operational backup fields and the aggregate manifest count, inspect the administrative quarantine metadata above, restore an instance backup, and manage ownerless records under the existing rules. These are operational surfaces; this candidate does not expose private file bytes or file/folder names through them except where the quarantine uploader is the viewer.

The focused route test for group membership expansion passed locally. The UI privacy tests, JavaScript syntax checks, and `git diff --check` are recorded separately in the PR validation section. The full issue integration test and the focused trash-route test could not reach their assertions in this worker: the Windows chunk-staging ACL preflight rejected the permitted temporary workspace because an ancestor allows untrusted deletion. No broad local suite was run. Exact-head hosted CI and OrcAuditor review remain external gates until the published head is checked.
