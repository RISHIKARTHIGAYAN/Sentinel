# Sentinel V4 — Database Migration and Legacy Data Policy

## Default Locations

| Platform | Default database |
| --- | --- |
| Windows | `C:\ProgramData\SentinelV4\data_v4\sentinel_v4.db` |
| POSIX | `/var/lib/sentinel_v4/data_v4/sentinel_v4.db` |

The legacy in-repository location is `data_v4/sentinel_v4.db` relative to the
working directory. It is never used as the live database once the protected
default path is available.

## Non-Destructive Guarantee

Startup migration copies legacy data to the protected default location. It does
**not** delete or modify the legacy database, and it does **not** delete legacy
`-wal`, `-shm`, or `-journal` files. This is true whether migration succeeds or
fails.

Sentinel V4 never performs automatic legacy cleanup. Removing an old database is
an explicit, operator-controlled maintenance action that is not part of startup.

## Migration Algorithm

`migrate_database_file(source, target)` performs the following steps:

1. Reject a missing, non-regular, symlinked, or reparse-point source.
2. Reject an existing destination or any pre-existing destination `-wal`,
   `-shm`, or `-journal` sidecar. A valid destination is never silently
   replaced, and stale sidecars cannot be replayed onto the new database.
3. Acquire an in-process lock plus a cross-process advisory lock scoped to the
   destination (`.<database>.migration.lock`).
4. Re-check destination existence after acquiring the lock.
5. Open the source read-only with a SQLite `file:...?mode=ro` URI and
   `PRAGMA query_only = ON`.
6. Refuse to continue if a non-empty rollback journal is present, because a
   read-only connection cannot safely recover a hot journal.
7. Validate source integrity with `PRAGMA integrity_check` and
   `PRAGMA foreign_key_check`.
8. Capture a consistent source snapshot (schema objects, columns, table row
   multisets, and schema version).
9. Copy the committed source state, including WAL content, through SQLite's
   online backup API into a temporary file in the destination directory.
10. Validate the raw copy for schema-structure equality, table-set equality,
    column equality, table record counts, record-level equality, integrity, and
    foreign keys.
11. Upgrade the copy with the normal forward schema migrations.
12. Re-validate the upgraded destination: current schema version, preservation
    of every source schema object, source table, and source row projection,
    integrity, foreign keys, and the SHA-256 audit hash chain.
13. Checkpoint and fold any WAL content into the temporary database.
14. Publish the completed temporary database atomically with a hard link that
    fails if the destination already exists.
15. Remove only temporary files created by this attempt. The source database
    and its sidecars are never removed.

If any validation fails, the temporary file is discarded and both the source and
any pre-existing destination are preserved.

## WAL and Sidecar Handling

- The source is opened read-only. SQLite may initialize empty WAL shared-memory
  sidecars for a WAL-mode database; committed source data is not modified.
- Committed WAL frames are included in the backup.
- Existing `-wal`, `-shm`, and `-journal` files are never deleted.
- A non-empty `-journal` is treated as an unsafe hot journal and migration fails
  closed. Recover the legacy database with normal SQLite tooling first, then
  retry migration.

## Concurrency and Crash Safety

- Concurrent startup processes serialize on the destination migration lock.
- Exactly one process publishes the destination; other processes observe the
  existing destination and fail closed rather than overwriting it.
- A crashed process leaves the source untouched and at most a temporary
  `.migrating.tmp` file plus the advisory `.migration.lock` file.
- Temporary copy files are removed after a failed attempt and after a successful
  publication. The advisory lock file is intentionally retained to avoid an
  unlock/recreate race between concurrent processes.

## Custom Database Paths

Migration from the legacy repository database is only attempted when the
configured database path is exactly the protected platform default. An explicitly
configured `SentinelConfig.db_path` is used as-is and is never silently
populated from the legacy location.

## Operator-Controlled Legacy Cleanup

Automatic cleanup is intentionally not implemented. If an operator has verified
that the protected database is complete and no longer needs the legacy copy,
cleanup must be performed manually after taking a backup. Example (review paths
before running):

```powershell
# Inspect first; do not run blindly.
Get-ChildItem -LiteralPath ".\data_v4" -Force

# After verifying the protected database and taking an independent backup:
Remove-Item -LiteralPath ".\data_v4\sentinel_v4.db"
Remove-Item -LiteralPath ".\data_v4\sentinel_v4.db-wal" -ErrorAction SilentlyContinue
Remove-Item -LiteralPath ".\data_v4\sentinel_v4.db-shm" -ErrorAction SilentlyContinue
Remove-Item -LiteralPath ".\data_v4\sentinel_v4.db-journal" -ErrorAction SilentlyContinue
```

Sentinel V4 never runs these commands.

## Startup Failures and Recovery

| Failure | Behavior | Recovery |
| --- | --- | --- |
| Corrupt source | Migration fails closed; source preserved | Repair or restore the legacy database, then retry |
| Hot rollback journal | Migration fails closed; source preserved | Recover the database with SQLite tooling |
| Existing destination | Never overwritten | Verify the existing database; move it aside only deliberately |
| Lock timeout | Migration fails closed | Stop the competing process and retry |
| Permission denied | Migration fails closed | Grant the operator read access to the source and write access to the destination directory |
| Audit-chain mismatch | Destination not published | Investigate source integrity before retrying |

## Known Limitations

- Atomic publication uses a hard link. Filesystems without hard-link support fail
  closed instead of falling back to a non-atomic overwrite.
- The cross-process lock is advisory and only coordinates Sentinel migration
  processes. It does not freeze unrelated external writers.
- A read-only WAL connection may initialize empty sidecars in the legacy
  directory. This is a SQLite side effect and does not delete or rewrite
  committed legacy data.
- Trailing audit-record deletion cannot be detected without an independently
  stored chain-head checkpoint.
- Legacy migration reads the cwd-relative `data_v4/sentinel_v4.db`. Run Sentinel
  from a trusted, non-world-writable working directory. Migration validates
  schema, integrity, and the audit hash chain, but it cannot prove the
  provenance of a crafted legacy database that contains a valid forged chain.
- On POSIX, the temporary database is created with mode `0600` before
  publication. On Windows, the published database receives a protected DACL
  during startup hardening.
