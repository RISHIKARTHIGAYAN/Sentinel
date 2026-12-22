# Sentinel V4 — Per-Session Sandbox Workspace Isolation

## Directory Structure

```text
Sentinel-V4/
  sandbox/
    sess-<id_1>/      # Dedicated workspace for session 1
    sess-<id_2>/      # Dedicated workspace for session 2
  C:\ProgramData\
    SentinelV4/
      data_v4/
        sentinel_v4.db  # SQLite DB (protected DACL, outside sandbox)
      secrets/
        api_tokens.json  # Windows token file (protected DACL)
  policies/           # Declarative YAML policy (outside sandbox)
  src/                # Application source (outside sandbox)
  frontend/           # React dashboard (outside sandbox)
  tests_v4/           # V4 test suite (outside sandbox)
```

## Workspace Allocation & Validation

1. **Startup:** `SentinelConfig.sandbox_root` defaults to `<cwd>/sandbox` and is validated at startup (`ensure_safe_sandbox_root()`), rejecting symlinks/reparse points and ensuring `db_path` and `token_file` remain outside `sandbox_root`.
2. **Session Creation (`POST /api/v1/sessions`):** Allocates a unique directory `<sandbox_root>/<session_id>/` atomically (`mkdir(parents=False, exist_ok=False)`), never reusing an existing directory and never allowing client-supplied `workspace_root`.
3. **Every Execution (`POST /api/v1/tools/propose`):** `validate_session_workspace()` re-verifies before invoking `SentinelGateway` that the stored `workspace_root` exists, is not a symlink or Windows reparse point, is strictly inside `sandbox_root` (never equal to `sandbox_root` or the repository root), and matches `<sandbox_root>/<session_id>`.
4. **Executor Independence:** `RestrictedFileReadExecutor` and `RestrictedFileWriteExecutor` independently revalidate paths and verify opened kernel file handles (`GetFinalPathNameByHandleW` on Windows; `O_NOFOLLOW` + `dir_fd` on POSIX).

## Legacy Sessions

Existing sessions created prior to Phase 4C.2.2 whose `workspace_root` points to the repository root (such as `sess-eb89151b2b34`) are **not** rewritten or deleted so historical hash-chained audit records remain intact. Any tool proposal against a legacy non-sandboxed session fails closed (`403 WORKSPACE_ISOLATION_VIOLATION`) and logs a `workspace_isolation_violation` audit event.

## Creating & Inspecting a New Operator Session

1. Sign in at `http://127.0.0.1:5173` using `SENTINEL_V4_API_TOKEN` (proposer).
2. Open **Sessions** and click **Create Operator Session**.
3. The new session displays `...\Sentinel-V4\sandbox\sess-<id>`.
4. To test safely, place a sample `.txt` file inside that specific `sandbox\sess-<id>\` folder and propose `fs_read` on that filename from **Runtime Monitoring**.

## Windows DACL Enforcement

- On Windows, `SentinelConfig.token_file` defaults to `C:\ProgramData\SentinelV4\secrets\api_tokens.json` and `SentinelConfig.db_path` defaults to `C:\ProgramData\SentinelV4\data_v4\sentinel_v4.db`. Both live outside `sandbox_root` and carry protected DACLs restricted to the current user, `SYSTEM`, and `Administrators`.
- The SentinelV4 installation root (`C:\ProgramData\SentinelV4`) is hardened with a protected DACL so inherited `BUILTIN\Users` create/write permissions are removed. Protected child DACLs are not weakened because they no longer inherit from the root.
- Token creation applies a **protected Windows DACL** containing only the current user, `SYSTEM`, and `Administrators`. The token directory receives `(OI)(CI)` inheritance. A resolved token path inside `sandbox_root` is rejected. Existing token files or directories with inherited or permissive DACLs fail closed with `TokenProvisioningError`; the application never silently broadens or rewrites an arbitrary directory ACL.
- The default database directory is hardened before SQLite initialization, and existing `sentinel_v4.db`, `-wal`, `-shm`, and `-journal` files are hardened after initialization. A custom `db_path` parent is never rewritten; only existing database files are hardened, so operators must place custom databases in a directory that is already protected.
- On read, the token file handle is verified against the expected path and DACL (`GetFinalPathNameByHandleW`, `GetSecurityInfo`) before any token bytes are read.
- Token publication is first-writer-wins: concurrent provisioners cannot overwrite each other with divergent token pairs.
- POSIX default database and token paths use `0600` file / `0700` directory modes with `O_NOFOLLOW` and mode-bit checks. Custom database parents are left unchanged; custom token directories must be owned by the service user and must not be group/other-writable.
- Token-file resolution precedence is: explicit configuration, then `SENTINEL_V4_TOKEN_FILE`, then the secure platform default. The repository `secrets/` directory is never an implicit fallback. See `docs/AUTHENTICATION.md`.
- Directory symlinks/junctions are detected and rejected via `FILE_ATTRIBUTE_REPARSE_POINT` (`os.lstat`) and post-open `GetFinalPathNameByHandleW`.

## Legacy Database Migration

Legacy `data_v4/sentinel_v4.db` installations are copied to the protected default
location on startup only when the destination does not yet exist. The migration
is non-destructive: the legacy database and its `-wal`, `-shm`, and `-journal`
sidecars are always preserved. Automatic cleanup is not performed. See
`docs/DATABASE_MIGRATION.md` for the validation, locking, and recovery model.
