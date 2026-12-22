# Sentinel V4 — Authentication Architecture & Provisioning

## Account Model (Browser Dashboard)

Sentinel V4 separates **browser dashboard accounts** (Argon2id username/password + `HttpOnly` cookie sessions) from **agent/CLI bearer tokens** (`SENTINEL_V4_API_TOKEN` and `SENTINEL_V4_APPROVAL_TOKEN`), plus an optional **admin bearer capability** (`SENTINEL_V4_ADMIN_TOKEN`) for provisioning elevated sessions:

- **`sentinel_admin` (`role: proposer`)**: Creates `operator` sessions, proposes tool calls through `SentinelGateway`, and inspects owned sessions/audit events. Cannot approve or reject requests.
- **`sentinel_approver` (`role: approver`)**: Reviews pending approval requests, approves/rejects operations, and runs audit hash-chain verification. Cannot create sessions or propose tools.
- **Admin bearer capability (optional)**: Provisions/revokes elevated `developer` or `admin` sessions and has read-only oversight. Cannot propose tools, approve requests, or mint ordinary sessions. See `docs/ELEVATED_SESSIONS.md`.

Accounts are **never** auto-created with default passwords at startup.

## Initial Account Provisioning (PowerShell)

Use the interactive hidden-input CLI (`getpass`) so passwords never appear in command-line arguments or shell history:

```powershell
$env:PYTHONPATH = "src"

# 1. Provision proposer account (prompts for username: sentinel_admin, then hidden password)
.venv\Scripts\python.exe -m sentinel_v4.api.provision create --role proposer

# 2. Provision approver account (prompts for username: sentinel_approver, then hidden password)
.venv\Scripts\python.exe -m sentinel_v4.api.provision create --role approver
```

Password policy: 12–256 characters, hashed with Argon2id (`argon2-cffi`) using a unique random salt per password.

## Password Reset & Deactivation

```powershell
$env:PYTHONPATH = "src"
.venv\Scripts\python.exe -m sentinel_v4.api.provision reset-password
.venv\Scripts\python.exe -m sentinel_v4.api.provision deactivate
```

Both operations run in one SQLite `BEGIN IMMEDIATE` transaction that updates the
account, revokes **all** active browser sessions bound to the account's stable
`user_id`, and appends the account/revocation audit events. If any mandatory
audit write fails, the password/status change and every revocation roll back.

- Password reset invalidates all previously issued browser cookies immediately.
  A fresh login is required and creates a new session.
- Deactivation sets `is_active = 0` and revokes all browser sessions. The
  account and historical audit records are retained.
- Reactivation is not implemented. If added later, it must never restore
  previously revoked sessions; users must log in again.

## Role Changes

Role changes are intentionally **not supported** by any API or CLI path. The
provisioning CLI only supports `create`, `reset-password`, and `deactivate`.
Browser sessions store a role-derived `principal_id` and scope set; every
cookie-authenticated request revalidates them against the current trusted
`users` row. If a role is modified out-of-band, existing sessions fail closed
and a fresh login is required to obtain the new trusted role and scopes.

## Browser Session Account Binding

Browser sessions are bound to the immutable `users.user_id` (schema v6) rather
than only the mutable username. The v5→v6 migration preserves all existing
session rows and audit events, and only backfills `user_id` where the stored
username resolves to exactly one account. Legacy sessions without a
deterministic account match remain unbound and are rejected fail-closed.

## Browser Session & Cookie Behavior

- **Login (`POST /api/v1/auth/login`)**: Verifies Argon2id hash in constant-work time (dummy hash check prevents username enumeration), issues a fresh 256-bit CSPRNG `sentinel_v4_session` cookie (`HttpOnly`, `SameSite=Strict`, `Path=/api/v1`, `Max-Age=1800`), stores only SHA-256 hashes in SQLite `browser_sessions`, and logs `browser_login` atomically.
- **CSRF & Origin**: Mutating cookie-authenticated requests enforce canonical `http://127.0.0.1:5173` / `http://127.0.0.1:8000` `Origin`, `Sec-Fetch-Site`, and `X-CSRF-Token`.
- **HTTPS vs. Local HTTP**: `secure_cookies` defaults to `False` for local loopback `http://127.0.0.1`; set `secure_cookies=True` when terminating TLS.
- **Logout & Expiry**: `POST /api/v1/auth/logout` atomically revokes the session row and clears the cookie; `GET /api/v1/auth/session` restores active sessions on refresh and rotates a fresh in-memory CSRF token.
- **Per-Request Revalidation**: Every cookie-authenticated request verifies that the session exists, is not revoked, has not expired, is bound to a stable `user_id`, and that the account still exists, is active, matches the session identity, and still has the role/scopes recorded for that session. Revoked/inactive/unknown sessions are rejected with a sanitized `401` and audited as `browser_session_rejected` where appropriate.

## API Bearer-Token Usage (Agents / Scripts)

Agent and CLI integrations continue using `Authorization: Bearer <token>` with `SENTINEL_V4_API_TOKEN` (proposer) and `SENTINEL_V4_APPROVAL_TOKEN` (approver). Sending both `Authorization` and a browser cookie is rejected with `400 AMBIGUOUS_AUTHENTICATION`.

An optional `SENTINEL_V4_ADMIN_TOKEN` adds a third, separate admin bearer capability for elevated-session provisioning and revocation. It is not written to the token file, is never auto-provisioned, must be at least 32 characters, and must be distinct from both other bearer tokens. If unset, elevated-session provisioning fails closed. See `docs/ELEVATED_SESSIONS.md` for scopes and the two-person workflow.

## Bearer Token File Configuration Precedence

Sentinel V4 resolves the bearer token file in this exact order:

1. **Explicit application configuration** — `SentinelConfig(token_file=...)`.
   Passing `token_file=None` explicitly disables token-file resolution.
2. **`SENTINEL_V4_TOKEN_FILE`** — used when the application did not explicitly
   configure a token file.
3. **Secure platform default** — on Windows,
   `C:\ProgramData\SentinelV4\secrets\api_tokens.json`.

The repository `secrets/` directory is never an implicit fallback. A resolved
token path inside `sandbox_root` is rejected. Missing token files are provisioned
by creating or verifying a secure parent directory. A configured path that is
inaccessible, symlinked, a reparse point, has an insecure DACL/mode, or whose
POSIX parent is not owned by the service user / is group- or other-writable
fails closed with `TokenProvisioningError`.

Direct callers of `load_or_provision_tokens()` that omit `token_file` retain the
documented `SENTINEL_V4_TOKEN_FILE` fallback. Passing `token_file=None` to that
function explicitly disables the environment fallback. Direct callers are
responsible for ensuring the path is outside any sandbox; `build_container()`
enforces this through `resolve_token_file_path()`.

### Credential Precedence

Bearer credentials themselves are resolved as follows:

1. Explicit `api_token` + `approval_token` constructor arguments.
2. `SENTINEL_V4_API_TOKEN` + `SENTINEL_V4_APPROVAL_TOKEN` (both required).
3. The resolved token file.

The admin capability is resolved independently: an explicit `admin_token`
argument takes precedence over `SENTINEL_V4_ADMIN_TOKEN`. It is never read from
the token file. Proposer and approver credentials must both be non-empty and must
be distinct. Partial environment credentials are rejected. If configured, the
admin token must be at least 32 characters and distinct from both other tokens.

## Token Provisioning and Rotation

- If no token file exists at the resolved path, Sentinel generates two distinct
  256-bit URL-safe tokens, writes them to a temporary file, applies the protected
  DACL/mode, and publishes the file with first-writer-wins semantics.
- An existing token file is never overwritten. Concurrent provisioners observe
  the first published credential pair.
- Rotation is an explicit operator action. Sentinel does not rotate active
  credentials at startup and does not copy, replace, or delete legacy token
  files.
- To rotate, provision a new file at a new path and switch integrations with a
  deliberate configuration change, or update both environment variables and
  restart. Keep a backup until all integrations have migrated.

## Credential Continuity and Legacy Token Files

Sentinel V4 does not assume which credential pair external integrations use. The
ProgramData token file and a legacy repository token file may contain different
pairs. Both are preserved.

Safe transition procedure:

1. Identify which integrations use the legacy repository token file.
2. Decide whether to keep the legacy pair or move to the canonical ProgramData
   pair. Do not change both sides independently.
3. Update each integration's bearer token explicitly.
4. Restart Sentinel and verify authenticated requests succeed.
5. Only after all integrations are confirmed, remove or archive the unused
   credential file as a separate operator action.

Never copy or overwrite credential files while the application is running, and
never commit credential files to source control.

## Windows ACL Requirements

- The SentinelV4 installation root (`C:\ProgramData\SentinelV4`) is hardened with
  a protected DACL granting full control only to the current operator, `SYSTEM`,
  and `Administrators`. Inherited `BUILTIN\Users` write/execute permissions are
  removed so untrusted local users cannot create, replace, rename, or delete
  protected child resources.
- Child `secrets/` and `data_v4/` directories carry their own protected DACLs.
  Hardening the parent does not weaken a protected child DACL.
- The operator identity is preserved. On a service deployment, run the service
  under the same identity used to provision the ACLs, or explicitly grant that
  service identity access before switching identities.
- Token files and SQLite database files are verified through opened handles where
  supported. Symlinks, junctions, and reparse points are rejected.
- If a DACL cannot be applied and verified, startup fails closed rather than
  continuing with permissive permissions.

## Startup Failures and Recovery

| Failure | Behavior | Recovery |
| --- | --- | --- |
| No credentials configured | Startup fails closed | Configure environment tokens or a token file |
| Insecure token file ACL | Startup fails closed | Apply a protected DACL/mode or choose a protected path |
| Existing token file unreadable | Startup fails closed | Restore operator access; do not delete credentials |
| Installation root cannot be hardened | Startup fails closed | Run with an identity that owns or can secure the root, or apply the DACL manually |
| Database migration failure | Startup fails closed | See `docs/DATABASE_MIGRATION.md` |

## Security Limitations

- `SQLiteLoginRateLimiter` (5 account attempts / 60s, 20 client attempts / 60s) is SQLite-backed and persists across restarts.
- Client identity is based on the observed peer host (`request.client.host`, defaulting to `"local"` when unavailable), **not** `X-Forwarded-For` or other forwarded headers. If the app is placed behind a reverse proxy, all proxied requests may share the proxy's peer host.
- Local loopback HTTP (`http://127.0.0.1`) relies on loopback isolation rather than TLS `Secure` cookies.

## Persistent SQLite Login Rate Limiting

Sentinel V4 uses a SQLite-backed fixed-window login rate limiter that persists across backend restarts. It tracks two independent buckets per login attempt:

- **Account bucket**: limits per-username login attempts. Maximum **5 attempts per 60-second window**.
- **Client bucket**: limits per-observed-host login attempts. Maximum **20 attempts per 60-second window**.

Each login attempt performs an **atomic reservation** before Argon2 password verification. The reservation captures the exact window start timestamps for both buckets independently. A successful login then:

- **Clears the account bucket** only if its `window_started_at` still matches the reservation's captured timestamp (i.e., the account bucket has not rolled into a newer window).
- **Refunds one client attempt** only if the client bucket's `window_started_at` still matches the reservation's captured timestamp.
- **Never modifies a newer window** — if either bucket has already advanced into a later fixed window, the success operation leaves that bucket untouched.

If persistence operations fail (e.g., database locked), the system raises `AuthAbusePersistenceError` and **fails closed** — the request is rejected, no state is silently corrupted, and no session is created.

## Persistent Rejected-Session Audit Throttling

Rejected sessions (unknown cookies, expired sessions, inactive accounts, etc.) are throttled using a separate SQLite-backed mechanism that preserves first-event visibility while bounding audit volume:

- **Known sessions** (identified by session hash) and **unknown cookies** (identified by observed client host + reason) are keyed independently.
- The **first rejection** for each key emits a `browser_session_rejected` audit event immediately.
- **Repeated rejections** are aggregated via a `suppressed_count` field; no additional `browser_session_rejected` events are emitted for duplicates within the window.
- A **summary event** of type `browser_session_rejected_aggregated` is emitted when the interval since the last emitted summary exceeds `AUDIT_SUMMARY_INTERVAL_SECONDS` (default 60s). The summary carries the total `suppressed_count` for that key.
- **Security lifecycle events** (session revocation, role mismatch, scope mismatch, deactivation, password reset) are **never suppressed** — they always emit their own `browser_session_rejected` or dedicated audit event, regardless of throttle state.
- If persistence fails, `AuthAbusePersistenceError` is raised and the request is rejected fail-closed.

Account and client timestamps are captured independently at reservation time. The account bucket key is derived from the normalized username; the client bucket key is derived from the observed request host (not forwarded headers). Failure to match the exact window timestamps means the success operation does not touch that bucket, ensuring newer windows are never decremented by earlier successes.
