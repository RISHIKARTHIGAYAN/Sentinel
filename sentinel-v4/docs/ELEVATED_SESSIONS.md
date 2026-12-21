# Sentinel V4 — Elevated Session Trust Boundary

## Purpose

Elevated sessions let a trusted local operator provision a short-lived `developer`
or `admin` session without weakening the proposer/approver separation of duties.
Elevation changes the **tool role** available to a session. It does not bypass the
mandatory `SentinelGateway`, policy evaluation, approval requirements, workspace
isolation, or audit logging.

## Roles and Capabilities

Sentinel V4 uses three distinct bearer capabilities:

| Capability | Environment variable | Purpose |
| --- | --- | --- |
| Proposer | `SENTINEL_V4_API_TOKEN` | Create `operator` sessions, propose tools, read owned sessions/approvals/audit |
| Approver | `SENTINEL_V4_APPROVAL_TOKEN` | Review/decide approvals, read all sessions/approvals/audit, verify audit chain |
| Admin | `SENTINEL_V4_ADMIN_TOKEN` | Provision/revoke elevated sessions; read-only oversight |

The admin capability is **optional**. If `SENTINEL_V4_ADMIN_TOKEN` is unset or
empty, elevated-session provisioning is unavailable and the endpoint fails closed
with `ELEVATION_UNAVAILABLE`.

### Admin scopes

The admin capability is deliberately limited to:

- `session:elevate`
- `session:revoke_all`
- `session:read_all`
- `approval:read_all`
- `audit:read_all`
- `audit:verify`

The admin capability does **not** include `tool:propose`, `approval:decide`, or
`session:create`. An admin cannot execute tools, approve its own elevation, or
mint ordinary sessions. Elevated sessions are owned by the proposer so the
proposer can use them, and an approver must still approve any operation that the
policy marks as requiring approval.

## Provisioning an Elevated Session

`POST /api/v1/sessions/elevated` requires `session:elevate` and accepts:

```json
{
  "subject_id": "agent-elevated-01",
  "role": "developer"
}
```

Only `developer` and `admin` are accepted. `operator` is created through the
ordinary proposer endpoint. The server fixes `owner_principal` to `proposer`,
assigns a fresh workspace, and sets `expires_at` from
`elevated_session_ttl_seconds` (default 900 seconds, maximum 86400).

The response includes lifecycle metadata:

- `expires_at`
- `revoked_at`
- `elevated`
- `elevated_by`
- `elevated_at`
- `active`

## Revocation and Expiry

`POST /api/v1/sessions/{session_id}/revoke` requires either:

- `session:revoke_all` (admin), or
- `session:revoke_own` (proposer, owned sessions only).

Revocation is immediate. Expired or revoked sessions are rejected by
`POST /api/v1/tools/propose` with `403` and a sanitized code
(`SESSION_EXPIRED`, `SESSION_REVOKED`, or `SESSION_INVALID`). The rejection and
the lifecycle transition are audited.

## Tool Allowlisting

Session `allowed_tools` is the intersection of:

1. tools registered in the trusted registry for the session role, and
2. tools with a registered executor in the mandatory gateway.

`fs_delete` remains registered for compatibility and policy completeness but has
no executor and is excluded from every session allowlist. A `developer` session
therefore receives `fs_read`, `fs_write`, and `shell_exec`; an `operator` session
receives only `fs_read`.

## Trust Boundary and Limitations

- The admin token is a local operator capability. Protect it like the other
  bearer tokens: keep it out of source control, command-line arguments, logs, and
  the token file. It is never auto-provisioned.
- The admin token must be at least 32 characters and must be distinct from the
  proposer and approver tokens. Startup fails closed on an invalid configuration.
- Elevated sessions do not disable approval requirements. High-risk operations
  still require an approver decision and a valid single-use approval token.
- Elevated sessions do not expand the workspace. All paths remain constrained to
  the session workspace and the policy engine still blocks out-of-workspace and
  sensitive paths.
- Revocation is a security control, not a cleanup mechanism. Revoked sessions and
  their audit records are retained.
- The browser dashboard never receives bearer tokens. It uses the authenticated
  browser session and the server-side session records.
