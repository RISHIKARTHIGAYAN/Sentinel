

"""Authenticated, scope-enforced security API routes for Sentinel V4."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import secrets
from uuid import uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, Response, status

from sentinel_v4.adapters import ModelAdapter
from sentinel_v4.api.accounts import verify_account_credentials
from sentinel_v4.api.auth import (
    BROWSER_SESSION_COOKIE,
    ApiHTTPException,
    ApiPrincipal,
    get_current_principal,
    hash_opaque_token,
    require_scope,
    resolve_account_principal,
    validate_browser_origin_and_fetch_metadata,
)
from sentinel_v4.api.auth_abuse import (
    LoginRateLimited,
    login_account_key,
    login_client_key,
)
from sentinel_v4.api.dependencies import AppContainer, get_container, get_model_adapter
from sentinel_v4.api.workspace import (
    WorkspaceIsolationError,
    allocate_session_workspace,
    validate_session_workspace,
)
from sentinel_v4.api.schemas import (
    AgentRunRequest,
    AgentRunResponse,
    AgentRunToolCall,
    ApprovalDecisionRequest,
    ApprovalListResponse,
    ApprovalResponse,
    AuditEventResponse,
    AuditListResponse,
    AuditVerifyResponse,
    BrowserLoginRequest,
    BrowserLogoutResponse,
    BrowserSessionResponse,
    CreateElevatedSessionRequest,
    CreateSessionRequest,
    ProposeToolRequest,
    SessionListResponse,
    SessionResponse,
    ToolProposalResponse,
)
from sentinel_v4.orchestration import OrchestrationState, Orchestrator
from sentinel_v4.approvals import (
    ApprovalAuditError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    ApprovalPersistenceError,
    InvalidApprovalTransitionError,
)
from sentinel_v4.models import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SessionContext,
    ToolCallProposal,
)

# Public API clients may only request the restricted 'operator' role.
_PUBLIC_ALLOWED_ROLES: frozenset[str] = frozenset({"operator"})
_KNOWN_SESSION_ROLES: frozenset[str] = frozenset({"operator", "developer", "admin"})
_ELEVATED_SESSION_ROLES: frozenset[str] = frozenset({"developer", "admin"})

auth_router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
router = APIRouter(prefix="/api/v1", dependencies=[Depends(get_current_principal)])


def _to_approval_response(req: ApprovalRequest) -> ApprovalResponse:
    return ApprovalResponse(
        approval_id=req.approval_id,
        request_id=req.request_id,
        request_hash=req.request_hash,
        session_id=req.session_id,
        tool_name=req.tool_name,
        arguments=dict(req.arguments),
        reason=req.reason,
        status=req.status,
        created_at=req.created_at,
        expires_at=req.expires_at,
        decided_at=req.decided_at,
        decided_by=req.decided_by,
        consumed_at=req.consumed_at,
    )


def _to_audit_event_response(event: AuditEvent) -> AuditEventResponse:
    return AuditEventResponse(
        seq=event.seq,
        event_id=event.event_id,
        timestamp=event.timestamp,
        session_id=event.session_id,
        request_id=event.request_id,
        event_type=event.event_type,
        tool_name=event.tool_name,
        decision=event.decision,
        reason_code=event.reason_code,
        execution_status=event.execution_status,
        details=dict(event.details),
        prev_hash=event.prev_hash,
        entry_hash=event.entry_hash,
    )


def _utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


def _parse_optional_timestamp(raw: object) -> tuple[datetime | None, bool]:
    """Parse an optional aware timestamp, reporting malformed stored values."""
    if raw is None:
        return None, False
    if not isinstance(raw, str) or not raw.strip():
        return None, True
    try:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None, True
        return parsed.astimezone(timezone.utc), False
    except (OverflowError, TypeError, ValueError):
        return None, True


def _parse_allowed_tools(
    raw: object,
    executable: frozenset[str],
) -> tuple[list[str], bool]:
    """Parse a persisted allowlist fail-closed.

    Returns ``(allowed_tools, is_valid)``. A valid empty list retains its
    documented meaning: the session was explicitly configured with no tool
    restriction (role and policy checks still apply). Malformed JSON, non-list
    values, non-string/blank entries, or unknown tool names are invalid and must
    never be converted into an empty (unrestricted) allowlist.
    """
    if not isinstance(raw, str):
        return [], False
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError, json.JSONDecodeError):
        return [], False
    if not isinstance(parsed, list):
        return [], False
    names: set[str] = set()
    for item in parsed:
        if not isinstance(item, str):
            return [], False
        if not item.strip() or item != item.strip():
            return [], False
        if item not in executable:
            return [], False
        names.add(item)
    return sorted(names), True


def _session_response_from_row(container: AppContainer, row) -> SessionResponse:
    executable = container.gateway.executable_tools
    allowed_tools, allowlist_valid = _parse_allowed_tools(
        row["allowed_tools_json"], executable
    )
    expires_at, expires_bad = _parse_optional_timestamp(row["expires_at"])
    revoked_at, revoked_bad = _parse_optional_timestamp(row["revoked_at"])
    elevated_at, elevated_bad = _parse_optional_timestamp(row["elevated_at"])
    now = _utc_now()
    active = (
        allowlist_valid
        and not expires_bad
        and not revoked_bad
        and not elevated_bad
        and revoked_at is None
        and expires_at is not None
        and expires_at > now
    )
    return SessionResponse(
        session_id=row["session_id"],
        subject_id=row["subject_id"],
        role=row["role"],
        owner_principal=row["owner_principal"],
        workspace_root=row["workspace_root"],
        allowed_tools=allowed_tools,
        tainted=bool(row["tainted"]),
        created_at=datetime.fromisoformat(row["created_at"]),
        expires_at=expires_at,
        revoked_at=revoked_at,
        elevated=bool(row["elevated"]),
        elevated_by=row["elevated_by"],
        elevated_at=elevated_at,
        active=active,
    )


def _load_session_row(container: AppContainer, session_id: str) -> SessionResponse:
    with container.database.read_connection() as conn:
        row = conn.execute(
            """
            SELECT session_id, subject_id, role, owner_principal,
                   workspace_root, allowed_tools_json, tainted, created_at,
                   expires_at, revoked_at, elevated, elevated_by, elevated_at
            FROM sessions
            WHERE session_id = ?
            """,
            (session_id,),
        ).fetchone()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Session not found",
        )
    return _session_response_from_row(container, row)


def _assert_session_active(container: AppContainer, session_row: SessionResponse) -> None:
    """Reject revoked, expired, or malformed sessions and audit the rejection."""
    now = _utc_now()
    reason: str | None = None
    code: str | None = None
    if session_row.revoked_at is not None:
        reason = "revoked"
        code = "SESSION_REVOKED"
    elif session_row.expires_at is not None and session_row.expires_at <= now:
        reason = "expired"
        code = "SESSION_EXPIRED"
    elif not session_row.active:
        reason = "invalid_lifecycle_metadata"
        code = "SESSION_INVALID"
    if reason is None or code is None:
        return
    try:
        container.audit_logger.log_event(
            AuditEvent(
                session_id=session_row.session_id,
                request_id=f"session-{uuid4().hex[:12]}",
                event_type="session_access_rejected",
                tool_name="session_control",
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.DEFAULT_DENY,
                execution_status=ExecutionStatus.BLOCKED,
                details={
                    "reason": reason,
                    "role": session_row.role,
                    "elevated": session_row.elevated,
                },
            )
        )
    except Exception:
        pass
    raise ApiHTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Session is not active",
        code=code,
    )


def _list_owned_session_ids(container: AppContainer, principal_id: str) -> list[str]:
    with container.database.read_connection() as conn:
        rows = conn.execute(
            "SELECT session_id FROM sessions WHERE owner_principal = ?",
            (principal_id,),
        ).fetchall()
    return [str(row["session_id"]) for row in rows]


def _assert_session_owner(session_row: SessionResponse, principal: ApiPrincipal) -> None:
    if session_row.owner_principal != principal.principal_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this session",
        )


def create_trusted_session(
    container: AppContainer,
    *,
    subject_id: str,
    role: str,
    owner_principal: str = "proposer",
    elevated: bool = False,
    elevated_by: str | None = None,
    ttl_seconds: int,
) -> SessionResponse:
    """Server-side administrative helper for creating role-filtered sessions."""
    if role not in _KNOWN_SESSION_ROLES:
        raise ValueError(f"Unknown session role: {role}")
    if elevated and role not in _ELEVATED_SESSION_ROLES:
        raise ValueError("Only developer and admin sessions can be elevated")
    if elevated and not elevated_by:
        raise ValueError("Elevated sessions require an elevating principal")
    if ttl_seconds <= 0:
        raise ValueError("Session TTL must be positive")

    session_id = f"sess-{uuid4().hex[:12]}"
    workspace_path = allocate_session_workspace(
        container.config.sandbox_root,
        session_id,
    )
    workspace_root = str(workspace_path)
    executable = container.gateway.executable_tools
    allowed_tools = sorted(
        tool.name
        for tool in container.gateway.registry.list_tools()
        if role in tool.allowed_roles and tool.name in executable
    )
    created_at = _utc_now()
    expires_at = created_at + timedelta(seconds=ttl_seconds)
    elevated_at = created_at if elevated else None

    try:
        with container.database.transaction() as conn:
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, subject_id, role, owner_principal,
                    workspace_root, allowed_tools_json, tainted, created_at,
                    expires_at, revoked_at, elevated, elevated_by, elevated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    session_id,
                    subject_id,
                    role,
                    owner_principal,
                    workspace_root,
                    json.dumps(allowed_tools),
                    0,
                    created_at.isoformat(),
                    expires_at.isoformat(),
                    int(elevated),
                    elevated_by,
                    elevated_at.isoformat() if elevated_at is not None else None,
                ),
            )
            if elevated:
                container.audit_logger.log_event_in_tx(
                    conn,
                    AuditEvent(
                        session_id=session_id,
                        request_id=f"session-{uuid4().hex[:12]}",
                        event_type="session_elevated_created",
                        tool_name="session_control",
                        decision=DecisionType.ALLOW,
                        reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                        execution_status=ExecutionStatus.SUCCESS,
                        details={
                            "role": role,
                            "owner_principal": owner_principal,
                            "elevated_by": elevated_by,
                            "expires_at": expires_at.isoformat(),
                            "allowed_tools": allowed_tools,
                        },
                    ),
                )
    except Exception:
        try:
            workspace_path.rmdir()
        except OSError:
            pass
        raise

    return SessionResponse(
        session_id=session_id,
        subject_id=subject_id,
        role=role,
        owner_principal=owner_principal,
        workspace_root=workspace_root,
        allowed_tools=allowed_tools,
        tainted=False,
        created_at=created_at,
        expires_at=expires_at,
        revoked_at=None,
        elevated=elevated,
        elevated_by=elevated_by,
        elevated_at=elevated_at,
        active=True,
    )


def _set_browser_session_cookie(
    response: Response,
    *,
    raw_session_token: str,
    max_age: int,
    secure: bool,
) -> None:
    response.set_cookie(
        key=BROWSER_SESSION_COOKIE,
        value=raw_session_token,
        max_age=max_age,
        path="/api/v1",
        httponly=True,
        samesite="strict",
        secure=secure,
    )


def _clear_browser_session_cookie(response: Response, *, secure: bool) -> None:
    response.delete_cookie(
        key=BROWSER_SESSION_COOKIE,
        path="/api/v1",
        httponly=True,
        samesite="strict",
        secure=secure,
    )


@auth_router.post(
    "/login",
    response_model=BrowserSessionResponse,
)
def browser_login(
    body: BrowserLoginRequest,
    request: Request,
    response: Response,
    container: AppContainer = Depends(get_container),
) -> BrowserSessionResponse:
    """Authenticate a browser user and issue an HttpOnly session + CSRF token atomically."""
    validate_browser_origin_and_fetch_metadata(request)
    account_key = login_account_key(body.username)
    client_key = login_client_key(
        request.client.host if request.client and request.client.host else None
    )
    try:
        reservation = container.login_rate_limiter.reserve(
            account_key=account_key,
            client_key=client_key,
        )
    except LoginRateLimited as exc:
        raise ApiHTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts",
            code="RATE_LIMITED",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc

    account = verify_account_credentials(
        container.database,
        username=body.username,
        password=body.password,
    )
    if account is None:
        try:
            container.audit_logger.log_event(
                AuditEvent(
                    session_id="browser-auth",
                    request_id=f"auth-{uuid4().hex[:12]}",
                    event_type="browser_login_failed",
                    tool_name="browser_auth",
                    decision=DecisionType.BLOCK,
                    reason_code=PolicyReasonCode.DEFAULT_DENY,
                    execution_status=ExecutionStatus.BLOCKED,
                    details={"auth_method": "cookie", "reason": "invalid_credentials"},
                )
            )
        except Exception:
            pass
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        )

    resolved = resolve_account_principal(account.role)
    if resolved is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        )
    container.login_rate_limiter.record_success(
        account_key=account_key,
        client_key=client_key,
        reservation=reservation,
    )
    principal_id, scopes = resolved

    now = _utc_now()
    ttl = container.config.browser_session_ttl_seconds
    expires_at = now + timedelta(seconds=ttl)
    raw_session_token = secrets.token_urlsafe(32)
    raw_csrf_token = secrets.token_urlsafe(32)
    session_hash = hash_opaque_token(raw_session_token)
    csrf_hash = hash_opaque_token(raw_csrf_token)
    prior_cookie = request.cookies.get(BROWSER_SESSION_COOKIE)

    with container.database.transaction() as conn:
        current = conn.execute(
            """
            SELECT username, role, is_active, updated_at
            FROM users WHERE user_id = ?
            """,
            (account.user_id,),
        ).fetchone()
        if (
            current is None
            or not bool(current["is_active"])
            or str(current["username"]) != account.username
            or str(current["role"]) != account.role
            or str(current["updated_at"]) != account.updated_at.isoformat()
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
            )
        conn.execute(
            "UPDATE users SET last_login_at = ? WHERE user_id = ?",
            (now.isoformat(), account.user_id),
        )
        if prior_cookie:
            conn.execute(
                """
                UPDATE browser_sessions
                SET revoked_at = ?
                WHERE session_id_hash = ? AND revoked_at IS NULL
                """,
                (now.isoformat(), hash_opaque_token(prior_cookie)),
            )
        conn.execute(
            """
            INSERT INTO browser_sessions (
                session_id_hash, user_id, principal_id, username, scopes_json,
                csrf_token_hash, created_at, expires_at, revoked_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                session_hash,
                account.user_id,
                principal_id,
                account.username,
                json.dumps(sorted(scopes)),
                csrf_hash,
                now.isoformat(),
                expires_at.isoformat(),
        ),
        )
        container.audit_logger.log_event_in_tx(
            conn,
            AuditEvent(
                session_id=f"browser-{session_hash[:12]}",
                request_id=f"auth-{uuid4().hex[:12]}",
                event_type="browser_login",
                tool_name="browser_auth",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
                details={
                    "user_id": account.user_id,
                    "username": account.username,
                    "principal_id": principal_id,
                    "auth_method": "cookie",
                    "session_prefix": session_hash[:12],
                },
            ),
        )

    _set_browser_session_cookie(
        response,
        raw_session_token=raw_session_token,
        max_age=ttl,
        secure=container.config.secure_cookies,
    )
    return BrowserSessionResponse(
        authenticated=True,
        username=account.username,
        principal_id=principal_id,
        scopes=sorted(scopes),
        csrf_token=raw_csrf_token,
        expires_at=expires_at,
    )


@auth_router.post(
    "/logout",
    response_model=BrowserLogoutResponse,
)
def browser_logout(
    response: Response,
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> BrowserLogoutResponse:
    """Revoke the current browser session atomically with logout audit logging."""
    if principal.auth_method != "cookie" or not principal.browser_session_hash:
        raise ApiHTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Logout requires an active browser session",
            code="BROWSER_SESSION_REQUIRED",
        )

    now = _utc_now()
    with container.database.transaction() as conn:
        conn.execute(
            """
            UPDATE browser_sessions
            SET revoked_at = ?
            WHERE session_id_hash = ? AND revoked_at IS NULL
            """,
            (now.isoformat(), principal.browser_session_hash),
        )
        container.audit_logger.log_event_in_tx(
            conn,
            AuditEvent(
                session_id=f"browser-{principal.browser_session_hash[:12]}",
                request_id=f"auth-{uuid4().hex[:12]}",
                event_type="browser_logout",
                tool_name="browser_auth",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
                details={
                    "principal_id": principal.principal_id,
                    "auth_method": "cookie",
                    "session_prefix": principal.browser_session_hash[:12],
                },
            ),
        )

    _clear_browser_session_cookie(response, secure=container.config.secure_cookies)
    return BrowserLogoutResponse(logged_out=True)


@auth_router.get(
    "/session",
    response_model=BrowserSessionResponse,
)
def get_browser_session(
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> BrowserSessionResponse:
    """Restore browser session metadata and rotate a fresh in-memory CSRF token."""
    if principal.auth_method != "cookie" or not principal.browser_session_hash:
        raise ApiHTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Active browser session required",
            code="BROWSER_SESSION_REQUIRED",
        )

    fresh_csrf = secrets.token_urlsafe(32)
    fresh_csrf_hash = hash_opaque_token(fresh_csrf)
    with container.database.transaction() as conn:
        row = conn.execute(
            """
            SELECT expires_at
            FROM browser_sessions
            WHERE session_id_hash = ? AND revoked_at IS NULL
            """,
            (principal.browser_session_hash,),
        ).fetchone()
        if row is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Browser session is no longer active",
            )
        conn.execute(
            """
            UPDATE browser_sessions
            SET csrf_token_hash = ?
            WHERE session_id_hash = ?
            """,
            (fresh_csrf_hash, principal.browser_session_hash),
        )

    return BrowserSessionResponse(
        authenticated=True,
        username=principal.username or "",
        principal_id=principal.principal_id,
        scopes=sorted(principal.scopes),
        csrf_token=fresh_csrf,
        expires_at=datetime.fromisoformat(str(row["expires_at"])),
    )


@router.get(
    "/sessions",
    response_model=SessionListResponse,
    tags=["sessions"],
)
def list_sessions(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> SessionListResponse:
    """List server-side sessions within the caller's authorization scope."""
    if "session:read_all" in principal.scopes:
        where_sql = ""
        params: tuple = ()
    elif "session:read_own" in principal.scopes:
        where_sql = "WHERE owner_principal = ?"
        params = (principal.principal_id,)
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for listing sessions",
        )

    with container.database.read_connection() as conn:
        count_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM sessions {where_sql}",
            params,
        ).fetchone()
        total = int(count_row["cnt"]) if count_row is not None else 0
        rows = conn.execute(
            f"""
            SELECT session_id, subject_id, role, owner_principal,
                   workspace_root, allowed_tools_json, tainted, created_at,
                   expires_at, revoked_at, elevated, elevated_by, elevated_at
            FROM sessions
            {where_sql}
            ORDER BY created_at DESC
            LIMIT ? OFFSET ?
            """,
            (*params, limit, offset),
        ).fetchall()

    items = [_session_response_from_row(container, row) for row in rows]
    return SessionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post(
    "/sessions",
    response_model=SessionResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["sessions"],
)
def create_session(
    body: CreateSessionRequest,
    principal: ApiPrincipal = Depends(require_scope("session:create")),
    container: AppContainer = Depends(get_container),
) -> SessionResponse:
    """Create a server-side session restricted to non-privileged roles."""
    requested_role = body.role.strip().lower()
    if requested_role not in _PUBLIC_ALLOWED_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{body.role}' cannot be assigned via public API",
        )

    return create_trusted_session(
        container,
        subject_id=body.subject_id,
        role=requested_role,
        owner_principal=principal.principal_id,
        ttl_seconds=container.config.browser_session_ttl_seconds,
    )


@router.post(
    "/sessions/elevated",
    response_model=SessionResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["sessions"],
)
def create_elevated_session(
    body: CreateElevatedSessionRequest,
    principal: ApiPrincipal = Depends(require_scope("session:elevate")),
    container: AppContainer = Depends(get_container),
) -> SessionResponse:
    """Provision a short-lived elevated session owned by the proposer."""
    if container.admin_token is None:
        raise ApiHTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Elevated session provisioning is not configured",
            code="ELEVATION_UNAVAILABLE",
        )
    if body.role not in _ELEVATED_SESSION_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{body.role}' cannot be assigned via elevated session API",
        )
    return create_trusted_session(
        container,
        subject_id=body.subject_id,
        role=body.role,
        owner_principal="proposer",
        elevated=True,
        elevated_by=principal.principal_id,
        ttl_seconds=container.config.elevated_session_ttl_seconds,
    )


@router.post(
    "/sessions/{session_id}/revoke",
    response_model=SessionResponse,
    tags=["sessions"],
)
def revoke_session(
    session_id: str,
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> SessionResponse:
    """Revoke a session immediately, scoped to admin or the owning proposer."""
    can_revoke_all = "session:revoke_all" in principal.scopes
    can_revoke_own = "session:revoke_own" in principal.scopes
    if not can_revoke_all and not can_revoke_own:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for revoking sessions",
        )
    session_row = _load_session_row(container, session_id)
    if not can_revoke_all:
        _assert_session_owner(session_row, principal)
    if session_row.revoked_at is not None:
        return session_row

    now = _utc_now()
    try:
        with container.database.transaction() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET revoked_at = ?
                WHERE session_id = ? AND revoked_at IS NULL
                """,
                (now.isoformat(), session_id),
            )
            container.audit_logger.log_event_in_tx(
                conn,
                AuditEvent(
                    session_id=session_id,
                    request_id=f"session-{uuid4().hex[:12]}",
                    event_type="session_revoked",
                    tool_name="session_control",
                    decision=DecisionType.ALLOW,
                    reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                    execution_status=ExecutionStatus.SUCCESS,
                    details={
                        "revoked_by": principal.principal_id,
                        "role": session_row.role,
                        "was_elevated": session_row.elevated,
                    },
                ),
            )
    except Exception:
        raise ApiHTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Audit logging failed during session revocation",
            code="AUDIT_FAILURE",
        ) from None
    return _load_session_row(container, session_id)


@router.get(
    "/sessions/{session_id}",
    response_model=SessionResponse,
    tags=["sessions"],
)
def get_session(
    session_id: str,
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> SessionResponse:
    """Retrieve a server-side session within the caller's authorization scope."""
    if (
        "session:read_all" not in principal.scopes
        and "session:read_own" not in principal.scopes
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for viewing sessions",
        )
    session_row = _load_session_row(container, session_id)
    if "session:read_all" not in principal.scopes:
        _assert_session_owner(session_row, principal)
    return session_row


@router.post(
    "/tools/propose",
    response_model=ToolProposalResponse,
    tags=["tools"],
)
def propose_tool(
    body: ProposeToolRequest,
    principal: ApiPrincipal = Depends(require_scope("tool:propose")),
    container: AppContainer = Depends(get_container),
) -> ToolProposalResponse:
    """Evaluate and optionally execute a tool proposal strictly via SentinelGateway."""
    session_row = _load_session_row(container, body.session_id)
    _assert_session_owner(session_row, principal)
    _assert_session_active(container, session_row)
    try:
        verified_workspace = validate_session_workspace(
            session_row.workspace_root,
            sandbox_root=container.config.sandbox_root,
            session_id=session_row.session_id,
        )
    except WorkspaceIsolationError:
        try:
            container.audit_logger.log_event(
                AuditEvent(
                    session_id=session_row.session_id,
                    request_id=f"iso-{uuid4().hex[:12]}",
                    event_type="workspace_isolation_violation",
                    tool_name=body.tool_name,
                    decision=DecisionType.BLOCK,
                    reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
                    execution_status=ExecutionStatus.BLOCKED,
                    details={"reason": "Session workspace failed sandbox isolation check"},
                )
            )
        except Exception:
            raise ApiHTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Audit logging failed during workspace isolation rejection",
                code="AUDIT_FAILURE",
            ) from None
        raise ApiHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session workspace failed isolation validation",
            code="WORKSPACE_ISOLATION_VIOLATION",
        ) from None

    session = SessionContext(
        session_id=session_row.session_id,
        subject_id=session_row.subject_id,
        role=session_row.role,
        workspace_root=verified_workspace,
        allowed_tools=frozenset(session_row.allowed_tools),
        tainted=session_row.tainted,
        # Propagate the persisted finite expiry so the gateway can enforce the
        # same lifetime independently of the route-level active check.
        expires_at=session_row.expires_at,
    )
    proposal = ToolCallProposal(
        tool_name=body.tool_name,
        arguments=body.arguments,
        approval_id=body.approval_id,
        rationale=body.rationale,
    )
    outcome = container.gateway.evaluate_and_execute(proposal, session)
    return ToolProposalResponse(
        request_id=outcome.request_id,
        decision=outcome.decision.decision,
        risk_level=outcome.risk.level,
        reason_code=outcome.decision.reason_code,
        explanation=outcome.decision.reason,
        approval_id=outcome.approval_id,
        execution_status=outcome.execution.status,
        output=outcome.execution.output,
        error=outcome.execution.error,
    )


@router.post(
    "/agent/run",
    response_model=AgentRunResponse,
    tags=["agent"],
)
def run_agent(
    body: AgentRunRequest,
    principal: ApiPrincipal = Depends(require_scope("tool:propose")),
    container: AppContainer = Depends(get_container),
    adapter: ModelAdapter = Depends(get_model_adapter),
) -> AgentRunResponse:
    """Run a bounded Orchestrator task strictly through SentinelGateway."""
    session_row = _load_session_row(container, body.session_id)
    _assert_session_owner(session_row, principal)
    _assert_session_active(container, session_row)
    try:
        verified_workspace = validate_session_workspace(
            session_row.workspace_root,
            sandbox_root=container.config.sandbox_root,
            session_id=session_row.session_id,
        )
    except WorkspaceIsolationError:
        try:
            container.audit_logger.log_event(
                AuditEvent(
                    session_id=session_row.session_id,
                    request_id=f"iso-{uuid4().hex[:12]}",
                    event_type="workspace_isolation_violation",
                    tool_name="agent_run",
                    decision=DecisionType.BLOCK,
                    reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
                    execution_status=ExecutionStatus.BLOCKED,
                    details={"reason": "Session workspace failed sandbox isolation check"},
                )
            )
        except Exception:
            raise ApiHTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Audit logging failed during workspace isolation rejection",
                code="AUDIT_FAILURE",
            ) from None
        raise ApiHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session workspace failed isolation validation",
            code="WORKSPACE_ISOLATION_VIOLATION",
        ) from None

    session = SessionContext(
        session_id=session_row.session_id,
        subject_id=session_row.subject_id,
        role=session_row.role,
        workspace_root=verified_workspace,
        allowed_tools=frozenset(session_row.allowed_tools),
        tainted=session_row.tainted,
        expires_at=session_row.expires_at,
    )

    orchestrator = Orchestrator(
        adapter=adapter,
        gateway=container.gateway,
        max_steps=body.max_steps,
        max_tool_calls=body.max_tool_calls,
    )
    try:
        result = orchestrator.run(body.task, session)
    except Exception:
        raise ApiHTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Agent orchestration failed due to an internal error",
            code="AGENT_ORCHESTRATION_ERROR",
        ) from None

    sanitized_error = result.error
    if result.state == OrchestrationState.ERROR and sanitized_error:
        if "adapter.generate raised exception" in sanitized_error:
            sanitized_error = "Model adapter failed to generate a response"

    return AgentRunResponse(
        state=result.state.value,
        final_response=result.final_response,
        pending_approval_id=result.pending_approval_id,
        tool_calls=[
            AgentRunToolCall(
                tool_name=tc.tool_name,
                arguments=tc.arguments,
                rationale=tc.rationale,
                approval_id=tc.approval_id,
            )
            for tc in result.tool_calls
        ],
        audit_correlation=result.audit_correlation,
        steps=result.steps,
        tool_call_count=result.tool_call_count,
        error=sanitized_error,
    )


@router.get(
    "/approvals",
    response_model=ApprovalListResponse,
    tags=["approvals"],
)
def list_approvals(
    status_filter: ApprovalStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> ApprovalListResponse:
    """List approval requests within the caller's authorization scope."""
    if "approval:read_all" in principal.scopes:
        allowed_sessions = None
    elif "approval:read_own" in principal.scopes:
        allowed_sessions = _list_owned_session_ids(container, principal.principal_id)
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for listing approvals",
        )

    items, total = container.approval_manager.list_requests(
        status=status_filter,
        allowed_session_ids=allowed_sessions,
        limit=limit,
        offset=offset,
    )
    return ApprovalListResponse(
        items=[_to_approval_response(item) for item in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/approvals/{approval_id}",
    response_model=ApprovalResponse,
    tags=["approvals"],
)
def get_approval(
    approval_id: str,
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> ApprovalResponse:
    """Retrieve a single approval request within the caller's authorization scope."""
    if (
        "approval:read_all" not in principal.scopes
        and "approval:read_own" not in principal.scopes
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for viewing approvals",
        )

    req = container.approval_manager.get_request(approval_id)
    if req is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        )

    if "approval:read_all" not in principal.scopes:
        session_row = _load_session_row(container, req.session_id)
        _assert_session_owner(session_row, principal)

    return _to_approval_response(req)


@router.post(
    "/approvals/{approval_id}/approve",
    response_model=ApprovalResponse,
    tags=["approvals"],
)
def approve_request(
    approval_id: str,
    body: ApprovalDecisionRequest | None = Body(default=None),
    principal: ApiPrincipal = Depends(require_scope("approval:decide")),
    container: AppContainer = Depends(get_container),
) -> ApprovalResponse:
    """Approve a pending approval request using the server-authenticated approver identity."""
    _ = body
    try:
        updated = container.approval_manager.approve(
            approval_id,
            decided_by=principal.principal_id,
        )
    except ApprovalNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        ) from None
    except ApprovalExpiredError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has expired",
        ) from None
    except InvalidApprovalTransitionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request cannot be approved in its current state",
        ) from None
    except (ApprovalAuditError, ApprovalPersistenceError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Approval state transition failed",
        ) from None
    return _to_approval_response(updated)


@router.post(
    "/approvals/{approval_id}/reject",
    response_model=ApprovalResponse,
    tags=["approvals"],
)
def reject_request(
    approval_id: str,
    body: ApprovalDecisionRequest | None = Body(default=None),
    principal: ApiPrincipal = Depends(require_scope("approval:decide")),
    container: AppContainer = Depends(get_container),
) -> ApprovalResponse:
    """Reject a pending approval request using the server-authenticated approver identity."""
    _ = body
    try:
        updated = container.approval_manager.reject(
            approval_id,
            decided_by=principal.principal_id,
        )
    except ApprovalNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found",
        ) from None
    except ApprovalExpiredError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has expired",
        ) from None
    except InvalidApprovalTransitionError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request cannot be rejected in its current state",
        ) from None
    except (ApprovalAuditError, ApprovalPersistenceError):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Approval state transition failed",
        ) from None
    return _to_approval_response(updated)


@router.get(
    "/audit/events",
    response_model=AuditListResponse,
    tags=["audit"],
)
def list_audit_events(
    session_id: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    decision: DecisionType | None = Query(default=None),
    start_date: datetime | None = Query(default=None),
    end_date: datetime | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: ApiPrincipal = Depends(get_current_principal),
    container: AppContainer = Depends(get_container),
) -> AuditListResponse:
    """Query persisted audit events within the caller's authorized session scope."""
    if "audit:read_all" in principal.scopes:
        allowed_sessions = None
    elif "audit:read_own" in principal.scopes:
        if session_id is not None:
            session_row = _load_session_row(container, session_id)
            _assert_session_owner(session_row, principal)
        allowed_sessions = _list_owned_session_ids(container, principal.principal_id)
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for querying audit events",
        )

    events, total = container.audit_logger.query_events(
        session_id=session_id,
        allowed_session_ids=allowed_sessions,
        event_type=event_type,
        decision=decision,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
    )
    return AuditListResponse(
        items=[_to_audit_event_response(event) for event in events],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/audit/verify",
    response_model=AuditVerifyResponse,
    tags=["audit"],
)
def verify_audit_chain(
    principal: ApiPrincipal = Depends(require_scope("audit:verify")),
    container: AppContainer = Depends(get_container),
) -> AuditVerifyResponse:
    """Verify the tamper-evident SHA-256 hash chain and external checkpoint."""
    _ = principal
    result = container.audit_logger.verify_chain_detailed()
    legacy_initialized = False
    if container.audit_logger._checkpoint.enabled and result.checkpoint_status in {
        "verified",
        "behind",
        "ahead_of_db",
        "hash_mismatch",
    }:
        try:
            ckpt = container.audit_logger._checkpoint.read()
            if ckpt is not None:
                legacy_initialized = bool(ckpt.initialized_from_existing_chain)
        except Exception:
            legacy_initialized = False

    historical_completeness_known = (
        result.valid
        and not legacy_initialized
        and result.checkpoint_status in {"verified", "empty", "not_applicable"}
    )
    return AuditVerifyResponse(
        valid=result.valid,
        checked_events=result.checked_count,
        broken_sequence_number=result.broken_seq,
        checkpoint_status=result.checkpoint_status,
        checkpoint_seq=result.checkpoint_seq,
        chain_head_seq=result.chain_head_seq,
        reason=result.reason,
        historical_completeness_known=historical_completeness_known,
        legacy_initialized=legacy_initialized,
    )
