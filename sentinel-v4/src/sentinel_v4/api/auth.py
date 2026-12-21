"""Dual-scope Bearer-token and server-side browser-cookie authentication for Sentinel V4."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Literal
from urllib.parse import urlsplit
from uuid import uuid4

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from starlette.exceptions import HTTPException as StarletteHTTPException

from sentinel_v4.config import TOKEN_FILE_ENV_VAR
from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
)

API_TOKEN_ENV_VAR = "SENTINEL_V4_API_TOKEN"
APPROVAL_TOKEN_ENV_VAR = "SENTINEL_V4_APPROVAL_TOKEN"
ADMIN_TOKEN_ENV_VAR = "SENTINEL_V4_ADMIN_TOKEN"

_UNSET = object()

BROWSER_SESSION_COOKIE = "sentinel_v4_session"
CSRF_HEADER_NAME = "X-CSRF-Token"

CANONICAL_LOCAL_ORIGINS: tuple[str, ...] = (
    "http://127.0.0.1:5173",
    "http://127.0.0.1:8000",
)

PROPOSER_SCOPES: frozenset[str] = frozenset({
    "session:create",
    "session:read_own",
    "session:revoke_own",
    "tool:propose",
    "approval:read_own",
    "audit:read_own",
})

APPROVER_SCOPES: frozenset[str] = frozenset({
    "session:read_all",
    "approval:read_all",
    "approval:decide",
    "audit:read_all",
    "audit:verify",
})

ADMIN_SCOPES: frozenset[str] = frozenset({
    "session:elevate",
    "session:revoke_all",
    "session:read_all",
    "approval:read_all",
    "audit:read_all",
    "audit:verify",
})

ACCOUNT_ROLE_SCOPES: dict[str, tuple[str, frozenset[str]]] = {
    "proposer": ("proposer", PROPOSER_SCOPES),
    "approver": ("approver", APPROVER_SCOPES),
}

_bearer_scheme = HTTPBearer(auto_error=False)
_REPARSE_POINT_ATTR = 0x0400


class TokenProvisioningError(RuntimeError):
    """Raised when required API or approval credentials cannot be provisioned."""


class ApiHTTPException(StarletteHTTPException):
    """HTTPException carrying a sanitized machine-readable error code."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        code: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail=detail, headers=headers)
        self.code = code


@dataclass(frozen=True)
class ApiPrincipal:
    """Server-authenticated API principal with explicit permission scopes."""

    principal_id: str
    scopes: frozenset[str]
    auth_method: Literal["bearer", "cookie"] = "bearer"
    browser_session_hash: str | None = None
    username: str | None = None
    account_user_id: str | None = None


@dataclass(frozen=True)
class ProvisionedTokens:
    """Distinct proposer and approver bearer credentials."""

    api_token: str
    approval_token: str


def hash_opaque_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an opaque session or CSRF token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def resolve_account_principal(role: str) -> tuple[str, frozenset[str]] | None:
    """Map a trusted account role to its principal identity and scope set."""
    return ACCOUNT_ROLE_SCOPES.get(role)


_REVOKE_ON_TRUSTED_VALIDATION_FAILURE: frozenset[str] = frozenset({
    "identity_mismatch",
    "invalid_account_role",
    "role_mismatch",
    "scope_mismatch",
})


def _parse_session_expiry(raw_expiry: object) -> datetime | None:
    """Parse a session expiry, requiring an aware timestamp and normalizing it to UTC."""
    if not isinstance(raw_expiry, str):
        return None
    candidate = raw_expiry.strip()
    if not candidate:
        return None
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (OverflowError, TypeError, ValueError):
        return None


def _audit_cookie_rejection(
    container,
    *,
    request: Request,
    session_hash: str,
    reason: str,
    session_known: bool,
    user_id: str | None = None,
    username: str | None = None,
) -> None:
    """Best-effort throttled audit of a rejected cookie request; never includes raw tokens."""
    details: dict[str, object] = {
        "auth_method": "cookie",
        "reason": reason,
    }
    if session_known:
        details["session_prefix"] = session_hash[:12]
    if user_id:
        details["user_id"] = user_id
    if username:
        details["username"] = username
    try:
        container.audit_throttle.record_rejection(
            audit_logger=container.audit_logger,
            session_hash=session_hash if session_known else None,
            reason=reason,
            client_host=request.client.host if request.client else None,
            details=details,
        )
    except Exception:
        # Authentication must fail closed even if the audit trail is unavailable.
        pass


def _revoke_cookie_session_for_validation_failure(
    container,
    *,
    session_hash: str,
    reason: str,
    user_id: str | None = None,
    username: str | None = None,
) -> None:
    """Permanently revoke a session that failed trusted account validation.

    Revocation and its audit event commit atomically. If the audit write fails,
    a fallback revocation is still attempted so the session cannot become valid
    again after an out-of-band role change is reverted. The caller always denies
    the request, so authentication remains fail-closed either way.
    """
    now = datetime.now(timezone.utc)
    details: dict[str, object] = {
        "auth_method": "cookie",
        "session_prefix": session_hash[:12],
        "reason": reason,
        "revoked": True,
    }
    if user_id:
        details["user_id"] = user_id
    if username:
        details["username"] = username

    event = AuditEvent(
        session_id=f"browser-{session_hash[:12]}",
        request_id=f"revoke-{uuid4().hex[:12]}",
        event_type="browser_session_revoked",
        tool_name="browser_auth",
        decision=DecisionType.BLOCK,
        reason_code=PolicyReasonCode.DEFAULT_DENY,
        execution_status=ExecutionStatus.BLOCKED,
        details=details,
    )

    try:
        with container.database.transaction() as conn:
            cursor = conn.execute(
                """
                UPDATE browser_sessions
                SET revoked_at = ?
                WHERE session_id_hash = ? AND revoked_at IS NULL
                """,
                (now.isoformat(), session_hash),
            )
            if int(cursor.rowcount or 0) > 0:
                container.audit_logger.log_event_in_tx(conn, event)
    except Exception:
        try:
            with container.database.transaction() as conn:
                conn.execute(
                    """
                    UPDATE browser_sessions
                    SET revoked_at = ?
                    WHERE session_id_hash = ? AND revoked_at IS NULL
                    """,
                    (now.isoformat(), session_hash),
                )
        except Exception:
            # The caller still denies the request (fail closed).
            pass


def _validate_token_pair(api_token: str, approval_token: str) -> ProvisionedTokens:
    proposer = api_token.strip()
    approver = approval_token.strip()
    if not proposer or not approver:
        raise TokenProvisioningError("API and approval tokens must be non-empty")
    if secrets.compare_digest(proposer.encode("utf-8"), approver.encode("utf-8")):
        raise TokenProvisioningError(
            "API token and approval token must be distinct for separation of duties"
        )
    return ProvisionedTokens(api_token=proposer, approval_token=approver)


def resolve_admin_token(explicit_admin_token: str | None) -> str | None:
    """Resolve the optional admin bearer capability without touching the token file."""
    if explicit_admin_token is not None:
        candidate = explicit_admin_token.strip()
        return candidate or None
    env_value = os.environ.get(ADMIN_TOKEN_ENV_VAR, "").strip()
    return env_value or None


def validate_admin_token(
    admin_token: str | None,
    *,
    api_token: str,
    approval_token: str,
) -> str | None:
    """Validate the optional admin capability and its separation from other tokens."""
    if not admin_token:
        return None
    if len(admin_token) < 32:
        raise TokenProvisioningError("Admin token must be at least 32 characters")
    admin_bytes = admin_token.encode("utf-8")
    if secrets.compare_digest(admin_bytes, api_token.encode("utf-8")):
        raise TokenProvisioningError(
            "Admin token must be distinct from the API token"
        )
    if secrets.compare_digest(admin_bytes, approval_token.encode("utf-8")):
        raise TokenProvisioningError(
            "Admin token must be distinct from the approval token"
        )
    return admin_token


def _is_symlink_or_reparse_point(path: Path) -> bool:
    """Detect POSIX/Windows symlinks and Windows reparse points without following them."""
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    return bool(file_attrs & _REPARSE_POINT_ATTR)


def _assert_safe_token_path(path: Path) -> None:
    """Reject symlinked or reparse-point token files and parent directories."""
    if _is_symlink_or_reparse_point(path):
        raise TokenProvisioningError(
            "Refusing symlinked or reparse-point token file"
        )
    for ancestor in (path.parent, *path.parent.parents):
        if ancestor.exists() or ancestor.is_symlink():
            if _is_symlink_or_reparse_point(ancestor):
                raise TokenProvisioningError(
                    "Refusing token file inside symlinked or reparse-point directory"
                )


def _windows_acl_module():
    from sentinel_v4.api import windows_acl

    return windows_acl


def _read_token_file_nofollow(path: Path) -> str:
    """Read token file text without following symlinks where supported."""
    _assert_safe_token_path(path)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if os.name == "nt" or nofollow:
        flags = os.O_RDONLY | nofollow
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            raise TokenProvisioningError("Failed to safely open token file") from exc
        try:
            if os.name == "nt":
                windows_acl = _windows_acl_module()
                try:
                    windows_acl.verify_opened_handle(fd, path)
                except windows_acl.WindowsAclError as exc:
                    raise TokenProvisioningError(
                        "Token file must have a protected Windows DACL"
                    ) from exc
            with os.fdopen(fd, "r", encoding="utf-8") as handle:
                fd = -1
                return handle.read()
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise TokenProvisioningError("Failed to read token file") from exc


def _publish_new_token_file(tmp_path: Path, path: Path) -> bool:
    """Publish a fully written token file without overwriting an existing file."""
    try:
        os.link(str(tmp_path), str(path))
    except FileExistsError:
        return False
    try:
        tmp_path.unlink(missing_ok=True)
    except OSError:
        pass
    return True


def _write_token_file_secure(path: Path, tokens: ProvisionedTokens) -> bool:
    """Atomically write a token file with a protected Windows DACL or POSIX 0600."""
    _assert_safe_token_path(path)
    windows_acl = _windows_acl_module() if os.name == "nt" else None
    if windows_acl is not None:
        try:
            if path.parent.exists():
                windows_acl.verify_directory(path.parent)
            else:
                windows_acl.secure_directory(path.parent)
        except windows_acl.WindowsAclError as exc:
            raise TokenProvisioningError(
                "Token directory must have a protected Windows DACL restricted "
                "to the current user, SYSTEM, and Administrators"
            ) from exc
    else:
        try:
            if path.parent.exists():
                parent_st = os.lstat(path.parent)
                if not stat.S_ISDIR(parent_st.st_mode):
                    raise TokenProvisioningError(
                        "Token file parent must be a directory"
                    )
                if parent_st.st_uid != os.getuid():
                    raise TokenProvisioningError(
                        "Token directory must be owned by the current user"
                    )
                if stat.S_IMODE(parent_st.st_mode) & 0o022:
                    raise TokenProvisioningError(
                        "Token directory must not be group/other-writable"
                    )
            path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(path.parent, 0o700)
        except TokenProvisioningError:
            raise
        except OSError as exc:
            raise TokenProvisioningError(
                "Failed to prepare a protected token directory"
            ) from exc
    _assert_safe_token_path(path)

    tmp_path = path.parent / f".{path.name}.{uuid4().hex[:8]}.tmp"
    payload = json.dumps(
        {
            "api_token": tokens.api_token,
            "approval_token": tokens.approval_token,
        },
        indent=2,
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        if windows_acl is not None:
            windows_acl.secure_file(tmp_path)
        else:
            os.fchmod(fd, 0o600)
        os.write(fd, payload.encode("utf-8"))
        os.close(fd)
        fd = -1
        if not _publish_new_token_file(tmp_path, path):
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        if windows_acl is not None:
            windows_acl.secure_file(path)
            windows_acl.verify_directory(path.parent)
            windows_acl.verify_file(path)
        else:
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        return True
    except Exception as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise TokenProvisioningError("Failed to persist protected token file") from exc
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_existing_token_file(path: Path) -> ProvisionedTokens:
    _assert_safe_token_path(path)
    if os.name == "nt":
        windows_acl = _windows_acl_module()
        try:
            windows_acl.verify_directory(path.parent)
            windows_acl.verify_file(path)
        except windows_acl.WindowsAclError as exc:
            raise TokenProvisioningError(
                "Token file must have a protected Windows DACL restricted to the "
                "current user, SYSTEM, and Administrators"
            ) from exc
    else:
        try:
            st = os.lstat(path)
            parent_st = os.lstat(path.parent)
        except OSError as exc:
            raise TokenProvisioningError("Failed to stat token file") from exc
        if stat.S_ISLNK(st.st_mode):
            raise TokenProvisioningError("Refusing symlinked token file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise TokenProvisioningError(
                "Token file permissions are too permissive; expected 0600"
            )
        if not stat.S_ISDIR(parent_st.st_mode):
            raise TokenProvisioningError("Token file parent must be a directory")
        if parent_st.st_uid != os.getuid():
            raise TokenProvisioningError(
                "Token directory must be owned by the current user"
            )
        if stat.S_IMODE(parent_st.st_mode) & 0o022:
            raise TokenProvisioningError(
                "Token directory must not be group/other-writable"
            )
    try:
        raw = json.loads(_read_token_file_nofollow(path))
    except json.JSONDecodeError as exc:
        raise TokenProvisioningError("Failed to parse token file") from exc
    if not isinstance(raw, dict):
        raise TokenProvisioningError("Malformed token file format")
    api_val = raw.get("api_token")
    appr_val = raw.get("approval_token")
    if not isinstance(api_val, str) or not isinstance(appr_val, str):
        raise TokenProvisioningError("Token file missing required token fields")
    return _validate_token_pair(api_val, appr_val)


def _load_or_init_token_file(path: Path) -> ProvisionedTokens:
    _assert_safe_token_path(path)
    if path.exists():
        return _read_existing_token_file(path)

    tokens = _validate_token_pair(
        secrets.token_urlsafe(32),
        secrets.token_urlsafe(32),
    )
    if _write_token_file_secure(path, tokens):
        return tokens
    return _read_existing_token_file(path)


def load_or_provision_tokens(
    *,
    explicit_api_token: str | None = None,
    explicit_approval_token: str | None = None,
    token_file: Path | None | object = _UNSET,
) -> ProvisionedTokens:
    """Provision distinct proposer and approver tokens; fail closed if unavailable.

    Passing ``token_file=None`` explicitly disables token-file resolution, while
    omitting it preserves the documented ``SENTINEL_V4_TOKEN_FILE`` fallback.
    """
    if explicit_api_token is not None or explicit_approval_token is not None:
        if explicit_api_token is None or explicit_approval_token is None:
            raise TokenProvisioningError(
                "Both explicit api_token and approval_token must be provided"
            )
        return _validate_token_pair(explicit_api_token, explicit_approval_token)

    env_api = os.environ.get(API_TOKEN_ENV_VAR, "").strip()
    env_approval = os.environ.get(APPROVAL_TOKEN_ENV_VAR, "").strip()
    if env_api or env_approval:
        if not env_api or not env_approval:
            raise TokenProvisioningError(
                "Both SENTINEL_V4_API_TOKEN and SENTINEL_V4_APPROVAL_TOKEN must be set"
            )
        return _validate_token_pair(env_api, env_approval)

    if token_file is _UNSET:
        env_file = os.environ.get(TOKEN_FILE_ENV_VAR, "").strip()
        resolved_file: Path | None = Path(env_file) if env_file else None
    else:
        resolved_file = token_file if isinstance(token_file, Path) else None
        if token_file is not None and not isinstance(token_file, Path):
            resolved_file = Path(os.fspath(token_file))

    if resolved_file is not None:
        return _load_or_init_token_file(resolved_file)

    raise TokenProvisioningError(
        "No credentials configured: provide SENTINEL_V4_API_TOKEN + "
        "SENTINEL_V4_APPROVAL_TOKEN or configure token_file"
    )


def identify_credential_principal(
    raw_credential: str,
    *,
    api_token: str,
    approval_token: str,
    admin_token: str | None = None,
) -> tuple[str, frozenset[str]] | None:
    """Match credential in constant time and return (principal_id, scopes) or None."""
    provided_bytes = raw_credential.encode("utf-8")
    is_proposer = secrets.compare_digest(provided_bytes, api_token.encode("utf-8"))
    is_approver = secrets.compare_digest(provided_bytes, approval_token.encode("utf-8"))
    is_admin = False
    if admin_token:
        is_admin = secrets.compare_digest(provided_bytes, admin_token.encode("utf-8"))
    if is_proposer and not is_approver and not is_admin:
        return "proposer", PROPOSER_SCOPES
    if is_approver and not is_proposer and not is_admin:
        return "approver", APPROVER_SCOPES
    if is_admin and not is_proposer and not is_approver:
        return "admin", ADMIN_SCOPES
    return None


def validate_browser_origin_and_fetch_metadata(request: Request) -> None:
    """Enforce canonical Origin/Referer and Sec-Fetch-Site checks for browser requests."""
    sec_fetch_site = request.headers.get("sec-fetch-site")
    if sec_fetch_site is not None:
        if sec_fetch_site.strip().lower() not in {"same-origin", "same-site"}:
            raise ApiHTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cross-site request rejected",
                code="ORIGIN_REJECTED",
            )

    allowed = set(
        getattr(request.app.state, "allowed_origins", CANONICAL_LOCAL_ORIGINS)
    )
    origin = request.headers.get("origin")
    if origin is not None:
        candidate_origin = origin.strip().rstrip("/")
    else:
        referer = request.headers.get("referer")
        if referer is None:
            raise ApiHTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Missing Origin header",
                code="ORIGIN_REJECTED",
            )
        parts = urlsplit(referer.strip())
        candidate_origin = (
            f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""
        )

    if candidate_origin not in allowed:
        raise ApiHTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin validation failed",
            code="ORIGIN_REJECTED",
        )


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> ApiPrincipal:
    """Authenticate Bearer OR browser-cookie principal unambiguously and fail closed."""
    container = getattr(getattr(request.app, "state", None), "container", None)
    api_token = getattr(container, "api_token", None) if container is not None else None
    approval_token = (
        getattr(container, "approval_token", None) if container is not None else None
    )
    admin_token = (
        getattr(container, "admin_token", None) if container is not None else None
    )
    if (
        not isinstance(api_token, str)
        or not api_token
        or not isinstance(approval_token, str)
        or not approval_token
    ):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication service unavailable",
        )

    has_auth_header = "authorization" in request.headers
    raw_cookie = request.cookies.get(BROWSER_SESSION_COOKIE)
    has_cookie = raw_cookie is not None and raw_cookie != ""

    if has_auth_header and has_cookie:
        raise ApiHTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Provide either Bearer authorization or browser session cookie, not both",
            code="AMBIGUOUS_AUTHENTICATION",
        )

    if has_auth_header:
        if (
            credentials is None
            or credentials.scheme.lower() != "bearer"
            or not credentials.credentials
        ):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing or invalid authentication credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        matched = identify_credential_principal(
            credentials.credentials,
            api_token=api_token,
            approval_token=approval_token,
            admin_token=admin_token if isinstance(admin_token, str) else None,
        )
        if matched is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
        principal_id, scopes = matched
        return ApiPrincipal(principal_id=principal_id, scopes=scopes, auth_method="bearer")

    if has_cookie and raw_cookie is not None:
        session_hash = hash_opaque_token(raw_cookie)
        with container.database.read_connection() as conn:
            row = conn.execute(
                """
                SELECT bs.principal_id, bs.user_id, bs.username, bs.scopes_json,
                       bs.csrf_token_hash, bs.expires_at, bs.revoked_at,
                       u.user_id AS account_user_id,
                       u.username AS account_username,
                       u.role AS account_role,
                       u.is_active AS account_is_active
                FROM browser_sessions AS bs
                LEFT JOIN users AS u ON u.user_id = bs.user_id
                WHERE bs.session_id_hash = ?
                """,
                (session_hash,),
            ).fetchone()

        rejection_reason: str | None = None
        resolved_principal: str | None = None
        resolved_scopes: frozenset[str] = frozenset()

        if row is None:
            rejection_reason = "unknown_session"
        elif row["revoked_at"] is not None:
            rejection_reason = "revoked_session"
        else:
            expires_at = _parse_session_expiry(row["expires_at"])
            if expires_at is None:
                rejection_reason = "malformed_session"
            elif expires_at <= datetime.now(timezone.utc):
                rejection_reason = "expired_session"
            elif row["user_id"] is None or row["account_user_id"] is None:
                rejection_reason = "unbound_session"
            elif not bool(row["account_is_active"]):
                rejection_reason = "inactive_account"
            elif str(row["username"]) != str(row["account_username"]):
                rejection_reason = "identity_mismatch"
            else:
                expected = resolve_account_principal(str(row["account_role"]))
                if expected is None:
                    rejection_reason = "invalid_account_role"
                else:
                    expected_principal, expected_scopes = expected
                    try:
                        stored_scopes = frozenset(
                            json.loads(str(row["scopes_json"]))
                        )
                    except (TypeError, ValueError, json.JSONDecodeError):
                        stored_scopes = None
                    if str(row["principal_id"]) != expected_principal:
                        rejection_reason = "role_mismatch"
                    elif stored_scopes != expected_scopes:
                        rejection_reason = "scope_mismatch"
                    else:
                        resolved_principal = expected_principal
                        resolved_scopes = expected_scopes

        if rejection_reason is not None:
            if row is None:
                _audit_cookie_rejection(
                    container,
                    request=request,
                    session_hash=session_hash,
                    reason=rejection_reason,
                    session_known=False,
                )
            else:
                user_id = str(row["user_id"]) if row["user_id"] else None
                username = (
                    str(row["account_username"])
                    if row["account_username"]
                    else None
                )
                if rejection_reason in _REVOKE_ON_TRUSTED_VALIDATION_FAILURE:
                    _revoke_cookie_session_for_validation_failure(
                        container,
                        session_hash=session_hash,
                        reason=rejection_reason,
                        user_id=user_id,
                        username=username,
                    )
                else:
                    _audit_cookie_rejection(
                        container,
                        request=request,
                        session_hash=session_hash,
                        reason=rejection_reason,
                        session_known=True,
                        user_id=user_id,
                        username=username,
                    )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked browser session",
            )

        if request.method.upper() in {"POST", "PUT", "PATCH", "DELETE"}:
            validate_browser_origin_and_fetch_metadata(request)
            csrf_header = request.headers.get(CSRF_HEADER_NAME)
            if not csrf_header or not secrets.compare_digest(
                hash_opaque_token(csrf_header).encode("utf-8"),
                str(row["csrf_token_hash"]).encode("utf-8"),
            ):
                raise ApiHTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF validation failed",
                    code="CSRF_VALIDATION_FAILED",
                )

        if resolved_principal is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or revoked browser session",
            )
        return ApiPrincipal(
            principal_id=resolved_principal,
            scopes=resolved_scopes,
            auth_method="cookie",
            browser_session_hash=session_hash,
            username=str(row["account_username"]) if row["account_username"] else None,
            account_user_id=str(row["user_id"]) if row["user_id"] else None,
        )

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing or invalid authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_scope(required_scope: str) -> Callable[[ApiPrincipal], ApiPrincipal]:
    """Enforce that the authenticated principal possesses the required scope (403 otherwise)."""

    def _dependency(
        principal: ApiPrincipal = Depends(get_current_principal),
    ) -> ApiPrincipal:
        if required_scope not in principal.scopes:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation",
            )
        return principal

    return _dependency
