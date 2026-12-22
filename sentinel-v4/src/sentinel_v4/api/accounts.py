"""Argon2id user account storage, verification, and atomic audit logging."""

from __future__ import annotations

from datetime import datetime, timezone
import re
import sqlite3
from uuid import uuid4

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from pydantic import BaseModel, ConfigDict

from sentinel_v4.models import AuditEvent, DecisionType, ExecutionStatus, PolicyReasonCode
from sentinel_v4.persistence.audit_logger import SQLiteAuditLogger
from sentinel_v4.persistence.database import SQLiteDatabase

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
ALLOWED_ACCOUNT_ROLES: frozenset[str] = frozenset({"proposer", "approver"})

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{2,63}$")
_HASHER = PasswordHasher(type=Type.ID)
_DUMMY_HASH = _HASHER.hash("sentinel-v4-dummy-timing-guard-value")


class AccountError(ValueError):
    """Base error for account provisioning and validation."""


class DuplicateAccountError(AccountError):
    """Raised when attempting to provision an already-existing username."""


class AccountNotFoundError(AccountError):
    """Raised when an account lookup fails for administrative operations."""


class UserAccount(BaseModel):
    """Safe public account metadata. Never contains password hashes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    user_id: str
    username: str
    role: str
    is_active: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None = None


def normalize_username(raw_username: str) -> str:
    if not isinstance(raw_username, str):
        raise AccountError("Username must be a string")
    normalized = raw_username.strip().lower()
    if not _USERNAME_RE.fullmatch(normalized):
        raise AccountError(
            "Username must be 3-64 characters (lowercase letters, digits, '.', '_', '-')"
        )
    return normalized


def validate_password_policy(raw_password: str) -> None:
    if not isinstance(raw_password, str):
        raise AccountError("Password must be a string")
    if len(raw_password) < MIN_PASSWORD_LENGTH:
        raise AccountError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
        )
    if len(raw_password) > MAX_PASSWORD_LENGTH:
        raise AccountError(
            f"Password must not exceed {MAX_PASSWORD_LENGTH} characters"
        )


def validate_account_role(raw_role: str) -> str:
    if not isinstance(raw_role, str):
        raise AccountError("Role must be a string")
    role = raw_role.strip().lower()
    if role not in ALLOWED_ACCOUNT_ROLES:
        raise AccountError(
            f"Invalid role '{raw_role}'. Allowed roles: {sorted(ALLOWED_ACCOUNT_ROLES)}"
        )
    return role


def _revoke_browser_sessions_in_tx(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    username: str,
    revoked_at: datetime,
) -> int:
    """Revoke every active browser session bound to the account inside the caller's transaction."""
    cursor = conn.execute(
        """
        UPDATE browser_sessions
        SET revoked_at = ?
        WHERE revoked_at IS NULL
          AND (user_id = ? OR (user_id IS NULL AND username = ?))
        """,
        (revoked_at.isoformat(), user_id, username),
    )
    return max(int(cursor.rowcount or 0), 0)


def _log_session_revocation_in_tx(
    conn: sqlite3.Connection,
    audit_logger: SQLiteAuditLogger,
    *,
    user_id: str,
    username: str,
    event_type: str,
    reason: str,
    revoked_count: int,
) -> None:
    """Record an atomic session-revocation audit event without any credential material."""
    audit_logger.log_event_in_tx(
        conn,
        AuditEvent(
            session_id=f"acct-{user_id}",
            request_id=f"revoke-{uuid4().hex[:12]}",
            event_type=event_type,
            tool_name="account_admin",
            decision=DecisionType.ALLOW,
            reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
            execution_status=ExecutionStatus.SUCCESS,
            details={
                "user_id": user_id,
                "username": username,
                "reason": reason,
                "revoked_session_count": revoked_count,
            },
        ),
    )


def create_account(
    database: SQLiteDatabase,
    audit_logger: SQLiteAuditLogger,
    *,
    username: str,
    password: str,
    role: str,
) -> UserAccount:
    """Provision a new user account with Argon2id hash and atomic audit record."""
    norm_user = normalize_username(username)
    validate_password_policy(password)
    norm_role = validate_account_role(role)

    now = datetime.now(timezone.utc)
    user_id = f"usr-{uuid4().hex[:12]}"
    password_hash = _HASHER.hash(password)

    with database.transaction() as conn:
        existing = conn.execute(
            "SELECT 1 FROM users WHERE username = ?",
            (norm_user,),
        ).fetchone()
        if existing is not None:
            raise DuplicateAccountError(f"Account '{norm_user}' already exists")

        conn.execute(
            """
            INSERT INTO users (
                user_id, username, password_hash, role,
                is_active, created_at, updated_at, last_login_at
            ) VALUES (?, ?, ?, ?, 1, ?, ?, NULL)
            """,
            (
                user_id,
                norm_user,
                password_hash,
                norm_role,
                now.isoformat(),
                now.isoformat(),
            ),
        )
        audit_logger.log_event_in_tx(
            conn,
            AuditEvent(
                session_id=f"acct-{user_id}",
                request_id=f"prov-{uuid4().hex[:12]}",
                event_type="account_provisioned",
                tool_name="account_admin",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
                details={
                    "user_id": user_id,
                    "username": norm_user,
                    "role": norm_role,
                },
            ),
        )

    return UserAccount(
        user_id=user_id,
        username=norm_user,
        role=norm_role,
        is_active=True,
        created_at=now,
        updated_at=now,
        last_login_at=None,
    )


def reset_account_password(
    database: SQLiteDatabase,
    audit_logger: SQLiteAuditLogger,
    *,
    username: str,
    new_password: str,
) -> UserAccount:
    """Explicitly reset an existing user's Argon2id password hash atomically."""
    norm_user = normalize_username(username)
    validate_password_policy(new_password)
    now = datetime.now(timezone.utc)
    new_hash = _HASHER.hash(new_password)

    with database.transaction() as conn:
        row = conn.execute(
            """
            SELECT user_id, username, role, is_active, created_at, last_login_at
            FROM users WHERE username = ?
            """,
            (norm_user,),
        ).fetchone()
        if row is None:
            raise AccountNotFoundError(f"Account '{norm_user}' not found")

        user_id = str(row["user_id"])
        stored_username = str(row["username"])

        conn.execute(
            "UPDATE users SET password_hash = ?, updated_at = ? WHERE user_id = ?",
            (new_hash, now.isoformat(), user_id),
        )
        revoked_count = _revoke_browser_sessions_in_tx(
            conn,
            user_id=user_id,
            username=stored_username,
            revoked_at=now,
        )
        audit_logger.log_event_in_tx(
            conn,
            AuditEvent(
                session_id=f"acct-{user_id}",
                request_id=f"reset-{uuid4().hex[:12]}",
                event_type="account_password_reset",
                tool_name="account_admin",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
                details={"user_id": user_id, "username": stored_username},
            ),
        )
        _log_session_revocation_in_tx(
            conn,
            audit_logger,
            user_id=user_id,
            username=stored_username,
            event_type="browser_sessions_revoked_password_reset",
            reason="password_reset",
            revoked_count=revoked_count,
        )

    return UserAccount(
        user_id=str(row["user_id"]),
        username=str(row["username"]),
        role=str(row["role"]),
        is_active=bool(row["is_active"]),
        created_at=datetime.fromisoformat(str(row["created_at"])),
        updated_at=now,
        last_login_at=(
            datetime.fromisoformat(str(row["last_login_at"]))
            if row["last_login_at"]
            else None
        ),
    )


def deactivate_account(
    database: SQLiteDatabase,
    audit_logger: SQLiteAuditLogger,
    *,
    username: str,
) -> None:
    """Deactivate an account atomically with audit logging."""
    norm_user = normalize_username(username)
    now = datetime.now(timezone.utc)
    with database.transaction() as conn:
        row = conn.execute(
            "SELECT user_id, username FROM users WHERE username = ?",
            (norm_user,),
        ).fetchone()
        if row is None:
            raise AccountNotFoundError(f"Account '{norm_user}' not found")

        user_id = str(row["user_id"])
        stored_username = str(row["username"])

        conn.execute(
            "UPDATE users SET is_active = 0, updated_at = ? WHERE user_id = ?",
            (now.isoformat(), user_id),
        )
        revoked_count = _revoke_browser_sessions_in_tx(
            conn,
            user_id=user_id,
            username=stored_username,
            revoked_at=now,
        )
        audit_logger.log_event_in_tx(
            conn,
            AuditEvent(
                session_id=f"acct-{user_id}",
                request_id=f"deact-{uuid4().hex[:12]}",
                event_type="account_deactivated",
                tool_name="account_admin",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
                details={"user_id": user_id, "username": stored_username},
            ),
        )
        _log_session_revocation_in_tx(
            conn,
            audit_logger,
            user_id=user_id,
            username=stored_username,
            event_type="browser_sessions_revoked_account_deactivation",
            reason="account_deactivated",
            revoked_count=revoked_count,
        )


def verify_account_credentials(
    database: SQLiteDatabase,
    *,
    username: str,
    password: str,
) -> UserAccount | None:
    """Verify username/password in constant-work Argon2id time; prevent enumeration."""
    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not password
        or len(password) > MAX_PASSWORD_LENGTH
    ):
        return None

    try:
        norm_user = normalize_username(username)
    except AccountError:
        try:
            _HASHER.verify(_DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            pass
        return None

    with database.read_connection() as conn:
        row = conn.execute(
            """
            SELECT user_id, username, password_hash, role, is_active,
                   created_at, updated_at, last_login_at
            FROM users
            WHERE username = ?
            """,
            (norm_user,),
        ).fetchone()

    if row is None or not bool(row["is_active"]):
        try:
            _HASHER.verify(_DUMMY_HASH, password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            pass
        return None

    try:
        _HASHER.verify(str(row["password_hash"]), password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return None

    return UserAccount(
        user_id=str(row["user_id"]),
        username=str(row["username"]),
        role=str(row["role"]),
        is_active=True,
        created_at=datetime.fromisoformat(str(row["created_at"])),
        updated_at=datetime.fromisoformat(str(row["updated_at"])),
        last_login_at=(
            datetime.fromisoformat(str(row["last_login_at"]))
            if row["last_login_at"]
            else None
        ),
    )
