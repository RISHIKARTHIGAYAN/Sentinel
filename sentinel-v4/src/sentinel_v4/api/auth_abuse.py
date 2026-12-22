"""Persistent local authentication abuse controls backed by SQLite."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3
from uuid import uuid4

from sentinel_v4.api.accounts import AccountError, normalize_username
from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
)
from sentinel_v4.persistence.database import DatabaseError, SQLiteDatabase

LOGIN_ACCOUNT_MAX_ATTEMPTS = 5
LOGIN_CLIENT_MAX_ATTEMPTS = 20
LOGIN_WINDOW_SECONDS = 60.0
AUDIT_THROTTLE_WINDOW_SECONDS = 300.0
AUDIT_SUMMARY_INTERVAL_SECONDS = 60.0
AUDIT_SUMMARY_EVENT_TYPE = "browser_session_rejected_aggregated"
_INVALID_USERNAME_BUCKET = "invalid-username"


class AuthAbusePersistenceError(DatabaseError):
    """Raised when persistent auth-abuse state cannot be read or written safely."""


class LoginRateLimited(Exception):
    """Raised when a login attempt exceeds an account or client limit."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("Too many failed login attempts")
        self.retry_after = max(1, int(retry_after))


@dataclass(frozen=True)
class LoginReservation:
    """Opaque handle identifying one login attempt reservation inside its windows.

    Account and client fixed windows are tracked independently, so a single
    reservation can carry two distinct window start timestamps.
    """

    account_key: str
    client_key: str
    account_window_started_at: datetime
    client_window_started_at: datetime


def _domain_separated_sha256(namespace: str, value: str) -> str:
    return hashlib.sha256(
        f"sentinel-v4:{namespace}\0{value}".encode("utf-8")
    ).hexdigest()


def login_account_key(raw_username: str) -> str:
    """Return a stable, non-reversible per-account key for login rate limiting."""
    try:
        normalized = normalize_username(raw_username)
    except (AccountError, TypeError):
        normalized = _INVALID_USERNAME_BUCKET
    return _domain_separated_sha256("login-account", normalized)


def login_client_key(host: str | None) -> str:
    """Return a stable, non-reversible per-client key from the observed peer host."""
    return _domain_separated_sha256("login-client", host or "local")


def audit_client_key(host: str | None) -> str:
    """Return a stable, non-reversible client key for rejected-session throttling."""
    return _domain_separated_sha256("audit-client", host or "local")


def _parse_utc_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (OverflowError, TypeError, ValueError):
        return None


def _format_timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _retry_after(expires_at: datetime, now: datetime) -> int:
    return max(1, int((expires_at - now).total_seconds()) + 1)


class SQLiteLoginRateLimiter:
    """Atomic, persistent fixed-window limiter for failed browser logins.

    Attempts are reserved before Argon2 verification. A successful login clears
    only the account bucket and refunds exactly one client reservation, both
    scoped to the fixed windows captured by the reservation.
    """

    def __init__(
        self,
        database: SQLiteDatabase,
        *,
        account_max_attempts: int = LOGIN_ACCOUNT_MAX_ATTEMPTS,
        client_max_attempts: int = LOGIN_CLIENT_MAX_ATTEMPTS,
        window_seconds: float = LOGIN_WINDOW_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if account_max_attempts <= 0 or client_max_attempts <= 0:
            raise ValueError("rate-limit thresholds must be positive")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self._db = database
        self._account_max_attempts = account_max_attempts
        self._client_max_attempts = client_max_attempts
        self._window_seconds = float(window_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    def reserve(self, *, account_key: str, client_key: str) -> LoginReservation:
        """Atomically reserve one login attempt for both account and client buckets."""
        if not account_key or not client_key:
            raise ValueError("account_key and client_key must be non-empty")

        now = self._now()
        now_iso = _format_timestamp(now)
        expires_iso = _format_timestamp(
            now + timedelta(seconds=self._window_seconds)
        )

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    "DELETE FROM auth_login_limits WHERE expires_at <= ?",
                    (now_iso,),
                )

                buckets = (
                    ("account", account_key, self._account_max_attempts),
                    ("client", client_key, self._client_max_attempts),
                )
                rows: dict[str, tuple[bool, sqlite3.Row | None]] = {}
                retry_after = 0

                for scope, key_hash, max_attempts in buckets:
                    row = conn.execute(
                        """
                        SELECT window_started_at, attempt_count, expires_at
                        FROM auth_login_limits
                        WHERE scope = ? AND key_hash = ?
                        """,
                        (scope, key_hash),
                    ).fetchone()
                    expires_at = (
                        _parse_utc_timestamp(row["expires_at"]) if row is not None else None
                    )
                    expired = row is None or expires_at is None or expires_at <= now
                    rows[scope] = (expired, row)
                    if not expired and row is not None:
                        if int(row["attempt_count"]) >= max_attempts:
                            retry_after = max(
                                retry_after, _retry_after(expires_at, now)
                            )

                if retry_after:
                    raise LoginRateLimited(retry_after)

                account_window_started_at = now
                client_window_started_at = now
                for scope, key_hash, _max_attempts in buckets:
                    expired, row = rows[scope]
                    window_started_at = now
                    if not expired and row is not None:
                        parsed_window_started_at = _parse_utc_timestamp(
                            str(row["window_started_at"])
                        )
                        if parsed_window_started_at is not None:
                            window_started_at = parsed_window_started_at
                    if scope == "account":
                        account_window_started_at = window_started_at
                    else:
                        client_window_started_at = window_started_at

                    if expired:
                        conn.execute(
                            """
                            INSERT INTO auth_login_limits (
                                scope, key_hash, window_started_at,
                                attempt_count, expires_at
                            ) VALUES (?, ?, ?, 1, ?)
                            ON CONFLICT(scope, key_hash) DO UPDATE SET
                                window_started_at = excluded.window_started_at,
                                attempt_count = 1,
                                expires_at = excluded.expires_at
                            """,
                            (scope, key_hash, now_iso, expires_iso),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE auth_login_limits
                            SET attempt_count = attempt_count + 1
                            WHERE scope = ? AND key_hash = ?
                            """,
                            (scope, key_hash),
                        )
            return LoginReservation(
                account_key=account_key,
                client_key=client_key,
                account_window_started_at=account_window_started_at,
                client_window_started_at=client_window_started_at,
            )
        except LoginRateLimited:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise AuthAbusePersistenceError(
                "Login rate-limit persistence failed"
            ) from exc

    def record_success(
        self,
        *,
        account_key: str,
        client_key: str,
        reservation: LoginReservation,
    ) -> None:
        """Clear the account bucket and refund one client reservation.

        The success only clears or refunds state while both the account bucket
        and the client bucket still sit inside the fixed windows captured by the
        reservation; later windows are never touched by an earlier attempt.
        """
        if not account_key or not client_key:
            raise ValueError("account_key and client_key must be non-empty")

        now = self._now()
        now_iso = _format_timestamp(now)

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    "DELETE FROM auth_login_limits WHERE expires_at <= ?",
                    (now_iso,),
                )

                account_row = conn.execute(
                    """
                    SELECT window_started_at
                    FROM auth_login_limits
                    WHERE scope = 'account' AND key_hash = ?
                    """,
                    (account_key,),
                ).fetchone()
                if (
                    account_row is not None
                    and _parse_utc_timestamp(str(account_row["window_started_at"]))
                    == reservation.account_window_started_at
                ):
                    conn.execute(
                        """
                        DELETE FROM auth_login_limits
                        WHERE scope = 'account' AND key_hash = ?
                        """,
                        (account_key,),
                    )

                client_row = conn.execute(
                    """
                    SELECT attempt_count, expires_at, window_started_at
                    FROM auth_login_limits
                    WHERE scope = 'client' AND key_hash = ?
                    """,
                    (client_key,),
                ).fetchone()
                if (
                    client_row is not None
                    and _parse_utc_timestamp(str(client_row["window_started_at"]))
                    == reservation.client_window_started_at
                ):
                    expires_at = _parse_utc_timestamp(client_row["expires_at"])
                    if expires_at is None or expires_at <= now:
                        conn.execute(
                            """
                            DELETE FROM auth_login_limits
                            WHERE scope = 'client' AND key_hash = ?
                            """,
                            (client_key,),
                        )
                    elif int(client_row["attempt_count"]) <= 1:
                        conn.execute(
                            """
                            DELETE FROM auth_login_limits
                            WHERE scope = 'client' AND key_hash = ?
                            """,
                            (client_key,),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE auth_login_limits
                            SET attempt_count = attempt_count - 1
                            WHERE scope = 'client' AND key_hash = ?
                            """,
                            (client_key,),
                        )
        except (sqlite3.Error, DatabaseError) as exc:
            raise AuthAbusePersistenceError(
                "Login rate-limit persistence failed"
            ) from exc


class SQLiteAuditThrottle:
    """Bound rejected-session audit volume while preserving first-event visibility.

    Known session rejections are keyed by the existing session hash and reason.
    Unknown cookie rejections are keyed by the server-observed client host and
    reason, never by the raw cookie value.
    """

    def __init__(
        self,
        database: SQLiteDatabase,
        *,
        window_seconds: float = AUDIT_THROTTLE_WINDOW_SECONDS,
        summary_interval_seconds: float = AUDIT_SUMMARY_INTERVAL_SECONDS,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        if summary_interval_seconds <= 0:
            raise ValueError("summary_interval_seconds must be positive")
        self._db = database
        self._window_seconds = float(window_seconds)
        self._summary_interval_seconds = float(summary_interval_seconds)
        self._clock = clock or (lambda: datetime.now(timezone.utc))

    def _now(self) -> datetime:
        value = self._clock()
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @staticmethod
    def _build_event(
        *,
        session_hash: str | None,
        event_type: str,
        details: dict[str, object],
        suppressed_count: int | None = None,
    ) -> AuditEvent:
        event_details = dict(details)
        if suppressed_count is not None:
            event_details["suppressed_count"] = suppressed_count
            event_details["throttled"] = True
        session_id = (
            f"browser-{session_hash[:12]}" if session_hash else "browser-auth"
        )
        return AuditEvent(
            session_id=session_id,
            request_id=f"auth-{uuid4().hex[:12]}",
            event_type=event_type,
            tool_name="browser_auth",
            decision=DecisionType.BLOCK,
            reason_code=PolicyReasonCode.DEFAULT_DENY,
            execution_status=ExecutionStatus.BLOCKED,
            details=event_details,
        )

    def record_rejection(
        self,
        *,
        audit_logger,
        session_hash: str | None,
        reason: str,
        client_host: str | None,
        details: dict[str, object],
    ) -> None:
        """Record one rejection, emitting a bounded first/summary audit event.

        The throttle-state update and audit insertion share one transaction. If
        either fails, the transaction rolls back and the caller still denies the
        request with 401.
        """
        if not reason:
            raise ValueError("reason must be non-empty")

        if session_hash:
            scope = "session"
            key_hash = session_hash
        else:
            scope = "client"
            key_hash = audit_client_key(client_host)

        now = self._now()
        now_iso = _format_timestamp(now)
        expires_iso = _format_timestamp(
            now + timedelta(seconds=self._window_seconds)
        )

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    "DELETE FROM auth_audit_throttle WHERE expires_at <= ?",
                    (now_iso,),
                )
                row = conn.execute(
                    """
                    SELECT window_started_at, last_emitted_at, suppressed_count,
                           expires_at
                    FROM auth_audit_throttle
                    WHERE scope = ? AND key_hash = ? AND reason = ?
                    """,
                    (scope, key_hash, reason),
                ).fetchone()
                expires_at = (
                    _parse_utc_timestamp(row["expires_at"]) if row is not None else None
                )
                expired = row is None or expires_at is None or expires_at <= now

                if expired:
                    conn.execute(
                        """
                        INSERT INTO auth_audit_throttle (
                            scope, key_hash, reason, window_started_at,
                            last_emitted_at, suppressed_count, expires_at
                        ) VALUES (?, ?, ?, ?, ?, 0, ?)
                        ON CONFLICT(scope, key_hash, reason) DO UPDATE SET
                            window_started_at = excluded.window_started_at,
                            last_emitted_at = excluded.last_emitted_at,
                            suppressed_count = 0,
                            expires_at = excluded.expires_at
                        """,
                        (scope, key_hash, reason, now_iso, now_iso, expires_iso),
                    )
                    audit_logger.log_event_in_tx(
                        conn,
                        self._build_event(
                            session_hash=session_hash,
                            event_type="browser_session_rejected",
                            details=details,
                        ),
                    )
                else:
                    suppressed_count = int(row["suppressed_count"]) + 1
                    last_emitted = _parse_utc_timestamp(row["last_emitted_at"])
                    emit_summary = (
                        last_emitted is None
                        or (now - last_emitted).total_seconds()
                        >= self._summary_interval_seconds
                    )
                    if emit_summary:
                        conn.execute(
                            """
                            UPDATE auth_audit_throttle
                            SET last_emitted_at = ?, suppressed_count = 0
                            WHERE scope = ? AND key_hash = ? AND reason = ?
                            """,
                            (now_iso, scope, key_hash, reason),
                        )
                        audit_logger.log_event_in_tx(
                            conn,
                            self._build_event(
                                session_hash=session_hash,
                                event_type=AUDIT_SUMMARY_EVENT_TYPE,
                                details=details,
                                suppressed_count=suppressed_count,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE auth_audit_throttle
                            SET suppressed_count = ?
                            WHERE scope = ? AND key_hash = ? AND reason = ?
                            """,
                            (suppressed_count, scope, key_hash, reason),
                        )
        except Exception as exc:
            raise AuthAbusePersistenceError(
                "Rejected-session audit throttling failed"
            ) from exc
