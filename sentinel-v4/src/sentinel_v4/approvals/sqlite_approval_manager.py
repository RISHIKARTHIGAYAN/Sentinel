"""Persistent SQLite-backed ApprovalManager for Sentinel V4."""

from __future__ import annotations

import copy
import json
import secrets
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from pydantic import ValidationError

from sentinel_v4.approvals.approval_manager import (
    ApprovalAuditError,
    ApprovalError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    InvalidApprovalTransitionError,
)
from sentinel_v4.contracts import AuditLogger
from sentinel_v4.models import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    PolicyDecision,
    ToolCallRequest,
    canonicalize_arguments,
    compute_request_hash,
)
from sentinel_v4.persistence.audit_logger import SQLiteAuditLogger
from sentinel_v4.persistence.database import DatabaseError, SQLiteDatabase


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _to_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


class ApprovalPersistenceError(ApprovalError):
    """Sanitized error raised when approval persistence or stored JSON is invalid."""


class SQLiteApprovalManager:
    """SQLite-backed ApprovalManager with atomic single-use consumption."""

    def __init__(
        self,
        database: SQLiteDatabase,
        *,
        ttl_seconds: int = 300,
        clock: Callable[[], datetime] = _utc_now,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        if not isinstance(database, SQLiteDatabase):
            raise TypeError("database must be a SQLiteDatabase")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if audit_logger is not None and not isinstance(audit_logger, AuditLogger):
            raise TypeError("audit_logger must implement AuditLogger")

        self._db = database
        self._db.initialize()
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._audit_logger = audit_logger

    def _emit_audit_in_tx(
        self,
        conn: sqlite3.Connection,
        event_type: str,
        record: ApprovalRequest,
        *,
        details: dict | None = None,
    ) -> None:
        if self._audit_logger is None:
            return
        event = AuditEvent(
            session_id=record.session_id,
            request_id=record.request_id,
            event_type=event_type,
            tool_name=record.tool_name,
            details={
                "approval_id": record.approval_id,
                "status": record.status.value,
                **(details or {}),
            },
        )
        try:
            if isinstance(self._audit_logger, SQLiteAuditLogger):
                self._audit_logger.log_event_in_tx(conn, event)
            else:
                self._audit_logger.log_event(event)
        except Exception as exc:
            raise ApprovalAuditError("Mandatory approval audit logging failed") from exc

    def _row_to_approval(self, row: sqlite3.Row) -> ApprovalRequest:
        try:
            parsed_args = json.loads(str(row["arguments_json"]))
            if not isinstance(parsed_args, dict):
                raise ValueError("Stored arguments must be a JSON object")
            return ApprovalRequest(
                approval_id=str(row["approval_id"]),
                request_id=str(row["request_id"]),
                session_id=str(row["session_id"]),
                tool_name=str(row["tool_name"]),
                arguments=parsed_args,
                request_hash=str(row["request_hash"]),
                status=ApprovalStatus(str(row["status"])),
                reason=str(row["reason"]),
                created_at=datetime.fromisoformat(str(row["created_at"])),
                expires_at=datetime.fromisoformat(str(row["expires_at"])),
                decided_by=str(row["decided_by"]) if row["decided_by"] is not None else None,
                decided_at=(
                    datetime.fromisoformat(str(row["decided_at"]))
                    if row["decided_at"] is not None
                    else None
                ),
                consumed_at=(
                    datetime.fromisoformat(str(row["consumed_at"]))
                    if row["consumed_at"] is not None
                    else None
                ),
            )
        except (json.JSONDecodeError, ValidationError, TypeError, ValueError) as exc:
            raise ApprovalPersistenceError("Stored approval record is invalid or corrupted") from exc

    def _expire_if_needed_in_tx(
        self,
        conn: sqlite3.Connection,
        record: ApprovalRequest,
        now: datetime,
    ) -> ApprovalRequest:
        if record.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED) and now >= record.expires_at:
            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?
                WHERE approval_id = ? AND status IN (?, ?)
                """,
                (
                    ApprovalStatus.EXPIRED.value,
                    record.approval_id,
                    ApprovalStatus.PENDING.value,
                    ApprovalStatus.APPROVED.value,
                ),
            )
            expired = record.model_copy(update={"status": ApprovalStatus.EXPIRED})
            if cur.rowcount == 1:
                self._emit_audit_in_tx(conn, "approval_expired", expired)
            return expired
        return record

    def create_request(
        self,
        request: ToolCallRequest,
        decision: PolicyDecision,
    ) -> ApprovalRequest:
        """Persist a pending approval bound to session, tool, and canonical arguments."""
        now = self._clock()
        expires_at = now + timedelta(seconds=self._ttl_seconds)
        approval_id = secrets.token_urlsafe(32)
        approval_nonce = secrets.token_hex(8)
        copied_args = copy.deepcopy(request.proposal.arguments)
        canonical_args = canonicalize_arguments(copied_args)
        req_hash = compute_request_hash(
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=copied_args,
        )
        record = ApprovalRequest(
            approval_id=approval_id,
            request_id=request.request_id,
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=copied_args,
            request_hash=req_hash,
            status=ApprovalStatus.PENDING,
            reason=decision.reason,
            created_at=now,
            expires_at=expires_at,
        )

        try:
            with self._db.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO approvals (
                        approval_id, approval_nonce, request_id, session_id,
                        tool_name, arguments_json, request_hash, status,
                        reason, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.approval_id,
                        approval_nonce,
                        record.request_id,
                        record.session_id,
                        record.tool_name,
                        canonical_args,
                        record.request_hash,
                        record.status.value,
                        record.reason,
                        _to_iso(record.created_at),
                        _to_iso(record.expires_at),
                    ),
                )
                self._emit_audit_in_tx(
                    conn,
                    "approval_requested",
                    record,
                    details={"approval_nonce": approval_nonce},
                )
        except ApprovalError:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to persist approval request") from exc

        return record.model_copy(deep=True)

    def get_request(self, approval_id: str) -> ApprovalRequest | None:
        """Retrieve an approval record, updating expiry state if elapsed."""
        now = self._clock()
        try:
            with self._db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    return None
                record = self._row_to_approval(row)
                record = self._expire_if_needed_in_tx(conn, record, now)
                return record.model_copy(deep=True)
        except ApprovalError:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to retrieve approval request") from exc

    def list_requests(
        self,
        *,
        status: ApprovalStatus | None = None,
        allowed_session_ids: list[str] | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ApprovalRequest], int]:
        """List persisted approval requests with optional status filter and pagination."""
        if allowed_session_ids is not None and len(allowed_session_ids) == 0:
            return [], 0

        now = self._clock()
        safe_limit = max(1, min(int(limit), 100))
        safe_offset = max(0, int(offset))
        clauses: list[str] = []
        params_list: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params_list.append(status.value)
        if allowed_session_ids is not None:
            placeholders = ", ".join("?" for _ in allowed_session_ids)
            clauses.append(f"session_id IN ({placeholders})")
            params_list.extend(allowed_session_ids)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        params = tuple(params_list)

        try:
            with self._db.transaction() as conn:
                # Lazily expire any elapsed PENDING/APPROVED rows before listing.
                active_rows = conn.execute(
                    "SELECT * FROM approvals WHERE status IN (?, ?)",
                    (ApprovalStatus.PENDING.value, ApprovalStatus.APPROVED.value),
                ).fetchall()
                for row in active_rows:
                    rec = self._row_to_approval(row)
                    self._expire_if_needed_in_tx(conn, rec, now)

                count_row = conn.execute(
                    f"SELECT COUNT(*) AS cnt FROM approvals {where_sql}",
                    params,
                ).fetchone()
                total = int(count_row["cnt"]) if count_row is not None else 0

                rows = conn.execute(
                    f"""
                    SELECT * FROM approvals
                    {where_sql}
                    ORDER BY created_at DESC
                    LIMIT ? OFFSET ?
                    """,
                    (*params, safe_limit, safe_offset),
                ).fetchall()
                items = [self._row_to_approval(r).model_copy(deep=True) for r in rows]
                return items, total
        except ApprovalError:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to list approval requests") from exc

    def approve(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Trusted human-only transition: PENDING -> APPROVED."""
        if not isinstance(decided_by, str) or not decided_by.strip():
            raise ValueError("decided_by must be a non-empty string")
        actor = decided_by.strip()
        now = self._clock()

        expired_detected = False
        try:
            with self._db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalNotFoundError(f"Unknown approval_id: {approval_id}")
                record = self._row_to_approval(row)
                record = self._expire_if_needed_in_tx(conn, record, now)
                if record.status == ApprovalStatus.EXPIRED:
                    expired_detected = True
                elif record.status != ApprovalStatus.PENDING:
                    raise InvalidApprovalTransitionError(
                        f"Cannot approve request in state {record.status.value}"
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE approvals
                        SET status = ?, decided_by = ?, decided_at = ?
                        WHERE approval_id = ? AND status = ?
                        """,
                        (
                            ApprovalStatus.APPROVED.value,
                            actor,
                            _to_iso(now),
                            approval_id,
                            ApprovalStatus.PENDING.value,
                        ),
                    )
                    if cur.rowcount != 1:
                        raise InvalidApprovalTransitionError("Approval state changed concurrently")

                    approved = record.model_copy(
                        update={
                            "status": ApprovalStatus.APPROVED,
                            "decided_by": actor,
                            "decided_at": now,
                        }
                    )
                    self._emit_audit_in_tx(
                        conn,
                        "approval_granted",
                        approved,
                        details={"decided_by": actor},
                    )
                    return approved.model_copy(deep=True)
        except ApprovalError:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to approve request") from exc

        if expired_detected:
            raise ApprovalExpiredError("Approval request has expired")

    def reject(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Trusted human-only transition: PENDING -> REJECTED."""
        if not isinstance(decided_by, str) or not decided_by.strip():
            raise ValueError("decided_by must be a non-empty string")
        actor = decided_by.strip()
        now = self._clock()

        expired_detected = False
        try:
            with self._db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalNotFoundError(f"Unknown approval_id: {approval_id}")
                record = self._row_to_approval(row)
                record = self._expire_if_needed_in_tx(conn, record, now)
                if record.status == ApprovalStatus.EXPIRED:
                    expired_detected = True
                elif record.status != ApprovalStatus.PENDING:
                    raise InvalidApprovalTransitionError(
                        f"Cannot reject request in state {record.status.value}"
                    )
                else:
                    cur = conn.execute(
                        """
                        UPDATE approvals
                        SET status = ?, decided_by = ?, decided_at = ?
                        WHERE approval_id = ? AND status = ?
                        """,
                        (
                            ApprovalStatus.REJECTED.value,
                            actor,
                            _to_iso(now),
                            approval_id,
                            ApprovalStatus.PENDING.value,
                        ),
                    )
                    if cur.rowcount != 1:
                        raise InvalidApprovalTransitionError("Approval state changed concurrently")

                    rejected = record.model_copy(
                        update={
                            "status": ApprovalStatus.REJECTED,
                            "decided_by": actor,
                            "decided_at": now,
                        }
                    )
                    self._emit_audit_in_tx(
                        conn,
                        "approval_rejected",
                        rejected,
                        details={"decided_by": actor},
                    )
                    return rejected.model_copy(deep=True)
        except ApprovalError:
            raise
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to reject request") from exc

        if expired_detected:
            raise ApprovalExpiredError("Approval request has expired")

    def deny(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Alias for reject() to satisfy contracts.ApprovalManager."""
        return self.reject(approval_id, decided_by)

    def consume_if_valid(
        self,
        approval_id: str,
        request: ToolCallRequest,
    ) -> bool:
        """Atomically verify hash/session/tool/TTL in SQLite and consume single-use approval."""
        if not isinstance(approval_id, str) or not approval_id.strip():
            return False
        now = self._clock()
        expected_hash = compute_request_hash(
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=request.proposal.arguments,
        )

        try:
            with self._db.transaction() as conn:
                row = conn.execute(
                    "SELECT * FROM approvals WHERE approval_id = ?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    return False

                record = self._row_to_approval(row)
                record = self._expire_if_needed_in_tx(conn, record, now)
                if record.status != ApprovalStatus.APPROVED:
                    return False

                if not secrets.compare_digest(record.session_id, request.session.session_id):
                    return False
                if record.tool_name != request.proposal.tool_name:
                    return False
                if not secrets.compare_digest(record.request_hash, expected_hash):
                    return False

                cur = conn.execute(
                    """
                    UPDATE approvals
                    SET status = ?, consumed_at = ?
                    WHERE approval_id = ?
                      AND status = ?
                      AND request_hash = ?
                      AND session_id = ?
                      AND tool_name = ?
                    """,
                    (
                        ApprovalStatus.CONSUMED.value,
                        _to_iso(now),
                        approval_id,
                        ApprovalStatus.APPROVED.value,
                        expected_hash,
                        request.session.session_id,
                        request.proposal.tool_name,
                    ),
                )
                if cur.rowcount != 1:
                    return False

                consumed = record.model_copy(
                    update={
                        "status": ApprovalStatus.CONSUMED,
                        "consumed_at": now,
                    }
                )
                self._emit_audit_in_tx(conn, "approval_consumed", consumed)
                return True
        except ApprovalAuditError:
            raise
        except ApprovalPersistenceError:
            return False
        except (sqlite3.Error, DatabaseError) as exc:
            raise ApprovalPersistenceError("Failed to consume approval") from exc
