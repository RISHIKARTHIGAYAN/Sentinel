"""Thread-safe, single-use, hash-bound ApprovalManager for Sentinel V4."""

from __future__ import annotations

import copy
import secrets
import threading
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from sentinel_v4.contracts import AuditLogger
from sentinel_v4.models import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    PolicyDecision,
    ToolCallRequest,
    compute_request_hash,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class ApprovalError(ValueError):
    """Base error for approval lifecycle failures."""


class ApprovalNotFoundError(ApprovalError):
    """Raised when an approval_id does not exist."""


class ApprovalExpiredError(ApprovalError):
    """Raised when an approval has expired."""


class InvalidApprovalTransitionError(ApprovalError):
    """Raised on an invalid approval state transition."""


class ApprovalAuditError(RuntimeError):
    """Raised when mandatory approval audit logging fails."""


class InMemoryApprovalManager:
    """Thread-safe in-memory ApprovalManager with cryptographic request binding."""

    def __init__(
        self,
        *,
        ttl_seconds: int = 300,
        clock: Callable[[], datetime] = _utc_now,
        audit_logger: AuditLogger | None = None,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if audit_logger is not None and not isinstance(audit_logger, AuditLogger):
            raise TypeError("audit_logger must implement AuditLogger")
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._audit_logger = audit_logger
        self._lock = threading.Lock()
        self._records: dict[str, ApprovalRequest] = {}
        self._request_ids: dict[str, str] = {}

    def _emit_audit(
        self,
        event_type: str,
        record: ApprovalRequest,
        *,
        details: dict | None = None,
    ) -> None:
        if self._audit_logger is None:
            return
        try:
            self._audit_logger.log_event(
                AuditEvent(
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
            )
        except Exception as exc:
            raise ApprovalAuditError("Mandatory approval audit logging failed") from exc

    def _expire_if_needed(self, record: ApprovalRequest, now: datetime) -> ApprovalRequest:
        if record.status in (ApprovalStatus.PENDING, ApprovalStatus.APPROVED) and now >= record.expires_at:
            expired = record.model_copy(update={"status": ApprovalStatus.EXPIRED})
            self._emit_audit("approval_expired", expired)
            self._records[record.approval_id] = expired
            return expired
        return record

    def create_request(
        self,
        request: ToolCallRequest,
        decision: PolicyDecision,
    ) -> ApprovalRequest:
        """Create a pending approval bound to session, tool, and canonical arguments."""
        now = self._clock()
        approval_id = secrets.token_urlsafe(32)
        secure_req_id = f"{request.request_id}:{secrets.token_hex(8)}"
        req_hash = compute_request_hash(
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=request.proposal.arguments,
        )
        record = ApprovalRequest(
            approval_id=approval_id,
            request_id=request.request_id,
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=copy.deepcopy(request.proposal.arguments),
            request_hash=req_hash,
            status=ApprovalStatus.PENDING,
            reason=decision.reason,
            created_at=now,
            expires_at=now + timedelta(seconds=self._ttl_seconds),
        )
        with self._lock:
            self._emit_audit(
                "approval_requested",
                record,
                details={"approval_nonce": secure_req_id},
            )
            self._records[approval_id] = record
            self._request_ids[approval_id] = secure_req_id
            return record.model_copy(deep=True)

    def get_request(self, approval_id: str) -> ApprovalRequest | None:
        """Return a defensive copy of the approval record, updating expiry if needed."""
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return None
            record = self._expire_if_needed(record, now)
            return record.model_copy(deep=True)

    def approve(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Trusted human-only transition: PENDING -> APPROVED."""
        if not isinstance(decided_by, str) or not decided_by.strip():
            raise ValueError("decided_by must be a non-empty string")
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalNotFoundError(f"Unknown approval_id: {approval_id}")
            record = self._expire_if_needed(record, now)
            if record.status == ApprovalStatus.EXPIRED:
                raise ApprovalExpiredError("Approval request has expired")
            if record.status != ApprovalStatus.PENDING:
                raise InvalidApprovalTransitionError(
                    f"Cannot approve request in state {record.status.value}"
                )
            approved = record.model_copy(
                update={
                    "status": ApprovalStatus.APPROVED,
                    "decided_by": decided_by.strip(),
                    "decided_at": now,
                }
            )
            self._emit_audit(
                "approval_granted",
                approved,
                details={"decided_by": approved.decided_by},
            )
            self._records[approval_id] = approved
            return approved.model_copy(deep=True)

    def reject(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Trusted human-only transition: PENDING -> REJECTED."""
        if not isinstance(decided_by, str) or not decided_by.strip():
            raise ValueError("decided_by must be a non-empty string")
        now = self._clock()
        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                raise ApprovalNotFoundError(f"Unknown approval_id: {approval_id}")
            record = self._expire_if_needed(record, now)
            if record.status == ApprovalStatus.EXPIRED:
                raise ApprovalExpiredError("Approval request has expired")
            if record.status != ApprovalStatus.PENDING:
                raise InvalidApprovalTransitionError(
                    f"Cannot reject request in state {record.status.value}"
                )
            rejected = record.model_copy(
                update={
                    "status": ApprovalStatus.REJECTED,
                    "decided_by": decided_by.strip(),
                    "decided_at": now,
                }
            )
            self._emit_audit(
                "approval_rejected",
                rejected,
                details={"decided_by": rejected.decided_by},
            )
            self._records[approval_id] = rejected
            return rejected.model_copy(deep=True)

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
        """Atomically verify hash/session/tool/TTL and consume single-use approval."""
        if not isinstance(approval_id, str) or not approval_id.strip():
            return False
        now = self._clock()
        expected_hash = compute_request_hash(
            session_id=request.session.session_id,
            tool_name=request.proposal.tool_name,
            arguments=request.proposal.arguments,
        )

        with self._lock:
            record = self._records.get(approval_id)
            if record is None:
                return False

            record = self._expire_if_needed(record, now)
            if record.status != ApprovalStatus.APPROVED:
                return False

            if not secrets.compare_digest(record.session_id, request.session.session_id):
                return False
            if record.tool_name != request.proposal.tool_name:
                return False
            if not secrets.compare_digest(record.request_hash, expected_hash):
                return False

            consumed = record.model_copy(
                update={
                    "status": ApprovalStatus.CONSUMED,
                    "consumed_at": now,
                }
            )
            self._emit_audit("approval_consumed", consumed)
            self._records[approval_id] = consumed
            return True
