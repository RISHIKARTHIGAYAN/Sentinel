"""SQLite-backed tamper-evident AuditLogger for Sentinel V4.

Note: A local SQLite hash chain provides tamper evidence (detecting edits,
interior deletions, insertions, or reordering of rows), not cryptographic
immutability against an administrator with direct filesystem/database rewrite
access. Deletion of trailing (final) record(s) cannot be detected without an
independently stored chain-head checkpoint.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
)
from sentinel_v4.persistence.database import (
    DatabaseError,
    MigrationError,
    SQLiteDatabase,
    _assert_no_reparse_chain,
)

GENESIS_HASH = "0" * 64

_SENSITIVE_DETAIL_KEYS = frozenset({
    "token",
    "bearer",
    "secret",
    "password",
    "api_key",
    "authorization",
    "credential",
    "private_key",
    "content",
})

_BEARER_VALUE_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_CREDENTIAL_VALUE_RE = re.compile(
    r"(?:\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,}|AIza[A-Za-z0-9_-]{16,})\b"
    r"|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)"
)

_MAX_STRING_LEN = 512
_MAX_DETAILS_BYTES = 8192
_MAX_DICT_KEYS = 50
_MAX_LIST_ITEMS = 50
_MAX_NESTING_DEPTH = 6


class AuditPersistenceError(RuntimeError):
    """Sanitized error raised when mandatory SQLite audit persistence fails."""


class AuditCheckpointSyncError(AuditPersistenceError):
    """Raised when SQLite COMMIT succeeded but external checkpoint sync failed."""


AUDIT_HMAC_KEY_ENV_VAR = "SENTINEL_AUDIT_HMAC_KEY"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class AuditCheckpoint(BaseModel):
    """Validated external audit-head checkpoint."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int
    entry_hash: str
    updated_at: str
    hmac: str | None = None
    initialized_from_existing_chain: bool = False


class AuditChainVerification(BaseModel):
    """Structured result from SQLiteAuditLogger.verify_chain_detailed()."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_count: int
    broken_seq: int | None = None
    reason: str | None = None
    checkpoint_status: str = "not_applicable"
    checkpoint_seq: int | None = None
    chain_head_seq: int | None = None


def _sanitize_value(key: str | None, value: Any, *, depth: int = 0) -> Any:
    if key is not None:
        lowered = key.lower()
        if any(s in lowered for s in _SENSITIVE_DETAIL_KEYS):
            return "[REDACTED]"

    if depth > _MAX_NESTING_DEPTH:
        return "[MAX_DEPTH_EXCEEDED]"

    if isinstance(value, str):
        if _BEARER_VALUE_RE.search(value) or _CREDENTIAL_VALUE_RE.search(value):
            return "[REDACTED_CREDENTIAL]"
        if len(value) > _MAX_STRING_LEN:
            return value[:_MAX_STRING_LEN] + "...[TRUNCATED]"
        return value
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= _MAX_DICT_KEYS:
                result["_truncated_keys"] = True
                break
            key_str = str(k)[:64]
            result[key_str] = _sanitize_value(key_str, v, depth=depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        items = [
            _sanitize_value(None, item, depth=depth + 1)
            for item in value[:_MAX_LIST_ITEMS]
        ]
        if len(value) > _MAX_LIST_ITEMS:
            items.append("[TRUNCATED_LIST]")
        return items
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        # Reject NaN/Infinity deterministically before json.dumps(allow_nan=False).
        if value != value or value in (float("inf"), float("-inf")):
            return "[NON_FINITE_FLOAT]"
        return value
    return f"[{type(value).__name__}]"


def _serialize_sanitized_details(details: dict[str, Any]) -> str:
    sanitized = _sanitize_value(None, details) if isinstance(details, dict) else {}
    raw = json.dumps(
        sanitized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    if len(raw.encode("utf-8")) > _MAX_DETAILS_BYTES:
        return json.dumps(
            {"_truncated": True, "original_bytes": len(raw.encode("utf-8"))},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
    return raw


def _canonical_timestamp(ts: datetime) -> str:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc).isoformat()


def _compute_sqlite_entry_hash(
    *,
    seq: int,
    event_id: str,
    timestamp: str,
    session_id: str,
    request_id: str,
    event_type: str,
    tool_name: str,
    decision: str | None,
    reason_code: str | None,
    execution_status: str | None,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = json.dumps(
        {
            "seq": seq,
            "event_id": event_id,
            "timestamp": timestamp,
            "session_id": session_id,
            "request_id": request_id,
            "event_type": event_type,
            "tool_name": tool_name,
            "decision": decision,
            "reason_code": reason_code,
            "execution_status": execution_status,
            "details": json.loads(details_json),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(f"{prev_hash}|{payload}".encode("utf-8")).hexdigest()


class AuditCheckpointStore:
    """External atomic checkpoint store for detecting trailing audit deletions."""

    def __init__(self, db_path: Path, *, is_memory: bool = False) -> None:
        self._enabled = not is_memory
        self._path = Path(f"{db_path}.audit_checkpoint.json") if self._enabled else None

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def path(self) -> Path | None:
        return self._path

    @staticmethod
    def _get_hmac_key() -> bytes | None:
        raw = os.environ.get(AUDIT_HMAC_KEY_ENV_VAR, "").strip()
        if not raw:
            return None
        return raw.encode("utf-8")

    @staticmethod
    def _compute_hmac(key: bytes, seq: int, entry_hash: str) -> str:
        return hmac.new(key, f"{seq}|{entry_hash}".encode("utf-8"), hashlib.sha256).hexdigest()

    def exists(self) -> bool:
        if not self._enabled or self._path is None:
            return False
        try:
            _assert_no_reparse_chain(self._path)
        except MigrationError as exc:
            raise AuditPersistenceError("Unsafe audit checkpoint path") from exc
        return self._path.exists()

    def read(self) -> AuditCheckpoint | None:
        if not self._enabled or self._path is None:
            return None
        try:
            _assert_no_reparse_chain(self._path)
        except MigrationError as exc:
            raise AuditPersistenceError("Unsafe audit checkpoint path") from exc
        if not self._path.exists():
            return None
        try:
            raw_text = self._path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
            ckpt = AuditCheckpoint.model_validate(data)
        except Exception as exc:
            raise AuditPersistenceError("Invalid or malformed audit checkpoint") from exc

        if ckpt.seq < 1 or not _HEX64_RE.match(ckpt.entry_hash):
            raise AuditPersistenceError("Invalid audit checkpoint values")

        key = self._get_hmac_key()
        if key is not None:
            if ckpt.hmac is None or not _HEX64_RE.match(ckpt.hmac):
                raise AuditPersistenceError("Audit checkpoint missing required HMAC")
            expected = self._compute_hmac(key, ckpt.seq, ckpt.entry_hash)
            if not hmac.compare_digest(ckpt.hmac, expected):
                raise AuditPersistenceError("Audit checkpoint HMAC verification failed")
        elif ckpt.hmac is not None:
            raise AuditPersistenceError("Unexpected HMAC in audit checkpoint without configured key")

        return ckpt

    def write(
        self,
        *,
        seq: int,
        entry_hash: str,
        initialized_from_existing_chain: bool = False,
    ) -> AuditCheckpoint | None:
        if not self._enabled or self._path is None:
            return None
        if seq < 1 or not _HEX64_RE.match(entry_hash):
            raise ValueError("Invalid checkpoint seq or entry_hash")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            _assert_no_reparse_chain(self._path)
        except (OSError, MigrationError) as exc:
            raise AuditCheckpointSyncError("Unsafe or unwritable audit checkpoint path") from exc

        key = self._get_hmac_key()
        mac = self._compute_hmac(key, seq, entry_hash) if key is not None else None
        ckpt = AuditCheckpoint(
            seq=seq,
            entry_hash=entry_hash,
            updated_at=datetime.now(timezone.utc).isoformat(),
            hmac=mac,
            initialized_from_existing_chain=initialized_from_existing_chain,
        )
        payload = json.dumps(ckpt.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        tmp_path = self._path.parent / f"{self._path.name}.{uuid4().hex}.tmp"
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(tmp_path), flags, 0o600)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise
            os.replace(str(tmp_path), str(self._path))
        except Exception as exc:
            raise AuditCheckpointSyncError("Failed to synchronize external audit checkpoint") from exc
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return ckpt


class SQLiteAuditLogger:
    """SQLite-backed AuditLogger with atomic sequence assignment and SHA-256 hash chaining."""

    def __init__(self, database: SQLiteDatabase) -> None:
        if not isinstance(database, SQLiteDatabase):
            raise TypeError("database must be a SQLiteDatabase")
        self._db = database
        self._db.initialize()
        self._checkpoint = AuditCheckpointStore(
            database.db_path,
            is_memory=str(database.db_path) == ":memory:",
        )
        self._initialize_legacy_checkpoint()

    def _initialize_legacy_checkpoint(self) -> None:
        if not self._checkpoint.enabled or self._checkpoint.exists():
            return
        res = self._verify_sqlite_chain_only()
        if not res.valid:
            raise AuditPersistenceError(
                "Refusing to initialize checkpoint for corrupted audit chain"
            )
        if res.checked_count > 0:
            with self._db.read_connection() as conn:
                last = conn.execute(
                    "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
                ).fetchone()
            if last is not None:
                self._checkpoint.write(
                    seq=int(last["seq"]),
                    entry_hash=str(last["entry_hash"]),
                    initialized_from_existing_chain=True,
                )

    def log_event_in_tx(
        self,
        conn: sqlite3.Connection,
        event: AuditEvent,
    ) -> AuditEvent:
        """Persist an audit event inside an existing BEGIN IMMEDIATE transaction."""
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")

        ts_iso = _canonical_timestamp(event.timestamp)
        details_json = _serialize_sanitized_details(event.details)
        decision_val = event.decision.value if event.decision else None
        reason_val = event.reason_code.value if event.reason_code else None
        exec_val = event.execution_status.value if event.execution_status else None

        try:
            last = conn.execute(
                "SELECT seq, entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = int(last["seq"]) + 1 if last is not None else 1
            prev_hash = str(last["entry_hash"]) if last is not None else GENESIS_HASH

            entry_hash = _compute_sqlite_entry_hash(
                seq=next_seq,
                event_id=event.event_id,
                timestamp=ts_iso,
                session_id=event.session_id,
                request_id=event.request_id,
                event_type=event.event_type,
                tool_name=event.tool_name,
                decision=decision_val,
                reason_code=reason_val,
                execution_status=exec_val,
                details_json=details_json,
                prev_hash=prev_hash,
            )

            conn.execute(
                """
                INSERT INTO audit_events (
                    seq, event_id, timestamp, session_id, request_id,
                    event_type, tool_name, decision, reason_code,
                    execution_status, details_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    event.event_id,
                    ts_iso,
                    event.session_id,
                    event.request_id,
                    event.event_type,
                    event.tool_name,
                    decision_val,
                    reason_val,
                    exec_val,
                    details_json,
                    prev_hash,
                    entry_hash,
                ),
            )
        except sqlite3.Error as exc:
            raise AuditPersistenceError("Audit persistence failed") from exc

        if self._checkpoint.enabled:
            self._db.add_post_commit_callback(
                lambda s=next_seq, h=entry_hash: self._checkpoint.write(seq=s, entry_hash=h)
            )

        return event.model_copy(
            update={
                "seq": next_seq,
                "details": json.loads(details_json),
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
        )

    def log_event(self, event: AuditEvent) -> AuditEvent:
        """Persist an audit event atomically and return it with sequence and hashes."""
        if not isinstance(event, AuditEvent):
            raise TypeError("event must be an AuditEvent")

        try:
            with self._db.transaction() as conn:
                return self.log_event_in_tx(conn, event)
        except (sqlite3.Error, DatabaseError) as exc:
            raise AuditPersistenceError("Audit persistence failed") from exc

    def _verify_sqlite_chain_only(
        self,
        conn: sqlite3.Connection | None = None,
    ) -> AuditChainVerification:
        """Verify sequence continuity, prev_hash linkage, and recomputed entry hashes."""
        query = """
            SELECT seq, event_id, timestamp, session_id, request_id,
                   event_type, tool_name, decision, reason_code,
                   execution_status, details_json, prev_hash, entry_hash
            FROM audit_events
            ORDER BY seq ASC
        """
        try:
            if conn is not None:
                rows = conn.execute(query).fetchall()
            else:
                with self._db.read_connection() as read_conn:
                    rows = read_conn.execute(query).fetchall()
        except (sqlite3.Error, DatabaseError) as exc:
            raise AuditPersistenceError("Failed to read audit chain for verification") from exc

        expected_prev = GENESIS_HASH
        checked = 0
        for expected_seq, row in enumerate(rows, start=1):
            seq = int(row["seq"])
            if seq != expected_seq:
                return AuditChainVerification(
                    valid=False,
                    checked_count=checked,
                    broken_seq=expected_seq,
                    reason=f"Sequence gap or mismatch: expected {expected_seq}, found {seq}",
                )
            if str(row["prev_hash"]) != expected_prev:
                return AuditChainVerification(
                    valid=False,
                    checked_count=checked,
                    broken_seq=seq,
                    reason=f"Previous hash mismatch at seq {seq}",
                )
            try:
                recomputed = _compute_sqlite_entry_hash(
                    seq=seq,
                    event_id=str(row["event_id"]),
                    timestamp=str(row["timestamp"]),
                    session_id=str(row["session_id"]),
                    request_id=str(row["request_id"]),
                    event_type=str(row["event_type"]),
                    tool_name=str(row["tool_name"]),
                    decision=row["decision"],
                    reason_code=row["reason_code"],
                    execution_status=row["execution_status"],
                    details_json=str(row["details_json"]),
                    prev_hash=expected_prev,
                )
            except (ValueError, TypeError):
                return AuditChainVerification(
                    valid=False,
                    checked_count=checked,
                    broken_seq=seq,
                    reason=f"Malformed payload at seq {seq}",
                )

            if str(row["entry_hash"]) != recomputed:
                return AuditChainVerification(
                    valid=False,
                    checked_count=checked,
                    broken_seq=seq,
                    reason=f"Entry hash mismatch at seq {seq}",
                )

            expected_prev = recomputed
            checked += 1

        return AuditChainVerification(
            valid=True,
            checked_count=checked,
            broken_seq=None,
            reason=None,
            chain_head_seq=checked,
        )

    def verify_chain_detailed(self) -> AuditChainVerification:
        """Verify SQLite hash chain and compare head against external checkpoint."""
        res = self._verify_sqlite_chain_only()
        if not res.valid:
            return res
        if not self._checkpoint.enabled:
            return res

        try:
            ckpt = self._checkpoint.read()
        except AuditPersistenceError as exc:
            return AuditChainVerification(
                valid=False,
                checked_count=res.checked_count,
                broken_seq=res.checked_count or 1,
                reason=str(exc),
                checkpoint_status="invalid",
                chain_head_seq=res.checked_count,
            )

        if ckpt is None:
            if res.checked_count == 0:
                return AuditChainVerification(
                    valid=True,
                    checked_count=0,
                    checkpoint_status="empty",
                    chain_head_seq=0,
                )
            return AuditChainVerification(
                valid=False,
                checked_count=res.checked_count,
                broken_seq=res.checked_count,
                reason="Missing external audit checkpoint for non-empty chain",
                checkpoint_status="missing",
                chain_head_seq=res.checked_count,
            )

        if res.checked_count < ckpt.seq:
            return AuditChainVerification(
                valid=False,
                checked_count=res.checked_count,
                broken_seq=res.checked_count + 1,
                reason="Trailing audit records deleted or database rolled back",
                checkpoint_status="ahead_of_db",
                checkpoint_seq=ckpt.seq,
                chain_head_seq=res.checked_count,
            )

        with self._db.read_connection() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_events WHERE seq = ?",
                (ckpt.seq,),
            ).fetchone()
        if row is None or str(row["entry_hash"]) != ckpt.entry_hash:
            return AuditChainVerification(
                valid=False,
                checked_count=res.checked_count,
                broken_seq=ckpt.seq,
                reason="Audit head hash mismatch against checkpoint",
                checkpoint_status="hash_mismatch",
                checkpoint_seq=ckpt.seq,
                chain_head_seq=res.checked_count,
            )

        status = "verified" if res.checked_count == ckpt.seq else "behind"
        return AuditChainVerification(
            valid=True,
            checked_count=res.checked_count,
            checkpoint_status=status,
            checkpoint_seq=ckpt.seq,
            chain_head_seq=res.checked_count,
        )

    def recover_checkpoint(self, *, actor: str = "system") -> AuditChainVerification:
        """Explicitly recover an external checkpoint behind a valid SQLite continuation."""
        if not self._checkpoint.enabled:
            return self.verify_chain_detailed()

        with self._db.transaction() as conn:
            res = self._verify_sqlite_chain_only(conn)
            if not res.valid:
                raise AuditPersistenceError(
                    res.reason or "Cannot recover checkpoint for invalid audit chain"
                )

            ckpt = self._checkpoint.read()
            if res.checked_count == 0:
                if ckpt is not None:
                    raise AuditPersistenceError(
                        "Trailing audit records deleted or database rolled back"
                    )
                return AuditChainVerification(
                    valid=True,
                    checked_count=0,
                    checkpoint_status="empty",
                    chain_head_seq=0,
                )

            head_row = conn.execute(
                "SELECT seq, entry_hash, event_type FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            assert head_row is not None
            head_seq = int(head_row["seq"])
            head_hash = str(head_row["entry_hash"])

            if ckpt is not None:
                if head_seq < ckpt.seq:
                    raise AuditPersistenceError(
                        "Trailing audit records deleted or database rolled back"
                    )
                prefix_row = conn.execute(
                    "SELECT entry_hash FROM audit_events WHERE seq = ?",
                    (ckpt.seq,),
                ).fetchone()
                if prefix_row is None or str(prefix_row["entry_hash"]) != ckpt.entry_hash:
                    raise AuditPersistenceError(
                        "Audit head hash mismatch against checkpoint"
                    )
                if head_seq == ckpt.seq:
                    return AuditChainVerification(
                        valid=True,
                        checked_count=head_seq,
                        checkpoint_status="verified",
                        checkpoint_seq=ckpt.seq,
                        chain_head_seq=head_seq,
                    )

            if str(head_row["event_type"]) == "AUDIT_CHECKPOINT_RECOVERED":
                self._db.add_post_commit_callback(
                    lambda s=head_seq, h=head_hash: self._checkpoint.write(seq=s, entry_hash=h)
                )
                return AuditChainVerification(
                    valid=True,
                    checked_count=head_seq,
                    checkpoint_status="verified",
                    checkpoint_seq=head_seq,
                    chain_head_seq=head_seq,
                )

            recovered_event = self.log_event_in_tx(
                conn,
                AuditEvent(
                    session_id="system",
                    request_id=f"recover-{uuid4().hex}",
                    event_type="AUDIT_CHECKPOINT_RECOVERED",
                    tool_name="audit_checkpoint",
                    details={
                        "actor": actor,
                        "previous_checkpoint_seq": ckpt.seq if ckpt else None,
                        "recovered_from_seq": head_seq,
                    },
                ),
            )
            new_seq = int(recovered_event.seq or (head_seq + 1))
            return AuditChainVerification(
                valid=True,
                checked_count=new_seq,
                checkpoint_status="verified",
                checkpoint_seq=new_seq,
                chain_head_seq=new_seq,
            )

    def verify_chain(self) -> tuple[bool, int, int | None]:
        """Satisfies contracts.AuditLogger.verify_chain()."""
        res = self.verify_chain_detailed()
        return res.valid, res.checked_count, res.broken_seq

    def list_events(self) -> list[AuditEvent]:
        with self._db.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT seq, event_id, timestamp, session_id, request_id,
                       event_type, tool_name, decision, reason_code,
                       execution_status, details_json, prev_hash, entry_hash
                FROM audit_events
                ORDER BY seq ASC
                """
            ).fetchall()
        events: list[AuditEvent] = []
        for row in rows:
            events.append(
                AuditEvent(
                    seq=int(row["seq"]),
                    event_id=str(row["event_id"]),
                    timestamp=datetime.fromisoformat(str(row["timestamp"])),
                    session_id=str(row["session_id"]),
                    request_id=str(row["request_id"]),
                    event_type=str(row["event_type"]),
                    tool_name=str(row["tool_name"]),
                    decision=DecisionType(row["decision"]) if row["decision"] else None,
                    reason_code=(
                        PolicyReasonCode(row["reason_code"]) if row["reason_code"] else None
                    ),
                    execution_status=(
                        ExecutionStatus(row["execution_status"])
                        if row["execution_status"]
                        else None
                    ),
                    details=json.loads(str(row["details_json"])),
                    prev_hash=str(row["prev_hash"]),
                    entry_hash=str(row["entry_hash"]),
                )
            )
        return events

    def query_events(
        self,
        *,
        session_id: str | None = None,
        allowed_session_ids: list[str] | None = None,
        event_type: str | None = None,
        decision: DecisionType | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditEvent], int]:
        """Parameterized, paginated audit query with sanitized details."""
        if allowed_session_ids is not None and len(allowed_session_ids) == 0:
            return [], 0

        clauses: list[str] = []
        params: list[Any] = []
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if allowed_session_ids is not None:
            placeholders = ", ".join("?" for _ in allowed_session_ids)
            clauses.append(f"session_id IN ({placeholders})")
            params.extend(allowed_session_ids)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if decision is not None:
            clauses.append("decision = ?")
            params.append(decision.value)
        if start_date is not None:
            clauses.append("timestamp >= ?")
            params.append(_canonical_timestamp(start_date))
        if end_date is not None:
            clauses.append("timestamp <= ?")
            params.append(_canonical_timestamp(end_date))

        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        safe_limit = max(1, min(int(limit), 100))
        safe_offset = max(0, int(offset))

        with self._db.read_connection() as conn:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_events {where_sql}",
                tuple(params),
            ).fetchone()
            total = int(count_row["cnt"]) if count_row is not None else 0

            rows = conn.execute(
                f"""
                SELECT seq, event_id, timestamp, session_id, request_id,
                       event_type, tool_name, decision, reason_code,
                       execution_status, details_json, prev_hash, entry_hash
                FROM audit_events
                {where_sql}
                ORDER BY seq DESC
                LIMIT ? OFFSET ?
                """,
                (*params, safe_limit, safe_offset),
            ).fetchall()

        events: list[AuditEvent] = []
        for row in rows:
            events.append(
                AuditEvent(
                    seq=int(row["seq"]),
                    event_id=str(row["event_id"]),
                    timestamp=datetime.fromisoformat(str(row["timestamp"])),
                    session_id=str(row["session_id"]),
                    request_id=str(row["request_id"]),
                    event_type=str(row["event_type"]),
                    tool_name=str(row["tool_name"]),
                    decision=DecisionType(row["decision"]) if row["decision"] else None,
                    reason_code=(
                        PolicyReasonCode(row["reason_code"]) if row["reason_code"] else None
                    ),
                    execution_status=(
                        ExecutionStatus(row["execution_status"])
                        if row["execution_status"]
                        else None
                    ),
                    details=json.loads(str(row["details_json"])),
                    prev_hash=str(row["prev_hash"]),
                    entry_hash=str(row["entry_hash"]),
                )
            )
        return events, total
