"""Phase 3.1 tests for SQLiteDatabase and SQLiteAuditLogger."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import AuditLogger
from sentinel_v4.execution import RestrictedFileReadExecutor
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SessionContext,
)
from sentinel_v4.persistence.audit_logger import (
    AUDIT_HMAC_KEY_ENV_VAR,
    AuditCheckpointSyncError,
)
from sentinel_v4.persistence import (
    SCHEMA_VERSION,
    AuditChainVerification,
    AuditPersistenceError,
    DatabaseCorruptionError,
    MigrationError,
    SQLiteAuditLogger,
    SQLiteDatabase,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


def _make_event(idx: int = 1, details: dict | None = None) -> AuditEvent:
    return AuditEvent(
        session_id=f"sess-{idx}",
        request_id=f"req-{idx}",
        event_type="policy_decision",
        tool_name="fs_read",
        decision=DecisionType.ALLOW,
        reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
        execution_status=ExecutionStatus.SUCCESS,
        details=details or {"path": f"file_{idx}.txt"},
    )


def test_sqlite_initialization_reopen_and_schema_version(tmp_path: Path):
    db_path = tmp_path / "audit.db"
    db1 = SQLiteDatabase(db_path)
    logger1 = SQLiteAuditLogger(db1)
    assert isinstance(logger1, AuditLogger)
    assert db1.get_schema_version() == SCHEMA_VERSION

    ev1 = logger1.log_event(_make_event(1))
    ev2 = logger1.log_event(_make_event(2))
    assert ev1.seq == 1
    assert ev2.seq == 2
    db1.close()

    # Reopen existing database and verify persistence + chain continuity.
    db2 = SQLiteDatabase(db_path)
    logger2 = SQLiteAuditLogger(db2)
    assert db2.get_schema_version() == SCHEMA_VERSION
    ev3 = logger2.log_event(_make_event(3))
    assert ev3.seq == 3
    assert ev3.prev_hash == ev2.entry_hash

    res = logger2.verify_chain_detailed()
    assert isinstance(res, AuditChainVerification)
    assert res.valid is True
    assert res.checked_count == 3
    assert res.broken_seq is None
    assert len(logger2.list_events()) == 3
    db2.close()


def test_corrupted_db_and_future_schema_fail_closed_without_overwrite(tmp_path: Path):
    # 1. Corrupted database is not silently recreated or overwritten.
    corrupt_path = tmp_path / "corrupt.db"
    corrupt_bytes = b"NOT_A_VALID_SQLITE_DATABASE_HEADER_12345"
    corrupt_path.write_bytes(corrupt_bytes)

    db_corrupt = SQLiteDatabase(corrupt_path)
    with pytest.raises(DatabaseCorruptionError):
        db_corrupt.initialize()
    assert corrupt_path.read_bytes() == corrupt_bytes

    # 2. Future schema version fails closed.
    future_path = tmp_path / "future.db"
    db_future = SQLiteDatabase(future_path)
    db_future.initialize()
    with db_future.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (SCHEMA_VERSION + 10, "2026-11-29T00:00:00+00:00"),
        )
    db_future.close()

    db_reopen = SQLiteDatabase(future_path)
    with pytest.raises(MigrationError):
        db_reopen.initialize()
    db_reopen.close()


def test_hash_chain_tamper_detection_all_vectors(tmp_path: Path):
    def _setup_three(name: str) -> tuple[SQLiteDatabase, SQLiteAuditLogger]:
        db = SQLiteDatabase(tmp_path / f"{name}.db")
        logger = SQLiteAuditLogger(db)
        logger.log_event(_make_event(1))
        logger.log_event(_make_event(2))
        logger.log_event(_make_event(3))
        assert logger.verify_chain() == (True, 3, None)
        return db, logger

    # 1. Modified event details payload
    db, logger = _setup_three("mod_payload")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET tool_name = 'shell_exec' WHERE seq = 2")
    assert logger.verify_chain() == (False, 1, 2)
    db.close()

    # 2. Deleted middle event
    db, logger = _setup_three("del_mid")
    with db.transaction() as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 2")
    assert logger.verify_chain() == (False, 1, 2)
    db.close()

    # 3. Reordered events (swap seq 1 and 2)
    db, logger = _setup_three("reorder")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET seq = 99 WHERE seq = 1")
        conn.execute("UPDATE audit_events SET seq = 1 WHERE seq = 2")
        conn.execute("UPDATE audit_events SET seq = 2 WHERE seq = 99")
    assert logger.verify_chain()[0] is False
    db.close()

    # 4. Invalid entry_hash
    db, logger = _setup_three("bad_entry_hash")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET entry_hash = ? WHERE seq = 3", ("a" * 64,))
    assert logger.verify_chain() == (False, 2, 3)
    db.close()

    # 5. Broken prev_hash
    db, logger = _setup_three("bad_prev_hash")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET prev_hash = ? WHERE seq = 2", ("b" * 64,))
    assert logger.verify_chain() == (False, 1, 2)
    db.close()

    # 6. Timestamp modification
    db, logger = _setup_three("bad_ts")
    with db.transaction() as conn:
        conn.execute(
            "UPDATE audit_events SET timestamp = '2020-01-01T00:00:00+00:00' WHERE seq = 1"
        )
    assert logger.verify_chain() == (False, 0, 1)
    db.close()

    # 7. Sequence number modification
    db, logger = _setup_three("bad_seq")
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET seq = 5 WHERE seq = 3")
    assert logger.verify_chain() == (False, 2, 3)
    db.close()


def test_sensitive_details_redacted_and_transaction_rollback(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "redact.db")
    logger = SQLiteAuditLogger(db)

    ev = logger.log_event(
        _make_event(
            1,
            details={
                "approval_token": "secret-bearer-123",
                "password": "hunter2",
                "nested": {"api_key": "sk-live-999", "safe": "ok"},
            },
        )
    )
    assert ev.details["approval_token"] == "[REDACTED]"
    assert ev.details["password"] == "[REDACTED]"
    assert ev.details["nested"]["api_key"] == "[REDACTED]"
    assert ev.details["nested"]["safe"] == "ok"

    # Transaction rollback on injected error leaves DB clean
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (99, "now"),
            )
            raise RuntimeError("injected rollback")
    assert db.get_schema_version() == SCHEMA_VERSION
    db.close()


def test_concurrent_audit_writes_produce_unique_contiguous_chain(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "concurrent.db")
    logger = SQLiteAuditLogger(db)

    workers = 16
    barrier = threading.Barrier(workers)
    errors: list[Exception] = []
    seqs: list[int] = []
    lock = threading.Lock()

    def _write(i: int) -> None:
        barrier.wait()
        try:
            recorded = logger.log_event(_make_event(i))
            with lock:
                seqs.append(recorded.seq)
        except Exception as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_write, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert sorted(seqs) == list(range(1, workers + 1))
    assert logger.verify_chain() == (True, workers, None)
    db.close()


def test_gateway_with_sqlite_audit_and_failure_handling(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "readme.txt").write_text("hello sqlite audit", encoding="utf-8")

    db_path = tmp_path / "gw_audit.db"
    db = SQLiteDatabase(db_path)
    logger = SQLiteAuditLogger(db)

    policy = load_default_policy()
    registry = create_default_registry()
    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_read": RestrictedFileReadExecutor()},
        audit_logger=logger,
    )
    session = SessionContext(
        session_id="sess-sqlite",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    # 1. Normal execution persists across reopen
    out1 = agent.read_file("readme.txt")
    assert out1.execution.status == ExecutionStatus.SUCCESS
    assert out1.audit_recorded is True
    assert logger.verify_chain() == (True, 2, None)

    # 2. Pre-execution audit failure (dropped table) prevents execution & does not leak DB path
    with db.transaction() as conn:
        conn.execute("DROP TABLE audit_events")

    out_fail = agent.read_file("readme.txt")
    assert out_fail.execution.status == ExecutionStatus.ERROR
    assert out_fail.execution.output is None
    assert out_fail.audit_recorded is False
    assert str(db_path) not in (out_fail.audit_error or "")
    db.close()


def test_audit_persistence_error_on_closed_or_locked_db_sanitized(tmp_path: Path, monkeypatch):
    db = SQLiteDatabase(tmp_path / "locked.db")
    logger = SQLiteAuditLogger(db)

    def _raise_locked():
        raise sqlite3.OperationalError("database is locked at C:\\secret\\locked.db")

    monkeypatch.setattr(db, "transaction", _raise_locked)
    with pytest.raises(AuditPersistenceError) as exc_info:
        logger.log_event(_make_event(1))
    assert "locked.db" not in str(exc_info.value)
    db.close()


def test_sqlite_synchronous_full_configured(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "sync_full.db")
    conn = db.connect()
    row = conn.execute("PRAGMA synchronous").fetchone()
    # SQLite synchronous=FULL corresponds to integer value 2
    assert row is not None and int(row[0]) == 2
    db.close()


def test_recursive_sanitization_limits_and_value_redaction(tmp_path: Path):
    class _CustomObj:
        pass

    db = SQLiteDatabase(tmp_path / "sanitization.db")
    logger = SQLiteAuditLogger(db)

    # 1. Excessive dictionary keys (>50)
    many_keys = {f"k{i}": i for i in range(80)}
    ev_keys = logger.log_event(_make_event(1, details=many_keys))
    assert ev_keys.details.get("_truncated_keys") is True
    assert len(ev_keys.details) <= 51

    # 2. Excessive nesting (>6 levels)
    deep: dict = {"leaf": "ok"}
    for _ in range(10):
        deep = {"nested": deep}
    ev_deep = logger.log_event(_make_event(2, details=deep))
    curr = ev_deep.details
    for _ in range(6):
        curr = curr["nested"]
    assert curr["nested"] == "[MAX_DEPTH_EXCEEDED]"

    # 3. Bearer/credential value under harmless key + case-varied sensitive keys + custom type
    ev_vals = logger.log_event(
        _make_event(
            3,
            details={
                "note": "Authorization: Bearer super_secret_token_12345",
                "other": "sk-proj-1234567890abcdef",
                "pem": "-----BEGIN RSA PRIVATE KEY-----",
                "BeArEr_Header": "abc",
                "My_Private_Key": "xyz",
                "CONTENT": "raw file data",
                "obj": _CustomObj(),
                "nan_val": float("nan"),
            },
        )
    )
    assert ev_vals.details["note"] == "[REDACTED_CREDENTIAL]"
    assert ev_vals.details["other"] == "[REDACTED_CREDENTIAL]"
    assert ev_vals.details["pem"] == "[REDACTED_CREDENTIAL]"
    assert ev_vals.details["BeArEr_Header"] == "[REDACTED]"
    assert ev_vals.details["My_Private_Key"] == "[REDACTED]"
    assert ev_vals.details["CONTENT"] == "[REDACTED]"
    assert ev_vals.details["obj"] == "[_CustomObj]"
    assert ev_vals.details["nan_val"] == "[NON_FINITE_FLOAT]"

    # 4. Oversized details (>8192 bytes)
    huge = {f"item_{i}": "A" * 400 for i in range(30)}
    ev_huge = logger.log_event(_make_event(4, details=huge))
    assert ev_huge.details["_truncated"] is True
    assert logger.verify_chain() == (True, 4, None)
    db.close()


def test_concurrent_readers_and_writers_on_shared_db(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "rw_concurrent.db")
    logger = SQLiteAuditLogger(db)

    stop_event = threading.Event()
    read_errors: list[Exception] = []
    invalid_chains: list[AuditChainVerification] = []

    def _writer() -> None:
        for i in range(1, 25):
            logger.log_event(_make_event(i))
        stop_event.set()

    def _reader() -> None:
        while not stop_event.is_set():
            try:
                res = logger.verify_chain_detailed()
                if not res.valid:
                    invalid_chains.append(res)
                _ = logger.list_events()
            except Exception as exc:
                read_errors.append(exc)

    w = threading.Thread(target=_writer)
    r1 = threading.Thread(target=_reader)
    r2 = threading.Thread(target=_reader)
    r1.start()
    r2.start()
    w.start()
    w.join()
    r1.join()
    r2.join()

    assert not read_errors
    assert not invalid_chains
    assert logger.verify_chain() == (True, 24, None)
    db.close()


def test_tail_deletion_limitation_requires_external_head_checkpoint(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "tail_del.db")
    logger = SQLiteAuditLogger(db)

    logger.log_event(_make_event(1))
    ev2 = logger.log_event(_make_event(2))
    external_head_seq = ev2.seq
    external_head_hash = ev2.entry_hash

    # Deleting the final (tail) record leaves a prefix whose internal links remain valid;
    # only comparison against an external chain-head checkpoint detects the tail truncation.
    with db.transaction() as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 2")

    res = logger.verify_chain_detailed()
    assert res.valid is False
    assert res.checkpoint_status == "ahead_of_db"
    assert res.checkpoint_seq == external_head_seq
    assert res.chain_head_seq == 1
    assert external_head_hash is not None
    db.close()


def test_post_commit_checkpoint_sync_failure_preserves_db_commit(
    tmp_path: Path, monkeypatch
):
    db_path = tmp_path / "sync_fail.db"
    db = SQLiteDatabase(db_path)
    logger = SQLiteAuditLogger(db)
    logger.log_event(_make_event(1))

    def _fail_replace(src, dst):
        raise OSError("disk full")

    monkeypatch.setattr("sentinel_v4.persistence.audit_logger.os.replace", _fail_replace)

    with pytest.raises(AuditCheckpointSyncError):
        logger.log_event(_make_event(2))

    # DB transaction committed; no .tmp files left behind.
    assert len(logger.list_events()) == 2
    assert list(tmp_path.glob("*.tmp")) == []

    # Normal verification reports behind without auto-healing.
    res = logger.verify_chain_detailed()
    assert res.valid is True
    assert res.checkpoint_status == "behind"
    assert res.checkpoint_seq == 1
    assert res.chain_head_seq == 2
    db.close()


def test_rollback_does_not_update_checkpoint(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "rollback.db")
    logger = SQLiteAuditLogger(db)
    ev1 = logger.log_event(_make_event(1))

    with pytest.raises(RuntimeError, match="boom"):
        with db.transaction() as conn:
            logger.log_event_in_tx(conn, _make_event(2))
            raise RuntimeError("boom")

    res = logger.verify_chain_detailed()
    assert res.valid is True
    assert res.checkpoint_status == "verified"
    assert res.checkpoint_seq == ev1.seq
    assert res.chain_head_seq == 1
    db.close()


def test_explicit_checkpoint_recovery_and_idempotency(tmp_path: Path, monkeypatch):
    db = SQLiteDatabase(tmp_path / "recover.db")
    logger = SQLiteAuditLogger(db)
    logger.log_event(_make_event(1))

    monkeypatch.setattr(
        "sentinel_v4.persistence.audit_logger.os.replace",
        lambda s, d: (_ for _ in ()).throw(OSError("sync fail")),
    )
    with pytest.raises(AuditCheckpointSyncError):
        logger.log_event(_make_event(2))

    monkeypatch.undo()
    assert logger.verify_chain_detailed().checkpoint_status == "behind"

    rec1 = logger.recover_checkpoint(actor="admin")
    assert rec1.valid is True
    assert rec1.checkpoint_status == "verified"
    assert rec1.checkpoint_seq == 3
    assert rec1.chain_head_seq == 3

    # Idempotent retry does not append a duplicate recovery event.
    rec2 = logger.recover_checkpoint(actor="admin")
    assert rec2.valid is True
    assert rec2.checkpoint_seq == 3
    assert len(logger.list_events()) == 3
    db.close()


def test_checkpoint_hmac_modes_and_failures(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "hmac.db"
    monkeypatch.setenv(AUDIT_HMAC_KEY_ENV_VAR, "test-hmac-secret-key")
    db = SQLiteDatabase(db_path)
    logger = SQLiteAuditLogger(db)
    logger.log_event(_make_event(1))

    assert logger.verify_chain_detailed().valid is True

    # Changed key fails closed.
    monkeypatch.setenv(AUDIT_HMAC_KEY_ENV_VAR, "wrong-key")
    res_wrong = logger.verify_chain_detailed()
    assert res_wrong.valid is False
    assert res_wrong.checkpoint_status == "invalid"

    # Missing key in basic mode with existing HMAC fails closed.
    monkeypatch.delenv(AUDIT_HMAC_KEY_ENV_VAR, raising=False)
    res_missing_key = logger.verify_chain_detailed()
    assert res_missing_key.valid is False
    assert res_missing_key.checkpoint_status == "invalid"
    db.close()


def test_empty_db_vs_truncated_to_empty_db(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "empty_vs_trunc.db")
    logger = SQLiteAuditLogger(db)

    res_empty = logger.verify_chain_detailed()
    assert res_empty.valid is True
    assert res_empty.checkpoint_status == "empty"

    logger.log_event(_make_event(1))
    with db.transaction() as conn:
        conn.execute("DELETE FROM audit_events")

    res_trunc = logger.verify_chain_detailed()
    assert res_trunc.valid is False
    assert res_trunc.checkpoint_status == "ahead_of_db"
    db.close()
