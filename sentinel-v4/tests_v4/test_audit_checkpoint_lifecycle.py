"""Phase 8B.4: Extended audit checkpoint lifecycle, tampering, HMAC, recovery, concurrency, and API tests."""

from __future__ import annotations

import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_v4.api.app import create_app
from sentinel_v4.config import SentinelConfig
from sentinel_v4.models import AuditEvent
from sentinel_v4.persistence.audit_logger import (
    AUDIT_HMAC_KEY_ENV_VAR,
    AuditCheckpointSyncError,
    AuditPersistenceError,
    SQLiteAuditLogger,
)
from sentinel_v4.persistence.database import SQLiteDatabase

_API_TOKEN = "test-proposer-token-8b4"
_APPROVAL_TOKEN = "test-approver-token-8b4"
_HMAC_SECRET = "super-secret-hmac-key-8b4-do-not-leak"


def _make_logger(
    tmp_path: Path,
    *,
    db_name: str = "audit.db",
) -> tuple[SQLiteDatabase, SQLiteAuditLogger]:
    db = SQLiteDatabase(tmp_path / db_name)
    db.initialize()
    logger = SQLiteAuditLogger(db)
    return db, logger


def _make_event(session_id: str, request_id: str, details: dict | None = None) -> AuditEvent:
    return AuditEvent(
        session_id=session_id,
        request_id=request_id,
        event_type="tool_proposal",
        tool_name="fs_read",
        decision="ALLOW",
        reason_code="ALLOWED_BY_POLICY",
        execution_status="SUCCESS",
        details=details or {},
    )


def _log_n(logger: SQLiteAuditLogger, count: int, prefix: str = "evt") -> None:
    for i in range(count):
        logger.log_event(_make_event("sess-8b4", f"{prefix}-{i}", {"index": i}))


def _ckpt_path(logger: SQLiteAuditLogger) -> Path:
    return logger._checkpoint._path


# ---------------------------------------------------------------------------
# 1. Audit checkpoint persistence tests
# ---------------------------------------------------------------------------


def test_checkpoint_creation_multi_event_tx_and_rollback(tmp_path: Path) -> None:
    db, logger = _make_logger(tmp_path)
    ckpt_path = _ckpt_path(logger)

    # Empty DB initialization: no checkpoint file yet, status is empty
    empty_res = logger.verify_chain_detailed()
    assert empty_res.valid is True
    assert empty_res.checkpoint_status == "empty"
    assert empty_res.chain_head_seq == 0
    assert not ckpt_path.exists()

    # Log 3 events -> checkpoint at seq 3
    _log_n(logger, 3, prefix="tx")

    assert ckpt_path.exists()
    res = logger.verify_chain_detailed()
    assert res.valid is True
    assert res.checkpoint_status == "verified"
    assert res.checkpoint_seq == 3
    assert res.chain_head_seq == 3

    # Rollback of a DB transaction must not update checkpoint
    with pytest.raises(RuntimeError):
        with db.transaction() as conn:
            conn.execute("SELECT 1")
            raise RuntimeError("abort")

    res_after = logger.verify_chain_detailed()
    assert res_after.valid is True
    assert res_after.checkpoint_status == "verified"
    assert res_after.checkpoint_seq == 3
    assert res_after.chain_head_seq == 3


def test_legacy_db_initialization_and_invalid_legacy_refusal(tmp_path: Path) -> None:
    # Create DB with audit events, then remove checkpoint to simulate legacy DB
    db, legacy_logger = _make_logger(tmp_path, db_name="legacy.db")
    _log_n(legacy_logger, 4, prefix="leg")
    ckpt_path = _ckpt_path(legacy_logger)
    ckpt_path.unlink()
    assert not ckpt_path.exists()

    # Re-open -> initializes legacy checkpoint
    upgraded = SQLiteAuditLogger(db)
    assert ckpt_path.exists()
    ckpt = upgraded._checkpoint.read()
    assert ckpt is not None
    assert ckpt.seq == 4
    assert ckpt.initialized_from_existing_chain is True
    res = upgraded.verify_chain_detailed()
    assert res.valid is True
    assert res.checkpoint_status == "verified"

    # Invalid legacy chain refuses checkpoint initialization
    db2, bad_logger = _make_logger(tmp_path, db_name="bad_legacy.db")
    _log_n(bad_logger, 2, prefix="bad")
    _ckpt_path(bad_logger).unlink()
    with db2.transaction() as conn:
        conn.execute("UPDATE audit_events SET tool_name = 'tampered' WHERE seq = 1")
    with pytest.raises(AuditPersistenceError):
        SQLiteAuditLogger(db2)
    assert not _ckpt_path(bad_logger).exists()


# ---------------------------------------------------------------------------
# 2. Tampering and rollback tests
# ---------------------------------------------------------------------------


def test_tampering_deletion_backup_restore_and_checkpoint_corruption(tmp_path: Path) -> None:
    db, logger = _make_logger(tmp_path)
    _log_n(logger, 3, prefix="tamp")
    ckpt_path = _ckpt_path(logger)
    backup_bytes = db.db_path.read_bytes()

    # Add 2 more events -> seq 5
    _log_n(logger, 2, prefix="more")
    assert logger.verify_chain_detailed().checkpoint_seq == 5

    # Restore older DB backup (seq 3 < checkpoint seq 5) -> ahead_of_db
    with db.transaction() as conn:
        conn.execute("DELETE FROM audit_events WHERE seq > 3")
    res_backup = logger.verify_chain_detailed()
    assert res_backup.valid is False
    assert res_backup.checkpoint_status == "ahead_of_db"
    assert res_backup.checkpoint_seq == 5
    assert res_backup.chain_head_seq == 3

    # Fresh DB for remaining tamper vectors
    db2, logger2 = _make_logger(tmp_path, db_name="t2.db")
    _log_n(logger2, 3, prefix="v")
    ckpt2 = _ckpt_path(logger2)

    # Trailing-record deletion -> ahead_of_db
    with db2.transaction() as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 3")
    res_tail = logger2.verify_chain_detailed()
    assert res_tail.valid is False
    assert res_tail.checkpoint_status == "ahead_of_db"
    # Verification must never silently repair checkpoint
    assert json.loads(ckpt2.read_text(encoding="utf-8"))["seq"] == 3

    # Middle-record deletion -> SQLite chain invalid
    db3, logger3 = _make_logger(tmp_path, db_name="t3.db")
    _log_n(logger3, 3, prefix="m")
    with db3.transaction() as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 2")
    assert logger3.verify_chain_detailed().valid is False

    # Modification of existing record -> SQLite chain invalid
    db4, logger4 = _make_logger(tmp_path, db_name="t4.db")
    _log_n(logger4, 2, prefix="mod")
    with db4.transaction() as conn:
        conn.execute("UPDATE audit_events SET decision = 'BLOCK' WHERE seq = 1")
    assert logger4.verify_chain_detailed().valid is False

    # Same sequence with mismatched hash -> hash_mismatch
    db5, logger5 = _make_logger(tmp_path, db_name="t5.db")
    _log_n(logger5, 2, prefix="hm")
    ckpt5 = _ckpt_path(logger5)
    data = json.loads(ckpt5.read_text(encoding="utf-8"))
    data["entry_hash"] = "0" * 64
    ckpt5.write_text(json.dumps(data), encoding="utf-8")
    res_hm = logger5.verify_chain_detailed()
    assert res_hm.valid is False
    assert res_hm.checkpoint_status == "hash_mismatch"

    # Missing checkpoint
    ckpt5.unlink()
    res_missing = logger5.verify_chain_detailed()
    assert res_missing.valid is False
    assert res_missing.checkpoint_status == "missing"

    # Malformed checkpoint JSON
    ckpt5.write_text("{not-json", encoding="utf-8")
    res_malformed = logger5.verify_chain_detailed()
    assert res_malformed.valid is False
    assert res_malformed.checkpoint_status == "invalid"

    # Invalid checkpoint fields
    ckpt5.write_text(json.dumps({"seq": -1, "entry_hash": "bad"}), encoding="utf-8")
    res_fields = logger5.verify_chain_detailed()
    assert res_fields.valid is False
    assert res_fields.checkpoint_status == "invalid"


def test_checkpoint_symlink_rejected(tmp_path: Path) -> None:
    db, logger = _make_logger(tmp_path, db_name="sym.db")
    _log_n(logger, 1, prefix="s")
    ckpt_path = _ckpt_path(logger)
    target = tmp_path / "other.json"
    target.write_text(ckpt_path.read_text(encoding="utf-8"), encoding="utf-8")
    ckpt_path.unlink()
    try:
        ckpt_path.symlink_to(target)
    except OSError:
        pytest.skip("Symlink creation requires elevated privileges on this Windows host")

    res = logger.verify_chain_detailed()
    assert res.valid is False
    assert res.checkpoint_status == "invalid"


# ---------------------------------------------------------------------------
# 3. HMAC tests
# ---------------------------------------------------------------------------


def test_hmac_modes_and_secret_safe_errors(tmp_path: Path, monkeypatch) -> None:
    # Authenticated creation & verification
    monkeypatch.setenv(AUDIT_HMAC_KEY_ENV_VAR, _HMAC_SECRET)
    db, auth_logger = _make_logger(tmp_path, db_name="hmac.db")
    _log_n(auth_logger, 2, prefix="h")
    assert auth_logger.verify_chain_detailed().checkpoint_status == "verified"

    # Missing key after authenticated initialization (basic mode sees unexpected HMAC)
    monkeypatch.delenv(AUDIT_HMAC_KEY_ENV_VAR, raising=False)
    basic_logger = SQLiteAuditLogger(db)
    res_no_key = basic_logger.verify_chain_detailed()
    assert res_no_key.valid is False
    assert res_no_key.checkpoint_status == "invalid"
    assert _HMAC_SECRET not in (res_no_key.reason or "")

    # Changed key
    monkeypatch.setenv(AUDIT_HMAC_KEY_ENV_VAR, "wrong-key")
    wrong_logger = SQLiteAuditLogger(db)
    res_wrong = wrong_logger.verify_chain_detailed()
    assert res_wrong.valid is False
    assert res_wrong.checkpoint_status == "invalid"
    assert "wrong-key" not in (res_wrong.reason or "")
    assert _HMAC_SECRET not in (res_wrong.reason or "")

    # Invalid HMAC
    monkeypatch.setenv(AUDIT_HMAC_KEY_ENV_VAR, _HMAC_SECRET)
    ckpt_path = _ckpt_path(auth_logger)
    data = json.loads(ckpt_path.read_text(encoding="utf-8"))
    data["hmac"] = "f" * 64
    ckpt_path.write_text(json.dumps(data), encoding="utf-8")
    res_bad_hmac = auth_logger.verify_chain_detailed()
    assert res_bad_hmac.valid is False
    assert res_bad_hmac.checkpoint_status == "invalid"
    assert _HMAC_SECRET not in (res_bad_hmac.reason or "")

    # Missing HMAC in authenticated mode
    del data["hmac"]
    ckpt_path.write_text(json.dumps(data), encoding="utf-8")
    res_missing_hmac = auth_logger.verify_chain_detailed()
    assert res_missing_hmac.valid is False
    assert res_missing_hmac.checkpoint_status == "invalid"


# ---------------------------------------------------------------------------
# 4. Failure and crash-recovery tests
# ---------------------------------------------------------------------------


def test_crash_recovery_fsync_replace_and_prefix_sync(tmp_path: Path, monkeypatch) -> None:
    db, logger = _make_logger(tmp_path, db_name="rec.db")
    _log_n(logger, 2, prefix="init")

    # Simulate os.replace failure after DB commit
    def _fail_replace(src, dst):
        raise OSError("simulated replace failure")

    monkeypatch.setattr(os, "replace", _fail_replace)
    with pytest.raises(AuditPersistenceError):
        _log_n(logger, 1, prefix="fail-replace")

    monkeypatch.undo()
    # Temp files should be cleaned up
    leftover_temps = list(tmp_path.glob("*.tmp"))
    assert leftover_temps == []

    # SQLite record remains committed; checkpoint is behind
    res_behind = logger.verify_chain_detailed()
    assert res_behind.valid is True
    assert res_behind.checkpoint_status == "behind"
    assert res_behind.checkpoint_seq == 2
    assert res_behind.chain_head_seq == 3

    # Ordinary verification does not auto-heal
    assert logger.verify_chain_detailed().checkpoint_status == "behind"

    # Explicit recovery synchronizes exact verified prefix and is idempotent
    rec1 = logger.recover_checkpoint(actor="test_admin")
    assert rec1.valid is True
    assert rec1.checkpoint_status == "verified"
    assert rec1.checkpoint_seq == 4
    assert rec1.chain_head_seq == 4

    rec2 = logger.recover_checkpoint(actor="test_admin")
    assert rec2.checkpoint_status == "verified"
    assert rec2.checkpoint_seq == 4

    # Recovery refuses invalid chain
    with db.transaction() as conn:
        conn.execute("UPDATE audit_events SET tool_name = 'corrupt' WHERE seq = 1")
    with pytest.raises(AuditPersistenceError):
        logger.recover_checkpoint(actor="test_admin")


# ---------------------------------------------------------------------------
# 5. Concurrency tests
# ---------------------------------------------------------------------------


def test_concurrent_audit_writers_and_checkpoint_consistency(tmp_path: Path) -> None:
    db, logger = _make_logger(tmp_path, db_name="conc.db")

    def _worker(worker_id: int) -> None:
        for i in range(5):
            logger.log_event(_make_event(f"sess-{worker_id}", f"req-{worker_id}-{i}", {"worker": worker_id, "i": i}))

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_worker, w) for w in range(4)]
        for f in futures:
            f.result()

    res = logger.verify_chain_detailed()
    assert res.valid is True
    assert res.checked_count == 20
    assert res.checkpoint_status == "verified"
    assert res.checkpoint_seq == 20
    assert res.chain_head_seq == 20


# ---------------------------------------------------------------------------
# 6. API tests (/api/v1/audit/verify)
# ---------------------------------------------------------------------------


def test_audit_verify_api_permissions_and_all_statuses(tmp_path: Path) -> None:
    cfg = SentinelConfig(workspace_root=tmp_path / "ws")
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    proposer_headers = {"Authorization": f"Bearer {_API_TOKEN}"}
    approver_headers = {"Authorization": f"Bearer {_APPROVAL_TOKEN}"}

    with TestClient(app) as client:
        # Unauthorized (no token)
        r_unauth = client.get("/api/v1/audit/verify")
        assert r_unauth.status_code == 401

        # Forbidden (proposer lacks audit:verify)
        r_forbid = client.get("/api/v1/audit/verify", headers=proposer_headers)
        assert r_forbid.status_code == 403

        # Verified status (startup logs or empty)
        r_ok = client.get("/api/v1/audit/verify", headers=approver_headers)
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert "valid" in body
        assert "checked_events" in body
        assert "broken_sequence_number" in body
        assert body["valid"] is True
        assert body["checkpoint_status"] in {"verified", "empty"}
        assert str(tmp_path) not in r_ok.text
