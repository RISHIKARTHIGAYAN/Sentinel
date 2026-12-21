"""Real SQLite schema migration tests (V1 -> V2 -> V3, rollback, and future-version fail-closed)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    compute_request_hash,
)
from sentinel_v4.persistence import (
    SCHEMA_VERSION,
    DatabaseError,
    MigrationError,
    SQLiteAuditLogger,
    SQLiteDatabase,
    migrate_database_file,
)
from sentinel_v4.persistence.audit_logger import (
    GENESIS_HASH,
    _compute_sqlite_entry_hash,
)


def _seed_v1_database(db_path: Path) -> None:
    """Create a real V1 database schema with a valid hash-chained audit event."""
    db = SQLiteDatabase(db_path)
    ts_iso = datetime.now(timezone.utc).isoformat()
    details_json = '{"path":"notes.txt"}'
    entry_hash = _compute_sqlite_entry_hash(
        seq=1,
        event_id="evt-v1-1",
        timestamp=ts_iso,
        session_id="sess-v1",
        request_id="req-v1",
        event_type="tool_decision",
        tool_name="fs_read",
        decision="ALLOW",
        reason_code="ALLOWED_BY_POLICY",
        execution_status="SUCCESS",
        details_json=details_json,
        prev_hash=GENESIS_HASH,
    )
    with db.transaction() as conn:
        conn.execute(
            """
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            )
            """
        )
        db._migrate_to_v1(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (1, ts_iso),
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
                1,
                "evt-v1-1",
                ts_iso,
                "sess-v1",
                "req-v1",
                "tool_decision",
                "fs_read",
                "ALLOW",
                "ALLOWED_BY_POLICY",
                "SUCCESS",
                details_json,
                GENESIS_HASH,
                entry_hash,
            ),
        )
    db.close()


def _seed_v2_database(db_path: Path) -> str:
    """Create a real V2 database schema with audit and approval records."""
    _seed_v1_database(db_path)
    db = SQLiteDatabase(db_path)
    approval_id = "appr-v2-existing"
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=5)
    req_hash = compute_request_hash("sess-v1", "fs_write", {"path": "a.txt", "content": "x"})
    with db.transaction() as conn:
        db._migrate_to_v2(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (2, now.isoformat()),
        )
        conn.execute(
            """
            INSERT INTO approvals (
                approval_id, approval_nonce, request_id, session_id, tool_name,
                arguments_json, request_hash, status, reason, created_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                approval_id,
                "nonce-v2",
                "req-v2",
                "sess-v1",
                "fs_write",
                '{"path":"a.txt","content":"x"}',
                req_hash,
                "PENDING",
                "Requires human approval",
                now.isoformat(),
                expires.isoformat(),
            ),
        )
    db.close()
    return approval_id


def _seed_v5_database(db_path: Path) -> None:
    """Create a real V5 database with users and legacy browser sessions."""
    _seed_v1_database(db_path)
    db = SQLiteDatabase(db_path)
    now = datetime.now(timezone.utc)
    with db.transaction() as conn:
        db._migrate_to_v2(conn)
        db._migrate_to_v3(conn)
        db._migrate_to_v4(conn)
        db._migrate_to_v5(conn)
        for version in (2, 3, 4, 5):
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (version, now.isoformat()),
            )
        for user_id, username in (("usr-alice", "alice"), ("usr-bob", "bob")):
            conn.execute(
                """
                INSERT INTO users (
                    user_id, username, password_hash, role, is_active,
                    created_at, updated_at, last_login_at
                ) VALUES (?, ?, ?, 'proposer', 1, ?, ?, NULL)
                """,
                (user_id, username, "$argon2id$v=19$m=65536,t=3,p=4$fake", now.isoformat(), now.isoformat()),
            )
        sessions = (
            ("hash-bound", "proposer", "alice"),
            ("hash-empty-username", "proposer", ""),
            ("hash-unknown-username", "proposer", "ghost"),
        )
        for session_hash, principal_id, username in sessions:
            conn.execute(
                """
                INSERT INTO browser_sessions (
                    session_id_hash, principal_id, scopes_json, csrf_token_hash,
                    created_at, expires_at, revoked_at, username
                ) VALUES (?, ?, '[]', 'csrf-hash', ?, ?, NULL, ?)
                """,
                (
                    session_hash,
                    principal_id,
                    now.isoformat(),
                    (now + timedelta(minutes=30)).isoformat(),
                    username,
                ),
            )
    db.close()


def _seed_v6_database(db_path: Path) -> None:
    """Create a real V6 database after the v5->v6 account-binding migration."""
    _seed_v5_database(db_path)
    db = SQLiteDatabase(db_path)
    now = datetime.now(timezone.utc)
    with db.transaction() as conn:
        db._migrate_to_v6(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (6, now.isoformat()),
        )
    db.close()


def _seed_v7_database(db_path: Path) -> None:
    """Create a real V7 database with a pre-elevation session row."""
    _seed_v6_database(db_path)
    db = SQLiteDatabase(db_path)
    now = datetime.now(timezone.utc)
    with db.transaction() as conn:
        db._migrate_to_v3(conn)
        db._migrate_to_v7(conn)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (7, now.isoformat()),
        )
        conn.execute(
            """
            INSERT INTO sessions (
                session_id, subject_id, role, owner_principal,
                workspace_root, allowed_tools_json, tainted, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "sess-v7-legacy",
                "legacy-agent",
                "operator",
                "proposer",
                str(db_path.parent / "sandbox" / "sess-v7-legacy"),
                '["fs_read"]',
                0,
                now.isoformat(),
            ),
        )
    db.close()


def test_v7_to_v8_adds_session_lifecycle_columns_and_preserves_rows(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "v7_upgrade.db"
    _seed_v7_database(db_path)

    db = SQLiteDatabase(db_path)
    db.initialize()
    try:
        assert db.get_schema_version() == SCHEMA_VERSION == 8
        with db.read_connection() as conn:
            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(sessions)").fetchall()
            }
            assert {
                "expires_at",
                "revoked_at",
                "elevated",
                "elevated_by",
                "elevated_at",
            } <= columns
            row = conn.execute(
                "SELECT * FROM sessions WHERE session_id = ?",
                ("sess-v7-legacy",),
            ).fetchone()
            assert row is not None
            assert row["allowed_tools_json"] == '["fs_read"]'
            assert row["elevated"] == 0
            assert row["expires_at"] is None
            assert row["revoked_at"] is None
            assert row["elevated_by"] is None
            assert row["elevated_at"] is None

        logger = SQLiteAuditLogger(db)
        valid, checked, broken_seq = logger.verify_chain()
        assert valid is True
        assert checked == 1
        assert broken_seq is None
    finally:
        db.close()


def test_v5_to_v7_binds_only_unambiguous_sessions_and_preserves_history(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "v5_upgrade.db"
    _seed_v5_database(db_path)

    db = SQLiteDatabase(db_path)
    db.initialize()
    try:
        assert db.get_schema_version() == SCHEMA_VERSION == 8
        logger = SQLiteAuditLogger(db)
        valid, checked, broken_seq = logger.verify_chain()
        assert valid is True
        assert checked == 1
        assert broken_seq is None

        with db.read_connection() as conn:
            rows = {
                row["session_id_hash"]: row
                for row in conn.execute(
                    "SELECT session_id_hash, user_id, username FROM browser_sessions"
                ).fetchall()
            }
        assert len(rows) == 3
        assert rows["hash-bound"]["user_id"] == "usr-alice"
        assert rows["hash-bound"]["username"] == "alice"
        assert rows["hash-empty-username"]["user_id"] is None
        assert rows["hash-unknown-username"]["user_id"] is None
    finally:
        db.close()


def test_v6_to_v7_adds_abuse_tables_and_preserves_records(tmp_path: Path) -> None:
    db_path = tmp_path / "v6_upgrade.db"
    _seed_v6_database(db_path)

    db = SQLiteDatabase(db_path)
    db.initialize()
    try:
        assert db.get_schema_version() == SCHEMA_VERSION == 8
        logger = SQLiteAuditLogger(db)
        valid, checked, broken_seq = logger.verify_chain()
        assert valid is True
        assert checked == 1
        assert broken_seq is None

        with db.read_connection() as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            indexes = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index'"
                ).fetchall()
            }
            user_count = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"]
            session_rows = conn.execute(
                "SELECT session_id_hash, user_id FROM browser_sessions"
            ).fetchall()
            login_limit_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM auth_login_limits"
            ).fetchone()["cnt"]
            audit_throttle_count = conn.execute(
                "SELECT COUNT(*) AS cnt FROM auth_audit_throttle"
            ).fetchone()["cnt"]

        assert {"auth_login_limits", "auth_audit_throttle"} <= tables
        assert {
            "idx_auth_login_limits_expires",
            "idx_auth_audit_throttle_expires",
        } <= indexes
        assert int(user_count) == 2
        assert {row["session_id_hash"] for row in session_rows} == {
            "hash-bound",
            "hash-empty-username",
            "hash-unknown-username",
        }
        assert int(login_limit_count) == 0
        assert int(audit_throttle_count) == 0
    finally:
        db.close()


def test_interrupted_v7_migration_rolls_back_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "interrupted_v7.db"
    _seed_v6_database(db_path)

    db = SQLiteDatabase(db_path)

    def _boom(_conn: sqlite3.Connection) -> None:
        _conn.execute(
            "CREATE TABLE partial_v7_should_rollback (id INTEGER PRIMARY KEY)"
        )
        raise RuntimeError("Simulated failure during V7 migration")

    monkeypatch.setattr(db, "_migrate_to_v7", _boom)
    with pytest.raises(RuntimeError, match="Simulated failure during V7 migration"):
        db.initialize()

    try:
        assert db.get_schema_version() == 6
        with db.read_connection() as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert "auth_login_limits" not in tables
        assert "auth_audit_throttle" not in tables
        assert "partial_v7_should_rollback" not in tables
    finally:
        db.close()


def test_v1_to_v2_to_v3_migration_preserves_audit_events(tmp_path: Path) -> None:
    db_path = tmp_path / "v1_upgrade.db"
    _seed_v1_database(db_path)

    db = SQLiteDatabase(db_path)
    db.initialize()
    try:
        assert db.get_schema_version() == SCHEMA_VERSION
        logger = SQLiteAuditLogger(db)
        valid, checked, broken_seq = logger.verify_chain()
        assert valid is True
        assert checked == 1
        assert broken_seq is None
        events = logger.list_events()
        assert len(events) == 1
        assert events[0].session_id == "sess-v1"

        # V2 and V3 tables must exist after upgrade.
        with db.read_connection() as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert {"audit_events", "approvals", "sessions", "schema_migrations"} <= tables
    finally:
        db.close()


def test_v2_to_v3_migration_preserves_audit_and_approvals(tmp_path: Path) -> None:
    db_path = tmp_path / "v2_upgrade.db"
    approval_id = _seed_v2_database(db_path)

    db = SQLiteDatabase(db_path)
    db.initialize()
    try:
        assert db.get_schema_version() == SCHEMA_VERSION
        logger = SQLiteAuditLogger(db)
        valid, checked, _ = logger.verify_chain()
        assert valid is True
        assert checked == 1

        with db.read_connection() as conn:
            row = conn.execute(
                "SELECT approval_id, session_id, status FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
        assert row is not None
        assert row["session_id"] == "sess-v1"
        assert row["status"] == "PENDING"
    finally:
        db.close()


def test_interrupted_migration_rolls_back_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "interrupted.db"
    _seed_v2_database(db_path)

    db = SQLiteDatabase(db_path)

    def _boom(_conn: sqlite3.Connection) -> None:
        _conn.execute("CREATE TABLE partial_should_rollback (id INTEGER PRIMARY KEY)")
        raise RuntimeError("Simulated power loss during V3 migration")

    monkeypatch.setattr(db, "_migrate_to_v3", _boom)
    with pytest.raises(RuntimeError, match="Simulated power loss"):
        db.initialize()

    try:
        assert db.get_schema_version() == 2
        with db.read_connection() as conn:
            tables = {
                row["name"]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert "sessions" not in tables
        assert "partial_should_rollback" not in tables
    finally:
        db.close()


def test_future_schema_version_fails_closed_on_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "future.db"
    _seed_v2_database(db_path)

    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
        (SCHEMA_VERSION + 10, datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    db = SQLiteDatabase(db_path)
    try:
        with pytest.raises(MigrationError, match="Unsupported future schema version"):
            db.initialize()
    finally:
        db.close()


def test_migrate_database_file_copies_and_validates_target(tmp_path: Path) -> None:
    source = tmp_path / "data_v4" / "sentinel_v4.db"
    source.parent.mkdir(parents=True, exist_ok=True)
    source_db = SQLiteDatabase(source)
    source_db.initialize()
    source_db.close()

    target = tmp_path / "protected" / "data_v4" / "sentinel_v4.db"
    migrate_database_file(source, target)

    migrated = SQLiteDatabase(target)
    try:
        assert migrated.get_schema_version() == SCHEMA_VERSION
    finally:
        migrated.close()
    assert source.exists()


def test_migrate_database_file_rejects_invalid_source(tmp_path: Path) -> None:
    source = tmp_path / "corrupt.db"
    source.write_bytes(b"corrupted-not-sqlite")
    target = tmp_path / "protected" / "data_v4" / "sentinel_v4.db"

    with pytest.raises(DatabaseError):
        migrate_database_file(source, target)
