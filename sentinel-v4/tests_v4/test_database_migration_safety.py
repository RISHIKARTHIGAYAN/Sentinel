"""Phase 4C.3.5 non-destructive SQLite migration regression tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import sqlite3
import stat
import threading

import pytest

from sentinel_v4.api import dependencies
from sentinel_v4.models import AuditEvent
from sentinel_v4.persistence import (
    SCHEMA_VERSION,
    DatabaseError,
    MigrationError,
    SQLiteAuditLogger,
    SQLiteDatabase,
    migrate_database_file,
)
from sentinel_v4.persistence import database as database_module


def _seed_source(db_path: Path, *, events: int = 3) -> None:
    db = SQLiteDatabase(db_path)
    logger = SQLiteAuditLogger(db)
    for index in range(events):
        logger.log_event(
            AuditEvent(
                session_id=f"sess-{index}",
                request_id=f"req-{index}",
                event_type="tool_decision",
                tool_name="fs_read",
                details={"path": f"notes-{index}.txt"},
            )
        )
    db.close()


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sidecar_digests(db_path: Path) -> dict[str, str]:
    return {
        suffix: _digest(Path(f"{db_path}{suffix}"))
        for suffix in ("", "-wal", "-shm", "-journal")
        if Path(f"{db_path}{suffix}").exists()
    }


def _table_rows(conn: sqlite3.Connection, table: str) -> list[tuple]:
    columns = [
        row[1]
        for row in conn.execute(f'PRAGMA table_info("{table}")').fetchall()
    ]
    select = ", ".join(f'"{column}"' for column in columns)
    return [
        tuple(row)
        for row in conn.execute(f'SELECT {select} FROM "{table}"').fetchall()
    ]


def _user_tables(conn: sqlite3.Connection) -> set[str]:
    return {
        str(row[0])
        for row in conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
    }


def _assert_equivalent_source_and_target(source: Path, target: Path) -> None:
    source_conn = sqlite3.connect(str(source))
    target_conn = sqlite3.connect(str(target))
    try:
        source_tables = _user_tables(source_conn)
        target_tables = _user_tables(target_conn)
        assert source_tables <= target_tables
        for table in source_tables:
            source_rows = _table_rows(source_conn, table)
            target_rows = _table_rows(target_conn, table)
            if table == "schema_migrations":
                assert set(source_rows) <= set(target_rows)
            else:
                assert source_rows == target_rows
    finally:
        source_conn.close()
        target_conn.close()


def test_successful_migration_preserves_source_and_records(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    before = _sidecar_digests(source)

    target = tmp_path / "protected" / "data_v4" / "sentinel_v4.db"
    migrate_database_file(source, target)

    assert source.exists()
    assert _digest(source) == before[""]
    for suffix, digest in before.items():
        if suffix:
            assert Path(f"{source}{suffix}").exists()
            assert _digest(Path(f"{source}{suffix}")) == digest
    assert target.exists()
    _assert_equivalent_source_and_target(source, target)

    migrated = SQLiteDatabase(target)
    try:
        assert migrated.get_schema_version() == SCHEMA_VERSION
        logger = SQLiteAuditLogger(migrated)
        valid, checked, broken = logger.verify_chain()
        assert valid is True
        assert checked == 3
        assert broken is None
    finally:
        migrated.close()


def test_source_is_opened_read_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    observed: dict[str, object] = {}
    original = database_module._open_source_readonly

    def _wrapped(path: Path) -> sqlite3.Connection:
        conn = original(path)
        observed["query_only"] = conn.execute("PRAGMA query_only").fetchone()[0]
        try:
            conn.execute("CREATE TABLE must_not_be_created (id INTEGER)")
        except sqlite3.OperationalError as exc:
            observed["write_error"] = str(exc).lower()
        return conn

    monkeypatch.setattr(database_module, "_open_source_readonly", _wrapped)
    migrate_database_file(source, tmp_path / "target" / "sentinel_v4.db")

    assert observed["query_only"] == 1
    assert "readonly" in str(observed["write_error"]) or "read-only" in str(
        observed["write_error"]
    )
    source_conn = sqlite3.connect(str(source))
    try:
        assert "must_not_be_created" not in _user_tables(source_conn)
    finally:
        source_conn.close()


def test_wal_aware_backup_includes_uncheckpointed_rows(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)

    writer = sqlite3.connect(str(source), isolation_level=None)
    try:
        writer.execute("PRAGMA journal_mode = WAL")
        writer.execute("CREATE TABLE wal_marker (value TEXT)")
        writer.execute("INSERT INTO wal_marker VALUES ('committed-in-wal')")
        assert Path(f"{source}-wal").exists()

        target = tmp_path / "target" / "sentinel_v4.db"
        migrate_database_file(source, target)

        assert Path(f"{source}-wal").exists()
        target_conn = sqlite3.connect(str(target))
        try:
            row = target_conn.execute(
                "SELECT value FROM wal_marker"
            ).fetchone()
        finally:
            target_conn.close()
        assert row == ("committed-in-wal",)
    finally:
        writer.close()


def test_existing_destination_is_never_replaced(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    source_before = _sidecar_digests(source)

    target = tmp_path / "target" / "sentinel_v4.db"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"existing-valid-destination")

    with pytest.raises(MigrationError, match="already exists"):
        migrate_database_file(source, target)

    assert target.read_bytes() == b"existing-valid-destination"
    assert _sidecar_digests(source) == source_before
    assert list(target.parent.glob("*.migrating.tmp")) == []


@pytest.mark.parametrize("suffix", ["-wal", "-shm", "-journal"])
def test_stale_destination_sidecars_block_publication(
    tmp_path: Path,
    suffix: str,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)

    target = tmp_path / "target" / "sentinel_v4.db"
    target.parent.mkdir(parents=True)
    stale = Path(f"{target}{suffix}")
    stale.write_bytes(b"stale-sidecar")

    with pytest.raises(MigrationError, match="sidecar"):
        migrate_database_file(source, target)

    assert not target.exists()
    assert stale.read_bytes() == b"stale-sidecar"
    assert list(target.parent.glob("*.migrating.tmp")) == []


def test_finalize_wal_fails_closed_when_checkpoint_is_busy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_path = tmp_path / "sentinel_v4.db"
    database = SQLiteDatabase(database_path)
    database.initialize()
    reader = sqlite3.connect(str(database_path), isolation_level=None)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM schema_migrations").fetchone()
        monkeypatch.setattr(
            database_module, "_MIGRATION_LOCK_TIMEOUT_SECONDS", 0.1
        )
        with pytest.raises(MigrationError, match="checkpoint"):
            database_module._finalize_wal(database_path)
    finally:
        reader.rollback()
        reader.close()
        database.close()


def test_migrated_database_permissions_are_owner_only(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX permission bits are not enforced on Windows")
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    target = tmp_path / "target" / "sentinel_v4.db"

    migrate_database_file(source, target)

    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_corrupt_source_is_rejected_and_preserved(tmp_path: Path) -> None:
    source = tmp_path / "corrupt.db"
    source.write_bytes(b"corrupted-not-sqlite")
    target = tmp_path / "target" / "sentinel_v4.db"

    with pytest.raises(DatabaseError):
        migrate_database_file(source, target)

    assert source.read_bytes() == b"corrupted-not-sqlite"
    assert not target.exists()


def test_incomplete_destination_is_not_published(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)

    def _fail(_database, _snapshot):
        raise MigrationError("simulated incomplete destination")

    monkeypatch.setattr(database_module, "_assert_upgraded_destination", _fail)
    target = tmp_path / "target" / "sentinel_v4.db"

    with pytest.raises(MigrationError, match="simulated incomplete destination"):
        migrate_database_file(source, target)

    assert not target.exists()
    assert list(target.parent.glob("*.migrating.tmp")) == []


def test_interrupted_migration_cleans_only_its_own_temp_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    source_before = _sidecar_digests(source)

    def _interrupt(_snapshot, _conn):
        raise RuntimeError("simulated power loss")

    monkeypatch.setattr(database_module, "_assert_identical_copy", _interrupt)
    target = tmp_path / "target" / "sentinel_v4.db"

    with pytest.raises(RuntimeError, match="simulated power loss"):
        migrate_database_file(source, target)

    assert not target.exists()
    assert list(target.parent.glob("*.migrating.tmp")) == []
    assert _digest(source) == source_before[""]
    for suffix, digest in source_before.items():
        if suffix:
            assert Path(f"{source}{suffix}").exists()
            assert _digest(Path(f"{source}{suffix}")) == digest


def test_concurrent_migrations_publish_exactly_one_destination(
    tmp_path: Path,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    target = tmp_path / "target" / "sentinel_v4.db"

    def _attempt(_index: int) -> str:
        try:
            migrate_database_file(source, target)
        except MigrationError:
            return "rejected"
        return "published"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(_attempt, range(4)))

    assert results.count("published") == 1
    assert results.count("rejected") == 3
    assert target.exists()
    _assert_equivalent_source_and_target(source, target)


def test_migration_lock_timeout_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    target = tmp_path / "target" / "sentinel_v4.db"
    lock_path = target.parent / f".{target.name}.migration.lock"

    monkeypatch.setattr(database_module, "_MIGRATION_LOCK_TIMEOUT_SECONDS", 0.2)
    outcome: dict[str, object] = {}

    def _attempt() -> None:
        try:
            migrate_database_file(source, target)
        except MigrationError as exc:
            outcome["error"] = str(exc)

    with database_module._MigrationLock(lock_path, timeout=5.0):
        worker = threading.Thread(target=_attempt)
        worker.start()
        worker.join(timeout=10)

    assert worker.is_alive() is False
    assert "Timed out waiting for the database migration lock" in str(
        outcome.get("error", "")
    )
    assert not target.exists()
    assert source.exists()


def test_hot_rollback_journal_fails_closed(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    journal = Path(f"{source}-journal")
    journal.write_bytes(b"hot-journal")
    target = tmp_path / "target" / "sentinel_v4.db"

    with pytest.raises(MigrationError, match="rollback journal"):
        migrate_database_file(source, target)

    assert journal.read_bytes() == b"hot-journal"
    assert source.exists()
    assert not target.exists()


def test_permission_failure_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)

    def _denied(_path: Path) -> sqlite3.Connection:
        raise PermissionError("simulated access denial")

    monkeypatch.setattr(database_module, "_open_source_readonly", _denied)
    target = tmp_path / "target" / "sentinel_v4.db"

    with pytest.raises(MigrationError):
        migrate_database_file(source, target)

    assert not target.exists()
    assert source.exists()


def test_foreign_key_violation_fails_closed(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    conn = sqlite3.connect(str(source))
    try:
        conn.execute("CREATE TABLE parent (id INTEGER PRIMARY KEY)")
        conn.execute(
            "CREATE TABLE child (pid INTEGER REFERENCES parent(id))"
        )
        conn.execute("INSERT INTO child (pid) VALUES (99)")
        conn.commit()
    finally:
        conn.close()

    target = tmp_path / "target" / "sentinel_v4.db"
    with pytest.raises(MigrationError, match="Foreign-key"):
        migrate_database_file(source, target)

    assert source.exists()
    assert not target.exists()


def test_restart_after_successful_migration(tmp_path: Path) -> None:
    source = tmp_path / "legacy" / "sentinel_v4.db"
    source.parent.mkdir(parents=True)
    _seed_source(source)
    target = tmp_path / "target" / "sentinel_v4.db"
    migrate_database_file(source, target)

    first = SQLiteDatabase(target)
    try:
        first.initialize()
        assert first.get_schema_version() == SCHEMA_VERSION
    finally:
        first.close()

    second = SQLiteDatabase(target)
    try:
        second.initialize()
        assert second.get_schema_version() == SCHEMA_VERSION
        valid, checked, _ = SQLiteAuditLogger(second).verify_chain()
        assert valid is True
        assert checked == 3
    finally:
        second.close()


def test_startup_migration_preserves_legacy_database_and_sidecars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy = tmp_path / "legacy" / "data_v4" / "sentinel_v4.db"
    legacy.parent.mkdir(parents=True)
    _seed_source(legacy)

    writer = sqlite3.connect(str(legacy), isolation_level=None)
    try:
        writer.execute("PRAGMA journal_mode = WAL")
        writer.execute("CREATE TABLE legacy_marker (value TEXT)")
        writer.execute("INSERT INTO legacy_marker VALUES ('legacy')")
        journal = Path(f"{legacy}-journal")
        journal.write_bytes(b"")
        assert Path(f"{legacy}-wal").exists()
        assert Path(f"{legacy}-shm").exists()
        assert journal.exists()

        target = tmp_path / "programdata" / "SentinelV4" / "data_v4" / "sentinel_v4.db"
        monkeypatch.setattr(dependencies, "LEGACY_DB_PATH", legacy)
        monkeypatch.setattr(
            dependencies, "default_database_path", lambda: target
        )

        dependencies._migrate_legacy_database(target)

        assert target.exists()
        assert legacy.exists()
        assert Path(f"{legacy}-wal").exists()
        assert Path(f"{legacy}-shm").exists()
        assert journal.exists()
    finally:
        writer.close()


def test_custom_database_path_does_not_trigger_legacy_migration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legacy = tmp_path / "legacy" / "data_v4" / "sentinel_v4.db"
    legacy.parent.mkdir(parents=True)
    _seed_source(legacy)

    target = tmp_path / "custom" / "custom.db"
    monkeypatch.setattr(dependencies, "LEGACY_DB_PATH", legacy)
    monkeypatch.setattr(
        dependencies, "default_database_path", lambda: tmp_path / "other" / "default.db"
    )

    dependencies._migrate_legacy_database(target)

    assert not target.exists()
    assert legacy.exists()
