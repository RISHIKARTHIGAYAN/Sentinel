"""SQLite database connection, schema versioning, and transaction management."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import os
from pathlib import Path
import sqlite3
import threading
import time
from urllib.parse import quote
from uuid import uuid4

SCHEMA_VERSION = 8


class DatabaseError(RuntimeError):
    """Base error for Sentinel V4 SQLite persistence."""


class DatabaseCorruptionError(DatabaseError):
    """Raised when an existing SQLite database fails integrity checks."""


class MigrationError(DatabaseError):
    """Raised when schema migration or version verification fails."""


DATABASE_SIDECAR_SUFFIXES = ("", "-wal", "-shm", "-journal")

_MIGRATION_LOCK_TIMEOUT_SECONDS = 30.0
_MIGRATION_LOCK_POLL_SECONDS = 0.05
_REPARSE_POINT_ATTR = 0x0400
_PROCESS_MIGRATION_LOCK = threading.Lock()


def _quote_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def _is_symlink_or_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT_ATTR)


def _assert_no_reparse_chain(path: Path) -> None:
    candidate = Path(os.path.abspath(os.fspath(path)))
    if (candidate.exists() or candidate.is_symlink()) and _is_symlink_or_reparse_point(
        candidate
    ):
        raise MigrationError("Refusing symlink or reparse-point database path")
    for ancestor in candidate.parents:
        if (ancestor.exists() or ancestor.is_symlink()) and _is_symlink_or_reparse_point(
            ancestor
        ):
            raise MigrationError(
                "Refusing database path under a symlink or reparse-point ancestor"
            )


def _readonly_uri(path: Path) -> str:
    text = Path(os.path.abspath(os.fspath(path))).as_posix()
    return "file:" + quote(text, safe="/:") + "?mode=ro"


def _sidecar_paths(database_path: Path) -> tuple[Path, ...]:
    return tuple(Path(f"{database_path}{suffix}") for suffix in DATABASE_SIDECAR_SUFFIXES)


def _cleanup_attempt_artifacts(database_path: Path) -> None:
    for candidate in _sidecar_paths(database_path):
        try:
            candidate.unlink(missing_ok=True)
        except OSError:
            pass


class _MigrationLock:
    """Cross-process advisory lock serializing migration for one destination."""

    def __init__(self, path: Path, timeout: float | None = None) -> None:
        self._path = path
        self._timeout = (
            _MIGRATION_LOCK_TIMEOUT_SECONDS if timeout is None else timeout
        )
        self._handle = None

    def __enter__(self) -> _MigrationLock:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            _assert_no_reparse_chain(self._path)
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self._path), flags, 0o600)
            try:
                self._handle = os.fdopen(fd, "r+b")
            except Exception:
                os.close(fd)
                raise
        except OSError as exc:
            raise MigrationError(
                "Unable to create the database migration lock"
            ) from exc
        if os.name == "nt":
            try:
                self._handle.seek(0, os.SEEK_END)
                if self._handle.tell() == 0:
                    self._handle.write(b"\0")
                    self._handle.flush()
            except OSError as exc:
                self._handle.close()
                self._handle = None
                raise MigrationError(
                    "Unable to initialize the database migration lock"
                ) from exc
        deadline = time.monotonic() + self._timeout
        while True:
            try:
                self._lock()
                return self
            except OSError:
                if time.monotonic() >= deadline:
                    self._handle.close()
                    self._handle = None
                    raise MigrationError(
                        "Timed out waiting for the database migration lock"
                    )
                time.sleep(_MIGRATION_LOCK_POLL_SECONDS)

    def _lock(self) -> None:
        assert self._handle is not None
        if os.name == "nt":
            import msvcrt

            self._handle.seek(0)
            msvcrt.locking(self._handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(self) -> None:
        assert self._handle is not None
        if os.name == "nt":
            import msvcrt

            self._handle.seek(0)
            msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._handle is None:
            return
        try:
            self._unlock()
        except OSError:
            pass
        finally:
            self._handle.close()
            self._handle = None


@dataclass(frozen=True)
class _DatabaseSnapshot:
    schema_version: int | None
    schema_objects: tuple[tuple[str, str, str, str | None], ...]
    tables: dict[str, tuple[tuple[str, str, int, str | None, int], ...]]
    rows: dict[str, Counter[tuple[object, ...]]]


def _source_has_hot_journal(path: Path) -> bool:
    journal = Path(f"{path}-journal")
    try:
        stat_result = os.lstat(journal)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise MigrationError(
            "Unable to inspect the source rollback journal safely"
        ) from exc
    _assert_no_reparse_chain(journal)
    return stat_result.st_size > 0


def _open_source_readonly(path: Path) -> sqlite3.Connection:
    _assert_no_reparse_chain(path)
    for suffix in DATABASE_SIDECAR_SUFFIXES[1:]:
        sidecar = Path(f"{path}{suffix}")
        if sidecar.exists() or sidecar.is_symlink():
            _assert_no_reparse_chain(sidecar)
    if _source_has_hot_journal(path):
        raise MigrationError(
            "Source database has an uncommitted rollback journal; refusing to "
            "read a potentially inconsistent snapshot"
        )
    conn = sqlite3.connect(
        _readonly_uri(path),
        uri=True,
        timeout=_MIGRATION_LOCK_TIMEOUT_SECONDS,
        isolation_level=None,
        check_same_thread=False,
    )
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        conn.execute(
            f"PRAGMA busy_timeout = {int(_MIGRATION_LOCK_TIMEOUT_SECONDS * 1000)}"
        )
    except Exception:
        conn.close()
        raise
    return conn


def _check_integrity(conn: sqlite3.Connection, label: str) -> None:
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
    except sqlite3.DatabaseError as exc:
        raise DatabaseCorruptionError(
            f"SQLite database failed integrity validation: {label}"
        ) from exc
    if row is None or str(row[0]).lower() != "ok":
        raise DatabaseCorruptionError(
            f"SQLite database failed integrity validation: {label}"
        )


def _check_foreign_keys(conn: sqlite3.Connection, label: str) -> None:
    try:
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    except sqlite3.DatabaseError as exc:
        raise MigrationError(f"Unable to verify foreign keys: {label}") from exc
    if violations:
        raise MigrationError(f"Foreign-key integrity violation detected: {label}")


def _schema_version(conn: sqlite3.Connection) -> int | None:
    try:
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS current_version FROM schema_migrations"
        ).fetchone()
    except sqlite3.OperationalError:
        return None
    return int(row[0]) if row is not None else None


def _user_tables(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    ).fetchall()
    return [str(row[0]) for row in rows]


def _schema_objects(
    conn: sqlite3.Connection,
) -> tuple[tuple[str, str, str, str | None], ...]:
    rows = conn.execute(
        "SELECT type, name, tbl_name, sql FROM sqlite_master "
        "WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    ).fetchall()
    return tuple(
        (
            str(row[0]),
            str(row[1]),
            str(row[2]),
            None if row[3] is None else str(row[3]),
        )
        for row in rows
    )


def _table_columns(
    conn: sqlite3.Connection, table: str
) -> tuple[tuple[str, str, int, str | None, int], ...]:
    rows = conn.execute(
        f"PRAGMA table_info({_quote_identifier(table)})"
    ).fetchall()
    return tuple(
        (
            str(row[1]),
            str(row[2]),
            int(row[3]),
            None if row[4] is None else str(row[4]),
            int(row[5]),
        )
        for row in rows
    )


def _fetch_rows(
    conn: sqlite3.Connection, table: str, columns: list[str]
) -> list[tuple[object, ...]]:
    if not columns:
        return []
    select = ", ".join(_quote_identifier(column) for column in columns)
    rows = conn.execute(
        f"SELECT {select} FROM {_quote_identifier(table)}"
    ).fetchall()
    return [tuple(row) for row in rows]


def _capture_snapshot(conn: sqlite3.Connection) -> _DatabaseSnapshot:
    tables: dict[str, tuple[tuple[str, str, int, str | None, int], ...]] = {}
    rows: dict[str, Counter[tuple[object, ...]]] = {}
    for table in _user_tables(conn):
        columns = _table_columns(conn, table)
        tables[table] = columns
        rows[table] = Counter(
            _fetch_rows(conn, table, [column[0] for column in columns])
        )
    return _DatabaseSnapshot(
        schema_version=_schema_version(conn),
        schema_objects=_schema_objects(conn),
        tables=tables,
        rows=rows,
    )


def _assert_identical_copy(
    snapshot: _DatabaseSnapshot, conn: sqlite3.Connection
) -> None:
    if _schema_objects(conn) != snapshot.schema_objects:
        raise MigrationError(
            "Migrated database schema structure does not match the source"
        )
    destination_tables = set(_user_tables(conn))
    if destination_tables != set(snapshot.tables):
        raise MigrationError(
            "Migrated database table set does not match the source"
        )
    for table, columns in snapshot.tables.items():
        if _table_columns(conn, table) != columns:
            raise MigrationError(
                f"Migrated database schema for table {table!r} does not match the source"
            )
        destination_rows = Counter(
            _fetch_rows(conn, table, [column[0] for column in columns])
        )
        expected_rows = snapshot.rows[table]
        if sum(destination_rows.values()) != sum(expected_rows.values()):
            raise MigrationError(
                f"Migrated database record count mismatch for table {table!r}"
            )
        if destination_rows != expected_rows:
            raise MigrationError(
                f"Migrated database record-level mismatch for table {table!r}"
            )


def _assert_upgraded_destination(
    database: SQLiteDatabase, snapshot: _DatabaseSnapshot
) -> None:
    database.initialize()
    with database.read_connection() as conn:
        version = _schema_version(conn)
        if version != SCHEMA_VERSION:
            raise MigrationError(
                f"Migrated database schema version {version} does not match "
                f"expected {SCHEMA_VERSION}"
            )
        destination_tables = set(_user_tables(conn))
        missing = set(snapshot.tables) - destination_tables
        if missing:
            raise MigrationError(
                "Migrated database is missing source tables: "
                + ", ".join(sorted(missing))
            )
        source_objects = {(item[0], item[1]) for item in snapshot.schema_objects}
        destination_objects = {
            (item[0], item[1]) for item in _schema_objects(conn)
        }
        missing_objects = source_objects - destination_objects
        if missing_objects:
            raise MigrationError(
                "Migrated database is missing source schema objects: "
                + ", ".join(sorted(f"{kind}:{name}" for kind, name in missing_objects))
            )
        for table, columns in snapshot.tables.items():
            source_columns = [column[0] for column in columns]
            destination_columns = {
                column[0] for column in _table_columns(conn, table)
            }
            if not set(source_columns) <= destination_columns:
                raise MigrationError(
                    f"Migrated database lost columns for table {table!r}"
                )
            destination_rows = Counter(
                _fetch_rows(conn, table, source_columns)
            )
            if table == "schema_migrations":
                if snapshot.rows[table] - destination_rows:
                    raise MigrationError(
                        "Migrated database lost schema migration history"
                    )
            elif destination_rows != snapshot.rows[table]:
                raise MigrationError(
                    f"Migrated database record-level mismatch after schema "
                    f"upgrade for table {table!r}"
                )
        _check_integrity(conn, "destination")
        _check_foreign_keys(conn, "destination")

    from sentinel_v4.persistence.audit_logger import SQLiteAuditLogger

    valid, checked, broken_seq = SQLiteAuditLogger(database).verify_chain()
    if not valid:
        raise MigrationError(
            "Migrated database audit-chain verification failed"
            + (f" at sequence {broken_seq}" if broken_seq is not None else "")
        )


def _finalize_wal(database_path: Path) -> None:
    conn = sqlite3.connect(
        str(database_path),
        timeout=_MIGRATION_LOCK_TIMEOUT_SECONDS,
        isolation_level=None,
    )
    try:
        conn.execute(
            f"PRAGMA busy_timeout = {int(_MIGRATION_LOCK_TIMEOUT_SECONDS * 1000)}"
        )
        checkpoint = conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        if checkpoint is not None and int(checkpoint[0]) != 0:
            raise MigrationError(
                "Unable to checkpoint the migrated database WAL safely"
            )
        mode_row = conn.execute("PRAGMA journal_mode = DELETE").fetchone()
        if mode_row is None or str(mode_row[0]).lower() != "delete":
            raise MigrationError(
                "Unable to finalize the migrated database journal mode"
            )
    finally:
        conn.close()


def _assert_no_destination_sidecars(target_path: Path) -> None:
    for sidecar in _sidecar_paths(target_path)[1:]:
        if sidecar.exists() or sidecar.is_symlink():
            raise MigrationError(
                "Destination has pre-existing SQLite sidecar files; refusing to publish"
            )


def _publish_database(temp_path: Path, target_path: Path) -> None:
    _assert_no_destination_sidecars(target_path)
    try:
        os.link(str(temp_path), str(target_path))
    except FileExistsError as exc:
        raise MigrationError(
            "Destination database already exists; refusing to overwrite"
        ) from exc
    except OSError as exc:
        raise MigrationError(
            "Unable to publish the migrated database atomically"
        ) from exc
    _cleanup_attempt_artifacts(temp_path)


def _run_migration(source_path: Path, temp_path: Path, target_path: Path) -> None:
    source_conn: sqlite3.Connection | None = None
    temp_conn: sqlite3.Connection | None = None
    try:
        source_conn = _open_source_readonly(source_path)
        source_conn.execute("BEGIN")
        _check_integrity(source_conn, "source")
        _check_foreign_keys(source_conn, "source")
        snapshot = _capture_snapshot(source_conn)

        temp_conn = sqlite3.connect(
            str(temp_path),
            timeout=_MIGRATION_LOCK_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        if os.name != "nt":
            os.chmod(temp_path, 0o600)
        source_conn.backup(temp_conn)
        temp_conn.close()
        temp_conn = None
        source_conn.execute("COMMIT")
        source_conn.close()
        source_conn = None

        copied_conn = sqlite3.connect(
            _readonly_uri(temp_path),
            uri=True,
            timeout=_MIGRATION_LOCK_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        try:
            _check_integrity(copied_conn, "copy")
            _check_foreign_keys(copied_conn, "copy")
            _assert_identical_copy(snapshot, copied_conn)
        finally:
            copied_conn.close()

        database = SQLiteDatabase(temp_path)
        try:
            _assert_upgraded_destination(database, snapshot)
        finally:
            database.close()

        _finalize_wal(temp_path)

        final_conn = sqlite3.connect(
            _readonly_uri(temp_path),
            uri=True,
            timeout=_MIGRATION_LOCK_TIMEOUT_SECONDS,
            isolation_level=None,
        )
        try:
            _check_integrity(final_conn, "final")
            _check_foreign_keys(final_conn, "final")
            if _schema_version(final_conn) != SCHEMA_VERSION:
                raise MigrationError(
                    "Final migrated database schema version is not current"
                )
        finally:
            final_conn.close()

        _publish_database(temp_path, target_path)
    except MigrationError:
        raise
    except (sqlite3.DatabaseError, OSError) as exc:
        raise MigrationError(
            "Database migration failed; the source database was preserved"
        ) from exc
    finally:
        if temp_conn is not None:
            temp_conn.close()
        if source_conn is not None:
            try:
                source_conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            source_conn.close()


def migrate_database_file(source: Path, target: Path) -> None:
    """Copy and upgrade a SQLite database without ever modifying the source.

    The source is opened read-only, validated, and copied through SQLite's online
    backup API into a temporary file in the destination directory. The copy is
    checked for schema and record-level equivalence, upgraded, re-validated, and
    only then published atomically. An existing destination is never replaced and
    the source database and sidecar files are never deleted or modified.
    """
    source_path = Path(source)
    target_path = Path(target)
    if not source_path.exists():
        raise MigrationError("Source database does not exist for migration")
    if not source_path.is_file():
        raise MigrationError("Source database is not a regular file")
    _assert_no_reparse_chain(source_path)
    _assert_no_reparse_chain(target_path.parent)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    _assert_no_reparse_chain(target_path.parent)
    if target_path.exists():
        raise MigrationError(
            "Destination database already exists; refusing to overwrite"
        )
    if source_path.resolve() == target_path.resolve():
        raise MigrationError("Source and destination database paths must differ")

    lock_path = target_path.parent / f".{target_path.name}.migration.lock"
    with _PROCESS_MIGRATION_LOCK:
        with _MigrationLock(lock_path):
            if target_path.exists():
                raise MigrationError(
                    "Destination database already exists; refusing to overwrite"
                )
            _assert_no_destination_sidecars(target_path)
            temp_path = target_path.parent / (
                f".{target_path.name}.{os.getpid()}.{uuid4().hex}.migrating.tmp"
            )
            try:
                _run_migration(source_path, temp_path, target_path)
            except BaseException:
                _cleanup_attempt_artifacts(temp_path)
                raise


class SQLiteDatabase:
    """Local-first SQLite manager with WAL mode, foreign keys, and explicit transactions."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        busy_timeout_ms: int = 5000,
    ) -> None:
        if busy_timeout_ms <= 0:
            raise ValueError("busy_timeout_ms must be positive")
        self._is_memory = str(db_path) == ":memory:"
        self._db_path = Path(db_path) if not self._is_memory else Path(":memory:")
        self._busy_timeout_ms = busy_timeout_ms
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._post_commit_callbacks: list[Callable[[], None]] = []

    @property
    def db_path(self) -> Path:
        return self._db_path

    def connect(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn

        if not self._is_memory:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        try:
            conn = sqlite3.connect(
                ":memory:" if self._is_memory else str(self._db_path),
                timeout=self._busy_timeout_ms / 1000.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute(f"PRAGMA busy_timeout = {int(self._busy_timeout_ms)}")
            if not self._is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.execute("PRAGMA synchronous = FULL")

            row = conn.execute("PRAGMA quick_check").fetchone()
            if row is None or row[0] != "ok":
                conn.close()
                raise DatabaseCorruptionError("SQLite database failed integrity check")
        except DatabaseError:
            raise
        except sqlite3.DatabaseError as exc:
            raise DatabaseCorruptionError("SQLite database is corrupted or unreadable") from exc
        except OSError as exc:
            raise DatabaseError("Unable to open SQLite database") from exc

        self._conn = conn
        return conn

    def initialize(self) -> None:
        """Initialize schema and apply forward migrations atomically."""
        with self.transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS current_version FROM schema_migrations"
            ).fetchone()
            current_version = int(row["current_version"]) if row is not None else 0

            if current_version > SCHEMA_VERSION:
                raise MigrationError(
                    f"Unsupported future schema version {current_version} (max {SCHEMA_VERSION})"
                )

            if current_version < 1:
                self._migrate_to_v1(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (1, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 2:
                self._migrate_to_v2(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (2, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 3:
                self._migrate_to_v3(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (3, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 4:
                self._migrate_to_v4(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (4, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 5:
                self._migrate_to_v5(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (5, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 6:
                self._migrate_to_v6(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (6, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 7:
                self._migrate_to_v7(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (7, datetime.now(timezone.utc).isoformat()),
                )

            if current_version < 8:
                self._migrate_to_v8(conn)
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (8, datetime.now(timezone.utc).isoformat()),
                )

    def _migrate_to_v1(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                seq INTEGER PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision TEXT,
                reason_code TEXT,
                execution_status TEXT,
                details_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_session ON audit_events(session_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_events_request ON audit_events(request_id)"
        )

    def _migrate_to_v2(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                approval_nonce TEXT NOT NULL,
                request_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                arguments_json TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                decided_by TEXT,
                decided_at TEXT,
                consumed_at TEXT
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approvals_session ON approvals(session_id)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status)"
        )

    def _migrate_to_v3(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                subject_id TEXT NOT NULL,
                role TEXT NOT NULL,
                owner_principal TEXT NOT NULL DEFAULT 'proposer',
                workspace_root TEXT NOT NULL,
                allowed_tools_json TEXT NOT NULL,
                tainted INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """
        )

    def _migrate_to_v4(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS browser_sessions (
                session_id_hash TEXT PRIMARY KEY,
                principal_id TEXT NOT NULL,
                scopes_json TEXT NOT NULL,
                csrf_token_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_browser_sessions_expires ON browser_sessions(expires_at)"
        )

    def _migrate_to_v5(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login_at TEXT
            )
            """
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username ON users(username)"
        )
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(browser_sessions)").fetchall()
        }
        if "username" not in cols:
            conn.execute(
                "ALTER TABLE browser_sessions ADD COLUMN username TEXT NOT NULL DEFAULT ''"
            )

    def _migrate_to_v6(self, conn: sqlite3.Connection) -> None:
        """Bind browser sessions to stable user_id while preserving all existing rows.

        Legacy sessions are only associated when their stored username resolves to
        exactly one account. Sessions created before usernames were recorded, or
        whose username no longer resolves, remain unbound and are rejected
        fail-closed by cookie authentication.
        """
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(browser_sessions)").fetchall()
        }
        if "user_id" not in cols:
            conn.execute("ALTER TABLE browser_sessions ADD COLUMN user_id TEXT")

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_browser_sessions_user ON browser_sessions(user_id)"
        )
        conn.execute(
            """
            UPDATE browser_sessions
            SET user_id = (
                SELECT u.user_id
                FROM users AS u
                WHERE u.username = browser_sessions.username
            )
            WHERE user_id IS NULL
              AND username IS NOT NULL
              AND username != ''
              AND (
                  SELECT COUNT(*)
                  FROM users AS u
                  WHERE u.username = browser_sessions.username
              ) = 1
            """
        )

    def _migrate_to_v7(self, conn: sqlite3.Connection) -> None:
        """Add persistent authentication abuse-control state without touching audit history."""
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_login_limits (
                scope TEXT NOT NULL CHECK (scope IN ('account', 'client')),
                key_hash TEXT NOT NULL,
                window_started_at TEXT NOT NULL,
                attempt_count INTEGER NOT NULL CHECK (attempt_count >= 0),
                expires_at TEXT NOT NULL,
                PRIMARY KEY (scope, key_hash)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_auth_login_limits_expires
            ON auth_login_limits(expires_at)
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_audit_throttle (
                scope TEXT NOT NULL CHECK (scope IN ('session', 'client')),
                key_hash TEXT NOT NULL,
                reason TEXT NOT NULL,
                window_started_at TEXT NOT NULL,
                last_emitted_at TEXT NOT NULL,
                suppressed_count INTEGER NOT NULL DEFAULT 0
                    CHECK (suppressed_count >= 0),
                expires_at TEXT NOT NULL,
                PRIMARY KEY (scope, key_hash, reason)
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_auth_audit_throttle_expires
            ON auth_audit_throttle(expires_at)
            """
        )

    def _migrate_to_v8(self, conn: sqlite3.Connection) -> None:
        """Add elevated-session lifecycle metadata without altering existing rows."""
        cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(sessions)").fetchall()
        }
        if "expires_at" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN expires_at TEXT")
        if "revoked_at" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN revoked_at TEXT")
        if "elevated" not in cols:
            conn.execute(
                "ALTER TABLE sessions ADD COLUMN elevated INTEGER NOT NULL DEFAULT 0"
            )
        if "elevated_by" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN elevated_by TEXT")
        if "elevated_at" not in cols:
            conn.execute("ALTER TABLE sessions ADD COLUMN elevated_at TEXT")
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_sessions_expires
            ON sessions(expires_at)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_sessions_revoked
            ON sessions(revoked_at)
            """
        )

    def get_schema_version(self) -> int:
        with self._lock:
            conn = self.connect()
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS current_version FROM schema_migrations"
            ).fetchone()
            return int(row["current_version"]) if row is not None else 0

    @contextmanager
    def read_connection(self) -> Iterator[sqlite3.Connection]:
        """Acquire the database lock for consistent, deadlock-free read queries."""
        with self._lock:
            yield self.connect()

    def add_post_commit_callback(self, callback: Callable[[], None]) -> None:
        """Register a callback to run after the current transaction commits."""
        if not callable(callback):
            raise TypeError("callback must be callable")
        self._post_commit_callbacks.append(callback)

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Execute a block inside an explicit BEGIN IMMEDIATE transaction."""
        with self._lock:
            conn = self.connect()
            self._post_commit_callbacks.clear()
            committed = False
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
                committed = True
            except Exception:
                self._post_commit_callbacks.clear()
                if not committed:
                    try:
                        conn.execute("ROLLBACK")
                    except sqlite3.Error:
                        pass
                raise
            callbacks = list(self._post_commit_callbacks)
            self._post_commit_callbacks.clear()
            for callback in callbacks:
                callback()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                finally:
                    self._conn = None
