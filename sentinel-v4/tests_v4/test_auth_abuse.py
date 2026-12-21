"""Phase 4C.3.3 tests for persistent authentication abuse controls."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import pytest

from sentinel_v4.api.auth_abuse import (
    AUDIT_SUMMARY_EVENT_TYPE,
    AuthAbusePersistenceError,
    LoginRateLimited,
    LoginReservation,
    SQLiteAuditThrottle,
    SQLiteLoginRateLimiter,
    audit_client_key,
    login_account_key,
    login_client_key,
)
from sentinel_v4.persistence import SQLiteAuditLogger, SQLiteDatabase

_NOW = datetime(2026, 11, 29, 12, 0, tzinfo=timezone.utc)


class _MutableClock:
    def __init__(self, value: datetime = _NOW) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += timedelta(seconds=seconds)


def _make_db(tmp_path: Path, name: str = "auth.db") -> SQLiteDatabase:
    db = SQLiteDatabase(tmp_path / name)
    db.initialize()
    return db


def _row_counts(db: SQLiteDatabase) -> dict[tuple[str, str], int]:
    with db.read_connection() as conn:
        rows = conn.execute(
            "SELECT scope, key_hash, attempt_count FROM auth_login_limits"
        ).fetchall()
    return {
        (str(row["scope"]), str(row["key_hash"])): int(row["attempt_count"])
        for row in rows
    }


def _throttle_rows(db: SQLiteDatabase) -> list[sqlite3.Row]:
    with db.read_connection() as conn:
        return conn.execute(
            """
            SELECT scope, key_hash, reason, window_started_at,
                   last_emitted_at, suppressed_count, expires_at
            FROM auth_audit_throttle
            ORDER BY scope, key_hash, reason
            """
        ).fetchall()


def test_login_limiter_thresholds_and_account_isolation(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())
        account_a = login_account_key("sentinel_admin")
        account_b = login_account_key("sentinel_approver")
        client = login_client_key("127.0.0.1")

        for _ in range(5):
            limiter.reserve(account_key=account_a, client_key=client)

        with pytest.raises(LoginRateLimited) as exc:
            limiter.reserve(account_key=account_a, client_key=client)
        assert 1 <= exc.value.retry_after <= 61

        # Account B is still allowed while account A is limited.
        limiter.reserve(account_key=account_b, client_key=client)

        counts = _row_counts(db)
        assert counts[("account", account_a)] == 5
        assert counts[("account", account_b)] == 1
        assert counts[("client", client)] == 6
    finally:
        db.close()


def test_login_limiter_client_threshold(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())
        client = login_client_key("127.0.0.1")

        for index in range(20):
            limiter.reserve(
                account_key=login_account_key(f"user_{index:03d}"),
                client_key=client,
            )

        with pytest.raises(LoginRateLimited):
            limiter.reserve(
                account_key=login_account_key("user_999"),
                client_key=client,
            )

        counts = _row_counts(db)
        assert counts[("client", client)] == 20
        assert sum(1 for scope, _ in counts if scope == "account") == 20
    finally:
        db.close()


def test_login_limiter_success_resets_account_and_refunds_one_client(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())
        account_a = login_account_key("sentinel_admin")
        account_b = login_account_key("sentinel_approver")
        client = login_client_key("127.0.0.1")

        reservation_a = limiter.reserve(account_key=account_a, client_key=client)
        for _ in range(3):
            limiter.reserve(account_key=account_a, client_key=client)
        limiter.reserve(account_key=account_b, client_key=client)
        assert _row_counts(db)[("client", client)] == 5

        limiter.record_success(
            account_key=account_a,
            client_key=client,
            reservation=reservation_a,
        )

        counts = _row_counts(db)
        assert ("account", account_a) not in counts
        assert counts[("account", account_b)] == 1
        assert counts[("client", client)] == 4

        for _ in range(5):
            limiter.reserve(account_key=account_a, client_key=client)
        with pytest.raises(LoginRateLimited):
            limiter.reserve(account_key=account_a, client_key=client)
    finally:
        db.close()


def test_successful_late_arrival_does_not_refund_next_window_reservation(
    tmp_path: Path,
) -> None:
    """A success must refund only its own reservation, never a later window's."""
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        limiter = SQLiteLoginRateLimiter(db, clock=clock)
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        reservation_a = limiter.reserve(account_key=account, client_key=client)
        clock.advance(61)
        reservation_b = limiter.reserve(account_key=account, client_key=client)

        limiter.record_success(account_key=account, client_key=client, reservation=reservation_a)

        counts = _row_counts(db)
        assert ("client", client) in counts
        assert counts[("client", client)] == 1
        assert ("account", account) in counts
        assert counts[("account", account)] == 1
    finally:
        db.close()


def test_successful_reservation_refunds_only_its_own_window(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        reservation = limiter.reserve(account_key=account, client_key=client)
        limiter.record_success(account_key=account, client_key=client, reservation=reservation)

        counts = _row_counts(db)
        assert ("account", account) not in counts
        assert ("client", client) not in counts
    finally:
        db.close()


def test_late_success_across_new_windows_does_not_decrement_new_reservations(
    tmp_path: Path,
) -> None:
    """A late success must never decrement reservations from newer windows."""
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        limiter = SQLiteLoginRateLimiter(db, clock=clock)
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        reservation_a = limiter.reserve(account_key=account, client_key=client)
        clock.advance(61)
        reservation_b = limiter.reserve(account_key=account, client_key=client)
        reservation_c = limiter.reserve(account_key=account, client_key=client)

        limiter.record_success(
            account_key=account,
            client_key=client,
            reservation=reservation_a,
        )

        counts = _row_counts(db)
        assert ("account", account) in counts
        assert counts[("account", account)] == 2
        assert ("client", client) in counts
        assert counts[("client", client)] == 2
    finally:
        db.close()


def test_login_reservation_tracks_independent_account_and_client_window_starts(
    tmp_path: Path,
) -> None:
    """Account and client buckets may open windows at different instants."""
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        limiter = SQLiteLoginRateLimiter(db, clock=clock)
        account_a = login_account_key("sentinel_admin")
        account_b = login_account_key("sentinel_approver")
        client = login_client_key("127.0.0.1")

        reservation_a = limiter.reserve(account_key=account_a, client_key=client)
        assert reservation_a.account_window_started_at == _NOW
        assert reservation_a.client_window_started_at == _NOW

        clock.advance(30)
        reservation_b = limiter.reserve(account_key=account_b, client_key=client)
        assert (
            reservation_b.account_window_started_at
            > reservation_b.client_window_started_at
        )

        limiter.reserve(account_key=account_b, client_key=client)
        limiter.record_success(
            account_key=account_b,
            client_key=client,
            reservation=reservation_b,
        )

        counts = _row_counts(db)
        assert ("account", account_b) not in counts
        assert counts[("client", client)] == 2
        assert counts[("account", account_a)] == 1
    finally:
        db.close()


def test_success_only_modifies_still_matching_window_bucket(tmp_path: Path) -> None:
    """Success must leave buckets that already moved into a newer window alone."""
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        limiter = SQLiteLoginRateLimiter(db, clock=clock)
        account_a = login_account_key("sentinel_admin")
        account_b = login_account_key("sentinel_approver")
        client = login_client_key("127.0.0.1")

        limiter.reserve(account_key=account_a, client_key=client)
        clock.advance(30)
        reservation_b = limiter.reserve(account_key=account_b, client_key=client)
        assert (
            reservation_b.account_window_started_at > reservation_b.client_window_started_at
        )

        limiter.record_success(
            account_key=account_b,
            client_key=client,
            reservation=reservation_b,
        )

        counts = _row_counts(db)
        assert ("account", account_b) not in counts
        assert counts[("client", client)] == 1
        assert counts[("account", account_a)] == 1
    finally:
        db.close()


def test_login_limiter_window_expiration_and_cleanup(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        limiter = SQLiteLoginRateLimiter(db, clock=clock)
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        for _ in range(5):
            limiter.reserve(account_key=account, client_key=client)
        with pytest.raises(LoginRateLimited):
            limiter.reserve(account_key=account, client_key=client)

        clock.advance(61)
        limiter.reserve(account_key=account, client_key=client)

        counts = _row_counts(db)
        assert counts[("account", account)] == 1
        assert counts[("client", client)] == 1
    finally:
        db.close()


def test_login_limiter_restart_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "restart.db"
    clock = _MutableClock()

    db1 = SQLiteDatabase(db_path)
    db1.initialize()
    limiter1 = SQLiteLoginRateLimiter(db1, clock=clock)
    account = login_account_key("sentinel_admin")
    client = login_client_key("127.0.0.1")
    for _ in range(5):
        limiter1.reserve(account_key=account, client_key=client)
    db1.close()

    db2 = SQLiteDatabase(db_path)
    db2.initialize()
    try:
        limiter2 = SQLiteLoginRateLimiter(db2, clock=clock)
        with pytest.raises(LoginRateLimited):
            limiter2.reserve(account_key=account, client_key=client)
    finally:
        db2.close()


def test_login_limiter_invalid_username_uses_shared_bucket() -> None:
    invalid_one = login_account_key("BAD USERNAME!")
    invalid_two = login_account_key("another bad username")
    valid = login_account_key("sentinel_admin")

    assert invalid_one == invalid_two
    assert invalid_one != valid
    assert len(invalid_one) == 64
    assert "BAD USERNAME" not in invalid_one
    assert "sentinel_admin" not in valid


def test_login_limiter_keys_do_not_store_raw_identifiers() -> None:
    account_key = login_account_key("sentinel_admin")
    client_key = login_client_key("127.0.0.1")

    assert "sentinel_admin" not in account_key
    assert "127.0.0.1" not in client_key
    assert account_key != client_key
    assert len(account_key) == 64
    assert len(client_key) == 64


def test_login_limiter_concurrent_attempts(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        def _attempt(_index: int) -> bool:
            try:
                limiter.reserve(account_key=account, client_key=client)
                return True
            except LoginRateLimited:
                return False

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(_attempt, range(20)))

        assert sum(results) == 5
        assert results.count(False) == 15
        counts = _row_counts(db)
        assert counts[("account", account)] == 5
        assert counts[("client", client)] == 5
    finally:
        db.close()


def test_login_limiter_multiple_sqlite_connections(tmp_path: Path) -> None:
    db_path = tmp_path / "multi.db"
    databases = [SQLiteDatabase(db_path) for _ in range(4)]
    for database in databases:
        database.initialize()
    try:
        limiters = [
            SQLiteLoginRateLimiter(database, clock=_MutableClock())
            for database in databases
        ]
        account = login_account_key("sentinel_admin")
        client = login_client_key("127.0.0.1")

        def _attempt(index: int) -> bool:
            try:
                limiters[index % len(limiters)].reserve(
                    account_key=account,
                    client_key=client,
                )
                return True
            except LoginRateLimited:
                return False

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(_attempt, range(20)))

        assert sum(results) == 5
        counts = _row_counts(databases[0])
        assert counts[("account", account)] == 5
        assert counts[("client", client)] == 5
    finally:
        for database in databases:
            database.close()


def test_login_limiter_persistence_failure_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())

        def _boom():
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "transaction", _boom)
        with pytest.raises(AuthAbusePersistenceError):
            limiter.reserve(
                account_key=login_account_key("sentinel_admin"),
                client_key=login_client_key("127.0.0.1"),
            )
    finally:
        db.close()


def test_login_limiter_success_failure_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _make_db(tmp_path)
    try:
        limiter = SQLiteLoginRateLimiter(db, clock=_MutableClock())

        def _boom():
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "transaction", _boom)
        reservation = LoginReservation(
            account_key=login_account_key("sentinel_admin"),
            client_key=login_client_key("127.0.0.1"),
            account_window_started_at=_NOW,
            client_window_started_at=_NOW,
        )
        with pytest.raises(AuthAbusePersistenceError):
            limiter.record_success(
                account_key=login_account_key("sentinel_admin"),
                client_key=login_client_key("127.0.0.1"),
                reservation=reservation,
            )
    finally:
        db.close()

class _FailingAuditLogger:
    def log_event_in_tx(self, _conn, _event) -> None:
        raise RuntimeError("audit unavailable")


def test_audit_throttle_known_session_first_event_then_summary(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        audit_logger = SQLiteAuditLogger(db)
        throttle = SQLiteAuditThrottle(db, clock=clock)
        session_hash = "a" * 64
        details = {
            "auth_method": "cookie",
            "session_prefix": session_hash[:12],
            "reason": "expired_session",
        }

        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=session_hash,
            reason="expired_session",
            client_host="127.0.0.1",
            details=details,
        )
        events = audit_logger.list_events()
        assert len(events) == 1
        assert events[0].event_type == "browser_session_rejected"
        assert events[0].details["reason"] == "expired_session"
        assert "suppressed_count" not in events[0].details

        for _ in range(10):
            clock.advance(1)
            throttle.record_rejection(
                audit_logger=audit_logger,
                session_hash=session_hash,
                reason="expired_session",
                client_host="127.0.0.1",
                details=details,
            )

        assert len(audit_logger.list_events()) == 1
        rows = _throttle_rows(db)
        assert len(rows) == 1
        assert int(rows[0]["suppressed_count"]) == 10

        clock.advance(50)
        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=session_hash,
            reason="expired_session",
            client_host="127.0.0.1",
            details=details,
        )
        events = audit_logger.list_events()
        assert len(events) == 2
        assert events[1].event_type == AUDIT_SUMMARY_EVENT_TYPE
        assert events[1].details["suppressed_count"] == 11
        assert events[1].details["throttled"] is True

        rows = _throttle_rows(db)
        assert int(rows[0]["suppressed_count"]) == 0
    finally:
        db.close()


def test_audit_throttle_unknown_cookie_aggregates_by_client_host(
    tmp_path: Path,
) -> None:
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        audit_logger = SQLiteAuditLogger(db)
        throttle = SQLiteAuditThrottle(db, clock=clock)
        details = {"auth_method": "cookie", "reason": "unknown_session"}

        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=None,
            reason="unknown_session",
            client_host="127.0.0.1",
            details=details,
        )
        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=None,
            reason="unknown_session",
            client_host="127.0.0.1",
            details=details,
        )
        assert len(audit_logger.list_events()) == 1

        rows = _throttle_rows(db)
        assert len(rows) == 1
        assert rows[0]["scope"] == "client"
        assert rows[0]["key_hash"] == audit_client_key("127.0.0.1")
        assert "127.0.0.1" not in str(rows[0]["key_hash"])
        assert int(rows[0]["suppressed_count"]) == 1

        # A different client host gets its own immediate first event.
        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=None,
            reason="unknown_session",
            client_host="127.0.0.2",
            details=details,
        )
        # A different reason from the same host is independently throttled.
        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=None,
            reason="malformed_session",
            client_host="127.0.0.1",
            details={**details, "reason": "malformed_session"},
        )
        assert len(audit_logger.list_events()) == 3
        assert len(_throttle_rows(db)) == 3
    finally:
        db.close()


def test_audit_throttle_isolates_known_sessions(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        audit_logger = SQLiteAuditLogger(db)
        throttle = SQLiteAuditThrottle(db, clock=clock)
        session_a = "a" * 64
        session_b = "b" * 64

        for session_hash in (session_a, session_b):
            throttle.record_rejection(
                audit_logger=audit_logger,
                session_hash=session_hash,
                reason="expired_session",
                client_host="127.0.0.1",
                details={"reason": "expired_session"},
            )

        assert len(audit_logger.list_events()) == 2
        rows = _throttle_rows(db)
        assert {str(row["key_hash"]) for row in rows} == {session_a, session_b}

        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=session_a,
            reason="expired_session",
            client_host="127.0.0.1",
            details={"reason": "expired_session"},
        )
        assert len(audit_logger.list_events()) == 2
        rows = _throttle_rows(db)
        assert {
            str(row["key_hash"]): int(row["suppressed_count"]) for row in rows
        } == {session_a: 1, session_b: 0}
    finally:
        db.close()


def test_audit_throttle_window_expiry_resets_first_event(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        clock = _MutableClock()
        audit_logger = SQLiteAuditLogger(db)
        throttle = SQLiteAuditThrottle(db, clock=clock)
        session_hash = "a" * 64

        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=session_hash,
            reason="expired_session",
            client_host="127.0.0.1",
            details={"reason": "expired_session"},
        )
        clock.advance(301)
        throttle.record_rejection(
            audit_logger=audit_logger,
            session_hash=session_hash,
            reason="expired_session",
            client_host="127.0.0.1",
            details={"reason": "expired_session"},
        )

        events = audit_logger.list_events()
        assert len(events) == 2
        assert events[0].event_type == "browser_session_rejected"
        assert events[1].event_type == "browser_session_rejected"
        assert int(_throttle_rows(db)[0]["suppressed_count"]) == 0
    finally:
        db.close()


def test_audit_throttle_restart_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "audit-throttle.db"
    clock = _MutableClock()
    session_hash = "a" * 64

    db1 = SQLiteDatabase(db_path)
    db1.initialize()
    logger1 = SQLiteAuditLogger(db1)
    throttle1 = SQLiteAuditThrottle(db1, clock=clock)
    throttle1.record_rejection(
        audit_logger=logger1,
        session_hash=session_hash,
        reason="expired_session",
        client_host="127.0.0.1",
        details={"reason": "expired_session"},
    )
    db1.close()

    db2 = SQLiteDatabase(db_path)
    db2.initialize()
    try:
        logger2 = SQLiteAuditLogger(db2)
        throttle2 = SQLiteAuditThrottle(db2, clock=clock)
        clock.advance(5)
        throttle2.record_rejection(
            audit_logger=logger2,
            session_hash=session_hash,
            reason="expired_session",
            client_host="127.0.0.1",
            details={"reason": "expired_session"},
        )
        assert len(logger2.list_events()) == 1
        assert int(_throttle_rows(db2)[0]["suppressed_count"]) == 1
    finally:
        db2.close()


def test_audit_throttle_audit_failure_rolls_back_state(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        throttle = SQLiteAuditThrottle(db, clock=_MutableClock())
        with pytest.raises(AuthAbusePersistenceError):
            throttle.record_rejection(
                audit_logger=_FailingAuditLogger(),
                session_hash="a" * 64,
                reason="expired_session",
                client_host="127.0.0.1",
                details={"reason": "expired_session"},
            )
        assert _throttle_rows(db) == []
        assert SQLiteAuditLogger(db).list_events() == []
    finally:
        db.close()


def test_audit_throttle_persistence_failure_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = _make_db(tmp_path)
    try:
        throttle = SQLiteAuditThrottle(db, clock=_MutableClock())
        audit_logger = SQLiteAuditLogger(db)

        def _boom():
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(db, "transaction", _boom)
        with pytest.raises(AuthAbusePersistenceError):
            throttle.record_rejection(
                audit_logger=audit_logger,
                session_hash="a" * 64,
                reason="expired_session",
                client_host="127.0.0.1",
                details={"reason": "expired_session"},
            )
    finally:
        db.close()


def test_audit_throttle_requires_reason(tmp_path: Path) -> None:
    db = _make_db(tmp_path)
    try:
        throttle = SQLiteAuditThrottle(db, clock=_MutableClock())
        with pytest.raises(ValueError):
            throttle.record_rejection(
                audit_logger=SQLiteAuditLogger(db),
                session_hash="a" * 64,
                reason="",
                client_host="127.0.0.1",
                details={},
            )
    finally:
        db.close()
