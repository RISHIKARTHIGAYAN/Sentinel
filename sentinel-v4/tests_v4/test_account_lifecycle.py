"""Phase 4C.3.2 tests for account lifecycle session revocation and cookie hardening."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.api import (
    BROWSER_SESSION_COOKIE,
    CSRF_HEADER_NAME,
    create_account,
    create_app,
    deactivate_account,
    reset_account_password,
    verify_account_credentials,
)
from sentinel_v4.api.auth import (
    PROPOSER_SCOPES,
    hash_opaque_token,
)
from sentinel_v4.api.provision import run_cli
from sentinel_v4.config import SentinelConfig

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"
_PROPOSER_USER = "sentinel_admin"
_PROPOSER_PASS = "Correct-Proposer-Pass-2026!"
_APPROVER_USER = "sentinel_approver"
_APPROVER_PASS = "Correct-Approver-Pass-2026!"
_CANONICAL_ORIGIN = "http://127.0.0.1:5173"
_NEW_PASS = "Reset-Proposer-Pass-2026!"


def _make_config(tmp_path: Path, *, ttl: int = 1800) -> SentinelConfig:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
        browser_session_ttl_seconds=ttl,
    )


def _seed_accounts(app) -> None:
    container = app.state.container
    create_account(
        container.database,
        container.audit_logger,
        username=_PROPOSER_USER,
        password=_PROPOSER_PASS,
        role="proposer",
    )
    create_account(
        container.database,
        container.audit_logger,
        username=_APPROVER_USER,
        password=_APPROVER_PASS,
        role="approver",
    )


def _browser_login(client: TestClient, username: str, password: str) -> dict:
    r = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"Origin": _CANONICAL_ORIGIN, "Sec-Fetch-Site": "same-site"},
    )
    assert r.status_code == 200
    return r.json()


def _start_session(client: TestClient, username: str, password: str) -> tuple[dict, str]:
    """Create an independent browser session without revoking any prior session."""
    client.cookies.delete(BROWSER_SESSION_COOKIE)
    body = _browser_login(client, username, password)
    cookie = client.cookies.get(BROWSER_SESSION_COOKIE)
    assert cookie is not None
    return body, cookie


def _active_session_count(app, username: str) -> int:
    with app.state.container.database.read_connection() as conn:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM browser_sessions
            WHERE username = ? AND revoked_at IS NULL
            """,
            (username,),
        ).fetchone()
    return int(row["cnt"])


def _session_row(app, raw_cookie: str):
    with app.state.container.database.read_connection() as conn:
        return conn.execute(
            "SELECT * FROM browser_sessions WHERE session_id_hash = ?",
            (hash_opaque_token(raw_cookie),),
        ).fetchone()


def test_password_reset_revokes_all_sessions_and_requires_fresh_login(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        first_login, cookie1 = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        second_login, cookie2 = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        assert cookie1 != cookie2
        assert first_login["principal_id"] == "proposer"
        assert second_login["principal_id"] == "proposer"
        assert _active_session_count(app, _PROPOSER_USER) == 2

        reset_account_password(
            container.database,
            container.audit_logger,
            username=_PROPOSER_USER,
            new_password=_NEW_PASS,
        )

        for old_cookie in (cookie1, cookie2):
            r_old = client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: old_cookie},
            )
            assert r_old.status_code == 401
            assert old_cookie not in r_old.text
            assert _session_row(app, old_cookie)["revoked_at"] is not None

        assert _active_session_count(app, _PROPOSER_USER) == 0
        assert (
            verify_account_credentials(
                container.database,
                username=_PROPOSER_USER,
                password=_PROPOSER_PASS,
            )
            is None
        )
        assert (
            verify_account_credentials(
                container.database,
                username=_PROPOSER_USER,
                password=_NEW_PASS,
            )
            is not None
        )

        client.cookies.delete(BROWSER_SESSION_COOKIE)
        fresh_login = _browser_login(client, _PROPOSER_USER, _NEW_PASS)
        assert fresh_login["principal_id"] == "proposer"
        assert fresh_login["scopes"] == sorted(PROPOSER_SCOPES)
        assert client.get("/api/v1/auth/session").status_code == 200

        event_types = [event.event_type for event in container.audit_logger.list_events()]
        assert "account_password_reset" in event_types
        assert "browser_sessions_revoked_password_reset" in event_types
        for event in container.audit_logger.list_events():
            details = str(event.details)
            assert _PROPOSER_PASS not in details
            assert _NEW_PASS not in details
            assert "$argon2id$" not in details
        valid, checked, broken_seq = container.audit_logger.verify_chain()
        assert valid is True
        assert checked > 0
        assert broken_seq is None


def test_deactivation_revokes_sessions_and_blocks_fresh_login(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        assert _active_session_count(app, _PROPOSER_USER) == 1

        deactivate_account(
            container.database,
            container.audit_logger,
            username=_PROPOSER_USER,
        )

        r_old = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r_old.status_code == 401
        assert _session_row(app, cookie)["revoked_at"] is not None
        assert _active_session_count(app, _PROPOSER_USER) == 0

        with container.database.read_connection() as conn:
            active = conn.execute(
                "SELECT is_active FROM users WHERE username = ?",
                (_PROPOSER_USER,),
            ).fetchone()["is_active"]
        assert bool(active) is False

        client.cookies.delete(BROWSER_SESSION_COOKIE)
        r_login = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_login.status_code == 401

        event_types = [event.event_type for event in container.audit_logger.list_events()]
        assert "account_deactivated" in event_types
        assert "browser_sessions_revoked_account_deactivation" in event_types
        valid, _, _ = container.audit_logger.verify_chain()
        assert valid is True


def test_inactive_account_with_unrevoked_legacy_session_is_rejected(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET is_active = 0 WHERE username = ?",
                (_PROPOSER_USER,),
            )
        assert _session_row(app, cookie)["revoked_at"] is None

        r = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r.status_code == 401

        rejected = [
            event
            for event in container.audit_logger.list_events()
            if event.event_type == "browser_session_rejected"
        ]
        assert any(event.details.get("reason") == "inactive_account" for event in rejected)


def test_unbound_legacy_session_is_rejected_fail_closed(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE browser_sessions SET user_id = NULL WHERE session_id_hash = ?",
                (hash_opaque_token(cookie),),
            )

        r = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r.status_code == 401
        rejected = [
            event
            for event in container.audit_logger.list_events()
            if event.event_type == "browser_session_rejected"
        ]
        assert any(event.details.get("reason") == "unbound_session" for event in rejected)


def test_missing_account_and_cross_account_binding_are_rejected(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "DELETE FROM users WHERE username = ?",
                (_PROPOSER_USER,),
            )
        r_missing = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r_missing.status_code == 401

    with TestClient(app) as client:
        container = app.state.container
        # Recreate the proposer account because the previous test block removed it.
        if verify_account_credentials(
            container.database,
            username=_PROPOSER_USER,
            password=_PROPOSER_PASS,
        ) is None:
            create_account(
                container.database,
                container.audit_logger,
                username="cross_account_proposer",
                password=_PROPOSER_PASS,
                role="proposer",
            )
            proposer_username = "cross_account_proposer"
        else:
            proposer_username = _PROPOSER_USER
        _, cookie = _start_session(client, proposer_username, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            approver_id = conn.execute(
                "SELECT user_id FROM users WHERE username = ?",
                (_APPROVER_USER,),
            ).fetchone()["user_id"]
            conn.execute(
                "UPDATE browser_sessions SET user_id = ? WHERE session_id_hash = ?",
                (approver_id, hash_opaque_token(cookie)),
            )

        r_cross = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r_cross.status_code == 401


def test_revoked_and_expired_sessions_are_rejected(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, ttl=60)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        login_data, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        r_logout = client.post(
            "/api/v1/auth/logout",
            headers={
                "Origin": _CANONICAL_ORIGIN,
                CSRF_HEADER_NAME: login_data["csrf_token"],
            },
        )
        assert r_logout.status_code == 200
        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: cookie},
            ).status_code
            == 401
        )

        _, expired_cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE browser_sessions SET expires_at = ? WHERE session_id_hash = ?",
                (past, hash_opaque_token(expired_cookie)),
            )
        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: expired_cookie},
            ).status_code
            == 401
        )


def test_role_change_revokes_old_session_permanently_and_new_login_uses_trusted_role(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, old_cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        assert _session_row(app, old_cookie)["revoked_at"] is None

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET role = 'approver', updated_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), _PROPOSER_USER),
            )

        r_old = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: old_cookie},
        )
        assert r_old.status_code == 401
        revoked_row = _session_row(app, old_cookie)
        assert revoked_row["revoked_at"] is not None
        revoked_at = revoked_row["revoked_at"]

        revocation_events = [
            event
            for event in container.audit_logger.list_events()
            if event.event_type == "browser_session_revoked"
        ]
        assert len(revocation_events) == 1
        assert revocation_events[0].details.get("reason") == "role_mismatch"
        assert revocation_events[0].details.get("session_prefix") == (
            hash_opaque_token(old_cookie)[:12]
        )
        assert old_cookie not in str(revocation_events[0].details)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET role = 'proposer', updated_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), _PROPOSER_USER),
            )

        r_reverted = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: old_cookie},
        )
        assert r_reverted.status_code == 401
        assert _session_row(app, old_cookie)["revoked_at"] == revoked_at
        assert (
            len(
                [
                    event
                    for event in container.audit_logger.list_events()
                    if event.event_type == "browser_session_revoked"
                ]
            )
            == 1
        )

        client.cookies.delete(BROWSER_SESSION_COOKIE)
        fresh = _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        assert fresh["principal_id"] == "proposer"
        assert fresh["scopes"] == sorted(PROPOSER_SCOPES)
        assert client.get("/api/v1/auth/session").status_code == 200

        valid, checked, broken_seq = container.audit_logger.verify_chain()
        assert valid is True
        assert checked > 0
        assert broken_seq is None


def test_scope_mismatch_revokes_session_permanently(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE browser_sessions SET scopes_json = ? WHERE session_id_hash = ?",
                (json.dumps(["session:create"]), hash_opaque_token(cookie)),
            )

        r_old = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r_old.status_code == 401
        assert _session_row(app, cookie)["revoked_at"] is not None

        revocation_events = [
            event
            for event in container.audit_logger.list_events()
            if event.event_type == "browser_session_revoked"
        ]
        assert len(revocation_events) == 1
        assert revocation_events[0].details.get("reason") == "scope_mismatch"
        assert cookie not in str(revocation_events[0].details)

        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: cookie},
            ).status_code
            == 401
        )
        assert (
            len(
                [
                    event
                    for event in container.audit_logger.list_events()
                    if event.event_type == "browser_session_revoked"
                ]
            )
            == 1
        )


def test_validation_failure_revocation_persists_when_audit_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET role = 'approver', updated_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), _PROPOSER_USER),
            )

        original_log_in_tx = container.audit_logger.log_event_in_tx

        def _boom(_conn, _event):
            raise RuntimeError("Simulated audit failure")

        monkeypatch.setattr(container.audit_logger, "log_event_in_tx", _boom)
        r_old = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie},
        )
        assert r_old.status_code == 401
        monkeypatch.setattr(
            container.audit_logger, "log_event_in_tx", original_log_in_tx
        )

        assert _session_row(app, cookie)["revoked_at"] is not None

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET role = 'proposer', updated_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), _PROPOSER_USER),
            )

        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: cookie},
            ).status_code
            == 401
        )
        valid, _, _ = container.audit_logger.verify_chain()
        assert valid is True


def test_concurrent_role_mismatch_revokes_session_once(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE users SET role = 'approver', updated_at = ? WHERE username = ?",
                (datetime.now(timezone.utc).isoformat(), _PROPOSER_USER),
            )

        def _worker(_idx: int) -> int:
            return client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: cookie},
            ).status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(_worker, range(8)))

        assert statuses == [401] * 8
        assert _session_row(app, cookie)["revoked_at"] is not None
        revocation_events = [
            event
            for event in container.audit_logger.list_events()
            if event.event_type == "browser_session_revoked"
        ]
        assert len(revocation_events) == 1
        assert revocation_events[0].details.get("reason") == "role_mismatch"
        valid, _, _ = container.audit_logger.verify_chain()
        assert valid is True


def test_role_change_cli_action_is_not_supported(tmp_path: Path) -> None:
    db_path = tmp_path / "role_cli.db"
    with pytest.raises(SystemExit):
        run_cli(
            ["change-role", "--db-path", str(db_path)],
            input_fn=lambda _p: "ignored",
            getpass_fn=lambda _p: "ignored",
        )


def test_password_reset_audit_failure_rolls_back_password_and_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        original_log = container.audit_logger.log_event_in_tx

        def _boom(_conn, _event):
            raise RuntimeError("Simulated audit failure")

        monkeypatch.setattr(container.audit_logger, "log_event_in_tx", _boom)
        with pytest.raises(RuntimeError, match="Simulated audit failure"):
            reset_account_password(
                container.database,
                container.audit_logger,
                username=_PROPOSER_USER,
                new_password=_NEW_PASS,
            )
        monkeypatch.setattr(container.audit_logger, "log_event_in_tx", original_log)

        assert (
            verify_account_credentials(
                container.database,
                username=_PROPOSER_USER,
                password=_PROPOSER_PASS,
            )
            is not None
        )
        assert (
            verify_account_credentials(
                container.database,
                username=_PROPOSER_USER,
                password=_NEW_PASS,
            )
            is None
        )
        assert _session_row(app, cookie)["revoked_at"] is None
        assert _active_session_count(app, _PROPOSER_USER) == 1
        assert client.get("/api/v1/auth/session").status_code == 200


def test_deactivation_audit_failure_rolls_back_status_and_revocation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        original_log = container.audit_logger.log_event_in_tx

        def _boom(_conn, _event):
            raise RuntimeError("Simulated audit failure")

        monkeypatch.setattr(container.audit_logger, "log_event_in_tx", _boom)
        with pytest.raises(RuntimeError, match="Simulated audit failure"):
            deactivate_account(
                container.database,
                container.audit_logger,
                username=_PROPOSER_USER,
            )
        monkeypatch.setattr(container.audit_logger, "log_event_in_tx", original_log)

        with container.database.read_connection() as conn:
            active = conn.execute(
                "SELECT is_active FROM users WHERE username = ?",
                (_PROPOSER_USER,),
            ).fetchone()["is_active"]
        assert bool(active) is True
        assert _session_row(app, cookie)["revoked_at"] is None
        assert client.get("/api/v1/auth/session").status_code == 200


def test_lifecycle_hardening_preserves_bearer_csrf_and_audit_chain(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        container = app.state.container
        _seed_accounts(app)
        _, old_cookie = _start_session(client, _PROPOSER_USER, _PROPOSER_PASS)
        reset_account_password(
            container.database,
            container.audit_logger,
            username=_PROPOSER_USER,
            new_password=_NEW_PASS,
        )
        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: old_cookie},
            ).status_code
            == 401
        )

        # Bearer tokens remain independent from browser session revocation.
        client.cookies.delete(BROWSER_SESSION_COOKIE)
        r_bearer = client.get(
            "/api/v1/sessions",
            headers={"Authorization": f"Bearer {_API_TOKEN}"},
        )
        assert r_bearer.status_code == 200

        fresh = _browser_login(client, _PROPOSER_USER, _NEW_PASS)
        r_no_csrf = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_no_csrf.status_code == 403
        assert r_no_csrf.json()["code"] == "CSRF_VALIDATION_FAILED"

        r_ok = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers={
                "Origin": _CANONICAL_ORIGIN,
                CSRF_HEADER_NAME: fresh["csrf_token"],
            },
        )
        assert r_ok.status_code == 201

        assert (
            client.post(
                "/api/v1/sessions",
                json={"subject_id": "alice"},
                headers={
                    "Origin": "https://evil.example.com",
                    CSRF_HEADER_NAME: fresh["csrf_token"],
                },
            ).status_code
            == 403
        )

        valid, checked, broken_seq = container.audit_logger.verify_chain()
        assert valid is True
        assert checked > 0
        assert broken_seq is None
