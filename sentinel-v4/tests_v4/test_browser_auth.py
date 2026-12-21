"""Phase 4C.2 / 4C.3 tests for username/password browser auth, Argon2id, CLI provisioning, CSRF, and audit."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.api import (
    BROWSER_SESSION_COOKIE,
    CSRF_HEADER_NAME,
    AccountError,
    DuplicateAccountError,
    create_account,
    create_app,
    create_trusted_session,
    deactivate_account,
    reset_account_password,
    verify_account_credentials,
)
from sentinel_v4.api.auth import _parse_session_expiry, hash_opaque_token
from sentinel_v4.api.provision import run_cli
from sentinel_v4.config import SentinelConfig

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"
_PROPOSER_USER = "sentinel_admin"
_PROPOSER_PASS = "Correct-Proposer-Pass-2026!"
_APPROVER_USER = "sentinel_approver"
_APPROVER_PASS = "Correct-Approver-Pass-2026!"
_CANONICAL_ORIGIN = "http://127.0.0.1:5173"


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


def test_argon2id_hashing_verification_and_non_exposure(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app):
        _seed_accounts(app)
        db = app.state.container.database

        with db.read_connection() as conn:
            row = conn.execute(
                "SELECT password_hash FROM users WHERE username = ?",
                (_PROPOSER_USER,),
            ).fetchone()
        assert row is not None
        assert str(row["password_hash"]).startswith("$argon2id$")
        assert _PROPOSER_PASS not in str(row["password_hash"])

        verified = verify_account_credentials(
            db, username=_PROPOSER_USER, password=_PROPOSER_PASS
        )
        assert verified is not None
        assert verified.username == _PROPOSER_USER
        assert verified.role == "proposer"
        assert "password_hash" not in verified.model_dump()

        assert (
            verify_account_credentials(db, username=_PROPOSER_USER, password="Wrong-Password-999!")
            is None
        )
        assert (
            verify_account_credentials(db, username="nonexistent_user", password=_PROPOSER_PASS)
            is None
        )

        # Duplicate account rejected; password reset and deactivation work
        with pytest.raises(DuplicateAccountError):
            create_account(
                db,
                app.state.container.audit_logger,
                username=_PROPOSER_USER,
                password="Another-Strong-Password-123!",
                role="proposer",
            )
        with pytest.raises(AccountError, match="Invalid role"):
            create_account(
                db,
                app.state.container.audit_logger,
                username="bad_role_user",
                password="Another-Strong-Password-123!",
                role="admin",
            )

        new_pass = "Reset-Proposer-Pass-2026!"
        reset_account_password(
            db, app.state.container.audit_logger, username=_PROPOSER_USER, new_password=new_pass
        )
        assert verify_account_credentials(db, username=_PROPOSER_USER, password=_PROPOSER_PASS) is None
        assert verify_account_credentials(db, username=_PROPOSER_USER, password=new_pass) is not None

        deactivate_account(db, app.state.container.audit_logger, username=_PROPOSER_USER)
        assert verify_account_credentials(db, username=_PROPOSER_USER, password=new_pass) is None


def test_cli_account_provisioning_with_hidden_input(tmp_path: Path) -> None:
    db_path = tmp_path / "cli.db"
    inputs = iter([_PROPOSER_USER, "proposer"])
    secrets_in = iter([_PROPOSER_PASS, _PROPOSER_PASS])
    rc = run_cli(
        ["create", "--db-path", str(db_path)],
        input_fn=lambda _p: next(inputs),
        getpass_fn=lambda _p: next(secrets_in),
    )
    assert rc == 0

    # Duplicate rejected via CLI
    inputs_dup = iter([_PROPOSER_USER, "proposer"])
    secrets_dup = iter([_PROPOSER_PASS, _PROPOSER_PASS])
    rc_dup = run_cli(
        ["create", "--db-path", str(db_path)],
        input_fn=lambda _p: next(inputs_dup),
        getpass_fn=lambda _p: next(secrets_dup),
    )
    assert rc_dup == 1

    # Mismatched password confirmation rejected
    inputs_mm = iter([_APPROVER_USER, "approver"])
    secrets_mm = iter([_APPROVER_PASS, "Different-Password-2026!"])
    rc_mm = run_cli(
        ["create", "--db-path", str(db_path)],
        input_fn=lambda _p: next(inputs_mm),
        getpass_fn=lambda _p: next(secrets_mm),
    )
    assert rc_mm == 1


def test_browser_login_cookie_attributes_and_session_restore(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        r = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN, "Sec-Fetch-Site": "same-site"},
        )
        assert r.status_code == 200
        set_cookie = r.headers.get("set-cookie", "")
        assert BROWSER_SESSION_COOKIE in set_cookie
        assert "HttpOnly" in set_cookie
        assert "SameSite=strict" in set_cookie or "SameSite=Strict" in set_cookie
        assert "Path=/api/v1" in set_cookie

        body = r.json()
        assert body["authenticated"] is True
        assert body["username"] == _PROPOSER_USER
        assert body["principal_id"] == "proposer"
        assert body["csrf_token"]

        # Raw cookie & CSRF token must never be stored in SQLite
        raw_cookie = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert raw_cookie is not None
        with app.state.container.database.read_connection() as conn:
            row = conn.execute("SELECT * FROM browser_sessions").fetchone()
        assert row is not None
        assert row["session_id_hash"] == hash_opaque_token(raw_cookie)
        assert row["session_id_hash"] != raw_cookie
        assert row["csrf_token_hash"] != body["csrf_token"]

        # Session restore rotates CSRF token and preserves username
        r_restore = client.get("/api/v1/auth/session")
        assert r_restore.status_code == 200
        restored = r_restore.json()
        assert restored["username"] == _PROPOSER_USER
        assert restored["principal_id"] == "proposer"
        assert restored["csrf_token"] != body["csrf_token"]


def test_inactive_account_and_generic_login_errors(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        deactivate_account(
            app.state.container.database,
            app.state.container.audit_logger,
            username=_PROPOSER_USER,
        )
        r_inactive = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        r_unknown = client.post(
            "/api/v1/auth/login",
            json={"username": "no_such_user", "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_inactive.status_code == 401
        assert r_unknown.status_code == 401
        # Generic error body prevents username enumeration
        assert r_inactive.json() == r_unknown.json()


def test_ambiguous_bearer_and_cookie_rejected_400(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        r = client.get(
            "/api/v1/sessions",
            headers={"Authorization": f"Bearer {_API_TOKEN}"},
        )
        assert r.status_code == 400
        assert r.json()["code"] == "AMBIGUOUS_AUTHENTICATION"


def test_invalid_bearer_never_falls_back_401(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        r = client.get(
            "/api/v1/sessions",
            headers={"Authorization": "Bearer wrong-token"},
        )
        assert r.status_code == 401


def test_csrf_missing_and_invalid_rejected_403(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        login_data = _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        csrf = login_data["csrf_token"]

        r_no_csrf = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_no_csrf.status_code == 403
        assert r_no_csrf.json()["code"] == "CSRF_VALIDATION_FAILED"

        r_bad_csrf = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: "wrong-csrf"},
        )
        assert r_bad_csrf.status_code == 403

        r_ok = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: csrf},
        )
        assert r_ok.status_code == 201


def test_origin_and_fetch_metadata_rejected_403(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        for bad_origin in ("http://localhost:5173", "https://evil.example.com"):
            r_login = client.post(
                "/api/v1/auth/login",
                json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
                headers={"Origin": bad_origin},
            )
            assert r_login.status_code == 403
            assert r_login.json()["code"] == "ORIGIN_REJECTED"

        r_cross = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN, "Sec-Fetch-Site": "cross-site"},
        )
        assert r_cross.status_code == 403


def test_login_and_logout_audit_failure_rolls_back(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app, raise_server_exceptions=False) as client:
        _seed_accounts(app)
        orig_log_in_tx = app.state.container.audit_logger.log_event_in_tx

        def _boom_login(_conn, _event):
            raise RuntimeError("Simulated audit write failure")

        monkeypatch.setattr(app.state.container.audit_logger, "log_event_in_tx", _boom_login)
        r_login = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_login.status_code == 500
        with app.state.container.database.read_connection() as conn:
            cnt = conn.execute("SELECT COUNT(*) AS cnt FROM browser_sessions").fetchone()["cnt"]
        assert cnt == 0

        monkeypatch.setattr(app.state.container.audit_logger, "log_event_in_tx", orig_log_in_tx)
        login_data = _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)

        monkeypatch.setattr(app.state.container.audit_logger, "log_event_in_tx", _boom_login)
        r_logout = client.post(
            "/api/v1/auth/logout",
            headers={
                "Origin": _CANONICAL_ORIGIN,
                CSRF_HEADER_NAME: login_data["csrf_token"],
            },
        )
        assert r_logout.status_code == 500
        with app.state.container.database.read_connection() as conn:
            revoked = conn.execute("SELECT revoked_at FROM browser_sessions").fetchone()["revoked_at"]
        assert revoked is None


def test_login_rate_limiting_429_and_password_non_leakage(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    bad_secret = "Wrong-Secret-Never-Leak-2026!"

    with TestClient(app) as client:
        _seed_accounts(app)
        for _ in range(5):
            r_fail = client.post(
                "/api/v1/auth/login",
                json={"username": _PROPOSER_USER, "password": bad_secret},
                headers={"Origin": _CANONICAL_ORIGIN},
            )
            assert r_fail.status_code == 401
            assert bad_secret not in r_fail.text

        r_429 = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": bad_secret},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_429.status_code == 429
        assert "Retry-After" in r_429.headers
        assert bad_secret not in r_429.text
        assert bad_secret not in caplog.text

        events = app.state.container.audit_logger.list_events()
        assert any(e.event_type == "browser_login_failed" for e in events)
        for evt in events:
            assert bad_secret not in str(evt.details)
            assert _PROPOSER_PASS not in str(evt.details)


def test_login_rate_limit_is_per_account_and_persists_across_restart(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    bad_secret = "Wrong-Secret-Never-Leak-2026!"
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        for _ in range(5):
            r_fail = client.post(
                "/api/v1/auth/login",
                json={"username": _PROPOSER_USER, "password": bad_secret},
                headers={"Origin": _CANONICAL_ORIGIN},
            )
            assert r_fail.status_code == 401

        # A different account from the same client is not blocked.
        _browser_login(client, _APPROVER_USER, _APPROVER_PASS)

        r_429 = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": bad_secret},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_429.status_code == 429
        assert int(r_429.headers["Retry-After"]) >= 1

    restarted = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(restarted) as client:
        r_still_429 = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": bad_secret},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_still_429.status_code == 429
        _browser_login(client, _APPROVER_USER, _APPROVER_PASS)


def test_login_success_resets_account_rate_limit(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    bad_secret = "Wrong-Secret-Never-Leak-2026!"
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        for _ in range(4):
            r_fail = client.post(
                "/api/v1/auth/login",
                json={"username": _PROPOSER_USER, "password": bad_secret},
                headers={"Origin": _CANONICAL_ORIGIN},
            )
            assert r_fail.status_code == 401

        _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)

        for _ in range(5):
            r_fail = client.post(
                "/api/v1/auth/login",
                json={"username": _PROPOSER_USER, "password": bad_secret},
                headers={"Origin": _CANONICAL_ORIGIN},
            )
            assert r_fail.status_code == 401

        r_429 = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": bad_secret},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r_429.status_code == 429


def test_login_rate_limit_persistence_failure_returns_503_without_session(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        limiter = app.state.container.login_rate_limiter

        def _boom(**_kwargs) -> None:
            from sentinel_v4.api.auth_abuse import AuthAbusePersistenceError

            raise AuthAbusePersistenceError("rate-limit persistence failed")

        monkeypatch.setattr(limiter, "reserve", _boom)
        r = client.post(
            "/api/v1/auth/login",
            json={"username": _PROPOSER_USER, "password": _PROPOSER_PASS},
            headers={"Origin": _CANONICAL_ORIGIN},
        )
        assert r.status_code == 503
        assert r.json()["code"] == "PERSISTENCE_UNAVAILABLE"
        assert BROWSER_SESSION_COOKIE not in r.cookies

        with app.state.container.database.read_connection() as conn:
            count = conn.execute("SELECT COUNT(*) FROM browser_sessions").fetchone()[0]
        assert count == 0


def test_session_rotation_expiry_and_logout_replay_blocked(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path, ttl=60)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        cookie1 = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert cookie1 is not None

        login2 = _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        cookie2 = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert cookie2 is not None
        assert cookie2 != cookie1

        r_old = client.get(
            "/api/v1/auth/session",
            cookies={BROWSER_SESSION_COOKIE: cookie1},
        )
        assert r_old.status_code == 401

        r_out = client.post(
            "/api/v1/auth/logout",
            headers={
                "Origin": _CANONICAL_ORIGIN,
                CSRF_HEADER_NAME: login2["csrf_token"],
            },
        )
        assert r_out.status_code == 200
        assert (
            client.get(
                "/api/v1/auth/session",
                cookies={BROWSER_SESSION_COOKIE: cookie2},
            ).status_code
            == 401
        )

        _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        cookie3 = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert cookie3 is not None
        past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        with app.state.container.database.transaction() as conn:
            conn.execute(
                "UPDATE browser_sessions SET expires_at = ? WHERE session_id_hash = ?",
                (past, hash_opaque_token(cookie3)),
            )
        assert client.get("/api/v1/auth/session").status_code == 401


def test_session_expiry_parser_rejects_missing_naive_and_invalid() -> None:
    assert _parse_session_expiry(None) is None
    assert _parse_session_expiry("") is None
    assert _parse_session_expiry("not-a-timestamp") is None
    assert _parse_session_expiry("2030-01-01T00:00:00") is None
    assert _parse_session_expiry("2030-01-01T05:30:00+05:30") == datetime(
        2030, 1, 1, 0, 0, tzinfo=timezone.utc
    )


def test_browser_session_expiry_validation_rejects_unsafe_timestamps(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        _seed_accounts(app)
        _browser_login(client, _PROPOSER_USER, _PROPOSER_PASS)
        cookie = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert cookie is not None

        def _set_expiry(value: str) -> None:
            with app.state.container.database.transaction() as conn:
                conn.execute(
                    "UPDATE browser_sessions SET expires_at = ? WHERE session_id_hash = ?",
                    (value, hash_opaque_token(cookie)),
                )

        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
        _set_expiry(future)
        assert client.get("/api/v1/auth/session").status_code == 200

        offset = timezone(timedelta(hours=5, minutes=30))
        future_offset = (
            datetime.now(timezone.utc) + timedelta(hours=1)
        ).astimezone(offset).isoformat()
        _set_expiry(future_offset)
        assert client.get("/api/v1/auth/session").status_code == 200

        past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
        _set_expiry(past)
        r_expired = client.get("/api/v1/auth/session")
        assert r_expired.status_code == 401
        assert "expires_at" not in r_expired.text

        naive = (datetime.now(timezone.utc) + timedelta(hours=1)).replace(
            tzinfo=None
        ).isoformat()
        for bad_expiry in (naive, "not-a-timestamp", ""):
            _set_expiry(bad_expiry)
            r_bad = client.get("/api/v1/auth/session")
            assert r_bad.status_code == 401
            if bad_expiry:
                assert bad_expiry not in r_bad.text
            assert "expires_at" not in r_bad.text


def test_browser_proposer_and_approver_role_separation(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as proposer_client:
        _seed_accounts(app)
        p_login = _browser_login(proposer_client, _PROPOSER_USER, _PROPOSER_PASS)
        dev_sess = create_trusted_session(
            app.state.container,
            subject_id="alice",
            role="developer",
            owner_principal="proposer",
            ttl_seconds=app.state.container.config.browser_session_ttl_seconds,
        )
        r_prop = proposer_client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": dev_sess.session_id,
                "tool_name": "fs_write",
                "arguments": {"path": "approved.txt", "content": "hi"},
            },
            headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: p_login["csrf_token"]},
        )
        assert r_prop.status_code == 200
        appr_id = r_prop.json()["approval_id"]
        assert appr_id is not None

        assert (
            proposer_client.post(
                f"/api/v1/approvals/{appr_id}/approve",
                json={},
                headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: p_login["csrf_token"]},
            ).status_code
            == 403
        )
        assert proposer_client.get("/api/v1/audit/verify").status_code == 403

    with TestClient(app) as approver_client:
        a_login = _browser_login(approver_client, _APPROVER_USER, _APPROVER_PASS)
        assert (
            approver_client.post(
                "/api/v1/sessions",
                json={"subject_id": "bob"},
                headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: a_login["csrf_token"]},
            ).status_code
            == 403
        )
        r_appr = approver_client.post(
            f"/api/v1/approvals/{appr_id}/approve",
            json={},
            headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: a_login["csrf_token"]},
        )
        assert r_appr.status_code == 200
        assert r_appr.json()["decided_by"] == "approver"
        assert approver_client.get("/api/v1/audit/verify").status_code == 200


def test_security_headers_and_csp_present(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        csp = r.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "script-src 'self'" in csp
        assert "style-src 'self'" in csp
        assert "unsafe-inline" not in csp
        assert "frame-ancestors 'none'" in csp
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "DENY"
