"""Phase 4C.3.13 F-1: Operator session expiry verification and fail-closed tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from sentinel_v4.api import (
    BROWSER_SESSION_COOKIE,
    CSRF_HEADER_NAME,
    create_account,
    create_app,
    deactivate_account,
    reset_account_password,
)
import sentinel_v4.api.routes as routes_module
import sentinel_v4.interception.gateway as gateway_module
from sentinel_v4.config import SentinelConfig

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"
_ADMIN_TOKEN = "admin-secret-token-1234567890-extra"
_CANONICAL_ORIGIN = "http://127.0.0.1:5173"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_config(
    tmp_path: Path,
    *,
    browser_ttl: int = 120,
    elevated_ttl: int = 45,
) -> SentinelConfig:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
        browser_session_ttl_seconds=browser_ttl,
        elevated_session_ttl_seconds=elevated_ttl,
    )


def _install_clock(monkeypatch: pytest.MonkeyPatch, initial: datetime):
    state = {"now": initial}
    monkeypatch.setattr(routes_module, "_utc_now", lambda: state["now"])

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            current = state["now"]
            return current.astimezone(tz) if tz is not None else current.replace(tzinfo=None)

    # The gateway now enforces the propagated expiry independently of the route.
    # Freeze its clock too so route-level and gateway-level lifetime checks agree.
    monkeypatch.setattr(gateway_module, "datetime", _FrozenDatetime)
    return state


def test_operator_session_finite_expiry_and_clock_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t0 = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
    clock = _install_clock(monkeypatch, t0)
    cfg = _make_config(tmp_path, browser_ttl=120, elevated_ttl=45)
    app = create_app(
        cfg,
        api_token=_API_TOKEN,
        approval_token=_APPROVAL_TOKEN,
        admin_token=_ADMIN_TOKEN,
    )

    with TestClient(app) as client:
        r_create = client.post(
            "/api/v1/sessions",
            json={"subject_id": "operator-f1"},
            headers=_auth(_API_TOKEN),
        )
        assert r_create.status_code == 201
        created = r_create.json()
        sid = created["session_id"]
        assert created["role"] == "operator"
        assert created["active"] is True
        assert created["expires_at"] is not None

        expires_at = datetime.fromisoformat(created["expires_at"])
        created_at = datetime.fromisoformat(created["created_at"])
        assert expires_at.tzinfo is not None
        assert (expires_at - created_at) == timedelta(seconds=120)

        # Verify persisted SQLite row has the matching finite expiry.
        with app.state.container.database.read_connection() as conn:
            row = conn.execute(
                "SELECT expires_at, revoked_at FROM sessions WHERE session_id = ?",
                (sid,),
            ).fetchone()
        assert row is not None
        assert row["revoked_at"] is None
        assert datetime.fromisoformat(str(row["expires_at"])) == expires_at

        # Session works before expiry.
        workspace = Path(created["workspace_root"])
        (workspace / "hello.txt").write_text("before expiry", encoding="utf-8")
        r_before = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_before.status_code == 200
        assert r_before.json()["execution_status"] == "SUCCESS"
        assert r_before.json()["output"] == "before expiry"

        # Exact boundary (now == expires_at) must be rejected.
        clock["now"] = expires_at
        r_boundary = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_boundary.status_code == 403
        assert r_boundary.json()["code"] == "SESSION_EXPIRED"
        assert _API_TOKEN not in r_boundary.text
        assert _APPROVAL_TOKEN not in r_boundary.text
        assert _ADMIN_TOKEN not in r_boundary.text

        # After expiry (now > expires_at) must remain rejected and inactive.
        clock["now"] = expires_at + timedelta(seconds=5)
        r_after = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_after.status_code == 403
        assert r_after.json()["code"] == "SESSION_EXPIRED"

        r_get = client.get(f"/api/v1/sessions/{sid}", headers=_auth(_API_TOKEN))
        assert r_get.status_code == 200
        assert r_get.json()["active"] is False

        rejected_events = [
            e
            for e in app.state.container.audit_logger.list_events()
            if e.session_id == sid and e.event_type == "session_access_rejected"
        ]
        assert len(rejected_events) >= 2
        assert all(e.details.get("reason") == "expired" for e in rejected_events)


def test_api_caller_cannot_specify_ttl_or_expiry_and_invalid_config_fails_closed(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        for forbidden_payload in (
            {"subject_id": "op1", "ttl_seconds": 999999},
            {"subject_id": "op2", "expires_at": "2099-01-01T00:00:00+00:00"},
        ):
            r = client.post(
                "/api/v1/sessions",
                json=forbidden_payload,
                headers=_auth(_API_TOKEN),
            )
            assert r.status_code == 422

    for bad_ttl in (0, -10, 86401):
        with pytest.raises(ValidationError):
            SentinelConfig(
                workspace_root=cfg.workspace_root,
                sandbox_root=cfg.sandbox_root,
                db_path=cfg.db_path,
                browser_session_ttl_seconds=bad_ttl,
            )
        with pytest.raises(ValidationError):
            SentinelConfig(
                workspace_root=cfg.workspace_root,
                sandbox_root=cfg.sandbox_root,
                db_path=cfg.db_path,
                elevated_session_ttl_seconds=bad_ttl,
            )

    # Even if a config object bypasses Pydantic validation via model_construct,
    # build_container() must still fail closed via cfg.ensure_finite_ttl().
    from sentinel_v4.api import build_container

    bypassed = SentinelConfig.model_construct(
        workspace_root=cfg.workspace_root,
        sandbox_root=cfg.sandbox_root,
        db_path=cfg.db_path,
        browser_session_ttl_seconds=0,
        elevated_session_ttl_seconds=900,
    )
    with pytest.raises(ValueError, match="browser_session_ttl_seconds"):
        build_container(bypassed, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)


@pytest.mark.parametrize(
    "bad_expires_at",
    [
        None,
        "",
        "   ",
        "not-a-timestamp",
        "2099-01-01T00:00:00",
        "9999-12-31T23:59:59-05:00",
    ],
)
def test_null_and_malformed_session_expiry_fail_closed(
    tmp_path: Path,
    bad_expires_at: str | None,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "malformed-expiry-op"},
            headers=_auth(_API_TOKEN),
        ).json()
        sid = sess["session_id"]
        (Path(sess["workspace_root"]) / "secret.txt").write_text("should not read", encoding="utf-8")

        with app.state.container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
                (bad_expires_at, sid),
            )

        r_get = client.get(f"/api/v1/sessions/{sid}", headers=_auth(_API_TOKEN))
        assert r_get.status_code == 200
        assert r_get.json()["active"] is False

        r_prop = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "secret.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_prop.status_code == 403
        assert r_prop.json()["code"] == "SESSION_INVALID"


def test_elevated_sessions_use_separate_configured_ttl(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    t0 = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
    clock = _install_clock(monkeypatch, t0)
    cfg = _make_config(tmp_path, browser_ttl=300, elevated_ttl=40)
    app = create_app(
        cfg,
        api_token=_API_TOKEN,
        approval_token=_APPROVAL_TOKEN,
        admin_token=_ADMIN_TOKEN,
    )

    with TestClient(app) as client:
        r_op = client.post(
            "/api/v1/sessions",
            json={"subject_id": "op-ttl"},
            headers=_auth(_API_TOKEN),
        )
        r_elev = client.post(
            "/api/v1/sessions/elevated",
            json={"subject_id": "dev-ttl", "role": "developer"},
            headers=_auth(_ADMIN_TOKEN),
        )
        assert r_op.status_code == 201
        assert r_elev.status_code == 201

        op_body = r_op.json()
        elev_body = r_elev.json()
        assert (
            datetime.fromisoformat(op_body["expires_at"])
            - datetime.fromisoformat(op_body["created_at"])
        ) == timedelta(seconds=300)
        assert (
            datetime.fromisoformat(elev_body["expires_at"])
            - datetime.fromisoformat(elev_body["created_at"])
        ) == timedelta(seconds=40)

        (Path(op_body["workspace_root"]) / "a.txt").write_text("ok", encoding="utf-8")
        (Path(elev_body["workspace_root"]) / "b.txt").write_text("ok", encoding="utf-8")

        # Advance 40s: elevated session expires, operator session remains active.
        clock["now"] = t0 + timedelta(seconds=40)
        assert (
            client.post(
                "/api/v1/tools/propose",
                json={"session_id": elev_body["session_id"], "tool_name": "fs_read", "arguments": {"path": "b.txt"}},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/tools/propose",
                json={"session_id": op_body["session_id"], "tool_name": "fs_read", "arguments": {"path": "a.txt"}},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 200
        )


def test_revoked_deactivated_and_password_reset_sessions_remain_rejected(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path, browser_ttl=600)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        container = app.state.container

        # 1. Revoked operator session is rejected even before expiry.
        op = client.post(
            "/api/v1/sessions",
            json={"subject_id": "revoked-op"},
            headers=_auth(_API_TOKEN),
        ).json()
        r_rev = client.post(
            f"/api/v1/sessions/{op['session_id']}/revoke",
            headers=_auth(_API_TOKEN),
        )
        assert r_rev.status_code == 200
        assert r_rev.json()["active"] is False

        r_after_rev = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": op["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_after_rev.status_code == 403
        assert r_after_rev.json()["code"] == "SESSION_REVOKED"

        # 2. Password reset invalidates existing browser sessions and hides raw cookies.
        create_account(
            container.database,
            container.audit_logger,
            username="f1_proposer",
            password="Initial-F1-Password-2026!",
            role="proposer",
        )
        r_login = client.post(
            "/api/v1/auth/login",
            json={"username": "f1_proposer", "password": "Initial-F1-Password-2026!"},
            headers={"Origin": _CANONICAL_ORIGIN, "Sec-Fetch-Site": "same-site"},
        )
        assert r_login.status_code == 200
        raw_cookie = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert raw_cookie is not None
        csrf = r_login.json()["csrf_token"]

        reset_account_password(
            container.database,
            container.audit_logger,
            username="f1_proposer",
            new_password="Reset-F1-Password-2026!",
        )
        r_post_reset = client.post(
            "/api/v1/sessions",
            json={"subject_id": "after-reset"},
            headers={"Origin": _CANONICAL_ORIGIN, CSRF_HEADER_NAME: csrf},
        )
        assert r_post_reset.status_code == 401
        assert raw_cookie not in r_post_reset.text

        # 3. Deactivated account cannot log in or use an existing browser session.
        client.cookies.delete(BROWSER_SESSION_COOKIE)
        r_login2 = client.post(
            "/api/v1/auth/login",
            json={"username": "f1_proposer", "password": "Reset-F1-Password-2026!"},
            headers={"Origin": _CANONICAL_ORIGIN, "Sec-Fetch-Site": "same-site"},
        )
        assert r_login2.status_code == 200
        raw_cookie2 = client.cookies.get(BROWSER_SESSION_COOKIE)
        assert raw_cookie2 is not None

        deactivate_account(
            container.database,
            container.audit_logger,
            username="f1_proposer",
        )
        r_after_deact = client.get("/api/v1/auth/session")
        assert r_after_deact.status_code == 401
        assert raw_cookie2 not in r_after_deact.text
