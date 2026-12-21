"""Phase 4C.3.7 elevated-session, role-filtering, and lifecycle regressions."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.api import (
    ADMIN_TOKEN_ENV_VAR,
    TokenProvisioningError,
    create_app,
    create_trusted_session,
    validate_admin_token,
)
from sentinel_v4.config import SentinelConfig

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"
_ADMIN_TOKEN = "admin-secret-token-1234567890-extra"


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_config(tmp_path: Path) -> SentinelConfig:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
    )


def _make_app(
    tmp_path: Path,
    *,
    admin_token: str | None = _ADMIN_TOKEN,
    config: SentinelConfig | None = None,
):
    cfg = config or _make_config(tmp_path)
    return create_app(
        cfg,
        api_token=_API_TOKEN,
        approval_token=_APPROVAL_TOKEN,
        admin_token=admin_token,
    )


def test_role_filtered_allowed_tools_and_admin_capability(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    with TestClient(app) as client:
        container = app.state.container
        assert container.admin_token == _ADMIN_TOKEN

        operator = client.post(
            "/api/v1/sessions",
            json={"subject_id": "operator-agent"},
            headers=_auth(_API_TOKEN),
        ).json()
        assert operator["allowed_tools"] == ["fs_read"]
        assert "fs_delete" not in operator["allowed_tools"]

        developer = create_trusted_session(
            container,
            subject_id="developer-agent",
            role="developer",
            owner_principal="proposer",
            ttl_seconds=container.config.browser_session_ttl_seconds,
        )
        assert developer.allowed_tools == ["fs_read", "fs_write", "shell_exec"]
        assert "fs_delete" not in developer.allowed_tools

        admin_session = create_trusted_session(
            container,
            subject_id="admin-agent",
            role="admin",
            owner_principal="proposer",
            ttl_seconds=container.config.browser_session_ttl_seconds,
        )
        assert admin_session.allowed_tools == ["fs_read", "fs_write", "shell_exec"]
        assert "fs_delete" not in admin_session.allowed_tools

        # The admin capability can read all sessions but cannot create or propose.
        r_all = client.get("/api/v1/sessions", headers=_auth(_ADMIN_TOKEN))
        assert r_all.status_code == 200
        assert r_all.json()["total"] >= 3
        assert (
            client.get(
                f"/api/v1/sessions/{developer.session_id}",
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/sessions",
                json={"subject_id": "admin-minted"},
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/tools/propose",
                json={
                    "session_id": developer.session_id,
                    "tool_name": "fs_read",
                    "arguments": {"path": "hello.txt"},
                },
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 403
        )

        # Proposer and approver cannot elevate.
        for token in (_API_TOKEN, _APPROVAL_TOKEN):
            assert (
                client.post(
                    "/api/v1/sessions/elevated",
                    json={"subject_id": "unauthorized", "role": "developer"},
                    headers=_auth(token),
                ).status_code
                == 403
            )


def test_elevated_session_creation_approval_lifecycle_and_revocation(
    tmp_path: Path,
) -> None:
    app = _make_app(tmp_path)

    with TestClient(app) as client:
        r_create = client.post(
            "/api/v1/sessions/elevated",
            json={"subject_id": "elevated-developer", "role": "developer"},
            headers=_auth(_ADMIN_TOKEN),
        )
        assert r_create.status_code == 201
        elevated = r_create.json()
        sid = elevated["session_id"]
        assert elevated["owner_principal"] == "proposer"
        assert elevated["role"] == "developer"
        assert elevated["elevated"] is True
        assert elevated["elevated_by"] == "admin"
        assert elevated["elevated_at"] is not None
        assert elevated["expires_at"] is not None
        assert elevated["active"] is True
        assert elevated["allowed_tools"] == ["fs_read", "fs_write", "shell_exec"]

        workspace = Path(elevated["workspace_root"])
        (workspace / "hello.txt").write_text("hello elevated", encoding="utf-8")

        r_read = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_read.status_code == 200
        assert r_read.json()["execution_status"] == "SUCCESS"
        assert r_read.json()["output"] == "hello elevated"

        r_write = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "approved elevated write"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_write.status_code == 200
        assert r_write.json()["decision"] == "REQUIRE_APPROVAL"
        approval_id = r_write.json()["approval_id"]
        assert approval_id is not None

        r_approve = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            json={},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_approve.status_code == 200
        assert r_approve.json()["status"] == "APPROVED"

        r_execute = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "approved elevated write"},
                "approval_id": approval_id,
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_execute.status_code == 200
        assert r_execute.json()["execution_status"] == "SUCCESS"
        assert (workspace / "out.txt").read_text(encoding="utf-8") == (
            "approved elevated write"
        )

        r_revoke = client.post(
            f"/api/v1/sessions/{sid}/revoke",
            headers=_auth(_API_TOKEN),
        )
        assert r_revoke.status_code == 200
        revoked = r_revoke.json()
        assert revoked["revoked_at"] is not None
        assert revoked["active"] is False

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
        assert r_after.json()["code"] == "SESSION_REVOKED"

        r_verify = client.get("/api/v1/audit/verify", headers=_auth(_APPROVAL_TOKEN))
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True
        event_types = {event.event_type for event in app.state.container.audit_logger.list_events()}
        assert "session_elevated_created" in event_types
        assert "session_revoked" in event_types
        assert "session_access_rejected" in event_types


def test_expired_session_and_admin_revoke_all(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    with TestClient(app) as client:
        container = app.state.container
        expired = client.post(
            "/api/v1/sessions/elevated",
            json={"subject_id": "expired-agent", "role": "developer"},
            headers=_auth(_ADMIN_TOKEN),
        ).json()
        past = datetime.now(timezone.utc) - timedelta(seconds=5)
        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET expires_at = ? WHERE session_id = ?",
                (past.isoformat(), expired["session_id"]),
            )

        r_expired = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": expired["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_expired.status_code == 403
        assert r_expired.json()["code"] == "SESSION_EXPIRED"

        active = client.post(
            "/api/v1/sessions/elevated",
            json={"subject_id": "revoke-all-agent", "role": "admin"},
            headers=_auth(_ADMIN_TOKEN),
        ).json()
        r_admin_revoke = client.post(
            f"/api/v1/sessions/{active['session_id']}/revoke",
            headers=_auth(_ADMIN_TOKEN),
        )
        assert r_admin_revoke.status_code == 200
        assert r_admin_revoke.json()["revoked_at"] is not None

        r_after = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": active["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_after.status_code == 403
        assert r_after.json()["code"] == "SESSION_REVOKED"

        other = create_trusted_session(
            container,
            subject_id="other-owner",
            role="operator",
            owner_principal="other-agent",
            ttl_seconds=container.config.browser_session_ttl_seconds,
        )
        assert (
            client.post(
                f"/api/v1/sessions/{other.session_id}/revoke",
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/sessions/{other.session_id}/revoke",
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 200
        )


def test_admin_token_configuration_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)

    with pytest.raises(TokenProvisioningError, match="at least 32"):
        validate_admin_token(
            "too-short",
            api_token=_API_TOKEN,
            approval_token=_APPROVAL_TOKEN,
        )
    with pytest.raises(TokenProvisioningError, match="distinct from the API token"):
        validate_admin_token(
            _API_TOKEN,
            api_token=_API_TOKEN,
            approval_token=_APPROVAL_TOKEN,
        )
    with pytest.raises(TokenProvisioningError, match="distinct from the approval token"):
        validate_admin_token(
            _APPROVAL_TOKEN,
            api_token=_API_TOKEN,
            approval_token=_APPROVAL_TOKEN,
        )

    monkeypatch.setenv(ADMIN_TOKEN_ENV_VAR, _ADMIN_TOKEN)
    app_from_env = _make_app(tmp_path, admin_token=None, config=cfg)
    with TestClient(app_from_env) as client:
        assert app_from_env.state.container.admin_token == _ADMIN_TOKEN
        assert (
            client.post(
                "/api/v1/sessions/elevated",
                json={"subject_id": "env-admin", "role": "developer"},
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 201
        )

    app_disabled = _make_app(tmp_path, admin_token="", config=cfg)
    with TestClient(app_disabled) as client:
        assert app_disabled.state.container.admin_token is None
        assert (
            client.post(
                "/api/v1/sessions/elevated",
                json={"subject_id": "disabled-admin", "role": "developer"},
                headers=_auth(_ADMIN_TOKEN),
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/api/v1/sessions/elevated",
                json={"subject_id": "disabled-admin", "role": "developer"},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )


def test_elevated_role_validation_and_no_raw_credential_leak(tmp_path: Path) -> None:
    app = _make_app(tmp_path)

    with TestClient(app) as client:
        for role in ("operator", "root", "superuser"):
            r_bad = client.post(
                "/api/v1/sessions/elevated",
                json={"subject_id": "bad-role", "role": role},
                headers=_auth(_ADMIN_TOKEN),
            )
            assert r_bad.status_code == 422

        r_ok = client.post(
            "/api/v1/sessions/elevated",
            json={"subject_id": "admin-role", "role": "admin"},
            headers=_auth(_ADMIN_TOKEN),
        )
        assert r_ok.status_code == 201
        body = json.dumps(r_ok.json())
        assert _ADMIN_TOKEN not in body
        assert _API_TOKEN not in body
        assert _APPROVAL_TOKEN not in body
