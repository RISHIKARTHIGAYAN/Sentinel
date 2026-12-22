"""Phase 4C.3.6 validation gaps: junction escapes and DB workspace tampering."""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.api import create_app
from sentinel_v4.config import SentinelConfig

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"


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


def _create_dir_link_or_junction(link_path: Path, target_dir: Path) -> None:
    try:
        link_path.symlink_to(target_dir, target_is_directory=True)
        return
    except OSError:
        pass
    try:
        import _winapi  # type: ignore[attr-defined]

        _winapi.CreateJunction(str(target_dir), str(link_path))
        return
    except (ImportError, OSError):
        pytest.skip("Neither directory symlink nor NTFS junction creation is available")


def _remove_link(link_path: Path) -> None:
    try:
        os.unlink(link_path)
        return
    except OSError:
        pass
    try:
        os.rmdir(link_path)
    except OSError:
        pass


def test_junction_inside_workspace_cannot_escape_sandbox(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("TOP SECRET JUNCTION PAYLOAD", encoding="utf-8")

    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        session = client.post(
            "/api/v1/sessions",
            json={"subject_id": "junction-agent"},
            headers=_auth(_API_TOKEN),
        ).json()
        workspace = Path(session["workspace_root"])
        link = workspace / "escape"
        _create_dir_link_or_junction(link, outside)
        try:
            assert link.resolve(strict=True) == outside.resolve()

            r_escape = client.post(
                "/api/v1/tools/propose",
                json={
                    "session_id": session["session_id"],
                    "tool_name": "fs_read",
                    "arguments": {"path": "escape/secret.txt"},
                },
                headers=_auth(_API_TOKEN),
            )
            assert r_escape.status_code == 200
            body = r_escape.json()
            assert body["decision"] == "BLOCK"
            assert body["execution_status"] == "BLOCKED"
            assert body["output"] is None
            assert "TOP SECRET JUNCTION PAYLOAD" not in r_escape.text

            # The outside file was not modified and the audit chain remains valid.
            assert secret.read_text(encoding="utf-8") == "TOP SECRET JUNCTION PAYLOAD"
            r_verify = client.get(
                "/api/v1/audit/verify",
                headers=_auth(_APPROVAL_TOKEN),
            )
            assert r_verify.status_code == 200
            assert r_verify.json()["valid"] is True
        finally:
            _remove_link(link)


def test_database_workspace_tampering_is_rejected_without_content_leak(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        container = app.state.container
        session_a = client.post(
            "/api/v1/sessions",
            json={"subject_id": "agent-a"},
            headers=_auth(_API_TOKEN),
        ).json()
        session_b = client.post(
            "/api/v1/sessions",
            json={"subject_id": "agent-b"},
            headers=_auth(_API_TOKEN),
        ).json()

        workspace_a = Path(session_a["workspace_root"])
        workspace_b = Path(session_b["workspace_root"])
        (workspace_a / "own.txt").write_text("A own content", encoding="utf-8")
        (workspace_b / "secret.txt").write_text("B secret content", encoding="utf-8")

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET workspace_root = ? WHERE session_id = ?",
                (str(workspace_b), session_a["session_id"]),
            )

        r_tampered = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session_a["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "secret.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_tampered.status_code == 403
        assert r_tampered.json()["code"] == "WORKSPACE_ISOLATION_VIOLATION"
        assert "B secret content" not in r_tampered.text
        assert (workspace_b / "secret.txt").read_text(encoding="utf-8") == (
            "B secret content"
        )

        events = container.audit_logger.list_events()
        assert any(
            event.session_id == session_a["session_id"]
            and event.event_type == "workspace_isolation_violation"
            for event in events
        )

        # Restore the stored workspace and confirm the session is usable again.
        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET workspace_root = ? WHERE session_id = ?",
                (str(workspace_a), session_a["session_id"]),
            )

        r_restored = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session_a["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "own.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_restored.status_code == 200
        assert r_restored.json()["execution_status"] == "SUCCESS"
        assert r_restored.json()["output"] == "A own content"

        r_verify = client.get("/api/v1/audit/verify", headers=_auth(_APPROVAL_TOKEN))
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True


def test_tampered_workspace_root_does_not_leak_other_session_file(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        container = app.state.container
        session = client.post(
            "/api/v1/sessions",
            json={"subject_id": "tamper-agent"},
            headers=_auth(_API_TOKEN),
        ).json()
        outside_file = tmp_path / "outside.txt"
        outside_file.write_text("outside-secret", encoding="utf-8")

        with container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET workspace_root = ? WHERE session_id = ?",
                (str(tmp_path), session["session_id"]),
            )

        r_tampered = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "outside.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_tampered.status_code == 403
        assert r_tampered.json()["code"] == "WORKSPACE_ISOLATION_VIOLATION"
        assert "outside-secret" not in r_tampered.text
        assert outside_file.read_text(encoding="utf-8") == "outside-secret"
        assert json.loads(r_tampered.text)["error"] == "Request failed"
