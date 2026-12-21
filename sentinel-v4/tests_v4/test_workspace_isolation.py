"""Phase 4C.2.2 regression tests for per-session sandbox workspace isolation."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.api import (
    WorkspaceIsolationError,
    build_container,
    create_app,
)
from sentinel_v4.api.workspace import (
    allocate_session_workspace,
    ensure_safe_sandbox_root,
    validate_session_workspace,
)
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
        db_path=tmp_path / "data_v4" / "sentinel.db",
    )


def test_config_rejects_db_or_token_file_inside_sandbox(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    with pytest.raises(ValueError, match="Database path must remain outside sandbox_root"):
        SentinelConfig(
            workspace_root=sandbox,
            sandbox_root=sandbox,
            db_path=sandbox / "sentinel.db",
        )
    with pytest.raises(ValueError, match="Token file must remain outside sandbox_root"):
        SentinelConfig(
            workspace_root=sandbox,
            sandbox_root=sandbox,
            db_path=tmp_path / "sentinel.db",
            token_file=sandbox / "tokens.json",
        )


def test_session_allocation_creates_dedicated_per_session_directories(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        s1 = client.post(
            "/api/v1/sessions",
            json={"subject_id": "operator-agent-01"},
            headers=_auth(_API_TOKEN),
        ).json()
        s2 = client.post(
            "/api/v1/sessions",
            json={"subject_id": "operator-agent-01"},
            headers=_auth(_API_TOKEN),
        ).json()

        p1 = Path(s1["workspace_root"])
        p2 = Path(s2["workspace_root"])
        assert p1 != p2
        assert p1.parent == cfg.sandbox_root.resolve()
        assert p2.parent == cfg.sandbox_root.resolve()
        assert p1.name == s1["session_id"]
        assert p2.name == s2["session_id"]
        assert p1.is_dir() and p2.is_dir()
        assert p1 != tmp_path.resolve()


def test_cross_session_workspace_isolation_relative_and_absolute(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        s_a = client.post(
            "/api/v1/sessions",
            json={"subject_id": "agent-a"},
            headers=_auth(_API_TOKEN),
        ).json()
        s_b = client.post(
            "/api/v1/sessions",
            json={"subject_id": "agent-b"},
            headers=_auth(_API_TOKEN),
        ).json()

        dir_a = Path(s_a["workspace_root"])
        dir_b = Path(s_b["workspace_root"])
        (dir_a / "a.txt").write_text("alpha", encoding="utf-8")
        (dir_b / "secret.txt").write_text("beta-secret", encoding="utf-8")

        # Session A can read its own file
        r_own = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": s_a["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_own.status_code == 200
        assert r_own.json()["execution_status"] == "SUCCESS"
        assert r_own.json()["output"] == "alpha"

        # Session A cannot read Session B via relative traversal
        r_rel = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": s_a["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": f"../{s_b['session_id']}/secret.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_rel.status_code == 200
        assert r_rel.json()["decision"] == "BLOCK"
        assert r_rel.json()["execution_status"] == "BLOCKED"

        # Session A cannot read Session B via absolute path
        r_abs = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": s_a["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": str(dir_b / "secret.txt")},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_abs.status_code == 200
        assert r_abs.json()["decision"] == "BLOCK"
        assert r_abs.json()["execution_status"] == "BLOCKED"


def test_legacy_repo_root_and_tampered_sessions_fail_closed_and_preserve_records(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    outside_dir = tmp_path / "repo_root"
    outside_dir.mkdir(parents=True, exist_ok=True)
    (outside_dir / "secret_src.py").write_text("SECRET = 1", encoding="utf-8")

    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        # Insert a legacy session pointing outside sandbox_root (like sess-eb89151b2b34)
        legacy_id = "sess-eb89151b2b34"
        with app.state.container.database.transaction() as conn:
            now = datetime.now(timezone.utc)
            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, subject_id, role, owner_principal,
                    workspace_root, allowed_tools_json, tainted, created_at,
                    expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    legacy_id,
                    "operator-agent-01",
                    "operator",
                    "proposer",
                    str(outside_dir.resolve()),
                    json.dumps(["fs_read"]),
                    0,
                    now.isoformat(),
                    (now + timedelta(minutes=30)).isoformat(),
                ),
            )

        # Proposal on legacy session must fail closed (403) without invoking executor
        r_legacy = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": legacy_id,
                "tool_name": "fs_read",
                "arguments": {"path": "secret_src.py"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_legacy.status_code == 403
        assert r_legacy.json()["code"] == "WORKSPACE_ISOLATION_VIOLATION"

        # Legacy DB row was NOT rewritten or deleted
        with app.state.container.database.read_connection() as conn:
            row = conn.execute(
                "SELECT workspace_root FROM sessions WHERE session_id = ?",
                (legacy_id,),
            ).fetchone()
        assert row is not None
        assert row["workspace_root"] == str(outside_dir.resolve())

        # Rejection was recorded in audit_events and chain remains valid
        r_verify = client.get("/api/v1/audit/verify", headers=_auth(_APPROVAL_TOKEN))
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True
        events = app.state.container.audit_logger.list_events()
        assert any(
            e.session_id == legacy_id and e.event_type == "workspace_isolation_violation"
            for e in events
        )

        # Tampered session pointing to sandbox_root itself or missing dir also fails closed
        s_valid = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        ).json()
        with app.state.container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET workspace_root = ? WHERE session_id = ?",
                (str(cfg.sandbox_root.resolve()), s_valid["session_id"]),
            )
        r_eq = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": s_valid["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "anything.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_eq.status_code == 403


def test_isolation_audit_failure_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        s = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        ).json()
        # Delete the session workspace directory to trigger WorkspaceIsolationError
        Path(s["workspace_root"]).rmdir()

        def _boom(_event):
            raise RuntimeError("Audit DB unavailable")

        monkeypatch.setattr(app.state.container.audit_logger, "log_event", _boom)
        r = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": s["session_id"],
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r.status_code == 500
        assert r.json()["code"] == "AUDIT_FAILURE"


def test_symlinked_sandbox_root_rejected(tmp_path: Path) -> None:
    real_dir = tmp_path / "real_sandbox"
    real_dir.mkdir()
    link_sandbox = tmp_path / "link_sandbox"
    try:
        link_sandbox.symlink_to(real_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlink creation requires elevated privileges on this host")

    with pytest.raises(WorkspaceIsolationError, match="symlink or Windows reparse-point"):
        ensure_safe_sandbox_root(link_sandbox)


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


def test_config_and_container_reject_reparse_sandbox_and_ancestor(tmp_path: Path) -> None:
    real_target = tmp_path / "real_target"
    real_target.mkdir()

    # 1. Direct symlink/junction supplied as SentinelConfig.sandbox_root
    link_sandbox = tmp_path / "junction_sandbox"
    _create_dir_link_or_junction(link_sandbox, real_target)

    cfg_direct = SentinelConfig(
        workspace_root=link_sandbox,
        sandbox_root=link_sandbox,
        db_path=tmp_path / "db1.db",
    )
    # Lexical normalization must preserve the link path rather than dereferencing it.
    assert cfg_direct.sandbox_root == link_sandbox
    with pytest.raises(WorkspaceIsolationError, match="reparse-point"):
        build_container(
            cfg_direct,
            api_token=_API_TOKEN,
            approval_token=_APPROVAL_TOKEN,
        )

    # 2. Symlinked/junctioned ancestor directory
    link_parent = tmp_path / "junction_parent"
    _create_dir_link_or_junction(link_parent, real_target)
    nested_sandbox = link_parent / "sandbox"

    cfg_ancestor = SentinelConfig(
        workspace_root=nested_sandbox,
        sandbox_root=nested_sandbox,
        db_path=tmp_path / "db2.db",
    )
    with pytest.raises(WorkspaceIsolationError, match="reparse-point ancestor"):
        build_container(
            cfg_ancestor,
            api_token=_API_TOKEN,
            approval_token=_APPROVAL_TOKEN,
        )


def test_validate_session_workspace_rejects_session_id_mismatch(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    dir_a = allocate_session_workspace(sandbox, "sess-aaaa11112222")
    dir_b = allocate_session_workspace(sandbox, "sess-bbbb33334444")

    with pytest.raises(WorkspaceIsolationError, match="session identity"):
        validate_session_workspace(
            str(dir_a),
            sandbox_root=sandbox,
            session_id="sess-bbbb33334444",
        )

    verified_b = validate_session_workspace(
        str(dir_b),
        sandbox_root=sandbox,
        session_id="sess-bbbb33334444",
    )
    assert verified_b == dir_b.resolve(strict=True)
