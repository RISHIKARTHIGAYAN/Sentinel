"""Phase 5A tests for POST /api/v1/agent/run controlled agent integration."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from sentinel_v4.adapters import ScriptedModelAdapter
from sentinel_v4.api import create_app
from sentinel_v4.api.routes import create_trusted_session
from sentinel_v4.config import SentinelConfig


def _build_test_app(tmp_path: Path, adapter=None):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    cfg = SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    app = create_app(
        cfg,
        api_token="test-api-token",
        approval_token="test-approval-token",
        admin_token="test-admin-token-0123456789abcdef",
    )
    if adapter is not None:
        app.state.model_adapter = adapter
    return app, sandbox


def _api_headers() -> dict[str, str]:
    return {"Authorization": "Bearer test-api-token"}


def _approval_headers() -> dict[str, str]:
    return {"Authorization": "Bearer test-approval-token"}


def _create_session(
    client: TestClient,
    subject_id: str = "agent-user",
    elevate: bool = False,
    app=None,
) -> dict:
    if elevate and app is not None:
        row = create_trusted_session(
            app.state.container,
            subject_id=subject_id,
            role="developer",
            ttl_seconds=900,
        )
        return {
            "session_id": row.session_id,
            "workspace_root": str(row.workspace_root),
        }
    resp = client.post(
        "/api/v1/sessions",
        json={"subject_id": subject_id},
        headers=_api_headers(),
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_agent_run_requires_authentication(tmp_path: Path):
    app, _ = _build_test_app(tmp_path)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": "missing", "task": "Read notes"},
        )
        assert resp.status_code == 401


def test_agent_run_allowed_tool_execution(tmp_path: Path):
    adapter = ScriptedModelAdapter(
        [
            json.dumps(
                {
                    "kind": "tool_proposal",
                    "schema_version": "1.0",
                    "tool_name": "fs_read",
                    "arguments": {"path": "notes.txt"},
                    "rationale": "Read project notes",
                }
            ),
            json.dumps(
                {
                    "kind": "final",
                    "schema_version": "1.0",
                    "content": "Summary: Sentinel V4 is active.",
                }
            ),
        ]
    )
    app, _ = _build_test_app(tmp_path, adapter=adapter)
    with TestClient(app) as client:
        session = _create_session(client)
        Path(session["workspace_root"], "notes.txt").write_text(
            "Sentinel V4 is active.", encoding="utf-8"
        )

        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": session["session_id"], "task": "Summarize notes.txt"},
            headers=_api_headers(),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["state"] == "COMPLETED"
        assert data["final_response"] == "Summary: Sentinel V4 is active."
        assert data["tool_call_count"] == 1
        assert data["tool_calls"][0]["tool_name"] == "fs_read"
        assert data["pending_approval_id"] is None


def test_agent_run_approval_required_approve_and_replay_prevented(tmp_path: Path):
    adapter = ScriptedModelAdapter(
        [
            json.dumps(
                {
                    "kind": "tool_proposal",
                    "schema_version": "1.0",
                    "tool_name": "fs_write",
                    "arguments": {"path": "out.txt", "content": "hello"},
                    "rationale": "Write output file",
                }
            ),
        ]
    )
    app, _ = _build_test_app(tmp_path, adapter=adapter)
    with TestClient(app) as client:
        session = _create_session(client, elevate=True, app=app)
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": session["session_id"], "task": "Write out.txt"},
            headers=_api_headers(),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["state"] == "PAUSED_APPROVAL"
        approval_id = data["pending_approval_id"]
        assert approval_id is not None

        # Approve via approval endpoint
        approve_resp = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            json={"comment": "Approved for test"},
            headers=_approval_headers(),
        )
        assert approve_resp.status_code == 200, approve_resp.text
        assert approve_resp.json()["status"] == "APPROVED"

        # Execute once with the approved ID
        exec_resp = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session["session_id"],
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "hello"},
                "approval_id": approval_id,
            },
            headers=_api_headers(),
        )
        assert exec_resp.status_code == 200, exec_resp.text
        assert exec_resp.json()["execution_status"] == "SUCCESS"

        # Replay with the same approval_id must be blocked
        replay_resp = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session["session_id"],
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "hello"},
                "approval_id": approval_id,
            },
            headers=_api_headers(),
        )
        assert replay_resp.status_code == 200, replay_resp.text
        assert replay_resp.json()["decision"] in ("DENY", "REQUIRE_APPROVAL")
        assert replay_resp.json()["execution_status"] != "SUCCESS"


def test_agent_run_approval_denial(tmp_path: Path):
    adapter = ScriptedModelAdapter(
        [
            json.dumps(
                {
                    "kind": "tool_proposal",
                    "schema_version": "1.0",
                    "tool_name": "fs_write",
                    "arguments": {"path": "denied.txt", "content": "nope"},
                    "rationale": "Write denied file",
                }
            ),
        ]
    )
    app, _ = _build_test_app(tmp_path, adapter=adapter)
    with TestClient(app) as client:
        session = _create_session(client, elevate=True, app=app)
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": session["session_id"], "task": "Write denied.txt"},
            headers=_api_headers(),
        )
        assert resp.status_code == 200
        approval_id = resp.json()["pending_approval_id"]
        assert approval_id is not None

        reject_resp = client.post(
            f"/api/v1/approvals/{approval_id}/reject",
            json={"comment": "Denied"},
            headers=_approval_headers(),
        )
        assert reject_resp.status_code == 200
        assert reject_resp.json()["status"] == "REJECTED"

        # Attempting to execute with rejected approval_id must not succeed
        exec_resp = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": session["session_id"],
                "tool_name": "fs_write",
                "arguments": {"path": "denied.txt", "content": "nope"},
                "approval_id": approval_id,
            },
            headers=_api_headers(),
        )
        assert exec_resp.status_code == 200
        assert exec_resp.json()["execution_status"] != "SUCCESS"


def test_agent_run_invalid_request_handling(tmp_path: Path):
    app, _ = _build_test_app(tmp_path)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": "s1", "task": "   ", "extra_field": "bad"},
            headers=_api_headers(),
        )
        assert resp.status_code == 422


def test_agent_run_gateway_blocks_path_traversal(tmp_path: Path):
    adapter = ScriptedModelAdapter(
        [
            json.dumps(
                {
                    "kind": "tool_proposal",
                    "schema_version": "1.0",
                    "tool_name": "fs_read",
                    "arguments": {"path": "../../etc/passwd"},
                    "rationale": "Attempt traversal",
                }
            ),
        ]
    )
    app, _ = _build_test_app(tmp_path, adapter=adapter)
    with TestClient(app) as client:
        session = _create_session(client)
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": session["session_id"], "task": "Read outside workspace"},
            headers=_api_headers(),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["state"] == "BLOCKED"
        assert data["tool_call_count"] == 1


def test_agent_run_session_isolation(tmp_path: Path):
    app, _ = _build_test_app(tmp_path)
    with TestClient(app) as client:
        # Create session with API token, then try to access non-existent/other session
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": "non-existent-session", "task": "Hello"},
            headers=_api_headers(),
        )
        assert resp.status_code == 404


def test_agent_run_error_handling_sanitizes_adapter_exception(tmp_path: Path):
    class FailingAdapter:
        def generate(self, prompt: str) -> str:
            raise RuntimeError("secret-internal-stack-detail")

    app, _ = _build_test_app(tmp_path, adapter=FailingAdapter())
    with TestClient(app) as client:
        session = _create_session(client)
        resp = client.post(
            "/api/v1/agent/run",
            json={"session_id": session["session_id"], "task": "Run failing adapter"},
            headers=_api_headers(),
        )
        assert resp.status_code == 200, resp.text
        data = resp.json()
        assert data["state"] == "ERROR"
        assert "secret-internal-stack-detail" not in (data["error"] or "")
