"""Phase 4B / 4B.2 tests for Authenticated Security API & Authorization Hardening."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_v4.api import (
    API_TOKEN_ENV_VAR,
    APPROVAL_TOKEN_ENV_VAR,
    TokenProvisioningError,
    create_app,
    create_trusted_session,
)
from sentinel_v4.config import SentinelConfig
from sentinel_v4.models import DecisionType, ExecutionStatus, PolicyReasonCode, RiskLevel
from sentinel_v4.models import SessionContext, ToolCallProposal

_API_TOKEN = "proposer-secret-token-1234567890"
_APPROVAL_TOKEN = "approver-secret-token-0987654321"


def _make_config(tmp_path: Path, *, token_file: Path | None = None) -> SentinelConfig:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    return SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
        token_file=token_file,
    )


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_unauthenticated_requests_rejected_401(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        endpoints = [
            ("POST", "/api/v1/sessions", {"subject_id": "alice"}),
            ("GET", "/api/v1/sessions/sess-nonexistent", None),
            (
                "POST",
                "/api/v1/tools/propose",
                {"session_id": "s1", "tool_name": "fs_read", "arguments": {"path": "hello.txt"}},
            ),
            ("GET", "/api/v1/approvals", None),
            ("GET", "/api/v1/approvals/appr-1", None),
            ("POST", "/api/v1/approvals/appr-1/approve", {}),
            ("POST", "/api/v1/approvals/appr-1/reject", {}),
            ("GET", "/api/v1/audit/events", None),
            ("GET", "/api/v1/audit/verify", None),
        ]
        for method, path, payload in endpoints:
            assert client.request(method, path, json=payload).status_code == 401
            assert (
                client.request(method, path, json=payload, headers=_auth("wrong")).status_code
                == 401
            )
            assert (
                client.request(
                    method,
                    path,
                    json=payload,
                    headers={"Authorization": "Basic dXNlcjpwYXNz"},
                ).status_code
                == 401
            )


def test_proposer_and_approver_scope_separation(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        # Approver token cannot perform ordinary proposer operations (403)
        r_sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_sess.status_code == 403

        r_prop = client.post(
            "/api/v1/tools/propose",
            json={"session_id": "s1", "tool_name": "fs_read", "arguments": {"path": "hello.txt"}},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_prop.status_code == 403

        # Proposer token cannot approve, reject, or verify audit (403)
        assert (
            client.post(
                "/api/v1/approvals/appr-1/approve",
                json={},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/approvals/appr-1/reject",
                json={},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.get("/api/v1/audit/verify", headers=_auth(_API_TOKEN)).status_code == 403
        )

        # Approver token CAN verify audit
        r_verify = client.get("/api/v1/audit/verify", headers=_auth(_APPROVAL_TOKEN))
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True

        # Client cannot pass decided_by in JSON (422 extra_forbidden)
        r_impersonate = client.post(
            "/api/v1/approvals/appr-1/approve",
            json={"decided_by": "security-lead"},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_impersonate.status_code == 422


def test_identical_proposer_and_approver_tokens_rejected(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token="same-token-1234", approval_token="same-token-1234")
    with pytest.raises(TokenProvisioningError, match="distinct"):
        with TestClient(app):
            pass


def test_missing_credentials_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(API_TOKEN_ENV_VAR, raising=False)
    monkeypatch.delenv(APPROVAL_TOKEN_ENV_VAR, raising=False)
    cfg = _make_config(tmp_path, token_file=None)
    app = create_app(cfg)
    with pytest.raises(TokenProvisioningError, match="No credentials configured"):
        with TestClient(app):
            pass


def test_token_file_provisioning_persists_across_restarts_and_never_leaks(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token_file = tmp_path / "secrets" / "tokens.json"
    cfg = _make_config(tmp_path, token_file=token_file)

    app1 = create_app(cfg)
    with TestClient(app1) as client1:
        t1_api = app1.state.container.api_token
        t1_appr = app1.state.container.approval_token
        assert t1_api != t1_appr
        assert len(t1_api) >= 32
        assert len(t1_appr) >= 32
        assert token_file.exists()

        r_health = client1.get("/health")
        r_ready = client1.get("/health/ready")
        r_401 = client1.get("/api/v1/audit/verify", headers=_auth("bad"))
        for text in (r_health.text, r_ready.text, r_401.text, caplog.text):
            assert t1_api not in text
            assert t1_appr not in text

    # Restart must load the exact same tokens without regenerating
    app2 = create_app(cfg)
    with TestClient(app2) as client2:
        assert app2.state.container.api_token == t1_api
        assert app2.state.container.approval_token == t1_appr
        assert client2.get("/api/v1/audit/verify", headers=_auth(t1_appr)).status_code == 200


def test_session_role_restrictions_and_server_side_elevation(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        # Privileged and unknown roles rejected (403)
        for bad_role in ("admin", "developer", "superuser", "root"):
            r_bad = client.post(
                "/api/v1/sessions",
                json={"subject_id": "alice", "role": bad_role},
                headers=_auth(_API_TOKEN),
            )
            assert r_bad.status_code == 403, f"Role {bad_role} must be rejected"

        # Extra trusted-context fields rejected (422)
        r_extra = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice", "workspace_root": "/etc"},
            headers=_auth(_API_TOKEN),
        )
        assert r_extra.status_code == 422

        # Default role is 'operator'
        r_ok = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        )
        assert r_ok.status_code == 201
        sess = r_ok.json()
        assert sess["role"] == "operator"
        assert sess["owner_principal"] == "proposer"
        assert sess["workspace_root"] == str((cfg.sandbox_root / sess["session_id"]).resolve())
        assert sess["tainted"] is False


def test_cross_session_isolation_for_sessions_approvals_and_audit(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        container = app.state.container
        # Create a proposer-owned session via API
        proposer_sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        ).json()
        proposer_sid = proposer_sess["session_id"]

        # Create a separate principal's trusted session server-side
        other_sess = create_trusted_session(
            container,
            subject_id="bob",
            role="developer",
            owner_principal="other-agent",
            ttl_seconds=container.config.browser_session_ttl_seconds,
        )
        other_sid = other_sess.session_id

        # Trigger a read and a pending approval in other_sid via gateway
        other_ctx = SessionContext(
            session_id=other_sid,
            subject_id="bob",
            role="developer",
            workspace_root=Path(other_sess.workspace_root),
            allowed_tools=frozenset(other_sess.allowed_tools),
            expires_at=other_sess.expires_at,
        )
        container.gateway.evaluate_and_execute(
            ToolCallProposal(tool_name="fs_read", arguments={"path": "hello.txt"}),
            other_ctx,
        )
        other_outcome = container.gateway.evaluate_and_execute(
            ToolCallProposal(
                tool_name="fs_write",
                arguments={"path": "bob.txt", "content": "secret"},
            ),
            other_ctx,
        )
        other_appr_id = other_outcome.approval_id
        assert other_appr_id is not None

        # Proposer cannot access other-agent's session, tools, approval, or audit
        assert (
            client.get(f"/api/v1/sessions/{other_sid}", headers=_auth(_API_TOKEN)).status_code
            == 403
        )
        assert (
            client.post(
                "/api/v1/tools/propose",
                json={
                    "session_id": other_sid,
                    "tool_name": "fs_read",
                    "arguments": {"path": "hello.txt"},
                },
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )
        assert (
            client.get(f"/api/v1/approvals/{other_appr_id}", headers=_auth(_API_TOKEN)).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/audit/events?session_id={other_sid}",
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )

        # Proposer listings only show proposer-owned records
        r_appr_list = client.get("/api/v1/approvals", headers=_auth(_API_TOKEN))
        assert r_appr_list.status_code == 200
        assert all(
            item["session_id"] == proposer_sid for item in r_appr_list.json()["items"]
        )

        r_audit_list = client.get("/api/v1/audit/events", headers=_auth(_API_TOKEN))
        assert r_audit_list.status_code == 200
        assert all(
            item["session_id"] == proposer_sid for item in r_audit_list.json()["items"]
        )

        # Approver sees all approvals and audit events
        r_all_appr = client.get("/api/v1/approvals", headers=_auth(_APPROVAL_TOKEN))
        assert r_all_appr.status_code == 200
        assert any(item["approval_id"] == other_appr_id for item in r_all_appr.json()["items"])

        r_all_audit = client.get(
            f"/api/v1/audit/events?session_id={other_sid}",
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_all_audit.status_code == 200
        assert r_all_audit.json()["total"] >= 1


def test_approval_lifecycle_server_identity_and_replay_protection(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        # Trusted server-side elevation assigns 'developer' role to proposer's session
        dev_sess = create_trusted_session(
            app.state.container,
            subject_id="alice",
            role="developer",
            owner_principal="proposer",
            ttl_seconds=app.state.container.config.browser_session_ttl_seconds,
        )
        sid = dev_sess.session_id

        # Propose fs_write -> REQUIRE_APPROVAL
        r_req = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "approved write"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_req.status_code == 200
        req_body = r_req.json()
        assert req_body["decision"] == "REQUIRE_APPROVAL"
        approval_id = req_body["approval_id"]
        assert approval_id is not None

        # Proposer cannot self-approve
        assert (
            client.post(
                f"/api/v1/approvals/{approval_id}/approve",
                json={},
                headers=_auth(_API_TOKEN),
            ).status_code
            == 403
        )

        # Approver approves; decided_by is derived server-side as 'approver'
        r_approve = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            json={"comment": "reviewed"},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_approve.status_code == 200
        assert r_approve.json()["status"] == "APPROVED"
        assert r_approve.json()["decided_by"] == "approver"

        # Proposer executes with approval_id
        r_exec = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "approved write"},
                "approval_id": approval_id,
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_exec.status_code == 200
        assert r_exec.json()["execution_status"] == "SUCCESS"
        assert (Path(dev_sess.workspace_root) / "out.txt").read_text(encoding="utf-8") == "approved write"

        # Replay of consumed approval fails closed
        r_replay = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "approved write"},
                "approval_id": approval_id,
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_replay.status_code == 200
        assert r_replay.json()["execution_status"] != "SUCCESS"

        # Rejection flow
        r_req2 = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_write",
                "arguments": {"path": "rejected.txt", "content": "nope"},
            },
            headers=_auth(_API_TOKEN),
        ).json()
        appr2 = r_req2["approval_id"]
        r_reject = client.post(
            f"/api/v1/approvals/{appr2}/reject",
            json={},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert r_reject.status_code == 200
        assert r_reject.json()["status"] == "REJECTED"
        assert r_reject.json()["decided_by"] == "approver"
        assert (
            client.post(
                f"/api/v1/approvals/{appr2}/approve",
                json={},
                headers=_auth(_APPROVAL_TOKEN),
            ).status_code
            == 409
        )


def test_global_request_size_limit_and_malformed_content_length(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(
        cfg,
        api_token=_API_TOKEN,
        approval_token=_APPROVAL_TOKEN,
        max_body_bytes=100_000,
    )

    with TestClient(app) as client:
        sid = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        ).json()["session_id"]
        (cfg.sandbox_root / sid / "hello.txt").write_text("hello sentinel", encoding="utf-8")

        # Exceeds per-tool 65,536-byte limit but under 100,000-byte global limit -> 422
        r_tool_limit = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "a" * 70_000},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_tool_limit.status_code == 422

        # Exceeds global 100,000-byte ASGI limit -> 413 before JSON deserialization
        r_global_limit = client.post(
            "/api/v1/tools/propose",
            content=b'{"session_id":"' + (b"x" * 105_000) + b'"}',
            headers={**_auth(_API_TOKEN), "Content-Type": "application/json"},
        )
        assert r_global_limit.status_code == 413
        assert r_global_limit.json()["code"] == "PAYLOAD_TOO_LARGE"

        # Malformed Content-Length -> 400
        r_bad_cl = client.post(
            "/api/v1/sessions",
            content=b"{}",
            headers={
                **_auth(_API_TOKEN),
                "Content-Type": "application/json",
                "Content-Length": "not-an-int",
            },
        )
        assert r_bad_cl.status_code == 400
        assert r_bad_cl.json()["code"] == "INVALID_CONTENT_LENGTH"


def test_concurrent_session_reads_and_tool_proposals(tmp_path: Path) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        sid = client.post(
            "/api/v1/sessions",
            json={"subject_id": "alice"},
            headers=_auth(_API_TOKEN),
        ).json()["session_id"]
        (cfg.sandbox_root / sid / "hello.txt").write_text("hello sentinel", encoding="utf-8")

        def _worker(idx: int) -> tuple[int, int]:
            r_get = client.get(f"/api/v1/sessions/{sid}", headers=_auth(_API_TOKEN))
            r_prop = client.post(
                "/api/v1/tools/propose",
                json={
                    "session_id": sid,
                    "tool_name": "fs_read",
                    "arguments": {"path": "hello.txt"},
                    "rationale": f"concurrent-{idx}",
                },
                headers=_auth(_API_TOKEN),
            )
            return r_get.status_code, r_prop.status_code

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(12)))

        assert all(get_code == 200 and prop_code == 200 for get_code, prop_code in results)

        r_verify = client.get("/api/v1/audit/verify", headers=_auth(_APPROVAL_TOKEN))
        assert r_verify.status_code == 200
        assert r_verify.json()["valid"] is True
        assert r_verify.json()["checked_events"] >= 24


def test_symlinked_token_file_and_parent_rejected(tmp_path: Path) -> None:
    from sentinel_v4.api import load_or_provision_tokens

    target = tmp_path / "real_tokens.json"
    target.write_text('{"api_token":"a","approval_token":"b"}', encoding="utf-8")

    # 1. Symlinked token file
    link_file = tmp_path / "link_tokens.json"
    try:
        link_file.symlink_to(target)
    except OSError:
        pytest.skip("Filesystem symlink creation requires elevated privileges on this host")

    with pytest.raises(TokenProvisioningError, match="symlinked or reparse-point"):
        load_or_provision_tokens(token_file=link_file)

    # 2. Symlinked parent directory
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    link_dir = tmp_path / "link_dir"
    try:
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except OSError:
        pytest.skip("Directory symlink creation requires elevated privileges on this host")

    with pytest.raises(TokenProvisioningError, match="symlinked or reparse-point directory"):
        load_or_provision_tokens(token_file=link_dir / "tokens.json")


def test_permissive_posix_token_file_rejected(tmp_path: Path) -> None:
    import os
    from sentinel_v4.api import load_or_provision_tokens

    if os.name == "nt":
        pytest.skip("POSIX permission mode bits are not enforced on Windows")

    token_file = tmp_path / "permissive_tokens.json"
    token_file.write_text(
        '{"api_token":"token-a-123456","approval_token":"token-b-654321"}',
        encoding="utf-8",
    )
    os.chmod(token_file, 0o644)
    with pytest.raises(TokenProvisioningError, match="too permissive"):
        load_or_provision_tokens(token_file=token_file)


def test_token_leakage_never_appears_in_errors_or_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    token_file = tmp_path / "secrets" / "leaky_tokens.json"
    token_file.parent.mkdir(parents=True, exist_ok=True)
    token_file.write_text(
        '{"api_token":"leak-api-value-1234567890abcdef","approval_token":"leak-appr-value-0987654321"}',
        encoding="utf-8",
    )

    from sentinel_v4.api import load_or_provision_tokens

    with pytest.raises(TokenProvisioningError) as excinfo:
        load_or_provision_tokens(token_file=token_file)

    assert "leak-api-value-1234567890abcdef" not in str(excinfo.value)
    assert "leak-appr-value-0987654321" not in str(excinfo.value)
    assert "leak-api-value-1234567890abcdef" not in caplog.text
    assert "leak-appr-value-0987654321" not in caplog.text


def test_posix_token_file_and_directory_modes_are_0600_0700(tmp_path: Path) -> None:
    import os as _os
    import stat as _stat
    from sentinel_v4.api import load_or_provision_tokens

    if _os.name == "nt":
        pytest.skip("POSIX permission mode bits are not enforced on Windows")

    permissive_dir = tmp_path / "posix_secrets"
    permissive_dir.mkdir()
    _os.chmod(permissive_dir, 0o755)
    permissive_file = permissive_dir / "tokens.json"
    permissive_file.write_text(
        '{"api_token":"token-a-1234567890abcdef","approval_token":"token-b-0987654321"}',
        encoding="utf-8",
    )
    _os.chmod(permissive_file, 0o644)
    with pytest.raises(TokenProvisioningError, match="too permissive"):
        load_or_provision_tokens(token_file=permissive_file)

    strict_dir = tmp_path / "posix_secrets2"
    strict_dir.mkdir()
    _os.chmod(strict_dir, 0o755)
    strict_file = strict_dir / "tokens.json"
    tokens = load_or_provision_tokens(token_file=strict_file)
    assert strict_file.exists()
    assert _stat.S_IMODE(strict_file.stat().st_mode) == 0o600
    assert _stat.S_IMODE(strict_dir.stat().st_mode) == 0o700


def test_token_file_atomic_failure_cleans_temp_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sentinel_v4.api import load_or_provision_tokens
    from sentinel_v4.api import auth as auth_module

    token_dir = tmp_path / "secrets"
    token_file = token_dir / "tokens.json"

    def _fail_publish(_tmp_path: Path, _path: Path) -> bool:
        raise OSError("Simulated atomic publish failure")

    monkeypatch.setattr(auth_module, "_publish_new_token_file", _fail_publish)
    with pytest.raises(TokenProvisioningError, match="Failed to persist protected token file"):
        load_or_provision_tokens(token_file=token_file)

    leftovers = list(token_dir.iterdir()) if token_dir.exists() else []
    assert leftovers == []


def test_duplicate_content_length_and_chunked_streaming_body_limit() -> None:
    import asyncio
    import json as _json
    from sentinel_v4.api.app import MaxBodySizeMiddleware

    async def _dummy_app(_scope, receive, send) -> None:
        while True:
            msg = await receive()
            if msg["type"] == "http.request" and not msg.get("more_body", False):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = MaxBodySizeMiddleware(_dummy_app, max_body_bytes=64)

    async def _run(headers: list[tuple[bytes, bytes]], chunks: list[bytes]) -> tuple[int, dict]:
        idx = 0
        sent: list[dict] = []

        async def _receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {
                    "type": "http.request",
                    "body": chunk,
                    "more_body": idx < len(chunks),
                }
            return {"type": "http.disconnect"}

        async def _send(message: dict) -> None:
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/", "headers": headers}
        await middleware(scope, _receive, _send)
        status_code = sent[0]["status"]
        body = _json.loads(sent[1]["body"].decode("utf-8")) if len(sent) > 1 and sent[1]["body"] else {}
        return status_code, body

    # 1. Duplicate Content-Length headers -> 400
    dup_status, dup_body = asyncio.run(
        _run([(b"content-length", b"10"), (b"content-length", b"20")], [b"{}"])
    )
    assert dup_status == 400
    assert dup_body["code"] == "DUPLICATE_CONTENT_LENGTH"

    # 2. Chunked request without Content-Length exceeding max_body_bytes -> 413
    chunked_status, chunked_body = asyncio.run(
        _run([], [b"a" * 40, b"b" * 40])
    )
    assert chunked_status == 413
    assert chunked_body["code"] == "PAYLOAD_TOO_LARGE"
