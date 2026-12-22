"""Phase 8C.2: Targeted security regression tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_v4.api.app import create_app
from sentinel_v4.api.auth_abuse import LoginRateLimited, SQLiteLoginRateLimiter
from sentinel_v4.config import SentinelConfig
from sentinel_v4.execution.shell import validate_shell_command
from sentinel_v4.persistence.database import SQLiteDatabase

_API_TOKEN = "test-proposer-token-8c2"
_APPROVAL_TOKEN = "test-approver-token-8c2"


# ---------------------------------------------------------------------------
# 1. Approval authorization: concurrency, ALREADY_CONSUMED, HASH_MISMATCH
# ---------------------------------------------------------------------------


def test_concurrent_approval_consumption_single_use_and_hash_mismatch(
    tmp_path: Path,
) -> None:
    from sentinel_v4.approvals.sqlite_approval_manager import SQLiteApprovalManager
    from sentinel_v4.models import (
        DecisionType,
        PolicyDecision,
        PolicyReasonCode,
        RiskLevel,
        SessionContext,
        ToolCallRequest,
        ToolCallProposal,
    )

    db = SQLiteDatabase(tmp_path / "approvals.db")
    db.initialize()
    mgr = SQLiteApprovalManager(db)

    session = SessionContext(
        session_id="sess-8c2",
        subject_id="op-8c2",
        role="operator",
        workspace_root=tmp_path / "ws",
    )
    req_valid = ToolCallRequest(
        request_id="req-1",
        session=session,
        proposal=ToolCallProposal(
            tool_name="fs_write",
            arguments={"path": "out.txt", "content": "hello"},
        ),
        canonical_args_json='{"content":"hello","path":"out.txt"}',
        request_hash="a" * 64,
    )
    req_tampered = ToolCallRequest(
        request_id="req-2",
        session=session,
        proposal=ToolCallProposal(
            tool_name="fs_write",
            arguments={"path": "out.txt", "content": "tampered"},
        ),
        canonical_args_json='{"content":"tampered","path":"out.txt"}',
        request_hash="b" * 64,
    )
    decision = PolicyDecision(
        decision=DecisionType.REQUIRE_APPROVAL,
        reason_code=PolicyReasonCode.APPROVAL_REQUIRED,
        reason="Approval required",
    )

    rec = mgr.create_request(req_valid, decision)
    mgr.approve(rec.approval_id, "approver-1")

    # Mismatched arguments -> consume_if_valid returns False without consuming
    assert mgr.consume_if_valid(rec.approval_id, req_tampered) is False

    # Concurrent consumption attempts with valid arguments -> only one succeeds
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = [
            f.result()
            for f in [pool.submit(mgr.consume_if_valid, rec.approval_id, req_valid) for _ in range(4)]
        ]

    assert results.count(True) == 1
    assert results.count(False) == 3


# ---------------------------------------------------------------------------
# 2. Deployment security: CSP headers & CORS
# ---------------------------------------------------------------------------


def test_deployment_security_csp_and_cors_boundaries(tmp_path: Path) -> None:
    cfg = SentinelConfig(workspace_root=tmp_path / "ws")

    # Wildcard CORS must be rejected
    with pytest.raises(ValueError, match="Wildcard CORS"):
        create_app(cfg, allowed_origins=["*"])

    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    with TestClient(app) as client:
        res = client.get(
            "/health",
            headers={"Origin": "http://127.0.0.1:5173"},
        )
        assert res.status_code == 200
        csp = res.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "connect-src 'self' http://127.0.0.1:8000" in csp
        assert res.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"


# ---------------------------------------------------------------------------
# 3. Login throttling: burst, Retry-After, account & client isolation
# ---------------------------------------------------------------------------


def test_login_throttling_burst_and_bucket_isolation(tmp_path: Path) -> None:
    db = SQLiteDatabase(tmp_path / "throttle.db")
    db.initialize()
    limiter = SQLiteLoginRateLimiter(
        db,
        account_max_attempts=3,
        client_max_attempts=5,
        window_seconds=60.0,
    )

    # Burst failures on alice from client-1
    for _ in range(3):
        limiter.reserve(account_key="alice", client_key="10.0.0.1")

    with pytest.raises(LoginRateLimited) as exc_info:
        limiter.reserve(account_key="alice", client_key="10.0.0.1")
    assert exc_info.value.retry_after >= 1

    # Account bucket isolation: bob from same client-1 is not blocked
    limiter.reserve(account_key="bob", client_key="10.0.0.1")

    # Client bucket isolation: bob from client-2 is unaffected
    limiter.reserve(account_key="bob", client_key="10.0.0.2")


# ---------------------------------------------------------------------------
# 4. Shell execution: Unicode, null bytes, metacharacters, malformed args
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "executable,args",
    [
        ("echo", ["hello\x00world"]),
        ("echo", ["hello; rm -rf /"]),
        ("echo", ["hello && whoami"]),
        ("echo", ["$(whoami)"]),
        ("echo", ["`id`"]),
        ("echo", ["unicøde_π_🚀"]),
        ("bash", ["-c", "echo hi"]),
        ("", ["arg"]),
        ("echo\x00", ["hi"]),
    ],
)
def test_shell_validation_rejects_unsafe_or_disallowed_inputs(
    executable: str,
    args: list[str],
) -> None:
    res = validate_shell_command(
        executable,
        args,
        allowed_executables=frozenset({"ls"}),
        blocked_executables=frozenset({"bash", "sh", "cmd", "powershell"}),
    )
    assert res.valid is False


# ---------------------------------------------------------------------------
# 5. Execution isolation: require_docker_for_high_risk fails closed
# ---------------------------------------------------------------------------


def test_docker_required_fails_closed_when_unavailable(tmp_path: Path, monkeypatch) -> None:
    from sentinel_v4.execution.runners import DockerAvailabilityChecker

    monkeypatch.setattr(
        DockerAvailabilityChecker,
        "is_docker_available",
        lambda self: False,
    )
    cfg = SentinelConfig(workspace_root=tmp_path / "ws", require_docker_for_high_risk=True)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)
    proposer_headers = {"Authorization": f"Bearer {_API_TOKEN}"}

    with TestClient(app) as client:
        sess_res = client.post(
            "/api/v1/sessions",
            headers=proposer_headers,
            json={"subject_id": "op-iso", "role": "operator"},
        )
        session_id = sess_res.json()["session_id"]
        res = client.post(
            "/api/v1/tools/propose",
            headers=proposer_headers,
            json={
                "session_id": session_id,
                "tool_name": "shell_exec",
                "arguments": {"executable": "python", "args": ["--version"]},
            },
        )
        assert res.status_code == 200
        assert res.json()["decision"] in {"BLOCK", "REQUIRE_APPROVAL"}
