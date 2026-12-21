"""Phase 4D.1.2 closure hardening regression tests.

Covers fail-closed session allowlists, finite session expiry propagation and
gateway enforcement, argument resource limits, and Docker-required execution
failing closed through the configured API/demo runner.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.api import create_app, create_trusted_session
from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import SentinelConfig, load_default_policy
from sentinel_v4.execution import (
    RestrictedFileReadExecutor,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
)
from sentinel_v4.interception import InMemoryAuditAdapter, SentinelGateway
from sentinel_v4.models import (
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SandboxProfile,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine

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


class _SpyExecutor:
    def __init__(self, inner) -> None:
        self.calls = 0
        self._inner = inner

    def execute(self, request, sandbox):
        self.calls += 1
        return self._inner.execute(request, sandbox)


class _AlwaysDockerAvailable:
    def is_docker_available(self) -> bool:
        return True


def _build_direct_stack(tmp_path: Path) -> dict[str, Any]:
    ws = tmp_path / "workspace"
    ws.mkdir(exist_ok=True)
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    read_spy = _SpyExecutor(RestrictedFileReadExecutor())
    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_read": read_spy},
        audit_logger=audit,
        approval_manager=approvals,
    )
    return {"ws": ws, "gateway": gateway, "read_spy": read_spy, "audit": audit}


def _session_kwargs(ws: Path) -> dict[str, Any]:
    return {
        "session_id": "sess-hardening",
        "subject_id": "agent-runner",
        "role": "developer",
        "workspace_root": ws.resolve(),
        "allowed_tools": frozenset({"fs_read"}),
    }


# ---------------------------------------------------------------------------
# Finding 2: fail closed on malformed session allowlists
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "raw_allowlist",
    [
        "not-json",
        '{"fs_read": true}',
        '["fs_read", 123]',
        '["unknown_tool"]',
        '["fs_read", "unknown_tool"]',
        '[""]',
        '["   "]',
        '["  fs_read  "]',
        "null",
        "42",
        "true",
    ],
)
def test_malformed_or_unknown_allowlist_makes_session_inactive(
    tmp_path: Path,
    raw_allowlist: str,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "allowlist-op"},
            headers=_auth(_API_TOKEN),
        ).json()
        sid = sess["session_id"]
        workspace = Path(sess["workspace_root"])
        (workspace / "secret.txt").write_text("should not read", encoding="utf-8")

        with app.state.container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET allowed_tools_json = ? WHERE session_id = ?",
                (raw_allowlist, sid),
            )

        r_get = client.get(f"/api/v1/sessions/{sid}", headers=_auth(_API_TOKEN))
        assert r_get.status_code == 200
        assert r_get.json()["active"] is False
        assert r_get.json()["allowed_tools"] == []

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


def test_intentionally_empty_allowlist_remains_valid_and_unrestricted(
    tmp_path: Path,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "empty-allowlist-op"},
            headers=_auth(_API_TOKEN),
        ).json()
        sid = sess["session_id"]
        workspace = Path(sess["workspace_root"])
        (workspace / "hello.txt").write_text("allowed", encoding="utf-8")

        with app.state.container.database.transaction() as conn:
            conn.execute(
                "UPDATE sessions SET allowed_tools_json = ? WHERE session_id = ?",
                ("[]", sid),
            )

        r_get = client.get(f"/api/v1/sessions/{sid}", headers=_auth(_API_TOKEN))
        assert r_get.status_code == 200
        assert r_get.json()["active"] is True
        assert r_get.json()["allowed_tools"] == []

        r_prop = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_prop.status_code == 200
        assert r_prop.json()["execution_status"] == "SUCCESS"
        assert r_prop.json()["output"] == "allowed"


# ---------------------------------------------------------------------------
# Finding 3: finite session expiry propagation and independent gateway checks
# ---------------------------------------------------------------------------

def test_api_session_finite_expiry_is_propagated_to_gateway(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        sess = client.post(
            "/api/v1/sessions",
            json={"subject_id": "expiry-op"},
            headers=_auth(_API_TOKEN),
        ).json()
        sid = sess["session_id"]
        workspace = Path(sess["workspace_root"])
        (workspace / "hello.txt").write_text("ok", encoding="utf-8")

        container = app.state.container
        captured: dict[str, SessionContext] = {}
        original = container.gateway.evaluate_and_execute

        def _spy(proposal, session):
            captured["session"] = session
            return original(proposal, session)

        monkeypatch.setattr(container.gateway, "evaluate_and_execute", _spy)

        r_prop = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "fs_read",
                "arguments": {"path": "hello.txt"},
            },
            headers=_auth(_API_TOKEN),
        )
        assert r_prop.status_code == 200

        expected_expiry = datetime.fromisoformat(sess["expires_at"])
        assert expected_expiry.tzinfo is not None
        propagated = captured["session"].expires_at
        assert propagated is not None
        assert propagated.tzinfo is not None
        assert propagated == expected_expiry

        # The gateway enforces expiry independently of the route-level check.
        expired = captured["session"].model_copy(
            update={"expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)}
        )
        outcome = original(
            ToolCallProposal(tool_name="fs_read", arguments={"path": "hello.txt"}),
            expired,
        )
        assert outcome.decision.decision == DecisionType.BLOCK
        assert outcome.execution.status == ExecutionStatus.BLOCKED


def test_gateway_rejects_missing_malformed_expired_and_accepts_finite_future(
    tmp_path: Path,
) -> None:
    env = _build_direct_stack(tmp_path)
    ws = env["ws"]
    (ws / "hello.txt").write_text("ok", encoding="utf-8")
    gateway = env["gateway"]
    read_spy = env["read_spy"]
    kwargs = _session_kwargs(ws)
    proposal = ToolCallProposal(tool_name="fs_read", arguments={"path": "hello.txt"})

    # Missing expiry (bypasses the model's finite default) fails closed.
    missing = SessionContext.model_construct(**kwargs, expires_at=None)
    missing_out = gateway.evaluate_and_execute(proposal, missing)
    assert missing_out.decision.decision == DecisionType.BLOCK
    assert missing_out.execution.status == ExecutionStatus.BLOCKED
    assert read_spy.calls == 0

    # Timezone-naive (malformed) expiry fails closed.
    naive = SessionContext(**kwargs, expires_at=datetime(2030, 1, 1, 0, 0, 0))
    naive_out = gateway.evaluate_and_execute(proposal, naive)
    assert naive_out.decision.decision == DecisionType.BLOCK
    assert naive_out.execution.status == ExecutionStatus.BLOCKED
    assert read_spy.calls == 0

    # Exact boundary (now >= expires_at) fails closed.
    boundary = SessionContext(**kwargs, expires_at=datetime.now(timezone.utc))
    boundary_out = gateway.evaluate_and_execute(proposal, boundary)
    assert boundary_out.decision.decision == DecisionType.BLOCK
    assert boundary_out.execution.status == ExecutionStatus.BLOCKED
    assert read_spy.calls == 0

    # A finite future expiry is accepted and executes.
    future = SessionContext(
        **kwargs, expires_at=datetime.now(timezone.utc) + timedelta(hours=1)
    )
    future_out = gateway.evaluate_and_execute(proposal, future)
    assert future_out.decision.decision == DecisionType.ALLOW
    assert future_out.execution.status == ExecutionStatus.SUCCESS
    assert read_spy.calls == 1

    # Omitting expiry yields a finite, timezone-aware default (never indefinite).
    default_session = SessionContext(**kwargs)
    assert default_session.expires_at is not None
    assert default_session.expires_at.tzinfo is not None
    assert default_session.expires_at > datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Finding 6: Docker-required execution fails closed through the API runner
# ---------------------------------------------------------------------------

def test_docker_required_execution_fails_closed_through_api_runner(
    tmp_path: Path,
    monkeypatch,
) -> None:
    # Simulate an unavailable Docker daemon deterministically.
    monkeypatch.setattr(
        "sentinel_v4.api.dependencies.DockerAvailabilityChecker.is_docker_available",
        lambda self: False,
    )

    cfg = _make_config(tmp_path)
    app = create_app(cfg, api_token=_API_TOKEN, approval_token=_APPROVAL_TOKEN)

    with TestClient(app) as client:
        dev = create_trusted_session(
            app.state.container,
            subject_id="dev-agent",
            role="developer",
            owner_principal="proposer",
            ttl_seconds=300,
        )
        sid = dev.session_id

        first = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "shell_exec",
                "arguments": {"executable": "git", "args": ["status"]},
            },
            headers=_auth(_API_TOKEN),
        )
        assert first.status_code == 200
        body = first.json()
        assert body["decision"] == "REQUIRE_APPROVAL"
        approval_id = body["approval_id"]
        assert approval_id is not None

        approved = client.post(
            f"/api/v1/approvals/{approval_id}/approve",
            json={},
            headers=_auth(_APPROVAL_TOKEN),
        )
        assert approved.status_code == 200

        second = client.post(
            "/api/v1/tools/propose",
            json={
                "session_id": sid,
                "tool_name": "shell_exec",
                "arguments": {"executable": "git", "args": ["status"]},
                "approval_id": approval_id,
            },
            headers=_auth(_API_TOKEN),
        )
        assert second.status_code == 200
        assert second.json()["execution_status"] == "BLOCKED"
        assert PolicyReasonCode.SANDBOX_UNAVAILABLE.value in (second.json()["error"] or "")


def test_host_runner_refuses_docker_even_when_docker_reports_available(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    executor = RestrictedShellExecutor(
        process_runner=RestrictedHostProcessRunner(),
        sandbox_checker=_AlwaysDockerAvailable(),
    )
    session = SessionContext(**_session_kwargs(ws))
    request = ToolCallRequest.from_proposal(
        ToolCallProposal(
            tool_name="shell_exec",
            arguments={"executable": "git", "args": ["status"]},
        ),
        session,
    )

    result = executor.execute(request, SandboxProfile.DOCKER)
    assert result.status == ExecutionStatus.BLOCKED
    assert PolicyReasonCode.SANDBOX_UNAVAILABLE.value in (result.error or "")
    assert "host fallback" in (result.error or "")
