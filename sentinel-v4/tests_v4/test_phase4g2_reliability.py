"""Focused Phase 4G.2 tests for multi-step orchestration, retries, duplicate prevention, and security."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.execution import (
    RestrictedFileReadExecutor,
    RestrictedFileWriteExecutor,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
)
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.models import DecisionType, SessionContext
from sentinel_v4.orchestration import OrchestrationState, Orchestrator
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class _FlakyAdapter:
    """Adapter that raises transient RuntimeError N times before returning a valid response."""

    def __init__(self, fail_count: int, final_content: str = "Recovered.") -> None:
        self._fail_count = fail_count
        self._calls = 0
        self._final_content = final_content

    def generate(self, context: str) -> dict[str, Any]:
        self._calls += 1
        if self._calls <= self._fail_count:
            raise RuntimeError("Ollama connection error")
        return {
            "kind": "final",
            "schema_version": "1.0",
            "content": self._final_content,
        }


class _SequenceAdapter:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self._idx = 0

    def generate(self, context: str) -> dict[str, Any]:
        resp = self._responses[self._idx]
        self._idx += 1
        return resp


def _build_gateway(tmp_path: Path, *, approve_all: bool = False) -> tuple[SentinelGateway, InMemoryApprovalManager]:
    policy = load_default_policy()
    registry = create_default_registry()
    approval_manager = InMemoryApprovalManager(ttl_seconds=300)
    gw = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={
            "fs_read": RestrictedFileReadExecutor(),
            "fs_write": RestrictedFileWriteExecutor(),
            "shell_exec": RestrictedShellExecutor(process_runner=RestrictedHostProcessRunner()),
        },
        approval_manager=approval_manager,
    )
    return gw, approval_manager


def _make_session(tmp_path: Path, *, role: str = "developer") -> SessionContext:
    return SessionContext(
        session_id="sess-4g2",
        subject_id="dev-1",
        role=role,
        workspace_root=str(tmp_path),
    )


def test_transient_model_error_retries_and_succeeds(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = _FlakyAdapter(fail_count=2, final_content="Success after retry")
    orch = Orchestrator(adapter, gw, max_retries=2, retry_backoff_seconds=0.0)
    res = orch.run("Do task", session)

    assert res.state == OrchestrationState.COMPLETED
    assert res.final_response == "Success after retry"
    assert res.retry_count == 2


def test_transient_model_error_exhausts_retries_and_errors(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = _FlakyAdapter(fail_count=5)
    orch = Orchestrator(adapter, gw, max_retries=2, retry_backoff_seconds=0.0)
    res = orch.run("Do task", session)

    assert res.state == OrchestrationState.ERROR
    assert res.retry_count == 2
    assert "Ollama connection error" in (res.error or "")


def test_multi_step_two_reads_then_final(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    (tmp_path / "b.txt").write_text("beta", encoding="utf-8")
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = _SequenceAdapter(
        [
            {"kind": "tool_proposal", "schema_version": "1.0", "tool_name": "fs_read", "arguments": {"path": "a.txt"}},
            {"kind": "tool_proposal", "schema_version": "1.0", "tool_name": "fs_read", "arguments": {"path": "b.txt"}},
            {"kind": "final", "schema_version": "1.0", "content": "Combined alpha and beta."},
        ]
    )
    orch = Orchestrator(adapter, gw, max_steps=5, max_tool_calls=5)
    res = orch.run("Read a.txt and b.txt", session)

    assert res.state == OrchestrationState.COMPLETED
    assert res.tool_call_count == 2
    assert res.steps == 3
    assert res.final_response == "Combined alpha and beta."


def test_duplicate_write_proposal_prevented(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path, role="admin")
    write_prop = {
        "kind": "tool_proposal",
        "schema_version": "1.0",
        "tool_name": "fs_write",
        "arguments": {"path": "out.txt", "content": "hello"},
    }
    adapter = _SequenceAdapter([write_prop, write_prop])
    orch = Orchestrator(adapter, gw, max_steps=5, max_tool_calls=5)
    res = orch.run("Write out.txt", session)

    # First write pauses for approval (or if allowed, second would be blocked as duplicate)
    assert res.state in (OrchestrationState.PAUSED_APPROVAL, OrchestrationState.BLOCKED)
    assert res.tool_call_count == 1


def test_malformed_json_not_retried(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = _SequenceAdapter(["not-json"])  # type: ignore[list-item]
    orch = Orchestrator(adapter, gw, max_retries=2, retry_backoff_seconds=0.0)
    res = orch.run("Do task", session)

    assert res.state == OrchestrationState.ERROR
    assert res.retry_count == 0


def test_gateway_block_not_retried(tmp_path: Path) -> None:
    gw, _ = _build_gateway(tmp_path)
    session = _make_session(tmp_path, role="operator")
    adapter = _SequenceAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "hi"},
            }
        ]
    )
    orch = Orchestrator(adapter, gw, max_retries=2, retry_backoff_seconds=0.0)
    res = orch.run("Write out.txt", session)

    assert res.state == OrchestrationState.BLOCKED
    assert res.retry_count == 0


def test_approval_pause_trusted_approval_and_replay_rejected(tmp_path: Path) -> None:
    from sentinel_v4.agent import ControlledAgent

    gw, approval_manager = _build_gateway(tmp_path)
    session = _make_session(tmp_path, role="developer")
    write_prop = {
        "kind": "tool_proposal",
        "schema_version": "1.0",
        "tool_name": "fs_write",
        "arguments": {"path": "approved.txt", "content": "ok"},
    }
    adapter = _SequenceAdapter([write_prop])
    orch = Orchestrator(adapter, gw, max_steps=5, max_tool_calls=5)
    res = orch.run("Write approved.txt", session)

    assert res.state == OrchestrationState.PAUSED_APPROVAL
    assert res.pending_approval_id is not None
    assert not (tmp_path / "approved.txt").exists()

    approval_manager.approve(res.pending_approval_id, "human-approver-1")
    outcome = ControlledAgent(gw, session).propose(
        tool_name="fs_write",
        arguments={"path": "approved.txt", "content": "ok"},
        approval_id=res.pending_approval_id,
    )
    assert outcome.execution.status.value == "SUCCESS"
    assert (tmp_path / "approved.txt").read_text(encoding="utf-8") == "ok"

    replay = ControlledAgent(gw, session).propose(
        tool_name="fs_write",
        arguments={"path": "approved.txt", "content": "ok"},
        approval_id=res.pending_approval_id,
    )
    assert replay.decision.decision == DecisionType.REQUIRE_APPROVAL
