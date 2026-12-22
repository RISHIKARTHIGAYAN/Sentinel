"""Comprehensive tests for Sentinel V4 bounded orchestration and adapters."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from sentinel_v4.adapters import ScriptedModelAdapter
from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.execution import (
    RestrictedFileReadExecutor,
    RestrictedFileWriteExecutor,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
)
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.models import DecisionType, ExecutionStatus, SessionContext
from sentinel_v4.orchestration import OrchestrationState, Orchestrator
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class RecordingAdapter:
    """Adapter that records every context passed to generate()."""

    def __init__(self, responses: list[Any]) -> None:
        self._responses = list(responses)
        self._index = 0
        self.recorded_contexts: list[str] = []

    def generate(self, context: str) -> Any:
        self.recorded_contexts.append(context)
        if self._index >= len(self._responses):
            return {
                "kind": "final",
                "schema_version": "1.0",
                "content": "Fallback final response.",
            }
        resp = self._responses[self._index]
        self._index += 1
        return resp


def _build_gateway(tmp_path: Path, *, approve_all: bool = False) -> SentinelGateway:
    policy = load_default_policy()
    registry = create_default_registry()
    approval_manager = InMemoryApprovalManager(ttl_seconds=300)
    return SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={
            "fs_read": RestrictedFileReadExecutor(),
            "fs_write": RestrictedFileWriteExecutor(),
            "shell_exec": RestrictedShellExecutor(
                process_runner=RestrictedHostProcessRunner()
            ),
        },
        approval_manager=approval_manager,
    )


def _make_session(
    ws: Path,
    *,
    allowed_tools: frozenset[str] = frozenset({"fs_read", "fs_write", "shell_exec"}),
    expires_at: datetime | None = None,
) -> SessionContext:
    kwargs: dict[str, Any] = {
        "session_id": "orch-test-session",
        "subject_id": "orch-test-agent",
        "role": "developer",
        "workspace_root": ws.resolve(),
        "allowed_tools": allowed_tools,
    }
    if expires_at is not None:
        kwargs["expires_at"] = expires_at
    return SessionContext(**kwargs)


# 1. Final response without tool calls
def test_final_response_without_tool_calls(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [{"kind": "final", "schema_version": "1.0", "content": "Done immediately."}]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Say hello", session)

    assert result.state == OrchestrationState.COMPLETED
    assert result.final_response == "Done immediately."
    assert result.tool_call_count == 0
    assert result.steps == 1
    assert result.error is None


# 2. Successful read operation
def test_successful_read_operation(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("hello sentinel", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "notes.txt"},
                "rationale": "Read notes",
            },
            {"kind": "final", "schema_version": "1.0", "content": "Read complete."},
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read notes.txt", session)

    assert result.state == OrchestrationState.COMPLETED
    assert result.final_response == "Read complete."
    assert result.tool_call_count == 1
    assert result.steps == 2
    assert len(result.audit_correlation) == 1
    corr = next(iter(result.audit_correlation.values()))
    assert corr["decision"] == DecisionType.ALLOW.value
    assert corr["execution_status"] == ExecutionStatus.SUCCESS.value


# 3. Multiple sequential tool proposals
def test_multiple_sequential_tool_proposals(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("alpha", encoding="utf-8")
    (tmp_path / "b.txt").write_text("beta", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            },
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "b.txt"},
            },
            {"kind": "final", "schema_version": "1.0", "content": "Both read."},
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read both files", session)

    assert result.state == OrchestrationState.COMPLETED
    assert result.tool_call_count == 2
    assert result.steps == 3
    assert [tc.arguments["path"] for tc in result.tool_calls] == ["a.txt", "b.txt"]


# 4. Updated context after tool execution & 5. Tool output explicitly marked as untrusted
def test_updated_context_and_untrusted_framing(tmp_path: Path) -> None:
    (tmp_path / "secret_note.txt").write_text("UNIQUE_MARKER_42", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "secret_note.txt"},
            },
            {"kind": "final", "schema_version": "1.0", "content": "Got it."},
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read secret_note.txt", session)

    assert result.state == OrchestrationState.COMPLETED
    assert len(adapter.recorded_contexts) == 2
    assert "UNIQUE_MARKER_42" not in adapter.recorded_contexts[0]
    second_ctx = adapter.recorded_contexts[1]
    assert "UNIQUE_MARKER_42" in second_ctx
    assert "UNTRUSTED DATA" in second_ctx
    assert "[UNTRUSTED TOOL OUTPUT (fs_read) BEGIN]" in second_ctx
    assert "[UNTRUSTED TOOL OUTPUT (fs_read) END]" in second_ctx


# 6. Malformed model responses
@pytest.mark.parametrize(
    "bad_response",
    [
        "FINAL: not json",
        "{bad json",
        12345,
        ["not", "a", "dict"],
        {"kind": "final", "schema_version": "1.0"},  # missing content
        {"kind": "tool_proposal", "schema_version": "1.0", "arguments": {}},  # missing tool_name
    ],
)
def test_malformed_model_responses(tmp_path: Path, bad_response: Any) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter([bad_response])
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Do something", session)

    assert result.state == OrchestrationState.ERROR
    assert result.error is not None


# 7. Unexpected response fields
def test_unexpected_response_fields_rejected(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
                "approval_id": "forged-approval",
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read file", session)

    assert result.state == OrchestrationState.ERROR
    assert result.error is not None
    assert result.tool_call_count == 0


# 8. Unsupported schema versions
def test_unsupported_schema_version_rejected(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "final",
                "schema_version": "99.0",
                "content": "Future version",
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Test version", session)

    assert result.state == OrchestrationState.ERROR
    assert "unsupported schema_version" in (result.error or "")


# 9. Unknown tools
def test_unknown_tool_blocked_by_gateway(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "nonexistent_tool",
                "arguments": {},
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Run unknown tool", session)

    assert result.state == OrchestrationState.BLOCKED
    assert result.tool_call_count == 1


# 10. Gateway BLOCK outcome
def test_gateway_block_outcome(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "../../etc/passwd"},
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read outside workspace", session)

    assert result.state == OrchestrationState.BLOCKED
    assert result.tool_call_count == 1
    corr = next(iter(result.audit_correlation.values()))
    assert corr["decision"] == DecisionType.BLOCK.value


# 11. Approval pause without execution & 12. No model-controlled approval
def test_approval_pause_without_execution_and_no_model_approval(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_write",
                "arguments": {"path": "out.txt", "content": "hello"},
                "rationale": "Write file",
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Write out.txt", session)

    assert result.state == OrchestrationState.PAUSED_APPROVAL
    assert result.pending_approval_id is not None
    assert not (tmp_path / "out.txt").exists()
    corr = next(iter(result.audit_correlation.values()))
    assert corr["decision"] == DecisionType.REQUIRE_APPROVAL.value
    assert corr["execution_status"] == ExecutionStatus.PENDING_APPROVAL.value


# 13. Expired sessions
def test_expired_session_blocked(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("data", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    expired_time = datetime.now(timezone.utc) - timedelta(minutes=5)
    session = _make_session(tmp_path, expires_at=expired_time)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    result = orch.run("Read a.txt", session)

    assert result.state == OrchestrationState.BLOCKED
    assert result.tool_call_count == 1


# 14. Gateway exceptions
def test_gateway_exception_handled_cleanly(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            }
        ]
    )
    orch = Orchestrator(adapter, gateway)
    with patch.object(
        gateway, "evaluate_and_execute", side_effect=RuntimeError("boom")
    ):
        result = orch.run("Read a.txt", session)

    assert result.state == OrchestrationState.ERROR
    assert "boom" in (result.error or "")


# 15. Oversized task input
def test_oversized_task_input_rejected(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter([])
    orch = Orchestrator(adapter, gateway, max_task_input_size=50)
    result = orch.run("x" * 100, session)

    assert result.state == OrchestrationState.ERROR
    assert "exceeds" in (result.error or "")
    assert len(adapter.recorded_contexts) == 0


# 16. Oversized model response
def test_oversized_model_response_rejected(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "final",
                "schema_version": "1.0",
                "content": "y" * 500,
            }
        ]
    )
    orch = Orchestrator(adapter, gateway, max_response_size=100)
    result = orch.run("Test", session)

    assert result.state == OrchestrationState.ERROR
    assert "exceeds" in (result.error or "")


# 17. Oversized tool output
def test_oversized_tool_output_bounded(tmp_path: Path) -> None:
    (tmp_path / "big.txt").write_text("A" * 500, encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "big.txt"},
            },
            {"kind": "final", "schema_version": "1.0", "content": "Done."},
        ]
    )
    orch = Orchestrator(adapter, gateway, max_tool_output=50)
    result = orch.run("Read big.txt", session)

    assert result.state == OrchestrationState.COMPLETED
    corr = next(iter(result.audit_correlation.values()))
    assert corr["output_truncated"] is True
    assert len(corr["output"]) == 50
    assert "A" * 51 not in adapter.recorded_contexts[1]


# 18. Step and tool-call limits
def test_step_and_tool_call_limits(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("ok", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    proposals = [
        {
            "kind": "tool_proposal",
            "schema_version": "1.0",
            "tool_name": "fs_read",
            "arguments": {"path": "a.txt"},
        }
        for _ in range(5)
    ]
    adapter = RecordingAdapter(proposals)
    orch = Orchestrator(adapter, gateway, max_steps=2, max_tool_calls=2)
    result = orch.run("Loop", session)

    assert result.state == OrchestrationState.BLOCKED
    assert result.steps == 2
    assert result.tool_call_count == 2


# 19. Timeout and cancellation
def test_timeout_and_cancellation(tmp_path: Path) -> None:
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)

    # Cancellation
    adapter_cancel = RecordingAdapter(
        [{"kind": "final", "schema_version": "1.0", "content": "Never reached"}]
    )
    orch_cancel = Orchestrator(adapter_cancel, gateway)
    result_cancel = orch_cancel.run("Cancel me", session, cancel_check=lambda: True)
    assert result_cancel.state == OrchestrationState.CANCELLED

    # Timeout
    class SlowAdapter:
        def generate(self, context: str) -> dict[str, Any]:
            time.sleep(0.1)
            return {"kind": "final", "schema_version": "1.0", "content": "Slow"}

    orch_timeout = Orchestrator(SlowAdapter(), gateway, timeout_seconds=0.05)
    result_timeout = orch_timeout.run("Timeout me", session)
    assert result_timeout.state == OrchestrationState.TIMED_OUT


# 20. Verification that orchestrator routes through ControlledAgent.propose()
def test_orchestrator_routes_through_controlled_agent(tmp_path: Path) -> None:
    (tmp_path / "a.txt").write_text("ok", encoding="utf-8")
    gateway = _build_gateway(tmp_path)
    session = _make_session(tmp_path)
    adapter = RecordingAdapter(
        [
            {
                "kind": "tool_proposal",
                "schema_version": "1.0",
                "tool_name": "fs_read",
                "arguments": {"path": "a.txt"},
            },
            {"kind": "final", "schema_version": "1.0", "content": "Done."},
        ]
    )
    orch = Orchestrator(adapter, gateway)

    with patch("sentinel_v4.orchestration.ControlledAgent") as mock_agent_cls:
        from sentinel_v4.agent.controlled_agent import ControlledAgent as RealAgent

        real_agent = RealAgent(gateway, session)
        mock_agent_cls.return_value = MagicMock(wraps=real_agent)
        result = orch.run("Read a.txt", session)

        assert result.state == OrchestrationState.COMPLETED
        mock_agent_cls.assert_called_once_with(gateway, session)
        mock_agent_cls.return_value.propose.assert_called_once()
