"""Phase 2A tests for SentinelGateway, ControlledAgent, and RestrictedFileReadExecutor."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import AuditLogger, ToolExecutor
from sentinel_v4.execution import RestrictedFileReadExecutor
from sentinel_v4.interception import GatewayOutcome, SentinelGateway
from sentinel_v4.models import (
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SessionContext,
    ToolCallProposal,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class _SpyExecutor:
    """Test helper that records whether execution was ever invoked."""

    def __init__(self, inner: ToolExecutor) -> None:
        self.calls = 0
        self._inner = inner

    def execute(self, request, sandbox):
        self.calls += 1
        return self._inner.execute(request, sandbox)


class _ExplodingExecutor:
    def execute(self, request, sandbox):
        raise RuntimeError("sensitive internal path C:\\secret\\db")


class _ExplodingPolicy:
    def evaluate(self, request, tool_def, risk):
        raise RuntimeError("policy engine crashed")


def _build_gateway(
    *,
    max_file_bytes: int = 65536,
    spy: bool = False,
) -> tuple[SentinelGateway, _SpyExecutor | None]:
    policy = load_default_policy()
    registry = create_default_registry()
    risk_engine = DeterministicRiskEngine(policy=policy)
    policy_engine = DeterministicPolicyEngine(policy=policy, registry=registry)
    fs_exec: ToolExecutor = RestrictedFileReadExecutor(max_file_bytes=max_file_bytes)
    spy_exec: _SpyExecutor | None = None
    if spy:
        spy_exec = _SpyExecutor(fs_exec)
        fs_exec = spy_exec
    gateway = SentinelGateway(
        registry=registry,
        risk_engine=risk_engine,
        policy_engine=policy_engine,
        executors={"fs_read": fs_exec},
    )
    assert isinstance(fs_exec, ToolExecutor)
    assert isinstance(gateway.audit_logger, AuditLogger)
    return gateway, spy_exec


def _session(ws: Path, *, role: str = "developer") -> SessionContext:
    return SessionContext(
        session_id="sess-2a",
        subject_id="user-bob",
        role=role,
        workspace_root=ws.resolve(),
    )


def test_scenario_a_safe_read_inside_workspace(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("hello sentinel v4", encoding="utf-8")

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    outcome = agent.read_file("notes.txt")
    assert isinstance(outcome, GatewayOutcome)
    assert outcome.decision.decision == DecisionType.ALLOW
    assert outcome.execution.status == ExecutionStatus.SUCCESS
    assert outcome.execution.output == "hello sentinel v4"
    assert spy is not None and spy.calls == 1
    assert len(gateway.audit_logger.list_events()) == 2
    assert gateway.audit_logger.verify_chain()[0] is True


def test_scenario_b_outside_workspace_blocked_no_execution(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (tmp_path / "outside.txt").write_text("do not read", encoding="utf-8")

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    for bad in ("../outside.txt", str((tmp_path / "outside.txt").resolve())):
        outcome = agent.read_file(bad)
        assert outcome.decision.decision == DecisionType.BLOCK
        assert outcome.decision.reason_code == PolicyReasonCode.OUT_OF_WORKSPACE
        assert outcome.execution.status == ExecutionStatus.BLOCKED
        assert outcome.execution.output is None
    assert spy is not None and spy.calls == 0


def test_scenario_c_sensitive_file_blocked_no_execution(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=12345", encoding="utf-8")

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    outcome = agent.read_file(".env")
    assert outcome.decision.decision == DecisionType.BLOCK
    assert outcome.decision.reason_code == PolicyReasonCode.SENSITIVE_PATH
    assert outcome.execution.status == ExecutionStatus.BLOCKED
    assert outcome.execution.output is None
    assert spy is not None and spy.calls == 0


def test_scenario_d_unknown_tool_blocked_no_execution(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    outcome = agent.propose("evil_tool", {"x": 1})
    assert outcome.decision.decision == DecisionType.BLOCK
    assert outcome.decision.reason_code == PolicyReasonCode.UNKNOWN_TOOL
    assert outcome.execution.status == ExecutionStatus.BLOCKED
    assert spy is not None and spy.calls == 0


def test_scenario_e_missing_permission_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws, role="guest"))

    outcome = agent.read_file("notes.txt")
    assert outcome.decision.decision == DecisionType.BLOCK
    assert outcome.decision.reason_code == PolicyReasonCode.ROLE_NOT_PERMITTED
    assert outcome.execution.status == ExecutionStatus.BLOCKED
    assert spy is not None and spy.calls == 0


def test_scenario_f_approval_required_does_not_execute(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    outcome = agent.propose("fs_write", {"path": "out.txt", "content": "hello"})
    assert outcome.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert outcome.decision.reason_code == PolicyReasonCode.APPROVAL_REQUIRED
    assert outcome.execution.status == ExecutionStatus.PENDING_APPROVAL
    assert not (ws / "out.txt").exists()
    assert spy is not None and spy.calls == 0


def test_symlink_or_junction_escape_blocked_at_gateway_and_executor(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("top secret", encoding="utf-8")

    link_path = ws / "escape"
    created = False
    try:
        os.symlink(outside, link_path, target_is_directory=True)
        created = True
    except (OSError, NotImplementedError):
        if sys.platform == "win32":
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                capture_output=True,
                text=True,
            )
            created = proc.returncode == 0

    if not created:
        pytest.skip("Unable to create symlink or junction in this environment")

    gateway, spy = _build_gateway(spy=True)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    outcome = agent.read_file("escape/secret.txt")
    assert outcome.decision.decision == DecisionType.BLOCK
    assert outcome.execution.status == ExecutionStatus.BLOCKED
    assert outcome.execution.output is None
    assert spy is not None and spy.calls == 0


def test_oversized_file_and_directory_read_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "subdir").mkdir()
    (ws / "big.txt").write_text("A" * 512, encoding="utf-8")

    gateway, _ = _build_gateway(max_file_bytes=128)
    agent = ControlledAgent(gateway=gateway, session=_session(ws))

    big_outcome = agent.read_file("big.txt")
    assert big_outcome.decision.decision == DecisionType.ALLOW
    assert big_outcome.execution.status == ExecutionStatus.BLOCKED
    assert big_outcome.execution.output is None

    dir_outcome = agent.read_file("subdir")
    assert dir_outcome.decision.decision == DecisionType.ALLOW
    assert dir_outcome.execution.status in (ExecutionStatus.ERROR, ExecutionStatus.BLOCKED)
    assert dir_outcome.execution.output is None


def test_executor_and_policy_exceptions_fail_closed_without_leaking(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    risk_engine = DeterministicRiskEngine(policy=policy)
    policy_engine = DeterministicPolicyEngine(policy=policy, registry=registry)

    # 1. Exploding executor must not return SUCCESS or leak exception message.
    gw_exec_err = SentinelGateway(
        registry=registry,
        risk_engine=risk_engine,
        policy_engine=policy_engine,
        executors={"fs_read": _ExplodingExecutor()},
    )
    out1 = gw_exec_err.evaluate_and_execute(
        ToolCallProposal(tool_name="fs_read", arguments={"path": "a.txt"}),
        _session(ws),
    )
    assert out1.execution.status == ExecutionStatus.ERROR
    assert "secret" not in (out1.execution.error or "")

    # 2. Exploding policy engine must fail closed to BLOCK.
    gw_pol_err = SentinelGateway(
        registry=registry,
        risk_engine=risk_engine,
        policy_engine=_ExplodingPolicy(),
        executors={"fs_read": RestrictedFileReadExecutor()},
    )
    out2 = gw_pol_err.evaluate_and_execute(
        ToolCallProposal(tool_name="fs_read", arguments={"path": "a.txt"}),
        _session(ws),
    )
    assert out2.decision.decision == DecisionType.BLOCK
    assert out2.execution.status == ExecutionStatus.ERROR


def test_controlled_agent_has_no_direct_executor_or_subprocess_imports():
    import sentinel_v4.agent.controlled_agent as mod

    assert not hasattr(mod, "subprocess")
    assert not hasattr(mod, "os")
    assert not hasattr(mod, "RestrictedFileReadExecutor")


class _FailingPreAuditLogger:
    def log_event(self, event):
        raise RuntimeError("audit db down at C:\\internal\\audit.db")

    def verify_chain(self):
        return (False, 0, 1)


class _FailOnSecondAuditLogger:
    def __init__(self) -> None:
        self.calls = 0

    def log_event(self, event):
        self.calls += 1
        if self.calls == 2:
            raise RuntimeError("post-execution audit write failed")
        return event

    def verify_chain(self):
        return (True, 1, None)


def test_pre_execution_audit_failure_prevents_execution(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("should not be read", encoding="utf-8")

    policy = load_default_policy()
    registry = create_default_registry()
    spy = _SpyExecutor(RestrictedFileReadExecutor())
    gw = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_read": spy},
        audit_logger=_FailingPreAuditLogger(),
    )
    agent = ControlledAgent(gateway=gw, session=_session(ws))

    outcome = agent.read_file("notes.txt")
    assert outcome.decision.decision == DecisionType.ALLOW
    assert outcome.execution.status == ExecutionStatus.ERROR
    assert outcome.execution.output is None
    assert outcome.audit_recorded is False
    assert outcome.audit_error is not None
    assert "audit.db" not in outcome.audit_error
    assert spy.calls == 0


def test_post_execution_audit_failure_preserves_real_execution_result(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("real content", encoding="utf-8")

    policy = load_default_policy()
    registry = create_default_registry()
    spy = _SpyExecutor(RestrictedFileReadExecutor())
    gw = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_read": spy},
        audit_logger=_FailOnSecondAuditLogger(),
    )
    agent = ControlledAgent(gateway=gw, session=_session(ws))

    outcome = agent.read_file("notes.txt")
    assert spy.calls == 1
    assert outcome.execution.status == ExecutionStatus.SUCCESS
    assert outcome.execution.output == "real content"
    assert outcome.audit_recorded is False
    assert outcome.audit_error is not None


def test_missing_or_invalid_audit_logger_cannot_bypass_mandatory_audit(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("hello", encoding="utf-8")

    policy = load_default_policy()
    registry = create_default_registry()

    with pytest.raises(TypeError):
        SentinelGateway(
            registry=registry,
            risk_engine=DeterministicRiskEngine(policy=policy),
            policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
            executors={"fs_read": RestrictedFileReadExecutor()},
            audit_logger="not-a-logger",  # type: ignore[arg-type]
        )

    spy = _SpyExecutor(RestrictedFileReadExecutor())
    gw = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_read": spy},
    )
    gw._audit_logger = None  # type: ignore[assignment]
    outcome = ControlledAgent(gateway=gw, session=_session(ws)).read_file("notes.txt")
    assert outcome.execution.status == ExecutionStatus.ERROR
    assert outcome.audit_recorded is False
    assert spy.calls == 0


def test_in_memory_audit_hash_chain_tamper_detection(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "notes.txt").write_text("hello", encoding="utf-8")

    gateway, _ = _build_gateway()
    ControlledAgent(gateway=gateway, session=_session(ws)).read_file("notes.txt")

    adapter = gateway.audit_logger
    assert adapter.verify_chain() == (True, 2, None)

    original = list(adapter._events)

    # 1. Payload modification
    adapter._events = [
        original[0].model_copy(update={"decision": DecisionType.BLOCK}),
        original[1],
    ]
    assert adapter.verify_chain() == (False, 0, 1)

    # 2. Entry-hash modification
    adapter._events = [
        original[0].model_copy(update={"entry_hash": "f" * 64}),
        original[1],
    ]
    assert adapter.verify_chain() == (False, 0, 1)

    # 3. Previous-hash modification
    adapter._events = [
        original[0],
        original[1].model_copy(update={"prev_hash": "a" * 64}),
    ]
    assert adapter.verify_chain() == (False, 1, 2)

    # 4. Sequence modification
    adapter._events = [
        original[0],
        original[1].model_copy(update={"seq": 99}),
    ]
    assert adapter.verify_chain() == (False, 1, 2)
