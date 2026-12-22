"""Tests for Phase 2B.1 InMemoryApprovalManager and SentinelGateway approval flow."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import (
    ApprovalAuditError,
    ApprovalExpiredError,
    ApprovalNotFoundError,
    InMemoryApprovalManager,
    InvalidApprovalTransitionError,
)
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import ApprovalManager
from sentinel_v4.interception import InMemoryAuditAdapter, SentinelGateway
from sentinel_v4.models import (
    ApprovalStatus,
    DecisionType,
    ExecutionResult,
    ExecutionStatus,
    PolicyDecision,
    PolicyReasonCode,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class _FakeClock:
    def __init__(self, initial: datetime | None = None) -> None:
        self.now = initial or datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now = self.now + timedelta(seconds=seconds)


class _SpyWriteExecutor:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, request, sandbox):
        self.calls += 1
        return ExecutionResult(
            request_id=request.request_id,
            status=ExecutionStatus.SUCCESS,
            output="simulated-ok",
            sandbox_used=sandbox,
        )


class _FailingAuditLogger:
    def log_event(self, event):
        raise RuntimeError("audit storage unavailable")

    def verify_chain(self):
        return (False, 0, 1)


def _make_req(
    ws: Path,
    *,
    session_id: str = "sess-1",
    tool_name: str = "fs_write",
    arguments: dict | None = None,
) -> ToolCallRequest:
    session = SessionContext(
        session_id=session_id,
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    proposal = ToolCallProposal(
        tool_name=tool_name,
        arguments=arguments if arguments is not None else {"path": "out.txt", "content": "hi"},
    )
    return ToolCallRequest.from_proposal(proposal=proposal, session=session)


def _approval_decision() -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionType.REQUIRE_APPROVAL,
        reason_code=PolicyReasonCode.APPROVAL_REQUIRED,
        reason="Workspace write requires human approval",
    )


def test_approval_manager_conforms_to_protocol_and_distinct_tokens(tmp_path: Path):
    clock = _FakeClock()
    audit = InMemoryAuditAdapter()
    mgr = InMemoryApprovalManager(ttl_seconds=60, clock=clock, audit_logger=audit)
    assert isinstance(mgr, ApprovalManager)

    req1 = _make_req(tmp_path)
    req2 = _make_req(tmp_path)
    a1 = mgr.create_request(req1, _approval_decision())
    a2 = mgr.create_request(req2, _approval_decision())

    assert a1.approval_id != a2.approval_id
    assert len(a1.approval_id) >= 32
    assert a1.status == ApprovalStatus.PENDING
    assert [e.event_type for e in audit.list_events()] == [
        "approval_requested",
        "approval_requested",
    ]


def test_lifecycle_transitions_and_invalid_transitions_rejected(tmp_path: Path):
    clock = _FakeClock()
    audit = InMemoryAuditAdapter()
    mgr = InMemoryApprovalManager(ttl_seconds=60, clock=clock, audit_logger=audit)

    # 1. PENDING -> APPROVED -> CONSUMED
    req = _make_req(tmp_path)
    pending = mgr.create_request(req, _approval_decision())
    approved = mgr.approve(pending.approval_id, decided_by="human-sec")
    assert approved.status == ApprovalStatus.APPROVED

    # Cannot approve or reject an already APPROVED request
    with pytest.raises(InvalidApprovalTransitionError):
        mgr.approve(pending.approval_id, decided_by="human-sec")
    with pytest.raises(InvalidApprovalTransitionError):
        mgr.reject(pending.approval_id, decided_by="human-sec")

    assert mgr.consume_if_valid(pending.approval_id, req) is True
    assert mgr.get_request(pending.approval_id).status == ApprovalStatus.CONSUMED

    # Cannot reuse or approve a CONSUMED request
    assert mgr.consume_if_valid(pending.approval_id, req) is False
    with pytest.raises(InvalidApprovalTransitionError):
        mgr.approve(pending.approval_id, decided_by="human-sec")

    # 2. PENDING -> REJECTED
    req2 = _make_req(tmp_path)
    p2 = mgr.create_request(req2, _approval_decision())
    rej = mgr.reject(p2.approval_id, decided_by="human-sec")
    assert rej.status == ApprovalStatus.REJECTED
    assert mgr.consume_if_valid(p2.approval_id, req2) is False
    with pytest.raises(InvalidApprovalTransitionError):
        mgr.approve(p2.approval_id, decided_by="human-sec")

    # 3. Unknown approval_id
    with pytest.raises(ApprovalNotFoundError):
        mgr.approve("unknown-token", decided_by="human-sec")

    assert [e.event_type for e in audit.list_events()] == [
        "approval_requested",
        "approval_granted",
        "approval_consumed",
        "approval_requested",
        "approval_rejected",
    ]
    assert audit.verify_chain()[0] is True


def test_expiry_prevents_approval_and_consumption(tmp_path: Path):
    clock = _FakeClock()
    audit = InMemoryAuditAdapter()
    mgr = InMemoryApprovalManager(ttl_seconds=30, clock=clock, audit_logger=audit)

    # Expire while PENDING
    req1 = _make_req(tmp_path)
    p1 = mgr.create_request(req1, _approval_decision())
    clock.advance(31)
    with pytest.raises(ApprovalExpiredError):
        mgr.approve(p1.approval_id, decided_by="human-sec")
    assert mgr.get_request(p1.approval_id).status == ApprovalStatus.EXPIRED

    # Expire after APPROVED but before consumption
    req2 = _make_req(tmp_path)
    p2 = mgr.create_request(req2, _approval_decision())
    mgr.approve(p2.approval_id, decided_by="human-sec")
    clock.advance(31)
    assert mgr.consume_if_valid(p2.approval_id, req2) is False
    assert mgr.get_request(p2.approval_id).status == ApprovalStatus.EXPIRED
    assert "approval_expired" in [e.event_type for e in audit.list_events()]


def test_replay_session_tool_and_argument_substitution_blocked(tmp_path: Path):
    clock = _FakeClock()
    mgr = InMemoryApprovalManager(ttl_seconds=60, clock=clock)

    orig_args = {"path": "out.txt", "nested": {"mode": "safe", "count": 1}}
    orig_req = _make_req(tmp_path, session_id="sess-A", tool_name="fs_write", arguments=orig_args)
    pending = mgr.create_request(orig_req, _approval_decision())
    mgr.approve(pending.approval_id, decided_by="human-sec")

    # 1. Wrong session
    wrong_sess = _make_req(tmp_path, session_id="sess-B", tool_name="fs_write", arguments=orig_args)
    assert mgr.consume_if_valid(pending.approval_id, wrong_sess) is False

    # 2. Wrong tool
    wrong_tool = _make_req(tmp_path, session_id="sess-A", tool_name="fs_delete", arguments=orig_args)
    assert mgr.consume_if_valid(pending.approval_id, wrong_tool) is False

    # 3. Top-level argument substitution
    wrong_arg = _make_req(
        tmp_path,
        session_id="sess-A",
        tool_name="fs_write",
        arguments={"path": "other.txt", "nested": {"mode": "safe", "count": 1}},
    )
    assert mgr.consume_if_valid(pending.approval_id, wrong_arg) is False

    # 4. Nested argument substitution
    wrong_nested = _make_req(
        tmp_path,
        session_id="sess-A",
        tool_name="fs_write",
        arguments={"path": "out.txt", "nested": {"mode": "evil", "count": 1}},
    )
    assert mgr.consume_if_valid(pending.approval_id, wrong_nested) is False

    # Original exact request still succeeds once, then replay fails.
    assert mgr.consume_if_valid(pending.approval_id, orig_req) is True
    assert mgr.consume_if_valid(pending.approval_id, orig_req) is False


def test_concurrent_single_use_consumption_only_succeeds_once(tmp_path: Path):
    mgr = InMemoryApprovalManager(ttl_seconds=60)
    req = _make_req(tmp_path)
    pending = mgr.create_request(req, _approval_decision())
    mgr.approve(pending.approval_id, decided_by="human-sec")

    workers = 12
    barrier = threading.Barrier(workers)
    results: list[bool] = []
    results_lock = threading.Lock()

    def _attempt():
        barrier.wait()
        ok = mgr.consume_if_valid(pending.approval_id, req)
        with results_lock:
            results.append(ok)

    threads = [threading.Thread(target=_attempt) for _ in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count(True) == 1
    assert results.count(False) == workers - 1


def test_approval_audit_failure_fails_closed(tmp_path: Path):
    mgr = InMemoryApprovalManager(ttl_seconds=60, audit_logger=_FailingAuditLogger())
    req = _make_req(tmp_path)
    with pytest.raises(ApprovalAuditError):
        mgr.create_request(req, _approval_decision())


def test_gateway_end_to_end_human_approval_boundary(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    spy = _SpyWriteExecutor()

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": spy},
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-gw",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    # Agent has no approval methods.
    assert not hasattr(agent, "approve")
    assert not hasattr(agent, "consume_if_valid")

    # 1. Agent proposes fs_write -> REQUIRE_APPROVAL, no execution.
    out1 = agent.propose("fs_write", {"path": "out.txt", "content": "hello"})
    assert out1.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert out1.execution.status == ExecutionStatus.PENDING_APPROVAL
    assert out1.approval_id is not None
    assert spy.calls == 0

    # 2. Agent retries before human approves -> blocked, no execution.
    out_early = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out_early.execution.status == ExecutionStatus.BLOCKED
    assert spy.calls == 0

    # 3. Trusted human approves.
    approvals.approve(out1.approval_id, decided_by="human-reviewer")

    # 4. Agent retries with tampered arguments -> blocked, no execution.
    out_tampered = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "tampered"},
        approval_id=out1.approval_id,
    )
    assert out_tampered.execution.status == ExecutionStatus.BLOCKED
    assert spy.calls == 0

    # 5. Agent retries with exact approved arguments -> executes once.
    out_ok = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out_ok.execution.status == ExecutionStatus.SUCCESS
    assert spy.calls == 1

    # 6. Replay with same approval_id -> blocked, no second execution.
    out_replay = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out_replay.execution.status == ExecutionStatus.BLOCKED
    assert spy.calls == 1
    assert audit.verify_chain()[0] is True


class _SelectiveFailingAuditLogger:
    """Fails only when event_type matches a configured target on a given occurrence."""

    def __init__(self, inner: InMemoryAuditAdapter, fail_event: str, fail_on_nth: int = 1) -> None:
        self._inner = inner
        self._fail_event = fail_event
        self._fail_on_nth = fail_on_nth
        self._seen = 0

    def log_event(self, event):
        if event.event_type == self._fail_event:
            self._seen += 1
            if self._seen == self._fail_on_nth:
                raise RuntimeError("injected audit failure")
        return self._inner.log_event(event)

    def verify_chain(self):
        return self._inner.verify_chain()


class _ExplodingWriteExecutor:
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, request, sandbox):
        self.calls += 1
        raise RuntimeError("disk write crashed")


def test_pre_execution_audit_failure_after_approval_leaves_approval_approved(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    inner_audit = InMemoryAuditAdapter()
    # Fail on the 2nd 'policy_decision' (during resubmission after human approval)
    selective_audit = _SelectiveFailingAuditLogger(inner_audit, "policy_decision", fail_on_nth=2)
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=selective_audit)
    spy = _SpyWriteExecutor()

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": spy},
        audit_logger=selective_audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-pre",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    out1 = agent.propose("fs_write", {"path": "out.txt", "content": "hello"})
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")

    # Resubmission fails at mandatory pre-execution policy_decision audit
    out2 = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out2.execution.status == ExecutionStatus.ERROR
    assert out2.audit_recorded is False
    assert spy.calls == 0
    # Approval must remain APPROVED and unconsumed
    assert approvals.get_request(out1.approval_id).status == ApprovalStatus.APPROVED


def test_executor_failure_after_approval_consumption_keeps_consumed(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    exploding = _ExplodingWriteExecutor()

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": exploding},
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-exec-fail",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    out1 = agent.propose("fs_write", {"path": "out.txt", "content": "hello"})
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")

    out2 = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert exploding.calls == 1
    assert out2.execution.status == ExecutionStatus.ERROR
    assert approvals.get_request(out1.approval_id).status == ApprovalStatus.CONSUMED

    # Replay must be blocked and must not invoke executor again
    out_replay = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out_replay.execution.status == ExecutionStatus.BLOCKED
    assert exploding.calls == 1


def test_post_execution_audit_failure_after_approval_consumption_keeps_consumed(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    inner_audit = InMemoryAuditAdapter()
    # Fail on the 2nd 'execution_outcome' (post-execution audit on approved run)
    selective_audit = _SelectiveFailingAuditLogger(inner_audit, "execution_outcome", fail_on_nth=2)
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=selective_audit)
    spy = _SpyWriteExecutor()

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": spy},
        audit_logger=selective_audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-post",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    out1 = agent.propose("fs_write", {"path": "out.txt", "content": "hello"})
    assert out1.approval_id is not None
    approvals.approve(out1.approval_id, decided_by="human-sec")

    out2 = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert spy.calls == 1
    assert out2.execution.status == ExecutionStatus.SUCCESS
    assert out2.execution.output == "simulated-ok"
    assert out2.audit_recorded is False
    assert out2.audit_error == "Post-execution audit logging failed"
    assert approvals.get_request(out1.approval_id).status == ApprovalStatus.CONSUMED

    # Replay must be blocked
    out_replay = agent.propose(
        "fs_write",
        {"path": "out.txt", "content": "hello"},
        approval_id=out1.approval_id,
    )
    assert out_replay.execution.status == ExecutionStatus.BLOCKED
    assert spy.calls == 1


def test_approval_arguments_deep_copied_against_nested_mutation(tmp_path: Path):
    mgr = InMemoryApprovalManager(ttl_seconds=60)
    nested_args = {"path": "out.txt", "meta": {"tags": ["a", "b"]}}
    req = _make_req(tmp_path, arguments=nested_args)

    created = mgr.create_request(req, _approval_decision())
    # Mutate original nested argument dict/list and returned copy
    nested_args["meta"]["tags"].append("injected")
    created.arguments["meta"]["tags"].append("mutated-returned")

    stored = mgr.get_request(created.approval_id)
    assert stored is not None
    assert stored.arguments["meta"]["tags"] == ["a", "b"]

    # Mutate copy returned by get_request()
    stored.arguments["meta"]["tags"].append("mutated-get")
    assert mgr.get_request(created.approval_id).arguments["meta"]["tags"] == ["a", "b"]
