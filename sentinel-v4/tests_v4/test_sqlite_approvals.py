"""Phase 3.2 tests for SQLiteApprovalManager and gateway persistence."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import (
    ApprovalAuditError,
    ApprovalExpiredError,
    ApprovalPersistenceError,
    InvalidApprovalTransitionError,
    SQLiteApprovalManager,
)
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import ApprovalManager
from sentinel_v4.execution import RestrictedFileWriteExecutor
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.models import (
    ApprovalStatus,
    DecisionType,
    ExecutionStatus,
    PolicyDecision,
    PolicyReasonCode,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
)
from sentinel_v4.persistence import SCHEMA_VERSION, SQLiteAuditLogger, SQLiteDatabase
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


def _decision() -> PolicyDecision:
    return PolicyDecision(
        decision=DecisionType.REQUIRE_APPROVAL,
        reason_code=PolicyReasonCode.APPROVAL_REQUIRED,
        reason="Workspace write requires human approval",
    )


def test_sqlite_approval_persistence_across_restarts_and_expiry(tmp_path: Path):
    db_path = tmp_path / "approvals.db"
    clock = _FakeClock()

    # Boot 1: create pending + approved requests
    db1 = SQLiteDatabase(db_path)
    audit1 = SQLiteAuditLogger(db1)
    mgr1 = SQLiteApprovalManager(db1, ttl_seconds=60, clock=clock, audit_logger=audit1)
    assert isinstance(mgr1, ApprovalManager)
    assert db1.get_schema_version() == SCHEMA_VERSION

    req_pending = _make_req(tmp_path, arguments={"path": "p.txt", "content": "1"})
    req_approved = _make_req(tmp_path, arguments={"path": "a.txt", "content": "2"})
    p1 = mgr1.create_request(req_pending, _decision())
    a1 = mgr1.create_request(req_approved, _decision())
    mgr1.approve(a1.approval_id, decided_by="human-sec")
    db1.close()

    # Boot 2: recover pending and approved requests
    db2 = SQLiteDatabase(db_path)
    audit2 = SQLiteAuditLogger(db2)
    mgr2 = SQLiteApprovalManager(db2, ttl_seconds=60, clock=clock, audit_logger=audit2)

    rec_p = mgr2.get_request(p1.approval_id)
    rec_a = mgr2.get_request(a1.approval_id)
    assert rec_p is not None and rec_p.status == ApprovalStatus.PENDING
    assert rec_a is not None and rec_a.status == ApprovalStatus.APPROVED

    # Consume approved once; replay fails even after another restart
    assert mgr2.consume_if_valid(a1.approval_id, req_approved) is True
    assert mgr2.consume_if_valid(a1.approval_id, req_approved) is False
    db2.close()

    # Boot 3: replay still fails and advancing clock expires pending request
    clock.advance(61)
    db3 = SQLiteDatabase(db_path)
    audit3 = SQLiteAuditLogger(db3)
    mgr3 = SQLiteApprovalManager(db3, ttl_seconds=60, clock=clock, audit_logger=audit3)
    assert mgr3.consume_if_valid(a1.approval_id, req_approved) is False
    with pytest.raises(ApprovalExpiredError):
        mgr3.approve(p1.approval_id, decided_by="human-sec")
    assert mgr3.get_request(p1.approval_id).status == ApprovalStatus.EXPIRED
    assert audit3.verify_chain()[0] is True
    db3.close()


def test_sqlite_approval_substitution_rejection_and_invalid_transitions(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "sub.db")
    audit = SQLiteAuditLogger(db)
    mgr = SQLiteApprovalManager(db, ttl_seconds=60, audit_logger=audit)

    orig_args = {"path": "out.txt", "nested": {"mode": "safe"}}
    orig_req = _make_req(tmp_path, session_id="sess-A", tool_name="fs_write", arguments=orig_args)
    p = mgr.create_request(orig_req, _decision())
    mgr.approve(p.approval_id, decided_by="human-sec")

    with pytest.raises(InvalidApprovalTransitionError):
        mgr.approve(p.approval_id, decided_by="human-sec")
    with pytest.raises(InvalidApprovalTransitionError):
        mgr.reject(p.approval_id, decided_by="human-sec")

    # Wrong session / tool / arg
    assert mgr.consume_if_valid(p.approval_id, _make_req(tmp_path, session_id="sess-B", arguments=orig_args)) is False
    assert mgr.consume_if_valid(p.approval_id, _make_req(tmp_path, session_id="sess-A", tool_name="fs_delete", arguments=orig_args)) is False
    assert mgr.consume_if_valid(p.approval_id, _make_req(tmp_path, session_id="sess-A", arguments={"path": "out.txt", "nested": {"mode": "evil"}})) is False

    # Rejection flow
    req2 = _make_req(tmp_path)
    p2 = mgr.create_request(req2, _decision())
    rej = mgr.reject(p2.approval_id, decided_by="human-sec")
    assert rej.status == ApprovalStatus.REJECTED
    assert mgr.consume_if_valid(p2.approval_id, req2) is False
    db.close()


def test_two_managers_sharing_one_db_and_concurrent_consumption(tmp_path: Path):
    db_path = tmp_path / "shared.db"
    db1 = SQLiteDatabase(db_path)
    db2 = SQLiteDatabase(db_path)
    mgr1 = SQLiteApprovalManager(db1, ttl_seconds=60, audit_logger=SQLiteAuditLogger(db1))
    mgr2 = SQLiteApprovalManager(db2, ttl_seconds=60, audit_logger=SQLiteAuditLogger(db2))

    req = _make_req(tmp_path)
    pending = mgr1.create_request(req, _decision())
    mgr2.approve(pending.approval_id, decided_by="human-sec")

    workers = 10
    barrier = threading.Barrier(workers)
    results: list[bool] = []
    lock = threading.Lock()

    def _consume(idx: int) -> None:
        barrier.wait()
        ok = (mgr1 if idx % 2 == 0 else mgr2).consume_if_valid(pending.approval_id, req)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=_consume, args=(i,)) for i in range(workers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count(True) == 1
    assert results.count(False) == workers - 1
    assert SQLiteAuditLogger(db1).verify_chain()[0] is True
    db1.close()
    db2.close()


def test_audit_failure_rolls_back_approval_state_and_malformed_json_fails_closed(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "fail.db")
    mgr_ok = SQLiteApprovalManager(db, ttl_seconds=60)
    req = _make_req(tmp_path)
    pending = mgr_ok.create_request(req, _decision())

    # Manager with failing audit logger must roll back approve() -> stays PENDING
    mgr_failing = SQLiteApprovalManager(db, ttl_seconds=60, audit_logger=_FailingAuditLogger())
    with pytest.raises(ApprovalAuditError):
        mgr_failing.approve(pending.approval_id, decided_by="human-sec")
    assert mgr_ok.get_request(pending.approval_id).status == ApprovalStatus.PENDING

    # Corrupt stored JSON in SQLite -> get_request raises ApprovalPersistenceError, consume fails closed
    with db.transaction() as conn:
        conn.execute(
            "UPDATE approvals SET arguments_json = '{not-valid-json' WHERE approval_id = ?",
            (pending.approval_id,),
        )
    with pytest.raises(ApprovalPersistenceError):
        mgr_ok.get_request(pending.approval_id)
    assert mgr_ok.consume_if_valid(pending.approval_id, req) is False
    db.close()


def test_defensive_copies_against_nested_mutation(tmp_path: Path):
    db = SQLiteDatabase(tmp_path / "deepcopy.db")
    mgr = SQLiteApprovalManager(db, ttl_seconds=60)
    nested = {"path": "out.txt", "meta": {"tags": ["a"]}}
    req = _make_req(tmp_path, arguments=nested)

    created = mgr.create_request(req, _decision())
    nested["meta"]["tags"].append("evil")
    created.arguments["meta"]["tags"].append("evil2")

    fetched = mgr.get_request(created.approval_id)
    assert fetched is not None
    assert fetched.arguments["meta"]["tags"] == ["a"]
    fetched.arguments["meta"]["tags"].append("evil3")
    assert mgr.get_request(created.approval_id).arguments["meta"]["tags"] == ["a"]
    db.close()


def test_gateway_end_to_end_fs_write_across_sqlite_restart(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    db_path = tmp_path / "e2e.db"

    # Session 1: agent proposes fs_write -> REQUIRE_APPROVAL, no file written
    db1 = SQLiteDatabase(db_path)
    audit1 = SQLiteAuditLogger(db1)
    approvals1 = SQLiteApprovalManager(db1, ttl_seconds=120, audit_logger=audit1)
    policy = load_default_policy()
    registry = create_default_registry()

    gw1 = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": RestrictedFileWriteExecutor()},
        audit_logger=audit1,
        approval_manager=approvals1,
    )
    session = SessionContext(
        session_id="sess-e2e",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    out1 = ControlledAgent(gw1, session).write_file("persisted.txt", "survives restart")
    assert out1.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert out1.approval_id is not None
    assert not (ws / "persisted.txt").exists()
    db1.close()

    # Session 2 (after restart): human approves, agent resubmits, file is written once
    db2 = SQLiteDatabase(db_path)
    audit2 = SQLiteAuditLogger(db2)
    approvals2 = SQLiteApprovalManager(db2, ttl_seconds=120, audit_logger=audit2)
    gw2 = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"fs_write": RestrictedFileWriteExecutor()},
        audit_logger=audit2,
        approval_manager=approvals2,
    )
    approvals2.approve(out1.approval_id, decided_by="human-sec")

    agent2 = ControlledAgent(gw2, session)
    out2 = agent2.write_file("persisted.txt", "survives restart", approval_id=out1.approval_id)
    assert out2.execution.status == ExecutionStatus.SUCCESS
    assert (ws / "persisted.txt").read_text(encoding="utf-8") == "survives restart"

    # Replay fails
    out_replay = agent2.write_file("persisted.txt", "survives restart", approval_id=out1.approval_id)
    assert out_replay.execution.status == ExecutionStatus.BLOCKED
    assert audit2.verify_chain()[0] is True
    db2.close()


def test_expired_approval_persists_without_duplicate_events_and_rolls_back_on_audit_fail(tmp_path: Path):
    db_path = tmp_path / "exp_persist.db"
    clock = _FakeClock()

    # 1. Expired PENDING -> approve() commits EXPIRED + single approval_expired event
    db1 = SQLiteDatabase(db_path)
    audit1 = SQLiteAuditLogger(db1)
    mgr1 = SQLiteApprovalManager(db1, ttl_seconds=30, clock=clock, audit_logger=audit1)

    req1 = _make_req(tmp_path, arguments={"path": "a.txt", "content": "1"})
    req2 = _make_req(tmp_path, arguments={"path": "b.txt", "content": "2"})
    p1 = mgr1.create_request(req1, _decision())
    p2 = mgr1.create_request(req2, _decision())

    clock.advance(31)

    with pytest.raises(ApprovalExpiredError):
        mgr1.approve(p1.approval_id, decided_by="human-sec")

    with pytest.raises(ApprovalExpiredError):
        mgr1.reject(p2.approval_id, decided_by="human-sec")

    # Repeated approve/reject must not emit duplicate approval_expired events
    with pytest.raises(ApprovalExpiredError):
        mgr1.approve(p1.approval_id, decided_by="human-sec")
    with pytest.raises(ApprovalExpiredError):
        mgr1.reject(p2.approval_id, decided_by="human-sec")

    # Cannot consume expired approvals
    assert mgr1.consume_if_valid(p1.approval_id, req1) is False
    assert mgr1.consume_if_valid(p2.approval_id, req2) is False
    db1.close()

    # Reopen DB: verify EXPIRED status persisted and exactly 2 approval_expired events exist
    db2 = SQLiteDatabase(db_path)
    audit2 = SQLiteAuditLogger(db2)
    mgr2 = SQLiteApprovalManager(db2, ttl_seconds=30, clock=clock, audit_logger=audit2)
    assert mgr2.get_request(p1.approval_id).status == ApprovalStatus.EXPIRED
    assert mgr2.get_request(p2.approval_id).status == ApprovalStatus.EXPIRED
    expired_events = [e for e in audit2.list_events() if e.event_type == "approval_expired"]
    assert len(expired_events) == 2
    assert audit2.verify_chain()[0] is True

    # 2. Audit failure during expiry rolls back EXPIRED transition (stays PENDING in DB)
    clock2 = _FakeClock()
    db_fail = SQLiteDatabase(tmp_path / "exp_audit_fail.db")
    mgr_ok = SQLiteApprovalManager(db_fail, ttl_seconds=30, clock=clock2)
    p3 = mgr_ok.create_request(_make_req(tmp_path), _decision())
    clock2.advance(31)

    mgr_failing = SQLiteApprovalManager(
        db_fail,
        ttl_seconds=30,
        clock=clock2,
        audit_logger=_FailingAuditLogger(),
    )
    with pytest.raises(ApprovalAuditError):
        mgr_failing.approve(p3.approval_id, decided_by="human-sec")

    raw_row = db_fail.connect().execute(
        "SELECT status FROM approvals WHERE approval_id = ?",
        (p3.approval_id,),
    ).fetchone()
    assert raw_row["status"] == ApprovalStatus.PENDING.value
    db2.close()
    db_fail.close()
