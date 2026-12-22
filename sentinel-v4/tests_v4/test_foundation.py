"""Phase 1A foundation tests for Sentinel V4 contracts, config, and policy."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_v4 import (
    ApprovalRequest,
    ApprovalStatus,
    AuditEvent,
    DecisionType,
    ExecutionResult,
    ExecutionStatus,
    PolicyDecision,
    PolicyDocument,
    PolicyReasonCode,
    RiskAssessment,
    RiskLevel,
    SandboxProfile,
    SentinelConfig,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
    ToolDefinition,
    canonicalize_arguments,
    compute_request_hash,
    load_default_policy,
)


def _sample_session(tmp_path: Path) -> SessionContext:
    return SessionContext(
        session_id="sess-001",
        subject_id="user-alice",
        role="developer",
        workspace_root=tmp_path.resolve(),
        allowed_tools=frozenset({"fs_read", "fs_write"}),
    )


def test_tool_call_proposal_rejects_extra_and_trusted_override_fields():
    proposal = ToolCallProposal(
        tool_name="fs_read",
        arguments={"path": "README.md"},
    )
    assert proposal.tool_name == "fs_read"

    # Agent must not be able to inject trusted role/permissions/session fields.
    for forbidden_field in ("role", "permissions", "session_id", "allowed_tools", "unexpected"):
        with pytest.raises(ValidationError):
            ToolCallProposal(
                tool_name="fs_read",
                arguments={"path": "README.md"},
                **{forbidden_field: "admin"},
            )


def test_invalid_inputs_and_unknown_enums_rejected(tmp_path: Path):
    with pytest.raises(ValidationError):
        ToolCallProposal(tool_name="", arguments={})

    with pytest.raises(ValidationError):
        ToolCallProposal(tool_name="fs_read", arguments={"bad": float("nan")})

    with pytest.raises(ValidationError):
        PolicyDecision(
            decision="ALLOW_ALL",
            reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
            reason="invalid enum",
        )

    with pytest.raises(ValidationError):
        RiskAssessment(level="EXTREME", score=0.5)

    with pytest.raises(ValidationError):
        RiskAssessment(level=RiskLevel.HIGH, score=1.5)

    with pytest.raises(ValidationError):
        SessionContext(
            subject_id="user-1",
            role="developer",
            workspace_root=Path("relative/path"),
        )


def test_trusted_vs_untrusted_separation_and_immutability(tmp_path: Path):
    session = _sample_session(tmp_path)
    with pytest.raises(ValidationError):
        session.role = "admin"  # type: ignore[misc]

    proposal = ToolCallProposal(
        tool_name="fs_read",
        arguments={"path": "notes.txt"},
    )
    request = ToolCallRequest.from_proposal(proposal=proposal, session=session)
    assert request.session.role == "developer"
    assert request.proposal.tool_name == "fs_read"
    assert len(request.request_hash) == 64


def test_canonical_argument_serialization_and_hash_binding():
    args_a = {"b": 2, "a": {"y": 10, "x": 20}}
    args_b = {"a": {"x": 20, "y": 10}, "b": 2}

    assert canonicalize_arguments(args_a) == canonicalize_arguments(args_b)
    assert (
        compute_request_hash("sess-1", "fs_write", args_a)
        == compute_request_hash("sess-1", "fs_write", args_b)
    )
    assert (
        compute_request_hash("sess-1", "fs_write", args_a)
        != compute_request_hash("sess-2", "fs_write", args_a)
    )
    assert (
        compute_request_hash("sess-1", "fs_write", args_a)
        != compute_request_hash("sess-1", "fs_read", args_a)
    )


def test_approval_request_hash_and_expiry_validation():
    now = datetime.now(timezone.utc)
    args = {"path": "out.txt", "content": "hello"}
    req_hash = compute_request_hash("sess-1", "fs_write", args)

    approval = ApprovalRequest(
        request_id="req-1",
        session_id="sess-1",
        tool_name="fs_write",
        arguments=args,
        request_hash=req_hash,
        reason="Workspace write requires approval",
        created_at=now,
        expires_at=now + timedelta(minutes=5),
    )
    assert approval.status == ApprovalStatus.PENDING

    # Argument substitution must fail validation.
    with pytest.raises(ValidationError):
        ApprovalRequest(
            request_id="req-1",
            session_id="sess-1",
            tool_name="fs_write",
            arguments={"path": "../.env", "content": "pwn"},
            request_hash=req_hash,
            reason="Tampered args",
            created_at=now,
            expires_at=now + timedelta(minutes=5),
        )

    # Expired-at-creation must fail validation.
    with pytest.raises(ValidationError):
        ApprovalRequest(
            request_id="req-1",
            session_id="sess-1",
            tool_name="fs_write",
            arguments=args,
            request_hash=req_hash,
            reason="Bad expiry",
            created_at=now,
            expires_at=now,
        )


def test_other_core_models_construct_cleanly():
    tool_def = ToolDefinition(
        name="fs_read",
        description="Read a file inside workspace",
        category="filesystem",
        default_risk=RiskLevel.LOW,
        required_sandbox=SandboxProfile.NONE,
        allowed_roles=frozenset({"developer"}),
    )
    result = ExecutionResult(
        request_id="req-1",
        status=ExecutionStatus.SUCCESS,
        output="ok",
    )
    audit = AuditEvent(
        session_id="sess-1",
        request_id="req-1",
        event_type="policy_decision",
        tool_name="fs_read",
        decision=DecisionType.ALLOW,
        reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
        execution_status=ExecutionStatus.SUCCESS,
    )
    assert tool_def.name == "fs_read"
    assert result.status == ExecutionStatus.SUCCESS
    assert audit.decision == DecisionType.ALLOW


def test_default_config_and_secure_invariants(tmp_path: Path):
    cfg = SentinelConfig(workspace_root=tmp_path)
    assert cfg.allow_host_fallback_for_high_risk is False
    assert cfg.require_docker_for_high_risk is True
    assert cfg.require_approval_auth is True
    assert cfg.api_host == "127.0.0.1"

    with pytest.raises(ValidationError):
        SentinelConfig(workspace_root=tmp_path, allow_host_fallback_for_high_risk=True)

    with pytest.raises(ValidationError):
        SentinelConfig(workspace_root=tmp_path, require_approval_auth=False)

    with pytest.raises(ValidationError):
        SentinelConfig(workspace_root=tmp_path, unknown_key="bad")


def test_default_policy_loads_and_validates():
    policy = load_default_policy()
    assert isinstance(policy, PolicyDocument)
    assert policy.default_decision == DecisionType.BLOCK
    assert policy.default_reason_code == PolicyReasonCode.DEFAULT_DENY
    rule_ids = {r.id for r in policy.rules}
    assert {
        "block_unknown_tools",
        "block_out_of_workspace_fs",
        "block_sensitive_paths",
        "allow_safe_workspace_read",
        "require_approval_workspace_write",
        "block_destructive_shell",
        "require_docker_high_risk_shell",
    }.issubset(rule_ids)
