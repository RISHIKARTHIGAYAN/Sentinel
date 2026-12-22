"""Core Pydantic v2 contracts and security data models for Sentinel V4."""

from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel_v4.limits import validate_proposal_arguments


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _new_uuid() -> str:
    return str(uuid4())


# Direct/scripted sessions default to a finite lifetime. There is no supported
# way to create an indefinite session through the public model; API sessions
# always supply the persisted database expiry explicitly.
DEFAULT_SESSION_TTL_SECONDS = 3600


def _default_session_expiry() -> datetime:
    return _utc_now() + timedelta(seconds=DEFAULT_SESSION_TTL_SECONDS)


def canonicalize_arguments(arguments: dict[str, Any]) -> str:
    """Serialize tool arguments deterministically for cryptographic hashing."""
    if not isinstance(arguments, dict):
        raise TypeError("arguments must be a dictionary")
    return json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )


def compute_request_hash(
    session_id: str,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    """Compute a SHA-256 hash binding session, tool name, and canonical arguments."""
    payload = json.dumps(
        {
            "session_id": session_id,
            "tool_name": tool_name,
            "arguments": json.loads(canonicalize_arguments(arguments)),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class DecisionType(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


class SandboxProfile(str, Enum):
    NONE = "NONE"
    SUBPROCESS_RESTRICTED = "SUBPROCESS_RESTRICTED"
    DOCKER = "DOCKER"


class ExecutionStatus(str, Enum):
    SUCCESS = "SUCCESS"
    BLOCKED = "BLOCKED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"


class PolicyReasonCode(str, Enum):
    ALLOWED_BY_POLICY = "ALLOWED_BY_POLICY"
    DEFAULT_DENY = "DEFAULT_DENY"
    UNKNOWN_TOOL = "UNKNOWN_TOOL"
    ROLE_NOT_PERMITTED = "ROLE_NOT_PERMITTED"
    INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
    OUT_OF_WORKSPACE = "OUT_OF_WORKSPACE"
    SENSITIVE_PATH = "SENSITIVE_PATH"
    SYMLINK_ESCAPE = "SYMLINK_ESCAPE"
    DESTRUCTIVE_SHELL = "DESTRUCTIVE_SHELL"
    UNAPPROVED_EXECUTABLE = "UNAPPROVED_EXECUTABLE"
    SANDBOX_UNAVAILABLE = "SANDBOX_UNAVAILABLE"
    HIGH_RISK_ESCALATION = "HIGH_RISK_ESCALATION"
    PROMPT_INJECTION_DETECTED = "PROMPT_INJECTION_DETECTED"
    UNTRUSTED_TAINT = "UNTRUSTED_TAINT"
    SSRF_BLOCKED = "SSRF_BLOCKED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_INVALID = "APPROVAL_INVALID"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    APPROVAL_ALREADY_CONSUMED = "APPROVAL_ALREADY_CONSUMED"
    APPROVAL_HASH_MISMATCH = "APPROVAL_HASH_MISMATCH"


class ToolCallProposal(BaseModel):
    """Untrusted tool-call proposal emitted by an AI agent.

    Extra fields (such as forged roles, permissions, or session IDs) are
    strictly rejected.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    proposal_id: str = Field(default_factory=_new_uuid, min_length=1)
    tool_name: str = Field(..., min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, min_length=1)
    rationale: str | None = Field(default=None, max_length=1000)

    @field_validator("arguments")
    @classmethod
    def _validate_json_serializable_args(cls, value: dict[str, Any]) -> dict[str, Any]:
        # Enforce deterministic structural/size limits before canonicalization and
        # ensure arguments are strict JSON (no NaN/Infinity/custom objects).
        validate_proposal_arguments(value)
        return value


class SessionContext(BaseModel):
    """Trusted identity, workspace, and taint context supplied by the host runtime."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    session_id: str = Field(default_factory=_new_uuid, min_length=1)
    subject_id: str = Field(..., min_length=1, max_length=128)
    role: str = Field(..., min_length=1, max_length=64)
    workspace_root: Path
    allowed_tools: frozenset[str] = Field(default_factory=frozenset)
    tainted: bool = False
    taint_sources: tuple[str, ...] = Field(default_factory=tuple)
    # Always finite. Callers may supply an explicit expiry; omitting it yields a
    # conservative default lifetime rather than an indefinite session. Explicit
    # ``None`` is rejected at validation time and also fails closed in the gateway.
    expires_at: datetime = Field(default_factory=_default_session_expiry)

    @field_validator("workspace_root")
    @classmethod
    def _validate_workspace_root(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("workspace_root must be an absolute path")
        return value

    @field_validator("allowed_tools")
    @classmethod
    def _validate_allowed_tools(cls, value: frozenset[str]) -> frozenset[str]:
        for tool_name in value:
            if not isinstance(tool_name, str) or not tool_name.strip():
                raise ValueError("allowed_tools entries must be non-empty strings")
            if tool_name != tool_name.strip():
                raise ValueError("allowed_tools entries must not be padded with whitespace")
        return value


class ToolCallRequest(BaseModel):
    """Normalized, session-bound tool-call request created by the interceptor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(default_factory=_new_uuid, min_length=1)
    proposal: ToolCallProposal
    session: SessionContext
    canonical_args_json: str
    request_hash: str = Field(..., min_length=64, max_length=64)
    created_at: datetime = Field(default_factory=_utc_now)

    @classmethod
    def from_proposal(
        cls,
        proposal: ToolCallProposal,
        session: SessionContext,
    ) -> ToolCallRequest:
        canonical = canonicalize_arguments(proposal.arguments)
        req_hash = compute_request_hash(
            session_id=session.session_id,
            tool_name=proposal.tool_name,
            arguments=proposal.arguments,
        )
        return cls(
            proposal=proposal,
            session=session,
            canonical_args_json=canonical,
            request_hash=req_hash,
        )


class ToolDefinition(BaseModel):
    """Registered tool metadata and security requirements."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    name: str = Field(..., min_length=1, max_length=128)
    description: str = Field(..., min_length=1, max_length=500)
    category: str = Field(..., min_length=1, max_length=64)
    default_risk: RiskLevel
    required_sandbox: SandboxProfile = SandboxProfile.NONE
    allowed_roles: frozenset[str] = Field(default_factory=frozenset)
    parameter_schema: dict[str, Any] = Field(default_factory=dict)

    @field_validator("parameter_schema")
    @classmethod
    def _copy_parameter_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        return copy.deepcopy(value)


class RiskAssessment(BaseModel):
    """Deterministic risk evaluation output."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    level: RiskLevel
    score: float = Field(..., ge=0.0, le=1.0)
    signals: tuple[str, ...] = Field(default_factory=tuple)
    tainted_input: bool = False


class PolicyDecision(BaseModel):
    """Deterministic authorization decision emitted by the Policy Engine."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    decision: DecisionType
    reason_code: PolicyReasonCode
    reason: str = Field(..., min_length=1, max_length=500)
    matched_rule_id: str | None = None
    required_sandbox: SandboxProfile = SandboxProfile.NONE
    fail_closed_if_sandbox_unavailable: bool = True
    risk: RiskAssessment | None = None


class ApprovalRequest(BaseModel):
    """Human-in-the-loop approval record bound to exact session, tool, and args hash."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    approval_id: str = Field(default_factory=_new_uuid, min_length=1)
    request_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any]
    request_hash: str = Field(..., min_length=64, max_length=64)
    status: ApprovalStatus = ApprovalStatus.PENDING
    reason: str = Field(..., min_length=1, max_length=500)
    created_at: datetime = Field(default_factory=_utc_now)
    expires_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    consumed_at: datetime | None = None

    @model_validator(mode="after")
    def _validate_hash_and_expiry(self) -> ApprovalRequest:
        expected_hash = compute_request_hash(
            session_id=self.session_id,
            tool_name=self.tool_name,
            arguments=self.arguments,
        )
        if self.request_hash != expected_hash:
            raise ValueError("request_hash does not match session, tool_name, and arguments")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be strictly after created_at")
        return self


class ExecutionResult(BaseModel):
    """Outcome of a gated tool invocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str = Field(..., min_length=1)
    status: ExecutionStatus
    output: Any = None
    error: str | None = None
    redacted: bool = False
    duration_ms: float = Field(default=0.0, ge=0.0)
    sandbox_used: SandboxProfile = SandboxProfile.NONE


class AuditEvent(BaseModel):
    """Structured security event persisted to the hash-chained audit trail."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int | None = Field(default=None, ge=1)
    event_id: str = Field(default_factory=_new_uuid, min_length=1)
    timestamp: datetime = Field(default_factory=_utc_now)
    session_id: str = Field(..., min_length=1)
    request_id: str = Field(..., min_length=1)
    event_type: str = Field(..., min_length=1, max_length=64)
    tool_name: str = Field(..., min_length=1, max_length=128)
    decision: DecisionType | None = None
    reason_code: PolicyReasonCode | None = None
    execution_status: ExecutionStatus | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str | None = Field(default=None, min_length=64, max_length=64)
    entry_hash: str | None = Field(default=None, min_length=64, max_length=64)


class PolicyRule(BaseModel):
    """Declarative policy rule entry."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    id: str = Field(..., min_length=1, max_length=64)
    description: str = Field(..., min_length=1, max_length=300)
    tools: tuple[str, ...] = Field(default_factory=tuple)
    conditions: dict[str, Any] = Field(default_factory=dict)
    decision: DecisionType
    reason_code: PolicyReasonCode
    required_sandbox: SandboxProfile = SandboxProfile.NONE
    fail_closed_if_sandbox_unavailable: bool = True


class PolicyDocument(BaseModel):
    """Top-level declarative policy schema."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    version: str = Field(..., min_length=1)
    default_decision: DecisionType = DecisionType.BLOCK
    default_reason_code: PolicyReasonCode = PolicyReasonCode.DEFAULT_DENY
    sensitive_path_patterns: tuple[str, ...] = Field(default_factory=tuple)
    blocked_executables: tuple[str, ...] = Field(default_factory=tuple)
    allowed_executables: tuple[str, ...] = Field(default_factory=tuple)
    rules: tuple[PolicyRule, ...] = Field(..., min_length=1)

    @model_validator(mode="after")
    def _ensure_default_deny(self) -> PolicyDocument:
        if self.default_decision != DecisionType.BLOCK:
            raise ValueError("default_decision must fail closed (BLOCK)")
        rule_ids = [rule.id for rule in self.rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise ValueError("Policy rule IDs must be unique")
        return self
