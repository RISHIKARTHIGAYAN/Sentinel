"""Pydantic v2 API request and response schemas for Sentinel V4."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from sentinel_v4.limits import (
    MAX_ARGUMENTS_SERIALIZED_BYTES,
    validate_proposal_arguments,
)
from sentinel_v4.models import (
    ApprovalStatus,
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    RiskLevel,
)

# Backwards-compatible alias for the shared deterministic argument byte limit.
MAX_TOOL_ARGUMENTS_BYTES = MAX_ARGUMENTS_SERIALIZED_BYTES


class HealthResponse(BaseModel):
    """Liveness response for GET /health."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["ok"]
    service: str = "sentinel-v4"
    version: str = "0.1.0"


class ReadinessResponse(BaseModel):
    """Readiness response for GET /health/ready."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["ready", "not_ready"]
    database_ready: bool
    schema_version: int | None = None
    audit_chain_valid: bool
    audit_events_count: int
    detail: str | None = None


class ErrorResponse(BaseModel):
    """Sanitized error response returned by centralized exception handlers."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    error: str
    code: str


class CreateSessionRequest(BaseModel):
    """Request payload for creating a server-side Sentinel V4 session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject_id: str = Field(min_length=1, max_length=128)
    role: str = Field(default="operator", min_length=1, max_length=64)

    @field_validator("subject_id", "role")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped


class CreateElevatedSessionRequest(BaseModel):
    """Request payload for provisioning a short-lived elevated session."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    subject_id: str = Field(min_length=1, max_length=128)
    role: Literal["developer", "admin"]

    @field_validator("subject_id")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped


class SessionResponse(BaseModel):
    """Server-side session representation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str
    subject_id: str
    role: str
    owner_principal: str
    workspace_root: str
    allowed_tools: list[str]
    tainted: bool
    created_at: datetime
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    elevated: bool = False
    elevated_by: str | None = None
    elevated_at: datetime | None = None
    active: bool = True


class SessionListResponse(BaseModel):
    """Paginated list of server-side sessions."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: list[SessionResponse]
    total: int
    limit: int
    offset: int


class BrowserLoginRequest(BaseModel):
    """Browser username/password login payload. Passwords are never echoed or logged."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class BrowserSessionResponse(BaseModel):
    """Server-side browser session state returned to the dashboard."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    authenticated: bool
    username: str = ""
    principal_id: str
    scopes: list[str]
    csrf_token: str
    expires_at: datetime


class BrowserLogoutResponse(BaseModel):
    """Response returned after browser session revocation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    logged_out: bool


class ProposeToolRequest(BaseModel):
    """Request payload for proposing a tool call through SentinelGateway."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    approval_id: str | None = Field(default=None, min_length=1, max_length=128)
    rationale: str | None = Field(default=None, max_length=1000)

    @field_validator("session_id", "tool_name")
    @classmethod
    def _strip_identifier(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped

    @field_validator("arguments")
    @classmethod
    def _validate_arguments_size(cls, value: dict[str, Any]) -> dict[str, Any]:
        validate_proposal_arguments(value)
        return value


class ToolProposalResponse(BaseModel):
    """Sanitized gateway evaluation and execution outcome."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    decision: DecisionType
    risk_level: RiskLevel
    reason_code: PolicyReasonCode
    explanation: str
    approval_id: str | None = None
    execution_status: ExecutionStatus
    output: Any = None
    error: str | None = None


class ApprovalDecisionRequest(BaseModel):
    """Request payload for approving or rejecting a pending approval.

    Approver identity is always derived from server-side authentication context,
    never from client-supplied JSON.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    comment: str | None = Field(default=None, max_length=500)


class ApprovalResponse(BaseModel):
    """Serialized approval request state."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    request_id: str
    request_hash: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    reason: str
    status: ApprovalStatus
    created_at: datetime
    expires_at: datetime
    decided_at: datetime | None = None
    decided_by: str | None = None
    consumed_at: datetime | None = None


class ApprovalListResponse(BaseModel):
    """Paginated list of approval requests."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: list[ApprovalResponse]
    total: int
    limit: int
    offset: int


class AuditEventResponse(BaseModel):
    """Serialized tamper-evident audit event."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int | None = None
    event_id: str
    timestamp: datetime
    session_id: str
    request_id: str
    event_type: str
    tool_name: str
    decision: DecisionType | None = None
    reason_code: PolicyReasonCode | None = None
    execution_status: ExecutionStatus | None = None
    details: dict[str, Any]
    prev_hash: str | None = None
    entry_hash: str | None = None


class AuditListResponse(BaseModel):
    """Paginated list of audit events."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    items: list[AuditEventResponse]
    total: int
    limit: int
    offset: int


class AuditVerifyResponse(BaseModel):
    """Audit hash-chain verification report."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    valid: bool
    checked_events: int
    broken_sequence_number: int | None = None
    checkpoint_status: str = "not_applicable"
    checkpoint_seq: int | None = None
    chain_head_seq: int | None = None
    reason: str | None = None
    historical_completeness_known: bool = True
    legacy_initialized: bool = False


class AgentRunRequest(BaseModel):
    """Request payload for running a bounded agent task through SentinelGateway."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    session_id: str = Field(..., min_length=1, max_length=128)
    task: str = Field(..., min_length=1, max_length=16384)
    max_steps: int = Field(default=10, ge=1, le=20)
    max_tool_calls: int = Field(default=10, ge=1, le=20)

    @field_validator("session_id", "task")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank")
        return stripped


class AgentRunToolCall(BaseModel):
    """Serialized tool call proposal recorded during an agent run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool_name: str
    arguments: dict[str, Any]
    rationale: str | None = None
    approval_id: str | None = None


class AgentRunResponse(BaseModel):
    """Structured outcome of a bounded Orchestrator run."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    state: str
    final_response: str | None = None
    pending_approval_id: str | None = None
    tool_calls: list[AgentRunToolCall] = Field(default_factory=list)
    audit_correlation: dict[str, dict[str, Any]] = Field(default_factory=dict)
    steps: int = 0
    tool_call_count: int = 0
    error: str | None = None
