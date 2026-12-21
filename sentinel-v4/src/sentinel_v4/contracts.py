"""Protocol interfaces defining boundaries between Sentinel V4 components.

This module imports only from `sentinel_v4.models` to prevent circular imports.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from sentinel_v4.models import (
    ApprovalRequest,
    AuditEvent,
    ExecutionResult,
    PolicyDecision,
    RiskAssessment,
    SandboxProfile,
    ToolCallRequest,
    ToolDefinition,
)


@runtime_checkable
class ToolRegistry(Protocol):
    """Registry of approved tools and their strict argument schemas."""

    def get(self, tool_name: str) -> ToolDefinition | None:
        """Return the tool definition if registered, otherwise None."""
        ...

    def list_tools(self) -> list[ToolDefinition]:
        """Return all registered tool definitions."""
        ...

    def validate_arguments(
        self,
        tool_name: str,
        arguments: dict,
    ) -> tuple[bool, str | None]:
        """Validate arguments against the registered tool's schema."""
        ...


@runtime_checkable
class RiskEvaluator(Protocol):
    """Deterministic risk scorer for proposed tool calls."""

    def assess(
        self,
        request: ToolCallRequest,
        tool_def: ToolDefinition | None,
    ) -> RiskAssessment:
        """Compute risk level, score, and contributing signals."""
        ...


@runtime_checkable
class PolicyEvaluator(Protocol):
    """Deterministic policy engine emitting ALLOW, BLOCK, or REQUIRE_APPROVAL."""

    def evaluate(
        self,
        request: ToolCallRequest,
        tool_def: ToolDefinition | None,
        risk: RiskAssessment,
    ) -> PolicyDecision:
        """Authorize or deny a proposed tool call deterministically."""
        ...


@runtime_checkable
class ToolExecutor(Protocol):
    """Sandboxed executor for an authorized tool call."""

    def execute(
        self,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
    ) -> ExecutionResult:
        """Execute an authorized tool call within the required sandbox."""
        ...


@runtime_checkable
class ApprovalManager(Protocol):
    """Human-in-the-loop approval lifecycle manager."""

    def create_request(
        self,
        request: ToolCallRequest,
        decision: PolicyDecision,
    ) -> ApprovalRequest:
        """Persist a pending approval bound to the request hash and session."""
        ...

    def approve(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Mark a pending, non-expired request as APPROVED."""
        ...

    def deny(
        self,
        approval_id: str,
        decided_by: str,
    ) -> ApprovalRequest:
        """Mark a pending request as DENIED."""
        ...

    def consume_if_valid(
        self,
        approval_id: str,
        request: ToolCallRequest,
    ) -> bool:
        """Atomically verify hash/session/TTL and consume single-use approval."""
        ...


@runtime_checkable
class AuditLogger(Protocol):
    """Append-only, hash-chained security event logger."""

    def log_event(self, event: AuditEvent) -> AuditEvent:
        """Persist an audit event and return it with sequence and hashes."""
        ...

    def verify_chain(self) -> tuple[bool, int, int | None]:
        """Verify hash chain integrity.

        Returns (is_valid, checked_count, broken_seq).
        """
        ...
