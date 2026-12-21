"""Mandatory runtime interception gateway for Sentinel V4."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from sentinel_v4.contracts import (
    ApprovalManager,
    AuditLogger,
    PolicyEvaluator,
    RiskEvaluator,
    ToolExecutor,
    ToolRegistry,
)
from sentinel_v4.limits import ProposalLimitExceeded, validate_proposal_arguments
from sentinel_v4.models import (
    AuditEvent,
    DecisionType,
    ExecutionResult,
    ExecutionStatus,
    PolicyDecision,
    PolicyReasonCode,
    RiskAssessment,
    RiskLevel,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
)


class GatewayOutcome(BaseModel):
    """Structured result returned by SentinelGateway for every intercepted proposal."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    request_id: str
    decision: PolicyDecision
    risk: RiskAssessment
    execution: ExecutionResult
    approval_id: str | None = None
    audit_recorded: bool = True
    audit_error: str | None = None


def _compute_entry_hash(seq: int, prev_hash: str, event: AuditEvent) -> str:
    """Compute canonical SHA-256 hash for an audit event."""
    payload = json.dumps(
        {
            "seq": seq,
            "event_id": event.event_id,
            "session_id": event.session_id,
            "request_id": event.request_id,
            "event_type": event.event_type,
            "tool_name": event.tool_name,
            "decision": event.decision.value if event.decision else None,
            "reason_code": event.reason_code.value if event.reason_code else None,
            "execution_status": (
                event.execution_status.value if event.execution_status else None
            ),
            "details": event.details,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(f"{prev_hash}|{payload}".encode("utf-8")).hexdigest()


class InMemoryAuditAdapter:
    """Temporary Phase 2A in-memory audit adapter implementing AuditLogger.

    Provides tamper-evident hash chaining in memory; replaced by SQLite
    persistence in Phase 3.
    """

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []
        self._prev_hash: str = "0" * 64

    def log_event(self, event: AuditEvent) -> AuditEvent:
        seq = len(self._events) + 1
        entry_hash = _compute_entry_hash(seq, self._prev_hash, event)
        recorded = event.model_copy(
            update={
                "seq": seq,
                "prev_hash": self._prev_hash,
                "entry_hash": entry_hash,
            }
        )
        self._events.append(recorded)
        self._prev_hash = entry_hash
        return recorded

    def verify_chain(self) -> tuple[bool, int, int | None]:
        prev = "0" * 64
        for idx, ev in enumerate(self._events, start=1):
            if ev.seq != idx or ev.prev_hash != prev:
                return False, idx - 1, idx
            expected_hash = _compute_entry_hash(idx, prev, ev)
            if ev.entry_hash != expected_hash:
                return False, idx - 1, idx
            prev = expected_hash
        return True, len(self._events), None

    def list_events(self) -> list[AuditEvent]:
        return list(self._events)


class SentinelGateway:
    """Mandatory runtime security boundary between an AI agent and tool executors."""

    def __init__(
        self,
        registry: ToolRegistry,
        risk_engine: RiskEvaluator,
        policy_engine: PolicyEvaluator,
        executors: Mapping[str, ToolExecutor],
        audit_logger: AuditLogger | None = None,
        approval_manager: ApprovalManager | None = None,
    ) -> None:
        self._registry = registry
        self._risk_engine = risk_engine
        self._policy_engine = policy_engine
        self._executors = dict(executors)
        logger: AuditLogger = (
            audit_logger if audit_logger is not None else InMemoryAuditAdapter()
        )
        if not isinstance(logger, AuditLogger):
            raise TypeError("audit_logger must implement AuditLogger")
        self._audit_logger = logger
        if approval_manager is not None and not isinstance(approval_manager, ApprovalManager):
            raise TypeError("approval_manager must implement ApprovalManager")
        self._approval_manager = approval_manager

    @property
    def audit_logger(self) -> AuditLogger:
        return self._audit_logger

    @property
    def registry(self) -> ToolRegistry:
        return self._registry

    @property
    def executable_tools(self) -> frozenset[str]:
        return frozenset(self._executors)

    def _log_mandatory(self, event: AuditEvent) -> tuple[bool, str | None]:
        if self._audit_logger is None:
            return False, "Audit logger is unavailable"
        try:
            self._audit_logger.log_event(event)
            return True, None
        except Exception:
            return False, "Audit logging failed"

    @staticmethod
    def _session_expiry_rejection(session: SessionContext) -> str | None:
        """Return a fail-closed reason if the session has no usable finite expiry."""
        expires_at = session.expires_at
        if expires_at is None:
            # A missing expiry would otherwise establish an indefinite session.
            return "missing_session_expiry"
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            return "malformed_session_expiry"
        if expires_at.astimezone(timezone.utc) <= datetime.now(timezone.utc):
            return "session_expired"
        return None

    def _reject_proposal_limits(
        self,
        proposal: ToolCallProposal,
        session: SessionContext,
        detail: str,
    ) -> GatewayOutcome:
        """Reject an oversized/malformed proposal before canonicalization or execution."""
        request_id = f"rejected-{uuid4().hex}"
        risk = RiskAssessment(
            level=RiskLevel.CRITICAL,
            score=1.0,
            signals=("proposal_limit_exceeded",),
            tainted_input=session.tainted,
        )
        decision = PolicyDecision(
            decision=DecisionType.BLOCK,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="Proposal arguments exceed deterministic resource limits",
            risk=risk,
        )
        execution = ExecutionResult(
            request_id=request_id,
            status=ExecutionStatus.BLOCKED,
            error=detail,
        )
        audit_ok, audit_err = self._log_mandatory(
            AuditEvent(
                session_id=session.session_id,
                request_id=request_id,
                event_type="proposal_limit_rejected",
                tool_name=proposal.tool_name,
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
                execution_status=ExecutionStatus.BLOCKED,
                details={"limit": detail},
            )
        )
        return GatewayOutcome(
            request_id=request_id,
            decision=decision,
            risk=risk,
            execution=execution,
            audit_recorded=audit_ok,
            audit_error=audit_err,
        )

    def evaluate_and_execute(
        self,
        proposal: ToolCallProposal,
        session: SessionContext,
    ) -> GatewayOutcome:
        """Intercept, validate, risk-score, authorize, and conditionally execute."""
        if not isinstance(proposal, ToolCallProposal):
            raise TypeError("proposal must be a ToolCallProposal")
        if not isinstance(session, SessionContext):
            raise TypeError("session must be a SessionContext")

        # Deterministic resource limits run before canonicalization, risk
        # evaluation, approval persistence, or execution.
        try:
            validate_proposal_arguments(proposal.arguments)
        except ProposalLimitExceeded as exc:
            return self._reject_proposal_limits(proposal, session, str(exc))

        request = ToolCallRequest.from_proposal(proposal=proposal, session=session)

        expiry_reason = self._session_expiry_rejection(session)
        if expiry_reason is not None:
            expired_risk = RiskAssessment(
                level=RiskLevel.HIGH,
                score=0.9,
                signals=(expiry_reason,),
                tainted_input=session.tainted,
            )
            expired_decision = PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.DEFAULT_DENY,
                reason="Session has no usable finite expiry; execution blocked",
                risk=expired_risk,
            )
            expired_execution = ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Session has expired or has no finite expiry",
            )
            audit_ok, audit_err = self._log_mandatory(
                AuditEvent(
                    session_id=session.session_id,
                    request_id=request.request_id,
                    event_type="session_expired",
                    tool_name=proposal.tool_name,
                    decision=DecisionType.BLOCK,
                    reason_code=PolicyReasonCode.DEFAULT_DENY,
                    execution_status=ExecutionStatus.BLOCKED,
                    details={"reason": expiry_reason},
                )
            )
            return GatewayOutcome(
                request_id=request.request_id,
                decision=expired_decision,
                risk=expired_risk,
                execution=expired_execution,
                audit_recorded=audit_ok,
                audit_error=audit_err,
            )

        try:
            tool_def = self._registry.get(proposal.tool_name)
            risk = self._risk_engine.assess(request, tool_def)
            decision = self._policy_engine.evaluate(request, tool_def, risk)
        except Exception:
            # Fail closed on any unexpected error in risk or policy evaluation.
            fallback_risk = RiskAssessment(
                level=RiskLevel.CRITICAL,
                score=1.0,
                signals=("gateway_evaluation_error",),
                tainted_input=session.tainted,
            )
            fallback_decision = PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.DEFAULT_DENY,
                reason="Gateway evaluation failed; failing closed",
                risk=fallback_risk,
            )
            execution = ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Gateway evaluation error",
            )
            audit_ok, audit_err = self._log_mandatory(
                AuditEvent(
                    session_id=session.session_id,
                    request_id=request.request_id,
                    event_type="gateway_error",
                    tool_name=proposal.tool_name,
                    decision=DecisionType.BLOCK,
                    reason_code=PolicyReasonCode.DEFAULT_DENY,
                    execution_status=ExecutionStatus.ERROR,
                )
            )
            return GatewayOutcome(
                request_id=request.request_id,
                decision=fallback_decision,
                risk=fallback_risk,
                execution=execution,
                audit_recorded=audit_ok,
                audit_error=audit_err,
            )

        # Mandatory pre-execution audit: if decision cannot be recorded, abort execution.
        pre_ok, pre_err = self._log_mandatory(
            AuditEvent(
                session_id=session.session_id,
                request_id=request.request_id,
                event_type="policy_decision",
                tool_name=proposal.tool_name,
                decision=decision.decision,
                reason_code=decision.reason_code,
                details={"matched_rule_id": decision.matched_rule_id},
            )
        )
        if not pre_ok:
            return GatewayOutcome(
                request_id=request.request_id,
                decision=decision,
                risk=risk,
                execution=ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.ERROR,
                    error="Mandatory pre-execution audit failed; execution aborted",
                ),
                audit_recorded=False,
                audit_error="Pre-execution audit logging failed",
            )

        # Enforce decision strictly: execute ONLY when decision == ALLOW
        # or REQUIRE_APPROVAL with a valid, consumed single-use approval token.
        issued_approval_id: str | None = None
        if decision.decision == DecisionType.BLOCK:
            execution = ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=decision.reason,
            )
        elif decision.decision == DecisionType.REQUIRE_APPROVAL:
            if proposal.approval_id is None:
                if self._approval_manager is not None:
                    try:
                        pending = self._approval_manager.create_request(request, decision)
                        issued_approval_id = pending.approval_id
                        execution = ExecutionResult(
                            request_id=request.request_id,
                            status=ExecutionStatus.PENDING_APPROVAL,
                            error=decision.reason,
                        )
                    except Exception:
                        execution = ExecutionResult(
                            request_id=request.request_id,
                            status=ExecutionStatus.ERROR,
                            error="Failed to create approval request; failing closed",
                        )
                else:
                    execution = ExecutionResult(
                        request_id=request.request_id,
                        status=ExecutionStatus.PENDING_APPROVAL,
                        error=decision.reason,
                    )
            else:
                if self._approval_manager is None:
                    execution = ExecutionResult(
                        request_id=request.request_id,
                        status=ExecutionStatus.BLOCKED,
                        error="Approval manager is not configured",
                    )
                else:
                    try:
                        valid_approval = self._approval_manager.consume_if_valid(
                            proposal.approval_id,
                            request,
                        )
                    except Exception:
                        valid_approval = False
                        execution = ExecutionResult(
                            request_id=request.request_id,
                            status=ExecutionStatus.ERROR,
                            error="Approval verification failed; failing closed",
                        )
                    else:
                        if not valid_approval:
                            execution = ExecutionResult(
                                request_id=request.request_id,
                                status=ExecutionStatus.BLOCKED,
                                error="Approval token is invalid, expired, consumed, or mismatched",
                            )
                        else:
                            executor = self._executors.get(proposal.tool_name)
                            if executor is None:
                                execution = ExecutionResult(
                                    request_id=request.request_id,
                                    status=ExecutionStatus.BLOCKED,
                                    error=f"No executor registered for '{proposal.tool_name}'",
                                )
                            else:
                                try:
                                    execution = executor.execute(request, decision.required_sandbox)
                                except Exception:
                                    execution = ExecutionResult(
                                        request_id=request.request_id,
                                        status=ExecutionStatus.ERROR,
                                        error="Tool execution failed unexpectedly",
                                    )
        elif decision.decision == DecisionType.ALLOW:
            executor = self._executors.get(proposal.tool_name)
            if executor is None:
                execution = ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=f"No executor registered for '{proposal.tool_name}'",
                )
            else:
                try:
                    execution = executor.execute(request, decision.required_sandbox)
                except Exception:
                    execution = ExecutionResult(
                        request_id=request.request_id,
                        status=ExecutionStatus.ERROR,
                        error="Tool execution failed unexpectedly",
                    )
        else:
            execution = ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Unsupported policy decision",
            )

        # Post-execution audit: preserve real execution outcome even if logging fails.
        post_ok, _ = self._log_mandatory(
            AuditEvent(
                session_id=session.session_id,
                request_id=request.request_id,
                event_type="execution_outcome",
                tool_name=proposal.tool_name,
                decision=decision.decision,
                reason_code=decision.reason_code,
                execution_status=execution.status,
            )
        )

        return GatewayOutcome(
            request_id=request.request_id,
            decision=decision,
            risk=risk,
            execution=execution,
            approval_id=issued_approval_id,
            audit_recorded=post_ok,
            audit_error=None if post_ok else "Post-execution audit logging failed",
        )
