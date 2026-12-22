"""Controlled AI agent that proposes tool calls only through SentinelGateway."""

from __future__ import annotations

from typing import Any

from sentinel_v4.interception.gateway import GatewayOutcome, SentinelGateway
from sentinel_v4.models import SessionContext, ToolCallProposal


class ControlledAgent:
    """Scripted agent integration that routes every proposal through SentinelGateway.

    The public API exposes no direct executor, approval, or database handle.
    This is an API-surface boundary only: arbitrary Python running in the same
    process can reach private gateway internals and OS capabilities. See
    ``docs/EXECUTION_TRUST_BOUNDARY.md``.
    """

    def __init__(
        self,
        gateway: SentinelGateway,
        session: SessionContext,
    ) -> None:
        if not isinstance(gateway, SentinelGateway):
            raise TypeError("gateway must be a SentinelGateway")
        if not isinstance(session, SessionContext):
            raise TypeError("session must be a SessionContext")
        self._gateway = gateway
        self._session = session

    def propose(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        rationale: str | None = None,
        approval_id: str | None = None,
    ) -> GatewayOutcome:
        """Construct an untrusted ToolCallProposal and submit it to SentinelGateway."""
        proposal = ToolCallProposal(
            tool_name=tool_name,
            arguments=arguments,
            rationale=rationale,
            approval_id=approval_id,
        )
        return self._gateway.evaluate_and_execute(proposal, self._session)

    def read_file(self, path: str, rationale: str | None = None) -> GatewayOutcome:
        """Convenience helper to propose an `fs_read` operation."""
        return self.propose("fs_read", {"path": path}, rationale=rationale)

    def write_file(
        self,
        path: str,
        content: str,
        rationale: str | None = None,
        approval_id: str | None = None,
    ) -> GatewayOutcome:
        """Convenience helper to propose an `fs_write` operation."""
        return self.propose(
            "fs_write",
            {"path": path, "content": content},
            rationale=rationale,
            approval_id=approval_id,
        )

    def shell_exec(
        self,
        executable: str,
        args: list[str] | None = None,
        rationale: str | None = None,
        approval_id: str | None = None,
    ) -> GatewayOutcome:
        """Convenience helper to propose a `shell_exec` operation."""
        return self.propose(
            "shell_exec",
            {"executable": executable, "args": list(args or [])},
            rationale=rationale,
            approval_id=approval_id,
        )
