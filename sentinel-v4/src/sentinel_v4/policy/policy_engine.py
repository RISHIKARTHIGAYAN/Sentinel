"""Deterministic policy evaluator for Sentinel V4."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sentinel_v4.config import load_policy_file
from sentinel_v4.contracts import ToolRegistry
from sentinel_v4.models import (
    DecisionType,
    PolicyDecision,
    PolicyDocument,
    PolicyReasonCode,
    PolicyRule,
    RiskAssessment,
    RiskLevel,
    SandboxProfile,
    ToolCallRequest,
    ToolDefinition,
)
from sentinel_v4.validators.filesystem import (
    FilesystemValidationResult,
    validate_filesystem_path,
)
from sentinel_v4.validators.shell import (
    ShellValidationResult,
    validate_shell_command,
)

_RISK_RANK = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}


class DeterministicPolicyEngine:
    """Evaluates proposed tool calls deterministically against declarative policy."""

    def __init__(
        self,
        policy: PolicyDocument,
        registry: ToolRegistry,
    ) -> None:
        if not isinstance(policy, PolicyDocument):
            raise TypeError("policy must be a validated PolicyDocument")
        self._policy = policy
        self._registry = registry

    @classmethod
    def from_yaml_file(
        cls,
        policy_path: Path,
        registry: ToolRegistry,
    ) -> DeterministicPolicyEngine:
        """Load and validate a YAML policy file, failing closed if malformed."""
        policy = load_policy_file(policy_path)
        return cls(policy=policy, registry=registry)

    def _rule_matches(
        self,
        rule: PolicyRule,
        tool_name: str,
        facts: dict[str, Any],
    ) -> bool:
        if rule.tools and tool_name not in rule.tools:
            return False

        for key, expected in rule.conditions.items():
            if key == "risk_level_max":
                max_level = RiskLevel(expected)
                actual_level = facts.get("risk_level")
                if actual_level is None or _RISK_RANK[actual_level] > _RISK_RANK[max_level]:
                    return False
            elif facts.get(key) != expected:
                return False

        return True

    def evaluate(
        self,
        request: ToolCallRequest,
        tool_def: ToolDefinition | None,
        risk: RiskAssessment,
    ) -> PolicyDecision:
        tool_name = request.proposal.tool_name

        # 1. Unknown tools always fail closed.
        if tool_def is None:
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.UNKNOWN_TOOL,
                reason=f"Tool '{tool_name}' is not registered",
                matched_rule_id="block_unknown_tools",
                risk=risk,
            )

        # 2. Role & session allowlist authorization.
        if (
            tool_def.allowed_roles
            and request.session.role not in tool_def.allowed_roles
        ):
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.ROLE_NOT_PERMITTED,
                reason=f"Role '{request.session.role}' is not permitted for '{tool_name}'",
                risk=risk,
            )

        if (
            request.session.allowed_tools
            and tool_name not in request.session.allowed_tools
        ):
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.ROLE_NOT_PERMITTED,
                reason=f"Tool '{tool_name}' is not in session allowed_tools",
                risk=risk,
            )

        # 3. Strict schema validation via ToolRegistry.
        valid_args, arg_error = self._registry.validate_arguments(
            tool_name,
            request.proposal.arguments,
        )
        if not valid_args:
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
                reason=arg_error or "Invalid tool arguments",
                risk=risk,
            )

        # 4. Prompt-injection detection in arguments always blocks.
        if "prompt_injection_signal" in risk.signals:
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.PROMPT_INJECTION_DETECTED,
                reason="Prompt-injection pattern detected in tool arguments",
                risk=risk,
            )

        # 5. Domain-specific validation.
        fs_res: FilesystemValidationResult | None = None
        sh_res: ShellValidationResult | None = None

        if tool_def.category == "filesystem":
            fs_res = validate_filesystem_path(
                request.proposal.arguments["path"],
                request.session.workspace_root,
                sensitive_patterns=self._policy.sensitive_path_patterns,
            )
            if not fs_res.valid:
                return PolicyDecision(
                    decision=DecisionType.BLOCK,
                    reason_code=fs_res.reason_code or PolicyReasonCode.OUT_OF_WORKSPACE,
                    reason=fs_res.reason or "Filesystem validation failed",
                    matched_rule_id=(
                        "block_sensitive_paths"
                        if fs_res.reason_code == PolicyReasonCode.SENSITIVE_PATH
                        else "block_out_of_workspace_fs"
                    ),
                    risk=risk,
                )

        elif tool_def.category == "shell":
            sh_res = validate_shell_command(
                request.proposal.arguments["executable"],
                request.proposal.arguments["args"],
                allowed_executables=self._policy.allowed_executables,
                blocked_executables=self._policy.blocked_executables,
            )
            if not sh_res.valid:
                return PolicyDecision(
                    decision=DecisionType.BLOCK,
                    reason_code=sh_res.reason_code or PolicyReasonCode.DESTRUCTIVE_SHELL,
                    reason=sh_res.reason or "Shell command validation failed",
                    matched_rule_id="block_destructive_shell",
                    risk=risk,
                )

        # 6. Build evaluation facts and match declarative rules in order.
        is_diag_cmd = False
        if sh_res is not None and sh_res.valid:
            norm_exe = (
                request.proposal.arguments["executable"]
                .strip()
                .lower()
                .removesuffix(".exe")
            )
            cmd_args = request.proposal.arguments["args"]
            is_diag_cmd = (
                len(cmd_args) == 1
                and (
                    (norm_exe == "git" and cmd_args[0] == "--version")
                    or (norm_exe in {"python", "pytest"} and cmd_args[0] in {"--version", "-V"})
                )
            )

        facts: dict[str, Any] = {
            "tool_registered": True,
            "tainted": request.session.tainted,
            "risk_level": risk.level,
            "in_workspace": fs_res.in_workspace if fs_res else False,
            "matches_sensitive_path": fs_res.matches_sensitive_path if fs_res else False,
            "executable_allowlisted": sh_res.executable_allowlisted if sh_res else False,
            "is_diagnostic_command": is_diag_cmd,
            "executable_blocked_or_unapproved": (not sh_res.valid) if sh_res else False,
            "requires_docker_isolation": sh_res.requires_docker if sh_res else False,
        }

        for rule in self._policy.rules:
            if self._rule_matches(rule, tool_name, facts):
                return PolicyDecision(
                    decision=rule.decision,
                    reason_code=rule.reason_code,
                    reason=rule.description,
                    matched_rule_id=rule.id,
                    required_sandbox=rule.required_sandbox,
                    fail_closed_if_sandbox_unavailable=rule.fail_closed_if_sandbox_unavailable,
                    risk=risk,
                )

        # 7. Tainted sessions that don't match an explicit allow rule require approval
        # or default-deny; fail closed to BLOCK if no rule matched.
        if request.session.tainted and risk.level in (RiskLevel.HIGH, RiskLevel.CRITICAL):
            return PolicyDecision(
                decision=DecisionType.BLOCK,
                reason_code=PolicyReasonCode.UNTRUSTED_TAINT,
                reason="High-risk action blocked under tainted session context",
                risk=risk,
            )

        return PolicyDecision(
            decision=self._policy.default_decision,
            reason_code=self._policy.default_reason_code,
            reason="No matching policy rule; failing closed (DEFAULT_DENY)",
            matched_rule_id=None,
            required_sandbox=SandboxProfile.NONE,
            risk=risk,
        )
