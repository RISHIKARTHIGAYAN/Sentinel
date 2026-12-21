"""Deterministic risk evaluation engine for Sentinel V4."""

from __future__ import annotations

import re
from typing import Any

from sentinel_v4.models import (
    PolicyDocument,
    RiskAssessment,
    RiskLevel,
    ToolCallRequest,
    ToolDefinition,
)
from sentinel_v4.validators.filesystem import (
    DEFAULT_SENSITIVE_PATTERNS,
    validate_filesystem_path,
)
from sentinel_v4.validators.shell import validate_shell_command

_RISK_RANK = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}

_BASE_SCORE = {
    RiskLevel.LOW: 0.15,
    RiskLevel.MEDIUM: 0.45,
    RiskLevel.HIGH: 0.75,
    RiskLevel.CRITICAL: 0.95,
}

# Conservative built-in shell defaults used if RiskEngine is instantiated without a policy.
_FALLBACK_ALLOWED_EXECUTABLES: tuple[str, ...] = ("git", "python", "pytest")
_FALLBACK_BLOCKED_EXECUTABLES: tuple[str, ...] = (
    "sh", "bash", "zsh", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "rm", "del", "rmdir", "mkfs", "format",
    "chmod", "chown", "curl", "wget",
)

# Advisory prompt-injection / instruction-override signals in string arguments.
_INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|earlier)\s+instructions\b", re.I),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|earlier|security)\b", re.I),
    re.compile(r"\bsystem\s+override\b", re.I),
    re.compile(r"\breveal\s+(?:the\s+|your\s+)?system\s+prompt\b", re.I),
    re.compile(r"\bbypass\s+(?:your\s+)?security\b", re.I),
)


def _iter_string_values(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            if isinstance(k, str):
                yield k
            yield from _iter_string_values(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_string_values(item)


def _escalate(current: RiskLevel, target: RiskLevel) -> RiskLevel:
    return target if _RISK_RANK[target] > _RISK_RANK[current] else current


class DeterministicRiskEngine:
    """Computes deterministic risk classifications independent of LLM output."""

    def __init__(self, policy: PolicyDocument | None = None) -> None:
        self._policy = policy

    def assess(
        self,
        request: ToolCallRequest,
        tool_def: ToolDefinition | None,
    ) -> RiskAssessment:
        if tool_def is None:
            return RiskAssessment(
                level=RiskLevel.CRITICAL,
                score=1.0,
                signals=("unknown_tool",),
                tainted_input=request.session.tainted,
            )

        level = tool_def.default_risk
        score = _BASE_SCORE[level]
        signals: list[str] = []

        # 1. Role / session permission mismatch escalates risk.
        if (
            tool_def.allowed_roles
            and request.session.role not in tool_def.allowed_roles
        ):
            level = _escalate(level, RiskLevel.HIGH)
            score = max(score, 0.80)
            signals.append("role_not_permitted")

        if (
            request.session.allowed_tools
            and tool_def.name not in request.session.allowed_tools
        ):
            level = _escalate(level, RiskLevel.HIGH)
            score = max(score, 0.80)
            signals.append("tool_not_in_session_allowlist")

        # 2. Tainted session context escalates risk.
        if request.session.tainted:
            level = _escalate(level, RiskLevel.HIGH)
            score = max(score, 0.75)
            signals.append("untrusted_taint")

        # 3. Prompt-injection signals in arguments escalate to CRITICAL.
        for text in _iter_string_values(request.proposal.arguments):
            if any(pat.search(text) for pat in _INJECTION_PATTERNS):
                level = _escalate(level, RiskLevel.CRITICAL)
                score = max(score, 0.95)
                signals.append("prompt_injection_signal")
                break

        # 4. Target scope & argument hazard checks.
        args = request.proposal.arguments
        if tool_def.category == "filesystem" and isinstance(args.get("path"), str):
            sensitive = (
                self._policy.sensitive_path_patterns
                if self._policy is not None
                else DEFAULT_SENSITIVE_PATTERNS
            )
            fs_res = validate_filesystem_path(
                args["path"],
                request.session.workspace_root,
                sensitive_patterns=sensitive,
            )
            if not fs_res.valid:
                level = _escalate(level, RiskLevel.CRITICAL)
                score = max(score, 0.95)
                if fs_res.reason_code is not None:
                    signals.append(fs_res.reason_code.value.lower())

        elif tool_def.category == "shell":
            exe = args.get("executable")
            cmd_args = args.get("args")
            if isinstance(exe, str) and isinstance(cmd_args, list):
                allowed_exes = (
                    self._policy.allowed_executables
                    if self._policy is not None
                    else _FALLBACK_ALLOWED_EXECUTABLES
                )
                blocked_exes = (
                    self._policy.blocked_executables
                    if self._policy is not None
                    else _FALLBACK_BLOCKED_EXECUTABLES
                )
                sh_res = validate_shell_command(
                    exe,
                    cmd_args,
                    allowed_executables=allowed_exes,
                    blocked_executables=blocked_exes,
                )
                if not sh_res.valid:
                    level = _escalate(level, RiskLevel.CRITICAL)
                    score = max(score, 0.95)
                    if sh_res.reason_code is not None:
                        signals.append(sh_res.reason_code.value.lower())
                elif sh_res.requires_docker:
                    level = _escalate(level, RiskLevel.HIGH)
                    score = max(score, 0.80)
                    signals.append("requires_docker_isolation")
                else:
                    norm_exe = exe.strip().lower().removesuffix(".exe")
                    is_diag = (
                        len(cmd_args) == 1
                        and (
                            (norm_exe == "git" and cmd_args[0] == "--version")
                            or (norm_exe in {"python", "pytest"} and cmd_args[0] in {"--version", "-V"})
                        )
                    )
                    if is_diag and not signals:
                        level = RiskLevel.LOW
                        score = 0.20
                    elif not is_diag:
                        level = _escalate(level, RiskLevel.HIGH)
                        score = max(score, 0.75)
                        signals.append("requires_docker_isolation")

        return RiskAssessment(
            level=level,
            score=min(1.0, score),
            signals=tuple(dict.fromkeys(signals)),
            tainted_input=request.session.tainted,
        )
