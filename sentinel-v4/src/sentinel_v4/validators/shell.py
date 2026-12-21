"""Structured shell command validator (executable + argument list, never shell=True)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from sentinel_v4.models import PolicyReasonCode

_CHAINING_TOKENS = (";", "&&", "||", "|", "`", "$(", ">", "<")

_GIT_ALLOWED_SUBCOMMANDS = frozenset({"status", "diff", "log", "show"})
_GIT_BLOCKED_FLAGS = frozenset({
    "-c",
    "-C",
    "--git-dir",
    "--work-tree",
    "--exec-path",
    "--upload-pack",
    "--receive-pack",
    "--ext-diff",
    "--textconv",
    "-d",
    "-D",
    "-m",
    "-M",
    "-f",
    "--delete",
    "--force",
    "--copy",
})

_GIT_SUBCOMMAND_ALLOWED_FLAGS: dict[str, frozenset[str]] = {
    "status": frozenset({"--short", "-s", "--branch", "-b", "--porcelain"}),
    "diff": frozenset({"--stat", "--name-only", "--name-status", "--cached", "--staged"}),
    "log": frozenset({"--oneline", "--stat", "--name-only", "-n"}),
    "show": frozenset({"--stat", "--name-only", "--oneline"}),
}

_GIT_LOG_COUNT_RE = re.compile(r"^-\d+$")
_SAFE_VERSION_ARGS = frozenset({"--version", "-V"})


@dataclass(frozen=True)
class ShellValidationResult:
    valid: bool
    reason_code: PolicyReasonCode | None = None
    reason: str | None = None
    executable_allowlisted: bool = False
    requires_docker: bool = False


def _has_control_chars(value: str) -> bool:
    return "\x00" in value or "\n" in value or "\r" in value or any(
        ord(ch) < 32 or ord(ch) == 127 for ch in value
    )


def _normalize_exe_name(executable: str) -> str:
    name = executable.strip().lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def _is_safe_git_positional(arg: str) -> bool:
    """Reject traversal, absolute paths, drive paths, or remote/ext refs."""
    if not arg or arg.startswith("-"):
        return False
    if ".." in arg or "\\" in arg or arg.startswith("/") or ":" in arg:
        return False
    return True


def _validate_git_args(args: list[str]) -> ShellValidationResult | None:
    if not args:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="git requires an explicit subcommand",
        )

    if args == ["--version"]:
        return None

    for arg in args:
        flag_name = arg.split("=", 1)[0]
        if flag_name in _GIT_BLOCKED_FLAGS:
            return ShellValidationResult(
                valid=False,
                reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
                reason=f"Dangerous or out-of-workspace git flag '{flag_name}' is not permitted",
            )

    subcmd = args[0]
    if subcmd not in _GIT_ALLOWED_SUBCOMMANDS:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
            reason=f"git subcommand '{subcmd}' is not permitted",
        )

    allowed_flags = _GIT_SUBCOMMAND_ALLOWED_FLAGS[subcmd]
    expect_log_count = False

    for arg in args[1:]:
        if expect_log_count:
            if not arg.isdigit():
                return ShellValidationResult(
                    valid=False,
                    reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
                    reason="git log -n requires a positive integer",
                )
            expect_log_count = False
            continue

        if arg.startswith("-"):
            if subcmd == "log" and _GIT_LOG_COUNT_RE.match(arg):
                continue
            if arg == "-n" and subcmd == "log":
                expect_log_count = True
                continue
            if arg not in allowed_flags:
                return ShellValidationResult(
                    valid=False,
                    reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
                    reason=f"git {subcmd} flag '{arg}' is not in the explicit allowlist",
                )
        else:
            if subcmd == "status":
                return ShellValidationResult(
                    valid=False,
                    reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
                    reason="git status does not accept arbitrary positional arguments",
                )
            if not _is_safe_git_positional(arg):
                return ShellValidationResult(
                    valid=False,
                    reason_code=PolicyReasonCode.OUT_OF_WORKSPACE,
                    reason=f"Unsafe git positional argument '{arg}' is not permitted",
                )

    if expect_log_count:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="git log -n requires a numeric count",
        )

    return None


def validate_shell_command(
    executable: str,
    args: list[str],
    allowed_executables: tuple[str, ...],
    blocked_executables: tuple[str, ...],
) -> ShellValidationResult:
    """Validate a structured executable + args invocation without spawning a process."""
    if not isinstance(executable, str) or not executable.strip():
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="Executable must be a non-empty string",
        )

    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.INVALID_ARGUMENTS,
            reason="args must be a list of strings",
        )

    if _has_control_chars(executable) or any(_has_control_chars(a) for a in args):
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
            reason="Executable or arguments contain null bytes, newlines, or control characters",
        )

    # Reject path-qualified executables to prevent executing planted binaries in workspace.
    if "/" in executable or "\\" in executable or ":" in executable:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.UNAPPROVED_EXECUTABLE,
            reason="Path-qualified executables are not permitted; provide a bare allowlisted name",
        )

    if any(tok in executable for tok in _CHAINING_TOKENS):
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
            reason="Executable contains shell metacharacters or chaining operators",
        )

    for arg in args:
        if any(tok in arg for tok in _CHAINING_TOKENS):
            return ShellValidationResult(
                valid=False,
                reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
                reason="Arguments contain shell chaining, subshell, or redirection operators",
            )

    norm_exe = _normalize_exe_name(executable)
    blocked_set = {_normalize_exe_name(b) for b in blocked_executables}
    allowed_set = {_normalize_exe_name(a) for a in allowed_executables}

    if norm_exe in blocked_set:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
            reason=f"Executable '{executable}' is explicitly blocked",
        )

    if norm_exe not in allowed_set:
        return ShellValidationResult(
            valid=False,
            reason_code=PolicyReasonCode.UNAPPROVED_EXECUTABLE,
            reason=f"Executable '{executable}' is not in the explicit allowlist",
        )

    # Per-executable strict allowlist policies.
    if norm_exe == "git":
        git_err = _validate_git_args(args)
        if git_err is not None:
            return git_err

    elif norm_exe in {"python", "pytest"}:
        # On host, permit only harmless single-flag version inspection.
        # Script, module, stdin, and test execution require a dedicated sandbox.
        if len(args) != 1 or args[0] not in _SAFE_VERSION_ARGS:
            return ShellValidationResult(
                valid=False,
                reason_code=PolicyReasonCode.DESTRUCTIVE_SHELL,
                reason=(
                    f"Host '{norm_exe}' allows only version inspection (--version / -V); "
                    "script, module, and test execution require sandboxed execution"
                ),
            )

    return ShellValidationResult(
        valid=True,
        executable_allowlisted=True,
        requires_docker=False,
    )
