"""Foundational contracts and restricted executor architecture for `shell_exec`."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel_v4.models import (
    ExecutionResult,
    ExecutionStatus,
    PolicyReasonCode,
    SandboxProfile,
    ToolCallRequest,
)
from sentinel_v4.validators.filesystem import _is_contained
from sentinel_v4.validators.shell import validate_shell_command

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ALLOWED_MINIMAL_ENV_KEYS = frozenset({"PATH", "LC_ALL", "LANG", "TERM", "TZ"})
_DANGEROUS_ENV_KEYS = frozenset({
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "NODE_OPTIONS",
    "RUBYOPT",
    "PERL5OPT",
    "BASH_ENV",
    "ENV",
})

DIAGNOSTIC_ALLOWLIST: dict[str, tuple[str, ...]] = {
    "git": ("--version",),
    "python": ("--version", "-V"),
    "pytest": ("--version", "-V"),
}

_DEFAULT_BLOCKED_EXECUTABLES: tuple[str, ...] = (
    "sh", "bash", "zsh", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "rm", "del", "rmdir", "mkfs", "format",
    "chmod", "chown", "curl", "wget",
)

_DEFAULT_ALLOWED_EXECUTABLES: tuple[str, ...] = ("git", "python", "pytest")


class StructuredShellCommand(BaseModel):
    """Structured command representation; never accepts a raw shell command string."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    executable: str = Field(..., min_length=1, max_length=64)
    args: tuple[str, ...] = Field(default_factory=tuple)
    working_dir: Path
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=30.0)
    max_output_bytes: int = Field(default=16384, gt=0, le=65536)

    @field_validator("executable")
    @classmethod
    def _reject_whitespace_padded_executable(cls, value: str) -> str:
        if value != value.strip():
            raise ValueError("executable must not contain leading or trailing whitespace")
        return value

    @field_validator("args")
    @classmethod
    def _reject_whitespace_padded_args(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        for arg in value:
            if arg != arg.strip():
                raise ValueError("arguments must not contain leading or trailing whitespace")
        return value

    @field_validator("working_dir")
    @classmethod
    def _validate_working_dir(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("working_dir must be an absolute path")
        return value


class DockerSandboxConfig(BaseModel):
    """Hardened Docker sandbox configuration contract (no host/socket/network access)."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        arbitrary_types_allowed=True,
    )

    image: str = Field(default="python:3.12-slim", min_length=1, max_length=128)
    network_disabled: bool = True
    read_only_root_fs: bool = True
    drop_all_capabilities: bool = True
    privileged: bool = False
    user: str = Field(default="65534:65534", min_length=1, max_length=32)
    cpus: float = Field(default=0.5, gt=0.0, le=2.0)
    memory_limit: str = Field(default="256m", min_length=2, max_length=16)
    pids_limit: int = Field(default=64, gt=0, le=256)
    no_docker_socket: bool = True
    no_host_credentials: bool = True
    minimal_env: Mapping[str, str] = Field(
        default_factory=lambda: MappingProxyType({
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "LC_ALL": "C.UTF-8",
        })
    )
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=30.0)
    max_output_bytes: int = Field(default=16384, gt=0, le=65536)

    @field_validator("minimal_env")
    @classmethod
    def _validate_and_freeze_env(cls, value: Mapping[str, str]) -> Mapping[str, str]:
        if not isinstance(value, Mapping):
            raise TypeError("minimal_env must be a mapping")
        cleaned: dict[str, str] = {}
        for k, v in value.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise TypeError("minimal_env keys and values must be strings")
            if not k or "=" in k or any(ch in k for ch in ("\x00", "\n", "\r")):
                raise ValueError(f"Invalid environment variable key: {k!r}")
            if not _ENV_KEY_RE.match(k):
                raise ValueError(f"Invalid environment variable key format: {k!r}")
            if k.upper() in _DANGEROUS_ENV_KEYS:
                raise ValueError(f"Dangerous environment variable '{k}' is forbidden")
            if k not in _ALLOWED_MINIMAL_ENV_KEYS:
                raise ValueError(f"Environment variable '{k}' is not in the minimal allowlist")
            if any(ch in v for ch in ("\x00", "\n", "\r")):
                raise ValueError(f"Invalid control character in environment value for '{k}'")
            cleaned[k] = v
        return MappingProxyType(cleaned)

    @model_validator(mode="after")
    def _enforce_sandbox_invariants(self) -> DockerSandboxConfig:
        if not self.network_disabled:
            raise ValueError("Docker sandbox must disable networking (network_disabled=True)")
        if not self.read_only_root_fs:
            raise ValueError("Docker sandbox must enforce a read-only root filesystem")
        if self.privileged:
            raise ValueError("Docker sandbox must never run in privileged mode")
        if not self.drop_all_capabilities:
            raise ValueError("Docker sandbox must drop all Linux capabilities")
        if not self.no_docker_socket:
            raise ValueError("Docker socket mount is forbidden")
        if not self.no_host_credentials:
            raise ValueError("Host credential mounts are forbidden")
        if self.user.lower() in {"root", "0", "0:0"}:
            raise ValueError("Docker sandbox must run as a non-root user")
        return self

    def build_docker_run_args(
        self,
        workspace_root: Path,
        command: StructuredShellCommand,
    ) -> list[str]:
        """Build hardened `docker run` argument vector (never uses shell=True)."""
        args = [
            "docker",
            "run",
            "--rm",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            self.user,
            "--cpus",
            str(self.cpus),
            "--memory",
            self.memory_limit,
            "--pids-limit",
            str(self.pids_limit),
        ]
        if self.network_disabled:
            args.append("--network=none")
        if self.read_only_root_fs:
            args.append("--read-only")
        for key, val in sorted(self.minimal_env.items()):
            args.extend(["-e", f"{key}={val}"])
        args.extend([
            "-v",
            f"{workspace_root.resolve()}:/workspace:ro",
            "-w",
            "/workspace",
            self.image,
            command.executable,
            *command.args,
        ])
        return args


@runtime_checkable
class SandboxAvailabilityChecker(Protocol):
    """Checks whether an isolation backend (e.g., Docker) is available."""

    def is_docker_available(self) -> bool:
        ...


@runtime_checkable
class ProcessRunner(Protocol):
    """Boundary interface for executing a validated command without shell=True."""

    def run(
        self,
        executable: str,
        args: tuple[str, ...],
        *,
        cwd: Path,
        timeout_seconds: float,
        max_output_bytes: int,
        sandbox: SandboxProfile,
        docker_config: DockerSandboxConfig | None = None,
    ) -> tuple[int, str, str]:
        """Return (return_code, stdout_text, stderr_text)."""
        ...


class RestrictedShellExecutor:
    """Foundational restricted shell executor enforcing validation and fail-closed sandboxing."""

    def __init__(
        self,
        *,
        process_runner: ProcessRunner | None = None,
        sandbox_checker: SandboxAvailabilityChecker | None = None,
        docker_config: DockerSandboxConfig | None = None,
        allowed_executables: tuple[str, ...] = _DEFAULT_ALLOWED_EXECUTABLES,
        blocked_executables: tuple[str, ...] = _DEFAULT_BLOCKED_EXECUTABLES,
        max_timeout_seconds: float = 10.0,
        max_output_bytes: int = 16384,
    ) -> None:
        self._process_runner = process_runner
        self._sandbox_checker = sandbox_checker
        self._docker_config = docker_config or DockerSandboxConfig()
        self._allowed_executables = allowed_executables
        self._blocked_executables = blocked_executables
        self._max_timeout_seconds = max_timeout_seconds
        self._max_output_bytes = max_output_bytes

    def execute(
        self,
        request: ToolCallRequest,
        sandbox: SandboxProfile,
    ) -> ExecutionResult:
        if request.proposal.tool_name != "shell_exec":
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="RestrictedShellExecutor supports only 'shell_exec'",
                sandbox_used=sandbox,
            )

        # 1. Reject raw command strings and validate structured fields.
        args_dict = request.proposal.arguments
        if "command" in args_dict or not isinstance(args_dict.get("args"), list):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Raw shell command strings are forbidden; provide executable and args list",
                sandbox_used=sandbox,
            )

        try:
            workspace_real = request.session.workspace_root.resolve(strict=True)
            cmd = StructuredShellCommand(
                executable=args_dict["executable"],
                args=tuple(args_dict["args"]),
                working_dir=workspace_real,
                timeout_seconds=self._max_timeout_seconds,
                max_output_bytes=self._max_output_bytes,
            )
        except Exception:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Invalid structured shell command parameters",
                sandbox_used=sandbox,
            )

        if not _is_contained(cmd.working_dir, workspace_real):
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Working directory is outside authorized workspace",
                sandbox_used=sandbox,
            )

        # 2. Validate executable & args through shell validator.
        val = validate_shell_command(
            cmd.executable,
            list(cmd.args),
            allowed_executables=self._allowed_executables,
            blocked_executables=self._blocked_executables,
        )
        if not val.valid:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=val.reason or "Shell command validation failed",
                sandbox_used=sandbox,
            )

        # 3. Enforce sandbox selection & fail closed when unavailable.
        if sandbox == SandboxProfile.NONE:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Shell execution is forbidden without a sandbox profile",
                sandbox_used=sandbox,
            )

        # Refuse any implicit sandbox downgrade/fallback. A runner that does not
        # advertise support for the required sandbox fails closed instead of
        # attempting host execution.
        supported_profiles = getattr(
            self._process_runner, "supported_sandbox_profiles", None
        )
        if supported_profiles is not None and sandbox not in supported_profiles:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error=(
                    f"{PolicyReasonCode.SANDBOX_UNAVAILABLE.value}: "
                    f"Required {sandbox.value} sandbox runner is not configured; "
                    "refusing host fallback"
                ),
                sandbox_used=sandbox,
            )

        if sandbox == SandboxProfile.DOCKER:
            if (
                self._sandbox_checker is None
                or not self._sandbox_checker.is_docker_available()
            ):
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error=f"{PolicyReasonCode.SANDBOX_UNAVAILABLE.value}: Required Docker sandbox is unavailable",
                    sandbox_used=sandbox,
                )
        elif sandbox == SandboxProfile.SUBPROCESS_RESTRICTED:
            # Host restricted mode permits ONLY harmless diagnostic --version commands.
            norm_exe = cmd.executable.strip().lower().removesuffix(".exe")
            allowed_diag = DIAGNOSTIC_ALLOWLIST.get(norm_exe, ())
            if len(cmd.args) != 1 or cmd.args[0] not in allowed_diag:
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Host restricted execution allows only diagnostic --version commands; DOCKER sandbox required",
                    sandbox_used=sandbox,
                )

        # 4. Require an injected ProcessRunner (Phase 2C.1 does not spawn host processes directly).
        if self._process_runner is None:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Process runner is not enabled in Phase 2C.1 foundation",
                sandbox_used=sandbox,
            )

        try:
            rc, stdout, stderr = self._process_runner.run(
                cmd.executable,
                cmd.args,
                cwd=cmd.working_dir,
                timeout_seconds=cmd.timeout_seconds,
                max_output_bytes=cmd.max_output_bytes,
                sandbox=sandbox,
                docker_config=self._docker_config if sandbox == SandboxProfile.DOCKER else None,
            )
        except TimeoutError:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.TIMEOUT,
                error="Shell command timed out",
                sandbox_used=sandbox,
            )
        except Exception as exc:
            if type(exc).__name__ == "OutputLimitExceededError":
                return ExecutionResult(
                    request_id=request.request_id,
                    status=ExecutionStatus.BLOCKED,
                    error="Process output exceeded configured byte limit",
                    sandbox_used=sandbox,
                )
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.ERROR,
                error="Shell command execution failed",
                sandbox_used=sandbox,
            )

        combined_bytes = len(stdout.encode("utf-8")) + len(stderr.encode("utf-8"))
        if combined_bytes > cmd.max_output_bytes:
            return ExecutionResult(
                request_id=request.request_id,
                status=ExecutionStatus.BLOCKED,
                error="Process output exceeded configured byte limit",
                sandbox_used=sandbox,
            )

        return ExecutionResult(
            request_id=request.request_id,
            status=ExecutionStatus.SUCCESS,
            output={"return_code": rc, "stdout": stdout, "stderr": stderr},
            sandbox_used=sandbox,
        )
