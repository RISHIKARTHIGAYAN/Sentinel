"""Phase 2C.1 tests for RestrictedShellExecutor, DockerSandboxConfig, and gateway contracts."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.contracts import ToolExecutor
from sentinel_v4.execution import (
    DockerSandboxConfig,
    ProcessRunner,
    RestrictedShellExecutor,
    SandboxAvailabilityChecker,
    StructuredShellCommand,
)
from sentinel_v4.interception import InMemoryAuditAdapter, SentinelGateway
from sentinel_v4.models import (
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SandboxProfile,
    SessionContext,
    ToolCallProposal,
    ToolCallRequest,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class _MockDockerChecker:
    def __init__(self, available: bool) -> None:
        self.available = available

    def is_docker_available(self) -> bool:
        return self.available


class _MockProcessRunner:
    def __init__(self, *, rc: int = 0, stdout: str = "git version 2.47.0\n", stderr: str = "", raise_exc: Exception | None = None) -> None:
        self.calls: list[dict] = []
        self._rc = rc
        self._stdout = stdout
        self._stderr = stderr
        self._raise_exc = raise_exc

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
        self.calls.append({
            "executable": executable,
            "args": args,
            "cwd": cwd,
            "timeout_seconds": timeout_seconds,
            "max_output_bytes": max_output_bytes,
            "sandbox": sandbox,
            "docker_config": docker_config,
        })
        if self._raise_exc is not None:
            raise self._raise_exc
        return self._rc, self._stdout, self._stderr


def _make_req(ws: Path, tool_name: str, arguments: dict) -> ToolCallRequest:
    session = SessionContext(
        session_id="sess-shell",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    return ToolCallRequest.from_proposal(
        ToolCallProposal(tool_name=tool_name, arguments=arguments),
        session,
    )


def test_structured_shell_command_and_bounds(tmp_path: Path):
    cmd = StructuredShellCommand(
        executable="python",
        args=("--version",),
        working_dir=tmp_path.resolve(),
        timeout_seconds=5.0,
        max_output_bytes=4096,
    )
    assert cmd.executable == "python"

    # Relative working_dir rejected
    with pytest.raises(ValidationError):
        StructuredShellCommand(executable="python", args=("--version",), working_dir=Path("rel"))

    # Timeout bounds enforced
    with pytest.raises(ValidationError):
        StructuredShellCommand(executable="python", working_dir=tmp_path.resolve(), timeout_seconds=0.0)
    with pytest.raises(ValidationError):
        StructuredShellCommand(executable="python", working_dir=tmp_path.resolve(), timeout_seconds=999.0)

    # Output bounds enforced
    with pytest.raises(ValidationError):
        StructuredShellCommand(executable="python", working_dir=tmp_path.resolve(), max_output_bytes=0)
    with pytest.raises(ValidationError):
        StructuredShellCommand(executable="python", working_dir=tmp_path.resolve(), max_output_bytes=10_000_000)


def test_docker_sandbox_config_invariants_and_args(tmp_path: Path):
    cfg = DockerSandboxConfig()
    assert cfg.network_disabled is True
    assert cfg.read_only_root_fs is True
    assert cfg.drop_all_capabilities is True
    assert cfg.privileged is False

    args = cfg.build_docker_run_args(
        tmp_path,
        StructuredShellCommand(executable="python", args=("--version",), working_dir=tmp_path.resolve()),
    )
    assert args[:3] == ["docker", "run", "--rm"]
    assert "--cap-drop=ALL" in args
    assert "--network=none" in args
    assert "--read-only" in args
    assert "--security-opt=no-new-privileges:true" in args

    for bad_kwargs in (
        {"network_disabled": False},
        {"read_only_root_fs": False},
        {"privileged": True},
        {"drop_all_capabilities": False},
        {"no_docker_socket": False},
        {"no_host_credentials": False},
        {"user": "root"},
        {"user": "0:0"},
    ):
        with pytest.raises(ValidationError):
            DockerSandboxConfig(**bad_kwargs)


def test_docker_minimal_env_immutability_and_validation():
    caller_env = {"PATH": "/usr/bin", "LC_ALL": "C.UTF-8"}
    cfg = DockerSandboxConfig(minimal_env=caller_env)

    # Mutating caller dict does not affect config
    caller_env["PATH"] = "/tmp/evil"
    assert cfg.minimal_env["PATH"] == "/usr/bin"

    # Direct mutation of cfg.minimal_env fails (MappingProxyType)
    with pytest.raises(TypeError):
        cfg.minimal_env["PATH"] = "/tmp/evil"  # type: ignore[index]

    # Dangerous, unapproved, and malformed env vars rejected
    for bad_env in (
        {"PYTHONPATH": "/tmp/evil"},
        {"LD_PRELOAD": "/tmp/evil.so"},
        {"LD_LIBRARY_PATH": "/tmp"},
        {"AWS_SECRET_ACCESS_KEY": "secret"},
        {"": "val"},
        {"BAD=KEY": "val"},
        {"PATH": "/usr/bin\nEVIL=1"},
        {"PATH": "/usr/bin\x00"},
    ):
        with pytest.raises(ValidationError):
            DockerSandboxConfig(minimal_env=bad_env)


def test_structured_shell_command_rejects_whitespace_padding(tmp_path: Path):
    with pytest.raises(ValidationError):
        StructuredShellCommand(
            executable=" python ",
            args=("--version",),
            working_dir=tmp_path.resolve(),
        )
    with pytest.raises(ValidationError):
        StructuredShellCommand(
            executable="python",
            args=(" --version ",),
            working_dir=tmp_path.resolve(),
        )

    runner = _MockProcessRunner()
    executor = RestrictedShellExecutor(process_runner=runner)
    for bad_args in (
        {"executable": " python", "args": ["--version"]},
        {"executable": "python ", "args": ["--version"]},
        {"executable": "python", "args": [" --version"]},
    ):
        res = executor.execute(
            _make_req(tmp_path, "shell_exec", bad_args),
            SandboxProfile.SUBPROCESS_RESTRICTED,
        )
        assert res.status == ExecutionStatus.BLOCKED
    assert len(runner.calls) == 0


def test_shell_executor_rejects_command_strings_nulls_and_dangerous_args(tmp_path: Path):
    runner = _MockProcessRunner()
    checker = _MockDockerChecker(available=True)
    executor = RestrictedShellExecutor(process_runner=runner, sandbox_checker=checker)
    assert isinstance(executor, ToolExecutor)
    assert isinstance(runner, ProcessRunner)
    assert isinstance(checker, SandboxAvailabilityChecker)

    bad_args_list = [
        {"command": "python --version"},
        {"executable": "python", "args": "--version"},
        {"executable": "bash", "args": ["-c", "ls"]},
        {"executable": "powershell", "args": ["-EncodedCommand", "AAAA"]},
        {"executable": "python", "args": ["-c", "import os"]},
        {"executable": "git", "args": ["push", "origin", "main"]},
        {"executable": "git", "args": ["status\x00"]},
        {"executable": "git", "args": ["status\nrm -rf /"]},
        # Non-diagnostic git subcommand is rejected on host SUBPROCESS_RESTRICTED
        {"executable": "git", "args": ["status"]},
    ]
    for bad_args in bad_args_list:
        req = _make_req(tmp_path, "shell_exec", bad_args)
        res = executor.execute(req, SandboxProfile.SUBPROCESS_RESTRICTED)
        assert res.status == ExecutionStatus.BLOCKED, f"Expected BLOCKED for {bad_args!r}"

    assert len(runner.calls) == 0


def test_shell_executor_allows_diagnostic_version_via_mock_runner(tmp_path: Path):
    runner = _MockProcessRunner(stdout="Python 3.12.10\n")
    executor = RestrictedShellExecutor(process_runner=runner)

    for exe in ("git", "python", "pytest"):
        req = _make_req(tmp_path, "shell_exec", {"executable": exe, "args": ["--version"]})
        res = executor.execute(req, SandboxProfile.SUBPROCESS_RESTRICTED)
        assert res.status == ExecutionStatus.SUCCESS
        assert res.sandbox_used == SandboxProfile.SUBPROCESS_RESTRICTED

    assert len(runner.calls) == 3


def test_sandbox_none_and_docker_unavailable_fail_closed(tmp_path: Path):
    runner = _MockProcessRunner()
    unavailable_docker = _MockDockerChecker(available=False)
    executor = RestrictedShellExecutor(
        process_runner=runner,
        sandbox_checker=unavailable_docker,
    )

    req = _make_req(tmp_path, "shell_exec", {"executable": "python", "args": ["--version"]})

    # SandboxProfile.NONE forbidden
    res_none = executor.execute(req, SandboxProfile.NONE)
    assert res_none.status == ExecutionStatus.BLOCKED

    # SandboxProfile.DOCKER with unavailable Docker fails closed (no host fallback)
    res_docker = executor.execute(req, SandboxProfile.DOCKER)
    assert res_docker.status == ExecutionStatus.BLOCKED
    assert PolicyReasonCode.SANDBOX_UNAVAILABLE.value in (res_docker.error or "")
    assert len(runner.calls) == 0


def test_timeout_and_output_size_bounds_enforced(tmp_path: Path):
    req = _make_req(tmp_path, "shell_exec", {"executable": "python", "args": ["--version"]})

    # Timeout
    timeout_exec = RestrictedShellExecutor(
        process_runner=_MockProcessRunner(raise_exc=TimeoutError("timed out"))
    )
    res_to = timeout_exec.execute(req, SandboxProfile.SUBPROCESS_RESTRICTED)
    assert res_to.status == ExecutionStatus.TIMEOUT

    # Output size cap
    oversized_exec = RestrictedShellExecutor(
        process_runner=_MockProcessRunner(stdout="A" * 200),
        max_output_bytes=64,
    )
    res_big = oversized_exec.execute(req, SandboxProfile.SUBPROCESS_RESTRICTED)
    assert res_big.status == ExecutionStatus.BLOCKED


def test_no_shell_true_or_subprocess_import_in_shell_foundation():
    import sentinel_v4.execution.shell as shell_mod

    assert not hasattr(shell_mod, "subprocess")


def test_gateway_blocks_dangerous_shell_and_audits_diagnostic_shell(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    runner = _MockProcessRunner(stdout="git version 2.47.0\n")
    shell_exec = RestrictedShellExecutor(process_runner=runner)

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"shell_exec": shell_exec},
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-gw-shell",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    # Blocked shell command never reaches runner
    out_bad = agent.propose("shell_exec", {"executable": "bash", "args": ["-c", "whoami"]})
    assert out_bad.decision.decision == DecisionType.BLOCK
    assert out_bad.execution.status == ExecutionStatus.BLOCKED
    assert len(runner.calls) == 0

    # Safe diagnostic command passes policy and invokes mock runner with SUBPROCESS_RESTRICTED
    out_ok = agent.propose("shell_exec", {"executable": "git", "args": ["--version"]})
    assert out_ok.decision.decision == DecisionType.ALLOW
    assert out_ok.execution.status == ExecutionStatus.SUCCESS
    assert len(runner.calls) == 1
    assert audit.verify_chain()[0] is True
