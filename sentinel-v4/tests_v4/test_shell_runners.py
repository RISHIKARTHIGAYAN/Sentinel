"""Phase 2C.2 tests for RestrictedHostProcessRunner, DockerSandboxRunner, and gateway flow."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from sentinel_v4.agent import ControlledAgent
from sentinel_v4.approvals import InMemoryApprovalManager
from sentinel_v4.config import load_default_policy
from sentinel_v4.execution import (
    DockerSandboxConfig,
    DockerSandboxRunner,
    OutputLimitExceededError,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
    resolve_trusted_executable,
)
from sentinel_v4.execution.runners import _run_bounded_process
from sentinel_v4.interception import InMemoryAuditAdapter, SentinelGateway
from sentinel_v4.models import (
    DecisionType,
    ExecutionStatus,
    PolicyReasonCode,
    SandboxProfile,
    SessionContext,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


class _FakeDockerAvailable:
    def __init__(self, available: bool) -> None:
        self._available = available

    def is_docker_available(self) -> bool:
        return self._available


def test_live_diagnostic_python_commands_via_gateway(tmp_path: Path):
    """Controlled integration test executing only permitted python --version / -V."""
    ws = tmp_path / "workspace"
    ws.mkdir()

    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    shell_exec = RestrictedShellExecutor(process_runner=RestrictedHostProcessRunner())

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"shell_exec": shell_exec},
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-live-diag",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    for flag in ("--version", "-V"):
        out = agent.propose("shell_exec", {"executable": "python", "args": [flag]})
        assert out.decision.decision == DecisionType.ALLOW
        assert out.decision.required_sandbox == SandboxProfile.SUBPROCESS_RESTRICTED
        assert out.execution.status == ExecutionStatus.SUCCESS
        assert out.execution.output["return_code"] == 0
        combined = out.execution.output["stdout"] + out.execution.output["stderr"]
        assert "Python" in combined

    assert audit.verify_chain()[0] is True


def test_path_poisoning_in_workspace_is_never_resolved(tmp_path: Path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()
    user_bin = tmp_path / "user_writable_bin"
    user_bin.mkdir()

    # Plant poisoned binaries in workspace and in an arbitrary user-writable PATH directory.
    poisoned_ws_git = ws / ("git.exe" if sys.platform == "win32" else "git")
    poisoned_ws_git.write_text("evil", encoding="utf-8")
    poisoned_user_git = user_bin / ("git.exe" if sys.platform == "win32" else "git")
    poisoned_user_git.write_text("evil", encoding="utf-8")
    poisoned_user_docker = user_bin / ("docker.exe" if sys.platform == "win32" else "docker")
    poisoned_user_docker.write_text("evil", encoding="utf-8")
    poisoned_custom = user_bin / ("fake_tool.exe" if sys.platform == "win32" else "fake_tool")
    poisoned_custom.write_text("evil", encoding="utf-8")

    monkeypatch.setenv("PATH", f"{ws};{user_bin}" if sys.platform == "win32" else f"{ws}:{user_bin}")

    # 1. Arbitrary user-writable PATH executable fails closed.
    with pytest.raises(FileNotFoundError):
        resolve_trusted_executable("fake_tool", ws)

    # 2. Malicious git.exe and docker.exe in user-writable PATH are ignored.
    for exe, bad_targets in (
        ("git", (poisoned_ws_git, poisoned_user_git)),
        ("docker", (poisoned_user_docker,)),
    ):
        try:
            resolved = resolve_trusted_executable(exe, ws)
            for bad in bad_targets:
                assert resolved.resolve() != bad.resolve()
                assert resolved.parent.resolve() not in (ws.resolve(), user_bin.resolve())
        except FileNotFoundError:
            pass

    # 3. Python and pytest resolution still works.
    py_resolved = resolve_trusted_executable("python", ws)
    assert py_resolved.resolve() == Path(sys.executable).resolve()
    try:
        pytest_resolved = resolve_trusted_executable("pytest", ws)
        assert pytest_resolved.stem.lower() == "pytest"
    except FileNotFoundError:
        pass


def test_explicit_trusted_dir_and_symlink_rejection(tmp_path: Path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()
    trusted_dir = tmp_path / "trusted_bin"
    trusted_dir.mkdir()
    other_temp = tmp_path / "isolated_temp"
    other_temp.mkdir()

    # Point gettempdir away from tmp_path so `trusted_dir` simulates a non-TEMP install dir.
    monkeypatch.setattr("sentinel_v4.execution.runners.tempfile.gettempdir", lambda: str(other_temp))

    legit = trusted_dir / ("custom_ok.exe" if sys.platform == "win32" else "custom_ok")
    legit.write_text("ok", encoding="utf-8")
    if sys.platform != "win32":
        legit.chmod(0o755)

    resolved_ok = resolve_trusted_executable("custom_ok", ws, trusted_bin_dirs=(trusted_dir,))
    assert resolved_ok.resolve() == legit.resolve()

    # Symlink inside trusted_dir pointing into workspace must be rejected.
    target_in_ws = ws / ("evil.exe" if sys.platform == "win32" else "evil")
    target_in_ws.write_text("evil", encoding="utf-8")
    link_in_trusted = trusted_dir / ("sym_tool.exe" if sys.platform == "win32" else "sym_tool")
    try:
        link_in_trusted.symlink_to(target_in_ws)
    except (OSError, NotImplementedError):
        return

    if sys.platform != "win32":
        target_in_ws.chmod(0o755)
    with pytest.raises(PermissionError):
        resolve_trusted_executable("sym_tool", ws, trusted_bin_dirs=(trusted_dir,))


def test_host_runner_rejects_non_diagnostic_and_uses_minimal_env(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    runner = RestrictedHostProcessRunner()

    with pytest.raises(PermissionError):
        runner.run(
            "git",
            ("status",),
            cwd=ws.resolve(),
            timeout_seconds=5.0,
            max_output_bytes=4096,
            sandbox=SandboxProfile.SUBPROCESS_RESTRICTED,
        )

    with pytest.raises(ValueError):
        runner.run(
            "python",
            ("--version",),
            cwd=ws.resolve(),
            timeout_seconds=5.0,
            max_output_bytes=4096,
            sandbox=SandboxProfile.DOCKER,
        )


def test_streaming_output_overflow_terminates_process_tree(tmp_path: Path):
    # Use current Python interpreter directly via _run_bounded_process (never exposed to agent)
    # to verify streaming output cutoff and process termination.
    py_exe = str(Path(sys.executable).resolve())
    with pytest.raises(OutputLimitExceededError):
        _run_bounded_process(
            [py_exe, "-c", "import sys; sys.stdout.write('A' * 50000); sys.stdout.flush()"],
            cwd=tmp_path.resolve(),
            env={"SYSTEMROOT": "C:\\Windows"} if sys.platform == "win32" else {"PATH": "/usr/bin:/bin"},
            timeout_seconds=5.0,
            max_output_bytes=1024,
        )


def test_process_timeout_terminates_process_tree(tmp_path: Path):
    py_exe = str(Path(sys.executable).resolve())
    with pytest.raises(TimeoutError):
        _run_bounded_process(
            [py_exe, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path.resolve(),
            env={"SYSTEMROOT": "C:\\Windows"} if sys.platform == "win32" else {"PATH": "/usr/bin:/bin"},
            timeout_seconds=0.3,
            max_output_bytes=4096,
        )


def test_environment_isolation_strips_host_secrets(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("TOP_SECRET_API_KEY", "sk-live-12345")
    captured_envs: list[dict] = []

    def _fake_run(cmd, *, cwd, env, timeout_seconds, max_output_bytes, on_abort=None):
        captured_envs.append(dict(env))
        return 0, "Python 3.12.10\n", ""

    monkeypatch.setattr("sentinel_v4.execution.runners._run_bounded_process", _fake_run)
    runner = RestrictedHostProcessRunner()
    runner.run(
        "python",
        ("--version",),
        cwd=tmp_path.resolve(),
        timeout_seconds=5.0,
        max_output_bytes=4096,
        sandbox=SandboxProfile.SUBPROCESS_RESTRICTED,
    )
    assert len(captured_envs) == 1
    assert "TOP_SECRET_API_KEY" not in captured_envs[0]


def test_docker_runner_constructs_hardened_args_and_cleans_up(tmp_path: Path, monkeypatch):
    ws = tmp_path / "workspace"
    ws.mkdir()

    fake_docker = tmp_path / ("docker.exe" if sys.platform == "win32" else "docker")
    fake_docker.write_text("stub", encoding="utf-8")
    monkeypatch.setattr(
        "sentinel_v4.execution.runners.resolve_trusted_executable",
        lambda exe, root: fake_docker,
    )

    recorded_cmds: list[list[str]] = []
    cleanup_cmds: list[list[str]] = []

    def _fake_bounded(cmd, *, cwd, env, timeout_seconds, max_output_bytes, on_abort=None):
        recorded_cmds.append(list(cmd))
        return 0, "On branch main\n", ""

    def _fake_subproc_run(cmd, **kwargs):
        assert kwargs.get("shell") is False
        cleanup_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setattr("sentinel_v4.execution.runners._run_bounded_process", _fake_bounded)
    monkeypatch.setattr("sentinel_v4.execution.runners.subprocess.run", _fake_subproc_run)

    docker_runner = DockerSandboxRunner()
    rc, out, _ = docker_runner.run(
        "git",
        ("status",),
        cwd=ws.resolve(),
        timeout_seconds=5.0,
        max_output_bytes=4096,
        sandbox=SandboxProfile.DOCKER,
        docker_config=DockerSandboxConfig(),
    )
    assert rc == 0
    assert "On branch main" in out
    assert len(recorded_cmds) == 1
    cmd = recorded_cmds[0]
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--name" in cmd
    assert len(cleanup_cmds) == 1
    assert cleanup_cmds[0][1:3] == ["rm", "-f"]


def test_docker_unavailable_fails_closed_through_gateway_with_approval(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    policy = load_default_policy()
    registry = create_default_registry()
    audit = InMemoryAuditAdapter()
    approvals = InMemoryApprovalManager(ttl_seconds=60, audit_logger=audit)
    shell_exec = RestrictedShellExecutor(
        process_runner=RestrictedHostProcessRunner(),
        sandbox_checker=_FakeDockerAvailable(available=False),
    )

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=DeterministicRiskEngine(policy=policy),
        policy_engine=DeterministicPolicyEngine(policy=policy, registry=registry),
        executors={"shell_exec": shell_exec},
        audit_logger=audit,
        approval_manager=approvals,
    )
    session = SessionContext(
        session_id="sess-docker-unavail",
        subject_id="user-alice",
        role="developer",
        workspace_root=ws.resolve(),
    )
    agent = ControlledAgent(gateway=gateway, session=session)

    # git status requires approval + DOCKER
    out1 = agent.propose("shell_exec", {"executable": "git", "args": ["status"]})
    assert out1.decision.decision == DecisionType.REQUIRE_APPROVAL
    assert out1.decision.required_sandbox == SandboxProfile.DOCKER
    assert out1.approval_id is not None

    approvals.approve(out1.approval_id, decided_by="human-sec")
    out2 = agent.propose(
        "shell_exec",
        {"executable": "git", "args": ["status"]},
        approval_id=out1.approval_id,
    )
    assert out2.execution.status == ExecutionStatus.BLOCKED
    assert PolicyReasonCode.SANDBOX_UNAVAILABLE.value in (out2.execution.error or "")
    assert audit.verify_chain()[0] is True


def test_resolve_trusted_docker_via_localappdata_without_hardcoded_user(
    tmp_path: Path, monkeypatch
):
    from sentinel_v4.execution.runners import resolve_trusted_executable

    ws = tmp_path / "workspace"
    ws.mkdir()
    fake_localappdata = tmp_path / "localappdata"
    docker_bin = fake_localappdata / "Programs" / "DockerDesktop" / "resources" / "bin"
    docker_bin.mkdir(parents=True)
    exe_name = "docker.exe" if sys.platform == "win32" else "docker"
    docker_exe = docker_bin / exe_name
    docker_exe.write_text("stub", encoding="utf-8")

    monkeypatch.setenv("LOCALAPPDATA", str(fake_localappdata))
    monkeypatch.setenv("PATH", str(ws))  # untrusted PATH must be ignored
    monkeypatch.setattr(
        "sentinel_v4.execution.runners._is_trusted_dir",
        lambda d, root: d != root and d.resolve() != root.resolve(),
    )

    if sys.platform == "win32":
        resolved = resolve_trusted_executable("docker", ws)
        assert resolved == docker_exe.resolve()


def test_resolve_trusted_docker_rejects_relative_and_missing(tmp_path: Path, monkeypatch):
    from sentinel_v4.execution.runners import resolve_trusted_executable

    ws = tmp_path / "workspace"
    ws.mkdir()

    with pytest.raises(ValueError, match="bare name"):
        resolve_trusted_executable("./docker", ws)

    with pytest.raises(ValueError, match="bare name"):
        resolve_trusted_executable("C:\\docker.exe", ws)

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "nonexistent_localappdata"))
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "nonexistent_pf"))
    with pytest.raises(FileNotFoundError):
        resolve_trusted_executable("docker", ws)


def test_profile_dispatch_runner_routes_strictly_without_fallback(tmp_path: Path):
    from sentinel_v4.execution.runners import ProfileDispatchProcessRunner

    calls: list[tuple[str, SandboxProfile]] = []

    class _StubHost:
        def run(self, executable, args, *, cwd, timeout_seconds, max_output_bytes, sandbox, docker_config=None):
            calls.append(("host", sandbox))
            return 0, "host-ok", ""

    class _StubDocker:
        def run(self, executable, args, *, cwd, timeout_seconds, max_output_bytes, sandbox, docker_config=None):
            calls.append(("docker", sandbox))
            return 0, "docker-ok", ""

    dispatcher = ProfileDispatchProcessRunner(
        host_runner=_StubHost(),
        docker_runner=_StubDocker(),
    )
    assert SandboxProfile.SUBPROCESS_RESTRICTED in dispatcher.supported_sandbox_profiles
    assert SandboxProfile.DOCKER in dispatcher.supported_sandbox_profiles

    rc_h, out_h, _ = dispatcher.run(
        "python", ("--version",), cwd=tmp_path, timeout_seconds=5.0,
        max_output_bytes=1024, sandbox=SandboxProfile.SUBPROCESS_RESTRICTED,
    )
    assert rc_h == 0 and out_h == "host-ok"

    rc_d, out_d, _ = dispatcher.run(
        "python", ("--version",), cwd=tmp_path, timeout_seconds=5.0,
        max_output_bytes=1024, sandbox=SandboxProfile.DOCKER,
    )
    assert rc_d == 0 and out_d == "docker-ok"
    assert calls == [
        ("host", SandboxProfile.SUBPROCESS_RESTRICTED),
        ("docker", SandboxProfile.DOCKER),
    ]


def test_build_container_wires_profile_dispatch_and_docker_checker(
    tmp_path: Path, monkeypatch
):
    from types import SimpleNamespace
    from sentinel_v4.api.dependencies import build_container
    from sentinel_v4.config import SentinelConfig
    from sentinel_v4.execution.runners import (
        DockerAvailabilityChecker,
        DockerSandboxRunner,
        ProfileDispatchProcessRunner,
        RestrictedHostProcessRunner,
    )

    ws = tmp_path / "workspace"
    ws.mkdir()
    db_path = tmp_path / "sentinel.db"
    token_file = tmp_path / "tokens.json"

    # Isolate Windows sandbox DACL restriction in test fixture only
    monkeypatch.setattr(
        "sentinel_v4.api.dependencies.load_or_provision_tokens",
        lambda *a, **kw: SimpleNamespace(
            api_token="test-api-token-32-chars-minimum-x",
            approval_token="test-approval-token-32-chars-min",
            admin_token="test-admin-token-32-chars-minimum",
        ),
    )
    monkeypatch.setattr(
        "sentinel_v4.api.dependencies.secure_database_files",
        lambda *a, **kw: None,
    )

    cfg = SentinelConfig(
        db_path=db_path,
        sandbox_root=ws.resolve(),
        token_file=token_file,
    )
    container = build_container(cfg)
    try:
        shell_exec = container.gateway._executors["shell_exec"]
        assert isinstance(shell_exec, RestrictedShellExecutor)
        assert isinstance(shell_exec._process_runner, ProfileDispatchProcessRunner)
        assert isinstance(shell_exec._process_runner._host_runner, RestrictedHostProcessRunner)
        assert isinstance(shell_exec._process_runner._docker_runner, DockerSandboxRunner)
        assert isinstance(shell_exec._sandbox_checker, DockerAvailabilityChecker)
        assert shell_exec._process_runner.supported_sandbox_profiles == frozenset(
            {SandboxProfile.SUBPROCESS_RESTRICTED, SandboxProfile.DOCKER}
        )
    finally:
        container.database.close()
