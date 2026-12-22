"""Live diagnostic ProcessRunner and DockerSandboxRunner for Sentinel V4."""

from __future__ import annotations

import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from sentinel_v4.execution.shell import (
    DIAGNOSTIC_ALLOWLIST,
    DockerSandboxConfig,
    StructuredShellCommand,
)
from sentinel_v4.models import SandboxProfile
from sentinel_v4.validators.filesystem import _is_contained, _is_reparse_or_symlink

if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    _kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    _kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        wintypes.INT,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    _kernel32.SetInformationJobObject.restype = wintypes.BOOL
    _kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    _kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _kernel32.TerminateJobObject.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL


class OutputLimitExceededError(RuntimeError):
    """Raised immediately when streaming process output exceeds max_output_bytes."""


class _Win32JobObject:
    """Manages a Windows Job Object for guaranteed process-tree termination."""

    def __init__(self) -> None:
        self._handle = _kernel32.CreateJobObjectW(None, None)
        if not self._handle:
            raise OSError("Failed to create Windows Job Object")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = _kernel32.SetInformationJobObject(
            self._handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            self.close()
            raise OSError("Failed to configure Windows Job Object")

    def assign(self, proc: subprocess.Popen) -> None:
        if not _kernel32.AssignProcessToJobObject(self._handle, int(proc._handle)):
            raise OSError("Failed to assign process to Windows Job Object")

    def terminate(self) -> None:
        if self._handle:
            _kernel32.TerminateJobObject(self._handle, 1)

    def close(self) -> None:
        if self._handle:
            _kernel32.CloseHandle(self._handle)
            self._handle = None


def _is_trusted_dir(candidate: Path, workspace_real: Path) -> bool:
    if not candidate.is_absolute():
        return False
    if _is_contained(candidate, workspace_real):
        return False
    temp_dir = Path(tempfile.gettempdir()).resolve()
    if _is_contained(candidate, temp_dir):
        return False
    return True


def _trusted_search_path(
    workspace_real: Path,
    trusted_bin_dirs: tuple[Path, ...] = (),
    *,
    norm_exe: str = "",
) -> str:
    """Build a strict search PATH from explicitly trusted directories only.

    Never scans arbitrary `os.environ['PATH']` entries on Windows.
    """
    trusted_dirs: list[str] = []

    def _add_dir(d: Path) -> None:
        try:
            resolved = d.resolve(strict=True)
        except OSError:
            return
        if resolved.is_dir() and _is_trusted_dir(resolved, workspace_real):
            s = str(resolved)
            if s not in trusted_dirs:
                trusted_dirs.append(s)

    for extra_dir in trusted_bin_dirs:
        _add_dir(extra_dir)

    if sys.platform == "win32":
        prog_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        win_dirs: list[Path] = []
        if norm_exe == "docker":
            local_app_data = os.environ.get("LOCALAPPDATA")
            if local_app_data:
                local_app_path = Path(local_app_data)
                if local_app_path.is_absolute():
                    win_dirs.extend(
                        [
                            local_app_path / "Programs" / "DockerDesktop" / "resources" / "bin",
                            local_app_path / "Docker" / "Docker" / "resources" / "bin",
                        ]
                    )
            win_dirs.append(prog_files / "Docker" / "Docker" / "resources" / "bin")
        else:
            sys_root = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"))
            prog_files_x86 = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"))
            win_dirs.extend(
                [
                    Path(sys.executable).resolve().parent,
                    sys_root / "System32",
                    prog_files / "Git" / "cmd",
                    prog_files / "Git" / "bin",
                    prog_files_x86 / "Git" / "cmd",
                    prog_files_x86 / "Git" / "bin",
                    prog_files / "Docker" / "Docker" / "resources" / "bin",
                ]
            )
            local_app_data = os.environ.get("LOCALAPPDATA")
            if local_app_data:
                local_app_path = Path(local_app_data)
                if local_app_path.is_absolute():
                    win_dirs.extend(
                        [
                            local_app_path / "Programs" / "DockerDesktop" / "resources" / "bin",
                            local_app_path / "Docker" / "Docker" / "resources" / "bin",
                        ]
                    )
        for d in win_dirs:
            _add_dir(d)
    else:
        for d in (
            Path(sys.executable).resolve().parent,
            Path("/usr/local/bin"),
            Path("/usr/bin"),
            Path("/bin"),
        ):
            _add_dir(d)
    return os.pathsep.join(trusted_dirs)


def resolve_trusted_executable(
    executable: str,
    workspace_root: Path,
    *,
    trusted_bin_dirs: tuple[Path, ...] = (),
) -> Path:
    """Resolve an allowlisted executable strictly from explicitly trusted locations."""
    if not executable or "/" in executable or "\\" in executable or ":" in executable:
        raise ValueError("Executable must be a bare name")

    workspace_real = workspace_root.resolve(strict=True)
    norm_exe = executable.strip().lower().removesuffix(".exe")

    if norm_exe == "python":
        py_path = Path(sys.executable).resolve(strict=True)
        if py_path.stem.lower().startswith("python") and _is_trusted_dir(py_path.parent, workspace_real):
            return py_path

    if norm_exe == "pytest":
        scripts_pytest = Path(sys.executable).resolve(strict=True).parent / (
            "pytest.exe" if sys.platform == "win32" else "pytest"
        )
        if scripts_pytest.is_file() and _is_trusted_dir(scripts_pytest.parent, workspace_real):
            return scripts_pytest.resolve(strict=True)

    search_path = _trusted_search_path(
        workspace_real, trusted_bin_dirs=trusted_bin_dirs, norm_exe=norm_exe
    )
    found = shutil.which(executable, path=search_path)
    if not found:
        raise FileNotFoundError(f"Trusted executable not found for '{executable}'")

    found_path = Path(found)
    if _is_reparse_or_symlink(found_path):
        target = found_path.resolve(strict=True)
        if not _is_trusted_dir(target.parent, workspace_real):
            raise PermissionError("Symlinked executable redirects to an untrusted directory")

    resolved = found_path.resolve(strict=True)
    if not _is_trusted_dir(resolved.parent, workspace_real):
        raise PermissionError("Resolved executable resides in an untrusted directory")
    if not stat.S_ISREG(os.stat(resolved).st_mode):
        raise PermissionError("Resolved executable is not a regular file")

    if resolved.stem.lower() != norm_exe:
        raise PermissionError("Resolved executable identity mismatch")

    return resolved


def _build_minimal_host_env(exe_path: Path) -> dict[str, str]:
    if sys.platform == "win32":
        return {
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", r"C:\Windows"),
            "PATH": str(exe_path.parent),
            "PATHEXT": ".EXE",
            "TEMP": os.environ.get("TEMP", tempfile.gettempdir()),
            "TMP": os.environ.get("TMP", tempfile.gettempdir()),
        }
    return {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "LC_ALL": "C.UTF-8",
    }


def _kill_process_tree(proc: subprocess.Popen, job: _Win32JobObject | None) -> None:
    if sys.platform == "win32":
        if job is not None:
            try:
                job.terminate()
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            try:
                proc.kill()
            except OSError:
                pass


def _run_bounded_process(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    max_output_bytes: int,
    on_abort: callable | None = None,
) -> tuple[int, str, str]:
    """Execute cmd with shell=False, streaming output caps, and process-tree kill."""
    popen_kwargs: dict = {
        "shell": False,
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
    }
    if sys.platform != "win32":
        popen_kwargs["start_new_session"] = True

    job: _Win32JobObject | None = None
    proc: subprocess.Popen | None = None
    try:
        if sys.platform == "win32":
            job = _Win32JobObject()

        proc = subprocess.Popen(cmd, **popen_kwargs)
        if sys.platform == "win32" and job is not None:
            try:
                job.assign(proc)
            except OSError:
                proc.kill()
                raise

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        total_bytes = 0
        byte_lock = threading.Lock()
        overflow_event = threading.Event()

        def _reader(pipe, sink: list[bytes]) -> None:
            nonlocal total_bytes
            fd = pipe.fileno()
            while not overflow_event.is_set():
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                with byte_lock:
                    if total_bytes + len(chunk) > max_output_bytes:
                        overflow_event.set()
                        if proc is not None:
                            _kill_process_tree(proc, job)
                        break
                    total_bytes += len(chunk)
                    sink.append(chunk)

        t_out = threading.Thread(target=_reader, args=(proc.stdout, stdout_chunks), daemon=True)
        t_err = threading.Thread(target=_reader, args=(proc.stderr, stderr_chunks), daemon=True)
        t_out.start()
        t_err.start()

        deadline = time.monotonic() + timeout_seconds
        try:
            rc = proc.wait(timeout=timeout_seconds)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc, job)
            if on_abort is not None:
                on_abort()
            t_out.join(timeout=1.0)
            t_err.join(timeout=1.0)
            raise TimeoutError("Process execution timed out")

        remaining = max(0.1, deadline - time.monotonic())
        t_out.join(timeout=remaining)
        t_err.join(timeout=remaining)

        if overflow_event.is_set():
            if on_abort is not None:
                on_abort()
            raise OutputLimitExceededError("Process output exceeded configured byte limit")

        stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")
        return rc, stdout_text, stderr_text
    finally:
        if proc is not None:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except OSError:
                        pass
        if job is not None:
            job.close()


class RestrictedHostProcessRunner:
    """Live host ProcessRunner supporting ONLY DIAGNOSTIC_ALLOWLIST via shell=False."""

    supported_sandbox_profiles: frozenset[SandboxProfile] = frozenset(
        {SandboxProfile.SUBPROCESS_RESTRICTED}
    )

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
        if sandbox != SandboxProfile.SUBPROCESS_RESTRICTED:
            raise ValueError("RestrictedHostProcessRunner supports only SUBPROCESS_RESTRICTED")

        norm_exe = executable.strip().lower().removesuffix(".exe")
        allowed_diag = DIAGNOSTIC_ALLOWLIST.get(norm_exe, ())
        if len(args) != 1 or args[0] not in allowed_diag:
            raise PermissionError("RestrictedHostProcessRunner permits only diagnostic --version commands")

        resolved_exe = resolve_trusted_executable(executable, cwd)
        minimal_env = _build_minimal_host_env(resolved_exe)
        return _run_bounded_process(
            [str(resolved_exe), *args],
            cwd=cwd,
            env=minimal_env,
            timeout_seconds=timeout_seconds,
            max_output_bytes=max_output_bytes,
        )


class DockerAvailabilityChecker:
    """Checks whether the local Docker daemon is reachable via trusted docker binary."""

    def __init__(self, workspace_root: Path) -> None:
        self._workspace_root = workspace_root

    def is_docker_available(self) -> bool:
        try:
            docker_exe = resolve_trusted_executable("docker", self._workspace_root)
            proc = subprocess.run(
                [str(docker_exe), "info"],
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=3.0,
                env=_build_minimal_host_env(docker_exe),
            )
            return proc.returncode == 0
        except Exception:
            return False


class DockerSandboxRunner:
    """Live Docker ProcessRunner enforcing hardened DockerSandboxConfig & container cleanup."""

    supported_sandbox_profiles: frozenset[SandboxProfile] = frozenset(
        {SandboxProfile.DOCKER}
    )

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
        if sandbox != SandboxProfile.DOCKER:
            raise ValueError("DockerSandboxRunner supports only SandboxProfile.DOCKER")

        cfg = docker_config or DockerSandboxConfig()
        docker_exe = resolve_trusted_executable("docker", cwd)
        container_name = f"sentinel_v4_{secrets.token_hex(8)}"
        cmd_obj = StructuredShellCommand(
            executable=executable,
            args=args,
            working_dir=cwd,
            timeout_seconds=min(timeout_seconds, cfg.timeout_seconds),
            max_output_bytes=min(max_output_bytes, cfg.max_output_bytes),
        )
        docker_args = cfg.build_docker_run_args(cwd, cmd_obj)
        # Replace leading "docker" with resolved trusted path and inject --name for cleanup.
        full_cmd = [str(docker_exe), docker_args[1], "--name", container_name, *docker_args[2:]]
        minimal_env = _build_minimal_host_env(docker_exe)

        def _cleanup_container() -> None:
            try:
                subprocess.run(
                    [str(docker_exe), "rm", "-f", container_name],
                    shell=False,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=5.0,
                    env=minimal_env,
                )
            except Exception:
                pass

        try:
            return _run_bounded_process(
                full_cmd,
                cwd=cwd,
                env=minimal_env,
                timeout_seconds=cmd_obj.timeout_seconds,
                max_output_bytes=cmd_obj.max_output_bytes,
                on_abort=_cleanup_container,
            )
        finally:
            _cleanup_container()


class ProfileDispatchProcessRunner:
    """Dispatches strictly by trusted SandboxProfile without host fallback."""

    supported_sandbox_profiles: frozenset[SandboxProfile] = frozenset(
        {SandboxProfile.SUBPROCESS_RESTRICTED, SandboxProfile.DOCKER}
    )

    def __init__(
        self,
        *,
        host_runner: RestrictedHostProcessRunner | None = None,
        docker_runner: DockerSandboxRunner | None = None,
    ) -> None:
        self._host_runner = host_runner or RestrictedHostProcessRunner()
        self._docker_runner = docker_runner or DockerSandboxRunner()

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
        if sandbox == SandboxProfile.SUBPROCESS_RESTRICTED:
            return self._host_runner.run(
                executable,
                args,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                sandbox=sandbox,
                docker_config=docker_config,
            )
        if sandbox == SandboxProfile.DOCKER:
            return self._docker_runner.run(
                executable,
                args,
                cwd=cwd,
                timeout_seconds=timeout_seconds,
                max_output_bytes=max_output_bytes,
                sandbox=sandbox,
                docker_config=docker_config,
            )
        raise ValueError(f"Unsupported sandbox profile: {sandbox}")
