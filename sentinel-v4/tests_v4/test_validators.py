"""Tests for Sentinel V4 filesystem and shell validators."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sentinel_v4.models import PolicyReasonCode
from sentinel_v4.validators import (
    validate_filesystem_path,
    validate_shell_command,
)

ALLOWED_EXES = ("git", "python", "pytest")
BLOCKED_EXES = ("sh", "bash", "cmd", "cmd.exe", "powershell", "powershell.exe", "rm", "del")


def test_valid_workspace_paths_allowed(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "src").mkdir()
    (ws / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")

    res_rel = validate_filesystem_path("src/app.py", ws)
    assert res_rel.valid
    assert res_rel.in_workspace
    assert not res_rel.matches_sensitive_path

    res_abs = validate_filesystem_path(str(ws / "src" / "app.py"), ws)
    assert res_abs.valid


def test_traversal_and_outside_paths_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")

    for bad_path in (
        "../secret.txt",
        "subdir/../../secret.txt",
        "%2e%2e/secret.txt",
        str(outside),
        "notes.txt\x00.py",
    ):
        res = validate_filesystem_path(bad_path, ws)
        assert not res.valid, f"Expected failure for {bad_path!r}"


def test_string_prefix_bypass_blocked(tmp_path: Path):
    ws = tmp_path / "ws"
    ws.mkdir()
    sibling = tmp_path / "ws_evil"
    sibling.mkdir()
    (sibling / "pwn.txt").write_text("pwn", encoding="utf-8")

    # String-prefix checks like str(target).startswith(str(ws)) fail on ws vs ws_evil;
    # commonpath must block this.
    res = validate_filesystem_path(str(sibling / "pwn.txt"), ws)
    assert not res.valid
    assert res.reason_code == PolicyReasonCode.OUT_OF_WORKSPACE


def test_windows_unc_device_drive_relative_and_ads_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    windows_hazards = [
        r"\\server\share\secret.txt",
        "//server/share/secret.txt",
        r"\\.\NUL",
        r"\\?\C:\Windows\System32\drivers\etc\hosts",
        "C:relative_secret.txt",
        "notes.txt:hidden_stream",
    ]
    for hazard in windows_hazards:
        res = validate_filesystem_path(hazard, ws)
        assert not res.valid, f"Expected Windows hazard to be blocked: {hazard!r}"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows case-insensitivity test")
def test_windows_case_insensitive_workspace_containment(tmp_path: Path):
    ws = tmp_path / "WorkspaceDir"
    ws.mkdir()
    target = ws / "file.txt"
    target.write_text("ok", encoding="utf-8")

    # Swap case of workspace path to verify case-insensitive Windows handling
    alt_case = str(target).swapcase()
    res = validate_filesystem_path(alt_case, ws)
    assert res.valid
    assert res.in_workspace


def test_sensitive_files_and_directories_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    for sensitive in (
        ".env",
        ".env.production",
        "certs/server.key",
        "certs/ca.pem",
        ".ssh/id_rsa",
        ".aws/credentials",
        ".git/config",
        ".git/hooks/pre-commit",
    ):
        res = validate_filesystem_path(sensitive, ws)
        assert not res.valid, f"Expected sensitive path blocked: {sensitive!r}"
        assert res.reason_code == PolicyReasonCode.SENSITIVE_PATH


def test_symlink_or_junction_escape_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_text("top-secret", encoding="utf-8")

    escape_link = ws / "escape_link"
    created = False
    try:
        os.symlink(outside_dir, escape_link, target_is_directory=True)
        created = True
    except (OSError, NotImplementedError):
        if sys.platform == "win32":
            # Windows directory junctions do not require elevated symlink privileges.
            proc = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(escape_link), str(outside_dir)],
                capture_output=True,
                text=True,
            )
            created = proc.returncode == 0

    if not created:
        pytest.skip("Unable to create symlink or junction in this environment")

    res = validate_filesystem_path("escape_link/secret.txt", ws)
    assert not res.valid
    assert res.reason_code in (
        PolicyReasonCode.OUT_OF_WORKSPACE,
        PolicyReasonCode.SYMLINK_ESCAPE,
    )


def test_shell_validator_allows_safe_structured_commands():
    assert validate_shell_command("git", ["status"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("git", ["status", "--short"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("git", ["diff", "--stat"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("git", ["log", "--oneline", "-n", "5"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("python", ["--version"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("python", ["-V"], ALLOWED_EXES, BLOCKED_EXES).valid
    assert validate_shell_command("pytest", ["--version"], ALLOWED_EXES, BLOCKED_EXES).valid


def test_shell_validator_blocks_interpreters_chaining_and_dangerous_args():
    bad_calls = [
        ("bash", ["-c", "ls"]),
        ("powershell.exe", ["-EncodedCommand", "AAAA"]),
        ("cmd", ["/c", "dir"]),
        ("rm", ["-rf", "/"]),
        ("git", ["status; rm -rf /"]),
        ("git", ["status", "&&", "whoami"]),
        ("git", ["-c", "core.sshCommand=calc", "status"]),
        ("git", ["-C", r"C:\other_repo", "status"]),
        ("git", ["log", "--git-dir=C:\\other_repo\\.git"]),
        ("git", ["diff", "--ext-diff"]),
        ("git", ["diff", "--textconv"]),
        ("git", ["branch", "-D", "main"]),
        ("git", ["branch", "-M", "hijacked"]),
        ("git", ["push", "origin", "main"]),
        ("python", ["-c", "import os; os.system('calc')"]),
        ("python", ["-ic", "import os; os.system('calc')"]),
        ("python", ["-uc", "import os; os.system('calc')"]),
        ("python", ["evil.py"]),
        ("python", ["-"]),
        ("python", []),
        ("python", ["-m", "pip", "install", "evil"]),
        ("python", ["-m", "pytest", "-q"]),
        ("pytest", ["-q"]),
        ("pytest", ["-p", "evil_plugin"]),
        ("pytest", ["--rootdir=/outside"]),
        ("pytest", ["--confcutdir=/outside"]),
        ("./python", ["--version"]),
        ("git", ["status\nrm -rf /"]),
        ("git", ["status\x00"]),
    ]
    for exe, args in bad_calls:
        res = validate_shell_command(exe, args, ALLOWED_EXES, BLOCKED_EXES)
        assert not res.valid, f"Expected shell call blocked: {exe} {args}"


def test_windows_trailing_dot_and_space_paths_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()

    for ambiguous in (
        "certs/server.key.",
        "certs/server.key ",
        ".git/config ",
        ".env.",
    ):
        res = validate_filesystem_path(ambiguous, ws)
        assert not res.valid, f"Expected ambiguous trailing dot/space path blocked: {ambiguous!r}"
