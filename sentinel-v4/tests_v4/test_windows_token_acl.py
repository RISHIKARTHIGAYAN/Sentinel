"""Phase 4C.3.4 regression tests for Windows token and database DACL hardening."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from sentinel_v4.api import TokenProvisioningError, load_or_provision_tokens
from sentinel_v4.api import auth as auth_module
from sentinel_v4.api import windows_acl
from sentinel_v4.config import SentinelConfig

_WINDOWS_ONLY = pytest.mark.skipif(
    os.name != "nt",
    reason="Windows DACL enforcement is only available on Windows",
)


def _icacls(path: Path) -> str:
    result = subprocess.run(
        ["icacls", str(path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout


def _assert_no_sandbox_or_world_access(path: Path) -> None:
    output = _icacls(path).lower()
    assert "codexsandbox" not in output
    assert "builtin\\users" not in output
    assert "everyone" not in output
    assert "(i)" not in output


@_WINDOWS_ONLY
def test_secure_directory_and_file_have_restricted_protected_dacl(
    tmp_path: Path,
) -> None:
    private = tmp_path / "private"
    private.mkdir()
    windows_acl.secure_directory(private)

    token_file = private / "token.json"
    token_file.write_text("{}", encoding="utf-8")
    windows_acl.secure_file(token_file)

    windows_acl.verify_directory(private)
    windows_acl.verify_file(token_file)
    _assert_no_sandbox_or_world_access(private)
    _assert_no_sandbox_or_world_access(token_file)


@_WINDOWS_ONLY
def test_token_provisioning_secures_windows_acl_and_persists(tmp_path: Path) -> None:
    token_file = tmp_path / "secrets" / "tokens.json"

    first = load_or_provision_tokens(token_file=token_file)
    assert token_file.exists()
    assert first.api_token != first.approval_token
    windows_acl.verify_directory(token_file.parent)
    windows_acl.verify_file(token_file)
    _assert_no_sandbox_or_world_access(token_file.parent)
    _assert_no_sandbox_or_world_access(token_file)

    second = load_or_provision_tokens(token_file=token_file)
    assert second == first


@_WINDOWS_ONLY
def test_permissive_windows_token_file_fails_closed(tmp_path: Path) -> None:
    token_dir = tmp_path / "permissive"
    token_dir.mkdir()
    token_file = token_dir / "tokens.json"
    token_file.write_text(
        '{"api_token":"token-a-1234567890","approval_token":"token-b-0987654321"}',
        encoding="utf-8",
    )

    with pytest.raises(TokenProvisioningError, match="protected Windows DACL"):
        load_or_provision_tokens(token_file=token_file)


@_WINDOWS_ONLY
def test_permissive_parent_is_not_silently_tightened(tmp_path: Path) -> None:
    token_dir = tmp_path / "permissive"
    token_dir.mkdir()
    before = _icacls(token_dir)

    with pytest.raises(TokenProvisioningError, match="protected Windows DACL"):
        load_or_provision_tokens(token_file=token_dir / "tokens.json")

    assert _icacls(token_dir) == before


@_WINDOWS_ONLY
def test_verifier_rejects_unexpected_principal(tmp_path: Path) -> None:
    private = tmp_path / "private"
    private.mkdir()
    windows_acl.secure_directory(private)
    token_file = private / "token.json"
    token_file.write_text("{}", encoding="utf-8")
    windows_acl.secure_file(token_file)

    subprocess.run(
        ["icacls", str(token_file), "/grant", "*S-1-1-0:(R)"],
        check=True,
        capture_output=True,
        text=True,
    )

    with pytest.raises(windows_acl.WindowsAclError):
        windows_acl.verify_file(token_file)


@_WINDOWS_ONLY
def test_secure_database_files_secures_directory_and_existing_sidecars(
    tmp_path: Path,
) -> None:
    data_dir = tmp_path / "data_v4"
    data_dir.mkdir()
    db_path = data_dir / "sentinel_v4.db"
    db_path.write_bytes(b"")
    wal_path = Path(f"{db_path}-wal")
    wal_path.write_bytes(b"")

    windows_acl.secure_database_files(db_path)

    windows_acl.verify_directory(data_dir)
    windows_acl.verify_file(db_path)
    windows_acl.verify_file(wal_path)
    _assert_no_sandbox_or_world_access(data_dir)


@_WINDOWS_ONLY
def test_secure_database_files_secures_all_sqlite_sidecars(tmp_path: Path) -> None:
    data_dir = tmp_path / "data_v4"
    data_dir.mkdir()
    db_path = data_dir / "sentinel_v4.db"
    db_path.write_bytes(b"")
    for suffix in ("-wal", "-shm", "-journal"):
        Path(f"{db_path}{suffix}").write_bytes(b"")

    windows_acl.secure_database_files(db_path)

    windows_acl.verify_directory(data_dir)
    for candidate in (
        db_path,
        Path(f"{db_path}-wal"),
        Path(f"{db_path}-shm"),
        Path(f"{db_path}-journal"),
    ):
        windows_acl.verify_file(candidate)
    _assert_no_sandbox_or_world_access(data_dir)


@_WINDOWS_ONLY
def test_windows_default_token_file_uses_program_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    program_data = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(program_data))

    cfg = SentinelConfig()
    assert cfg.token_file == (
        program_data / "SentinelV4" / "secrets" / "api_tokens.json"
    )
    assert SentinelConfig(token_file=None).token_file is None


@_WINDOWS_ONLY
def test_concurrent_token_provisioning_yields_one_token_pair(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    token_file = tmp_path / "secrets" / "concurrent_tokens.json"

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(
            pool.map(
                lambda _: load_or_provision_tokens(token_file=token_file),
                range(4),
            )
        )

    assert token_file.exists()
    assert all(result == results[0] for result in results)
    assert results[0].api_token != results[0].approval_token
    assert len(results[0].api_token) >= 32
    assert len(results[0].approval_token) >= 32
    windows_acl.verify_file(token_file)
    _assert_no_sandbox_or_world_access(token_file)


@_WINDOWS_ONLY
def test_first_writer_wins_token_publication(tmp_path: Path) -> None:
    from sentinel_v4.api import auth as auth_module

    token_file = tmp_path / "secrets" / "tokens.json"
    first = load_or_provision_tokens(token_file=token_file)
    assert token_file.exists()

    # An existing token file must never be overwritten by a later publisher.
    winner_tmp = token_file.parent / f".{token_file.name}.abcdef01.tmp"
    winner_tmp.write_text(
        json.dumps({"api_token": "api-winner-token-value", "approval_token": "appr-winner-token"}),
        encoding="utf-8",
    )
    assert auth_module._publish_new_token_file(winner_tmp, token_file) is False
    winner_tmp.unlink(missing_ok=True)

    # A fresh destination publishes atomically via hard link without clobbering.
    fresh_path = tmp_path / "secrets2" / "tokens.json"
    fresh_path.parent.mkdir(parents=True, exist_ok=True)
    src_tmp = fresh_path.parent / f".{fresh_path.name}.abcdef03.tmp"
    src_tmp.write_text(
        json.dumps({"api_token": "api-fresh-token-value", "approval_token": "appr-fresh-token"}),
        encoding="utf-8",
    )
    assert auth_module._publish_new_token_file(src_tmp, fresh_path) is True
    assert not src_tmp.exists()
    assert fresh_path.exists()


@_WINDOWS_ONLY
def test_failed_acl_application_fails_closed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    private = tmp_path / "private"
    private.mkdir()
    token_file = private / "token.json"
    token_file.write_text("{}", encoding="utf-8")

    def _failing_apply(path, sddl):
        raise OSError("simulated security descriptor failure")

    monkeypatch.setattr(windows_acl, "_apply_dacl", _failing_apply)

    with pytest.raises(windows_acl.WindowsAclError, match="Unable to apply a protected Windows DACL"):
        windows_acl.secure_file(token_file)


@_WINDOWS_ONLY
def test_installation_root_hardening_removes_inherited_user_write(
    tmp_path: Path,
) -> None:
    root = tmp_path / "SentinelV4"
    root.mkdir()

    windows_acl.secure_installation_root(root)

    windows_acl.verify_directory(root)
    _assert_no_sandbox_or_world_access(root)
    assert "(i)" not in _icacls(root).lower()


@_WINDOWS_ONLY
def test_installation_root_hardening_preserves_protected_child_dacl(
    tmp_path: Path,
) -> None:
    root = tmp_path / "SentinelV4"
    secrets = root / "secrets"
    secrets.mkdir(parents=True)
    windows_acl.secure_directory(secrets)
    child_before = _icacls(secrets)

    windows_acl.secure_installation_root(root)

    assert _icacls(secrets) == child_before
    windows_acl.verify_directory(secrets)
    windows_acl.verify_directory(root)


@_WINDOWS_ONLY
def test_installation_root_hardening_is_idempotent(tmp_path: Path) -> None:
    root = tmp_path / "SentinelV4"
    root.mkdir()

    windows_acl.secure_installation_root(root)
    first = _icacls(root)
    windows_acl.secure_installation_root(root)

    assert _icacls(root) == first
    windows_acl.verify_directory(root)


@_WINDOWS_ONLY
def test_installation_root_hardening_rejects_unexpected_directory(
    tmp_path: Path,
) -> None:
    unexpected = tmp_path / "NotSentinelV4"
    unexpected.mkdir()

    with pytest.raises(windows_acl.WindowsAclError, match="unexpected installation root"):
        windows_acl.secure_installation_root(unexpected)


@_WINDOWS_ONLY
def test_database_hardening_leaves_custom_parent_dacl_unchanged(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "shared"
    parent.mkdir()
    database_file = parent / "sentinel.db"
    database_file.write_bytes(b"")
    before = _icacls(parent)

    windows_acl.secure_database_files(database_file, secure_parent=False)

    assert _icacls(parent) == before
    windows_acl.verify_file(database_file)
    _assert_no_sandbox_or_world_access(database_file)


@_WINDOWS_ONLY
def test_container_startup_hardens_root_and_provisions_program_data(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sentinel_v4.api import dependencies
    from sentinel_v4.api.dependencies import build_container
    from sentinel_v4.persistence import SCHEMA_VERSION

    program_data = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(program_data))
    monkeypatch.delenv("SENTINEL_V4_TOKEN_FILE", raising=False)
    monkeypatch.delenv("SENTINEL_V4_API_TOKEN", raising=False)
    monkeypatch.delenv("SENTINEL_V4_APPROVAL_TOKEN", raising=False)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        dependencies, "LEGACY_DB_PATH", tmp_path / "missing_legacy.db"
    )
    policy_path = (
        Path(__file__).resolve().parents[1] / "policies" / "default_policy.yaml"
    )

    container = build_container(SentinelConfig(policy_path=policy_path))
    try:
        root = program_data / "SentinelV4"
        token_file = root / "secrets" / "api_tokens.json"
        database_file = root / "data_v4" / "sentinel_v4.db"

        assert container.api_token
        assert container.approval_token
        assert container.api_token != container.approval_token
        assert token_file.exists()
        assert database_file.exists()
        assert container.database.get_schema_version() == SCHEMA_VERSION
        windows_acl.verify_directory(root)
        windows_acl.verify_directory(token_file.parent)
        windows_acl.verify_file(token_file)
        _assert_no_sandbox_or_world_access(root)
    finally:
        container.database.close()


def test_verify_opened_handle_rejects_expected_path_mismatch(tmp_path: Path) -> None:
    if os.name != "nt":
        pytest.skip("Handle-based Windows path verification requires Windows")

    token_file = tmp_path / "tokens.json"
    token_file.write_text('{"api_token":"api-value","approval_token":"appr-value"}', encoding="utf-8")
    windows_acl.secure_file(token_file)

    fd = os.open(str(token_file), os.O_RDONLY)
    try:
        with pytest.raises(windows_acl.WindowsAclError):
            windows_acl.verify_opened_handle(fd, tmp_path / "different_name.json")
    finally:
        os.close(fd)
