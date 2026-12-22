"""Phase 4C.3.5 token-file precedence and configuration contract tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from sentinel_v4.api import (
    API_TOKEN_ENV_VAR,
    APPROVAL_TOKEN_ENV_VAR,
    TOKEN_FILE_ENV_VAR,
    TokenProvisioningError,
    load_or_provision_tokens,
)
from sentinel_v4.config import (
    SentinelConfig,
    default_database_path,
    program_data_root,
    resolve_token_file_path,
)


@pytest.fixture(autouse=True)
def _clear_credential_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(API_TOKEN_ENV_VAR, raising=False)
    monkeypatch.delenv(APPROVAL_TOKEN_ENV_VAR, raising=False)
    monkeypatch.delenv(TOKEN_FILE_ENV_VAR, raising=False)


def test_explicit_configuration_wins_over_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    explicit = tmp_path / "explicit" / "tokens.json"
    env_path = tmp_path / "env" / "tokens.json"
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(env_path))

    cfg = SentinelConfig(token_file=explicit)
    assert resolve_token_file_path(cfg) == explicit


def test_environment_token_file_wins_over_platform_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_path = tmp_path / "env" / "tokens.json"
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(env_path))

    cfg = SentinelConfig()
    assert resolve_token_file_path(cfg) == env_path


def test_environment_token_file_inside_sandbox_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(sandbox / "tokens.json"))
    cfg = SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
    )

    with pytest.raises(ValueError, match="outside sandbox_root"):
        resolve_token_file_path(cfg)


def test_ambiguous_windows_token_path_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows path normalization ambiguity")
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    ambiguous = str(sandbox) + " \\tokens.json"
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, ambiguous)
    cfg = SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=tmp_path / "sentinel.db",
    )

    with pytest.raises(ValueError, match="dots or spaces"):
        resolve_token_file_path(cfg)

    with pytest.raises(ValueError, match="device path"):
        SentinelConfig(
            workspace_root=sandbox,
            sandbox_root=sandbox,
            db_path=tmp_path / "sentinel.db",
            token_file=Path(r"\\?\C:\tokens.json"),
        )


def test_platform_default_is_used_without_explicit_or_environment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows ProgramData default token path")
    program_data = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(program_data))
    monkeypatch.delenv(TOKEN_FILE_ENV_VAR, raising=False)

    cfg = SentinelConfig()
    assert resolve_token_file_path(cfg) == (
        program_data / "SentinelV4" / "secrets" / "api_tokens.json"
    )


def test_explicit_none_disables_environment_and_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(tmp_path / "env" / "tokens.json"))
    cfg = SentinelConfig(token_file=None)

    assert resolve_token_file_path(cfg) is None
    with pytest.raises(TokenProvisioningError, match="No credentials configured"):
        load_or_provision_tokens(token_file=None)


def test_environment_token_file_is_provisioned_and_reused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    env_path = tmp_path / "env" / "tokens.json"
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(env_path))

    first = load_or_provision_tokens()
    assert env_path.exists()
    assert first.api_token != first.approval_token

    second = load_or_provision_tokens()
    assert second == first


def test_repository_secrets_is_never_a_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows ProgramData default token path")
    repo_like = tmp_path / "repo"
    legacy_secrets = repo_like / "secrets"
    legacy_secrets.mkdir(parents=True)
    (legacy_secrets / "api_tokens.json").write_text(
        '{"api_token":"legacy-api-value","approval_token":"legacy-appr-value"}',
        encoding="utf-8",
    )
    monkeypatch.chdir(repo_like)
    program_data = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(program_data))

    resolved = resolve_token_file_path(SentinelConfig())
    assert resolved == (
        program_data / "SentinelV4" / "secrets" / "api_tokens.json"
    )
    assert legacy_secrets / "api_tokens.json" not in (resolved,)


def test_invalid_token_path_fails_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    blocking_file = tmp_path / "blocking"
    blocking_file.write_text("not-a-directory", encoding="utf-8")
    token_path = blocking_file / "tokens.json"
    monkeypatch.setenv(TOKEN_FILE_ENV_VAR, str(token_path))

    with pytest.raises(TokenProvisioningError):
        load_or_provision_tokens()


def test_missing_token_file_is_provisioned_securely(tmp_path: Path) -> None:
    token_path = tmp_path / "secrets" / "tokens.json"
    tokens = load_or_provision_tokens(token_file=token_path)

    assert token_path.exists()
    assert tokens.api_token
    assert tokens.approval_token
    assert tokens.api_token != tokens.approval_token


def test_existing_token_file_is_not_overwritten(tmp_path: Path) -> None:
    token_path = tmp_path / "secrets" / "tokens.json"
    first = load_or_provision_tokens(token_file=token_path)
    original = token_path.read_bytes()

    second = load_or_provision_tokens(token_file=token_path)

    assert second == first
    assert token_path.read_bytes() == original


def test_explicit_credentials_must_be_distinct_and_non_empty(tmp_path: Path) -> None:
    with pytest.raises(TokenProvisioningError, match="distinct"):
        load_or_provision_tokens(
            explicit_api_token="same-token-value",
            explicit_approval_token="same-token-value",
        )
    with pytest.raises(TokenProvisioningError, match="non-empty"):
        load_or_provision_tokens(
            explicit_api_token="   ",
            explicit_approval_token="approver-token",
        )
    with pytest.raises(TokenProvisioningError, match="Both explicit"):
        load_or_provision_tokens(explicit_api_token="only-one")


def test_posix_token_directory_must_not_be_group_writable(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX directory mode checks are not enforced on Windows")
    parent = tmp_path / "secrets"
    parent.mkdir()
    token_path = parent / "tokens.json"
    load_or_provision_tokens(token_file=token_path)

    os.chmod(parent, 0o770)
    with pytest.raises(TokenProvisioningError, match="group/other-writable"):
        load_or_provision_tokens(token_file=token_path)


def test_environment_credentials_win_over_token_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token_path = tmp_path / "secrets" / "tokens.json"
    monkeypatch.setenv(API_TOKEN_ENV_VAR, "env-api-token-value")
    monkeypatch.setenv(APPROVAL_TOKEN_ENV_VAR, "env-approval-token-value")

    tokens = load_or_provision_tokens(token_file=token_path)

    assert tokens.api_token == "env-api-token-value"
    assert tokens.approval_token == "env-approval-token-value"
    assert not token_path.exists()


def test_relative_program_data_falls_back_to_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows ProgramData default paths")
    monkeypatch.setenv("PROGRAMDATA", "relative-program-data")

    assert program_data_root() == Path(r"C:\ProgramData") / "SentinelV4"


def test_default_paths_are_program_data_on_windows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if os.name != "nt":
        pytest.skip("Windows ProgramData default paths")
    program_data = tmp_path / "ProgramData"
    monkeypatch.setenv("PROGRAMDATA", str(program_data))

    assert program_data_root() == program_data / "SentinelV4"
    assert default_database_path() == (
        program_data / "SentinelV4" / "data_v4" / "sentinel_v4.db"
    )
