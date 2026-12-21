"""Verify the E2E harness builds a fully isolated, fresh backend configuration."""

from __future__ import annotations

from pathlib import Path

from sentinel_v4.api.dependencies import build_container
from sentinel_v4.config import default_database_path
from sentinel_v4.persistence import SCHEMA_VERSION

from harness import (
    API_TOKEN,
    ADMIN_TOKEN,
    APPROVAL_TOKEN,
    DEFAULT_POLICY_PATH,
    build_isolated_config,
)


def _is_within(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return False
    return True


def test_isolated_config_uses_temp_paths(tmp_path: Path):
    base = tmp_path / "isolated"
    cfg = build_isolated_config(base)

    assert cfg.db_path.is_absolute()
    assert cfg.workspace_root.is_absolute()
    assert cfg.sandbox_root.is_absolute()

    assert _is_within(cfg.db_path, base)
    assert _is_within(cfg.workspace_root, base)
    assert _is_within(cfg.sandbox_root, base)

    assert cfg.db_path != default_database_path()
    assert cfg.token_file is None
    assert "token_file" in cfg.model_fields_set, (
        "token_file must be explicitly set (even to None) to disable file fallback"
    )
    assert cfg.api_host == "127.0.0.1"
    assert cfg.api_port == 8000

    assert cfg.policy_path.is_absolute()
    assert cfg.policy_path == DEFAULT_POLICY_PATH.resolve()
    assert cfg.policy_path.is_file()


def test_isolated_container_initializes_fresh_schema_and_audit(tmp_path: Path):
    base = tmp_path / "isolated"
    cfg = build_isolated_config(base)

    container = build_container(
        cfg,
        api_token=API_TOKEN,
        approval_token=APPROVAL_TOKEN,
        admin_token=ADMIN_TOKEN,
    )
    try:
        assert container.config.db_path == cfg.db_path
        assert container.database.get_schema_version() == SCHEMA_VERSION
        assert cfg.db_path.is_file(), "fresh temp database should be initialized"

        valid, checked, broken = container.audit_logger.verify_chain()
        assert valid is True
        assert broken is None
        assert checked >= 0
    finally:
        container.database.close()
