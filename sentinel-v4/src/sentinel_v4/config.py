"""Typed local-first configuration and policy loader for Sentinel V4."""

from __future__ import annotations

import os
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sentinel_v4.models import PolicyDocument, SandboxProfile
from sentinel_v4.validators.filesystem import _is_contained

TOKEN_FILE_ENV_VAR = "SENTINEL_V4_TOKEN_FILE"


def _reject_ambiguous_protected_path(path: Path, label: str) -> None:
    """Reject Windows device paths and components Win32 silently normalizes."""
    if os.name != "nt":
        return
    text = os.fspath(path)
    if text.startswith("\\\\?\\") or text.startswith("\\\\.\\"):
        raise ValueError(f"{label} must not use a Windows device path")
    stripped = (
        text[2:]
        if len(text) >= 3 and text[1] == ":" and text[2] in "\\/"
        else text
    )
    for segment in stripped.replace("\\", "/").split("/"):
        if segment in ("", ".", ".."):
            continue
        if segment.endswith(".") or segment.endswith(" "):
            raise ValueError(
                f"{label} path components must not end in dots or spaces"
            )


def program_data_root() -> Path | None:
    """Return the protected SentinelV4 installation root on Windows."""
    if os.name != "nt":
        return None
    raw = os.environ.get("PROGRAMDATA", "").strip()
    program_data = Path(raw) if raw else Path(r"C:\ProgramData")
    if not program_data.is_absolute():
        program_data = Path(r"C:\ProgramData")
    return program_data / "SentinelV4"


def _default_token_file() -> Path | None:
    """Use a clean ProgramData location for default Windows token provisioning."""
    root = program_data_root()
    if root is None:
        return None
    return root / "secrets" / "api_tokens.json"


def default_database_path() -> Path:
    """Return the protected default database path for the current platform."""
    root = program_data_root()
    if root is not None:
        return root / "data_v4" / "sentinel_v4.db"
    return Path("/var/lib/sentinel_v4/data_v4/sentinel_v4.db")


LEGACY_DB_PATH = Path("data_v4") / "sentinel_v4.db"


def resolve_token_file_path(config: SentinelConfig) -> Path | None:
    """Resolve the effective token file using the documented precedence.

    Precedence is: explicit application configuration (including an explicit
    ``token_file=None`` opt-out), then ``SENTINEL_V4_TOKEN_FILE``, then the secure
    platform default. The repository ``secrets`` directory is never a fallback.
    """
    if "token_file" in config.model_fields_set:
        resolved = config.token_file
    else:
        env_value = os.environ.get(TOKEN_FILE_ENV_VAR, "").strip()
        resolved = Path(env_value) if env_value else config.token_file
    if resolved is not None:
        _reject_ambiguous_protected_path(resolved, "Token file")
        token_abs = Path(os.path.abspath(os.fspath(resolved)))
        if _is_contained(token_abs, config.sandbox_root):
            raise ValueError("Token file must remain outside sandbox_root")
    return resolved


class SentinelConfig(BaseModel):
    """Runtime configuration with secure, local-first defaults."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    workspace_root: Path = Field(
        default_factory=lambda: Path(os.path.abspath(Path.cwd() / "sandbox")),
    )
    sandbox_root: Path = Field(
        default_factory=lambda: Path(os.path.abspath(Path.cwd() / "sandbox")),
    )
    db_path: Path = Field(
        default_factory=default_database_path,
    )
    policy_path: Path = Field(
        default=Path("policies/default_policy.yaml"),
    )
    sandbox_mode: SandboxProfile = SandboxProfile.SUBPROCESS_RESTRICTED
    require_docker_for_high_risk: bool = True
    allow_host_fallback_for_high_risk: bool = False
    execution_timeout_seconds: float = Field(default=10.0, gt=0.0, le=300.0)
    max_output_bytes: int = Field(default=65536, gt=0, le=1_048_576)
    approval_ttl_seconds: int = Field(default=300, gt=0, le=3600)
    api_host: str = Field(default="127.0.0.1", min_length=1)
    api_port: int = Field(default=8000, ge=1024, le=65535)
    require_approval_auth: bool = True
    token_file: Path | None = Field(default_factory=_default_token_file)
    browser_session_ttl_seconds: int = Field(default=1800, gt=0, le=86400)
    elevated_session_ttl_seconds: int = Field(default=900, gt=0, le=86400)
    secure_cookies: bool = False

    def ensure_finite_ttl(self):
        """Validate TTL configuration at startup - fail closed for invalid values."""
        if self.browser_session_ttl_seconds <= 0:
            raise ValueError("browser_session_ttl_seconds must be positive and finite")
        if self.browser_session_ttl_seconds > 86400:
            raise ValueError("browser_session_ttl_seconds must not exceed 86400 seconds (24h)")
        if self.elevated_session_ttl_seconds <= 0:
            raise ValueError("elevated_session_ttl_seconds must be positive and finite")
        if self.elevated_session_ttl_seconds > 86400:
            raise ValueError("elevated_session_ttl_seconds must not exceed 86400 seconds (24h)")

    @field_validator("workspace_root", "sandbox_root")
    @classmethod
    def _validate_workspace_root(cls, value: Path) -> Path:
        # Use lexical os.path.abspath() so symlinks/junctions are preserved for
        # ensure_safe_sandbox_root() to inspect and reject before canonicalizing.
        normalized = Path(os.path.abspath(os.fspath(value)))
        if not normalized.is_absolute():
            raise ValueError("Path must normalize to an absolute path")
        return normalized

    @model_validator(mode="after")
    def _enforce_secure_defaults(self) -> SentinelConfig:
        if self.allow_host_fallback_for_high_risk:
            raise ValueError(
                "High-risk execution must never fall back to unrestricted host execution"
            )
        if not self.require_approval_auth:
            raise ValueError(
                "Local approval API authentication cannot be disabled"
            )
        _reject_ambiguous_protected_path(self.db_path, "Database path")
        db_abs = Path(os.path.abspath(os.fspath(self.db_path)))
        if _is_contained(db_abs, self.sandbox_root):
            raise ValueError("Database path must remain outside sandbox_root")
        if self.token_file is not None:
            _reject_ambiguous_protected_path(self.token_file, "Token file")
            token_abs = Path(os.path.abspath(os.fspath(self.token_file)))
            if _is_contained(token_abs, self.sandbox_root):
                raise ValueError("Token file must remain outside sandbox_root")
        return self


def load_policy_file(path: Path) -> PolicyDocument:
    """Load and validate a YAML policy file against PolicyDocument."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy file must parse to a YAML mapping")
    return PolicyDocument.model_validate(raw)


def load_default_policy(config: SentinelConfig | None = None) -> PolicyDocument:
    """Load and validate the configured default policy file."""
    cfg = config or SentinelConfig()
    return load_policy_file(cfg.policy_path)
