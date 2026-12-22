"""Dependency container and FastAPI Depends() providers for Sentinel V4."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from fastapi import Request

from sentinel_v4.adapters import ModelAdapter, OllamaAdapter

from sentinel_v4.api.auth import (
    load_or_provision_tokens,
    resolve_admin_token,
    validate_admin_token,
)
from sentinel_v4.api.auth_abuse import SQLiteAuditThrottle, SQLiteLoginRateLimiter
from sentinel_v4.api.windows_acl import secure_database_files, secure_installation_root
from sentinel_v4.api.workspace import ensure_safe_sandbox_root
from sentinel_v4.approvals import SQLiteApprovalManager
from sentinel_v4.config import (
    LEGACY_DB_PATH,
    SentinelConfig,
    default_database_path,
    load_default_policy,
    program_data_root,
    resolve_token_file_path,
)
from sentinel_v4.contracts import ApprovalManager, AuditLogger
from sentinel_v4.execution import (
    DockerAvailabilityChecker,
    DockerSandboxRunner,
    ProfileDispatchProcessRunner,
    RestrictedFileReadExecutor,
    RestrictedFileWriteExecutor,
    RestrictedHostProcessRunner,
    RestrictedShellExecutor,
)
from sentinel_v4.interception import SentinelGateway
from sentinel_v4.persistence import (
    SQLiteAuditLogger,
    SQLiteDatabase,
    migrate_database_file,
)
from sentinel_v4.policy import DeterministicPolicyEngine
from sentinel_v4.registry import create_default_registry
from sentinel_v4.risk import DeterministicRiskEngine


def _resolve_database_path(db_path: Path) -> Path:
    """Normalize a configured database path to an absolute, lexically safe form."""
    return Path(os.path.abspath(os.fspath(db_path)))


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(os.path.abspath(os.fspath(left))) == os.path.normcase(
        os.path.abspath(os.fspath(right))
    )


def _path_is_within(path: Path, root: Path) -> bool:
    try:
        Path(
            os.path.normcase(os.path.abspath(os.fspath(path)))
        ).relative_to(Path(os.path.normcase(os.path.abspath(os.fspath(root)))))
    except ValueError:
        return False
    return True


def _migrate_legacy_database(database_path: Path) -> None:
    """Copy legacy in-repository data to the protected default location.

    Runs only when the configured database file does not yet exist and a legacy
    ``data_v4/sentinel_v4.db`` file is present. The migration is non-destructive:
    the legacy database and its SQLite sidecar files are always preserved. Any
    cleanup of legacy data is a separate, explicit operator action.
    """
    if database_path.exists():
        return
    if not _same_path(database_path, default_database_path()):
        # Only the protected default installation migrates from the legacy
        # in-repository database location; explicitly configured paths are used
        # as-is so tests and operators retain full control.
        return
    legacy_path = Path(os.path.abspath(os.fspath(LEGACY_DB_PATH)))
    if not legacy_path.exists():
        return
    if _same_path(legacy_path, database_path):
        return
    migrate_database_file(legacy_path, database_path)


@dataclass(frozen=True)
class AppContainer:
    """Server-side dependency container. Never exposes raw executors directly."""

    config: SentinelConfig
    database: SQLiteDatabase
    audit_logger: AuditLogger
    approval_manager: ApprovalManager
    gateway: SentinelGateway
    api_token: str
    approval_token: str
    admin_token: str | None
    login_rate_limiter: SQLiteLoginRateLimiter
    audit_throttle: SQLiteAuditThrottle


def build_container(
    config: SentinelConfig | None = None,
    *,
    api_token: str | None = None,
    approval_token: str | None = None,
    admin_token: str | None = None,
) -> AppContainer:
    """Initialize persistence, security engines, and SentinelGateway fail-closed."""
    cfg = config or SentinelConfig()
    cfg.ensure_finite_ttl()
    safe_sandbox = ensure_safe_sandbox_root(cfg.sandbox_root)
    database_path = _resolve_database_path(cfg.db_path)
    token_path = resolve_token_file_path(cfg)

    installation_root = program_data_root()
    protect_database_parent = _same_path(database_path, default_database_path())
    if installation_root is not None and (
        _path_is_within(database_path, installation_root)
        or (token_path is not None and _path_is_within(token_path, installation_root))
    ):
        secure_installation_root(installation_root)
        protect_database_parent = protect_database_parent or _path_is_within(
            database_path, installation_root
        )

    tokens = load_or_provision_tokens(
        explicit_api_token=api_token,
        explicit_approval_token=approval_token,
        token_file=token_path,
    )
    resolved_admin_token = validate_admin_token(
        resolve_admin_token(admin_token),
        api_token=tokens.api_token,
        approval_token=tokens.approval_token,
    )
    policy = load_default_policy(cfg)
    registry = create_default_registry()

    secure_database_files(database_path, secure_parent=protect_database_parent)
    _migrate_legacy_database(database_path)
    database = SQLiteDatabase(database_path)
    database.initialize()
    secure_database_files(database_path, secure_parent=protect_database_parent)
    audit_logger = SQLiteAuditLogger(database)
    approval_manager = SQLiteApprovalManager(
        database,
        ttl_seconds=cfg.approval_ttl_seconds,
        audit_logger=audit_logger,
    )

    risk_engine = DeterministicRiskEngine(policy=policy)
    policy_engine = DeterministicPolicyEngine(policy=policy, registry=registry)

    executors = {
        "fs_read": RestrictedFileReadExecutor(
            max_file_bytes=cfg.max_output_bytes,
            sensitive_patterns=policy.sensitive_path_patterns,
        ),
        "fs_write": RestrictedFileWriteExecutor(
            max_write_bytes=cfg.max_output_bytes,
            sensitive_patterns=policy.sensitive_path_patterns,
        ),
        "shell_exec": RestrictedShellExecutor(
            process_runner=ProfileDispatchProcessRunner(
                host_runner=RestrictedHostProcessRunner(),
                docker_runner=DockerSandboxRunner(),
            ),
            sandbox_checker=DockerAvailabilityChecker(safe_sandbox),
            allowed_executables=policy.allowed_executables,
            blocked_executables=policy.blocked_executables,
            max_timeout_seconds=cfg.execution_timeout_seconds,
            max_output_bytes=cfg.max_output_bytes,
        ),
    }

    gateway = SentinelGateway(
        registry=registry,
        risk_engine=risk_engine,
        policy_engine=policy_engine,
        executors=executors,
        audit_logger=audit_logger,
        approval_manager=approval_manager,
    )

    return AppContainer(
        config=cfg,
        database=database,
        audit_logger=audit_logger,
        approval_manager=approval_manager,
        gateway=gateway,
        api_token=tokens.api_token,
        approval_token=tokens.approval_token,
        admin_token=resolved_admin_token,
        login_rate_limiter=SQLiteLoginRateLimiter(database),
        audit_throttle=SQLiteAuditThrottle(database),
    )


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def get_database(request: Request) -> SQLiteDatabase:
    return get_container(request).database


def get_audit_logger(request: Request) -> AuditLogger:
    return get_container(request).audit_logger


def get_approval_manager(request: Request) -> ApprovalManager:
    return get_container(request).approval_manager


def get_gateway(request: Request) -> SentinelGateway:
    return get_container(request).gateway


def get_model_adapter(request: Request) -> ModelAdapter:
    """Return the configured ModelAdapter, defaulting to OllamaAdapter."""
    adapter = getattr(request.app.state, "model_adapter", None)
    if adapter is not None:
        return adapter
    return OllamaAdapter()
