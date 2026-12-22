"""Phase 4A tests for FastAPI backend foundation."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from sentinel_v4.api import (
    AppContainer,
    create_app,
    get_audit_logger,
    get_database,
)
from sentinel_v4.config import SentinelConfig
from sentinel_v4.models import AuditEvent, DecisionType, ExecutionStatus, PolicyReasonCode
from sentinel_v4.persistence import SCHEMA_VERSION, DatabaseCorruptionError


def test_app_creation_health_and_readiness(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=tmp_path / "sentinel.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    assert cfg.api_host == "127.0.0.1"

    app = create_app(cfg)
    with TestClient(app) as client:
        r_health = client.get("/health")
        assert r_health.status_code == 200
        assert r_health.json()["status"] == "ok"

        r_ready = client.get("/health/ready")
        assert r_ready.status_code == 200
        body = r_ready.json()
        assert body["status"] == "ready"
        assert body["database_ready"] is True
        assert body["audit_chain_valid"] is True
        assert body["schema_version"] == SCHEMA_VERSION


def test_database_initialization_failure_fails_closed(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    corrupt_db = tmp_path / "corrupt.db"
    corrupt_db.write_bytes(b"corrupted-not-sqlite")

    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=corrupt_db,
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    app = create_app(cfg)
    with pytest.raises(DatabaseCorruptionError):
        with TestClient(app):
            pass


def test_readiness_returns_503_on_audit_chain_tampering(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=tmp_path / "tamper.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    app = create_app(cfg)

    with TestClient(app) as client:
        container: AppContainer = app.state.container
        container.audit_logger.log_event(
            AuditEvent(
                session_id="s1",
                request_id="r1",
                event_type="policy_decision",
                tool_name="fs_read",
                decision=DecisionType.ALLOW,
                reason_code=PolicyReasonCode.ALLOWED_BY_POLICY,
                execution_status=ExecutionStatus.SUCCESS,
            )
        )
        # Tamper directly with SQLite row
        with container.database.transaction() as conn:
            conn.execute("UPDATE audit_events SET tool_name = 'shell_exec' WHERE seq = 1")

        r_ready = client.get("/health/ready")
        assert r_ready.status_code == 503
        body = r_ready.json()
        assert body["status"] == "not_ready"
        assert body["audit_chain_valid"] is False


def test_dependency_injection_and_sanitized_exception_handling(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=tmp_path / "di.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    app = create_app(cfg)

    class _BrokenAudit:
        def log_event(self, event):
            raise RuntimeError("secret C:\\internal\\path")

        def verify_chain(self):
            raise RuntimeError("secret C:\\internal\\path")

    class _BrokenDB:
        def get_schema_version(self):
            raise RuntimeError("raw SQL SELECT * FROM secret")

    # 1. Audit chain check failure returns sanitized 503
    app.dependency_overrides[get_audit_logger] = lambda: _BrokenAudit()
    with TestClient(app) as client:
        r = client.get("/health/ready")
        assert r.status_code == 503
        assert "internal" not in r.text

    # 2. DB readiness failure returns sanitized 503
    app.dependency_overrides.clear()
    app.dependency_overrides[get_database] = lambda: _BrokenDB()
    with TestClient(app) as client:
        r = client.get("/health/ready")
        assert r.status_code == 503
        assert "SELECT" not in r.text

    # 3. Unknown route returns sanitized 404 via centralized HTTPException handler
    app.dependency_overrides.clear()
    with TestClient(app) as client:
        r404 = client.get("/nonexistent")
        assert r404.status_code == 404
        assert r404.json()["code"] == "HTTP_404"


def test_cors_rejects_wildcard_and_allows_only_configured_local_origins(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=tmp_path / "cors.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )

    with pytest.raises(ValueError, match="Wildcard CORS"):
        create_app(cfg, allowed_origins=["*"])

    app = create_app(cfg)
    with TestClient(app) as client:
        r_ok = client.get("/health", headers={"Origin": "http://127.0.0.1:5173"})
        assert r_ok.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"

        r_bad = client.get("/health", headers={"Origin": "https://evil.example.com"})
        assert "access-control-allow-origin" not in r_bad.headers


def test_container_exposes_no_raw_executors_and_no_bypass_routes(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    cfg = SentinelConfig(
        workspace_root=ws,
        db_path=tmp_path / "routes.db",
        token_file=tmp_path / "secrets" / "tokens.json",
    )
    app = create_app(cfg)

    with TestClient(app):
        container: AppContainer = app.state.container
        assert not hasattr(container, "executors")
        assert not hasattr(container, "process_runner")

    route_paths = set(app.openapi()["paths"].keys())
    assert "/health" in route_paths
    assert "/health/ready" in route_paths
    assert "/api/v1/tools/propose" in route_paths
    # Raw execution endpoints must never be exposed outside /api/v1/tools/propose.
    assert not any("exec" in p for p in route_paths)
