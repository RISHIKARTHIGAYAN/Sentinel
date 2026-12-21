"""Verify the uvicorn lifecycle: started state, thread liveness, failure capture."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_v4.api.app import create_app
from sentinel_v4.api.dependencies import build_container

from harness import (
    ADMIN_TOKEN,
    API_TOKEN,
    APPROVAL_TOKEN,
    BACKEND_PORT,
    BackendServer,
    HarnessError,
    build_isolated_config,
)


def test_live_backend_is_started_and_thread_alive(e2e):
    backend = e2e.backend
    assert backend is not None
    assert backend.server is not None
    assert backend.server.started is True
    assert backend.thread_alive is True
    assert backend.server.should_exit is False
    assert backend.last_error is None


def test_bind_failure_captures_system_exit_and_closes_database(tmp_path: Path):
    # The shared live backend already owns 127.0.0.1:8000, so this second
    # server must fail to bind and surface the captured exception safely.
    cfg = build_isolated_config(tmp_path / "bind-failure")
    container = build_container(
        cfg,
        api_token=API_TOKEN,
        approval_token=APPROVAL_TOKEN,
        admin_token=ADMIN_TOKEN,
    )
    app = create_app(cfg, container=container)
    second = BackendServer(app, container, port=BACKEND_PORT)

    try:
        with pytest.raises(HarnessError):
            second.start()
        assert isinstance(second.last_error, BaseException)
        assert second.thread_alive is False
        assert second.server is not None
        assert second.server.started is False
        assert cfg.db_path.exists(), "isolated database should remain on disk"
    finally:
        # ``start`` already attempted a safe stop; make cleanup idempotent.
        try:
            container.database.close()
        except Exception:
            pass
