"""Shared fixtures for the isolated Sentinel-V4 browser E2E suite."""

from __future__ import annotations

import pytest

from harness import E2ESession, HarnessError


@pytest.fixture(scope="session")
def e2e() -> E2ESession:
    """Start the isolated backend, Vite dev server and browser once per session."""
    session = E2ESession.create()
    try:
        session.start()
    except BaseException:
        try:
            session.stop()
        except Exception:
            pass
        raise
    try:
        yield session
    finally:
        session.stop()
