"""Regression tests for safe E2E cleanup ordering.

These tests use recording fakes so no genuinely stuck threads or processes are
created. They assert the harness never closes the database while the backend
thread may be alive, never removes the temp directory while an owned process is
running, retains failed resources for diagnostics, and reports a clear error.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from harness import E2ESession, HarnessError


class _RecordingDatabase:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.close_calls = 0

    def close(self) -> None:
        self.close_calls += 1
        self.events.append("database.close")


class _RecordingContainer:
    def __init__(self, events: list[str]) -> None:
        self.database = _RecordingDatabase(events)


class _FakeBackend:
    def __init__(
        self,
        events: list[str],
        *,
        fail: bool = False,
        alive_after_stop: bool = False,
    ) -> None:
        self.events = events
        self.fail = fail
        self.alive_after_stop = alive_after_stop
        self._thread_alive = True

    @property
    def thread_alive(self) -> bool:
        return self._thread_alive

    def stop(self) -> None:
        self.events.append("backend.stop")
        if self.fail:
            self._thread_alive = self.alive_after_stop
            raise HarnessError(
                "Backend uvicorn thread did not terminate; "
                "temporary resources were retained"
            )
        self._thread_alive = self.alive_after_stop
        self.events.append("backend.stopped")


class _FakeVite:
    def __init__(self, events: list[str], *, fail: bool = False) -> None:
        self.events = events
        self.fail = fail
        self._process_alive = True

    @property
    def process_alive(self) -> bool:
        return self._process_alive

    def stop(self) -> None:
        self.events.append("vite.stop")
        if self.fail:
            raise HarnessError(
                "Vite process did not terminate; temporary resources retained"
            )
        self._process_alive = False
        self.events.append("vite.stopped")


def _make_session(tmp_path: Path) -> E2ESession:
    base = tmp_path / "sentinel-e2e-session"
    base.mkdir()
    return E2ESession(base_dir=base)


def test_backend_shutdown_failure_retains_database_and_temp_dir(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    session = _make_session(tmp_path)
    container = _RecordingContainer(events)
    backend = _FakeBackend(events, fail=True, alive_after_stop=True)

    session.container = container  # type: ignore[assignment]
    session.backend = backend  # type: ignore[assignment]

    with pytest.raises(HarnessError) as excinfo:
        session.stop()

    assert container.database.close_calls == 0, (
        "database must not be closed while the backend thread is alive"
    )
    assert session.backend is backend, "failed backend must be retained"
    assert backend.thread_alive is True
    assert session.base_dir.exists(), "temp dir must be retained for diagnostics"
    assert "backend.stop" in str(excinfo.value)
    assert session._cleanup_error is not None


def test_stop_that_returns_with_live_thread_is_not_treated_as_success(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    session = _make_session(tmp_path)
    container = _RecordingContainer(events)
    backend = _FakeBackend(events, fail=False, alive_after_stop=True)

    session.container = container  # type: ignore[assignment]
    session.backend = backend  # type: ignore[assignment]

    with pytest.raises(HarnessError):
        session.stop()

    assert container.database.close_calls == 0
    assert session.backend is backend
    assert session.base_dir.exists()


def test_vite_shutdown_failure_retains_process_and_temp_dir(tmp_path: Path) -> None:
    events: list[str] = []
    session = _make_session(tmp_path)
    logs = session.base_dir / "logs"
    logs.mkdir()
    (logs / "vite.stderr.log").write_text("simulated", encoding="utf-8")

    container = _RecordingContainer(events)
    backend = _FakeBackend(events)
    vite = _FakeVite(events, fail=True)

    session.container = container  # type: ignore[assignment]
    session.backend = backend  # type: ignore[assignment]
    session.vite = vite  # type: ignore[assignment]

    with pytest.raises(HarnessError) as excinfo:
        session.stop()

    assert session.vite is vite, "failed Vite must be retained"
    assert vite.process_alive is True
    assert session.base_dir.exists()
    assert logs.exists(), "temporary Vite logs must be retained"
    assert container.database.close_calls == 1, (
        "database is independent of Vite and may close after backend stops"
    )
    assert events.index("backend.stopped") < events.index("database.close")
    assert "vite.stop" in str(excinfo.value)


def test_successful_shutdown_closes_database_only_after_backend_stops(
    tmp_path: Path,
) -> None:
    events: list[str] = []
    session = _make_session(tmp_path)
    container = _RecordingContainer(events)
    backend = _FakeBackend(events)
    vite = _FakeVite(events)

    session.container = container  # type: ignore[assignment]
    session.backend = backend  # type: ignore[assignment]
    session.vite = vite  # type: ignore[assignment]

    session.stop()

    assert container.database.close_calls == 1
    assert events.index("backend.stopped") < events.index("database.close")
    assert events.index("vite.stopped") < events.index("database.close")
    assert session.backend is None
    assert session.vite is None
    assert not session.base_dir.exists(), (
        "temp dir is removed only after every owned process has stopped"
    )
