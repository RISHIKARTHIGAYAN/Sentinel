"""Isolated local browser E2E harness for Sentinel-V4.

Every resource used here is temporary: a per-session temp directory, a fresh
SQLite database, a dedicated sandbox workspace, isolated bearer tokens and two
independent browser contexts. Nothing here touches the production database or
workspace defaults.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from pydantic import ValidationError

from sentinel_v4.adapters import ScriptedModelAdapter
from sentinel_v4.api.accounts import create_account
from sentinel_v4.api.app import create_app
from sentinel_v4.api.dependencies import AppContainer, build_container
from sentinel_v4.api.routes import create_trusted_session
from sentinel_v4.api.schemas import ReadinessResponse, SessionResponse
from sentinel_v4.config import SentinelConfig, default_database_path
from sentinel_v4.persistence import SCHEMA_VERSION

BACKEND_HOST = "127.0.0.1"
BACKEND_PORT = 8000
FRONTEND_HOST = "127.0.0.1"
FRONTEND_PORT = 5173
FRONTEND_ORIGIN = f"http://{FRONTEND_HOST}:{FRONTEND_PORT}"

REPO_ROOT = Path(__file__).resolve().parents[1]
FRONTEND_DIR = REPO_ROOT / "frontend"
DEFAULT_POLICY_PATH = REPO_ROOT / "policies" / "default_policy.yaml"

PROPOSER_USERNAME = "sentinel_admin"
APPROVER_USERNAME = "sentinel_approver"
TEST_PASSWORD = f"E2E-{secrets.token_urlsafe(24)}!"

API_TOKEN = f"e2e-proposer-{secrets.token_hex(16)}"
APPROVAL_TOKEN = f"e2e-approver-{secrets.token_hex(16)}"
ADMIN_TOKEN = f"e2e-admin-{secrets.token_hex(24)}"

E2E_FILE_NAME = "e2e_approved_write.txt"
E2E_FILE_CONTENT = "Sentinel V4 E2E approved write\n"
E2E_TASK = "Write an approval-gated E2E marker file into the session workspace."

TOOL_PROPOSAL: dict[str, Any] = {
    "kind": "tool_proposal",
    "schema_version": "1.0",
    "tool_name": "fs_write",
    "arguments": {"path": E2E_FILE_NAME, "content": E2E_FILE_CONTENT},
    "rationale": "Deterministic E2E approval-gated workspace write",
}


class HarnessError(RuntimeError):
    """Raised when the isolated E2E harness cannot start, stop, or validate safely."""


# ---------------------------------------------------------------------------
# Configuration and provisioning
# ---------------------------------------------------------------------------


def build_isolated_config(base_dir: Path) -> SentinelConfig:
    """Build a SentinelConfig that is entirely contained in ``base_dir``."""
    base = Path(base_dir).resolve()
    sandbox = base / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)

    policy_path = DEFAULT_POLICY_PATH.resolve()
    if not policy_path.is_file():
        raise HarnessError(f"Default policy file not found: {policy_path}")

    db_path = base / "sentinel_e2e.db"
    if os.path.normcase(str(db_path)) == os.path.normcase(
        str(default_database_path())
    ):
        raise HarnessError("Refusing to use the production database path")

    return SentinelConfig(
        workspace_root=sandbox,
        sandbox_root=sandbox,
        db_path=db_path,
        policy_path=policy_path,
        token_file=None,
        api_host=BACKEND_HOST,
        api_port=BACKEND_PORT,
        approval_ttl_seconds=600,
        secure_cookies=False,
    )


def provision_accounts(container: AppContainer) -> None:
    """Create the proposer and approver dashboard accounts in the temp database."""
    create_account(
        container.database,
        container.audit_logger,
        username=PROPOSER_USERNAME,
        password=TEST_PASSWORD,
        role="proposer",
    )
    create_account(
        container.database,
        container.audit_logger,
        username=APPROVER_USERNAME,
        password=TEST_PASSWORD,
        role="approver",
    )


def provision_developer_session(container: AppContainer) -> SessionResponse:
    """Own a developer-role session by the proposer principal (trusted seam)."""
    return create_trusted_session(
        container,
        subject_id=PROPOSER_USERNAME,
        role="developer",
        owner_principal="proposer",
        ttl_seconds=900,
    )


# ---------------------------------------------------------------------------
# Diagnostics
# ---------------------------------------------------------------------------


def describe_port_owner(host: str, port: int) -> str:
    """Best-effort, read-only lookup of the process listening on a port."""
    if os.name != "nt":
        return "unavailable on this platform"
    script = (
        f"$c=Get-NetTCPConnection -State Listen -LocalPort {int(port)} "
        "-ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty OwningProcess; "
        "if($c){$p=Get-Process -Id $c -ErrorAction SilentlyContinue; "
        "\"pid=$c name=$($p.ProcessName)\"} else {'no-listener'}"
    )
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        output = (proc.stdout or proc.stderr or "").strip()
        return output or "unknown"
    except Exception as exc:  # pragma: no cover - diagnostics only
        return f"unavailable ({type(exc).__name__})"


def port_accepts_connections(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------


def parse_readiness_response(status_code: int, body: str) -> ReadinessResponse:
    """Parse and strictly validate a readiness response body."""
    if status_code not in (200, 503):
        raise HarnessError(
            f"Unexpected readiness HTTP status {status_code}: {body[:300]}"
        )
    try:
        data = json.loads(body)
    except (TypeError, ValueError) as exc:
        raise HarnessError(
            f"Readiness returned malformed JSON (status {status_code}): {body[:300]}"
        ) from exc
    if not isinstance(data, dict):
        raise HarnessError(
            f"Readiness body must be a JSON object: {body[:300]}"
        )
    schema_version = data.get("schema_version")
    if schema_version is not None and (
        isinstance(schema_version, bool) or not isinstance(schema_version, int)
    ):
        raise HarnessError(
            "Readiness schema_version must be an integer (SQLite schema 8); "
            f"got {schema_version!r}. Do not confuse the adapter schema '1.0'."
        )
    try:
        return ReadinessResponse.model_validate(data)
    except ValidationError as exc:
        raise HarnessError(
            f"Readiness response schema mismatch: {exc}"
        ) from exc


def assert_readiness(model: ReadinessResponse) -> None:
    assert model.status == "ready", model
    assert model.database_ready is True, model
    assert model.schema_version == SCHEMA_VERSION, (
        f"SQLite schema_version={model.schema_version} expected {SCHEMA_VERSION}"
    )
    assert model.audit_chain_valid is True, model
    assert model.audit_events_count >= 0, model


def wait_for_readiness(
    *,
    host: str = BACKEND_HOST,
    port: int = BACKEND_PORT,
    timeout: float = 30.0,
    interval: float = 0.2,
) -> ReadinessResponse:
    """Poll /health/ready until ready or the bounded deadline expires."""
    url = f"http://{host}:{port}/health/ready"
    deadline = time.monotonic() + timeout
    last_status: int | None = None
    last_body = ""
    last_error: Exception | None = None

    with httpx.Client(timeout=httpx.Timeout(5.0, connect=2.0)) as client:
        while time.monotonic() < deadline:
            try:
                response = client.get(url)
            except (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.ReadTimeout,
                httpx.RemoteProtocolError,
            ) as exc:
                last_error = exc
                time.sleep(interval)
                continue

            last_status = response.status_code
            last_body = response.text
            if response.status_code == 200:
                model = parse_readiness_response(last_status, last_body)
                assert_readiness(model)
                return model
            if response.status_code == 503:
                time.sleep(interval)
                continue
            raise HarnessError(
                f"Readiness returned unexpected HTTP {last_status}: {last_body[:300]}"
            )

    diagnostic = (
        f"readiness timeout after {timeout}s (last_status={last_status!r}, "
        f"last_body={last_body[:300]!r}, last_error={last_error!r})"
    )
    if last_status is None and last_error is not None:
        diagnostic += (
            " — connection refused; backend may not be listening on "
            f"{host}:{port}"
        )
    raise HarnessError(diagnostic)


# ---------------------------------------------------------------------------
# Backend lifecycle
# ---------------------------------------------------------------------------


class BackendServer:
    """Run a pre-built FastAPI app on a dedicated uvicorn thread."""

    def __init__(
        self,
        app: Any,
        container: AppContainer,
        *,
        host: str = BACKEND_HOST,
        port: int = BACKEND_PORT,
        startup_timeout: float = 30.0,
    ) -> None:
        self.app = app
        self.container = container
        self.host = host
        self.port = port
        self.startup_timeout = startup_timeout
        self.server: Any | None = None
        self._thread: threading.Thread | None = None
        self.last_error: BaseException | None = None
        self.last_traceback: str | None = None

    def _run(self) -> None:
        try:
            self.server.run()  # type: ignore[union-attr]
        except BaseException as exc:  # uvicorn may raise SystemExit on bind failure
            self.last_error = exc
            self.last_traceback = traceback.format_exc()

    def start(self) -> "BackendServer":
        import uvicorn

        config = uvicorn.Config(
            self.app,
            host=self.host,
            port=self.port,
            lifespan="on",
            log_level="warning",
            access_log=False,
        )
        self.server = uvicorn.Server(config)
        self._thread = threading.Thread(
            target=self._run,
            name=f"sentinel-e2e-uvicorn-{self.port}",
            daemon=True,
        )
        self._thread.start()

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.server.started:
                return self
            if self._thread is not None and not self._thread.is_alive():
                self.stop()
                owner = describe_port_owner(self.host, self.port)
                raise HarnessError(
                    "Backend thread exited before startup completed "
                    f"(error={self.last_error!r}, port_owner={owner}, "
                    f"traceback={self.last_traceback or 'n/a'})"
                )
            time.sleep(0.05)

        self.stop()
        owner = describe_port_owner(self.host, self.port)
        raise HarnessError(
            f"Backend startup timed out after {self.startup_timeout}s "
            f"(port={self.port}, port_owner={owner})"
        )

    @property
    def thread_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def stop(self, *, timeout: float = 15.0) -> None:
        """Request shutdown and verify the uvicorn thread actually exited.

        This method deliberately does not touch the database. The owning
        ``E2ESession`` closes the database only after this method has returned
        and ``thread_alive`` has been positively confirmed to be ``False``.
        If the thread is still alive after both graceful and forced shutdown,
        a ``HarnessError`` is raised and the thread reference is retained for
        diagnostics.
        """
        if self.server is not None:
            self.server.should_exit = True
        if self._thread is not None:
            self._thread.join(timeout=timeout)
            if self._thread.is_alive() and self.server is not None:
                self.server.force_exit = True
                self._thread.join(timeout=5.0)
            if self._thread.is_alive():
                raise HarnessError(
                    "Backend uvicorn thread did not terminate; "
                    "temporary resources were retained"
                )


# ---------------------------------------------------------------------------
# Vite lifecycle
# ---------------------------------------------------------------------------


def build_vite_command(
    *, host: str = FRONTEND_HOST, port: int = FRONTEND_PORT
) -> list[str]:
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if npm is None:
        raise HarnessError("npm executable not found on PATH")
    return [
        npm,
        "run",
        "dev",
        "--",
        "--host",
        host,
        "--port",
        str(port),
        "--strictPort",
    ]


class ViteDevServer:
    """Launch the real ``npm run dev`` script and manage its process tree."""

    def __init__(
        self,
        *,
        frontend_dir: Path = FRONTEND_DIR,
        host: str = FRONTEND_HOST,
        port: int = FRONTEND_PORT,
        startup_timeout: float = 90.0,
        log_dir: Path | None = None,
    ) -> None:
        self.frontend_dir = Path(frontend_dir)
        self.host = host
        self.port = port
        self.startup_timeout = startup_timeout
        self.log_dir = Path(log_dir) if log_dir is not None else None
        self.proc: subprocess.Popen[str] | None = None
        self._stdout_handle: Any = None
        self._stderr_handle: Any = None

    @property
    def stdout_path(self) -> Path | None:
        return self._stdout_path if hasattr(self, "_stdout_path") else None

    @property
    def process_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _open_logs(self) -> None:
        if self.log_dir is not None:
            self.log_dir.mkdir(parents=True, exist_ok=True)
            self._stdout_path = self.log_dir / "vite.stdout.log"
            self._stderr_path = self.log_dir / "vite.stderr.log"
            self._stdout_handle = self._stdout_path.open("w", encoding="utf-8")
            self._stderr_handle = self._stderr_path.open("w", encoding="utf-8")
        else:
            self._stdout_handle = subprocess.DEVNULL
            self._stderr_handle = subprocess.DEVNULL

    def _stderr_tail(self) -> str:
        if not hasattr(self, "_stderr_path") or not self._stderr_path.exists():
            return ""
        try:
            text = self._stderr_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return text[-2000:]

    def _frontend_ready(self) -> bool:
        url = f"http://{self.host}:{self.port}/"
        try:
            with httpx.Client(timeout=2.0) as client:
                response = client.get(url)
            return response.status_code == 200
        except httpx.HTTPError:
            return False

    def start(self) -> "ViteDevServer":
        if not (self.frontend_dir / "package.json").is_file():
            raise HarnessError(f"Missing frontend package.json: {self.frontend_dir}")
        if not (self.frontend_dir / "node_modules").is_dir():
            raise HarnessError(
                f"Frontend dependencies are not installed: {self.frontend_dir}"
            )

        self._open_logs()
        command = build_vite_command(host=self.host, port=self.port)
        creationflags = 0
        if os.name == "nt":
            creationflags = subprocess.CREATE_NEW_PROCESS_GROUP

        self.proc = subprocess.Popen(
            command,
            cwd=str(self.frontend_dir),
            stdin=subprocess.DEVNULL,
            stdout=self._stdout_handle,
            stderr=self._stderr_handle,
            text=True,
            creationflags=creationflags,
        )

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise HarnessError(
                    f"Vite exited early with code {self.proc.returncode}. "
                    f"stderr tail: {self._stderr_tail()}"
                )
            if self._frontend_ready():
                return self
            time.sleep(0.2)

        self.stop()
        owner = describe_port_owner(self.host, self.port)
        raise HarnessError(
            f"Vite did not become ready on {self.host}:{self.port} within "
            f"{self.startup_timeout}s (port_owner={owner}); "
            f"stderr tail: {self._stderr_tail()}"
        )

    def stop(self, *, timeout: float = 20.0) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None:
            if os.name == "nt":
                # Kill only the test-owned npm process tree.
                try:
                    subprocess.run(
                        ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                    )
                except (OSError, subprocess.SubprocessError):
                    pass
            else:  # pragma: no cover - Windows-only harness in practice
                proc.terminate()
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired as exc:
                raise HarnessError(
                    "Vite process did not terminate; temporary resources retained"
                ) from exc

        for handle in (self._stdout_handle, self._stderr_handle):
            if handle not in (None, subprocess.DEVNULL):
                try:
                    handle.close()
                except Exception:
                    pass
        self._stdout_handle = None
        self._stderr_handle = None


# ---------------------------------------------------------------------------
# Playwright browser selection
# ---------------------------------------------------------------------------


def managed_chromium_available() -> bool:
    """Return True when a Playwright-managed Chromium build is installed."""
    raw = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if raw:
        root = Path(raw)
    elif os.name == "nt":
        local_appdata = os.environ.get("LOCALAPPDATA", "").strip()
        root = (
            Path(local_appdata) / "ms-playwright"
            if local_appdata
            else Path.home() / "AppData" / "Local" / "ms-playwright"
        )
    else:  # pragma: no cover
        root = Path.home() / ".cache" / "ms-playwright"
    if not root.is_dir():
        return False
    return any(
        entry.is_dir() and entry.name.lower().startswith("chromium-")
        for entry in root.iterdir()
    )


def launch_browser(playwright: Any) -> Any:
    """Launch managed Chromium if present, else system Edge/Chrome by channel."""
    if managed_chromium_available():
        return playwright.chromium.launch(headless=True)

    last_error: Exception | None = None
    for channel in ("msedge", "chrome"):
        try:
            return playwright.chromium.launch(channel=channel, headless=True)
        except Exception as exc:  # pragma: no cover - environment dependent
            last_error = exc
    raise HarnessError(
        "No usable browser: managed Chromium is absent and system Edge/Chrome "
        f"could not be launched ({last_error!r}). No browsers are downloaded "
        "by this harness."
    )


# ---------------------------------------------------------------------------
# Full E2E session
# ---------------------------------------------------------------------------


@dataclass
class E2ESession:
    """Owns every isolated resource for one E2E run."""

    base_dir: Path
    config: SentinelConfig | None = None
    container: AppContainer | None = None
    session: SessionResponse | None = None
    app: Any = None
    backend: BackendServer | None = None
    vite: ViteDevServer | None = None
    playwright: Any = None
    browser: Any = None
    readiness: ReadinessResponse | None = None
    _cleanup_error: str | None = None

    @classmethod
    def create(cls) -> "E2ESession":
        base = Path(tempfile.mkdtemp(prefix="sentinel-v4-e2e-"))
        return cls(base_dir=base)

    @property
    def artifacts_dir(self) -> Path:
        path = self.base_dir / "artifacts"
        path.mkdir(parents=True, exist_ok=True)
        return path

    @property
    def file_path(self) -> Path:
        if self.session is None:
            raise HarnessError("Session not provisioned")
        return Path(self.session.workspace_root) / E2E_FILE_NAME

    def start(self) -> "E2ESession":
        self.config = build_isolated_config(self.base_dir)
        self.container = build_container(
            self.config,
            api_token=API_TOKEN,
            approval_token=APPROVAL_TOKEN,
            admin_token=ADMIN_TOKEN,
        )
        provision_accounts(self.container)
        self.session = provision_developer_session(self.container)

        self.app = create_app(self.config, container=self.container)
        self.app.state.model_adapter = ScriptedModelAdapter([dict(TOOL_PROPOSAL)])

        self.backend = BackendServer(self.app, self.container)
        self.backend.start()
        self.readiness = wait_for_readiness()

        self.vite = ViteDevServer(log_dir=self.base_dir / "logs")
        self.vite.start()

        from playwright.sync_api import sync_playwright

        self.playwright = sync_playwright().start()
        self.browser = launch_browser(self.playwright)
        return self

    def new_context(self) -> Any:
        if self.browser is None:
            raise HarnessError("Browser not started")
        context = self.browser.new_context(base_url=FRONTEND_ORIGIN)
        context.set_default_timeout(15_000)
        return context

    def _owned_processes_stopped(self) -> bool:
        """Return True only when no owned backend thread or Vite process lives."""
        if self.backend is not None and self.backend.thread_alive:
            return False
        if self.vite is not None and self.vite.process_alive:
            return False
        return True

    def stop(self) -> None:
        """Tear down owned resources without ever closing over a live thread.

        Independent resources are still cleaned up when one shutdown fails, but
        the database is closed only after the backend thread is verified dead,
        and the temporary directory is removed only after every owned process
        is verified stopped. References to resources that failed to stop are
        retained so callers can inspect them for diagnostics.
        """
        errors: list[str] = []

        if self.browser is not None:
            try:
                self.browser.close()
            except Exception as exc:
                errors.append(f"browser.close: {type(exc).__name__}: {exc}")
            finally:
                self.browser = None

        if self.playwright is not None:
            try:
                self.playwright.stop()
            except Exception as exc:
                errors.append(f"playwright.stop: {type(exc).__name__}: {exc}")
            finally:
                self.playwright = None

        if self.vite is not None:
            try:
                self.vite.stop()
            except Exception as exc:
                errors.append(f"vite.stop: {type(exc).__name__}: {exc}")
            else:
                if self.vite.process_alive:
                    errors.append(
                        "vite.stop: Vite process is still alive after stop"
                    )
                else:
                    self.vite = None

        if self.backend is not None:
            try:
                self.backend.stop()
            except Exception as exc:
                errors.append(f"backend.stop: {type(exc).__name__}: {exc}")
            else:
                if self.backend.thread_alive:
                    errors.append(
                        "backend.stop: backend thread is still alive after stop"
                    )
                else:
                    self.backend = None

        # The database is only safe to close once the backend is verified gone.
        if self.container is not None and self.backend is None:
            try:
                self.container.database.close()
            except Exception as exc:
                errors.append(f"database.close: {type(exc).__name__}: {exc}")

        if not errors and self._owned_processes_stopped():
            removed = False
            for _ in range(3):
                shutil.rmtree(self.base_dir, ignore_errors=True)
                if not self.base_dir.exists():
                    removed = True
                    break
                time.sleep(0.3)
            if not removed:
                errors.append(
                    f"failed to remove temp dir (retained): {self.base_dir}"
                )
        elif not errors:
            errors.append(
                "temporary directory retained because an owned process is "
                "still running"
            )

        if errors:
            self._cleanup_error = "; ".join(errors)
            raise HarnessError(
                f"E2E cleanup failed; resources retained at {self.base_dir}: "
                f"{self._cleanup_error}"
            )
