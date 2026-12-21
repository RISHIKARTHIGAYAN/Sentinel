# Sentinel-V4 Local Quickstart (Windows)

This guide covers starting and verifying the Sentinel-V4 runtime security backend and React dashboard locally on Windows.

> **Deployment Scope:** Sentinel-V4 is a **single trusted operator MVP** intended for **local loopback (`127.0.0.1`) usage only**. It is not ready for multi-user production, network exposure, reverse-proxy deployment, or arbitrary untrusted code execution.

## 1. Prerequisites

- Python 3.12+ with the project `.venv`
- Node.js 18+ and `npm` (for the React dashboard)
- Optional: Local Ollama (`http://127.0.0.1:11434`) with a pulled model for live `OllamaAdapter` model calls
- Optional: Playwright browser binaries (e.g. `playwright install chromium`) if running `tests_e2e`

## 2. Environment Setup

```powershell
# Activate virtual environment
.venv\Scripts\Activate.ps1

# Install Sentinel with V4 and dev dependencies (if not already installed)
pip install -e .[v4,dev]
```

## 3. Backend Startup

Start the FastAPI backend via Uvicorn using the app factory on port `8000`:

```powershell
.venv\Scripts\python.exe -m uvicorn sentinel_v4.api.app:create_app --factory --host 127.0.0.1 --port 8000
```

Or, if installed via `pip install -e .[v4]`:

```powershell
sentinel-v4-api
```

> **Port Requirement:** The backend must run on `127.0.0.1:8000`. Both `frontend/vite.config.ts` (proxy targets for `/api` and `/health`) and the Content Security Policy (`connect-src 'self' http://127.0.0.1:8000`) are configured for port `8000`.

### Configuration & Authentication Setup

- Default token file on Windows: `C:\ProgramData\SentinelV4\secrets\api_tokens.json` (or set `SENTINEL_V4_TOKEN_FILE`).
- Default SQLite database on Windows: `C:\ProgramData\SentinelV4\data_v4\sentinel_v4.db`.
- Policy file: `policies/default_policy.yaml`.
- Browser operator accounts (such as `sentinel_admin` for proposer actions and `sentinel_approver` for approval decisions) authenticate via `/api/v1/auth/login` using provisioned account credentials. Never commit or expose passwords or token files.

> **Demo Role Note (`fs_write` Approval Workflow):** `operator` sessions are intentionally read-only for `fs_write`. Demonstrating the `fs_write` approval and execution workflow requires a `developer`-role session (see `docs/ELEVATED_SESSIONS.md`). This is an intentional security-policy restriction, not a runtime defect.

## 4. Frontend Startup

```powershell
cd frontend
npm install
npm run dev
```

The Vite dev server runs strictly on `http://127.0.0.1:5173` (`strictPort: true` in `frontend/vite.config.ts`) and proxies `/api` and `/health` to `http://127.0.0.1:8000`. If port `5173` is already in use, Vite will exit rather than selecting another port.

Access the dashboard at: `http://127.0.0.1:5173`

## 5. Stopping Session Processes

To stop only the Sentinel processes started for your session, press `Ctrl+C` in the Uvicorn backend terminal and `Ctrl+C` in the Vite frontend terminal.

## 6. Release Verification & Test Suites

Run the full release verification script (V3 tests, V4 tests, browser E2E tests, frontend TypeScript check, and frontend production build):

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify_release.ps1
```

Or run individual checks:

```powershell
# V4 test suite
.venv\Scripts\python.exe -m pytest tests_v4 -q

# Existing V3 test suite
.venv\Scripts\python.exe -m pytest tests -q

# Browser E2E test suite
.venv\Scripts\python.exe -m pytest tests_e2e -q

# Frontend typecheck and production build
npm --prefix frontend run typecheck
npm --prefix frontend run build
```

## 7. Execution & Docker Limitations

- The API and demo currently use `RestrictedHostProcessRunner` (`SandboxProfile.SUBPROCESS_RESTRICTED`), which only permits harmless diagnostic `--version` commands.
- A `DockerSandboxRunner` implementation exists (using `python:3.12-slim`), but it is **not wired into the current API or demo workflow**.
- Non-diagnostic `shell_exec` operations requiring `SandboxProfile.DOCKER` **fail closed** (`require_docker_for_high_risk=True`, `allow_host_fallback_for_high_risk=False`).

## 8. Troubleshooting

- **Port `8000` or `5173` already in use:** Stop the conflicting local process before starting Sentinel-V4; Vite (`strictPort: true`) and the CSP require `127.0.0.1:5173` and `127.0.0.1:8000`.
- **Windows ACL errors on `Temp`:** Ensure `SENTINEL_V4_TOKEN_FILE` and `db_path` point to a directory with a protected Windows DACL (such as `C:\ProgramData\SentinelV4\...`), not a shared world-writable folder.
