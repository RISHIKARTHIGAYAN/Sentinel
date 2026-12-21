# Sentinel V4 — Runtime Security Gateway (MVP)

Sentinel V4 is a local runtime security gateway for AI agent tool execution. It mediates structured tool proposals with deterministic policy enforcement, human-in-the-loop approvals, SQLite persistence, hash-chained audit logging, and a React operator dashboard.

> **Deployment Scope & Limitations:** Sentinel V4 is a **single trusted operator MVP** designed for **local loopback (`127.0.0.1`) usage only**. It is **not production-ready** for multi-user deployment, network-exposed hosting, reverse-proxy deployment, or arbitrary untrusted code execution.

---

## Architecture

Sentinel V4 places a deterministic mediation layer between model-generated tool proposals and host execution:

- **Gateway (`SentinelGateway`)**: Validates argument resource limits, scores risk, enforces session expiry and tool allowlists, and applies YAML policy (`policies/default_policy.yaml`).
- **Approval Workflow**: High-risk or policy-gated proposals (such as workspace writes) are held for explicit human approval (`sentinel_approver`) before execution.
- **Persistence & Audit Log**: SQLite-backed sessions, approvals, and an append-only, hash-chained audit log.
- **Execution Runners**: The HTTP API and demo use `RestrictedHostProcessRunner` (diagnostic `--version` commands only); non-diagnostic `shell_exec` fails closed. A `DockerSandboxRunner` (`python:3.12-slim`) exists in the codebase (`src/sentinel_v4/execution/`) but is **not wired into the API or demo workflow**.
- **Backend API**: FastAPI server (`127.0.0.1:8000`) providing session, proposal, approval, and audit endpoints (`sentinel_v4.api.app`).
- **Operator Dashboard**: React + Vite + TypeScript frontend (`frontend/`, `127.0.0.1:5173`).

---

## Project Structure

```text
sentinel-v4/
├── docs/                  # V4 architecture, quickstart, auth, and trust boundary docs
├── frontend/              # React/Vite/TypeScript operator dashboard
├── policies/              # YAML policy configuration (default_policy.yaml)
├── prompts/               # Prompt templates
├── scripts/               # Demo and release verification scripts
├── src/sentinel_v4/       # Core gateway, API, auth, execution, and persistence modules
├── tests_v4/              # Backend unit and integration tests
├── tests_e2e/             # End-to-end tests (includes optional Playwright browser tests)
└── pyproject.toml         # Python 3.12+ package and pytest configuration
```

---

## Setup

### Prerequisites

- **Python 3.12+**
- **Node.js & npm** (for the operator dashboard)

### Backend Setup

From `sentinel-v4/`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,v4]"
```

Run the backend API on local loopback:

```powershell
uvicorn sentinel_v4.api.app:app --host 127.0.0.1 --port 8000
```

### Frontend Setup

From `sentinel-v4/frontend/`:

```powershell
npm ci
npm run dev
```

The dashboard runs on `http://127.0.0.1:5173` by default.

---

## Testing & Verification

### Backend Tests

From `sentinel-v4/`:

```powershell
pytest tests_v4
```

To run non-browser end-to-end tests without Playwright:

```powershell
pytest tests_e2e --ignore=tests_e2e/test_browser_smoke.py
```

*(Note: `tests_e2e/test_browser_smoke.py` requires the optional `e2e` Playwright dependency.)*

### Frontend Verification

From `sentinel-v4/frontend/`:

```powershell
npm test
npm run typecheck
npm run build
```

### Full Release Verification

```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify_release.ps1
```

---

## Documentation

- [V4 Quickstart](docs/V4_QUICKSTART.md)
- [Execution Trust Boundary](docs/EXECUTION_TRUST_BOUNDARY.md)
- [Authentication](docs/AUTHENTICATION.md)
- [Elevated Sessions](docs/ELEVATED_SESSIONS.md)
- [Workspace Isolation](docs/WORKSPACE_ISOLATION.md)
- [Database Migration](docs/DATABASE_MIGRATION.md)

---

## Known Limitations

- **Single Trusted Operator**: Authentication and session controls are built for a single local operator, not multi-tenant isolation.
- **Local Loopback Only**: Intended strictly for `127.0.0.1`; not hardened for public or LAN exposure.
- **Execution Runner**: `DockerSandboxRunner` is implemented in the codebase but is not wired into the API or demo workflow. The active `RestrictedHostProcessRunner` only permits diagnostic `--version` commands and fails closed on other `shell_exec` proposals.
