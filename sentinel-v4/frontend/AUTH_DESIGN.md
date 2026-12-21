# Sentinel V4 Dashboard — Backend-Managed Browser Authentication Design

## Security Invariant

The React frontend **must never** contain, bundle, or store `SENTINEL_V4_API_TOKEN` or `SENTINEL_V4_APPROVAL_TOKEN` in:
- React/TypeScript source code
- Vite `VITE_*` environment variables
- `localStorage` or `sessionStorage`
- Non-`HttpOnly` cookies

Additionally, the proposer credential (`SENTINEL_V4_API_TOKEN`) and the human approver credential (`SENTINEL_V4_APPROVAL_TOKEN`) remain strictly separated.

---

## Proposed Backend-Managed Session Architecture (For Future Phase 4C.2)

1. **HttpOnly Server-Side Session Cookie (B2B / BFF Pattern)**
   - A local operator or human reviewer authenticates via a backend endpoint (e.g., `POST /api/v1/auth/login` or a one-time local bootstrap exchange) over `http://127.0.0.1`.
   - The FastAPI backend validates the credential in constant time (`secrets.compare_digest`), creates a server-side browser session record in SQLite (`session_id`, `principal_id` = `"proposer"` or `"approver"`, `scopes`, `expires_at`, `csrf_token`), and sets an opaque cookie:
     - `HttpOnly` (inaccessible to JavaScript / XSS)
     - `SameSite=Strict`
     - `Path=/api/v1`
   - Browser requests include `credentials: "include"` without any `Authorization: Bearer ...` token in frontend memory.

2. **CSRF & Origin Protections**
   - `CORSMiddleware` continues to reject wildcard `*` origins and restricts origins strictly to configured localhost ports (`http://127.0.0.1:5173`, `http://localhost:5173`), updated to `allow_credentials=True` only when cookie auth is enabled.
   - All state-changing endpoints (`POST`) require **both**:
     1. Exact `Origin` / `Referer` header match against `DEFAULT_LOCAL_ORIGINS`.
     2. A double-submit or server-bound `X-CSRF-Token` header returned on `/api/v1/auth/session` and validated in constant time on every `POST`.

3. **Preserving Dual-Token Separation**
   - Non-browser API clients (CLI / agents) continue using `Authorization: Bearer <SENTINEL_V4_API_TOKEN>`.
   - Browser sessions bound to `principal_id="approver"` can view and decide approvals (`approval:decide`, `audit:verify`), while `principal_id="proposer"` browser sessions remain restricted to `operator` session/proposal/read-own scopes (`403` on `/approve` and `/reject`).

4. **Phase 4C.1 Scope**
   - Phase 4C.1 implements the frontend structure, typed API client, live `/health` and `/health/ready` integration, and clearly labeled mock data for authenticated views without modifying backend auth.
