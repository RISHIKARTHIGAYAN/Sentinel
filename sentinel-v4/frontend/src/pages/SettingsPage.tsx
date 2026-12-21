import { useCallback, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { sentinelApi } from "../api/client";
import type { HealthResponse, ReadinessResponse } from "../api/types";
import { useAuth } from "../context/AuthContext";

export function SettingsPage() {
  const { session } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const checkBackend = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, r] = await Promise.all([
        sentinelApi.getHealth(),
        sentinelApi.getReadiness(),
      ]);
      setHealth(h);
      setReadiness(r);
    } catch {
      setHealth(null);
      setReadiness(null);
      setError("Backend is unreachable at http://127.0.0.1:8000.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void checkBackend();
  }, [checkBackend]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Settings & System Status</h1>
          <p className="page-subtitle">
            Live backend readiness, browser session posture, and proposer/approver separation.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void checkBackend()} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          <span>{loading ? "Checking..." : "Refresh Health Probe"}</span>
        </button>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">
            <span>Backend Health & Readiness</span>
            <span className={`badge ${health && readiness?.status === "ready" ? "badge-green" : "badge-red"}`}>
              {health ? (readiness?.status === "ready" ? "READY" : "DEGRADED") : "OFFLINE"}
            </span>
          </h2>
          <div className="stack-sm">
            <div className="text-secondary">
              Service: <span className="mono">{health?.service ?? "—"}</span> (
              <span className="mono">{health?.version ?? "—"}</span>)
            </div>
            <div className="text-secondary">
              Database Ready: <span className="mono">{String(readiness?.database_ready ?? false)}</span>
            </div>
            <div className="text-secondary">
              Schema Version: <span className="mono">{readiness?.schema_version ?? "—"}</span>
            </div>
            <div className="text-secondary">
              Audit Chain Valid: <span className="mono">{String(readiness?.audit_chain_valid ?? false)}</span>
            </div>
            <div className="text-secondary">
              Audit Events Count: <span className="mono">{readiness?.audit_events_count ?? 0}</span>
            </div>
          </div>
        </div>

        <div className="card">
          <h2 className="card-title">
            <span>Authenticated Browser Session</span>
            <span className="badge badge-green">HttpOnly + SameSite=Strict</span>
          </h2>
          <div className="stack-sm">
            <div className="text-secondary">
              Username: <span className="mono">{session?.username || "—"}</span>
            </div>
            <div className="text-secondary">
              Principal Role: <span className="mono">{session?.principal_id ?? "—"}</span>
            </div>
            <div className="text-secondary">
              Expires At: <span className="mono">{session?.expires_at ?? "—"}</span>
            </div>
            <div className="text-secondary">Granted Scopes:</div>
            <pre className="code-block">{JSON.stringify(session?.scopes ?? [], null, 2)}</pre>
          </div>
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">
          <span>Security Architecture Guarantees</span>
          <span className="badge badge-blue">127.0.0.1 Canonical Origin</span>
        </h2>
        <div className="grid-3">
          <div>
            <div className="form-label">Proposer vs. Approver</div>
            <p className="text-secondary">
              Proposer credentials cannot approve or reject requests; approver credentials cannot
              propose tools or create sessions.
            </p>
          </div>
          <div>
            <div className="form-label">CSRF & Origin Validation</div>
            <p className="text-secondary">
              Every cookie-authenticated mutation requires exact canonical Origin/Referer,
              Sec-Fetch-Site, and constant-time X-CSRF-Token verification.
            </p>
          </div>
          <div>
            <div className="form-label">Zero Token Persistence</div>
            <p className="text-secondary">
              Bearer credentials are never stored in React source, Vite env vars, localStorage, or
              sessionStorage.
            </p>
          </div>
        </div>
      </div>
    </>
  );
}
