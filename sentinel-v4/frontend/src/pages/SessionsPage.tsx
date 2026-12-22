import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { Plus, RefreshCw, X } from "lucide-react";
import { ApiError, sentinelApi } from "../api/client";
import type { SessionResponse } from "../api/types";
import { useAuth } from "../context/AuthContext";

export function SessionsPage() {
  const { session: authSession, hasScope } = useAuth();
  const canCreate = hasScope("session:create");
  const canRevokeAll = hasScope("session:revoke_all");
  const canRevokeOwn = hasScope("session:revoke_own");

  const [sessions, setSessions] = useState<SessionResponse[]>([]);
  const [selected, setSelected] = useState<SessionResponse | null>(null);
  const [subjectId, setSubjectId] = useState("operator-agent-01");
  const [creating, setCreating] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.listSessions({ limit: 100 });
      setSessions(res.items);
    } catch {
      setError("Failed to load sessions.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    if (!authSession?.csrf_token || !subjectId.trim()) return;
    setCreating(true);
    setError(null);
    try {
      await sentinelApi.createSession(subjectId.trim(), authSession.csrf_token);
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create session.");
    } finally {
      setCreating(false);
    }
  };

  const handleRevoke = async (session: SessionResponse) => {
    if (!authSession?.csrf_token) return;
    setRevokingId(session.session_id);
    setError(null);
    try {
      await sentinelApi.revokeSession(session.session_id, authSession.csrf_token);
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke session.");
    } finally {
      setRevokingId(null);
    }
  };

  const canRevoke = (session: SessionResponse) =>
    session.active &&
    (canRevokeAll ||
      (canRevokeOwn && session.owner_principal === authSession?.principal_id));

  const sessionState = (session: SessionResponse) =>
    session.revoked_at ? "REVOKED" : session.active ? "ACTIVE" : "EXPIRED";

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Sessions</h1>
          <p className="page-subtitle">
            Server-assigned workspace roots, principal ownership, and taint status.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadSessions()} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          <span>Refresh</span>
        </button>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      {canCreate ? (
        <div className="card">
          <h2 className="card-title">
            <span>Create Operator Session</span>
            <span className="badge badge-blue">Server-Assigned Role: operator</span>
          </h2>
          <form onSubmit={(e) => void handleCreate(e)} className="toolbar">
            <input
              aria-label="Subject ID"
              className="input"
              value={subjectId}
              onChange={(e) => setSubjectId(e.target.value)}
              placeholder="Agent subject ID"
              required
            />
            <button type="submit" className="btn btn-primary" disabled={creating}>
              <Plus size={14} aria-hidden="true" />
              <span>{creating ? "Creating..." : "Create Operator Session"}</span>
            </button>
          </form>
        </div>
      ) : null}

      <div className="card">
        <h2 className="card-title">
          <span>Active & Recorded Sessions ({sessions.length})</span>
          <span className="badge badge-green">Scoped Ownership</span>
        </h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Session ID</th>
                <th>Subject</th>
                <th>Role</th>
                <th>Status</th>
                <th>Owner</th>
                <th>Taint</th>
                <th>Expires</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr
                  key={s.session_id}
                  className="clickable"
                  onClick={() => setSelected(s)}
                >
                  <td className="mono">{s.session_id}</td>
                  <td className="mono">{s.subject_id}</td>
                  <td>
                    <span className="badge badge-blue">{s.role}</span>
                    {s.elevated ? (
                      <span className="badge badge-amber" style={{ marginLeft: 6 }}>
                        ELEVATED
                      </span>
                    ) : null}
                  </td>
                  <td>
                    <span
                      className={`badge ${
                        sessionState(s) === "ACTIVE"
                          ? "badge-green"
                          : sessionState(s) === "REVOKED"
                          ? "badge-red"
                          : "badge-amber"
                      }`}
                    >
                      {sessionState(s)}
                    </span>
                  </td>
                  <td className="mono">{s.owner_principal}</td>
                  <td>
                    <span className={`badge ${s.tainted ? "badge-red" : "badge-green"}`}>
                      {s.tainted ? "TAINTED" : "CLEAN"}
                    </span>
                  </td>
                  <td className="mono">
                    {s.expires_at ? new Date(s.expires_at).toLocaleString() : "—"}
                  </td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={!canRevoke(s) || revokingId === s.session_id}
                      onClick={() => void handleRevoke(s)}
                    >
                      {revokingId === s.session_id ? "Revoking..." : "Revoke"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {selected ? (
        <div className="drawer-backdrop" onClick={() => setSelected(null)}>
          <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div className="row-between">
              <h2 className="page-title">Session Details</h2>
              <button type="button" className="btn" onClick={() => setSelected(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="stack-sm">
              <div className="text-secondary">Session ID: <span className="mono">{selected.session_id}</span></div>
              <div className="text-secondary">Subject: <span className="mono">{selected.subject_id}</span></div>
              <div className="text-secondary">Role: <span className="mono">{selected.role}</span></div>
              <div className="text-secondary">Status: <span className="mono">{sessionState(selected)}</span></div>
              <div className="text-secondary">Elevated: <span className="mono">{selected.elevated ? `yes (${selected.elevated_by ?? "unknown"})` : "no"}</span></div>
              <div className="text-secondary">Owner Principal: <span className="mono">{selected.owner_principal}</span></div>
              <div className="text-secondary">Workspace Root: <span className="mono">{selected.workspace_root}</span></div>
              <div className="text-secondary">Created At: <span className="mono">{selected.created_at}</span></div>
              <div className="text-secondary">Expires At: <span className="mono">{selected.expires_at ?? "—"}</span></div>
              <div className="text-secondary">Revoked At: <span className="mono">{selected.revoked_at ?? "—"}</span></div>
              <div className="text-secondary">Allowed Tools:</div>
              <pre className="code-block">{JSON.stringify(selected.allowed_tools, null, 2)}</pre>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
