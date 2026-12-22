import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw } from "lucide-react";
import { sentinelApi } from "../api/client";
import type {
  ApprovalResponse,
  AuditEventResponse,
  AuditVerifyResponse,
  ReadinessResponse,
  SessionResponse,
} from "../api/types";
import { useAuth } from "../context/AuthContext";

type TimeRange = "15m" | "1h" | "24h" | "all";

export function OverviewPage() {
  const { hasScope } = useAuth();
  const [range, setRange] = useState<TimeRange>("all");
  const [sessions, setSessions] = useState<SessionResponse[]>([]);
  const [approvals, setApprovals] = useState<ApprovalResponse[]>([]);
  const [events, setEvents] = useState<AuditEventResponse[]>([]);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [verify, setVerify] = useState<AuditVerifyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [sessRes, apprRes, auditRes, readyRes] = await Promise.all([
        sentinelApi.listSessions({ limit: 100 }),
        sentinelApi.listApprovals({ limit: 100 }),
        sentinelApi.listAuditEvents({ limit: 100 }),
        sentinelApi.getReadiness(),
      ]);
      setSessions(sessRes.items);
      setApprovals(apprRes.items);
      setEvents(auditRes.items);
      setReadiness(readyRes);

      if (hasScope("audit:verify")) {
        const v = await sentinelApi.verifyAuditChain();
        setVerify(v);
      } else {
        setVerify(null);
      }
    } catch {
      setError("Failed to load live security telemetry from backend.");
    } finally {
      setLoading(false);
    }
  }, [hasScope]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const filteredEvents = useMemo(() => {
    if (range === "all") return events;
    const now = Date.now();
    const ms =
      range === "15m" ? 15 * 60_000 : range === "1h" ? 3_600_000 : 86_400_000;
    return events.filter((e) => now - new Date(e.timestamp).getTime() <= ms);
  }, [events, range]);

  const stats = useMemo(() => {
    const allow = filteredEvents.filter((e) => e.decision === "ALLOW").length;
    const block = filteredEvents.filter((e) => e.decision === "BLOCK").length;
    const reqAppr = filteredEvents.filter((e) => e.decision === "REQUIRE_APPROVAL").length;
    const pending = approvals.filter((a) => a.status === "PENDING").length;

    const toolCounts = new Map<string, number>();
    for (const evt of filteredEvents) {
      toolCounts.set(evt.tool_name, (toolCounts.get(evt.tool_name) ?? 0) + 1);
    }
    const topTools = Array.from(toolCounts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 5);

    return { allow, block, reqAppr, pending, topTools };
  }, [filteredEvents, approvals]);

  const totalDecisions = Math.max(1, stats.allow + stats.block + stats.reqAppr);
  const auditVerified = verify ? verify.valid : readiness?.audit_chain_valid ?? false;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Command Center</h1>
          <p className="page-subtitle">
            Live runtime interception posture, human approval queue, and audit chain integrity.
          </p>
        </div>
        <div className="toolbar">
          <select
            aria-label="Time range"
            className="select"
            value={range}
            onChange={(e) => setRange(e.target.value as TimeRange)}
          >
            <option value="15m">Last 15 minutes</option>
            <option value="1h">Last 1 hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="all">All recent (100)</option>
          </select>
          <button type="button" className="btn" onClick={() => void loadData()} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            <span>{loading ? "Refreshing..." : "Refresh"}</span>
          </button>
        </div>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      <div className="grid-4">
        <div className="card">
          <div className="stat-label">Active Sessions</div>
          <div className="stat-value">{sessions.length}</div>
          <div className="stat-meta">
            {sessions.filter((s) => s.tainted).length} tainted · server-bound workspaces
          </div>
        </div>
        <div className="card">
          <div className="stat-label">Intercepted Events</div>
          <div className="stat-value">{filteredEvents.length}</div>
          <div className="stat-meta">
            {stats.allow} allow · {stats.block} block · {stats.reqAppr} approval
          </div>
        </div>
        <div className="card">
          <div className="stat-label">Pending Approvals</div>
          <div className="stat-value stat-value-amber">{stats.pending}</div>
          <div className="stat-meta">{approvals.length} total tracked requests</div>
        </div>
        <div className="card">
          <div className="stat-label">Audit Chain Integrity</div>
          <div className={`stat-value ${auditVerified ? "stat-value-green" : "stat-value-red"}`}>
            {verify ? (verify.valid ? "VERIFIED" : "TAMPERED") : auditVerified ? "READY" : "CHECK"}
          </div>
          <div className="stat-meta">
            {verify
              ? `${verify.checked_events} events verified`
              : `${readiness?.audit_events_count ?? 0} persisted events`}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="card-title">
            <span>Gateway Decision Distribution</span>
            <span className="badge badge-blue">Live</span>
          </h2>
          <div className="bar-list">
            {[
              { label: "ALLOW", count: stats.allow, color: "#10b981" },
              { label: "REQUIRE_APPROVAL", count: stats.reqAppr, color: "#f59e0b" },
              { label: "BLOCK", count: stats.block, color: "#ef4444" },
            ].map((row) => {
              const pct = Math.round((row.count / totalDecisions) * 100);
              return (
                <div key={row.label} className="bar-row">
                  <div className="bar-meta">
                    <span className="mono">{row.label}</span>
                    <span>
                      {row.count} ({pct}%)
                    </span>
                  </div>
                  <svg width="100%" height="8" role="img" aria-label={`${row.label} ${pct}%`}>
                    <rect width="100%" height="8" rx="4" fill="#101c31" />
                    <rect width={`${pct}%`} height="8" rx="4" fill={row.color} />
                  </svg>
                </div>
              );
            })}
          </div>
        </div>

        <div className="card">
          <h2 className="card-title">
            <span>Tool Usage Statistics</span>
            <span className="badge badge-blue">Top Tools</span>
          </h2>
          {stats.topTools.length === 0 ? (
            <p className="text-secondary">No tool events recorded in the selected window.</p>
          ) : (
            <div className="bar-list">
              {stats.topTools.map(([tool, count]) => {
                const pct = Math.round((count / Math.max(1, filteredEvents.length)) * 100);
                return (
                  <div key={tool} className="bar-row">
                    <div className="bar-meta">
                      <span className="mono">{tool}</span>
                      <span>{count} events</span>
                    </div>
                    <svg width="100%" height="8" role="img" aria-label={`${tool} ${count}`}>
                      <rect width="100%" height="8" rx="4" fill="#101c31" />
                      <rect width={`${pct}%`} height="8" rx="4" fill="#3b82f6" />
                    </svg>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <h2 className="card-title">
          <span>Recent Security Activity Timeline</span>
          <span className="badge badge-blue">{filteredEvents.slice(0, 8).length} shown</span>
        </h2>
        {filteredEvents.length === 0 ? (
          <p className="text-secondary">No audit events recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp</th>
                  <th>Event</th>
                  <th>Tool</th>
                  <th>Decision</th>
                  <th>Outcome</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.slice(0, 8).map((evt) => (
                  <tr key={evt.event_id}>
                    <td className="mono">#{evt.seq ?? "—"}</td>
                    <td className="mono">{new Date(evt.timestamp).toLocaleString()}</td>
                    <td className="mono">{evt.event_type}</td>
                    <td className="mono">{evt.tool_name}</td>
                    <td>
                      {evt.decision ? (
                        <span
                          className={`badge ${
                            evt.decision === "ALLOW"
                              ? "badge-green"
                              : evt.decision === "BLOCK"
                              ? "badge-red"
                              : "badge-amber"
                          }`}
                        >
                          {evt.decision}
                        </span>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{evt.execution_status ?? "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
