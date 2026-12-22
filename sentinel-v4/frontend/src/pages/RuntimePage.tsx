import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Bot, RefreshCw, Search, ShieldAlert, X } from "lucide-react";
import { ApiError, sentinelApi } from "../api/client";
import type {
  AgentRunResponse,
  AuditEventResponse,
  SessionResponse,
  ToolProposalResponse,
} from "../api/types";
import { useAuth } from "../context/AuthContext";

export function RuntimePage() {
  const { session: authSession, hasScope } = useAuth();
  const [events, setEvents] = useState<AuditEventResponse[]>([]);
  const [sessions, setSessions] = useState<SessionResponse[]>([]);
  const [search, setSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [toolFilter, setToolFilter] = useState("ALL");
  const [selected, setSelected] = useState<AuditEventResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Proposer-only interactive proposal form
  const [targetSessionId, setTargetSessionId] = useState("");
  const [toolName, setToolName] = useState("fs_read");
  const [pathArg, setPathArg] = useState("README.md");
  const [contentArg, setContentArg] = useState("hello from Sentinel V4\n");
  const [executableArg, setExecutableArg] = useState("python");
  const [shellArgsArg, setShellArgsArg] = useState("--version");
  const [proposalResult, setProposalResult] = useState<ToolProposalResponse | null>(null);
  const [proposing, setProposing] = useState(false);

  // Controlled Agent Task Runner
  const [agentTask, setAgentTask] = useState("");
  const [maxSteps, setMaxSteps] = useState(10);
  const [maxToolCalls, setMaxToolCalls] = useState(10);
  const [agentStatus, setAgentStatus] = useState<
    "idle" | "submitting" | "running" | "awaiting_approval" | "completed" | "blocked" | "denied" | "failed"
  >("idle");
  const [agentResult, setAgentResult] = useState<AgentRunResponse | null>(null);
  const [agentError, setAgentError] = useState<string | null>(null);

  const loadRuntime = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [auditRes, sessRes] = await Promise.all([
        sentinelApi.listAuditEvents({ limit: 100 }),
        sentinelApi.listSessions({ limit: 50 }),
      ]);
      setEvents(auditRes.items);
      setSessions(sessRes.items);
      if (!targetSessionId && sessRes.items.length > 0) {
        setTargetSessionId(sessRes.items[0].session_id);
      }
    } catch {
      setError("Unable to load runtime events.");
    } finally {
      setLoading(false);
    }
  }, [targetSessionId]);

  useEffect(() => {
    void loadRuntime();
  }, [loadRuntime]);

  const targetSession = useMemo(
    () => sessions.find((s) => s.session_id === targetSessionId) ?? null,
    [sessions, targetSessionId]
  );
  const allowedTools = useMemo(
    () => targetSession?.allowed_tools ?? [],
    [targetSession]
  );

  useEffect(() => {
    if (allowedTools.length > 0 && !allowedTools.includes(toolName)) {
      setToolName(allowedTools[0]);
    }
  }, [allowedTools, toolName]);

  const tools = useMemo(
    () => Array.from(new Set(events.map((e) => e.tool_name))).sort(),
    [events]
  );

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((evt) => {
      if (decisionFilter !== "ALL" && evt.decision !== decisionFilter) return false;
      if (toolFilter !== "ALL" && evt.tool_name !== toolFilter) return false;
      if (!q) return true;
      return (
        evt.tool_name.toLowerCase().includes(q) ||
        evt.session_id.toLowerCase().includes(q) ||
        evt.event_type.toLowerCase().includes(q) ||
        (evt.reason_code ?? "").toLowerCase().includes(q)
      );
    });
  }, [events, search, decisionFilter, toolFilter]);

  const handlePropose = async () => {
    if (!authSession?.csrf_token || !targetSessionId) return;
    setProposing(true);
    setError(null);
    try {
      let toolArguments: Record<string, unknown>;
      if (toolName === "fs_write") {
        toolArguments = { path: pathArg, content: contentArg };
      } else if (toolName === "shell_exec") {
        toolArguments = {
          executable: executableArg.trim(),
          args: shellArgsArg.split(/\s+/).filter(Boolean),
        };
      } else {
        toolArguments = { path: pathArg };
      }
      const res = await sentinelApi.proposeTool(
        {
          session_id: targetSessionId,
          tool_name: toolName,
          arguments: toolArguments,
          rationale: "Dashboard runtime inspection test",
        },
        authSession.csrf_token
      );
      setProposalResult(res);
      await loadRuntime();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Tool proposal failed.");
    } finally {
      setProposing(false);
    }
  };

  const handleRunAgent = async () => {
    if (agentStatus === "submitting" || agentStatus === "running") return;
    if (!authSession?.csrf_token || !targetSessionId) return;
    const trimmedTask = agentTask.trim();
    if (!trimmedTask) {
      setAgentError("Please enter a task for the controlled agent.");
      return;
    }
    const clampedSteps = Math.min(20, Math.max(1, Number(maxSteps) || 10));
    const clampedTools = Math.min(20, Math.max(1, Number(maxToolCalls) || 10));

    setAgentStatus("submitting");
    setAgentError(null);
    setAgentResult(null);
    try {
      setAgentStatus("running");
      const res = await sentinelApi.runAgent(
        {
          session_id: targetSessionId,
          task: trimmedTask,
          max_steps: clampedSteps,
          max_tool_calls: clampedTools,
        },
        authSession.csrf_token
      );
      setAgentResult(res);
      if (res.state === "PAUSED_APPROVAL") {
        setAgentStatus("awaiting_approval");
      } else if (res.state === "COMPLETED") {
        setAgentStatus("completed");
      } else if (res.state === "BLOCKED") {
        const hasDeny = Object.values(res.audit_correlation ?? {}).some(
          (c) => String(c.decision ?? "").toUpperCase() === "DENY"
        );
        setAgentStatus(hasDeny ? "denied" : "blocked");
      } else {
        setAgentStatus("failed");
      }
      await loadRuntime();
    } catch (err) {
      setAgentStatus("failed");
      setAgentError(err instanceof ApiError ? err.message : "Agent execution failed.");
    }
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Runtime Monitoring</h1>
          <p className="page-subtitle">
            Inspect intercepted tool proposals, policy explanations, and execution outcomes.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => void loadRuntime()} disabled={loading}>
          <RefreshCw size={14} aria-hidden="true" />
          <span>{loading ? "Refreshing..." : "Refresh"}</span>
        </button>
      </div>

      {error ? <div className="alert alert-error">{error}</div> : null}

      {hasScope("tool:propose") ? (
        <div className="card">
          <h2 className="card-title" style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
            <Bot size={16} aria-hidden="true" />
            <span>Controlled Agent Task Runner</span>
          </h2>
          <p className="page-subtitle" style={{ marginBottom: "0.75rem" }}>
            Run a bounded agent task through <span className="mono">Orchestrator</span> &rarr;{" "}
            <span className="mono">SentinelGateway</span>.
          </p>
          <div className="form-grid" style={{ marginBottom: "0.75rem" }}>
            <label className="field">
              <span>Session</span>
              <select
                value={targetSessionId}
                onChange={(e) => setTargetSessionId(e.target.value)}
                disabled={agentStatus === "submitting" || agentStatus === "running"}
              >
                {sessions.map((s) => (
                  <option key={s.session_id} value={s.session_id}>
                    {s.subject_id} ({s.session_id.slice(0, 8)}...)
                  </option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Max Steps (1–20)</span>
              <input
                type="number"
                min={1}
                max={20}
                value={maxSteps}
                onChange={(e) => setMaxSteps(Number(e.target.value))}
                disabled={agentStatus === "submitting" || agentStatus === "running"}
              />
            </label>
            <label className="field">
              <span>Max Tool Calls (1–20)</span>
              <input
                type="number"
                min={1}
                max={20}
                value={maxToolCalls}
                onChange={(e) => setMaxToolCalls(Number(e.target.value))}
                disabled={agentStatus === "submitting" || agentStatus === "running"}
              />
            </label>
          </div>
          <label className="field" style={{ marginBottom: "0.75rem" }}>
            <span>Task</span>
            <textarea
              rows={2}
              value={agentTask}
              onChange={(e) => setAgentTask(e.target.value)}
              placeholder="e.g., Read README.md and summarize the project."
              disabled={agentStatus === "submitting" || agentStatus === "running"}
            />
          </label>
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void handleRunAgent()}
              disabled={
                agentStatus === "submitting" ||
                agentStatus === "running" ||
                !targetSessionId ||
                !agentTask.trim()
              }
            >
              {agentStatus === "submitting"
                ? "Submitting..."
                : agentStatus === "running"
                  ? "Running..."
                  : "Run Agent Task"}
            </button>
            <span className="badge mono">State: {agentStatus}</span>
          </div>

          {agentError ? <div className="alert alert-error" style={{ marginTop: "0.75rem" }}>{agentError}</div> : null}

          {agentResult ? (
            <div className="detail-panel" style={{ marginTop: "0.75rem" }}>
              <div className="detail-grid">
                <div>
                  <span className="detail-label">Orchestration State</span>
                  <span className="badge mono">{agentResult.state}</span>
                </div>
                <div>
                  <span className="detail-label">Steps / Tool Calls</span>
                  <span>
                    {agentResult.steps} / {agentResult.tool_call_count}
                  </span>
                </div>
              </div>

              {agentResult.state === "PAUSED_APPROVAL" && agentResult.pending_approval_id ? (
                <div className="alert" style={{ marginTop: "0.75rem", display: "flex", alignItems: "center", justifyContent: "space-between", gap: "0.75rem" }}>
                  <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                    <ShieldAlert size={16} aria-hidden="true" />
                    <span>
                      Approval required. Pending ID:{" "}
                      <span className="mono">{agentResult.pending_approval_id}</span>
                    </span>
                  </div>
                  <Link to="/approvals" className="btn btn-primary">
                    Review in Approvals
                  </Link>
                </div>
              ) : null}

              {agentResult.final_response ? (
                <div style={{ marginTop: "0.75rem" }}>
                  <div className="detail-label">Final Response</div>
                  <pre className="json-block">{agentResult.final_response}</pre>
                </div>
              ) : null}

              {agentResult.error ? (
                <div className="alert alert-error" style={{ marginTop: "0.75rem" }}>
                  {agentResult.error}
                </div>
              ) : null}

              {agentResult.tool_calls.length > 0 ? (
                <div style={{ marginTop: "0.75rem" }}>
                  <div className="detail-label">Tool Calls ({agentResult.tool_calls.length})</div>
                  <ul style={{ margin: "0.25rem 0 0 1.25rem", padding: 0 }}>
                    {agentResult.tool_calls.map((tc, idx) => (
                      <li key={`${tc.tool_name}-${idx}`} className="mono" style={{ fontSize: "0.85rem" }}>
                        {tc.tool_name}({JSON.stringify(tc.arguments)})
                        {tc.approval_id ? ` [approval: ${tc.approval_id}]` : ""}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {Object.keys(agentResult.audit_correlation).length > 0 ? (
                <div style={{ marginTop: "0.75rem" }}>
                  <div className="detail-label">Audit Correlation</div>
                  <pre className="json-block">
                    {JSON.stringify(agentResult.audit_correlation, null, 2)}
                  </pre>
                </div>
              ) : null}
            </div>
          ) : null}
        </div>
      ) : null}

      {hasScope("tool:propose") ? (
        <div className="card">
          <h2 className="card-title">
            <span>Propose Tool Call via SentinelGateway</span>
            <span className="badge badge-blue">Proposer Scope</span>
          </h2>
          <div className="toolbar">
            <select
              aria-label="Target session"
              className="select"
              value={targetSessionId}
              onChange={(e) => setTargetSessionId(e.target.value)}
            >
              {sessions.length === 0 ? (
                <option value="">Create an operator session first</option>
              ) : (
                sessions.map((s) => (
                  <option key={s.session_id} value={s.session_id}>
                    {s.session_id} ({s.subject_id}) · {s.role}
                    {s.active ? "" : " · inactive"}
                  </option>
                ))
              )}
            </select>
            <select
              aria-label="Tool name"
              className="select"
              value={toolName}
              onChange={(e) => setToolName(e.target.value)}
              disabled={allowedTools.length === 0}
            >
              {allowedTools.length === 0 ? (
                <option value="">No tools available</option>
              ) : (
                allowedTools.map((tool) => (
                  <option key={tool} value={tool}>
                    {tool}
                  </option>
                ))
              )}
            </select>
            {toolName === "shell_exec" ? (
              <>
                <input
                  aria-label="Executable"
                  className="input"
                  value={executableArg}
                  onChange={(e) => setExecutableArg(e.target.value)}
                  placeholder="Allowlisted executable"
                />
                <input
                  aria-label="Executable arguments"
                  className="input"
                  value={shellArgsArg}
                  onChange={(e) => setShellArgsArg(e.target.value)}
                  placeholder="Arguments (space separated)"
                />
              </>
            ) : (
              <input
                aria-label="Path argument"
                className="input"
                value={pathArg}
                onChange={(e) => setPathArg(e.target.value)}
                placeholder="Workspace path"
              />
            )}
            {toolName === "fs_write" ? (
              <input
                aria-label="File content"
                className="input"
                value={contentArg}
                onChange={(e) => setContentArg(e.target.value)}
                placeholder="Content to write"
              />
            ) : null}
            <button
              type="button"
              className="btn btn-primary"
              disabled={
                proposing ||
                !targetSessionId ||
                !allowedTools.includes(toolName) ||
                (toolName === "shell_exec" && !executableArg.trim())
              }
              onClick={() => void handlePropose()}
            >
              {proposing ? "Evaluating..." : "Submit Proposal"}
            </button>
          </div>
          {proposalResult ? (
            <div className="code-block">
              {`request_id=${proposalResult.request_id} · decision=${proposalResult.decision} · risk=${proposalResult.risk_level} · status=${proposalResult.execution_status}\n${proposalResult.explanation}`}
            </div>
          ) : null}
        </div>
      ) : null}

      <div className="card">
        <div className="row-between">
          <h2 className="card-title">
            <span>Intercepted Runtime Events ({filtered.length})</span>
          </h2>
          <div className="toolbar">
            <div className="toolbar">
              <Search size={14} aria-hidden="true" />
              <input
                aria-label="Search events"
                className="input"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search session, tool, reason..."
              />
            </div>
            <select
              aria-label="Filter by decision"
              className="select"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
            >
              <option value="ALL">All Decisions</option>
              <option value="ALLOW">ALLOW</option>
              <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
              <option value="BLOCK">BLOCK</option>
            </select>
            <select
              aria-label="Filter by tool"
              className="select"
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
            >
              <option value="ALL">All Tools</option>
              {tools.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Session</th>
                <th>Event</th>
                <th>Tool</th>
                <th>Decision</th>
                <th>Reason Code</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((evt) => (
                <tr
                  key={evt.event_id}
                  className="clickable"
                  onClick={() => setSelected(evt)}
                >
                  <td className="mono">{new Date(evt.timestamp).toLocaleString()}</td>
                  <td className="mono">{evt.session_id}</td>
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
                  <td className="mono">{evt.reason_code ?? "—"}</td>
                  <td>{evt.execution_status ?? "—"}</td>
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
              <h2 className="page-title">Event Inspection</h2>
              <button
                type="button"
                className="btn"
                onClick={() => setSelected(null)}
                aria-label="Close drawer"
              >
                <X size={16} />
              </button>
            </div>
            <div className="stack-sm">
              <div className="text-secondary">Event ID: <span className="mono">{selected.event_id}</span></div>
              <div className="text-secondary">Session ID: <span className="mono">{selected.session_id}</span></div>
              <div className="text-secondary">Request ID: <span className="mono">{selected.request_id}</span></div>
              <div className="text-secondary">Tool: <span className="mono">{selected.tool_name}</span></div>
              <div className="text-secondary">Reason Code: <span className="mono">{selected.reason_code ?? "—"}</span></div>
            </div>
            <div>
              <div className="form-label">Redacted Event Details</div>
              <pre className="code-block">{JSON.stringify(selected.details, null, 2)}</pre>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
