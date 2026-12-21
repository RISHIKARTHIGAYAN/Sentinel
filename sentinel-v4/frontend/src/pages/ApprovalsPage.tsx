import { useCallback, useEffect, useState } from "react";
import { Check, Play, RefreshCw, X } from "lucide-react";
import { ApiError, sentinelApi } from "../api/client";
import type { ApprovalResponse } from "../api/types";
import { useAuth } from "../context/AuthContext";

export function ApprovalsPage() {
  const { session: authSession, hasScope } = useAuth();
  const canDecide = hasScope("approval:decide");
  const canPropose = hasScope("tool:propose");

  const [statusFilter, setStatusFilter] = useState("ALL");
  const [approvals, setApprovals] = useState<ApprovalResponse[]>([]);
  const [selected, setSelected] = useState<ApprovalResponse | null>(null);
  const [confirmAction, setConfirmAction] = useState<{
    approval: ApprovalResponse;
    action: "approve" | "reject";
  } | null>(null);
  const [comment, setComment] = useState("");
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [executingId, setExecutingId] = useState<string | null>(null);
  const [executionMessage, setExecutionMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadApprovals = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.listApprovals({ status: statusFilter, limit: 100 });
      setApprovals(res.items);
    } catch {
      setError("Failed to load approval requests.");
    } finally {
      setLoading(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    void loadApprovals();
  }, [loadApprovals]);

  const executeDecision = async () => {
    if (!confirmAction || !authSession?.csrf_token) return;
    setSubmitting(true);
    setError(null);
    try {
      const updated =
        confirmAction.action === "approve"
          ? await sentinelApi.approveRequest(
              confirmAction.approval.approval_id,
              comment.trim() || undefined,
              authSession.csrf_token
            )
          : await sentinelApi.rejectRequest(
              confirmAction.approval.approval_id,
              comment.trim() || undefined,
              authSession.csrf_token
            );
      setConfirmAction(null);
      setComment("");
      setSelected(updated);
      await loadApprovals();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Approval transition failed.");
    } finally {
      setSubmitting(false);
    }
  };

  const executeApproved = async (req: ApprovalResponse) => {
    if (!authSession?.csrf_token) return;
    setExecutingId(req.approval_id);
    setExecutionMessage(null);
    setError(null);
    try {
      const result = await sentinelApi.proposeTool(
        {
          session_id: req.session_id,
          tool_name: req.tool_name,
          arguments: req.arguments,
          approval_id: req.approval_id,
          rationale: "Execute approved request from dashboard",
        },
        authSession.csrf_token
      );
      setExecutionMessage(
        `request_id=${result.request_id} · decision=${result.decision} · status=${result.execution_status}`
      );
      await loadApprovals();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Approved request execution failed.");
    } finally {
      setExecutingId(null);
    }
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Approval Center</h1>
          <p className="page-subtitle">
            Human-in-the-loop authorization bound to exact session, tool, and argument hashes.
          </p>
        </div>
        <div className="toolbar">
          <select
            aria-label="Filter approvals by status"
            className="select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
          >
            <option value="ALL">All States</option>
            <option value="PENDING">PENDING</option>
            <option value="APPROVED">APPROVED</option>
            <option value="REJECTED">REJECTED</option>
            <option value="EXPIRED">EXPIRED</option>
            <option value="CONSUMED">CONSUMED</option>
          </select>
          <button type="button" className="btn" onClick={() => void loadApprovals()} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {!canDecide ? (
        <div className="alert alert-info">
          Signed in as <strong>proposer</strong>. Proposer sessions cannot approve or reject
          requests; sign in with an approver account (such as{" "}
          <span className="mono">sentinel_approver</span>) to decide.
        </div>
      ) : null}

      {error ? <div className="alert alert-error">{error}</div> : null}
      {executionMessage ? <div className="alert alert-info">{executionMessage}</div> : null}

      <div className="card">
        <h2 className="card-title">
          <span>Approval Requests ({approvals.length})</span>
          <span className="badge badge-blue">Single-Use SHA-256 Bound</span>
        </h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Approval ID</th>
                <th>Session</th>
                <th>Tool</th>
                <th>Status</th>
                <th>Decided By</th>
                <th>Expires</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {approvals.map((req) => (
                <tr
                  key={req.approval_id}
                  className="clickable"
                  onClick={() => setSelected(req)}
                >
                  <td className="mono">{req.approval_id}</td>
                  <td className="mono">{req.session_id}</td>
                  <td className="mono">{req.tool_name}</td>
                  <td>
                    <span
                      className={`badge ${
                        req.status === "PENDING"
                          ? "badge-amber"
                          : req.status === "APPROVED" || req.status === "CONSUMED"
                          ? "badge-green"
                          : "badge-red"
                      }`}
                    >
                      {req.status}
                    </span>
                  </td>
                  <td className="mono">{req.decided_by ?? "—"}</td>
                  <td className="mono">{new Date(req.expires_at).toLocaleString()}</td>
                  <td onClick={(e) => e.stopPropagation()}>
                    <div className="toolbar">
                      <button
                        type="button"
                        className="btn btn-success"
                        disabled={!canDecide || req.status !== "PENDING"}
                        onClick={() => setConfirmAction({ approval: req, action: "approve" })}
                      >
                        <Check size={13} aria-hidden="true" />
                        <span>Approve</span>
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger"
                        disabled={!canDecide || req.status !== "PENDING"}
                        onClick={() => setConfirmAction({ approval: req, action: "reject" })}
                      >
                        <X size={13} aria-hidden="true" />
                        <span>Reject</span>
                      </button>
                      {canPropose && req.status === "APPROVED" ? (
                        <button
                          type="button"
                          className="btn btn-primary"
                          disabled={executingId === req.approval_id}
                          onClick={() => void executeApproved(req)}
                        >
                          <Play size={13} aria-hidden="true" />
                          <span>
                            {executingId === req.approval_id ? "Executing..." : "Execute"}
                          </span>
                        </button>
                      ) : null}
                    </div>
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
              <h2 className="page-title">Approval Request Details</h2>
              <button type="button" className="btn" onClick={() => setSelected(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="stack-sm">
              <div className="text-secondary">Approval ID: <span className="mono">{selected.approval_id}</span></div>
              <div className="text-secondary">Session ID: <span className="mono">{selected.session_id}</span></div>
              <div className="text-secondary">Tool: <span className="mono">{selected.tool_name}</span></div>
              <div className="text-secondary">Status: <span className="mono">{selected.status}</span></div>
              <div className="text-secondary">Reason: {selected.reason}</div>
              <div className="text-secondary">Request Hash:</div>
              <div className="code-block">{selected.request_hash}</div>
              <div className="text-secondary">Bound Arguments:</div>
              <pre className="code-block">{JSON.stringify(selected.arguments, null, 2)}</pre>
              {canPropose && selected.status === "APPROVED" ? (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={executingId === selected.approval_id}
                  onClick={() => void executeApproved(selected)}
                >
                  <Play size={13} aria-hidden="true" />
                  <span>
                    {executingId === selected.approval_id
                      ? "Executing..."
                      : "Execute Approved Request"}
                  </span>
                </button>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {confirmAction ? (
        <div className="modal-backdrop" onClick={() => setConfirmAction(null)}>
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <h2 className="page-title">
              Confirm {confirmAction.action === "approve" ? "Approval" : "Rejection"}
            </h2>
            <p className="text-secondary">
              You are about to <strong>{confirmAction.action}</strong> tool{" "}
              <span className="mono">{confirmAction.approval.tool_name}</span> for session{" "}
              <span className="mono">{confirmAction.approval.session_id}</span>. Your server-side
              identity (<span className="mono">approver</span>) will be recorded in the audit log.
            </p>
            <div className="form-field">
              <label htmlFor="approval-comment" className="form-label">
                Review Note (Optional)
              </label>
              <input
                id="approval-comment"
                className="input"
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="Reason or ticket reference..."
              />
            </div>
            <div className="toolbar">
              <button
                type="button"
                className="btn"
                onClick={() => setConfirmAction(null)}
                disabled={submitting}
              >
                Cancel
              </button>
              <button
                type="button"
                className={`btn ${confirmAction.action === "approve" ? "btn-success" : "btn-danger"}`}
                onClick={() => void executeDecision()}
                disabled={submitting}
              >
                {submitting ? "Submitting..." : `Confirm ${confirmAction.action}`}
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
