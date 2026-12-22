import { useCallback, useEffect, useMemo, useState } from "react";
import { RefreshCw, ShieldCheck, X } from "lucide-react";
import { sentinelApi } from "../api/client";
import type { AuditEventResponse, AuditVerifyResponse, CheckpointStatus } from "../api/types";
import { useAuth } from "../context/AuthContext";

const CHECKPOINT_STATUS_LABELS: Record<CheckpointStatus, string> = {
  verified: "Verified",
  behind: "Behind SQLite Head",
  ahead_of_db: "Ahead of Database",
  hash_mismatch: "Hash Mismatch",
  missing: "Missing",
  invalid: "Invalid",
  empty: "Empty",
  not_applicable: "Not Applicable",
};

function getCheckpointExplanation(v: AuditVerifyResponse): string {
  if (v.reason) {
    return v.reason;
  }
  switch (v.checkpoint_status) {
    case "verified":
      return "External checkpoint matches the SQLite audit chain head.";
    case "behind":
      return "SQLite audit chain has newer events than the external checkpoint. Explicit checkpoint recovery may be required.";
    case "ahead_of_db":
      return "External checkpoint is ahead of the SQLite database. Trailing audit records may have been deleted or rolled back.";
    case "hash_mismatch":
      return "External checkpoint hash does not match the SQLite audit record at the checkpointed sequence.";
    case "missing":
      return "External audit checkpoint is missing for a non-empty audit chain.";
    case "invalid":
      return "External audit checkpoint failed integrity or signature validation.";
    case "empty":
      return "Audit chain is empty and no external checkpoint is required yet.";
    case "not_applicable":
      return "External checkpoint verification is not enabled for this configuration.";
  }
}

export function AuditPage() {
  const { hasScope } = useAuth();
  const canVerify = hasScope("audit:verify");

  const [events, setEvents] = useState<AuditEventResponse[]>([]);
  const [decisionFilter, setDecisionFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<AuditEventResponse | null>(null);
  const [verification, setVerification] = useState<AuditVerifyResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await sentinelApi.listAuditEvents({
        decision: decisionFilter,
        limit: 100,
      });
      setEvents(res.items);
    } catch {
      setError("Failed to load audit events.");
    } finally {
      setLoading(false);
    }
  }, [decisionFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const handleVerify = async () => {
    setVerifying(true);
    setError(null);
    try {
      const res = await sentinelApi.verifyAuditChain();
      setVerification(res);
    } catch {
      setError("Audit verification failed or requires approver scope.");
    } finally {
      setVerifying(false);
    }
  };

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return events;
    return events.filter(
      (evt) =>
        evt.event_type.toLowerCase().includes(q) ||
        evt.session_id.toLowerCase().includes(q) ||
        evt.tool_name.toLowerCase().includes(q) ||
        (evt.entry_hash ?? "").toLowerCase().includes(q)
    );
  }, [events, search]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit Explorer</h1>
          <p className="page-subtitle">
            Tamper-evident SHA-256 hash-chained audit trail with live chain verification.
          </p>
        </div>
        <div className="toolbar">
          <input
            aria-label="Search audit events"
            className="input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search event, session, hash..."
          />
          <select
            aria-label="Filter by decision"
            value={decisionFilter}
            onChange={(e) => setDecisionFilter(e.target.value)}
            className="select"
          >
            <option value="ALL">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
            <option value="BLOCK">BLOCK</option>
          </select>
          <button type="button" className="btn" onClick={() => void loadEvents()} disabled={loading}>
            <RefreshCw size={14} aria-hidden="true" />
            <span>Refresh</span>
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void handleVerify()}
            disabled={!canVerify || verifying}
            title={canVerify ? "Verify SHA-256 chain" : "Approver credential required"}
          >
            <ShieldCheck size={14} aria-hidden="true" />
            <span>{verifying ? "Verifying..." : "Verify Chain"}</span>
          </button>
        </div>
      </div>

      {!canVerify ? (
        <div className="alert alert-info">
          Full hash-chain verification (<span className="mono">/api/v1/audit/verify</span>) requires
          an <strong>approver</strong> session. Proposer sessions view scoped audit events only.
        </div>
      ) : null}

      {verification ? (
        <div className="stack-sm">
          <div
            className={`alert ${verification.valid ? "alert-success" : "alert-error"}`}
            role="status"
          >
            <div>
              {verification.valid
                ? `VERIFIED: ${verification.checked_events} persisted audit events form an unbroken SHA-256 hash chain.`
                : `INTEGRITY FAILURE: Audit verification failed at sequence #${verification.broken_sequence_number ?? "?"} (${verification.checked_events} checked).`}
            </div>
            <div className="text-secondary" style={{ marginTop: "0.35rem" }}>
              External Checkpoint:{" "}
              <strong>{CHECKPOINT_STATUS_LABELS[verification.checkpoint_status]}</strong>
              {" · "}
              Checkpoint Seq:{" "}
              <span className="mono">{verification.checkpoint_seq ?? "—"}</span>
              {" · "}
              SQLite Head Seq:{" "}
              <span className="mono">{verification.chain_head_seq ?? "—"}</span>
            </div>
            <div className="text-secondary" style={{ marginTop: "0.25rem" }}>
              {getCheckpointExplanation(verification)}
            </div>
          </div>

          {verification.legacy_initialized || !verification.historical_completeness_known ? (
            <div className="alert alert-info" role="note">
              <strong>Historical Completeness Notice:</strong>{" "}
              {verification.legacy_initialized
                ? "The external checkpoint was initialized from an existing audit chain. A valid hash chain alone does not independently prove historical completeness prior to checkpoint initialization."
                : "Historical completeness cannot be independently established from the current checkpoint state."}
            </div>
          ) : null}
        </div>
      ) : null}

      {error ? <div className="alert alert-error">{error}</div> : null}

      <div className="card">
        <h2 className="card-title">
          <span>Hash-Chained Audit Events ({filtered.length})</span>
          <span className="badge badge-blue">SQLite WAL + SYNC FULL</span>
        </h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Seq</th>
                <th>Event Type</th>
                <th>Session</th>
                <th>Tool</th>
                <th>Decision</th>
                <th>Prev Hash</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {loading ? (
                <tr>
                  <td colSpan={7} className="text-secondary">
                    Loading audit events...
                  </td>
                </tr>
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="text-secondary">
                    No audit events found.
                  </td>
                </tr>
              ) : (
                filtered.map((evt) => (
                  <tr
                    key={evt.event_id}
                    className="clickable"
                    onClick={() => setSelected(evt)}
                  >
                    <td className="mono">#{evt.seq ?? "—"}</td>
                    <td className="mono">{evt.event_type}</td>
                    <td className="mono">{evt.session_id}</td>
                    <td className="mono">{evt.tool_name}</td>
                    <td>{evt.decision ?? "—"}</td>
                    <td className="mono">{evt.prev_hash ? `${evt.prev_hash.slice(0, 12)}…` : "—"}</td>
                    <td className="mono">{evt.entry_hash ? `${evt.entry_hash.slice(0, 12)}…` : "—"}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected ? (
        <div className="drawer-backdrop" onClick={() => setSelected(null)}>
          <div className="drawer-panel" onClick={(e) => e.stopPropagation()}>
            <div className="row-between">
              <h2 className="page-title">Audit Event #{selected.seq ?? "—"}</h2>
              <button type="button" className="btn" onClick={() => setSelected(null)}>
                <X size={16} />
              </button>
            </div>
            <div className="stack-sm">
              <div className="text-secondary">Event ID: <span className="mono">{selected.event_id}</span></div>
              <div className="text-secondary">Timestamp: <span className="mono">{selected.timestamp}</span></div>
              <div className="text-secondary">Previous Hash:</div>
              <div className="code-block">{selected.prev_hash ?? "—"}</div>
              <div className="text-secondary">Entry Hash:</div>
              <div className="code-block">{selected.entry_hash ?? "—"}</div>
              <div className="text-secondary">Redacted Details:</div>
              <pre className="code-block">{JSON.stringify(selected.details, null, 2)}</pre>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
