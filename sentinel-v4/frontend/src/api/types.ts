export type DecisionType = "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type ApprovalStatus =
  | "PENDING"
  | "APPROVED"
  | "REJECTED"
  | "DENIED"
  | "EXPIRED"
  | "CONSUMED";
export type ExecutionStatus =
  | "SUCCESS"
  | "BLOCKED"
  | "PENDING_APPROVAL"
  | "ERROR"
  | "TIMEOUT";

export interface HealthResponse {
  status: "ok";
  service: string;
  version: string;
}

export interface ReadinessResponse {
  status: "ready" | "not_ready";
  database_ready: boolean;
  schema_version: number | null;
  audit_chain_valid: boolean;
  audit_events_count: number;
  detail: string | null;
}

export interface BrowserSessionResponse {
  authenticated: boolean;
  username: string;
  principal_id: "proposer" | "approver" | string;
  scopes: string[];
  csrf_token: string;
  expires_at: string;
}

export interface BrowserLogoutResponse {
  logged_out: boolean;
}

export interface SessionResponse {
  session_id: string;
  subject_id: string;
  role: string;
  owner_principal: string;
  workspace_root: string;
  allowed_tools: string[];
  tainted: boolean;
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  elevated: boolean;
  elevated_by: string | null;
  elevated_at: string | null;
  active: boolean;
}

export interface SessionListResponse {
  items: SessionResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface ToolProposalResponse {
  request_id: string;
  decision: DecisionType;
  risk_level: RiskLevel;
  reason_code: string;
  explanation: string;
  approval_id: string | null;
  execution_status: ExecutionStatus;
  output: unknown;
  error: string | null;
}

export interface ApprovalResponse {
  approval_id: string;
  request_id: string;
  request_hash: string;
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  reason: string;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  decided_by: string | null;
  consumed_at: string | null;
}

export interface ApprovalListResponse {
  items: ApprovalResponse[];
  total: number;
  limit: number;
  offset: number;
}

export interface AuditEventResponse {
  seq: number | null;
  event_id: string;
  timestamp: string;
  session_id: string;
  request_id: string;
  event_type: string;
  tool_name: string;
  decision: DecisionType | null;
  reason_code: string | null;
  execution_status: ExecutionStatus | null;
  details: Record<string, unknown>;
  prev_hash: string | null;
  entry_hash: string | null;
}

export interface AuditListResponse {
  items: AuditEventResponse[];
  total: number;
  limit: number;
  offset: number;
}

export type CheckpointStatus =
  | "verified"
  | "behind"
  | "ahead_of_db"
  | "hash_mismatch"
  | "missing"
  | "invalid"
  | "empty"
  | "not_applicable";

export interface AuditVerifyResponse {
  valid: boolean;
  checked_events: number;
  broken_sequence_number: number | null;
  checkpoint_status: CheckpointStatus;
  checkpoint_seq: number | null;
  chain_head_seq: number | null;
  reason: string | null;
  historical_completeness_known: boolean;
  legacy_initialized: boolean;
}

export interface ErrorResponse {
  error: string;
  code: string;
}

export interface AgentRunRequest {
  session_id: string;
  task: string;
  max_steps?: number;
  max_tool_calls?: number;
}

export interface AgentRunToolCall {
  tool_name: string;
  arguments: Record<string, unknown>;
  rationale: string | null;
  approval_id: string | null;
}

export type AgentOrchestrationState =
  | "COMPLETED"
  | "PAUSED_APPROVAL"
  | "BLOCKED"
  | "ERROR"
  | "TIMED_OUT"
  | "CANCELLED";

export interface AgentRunResponse {
  state: AgentOrchestrationState | string;
  final_response: string | null;
  pending_approval_id: string | null;
  tool_calls: AgentRunToolCall[];
  audit_correlation: Record<string, Record<string, unknown>>;
  steps: number;
  tool_call_count: number;
  error: string | null;
}
