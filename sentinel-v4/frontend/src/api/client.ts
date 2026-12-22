import type {
  AgentRunRequest,
  AgentRunResponse,
  ApprovalListResponse,
  ApprovalResponse,
  AuditListResponse,
  AuditVerifyResponse,
  BrowserLogoutResponse,
  BrowserSessionResponse,
  ErrorResponse,
  HealthResponse,
  ReadinessResponse,
  SessionListResponse,
  SessionResponse,
  ToolProposalResponse,
} from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Centralized Sentinel V4 API client.
 *
 * Security invariant: Never stores bearer credentials or CSRF tokens in
 * localStorage/sessionStorage. Browser auth uses HttpOnly cookies + in-memory CSRF.
 */
class SentinelApiClient {
  private readonly baseUrl: string;
  private onUnauthorized?: () => void;

  constructor(baseUrl = "") {
    this.baseUrl = baseUrl;
  }

  setUnauthorizedHandler(handler: () => void) {
    this.onUnauthorized = handler;
  }

  private async request<T>(
    path: string,
    options?: RequestInit & { csrfToken?: string | null; suppressUnauthorizedHook?: boolean }
  ): Promise<T> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (options?.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options?.csrfToken) {
      headers["X-CSRF-Token"] = options.csrfToken;
    }

    const response = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      credentials: "include",
      headers: {
        ...headers,
        ...(options?.headers as Record<string, string> | undefined),
      },
    });

    if (!response.ok) {
      let code = `HTTP_${response.status}`;
      let message = `Request failed (${response.status})`;
      try {
        const errBody = (await response.json()) as Partial<ErrorResponse>;
        if (errBody.code) code = errBody.code;
        if (errBody.error) message = errBody.error;
      } catch {
        // Keep generic message
      }
      if (response.status === 401 && !options?.suppressUnauthorizedHook) {
        this.onUnauthorized?.();
      }
      throw new ApiError(response.status, code, message);
    }

    return (await response.json()) as T;
  }

  getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>("/health", { suppressUnauthorizedHook: true });
  }

  getReadiness(): Promise<ReadinessResponse> {
    return this.request<ReadinessResponse>("/health/ready", { suppressUnauthorizedHook: true });
  }

  login(username: string, password: string): Promise<BrowserSessionResponse> {
    return this.request<BrowserSessionResponse>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
      suppressUnauthorizedHook: true,
    });
  }

  logout(csrfToken: string): Promise<BrowserLogoutResponse> {
    return this.request<BrowserLogoutResponse>("/api/v1/auth/logout", {
      method: "POST",
      csrfToken,
      suppressUnauthorizedHook: true,
    });
  }

  getBrowserSession(): Promise<BrowserSessionResponse> {
    return this.request<BrowserSessionResponse>("/api/v1/auth/session", {
      suppressUnauthorizedHook: true,
    });
  }

  listSessions(params?: { limit?: number; offset?: number }): Promise<SessionListResponse> {
    const qs = new URLSearchParams();
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const query = qs.toString() ? `?${qs.toString()}` : "";
    return this.request<SessionListResponse>(`/api/v1/sessions${query}`);
  }

  createSession(subjectId: string, csrfToken: string): Promise<SessionResponse> {
    return this.request<SessionResponse>("/api/v1/sessions", {
      method: "POST",
      csrfToken,
      body: JSON.stringify({ subject_id: subjectId, role: "operator" }),
    });
  }

  revokeSession(sessionId: string, csrfToken: string): Promise<SessionResponse> {
    return this.request<SessionResponse>(
      `/api/v1/sessions/${encodeURIComponent(sessionId)}/revoke`,
      {
        method: "POST",
        csrfToken,
      }
    );
  }

  proposeTool(
    payload: {
      session_id: string;
      tool_name: string;
      arguments: Record<string, unknown>;
      approval_id?: string | null;
      rationale?: string | null;
    },
    csrfToken: string
  ): Promise<ToolProposalResponse> {
    return this.request<ToolProposalResponse>("/api/v1/tools/propose", {
      method: "POST",
      csrfToken,
      body: JSON.stringify(payload),
    });
  }

  runAgent(
    payload: AgentRunRequest,
    csrfToken: string
  ): Promise<AgentRunResponse> {
    return this.request<AgentRunResponse>("/api/v1/agent/run", {
      method: "POST",
      csrfToken,
      body: JSON.stringify(payload),
    });
  }

  listApprovals(params?: {
    status?: string;
    limit?: number;
    offset?: number;
  }): Promise<ApprovalListResponse> {
    const qs = new URLSearchParams();
    if (params?.status && params.status !== "ALL") qs.set("status", params.status);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const query = qs.toString() ? `?${qs.toString()}` : "";
    return this.request<ApprovalListResponse>(`/api/v1/approvals${query}`);
  }

  approveRequest(
    approvalId: string,
    comment: string | undefined,
    csrfToken: string
  ): Promise<ApprovalResponse> {
    return this.request<ApprovalResponse>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/approve`,
      {
        method: "POST",
        csrfToken,
        body: JSON.stringify(comment ? { comment } : {}),
      }
    );
  }

  rejectRequest(
    approvalId: string,
    comment: string | undefined,
    csrfToken: string
  ): Promise<ApprovalResponse> {
    return this.request<ApprovalResponse>(
      `/api/v1/approvals/${encodeURIComponent(approvalId)}/reject`,
      {
        method: "POST",
        csrfToken,
        body: JSON.stringify(comment ? { comment } : {}),
      }
    );
  }

  listAuditEvents(params?: {
    session_id?: string;
    decision?: string;
    event_type?: string;
    limit?: number;
    offset?: number;
  }): Promise<AuditListResponse> {
    const qs = new URLSearchParams();
    if (params?.session_id) qs.set("session_id", params.session_id);
    if (params?.decision && params.decision !== "ALL") qs.set("decision", params.decision);
    if (params?.event_type) qs.set("event_type", params.event_type);
    if (params?.limit !== undefined) qs.set("limit", String(params.limit));
    if (params?.offset !== undefined) qs.set("offset", String(params.offset));
    const query = qs.toString() ? `?${qs.toString()}` : "";
    return this.request<AuditListResponse>(`/api/v1/audit/events${query}`);
  }

  verifyAuditChain(): Promise<AuditVerifyResponse> {
    return this.request<AuditVerifyResponse>("/api/v1/audit/verify");
  }
}

export const sentinelApi = new SentinelApiClient();
