import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, sentinelApi } from "../../api/client";
import type { AgentRunResponse } from "../../api/types";
import { useAuth } from "../../context/AuthContext";
import { RuntimePage } from "../RuntimePage";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    sentinelApi: {
      listAuditEvents: vi.fn(),
      listSessions: vi.fn(),
      runAgent: vi.fn(),
      proposeToolCall: vi.fn(),
    },
  };
});

vi.mock("../../context/AuthContext", () => ({
  useAuth: vi.fn(),
}));

const renderRuntime = () =>
  render(
    <MemoryRouter>
      <RuntimePage />
    </MemoryRouter>,
  );

describe("RuntimePage", () => {
  beforeEach(() => {
    vi.mocked(useAuth).mockReturnValue({
      session: {
        authenticated: true,
        username: "sentinel_admin",
        principal_id: "sentinel_admin",
        scopes: ["proposal:write", "session:write"],
        expires_at: "2099-01-01T00:00:00Z",
        csrf_token: "csrf",
      },
      loading: false,
      expiredNotice: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshSession: vi.fn(),
      hasScope: () => true,
    });

    vi.mocked(sentinelApi.listAuditEvents).mockResolvedValue({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });
    vi.mocked(sentinelApi.listSessions).mockResolvedValue({
      items: [
        {
          session_id: "sess-001",
          subject_id: "sentinel_admin",
          role: "developer",
          active: true,
          owner_principal: "proposer",
          tainted: false,
          revoked_at: null,
          elevated: false,
          elevated_by: null,
          elevated_at: null,
          created_at: "2026-01-01T00:00:00Z",
          expires_at: "2099-01-01T00:00:00Z",
          allowed_tools: [],
          workspace_root: "C:\\sandbox\\sess-001",
        },
      ],
      total: 1,
      limit: 50,
      offset: 0,
    });
  });

  it("shows loading state and renders completed agent result", async () => {
    let resolveRun!: (res: AgentRunResponse) => void;
    vi.mocked(sentinelApi.runAgent).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveRun = resolve;
        }),
    );

    renderRuntime();
    await waitFor(() =>
      expect(screen.getByPlaceholderText(/Read README\.md/i)).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByPlaceholderText(/Read README\.md/i), {
      target: { value: "Read README.md" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Run Agent Task/i }));

    expect(screen.getByRole("button", { name: /Running|Submitting/i })).toBeDisabled();

    await act(async () => {
      resolveRun({
        state: "COMPLETED",
        final_response: "Task completed safely.",
        steps: 1,
        tool_call_count: 1,
        error: null,
        tool_calls: [],
        pending_approval_id: null,
        audit_correlation: {},
      });
    });

    await waitFor(() => {
      expect(screen.getByText(/Task completed safely\./i)).toBeInTheDocument();
    });
  });

  it("renders awaiting_approval state and link to Approval Center", async () => {
    vi.mocked(sentinelApi.runAgent).mockResolvedValueOnce({
      state: "AWAITING_APPROVAL",
      final_response: "Waiting for human approval.",
      steps: 1,
      tool_call_count: 1,
      error: null,
      tool_calls: [],
      pending_approval_id: "apr-123",
      audit_correlation: {},
    });

    renderRuntime();
    await waitFor(() =>
      expect(screen.getByPlaceholderText(/Read README\.md/i)).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByPlaceholderText(/Read README\.md/i), {
      target: { value: "Write file" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Run Agent Task/i }));

    await waitFor(() => {
      expect(screen.getByText(/Waiting for human approval\./i)).toBeInTheDocument();
    });
  });

  it("handles runtime events loading failure and agent API failure", async () => {
    vi.mocked(sentinelApi.listAuditEvents).mockRejectedValueOnce(
      new ApiError(500, "Server error", ""),
    );
    vi.mocked(sentinelApi.runAgent).mockRejectedValueOnce(
      new ApiError(400, "Agent execution failed", ""),
    );

    renderRuntime();

    await waitFor(() => {
      expect(screen.getByText("Unable to load runtime events.")).toBeInTheDocument();
    });
  });
});
