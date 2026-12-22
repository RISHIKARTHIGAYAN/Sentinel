import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, sentinelApi } from "../../api/client";
import type { ApprovalResponse } from "../../api/types";
import { useAuth } from "../../context/AuthContext";
import { ApprovalsPage } from "../ApprovalsPage";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    sentinelApi: {
      listApprovals: vi.fn(),
      approveRequest: vi.fn(),
      rejectRequest: vi.fn(),
      proposeTool: vi.fn(),
    },
  };
});

vi.mock("../../context/AuthContext", () => ({
  useAuth: vi.fn(),
}));

const pendingApproval: ApprovalResponse = {
  approval_id: "apr-001",
  request_id: "req-001",
  request_hash: "hash-001",
  session_id: "sess-001",
  tool_name: "fs_write",
  arguments: { path: "note.txt" },
  reason: "requires approval",
  consumed_at: null,
  status: "PENDING",
  created_at: "2026-01-01T00:00:00Z",
  expires_at: "2026-01-01T01:00:00Z",
  decided_at: null,
  decided_by: null,
};

const approvedItem: ApprovalResponse = {
  ...pendingApproval,
  approval_id: "apr-002",
  status: "APPROVED",
  decided_at: "2026-01-01T00:05:00Z",
  decided_by: "sentinel_approver",
};

describe("ApprovalsPage", () => {
  beforeEach(() => {
    vi.mocked(useAuth).mockReturnValue({
      session: {
        authenticated: true,
        username: "sentinel_approver",
        principal_id: "sentinel_approver",
        scopes: ["approval:decide"],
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
  });

  it("hides decision controls and shows proposer notice when lacking approval:decide scope", async () => {
    vi.mocked(useAuth).mockReturnValue({
      session: {
        authenticated: true,
        username: "sentinel_admin",
        principal_id: "sentinel_admin",
        scopes: ["proposal:write"],
        expires_at: "2099-01-01T00:00:00Z",
        csrf_token: "csrf",
      },
      loading: false,
      expiredNotice: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshSession: vi.fn(),
      hasScope: () => false,
    });
    vi.mocked(sentinelApi.listApprovals).mockResolvedValueOnce({
      items: [pendingApproval],
      total: 1,
      limit: 100,
      offset: 0,
    });

    render(<ApprovalsPage />);

    await waitFor(() => expect(screen.getByText("apr-001")).toBeInTheDocument());
    expect(screen.getByText(/Signed in as/i)).toBeInTheDocument();
    expect(screen.getByText(/sentinel_approver/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^Approve$/i })).toBeDisabled();
    expect(screen.getByRole("button", { name: /^Reject$/i })).toBeDisabled();
  });

  it("allows approver to confirm approval and execute approved request", async () => {
    vi.mocked(sentinelApi.listApprovals)
      .mockResolvedValueOnce({ items: [pendingApproval], total: 1, limit: 100, offset: 0 })
      .mockResolvedValueOnce({ items: [approvedItem], total: 1, limit: 100, offset: 0 })
      .mockResolvedValueOnce({ items: [approvedItem], total: 1, limit: 100, offset: 0 });
    vi.mocked(sentinelApi.approveRequest).mockResolvedValueOnce(approvedItem);
    vi.mocked(sentinelApi.proposeTool).mockResolvedValueOnce({
      request_id: "req-001",
      decision: "ALLOW",
      reason_code: "ALLOWED",
      explanation: "ok",
      risk_level: "LOW",
      execution_status: "SUCCESS",
      output: "ok",
      error: null,
      approval_id: "apr-002",
    });

    render(<ApprovalsPage />);

    await waitFor(() => expect(screen.getByText("apr-001")).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /^Approve$/i }));

    expect(screen.getByText(/Confirm Approval/i)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /Confirm Approve/i }));

    await waitFor(() => expect(sentinelApi.approveRequest).toHaveBeenCalledWith("apr-001", undefined, "csrf"));
    await waitFor(() => expect(screen.getAllByText("apr-002").length).toBeGreaterThan(0));

    fireEvent.click(screen.getByRole("button", { name: /^Execute$/i }));
    await waitFor(() => {
      expect(screen.getByText(/decision=ALLOW/i)).toBeInTheDocument();
    });
  });

  it("displays API error and does not show misleading success message on failure", async () => {
    vi.mocked(sentinelApi.listApprovals).mockResolvedValueOnce({
      items: [approvedItem],
      total: 1,
      limit: 100,
      offset: 0,
    });
    vi.mocked(sentinelApi.proposeTool).mockRejectedValueOnce(
      new ApiError(403, "Execution denied by policy", "Execution denied by policy"),
    );

    render(<ApprovalsPage />);

    await waitFor(() => expect(screen.getAllByText("apr-002").length).toBeGreaterThan(0));
    fireEvent.click(screen.getByRole("button", { name: /^Execute$/i }));

    await waitFor(() => {
      expect(screen.getByText("Execution denied by policy")).toBeInTheDocument();
    });
    expect(screen.queryByText(/Execution succeeded/i)).not.toBeInTheDocument();
  });
});
