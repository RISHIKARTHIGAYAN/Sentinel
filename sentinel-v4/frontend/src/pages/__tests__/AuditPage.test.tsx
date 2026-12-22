import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, sentinelApi } from "../../api/client";
import type { AuditEventResponse } from "../../api/types";
import { useAuth } from "../../context/AuthContext";
import { AuditPage } from "../AuditPage";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    sentinelApi: {
      listAuditEvents: vi.fn(),
      verifyAuditChain: vi.fn(),
    },
  };
});

vi.mock("../../context/AuthContext", () => ({
  useAuth: vi.fn(),
}));

const sampleEvents: AuditEventResponse[] = [
  {
    event_id: "evt-1",
    seq: 1,
    timestamp: "2026-01-01T00:00:00Z",
    event_type: "tool_proposal",
    session_id: "sess-alpha",
    tool_name: "fs_read",
    decision: "ALLOW",
    request_id: "req-1",
    reason_code: "ALLOWED",
    execution_status: "SUCCESS",
    details: {},
    prev_hash: "0000",
    entry_hash: "abcd",
  },
  {
    event_id: "evt-2",
    seq: 2,
    timestamp: "2026-01-01T00:01:00Z",
    event_type: "tool_proposal",
    session_id: "sess-beta",
    tool_name: "shell_exec",
    decision: "BLOCK",
    request_id: "req-2",
    reason_code: "BLOCKED",
    execution_status: "BLOCKED",
    details: {},
    prev_hash: "abcd",
    entry_hash: "efgh",
  },
];

describe("AuditPage", () => {
  beforeEach(() => {
    vi.mocked(useAuth).mockReturnValue({
      session: {
        authenticated: true,
        username: "sentinel_approver",
        principal_id: "sentinel_approver",
        scopes: ["audit:verify"],
        expires_at: "2099-01-01T00:00:00Z",
        csrf_token: "csrf",
      },
      loading: false,
      expiredNotice: null,
      login: vi.fn(),
      logout: vi.fn(),
      refreshSession: vi.fn(),
      hasScope: (scope: string) => scope === "audit:verify",
    });
  });

  it("renders audit records and filters by search", async () => {
    vi.mocked(sentinelApi.listAuditEvents).mockResolvedValueOnce({
      items: sampleEvents,
      total: 2,
      limit: 100,
      offset: 0,
    });

    render(<AuditPage />);

    await waitFor(() => expect(screen.getByText("fs_read")).toBeInTheDocument());
    expect(screen.getByText("shell_exec")).toBeInTheDocument();

    fireEvent.change(screen.getByPlaceholderText(/Search/i), {
      target: { value: "sess-beta" },
    });

    expect(screen.queryByText("fs_read")).not.toBeInTheDocument();
    expect(screen.getByText("shell_exec")).toBeInTheDocument();
  });

  it("renders empty state when no audit events are returned", async () => {
    vi.mocked(sentinelApi.listAuditEvents).mockResolvedValueOnce({
      items: [],
      total: 0,
      limit: 100,
      offset: 0,
    });

    render(<AuditPage />);

    await waitFor(() => {
      expect(screen.getByText(/\(0\)/)).toBeInTheDocument();
    });
  });

  it("renders API error state and hides verify button without audit:verify scope", async () => {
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
    vi.mocked(sentinelApi.listAuditEvents).mockRejectedValueOnce(
      new ApiError(500, "Failed", ""),
    );

    render(<AuditPage />);

    await waitFor(() => {
      expect(screen.getByText("Failed to load audit events.")).toBeInTheDocument();
    });
    expect(screen.getByRole("button", { name: /Verify/i })).toBeDisabled();
  });

  it("shows loading state and empty audit event list message", async () => {
    let resolveEvents!: (val: { items: AuditEventResponse[]; total: number; limit: number; offset: number }) => void;
    vi.mocked(sentinelApi.listAuditEvents).mockReturnValueOnce(
      new Promise((resolve) => {
        resolveEvents = resolve;
      }),
    );

    render(<AuditPage />);
    expect(screen.getByText("Loading audit events...")).toBeInTheDocument();

    resolveEvents({ items: [], total: 0, limit: 100, offset: 0 });
    await waitFor(() => {
      expect(screen.getByText("No audit events found.")).toBeInTheDocument();
    });
  });

  it.each([
    {
      checkpoint_status: "verified" as const,
      valid: true,
      checkpoint_seq: 11,
      chain_head_seq: 11,
      label: "Verified",
      expectedText: "External checkpoint matches the SQLite audit chain head.",
    },
    {
      checkpoint_status: "behind" as const,
      valid: true,
      checkpoint_seq: 8,
      chain_head_seq: 11,
      label: "Behind SQLite Head",
      expectedText: "SQLite audit chain has newer events than the external checkpoint.",
    },
    {
      checkpoint_status: "ahead_of_db" as const,
      valid: false,
      checkpoint_seq: 12,
      chain_head_seq: 10,
      label: "Ahead of Database",
      expectedText: "External checkpoint is ahead of the SQLite database.",
    },
    {
      checkpoint_status: "hash_mismatch" as const,
      valid: false,
      checkpoint_seq: 10,
      chain_head_seq: 10,
      label: "Hash Mismatch",
      expectedText: "External checkpoint hash does not match the SQLite audit record",
    },
    {
      checkpoint_status: "missing" as const,
      valid: false,
      checkpoint_seq: null,
      chain_head_seq: 5,
      label: "Missing",
      expectedText: "External audit checkpoint is missing for a non-empty audit chain.",
    },
    {
      checkpoint_status: "invalid" as const,
      valid: false,
      checkpoint_seq: null,
      chain_head_seq: 5,
      label: "Invalid",
      expectedText: "External audit checkpoint failed integrity or signature validation.",
    },
    {
      checkpoint_status: "empty" as const,
      valid: true,
      checkpoint_seq: null,
      chain_head_seq: 0,
      label: "Empty",
      expectedText: "Audit chain is empty and no external checkpoint is required yet.",
    },
    {
      checkpoint_status: "not_applicable" as const,
      valid: true,
      checkpoint_seq: null,
      chain_head_seq: 3,
      label: "Not Applicable",
      expectedText: "External checkpoint verification is not enabled for this configuration.",
    },
  ])(
    "renders checkpoint status $checkpoint_status with sequence comparison",
    async ({ checkpoint_status, valid, checkpoint_seq, chain_head_seq, label, expectedText }) => {
      vi.mocked(sentinelApi.listAuditEvents).mockResolvedValueOnce({
        items: sampleEvents,
        total: 2,
        limit: 100,
        offset: 0,
      });
      vi.mocked(sentinelApi.verifyAuditChain).mockResolvedValueOnce({
        valid,
        checked_events: chain_head_seq ?? 0,
        broken_sequence_number: valid ? null : 1,
        checkpoint_status,
        checkpoint_seq,
        chain_head_seq,
        reason: null,
        historical_completeness_known: valid && checkpoint_status === "verified",
        legacy_initialized: false,
      });

      render(<AuditPage />);
      await waitFor(() => expect(screen.getByText("fs_read")).toBeInTheDocument());

      fireEvent.click(screen.getByRole("button", { name: /Verify Chain/i }));

      await waitFor(() => {
        expect(screen.getByText(label)).toBeInTheDocument();
      });
      expect(screen.getByText(new RegExp(expectedText))).toBeInTheDocument();
      if (valid) {
        expect(screen.getByText(/VERIFIED:/)).toBeInTheDocument();
      } else {
        expect(screen.getByText(/INTEGRITY FAILURE:/)).toBeInTheDocument();
        expect(screen.queryByText(/VERIFIED:/)).not.toBeInTheDocument();
      }
    },
  );

  it("renders historical completeness warning for legacy-initialized checkpoints", async () => {
    vi.mocked(sentinelApi.listAuditEvents).mockResolvedValueOnce({
      items: sampleEvents,
      total: 2,
      limit: 100,
      offset: 0,
    });
    vi.mocked(sentinelApi.verifyAuditChain).mockResolvedValueOnce({
      valid: true,
      checked_events: 2,
      broken_sequence_number: null,
      checkpoint_status: "verified",
      checkpoint_seq: 2,
      chain_head_seq: 2,
      reason: null,
      historical_completeness_known: false,
      legacy_initialized: true,
    });

    render(<AuditPage />);
    await waitFor(() => expect(screen.getByText("fs_read")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: /Verify Chain/i }));

    await waitFor(() => {
      expect(screen.getByText(/Historical Completeness Notice:/)).toBeInTheDocument();
    });
    expect(
      screen.getByText(/initialized from an existing audit chain/i),
    ).toBeInTheDocument();
  });
});
