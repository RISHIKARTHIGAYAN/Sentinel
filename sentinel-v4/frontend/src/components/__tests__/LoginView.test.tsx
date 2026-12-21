import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, sentinelApi } from "../../api/client";
import type { BrowserSessionResponse } from "../../api/types";
import { AuthProvider, useAuth } from "../../context/AuthContext";
import { LoginView } from "../LoginView";

vi.mock("../../api/client", async () => {
  const actual = await vi.importActual<typeof import("../../api/client")>("../../api/client");
  return {
    ...actual,
    sentinelApi: {
      setUnauthorizedHandler: vi.fn(),
      getBrowserSession: vi.fn(),
      login: vi.fn(),
      logout: vi.fn(),
    },
  };
});

const mockSession: BrowserSessionResponse = {
  authenticated: true,
  username: "sentinel_admin",
  principal_id: "sentinel_admin",
  scopes: ["session:write", "proposal:write"],
  expires_at: "2099-01-01T00:00:00Z",
  csrf_token: "csrf-test-token",
};

function AuthProbe() {
  const { session, loading, expiredNotice } = useAuth();
  if (loading) return <div>Loading session...</div>;
  if (session) return <div>Signed in as {session.username}</div>;
  return (
    <div>
      {expiredNotice ? <div role="status">{expiredNotice}</div> : null}
      <LoginView />
    </div>
  );
}

describe("LoginView and AuthContext", () => {
  beforeEach(() => {
    vi.mocked(sentinelApi.getBrowserSession).mockRejectedValue(
      new ApiError(401, "Unauthorized", ""),
    );
  });

  it("submits credentials and transitions to authenticated session", async () => {
    vi.mocked(sentinelApi.login).mockResolvedValueOnce(mockSession);

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() => expect(screen.getByLabelText(/username/i)).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText(/username/i), {
      target: { value: "sentinel_admin" },
    });
    fireEvent.change(screen.getByLabelText(/password/i), {
      target: { value: "test-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));

    await waitFor(() => {
      expect(screen.getByText("Signed in as sentinel_admin")).toBeInTheDocument();
    });
    expect(sentinelApi.login).toHaveBeenCalledWith("sentinel_admin", "test-pass");
  });

  it("shows loading state while login request is in flight", async () => {
    let resolveLogin!: (value: BrowserSessionResponse) => void;
    vi.mocked(sentinelApi.login).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveLogin = resolve;
        }),
    );

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() => expect(screen.getByLabelText(/username/i)).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText(/username/i), {
      target: { value: "sentinel_admin" },
    });
    fireEvent.change(screen.getByLabelText(/password/i), {
      target: { value: "test-pass" },
    });
    fireEvent.click(screen.getByRole("button", { name: /sign in/i }));

    expect(screen.getByRole("button", { name: /signing in/i })).toBeDisabled();

    await act(async () => {
      resolveLogin(mockSession);
    });
    await waitFor(() => {
      expect(screen.getByText("Signed in as sentinel_admin")).toBeInTheDocument();
    });
  });

  it("displays specific messages for 429, 403, and generic invalid credentials, and recovers on retry", async () => {
    vi.mocked(sentinelApi.login)
      .mockRejectedValueOnce(new ApiError(429, "Rate limited", ""))
      .mockRejectedValueOnce(new ApiError(403, "Forbidden", ""))
      .mockRejectedValueOnce(new ApiError(401, "Unauthorized", ""))
      .mockResolvedValueOnce(mockSession);

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() => expect(screen.getByLabelText(/username/i)).toBeInTheDocument());

    const submit = () => {
      fireEvent.change(screen.getByLabelText(/username/i), {
        target: { value: "sentinel_admin" },
      });
      fireEvent.change(screen.getByLabelText(/password/i), {
        target: { value: "test-pass" },
      });
      fireEvent.click(screen.getByRole("button", { name: /sign in/i }));
    };

    submit();
    await waitFor(() => {
      expect(screen.getByText(/Too many failed login attempts/i)).toBeInTheDocument();
    });

    submit();
    await waitFor(() => {
      expect(screen.getByText(/Origin or browser security check failed/i)).toBeInTheDocument();
    });

    submit();
    await waitFor(() => {
      expect(screen.getByText(/Invalid username or password/i)).toBeInTheDocument();
    });

    submit();
    await waitFor(() => {
      expect(screen.getByText("Signed in as sentinel_admin")).toBeInTheDocument();
    });
  });

  it("surfaces session expiration notice when unauthorized handler fires", async () => {
    vi.mocked(sentinelApi.getBrowserSession).mockResolvedValueOnce(mockSession);

    render(
      <AuthProvider>
        <AuthProbe />
      </AuthProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("Signed in as sentinel_admin")).toBeInTheDocument();
    });

    const handler = vi.mocked(sentinelApi.setUnauthorizedHandler).mock.calls[0][0];
    act(() => {
      handler();
    });

    await waitFor(() => {
      expect(
        screen.getAllByText(/Your browser session expired or was revoked/i).length,
      ).toBeGreaterThan(0);
    });
  });
});
