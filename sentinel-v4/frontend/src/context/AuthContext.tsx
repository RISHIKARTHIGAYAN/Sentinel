import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, sentinelApi } from "../api/client";
import type { BrowserSessionResponse } from "../api/types";

interface AuthContextValue {
  session: BrowserSessionResponse | null;
  loading: boolean;
  expiredNotice: string | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  hasScope: (scope: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<BrowserSessionResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [expiredNotice, setExpiredNotice] = useState<string | null>(null);

  const handleUnauthorized = useCallback(() => {
    setSession((prev) => {
      if (prev !== null) {
        setExpiredNotice("Your browser session expired or was revoked. Please sign in again.");
      }
      return null;
    });
  }, []);

  useEffect(() => {
    sentinelApi.setUnauthorizedHandler(handleUnauthorized);
  }, [handleUnauthorized]);

  const refreshSession = useCallback(async () => {
    setLoading(true);
    try {
      const restored = await sentinelApi.getBrowserSession();
      setSession(restored);
      setExpiredNotice(null);
    } catch {
      setSession(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshSession();
  }, [refreshSession]);

  const login = useCallback(async (username: string, password: string) => {
    const next = await sentinelApi.login(username, password);
    setSession(next);
    setExpiredNotice(null);
  }, []);

  const logout = useCallback(async () => {
    const csrf = session?.csrf_token;
    if (csrf) {
      try {
        await sentinelApi.logout(csrf);
      } catch (err) {
        if (!(err instanceof ApiError && err.status === 401)) {
          throw err;
        }
      }
    }
    setSession(null);
    setExpiredNotice(null);
  }, [session]);

  const hasScope = useCallback(
    (scope: string) => Boolean(session?.scopes.includes(scope)),
    [session]
  );

  return (
    <AuthContext.Provider
      value={{
        session,
        loading,
        expiredNotice,
        login,
        logout,
        refreshSession,
        hasScope,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
