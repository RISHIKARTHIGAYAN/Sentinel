import { useState } from "react";
import type { FormEvent } from "react";
import { Lock, Shield } from "lucide-react";
import { ApiError } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function LoginView() {
  const { login, expiredNotice } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const submittedUser = username.trim();
    const submittedPass = password;
    setPassword("");
    setError(null);
    setSubmitting(true);
    try {
      await login(submittedUser, submittedPass);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setError("Too many failed login attempts. Please wait 60 seconds and retry.");
      } else if (err instanceof ApiError && err.status === 403) {
        setError("Origin or browser security check failed. Access via http://127.0.0.1:5173.");
      } else {
        setError("Invalid username or password.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card">
        <div className="brand">
          <div className="brand-mark">
            <Shield size={18} aria-hidden="true" />
          </div>
          <div>
            <div className="brand-title">Sentinel V4</div>
            <div className="brand-sub">AI Runtime Security Console</div>
          </div>
        </div>

        <p className="text-secondary">
          Sign in with your locally provisioned dashboard account (
          <span className="mono">sentinel_admin</span> for proposer operations or{" "}
          <span className="mono">sentinel_approver</span> for human approvals).
        </p>

        {expiredNotice ? (
          <div className="alert alert-warn" role="status">
            {expiredNotice}
          </div>
        ) : null}

        {error ? (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        ) : null}

        <form onSubmit={(e) => void handleSubmit(e)} className="stack-md">
          <div className="form-field">
            <label htmlFor="sentinel-username" className="form-label">
              Username
            </label>
            <input
              id="sentinel-username"
              type="text"
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="sentinel_admin or sentinel_approver"
              autoComplete="username"
              required
            />
          </div>

          <div className="form-field">
            <label htmlFor="sentinel-password" className="form-label">
              Password
            </label>
            <input
              id="sentinel-password"
              type="password"
              className="input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter password..."
              autoComplete="current-password"
              required
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={submitting || !username.trim() || !password}
          >
            <Lock size={15} aria-hidden="true" />
            <span>{submitting ? "Signing In..." : "Sign In"}</span>
          </button>
        </form>

        <div className="text-muted">
          Canonical origin: <span className="mono">http://127.0.0.1:5173</span> ·
          HttpOnly cookie session · Zero browser token storage.
        </div>
      </div>
    </div>
  );
}
