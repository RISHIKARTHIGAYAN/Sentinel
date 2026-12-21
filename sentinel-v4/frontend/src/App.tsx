import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { LoginView } from "./components/LoginView";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { AuditPage } from "./pages/AuditPage";
import { OverviewPage } from "./pages/OverviewPage";
import { RuntimePage } from "./pages/RuntimePage";
import { SessionsPage } from "./pages/SessionsPage";
import { SettingsPage } from "./pages/SettingsPage";

function AuthenticatedRouter() {
  const { session, loading } = useAuth();

  if (loading) {
    return (
      <div className="login-shell">
        <div className="login-card">
          <div className="brand-title">Sentinel V4</div>
          <div className="text-secondary">Verifying browser session...</div>
        </div>
      </div>
    );
  }

  if (!session) {
    return <LoginView />;
  }

  return (
    <Routes>
      <Route element={<Layout />}>
        <Route path="/" element={<OverviewPage />} />
        <Route path="/runtime" element={<RuntimePage />} />
        <Route path="/approvals" element={<ApprovalsPage />} />
        <Route path="/audit" element={<AuditPage />} />
        <Route path="/sessions" element={<SessionsPage />} />
        <Route path="/settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <AuthenticatedRouter />
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
