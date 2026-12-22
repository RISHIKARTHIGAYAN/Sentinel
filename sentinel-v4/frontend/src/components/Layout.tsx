import { useState } from "react";
import { NavLink, Outlet } from "react-router-dom";
import {
  Activity,
  CheckSquare,
  FileSearch,
  LayoutDashboard,
  LogOut,
  Menu,
  Settings,
  Shield,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/runtime", label: "Runtime Monitoring", icon: Activity, end: false },
  { to: "/approvals", label: "Approval Center", icon: CheckSquare, end: false },
  { to: "/audit", label: "Audit Explorer", icon: FileSearch, end: false },
  { to: "/sessions", label: "Sessions", icon: Users, end: false },
  { to: "/settings", label: "Settings & Status", icon: Settings, end: false },
];

export function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { session, logout } = useAuth();
  const isApprover = session?.principal_id === "approver";

  return (
    <div className="app-shell">
      <div
        className={`sidebar-backdrop ${sidebarOpen ? "open" : ""}`}
        onClick={() => setSidebarOpen(false)}
        aria-hidden="true"
      />

      <aside className={`sidebar ${sidebarOpen ? "open" : ""}`} aria-label="Primary">
        <div className="brand">
          <div className="brand-mark">
            <Shield size={18} aria-hidden="true" />
          </div>
          <div>
            <div className="brand-title">Sentinel V4</div>
            <div className="brand-sub">Runtime Security</div>
          </div>
        </div>

        <nav className="nav-list">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setSidebarOpen(false)}
              className={({ isActive }) =>
                `nav-link ${isActive ? "active" : ""}`
              }
            >
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-footer-title">
            {session?.username ? `${session.username} (${session.principal_id})` : `Principal: ${session?.principal_id ?? "unknown"}`}
          </div>
          <div>
            {isApprover
              ? "Human approver scope · Can decide approvals & verify audit"
              : "Proposer scope · Restricted to operator sessions & proposals"}
          </div>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="menu-btn"
              onClick={() => setSidebarOpen((open) => !open)}
              aria-label={sidebarOpen ? "Close navigation" : "Open navigation"}
            >
              {sidebarOpen ? <X size={18} /> : <Menu size={18} />}
            </button>
            <span className="topbar-title">Sentinel V4 Security Console</span>
          </div>
          <div className="topbar-right">
            <span className={`badge ${isApprover ? "badge-green" : "badge-blue"}`}>
              {isApprover ? "Approver Session" : "Proposer Session"}
            </span>
            <button type="button" className="btn" onClick={() => void logout()}>
              <LogOut size={14} aria-hidden="true" />
              <span>Sign Out</span>
            </button>
          </div>
        </header>

        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
