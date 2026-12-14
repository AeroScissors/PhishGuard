import { useEffect, useState, type ReactNode } from "react";
import { NavLink, useLocation } from "react-router";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/useApi";
import { MODE_LABEL } from "../lib/format";
import { cx } from "./ui";

const NAV: { to: string; label: string }[] = [
  { to: "/start", label: "Get started" },
  { to: "/", label: "Dashboard" },
  { to: "/check", label: "Check a link" },
  { to: "/verdicts", label: "Verdict history" },
  { to: "/lists", label: "Allow and block lists" },
  { to: "/reports", label: "Reports" },
  { to: "/devices", label: "Browser extension" },
];
const ADMIN_NAV: typeof NAV = [
  { to: "/feedback", label: "False-positive reports" },
  { to: "/models", label: "Models and metrics" },
  { to: "/retraining", label: "Retraining" },
  { to: "/settings", label: "Settings" },
];

function Mark() {
  return (
    <svg viewBox="0 0 32 32" className="size-7 shrink-0" aria-hidden>
      <path d="M16 2 4 7v8c0 7.2 5 12.9 12 15 7-2.1 12-7.8 12-15V7z" fill="currentColor" />
      <path d="m10.5 16.2 3.8 3.8 7.4-7.6" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function DetectionStatus() {
  const { data, reload } = useApi<{ detection_mode: string; status_text: string }>("/api/v1/models/status");
  useEffect(() => {
    const refresh = () => { void reload(); };
    window.addEventListener("phishguard:model-status-changed", refresh);
    return () => window.removeEventListener("phishguard:model-status-changed", refresh);
  }, [reload]);
  if (!data) return null;
  return (
    <div className="rounded-field border border-white/15 px-3 py-2.5 text-[13px] leading-snug">
      <p className="font-semibold text-white">{MODE_LABEL[data.detection_mode] ?? data.detection_mode}</p>
      <p className="text-white/75">{data.status_text}</p>
    </div>
  );
}

export function Shell({ children }: { children: ReactNode }) {
  const { user, signOut } = useAuth();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const link = (n: (typeof NAV)[number]) => (
    <NavLink key={n.to} to={n.to} end={n.to === "/"} onClick={() => setOpen(false)}
      className={({ isActive }) => cx("rounded-field px-3 py-1.5 text-[15px] transition-colors", isActive ? "bg-white text-ink font-semibold" : "text-white/85 hover:bg-white/10 hover:text-white")}>
      {n.label}
    </NavLink>
  );
  const nav = (
    <nav aria-label="Main" className="flex flex-col gap-0.5">
      {NAV.map(link)}
      <p className="mt-4 mb-1 px-3 text-[12px] font-semibold tracking-wide text-white/60 uppercase">Administration</p>
      {ADMIN_NAV.map(link)}
    </nav>
  );
  return (
    <div className="min-h-screen md:grid md:grid-cols-[236px_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:z-50 focus:m-2 focus:rounded-field focus:bg-panel focus:px-3 focus:py-2">Skip to content</a>
      <div className="no-print bg-ink text-white">
      <aside className="md:sticky md:top-0 md:flex md:h-screen md:flex-col md:gap-6 md:overflow-y-auto md:px-4 md:py-5">
        <div className="flex items-center justify-between px-4 py-3 md:p-0">
          <div className="flex items-center gap-2.5 text-[#9cc7d9]"><Mark /><span className="text-lg font-semibold text-white">PhishGuard</span></div>
          <button className="rounded-field border border-white/25 px-3 py-1 text-sm md:hidden" aria-expanded={open} aria-controls="mobile-nav" onClick={() => setOpen(!open)}>Menu</button>
        </div>
        <div id="mobile-nav" className={cx("px-3 pb-4 md:block md:p-0", open ? "block" : "hidden")} key={loc.pathname}>{nav}</div>
        <div className="hidden flex-col gap-4 md:mt-auto md:flex">
          <DetectionStatus key={loc.pathname} />
          {user ? (
            <div className="text-[13px] text-white/75">
              <p className="truncate text-white" title={user.email}>{user.display_name || user.email}</p>
              <p className="capitalize">{user.role}</p>
              <button onClick={() => void signOut()} className="mt-2 text-white underline-offset-2 hover:underline">Sign out</button>
            </div>
          ) : null}
        </div>
      </aside>
      </div>
      <main id="main" className="min-w-0">{children}</main>
    </div>
  );
}
