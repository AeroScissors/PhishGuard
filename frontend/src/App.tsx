import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { AuthProvider, useAuth } from "./lib/auth";
import { Shell } from "./components/Shell";
import { Loading, Page } from "./components/ui";
import { LocalClosed, Offline, SignIn, Setup } from "./pages/SignIn";
import { Dashboard } from "./pages/Dashboard";
import { VerdictDetail, Verdicts } from "./pages/Verdicts";
import { Lists } from "./pages/Lists";
import { Feedback } from "./pages/Feedback";
import { Devices } from "./pages/Devices";
import { Models, Retraining } from "./pages/Models";
import { Reports } from "./pages/Reports";
import { Settings } from "./pages/Settings";
import { CheckLink } from "./pages/CheckLink";
import { GetStarted } from "./pages/GetStarted";
import { AutoConnectBrowser, Connect } from "./pages/Connect";
import { Link } from "react-router";

function Routed() {
  const { status, refresh } = useAuth();
  if (status === "loading") return <Loading label="Opening PhishGuard" />;
  if (status === "offline") return <Offline onRetry={() => void refresh()} />;
  if (status === "setup") return <Setup />;
  if (status === "local") return <LocalClosed />;
  if (status === "signed_out") return <SignIn />;
  return (
    <Shell>
      <AutoConnectBrowser />
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/start" element={<GetStarted />} />
        <Route path="/check" element={<CheckLink />} />
        <Route path="/connect" element={<Connect />} />
        {/* The setup-token link points here; once set up it just opens the console. */}
        <Route path="/setup" element={<Navigate to="/start?welcome=1" replace />} />
        <Route path="/local" element={<Navigate to="/" replace />} />
        <Route path="/verdicts" element={<Verdicts />} />
        <Route path="/verdicts/:id" element={<VerdictDetail />} />
        <Route path="/lists" element={<Lists />} />
        <Route path="/feedback" element={<Feedback />} />
        <Route path="/devices" element={<Devices />} />
        <Route path="/models" element={<Models />} />
        <Route path="/retraining" element={<Retraining />} />
        <Route path="/reports" element={<Reports />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="*" element={<Page title="Page not found"><Link to="/" className="text-action hover:underline">Go to the dashboard</Link></Page>} />
      </Routes>
    </Shell>
  );
}

export function App() {
  return <AuthProvider><BrowserRouter><Routed /></BrowserRouter></AuthProvider>;
}
