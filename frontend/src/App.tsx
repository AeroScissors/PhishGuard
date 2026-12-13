import { BrowserRouter, Route, Routes } from "react-router";
import { AuthProvider, useAuth } from "./lib/auth";
import { Shell } from "./components/Shell";
import { Loading, Page } from "./components/ui";
import { Offline, SignIn, Setup } from "./pages/SignIn";
import { Dashboard } from "./pages/Dashboard";
import { VerdictDetail, Verdicts } from "./pages/Verdicts";
import { Lists } from "./pages/Lists";
import { Feedback } from "./pages/Feedback";
import { Devices } from "./pages/Devices";
import { Models, Retraining } from "./pages/Models";
import { Reports } from "./pages/Reports";
import { Settings } from "./pages/Settings";
import { Link } from "react-router";

function Routed() {
  const { status, refresh } = useAuth();
  if (status === "loading") return <Loading label="Opening PhishGuard" />;
  if (status === "offline") return <Offline onRetry={() => void refresh()} />;
  if (status === "setup") return <Setup />;
  if (status === "signed_out") return <SignIn />;
  return (
    <Shell>
      <Routes>
        <Route path="/" element={<Dashboard />} />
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
