import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { ApiError, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { POLICY_TEST_HOST } from "../lib/demo";
import { ago } from "../lib/format";
import { useApi } from "../lib/useApi";
import { Button, ErrorNote, Loading, Notice, Page, Panel } from "../components/ui";
import { UrlChecker } from "../components/UrlChecker";
import { pct, thr } from "./ModelSetup";

const SKIP_KEY = "pg.skipModelSetup";
const skipped = () => { try { return localStorage.getItem(SKIP_KEY) === "1"; } catch { return false; } };
const lk = "text-action hover:underline";

/** What the model measured on sites it never saw, from the same report fields as the Models page. */
function Measured({ report }: { report: any }) {
  const ind = report?.independent_evaluation;
  const bits = ([["Suspicious", ind?.at_suspicious], ["High risk", ind?.at_high]] as const)
    .filter(([, r]) => r && typeof r.recall === "number")
    .map(([label, r]) => `at the ${label} threshold it caught ${pct(r.recall)} of phishing links and warned on ${pct(r.fpr, 2)} of legitimate links`);
  if (!bits.length) return <>The training run reported no independent results.</>;
  return <>On independent test sets, {bits.join("; ")}. These numbers were reported by the training run, not measured by PhishGuard.</>;
}

function TrainedDetection() {
  const { can } = useAuth();
  const { data: ob, error, loading, reload } = useApi<any>("/api/v1/models/onboarding");
  const [hidden, setHidden] = useState(skipped);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  if (loading && !ob) return <Panel title="Trained detection"><Loading /></Panel>;
  if (error || !ob) return <ErrorNote error={error} onRetry={reload} />;
  const { state, model: m, suggested_thresholds: t } = ob;
  if (state === "ready" && hidden) return null;

  const turnOn = async () => {
    setBusy(true); setErr("");
    try {
      // The API client tells the sidebar to refresh its detection status after a model change.
      await post(`/api/v1/models/${m.id}/activate`, { confirm: true, reason: "First-time set-up: warnings only", apply_recommended_thresholds: !!t, enforcement: "warn_only" });
      await reload();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const keep = () => { try { localStorage.setItem(SKIP_KEY, "1"); } catch { /* private mode */ } setHidden(true); };

  let body;
  if (state === "active") {
    body = <p>Trained detection is on: {ob.enforcement?.label ?? "see Models for the current mode"}. <Link to="/models" className={lk}>Review it in Models</Link></p>;
  } else if (state === "ready" && m) {
    const ind = m.evaluation_report?.independent_evaluation;
    body = (
      <div className="flex max-w-[75ch] flex-col gap-3 text-sm">
        <p>PhishGuard ships a trained model, <span className="font-medium">{m.id}</span>. It is installed but turned off. <Measured report={m.evaluation_report} />
          {t ? <> Suggested thresholds: Suspicious from <span className="num">{thr(t.suspicious)}</span> and High risk from <span className="num">{thr(t.high)}</span> on a 0–100 scale.</> : null}</p>
        {ind?.targets_met === false ? <Notice tone="warn">It does not meet the project targets (over 90% of phishing caught with under 1% of legitimate links warned).</Notice> : null}
        <ul className="list-disc pl-5 text-muted">
          <li>It reads only the web address and never opens the page.</li>
          <li>It misses some phishing links and warns on some legitimate ones.</li>
          <li>In warnings-only mode it can warn but never blocks.</li>
          <li>Allow and block lists and threat-feed matches always take precedence.</li>
          <li>You can change or roll back in <Link to="/models" className={lk}>Models</Link>.</li>
        </ul>
        {can("admin") ? (
          <>
            {err ? <Notice tone="error">{err}</Notice> : null}
            <div className="flex flex-wrap gap-2">
              <Button tone="primary" busy={busy} onClick={turnOn}>Turn on with warnings only</Button>
              <Button onClick={keep}>Keep heuristic rules only</Button>
            </div>
          </>
        ) : <p className="text-muted">An administrator can turn this on.</p>}
      </div>
    );
  } else if (state === "other_model_active") {
    body = <p>A different trained model is active. <Link to="/models" className={lk}>See Models</Link></p>;
  } else if (state === "not_registered") {
    body = <p>The recommended trained model is not installed on this server, so PhishGuard uses its heuristic rules. <Link to="/models" className={lk}>See Models</Link></p>;
  } else {
    body = <p>The recommended trained model cannot be turned on right now, so PhishGuard uses its heuristic rules. <Link to="/models" className={lk}>See why in Models</Link></p>;
  }
  return <Panel title="Trained detection"><div className="text-sm">{body}</div></Panel>;
}

type Browser = { id: string; name: string; status: string; last_seen_at: string | null };

function ConnectedBrowsers() {
  // Refreshes by itself, so a browser appears here as soon as it connects.
  const { data, error } = useApi<{ items: Browser[] }>("/api/v1/devices", { page_size: 200 }, 5000);
  if (error) return <p className="text-sm text-muted">The connected browsers could not be loaded.</p>;
  if (!data) return null;
  const live = data.items.filter((d) => d.status !== "revoked");
  if (!live.length) return <p className="text-sm text-muted" role="status">Waiting for a browser to connect. This page updates by itself.</p>;
  return (
    <div role="status" className="text-sm">
      <p><span className="num font-semibold">{live.length}</span> {live.length === 1 ? "browser is" : "browsers are"} connected to this server.</p>
      <ul className="mt-1 flex flex-col gap-1">
        {live.slice(0, 5).map((d) => <li key={d.id}><span className="font-medium">✓ {d.name}</span> <span className="text-muted">last seen {ago(d.last_seen_at)}</span></li>)}
      </ul>
      {live.length > 5 ? <p className="mt-1"><Link to="/devices" className={lk}>See all browsers</Link></p> : null}
    </div>
  );
}

function PolicyTest() {
  const { can } = useAuth();
  const [state, setState] = useState<"idle" | "busy" | "added">("idle");
  const [err, setErr] = useState("");
  const add = async () => {
    setState("busy"); setErr("");
    try {
      await post("/api/v1/blocklist", { match_type: "host_and_subdomains", value: POLICY_TEST_HOST, reason: "Demo: controlled policy test" });
      setState("added");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setState("added"); // already there
      else { setErr(e instanceof Error ? e.message : "The rule could not be added."); setState("idle"); }
    }
  };
  return (
    <div className="flex flex-col gap-3 text-sm">
      <p>Demonstration data. This is a policy test, not a detection: the link is blocked because of your rule. Remove it in <Link to="/lists" className={lk}>Allow and block lists</Link>.</p>
      {can("admin") ? <div className="flex flex-wrap items-center gap-3">
        <Button busy={state === "busy"} disabled={state === "added"} onClick={add}>Add a demo block rule</Button>
        {state === "added" ? <span role="status">The demo rule is in place.</span> : null}
      </div> : <p className="text-muted">An administrator can add the demo rule.</p>}
      {err ? <Notice tone="error">{err}</Notice> : null}
      <p><Link to={`/check?url=${encodeURIComponent(`https://${POLICY_TEST_HOST}/`)}`} className={lk}>Check https://{POLICY_TEST_HOST}/</Link></p>
    </div>
  );
}

export function GetStarted() {
  const [sp] = useSearchParams();
  return (
    <Page title="Get started" intro="A short guided tour: check a link, read the result, connect a browser and try a policy rule. A new install starts with the trained model on: it can warn, but it never blocks on its own.">
      {sp.get("welcome") === "1" ? <Notice tone="ok">PhishGuard is set up.</Notice> : null}
      <TrainedDetection />
      <Panel title="1. Check a link">
        <p className="mb-4 text-sm text-muted">Paste a link, or try one of the demonstration links.</p>
        <UrlChecker headingLevel="h3" />
      </Panel>
      <Panel title="2. Understand a verdict">
        <p className="text-sm">Every verdict explains in plain English which signals made a link look risky. <Link to="/verdicts" className={lk}>Open Verdict history</Link></p>
      </Panel>
      <Panel title="3. Add the extension to Chrome">
        <p className="text-sm">PhishGuard Setup prepared the extension folder. In <code>chrome://extensions</code> turn on Developer mode, choose Load unpacked and pick that folder. <Link to="/devices#install" className={lk}>See the install steps</Link></p>
      </Panel>
      <Panel title="4. Browser connected">
        <div className="flex flex-col gap-2">
          <p className="text-sm">If PhishGuard Setup for Windows installed PhishGuard on this computer, the extension connects by itself within a minute. Otherwise, enter <code>{window.location.origin}</code> in the extension settings and choose Connect with approval.</p>
          <ConnectedBrowsers />
        </div>
      </Panel>
      <Panel title="5. View detection history">
        <p className="text-sm">Links the extension checks, and links checked here, appear in <Link to="/verdicts" className={lk}>Verdict history</Link>.</p>
      </Panel>
      <Panel title="6. Manage an allow or block rule"><PolicyTest /></Panel>
      <Panel title="7. View the trained model's metrics">
        <p className="text-sm">See what the training run reported, and how the model behaves on your own traffic once it is on. <Link to="/models" className={lk}>Open Models and metrics</Link></p>
      </Panel>
    </Page>
  );
}
