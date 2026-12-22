import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, Navigate, useLocation, useNavigate } from "react-router";
import { del, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Button, Field, Input, Notice, Page, Panel } from "../components/ui";

const PAIR_TIMEOUT_MS = 15_000;
const NO_ANSWER = "The PhishGuard extension did not answer. Make sure it is installed in this browser and that you opened this page from its Connect button.";

/** PhishGuard Setup gives each install its own port, so any port counts. The extension checks that it is its own server. */
const isLocalConsole = () => window.location.protocol === "https:" && window.location.hostname === "localhost";

interface PairResult { ok?: boolean; error?: string; pairingState?: string; deviceName?: string }

/** Wait for the extension's answer to this pairing request. Resolves null on timeout. */
function waitForPair(state: string, type = "pair-result", timeout = PAIR_TIMEOUT_MS): Promise<PairResult | null> {
  return new Promise((resolve) => {
    const finish = (v: PairResult | null) => { clearTimeout(timer); window.removeEventListener("message", onMessage); resolve(v); };
    const onMessage = (e: MessageEvent) => {
      const d = e.data;
      if (e.source !== window || e.origin !== window.location.origin) return;
      if (d?.source === "phishguard-extension" && d.type === type && d.state === state) finish(d);
    };
    const timer = setTimeout(() => finish(null), timeout);
    window.addEventListener("message", onMessage);
  });
}

async function pairBrowser(state: string, deviceName: string, label: string, minutes: number): Promise<PairResult | null> {
  const made = await post<{ id: string; code: string }>("/api/v1/enrollment-codes", {
    label, max_uses: 1, expires_in_minutes: minutes,
  });
  let result: PairResult | null = null;
  try {
    const reply = waitForPair(state);
    window.postMessage({ source: "phishguard-console", type: "pair", state, code: made.code, deviceName }, window.location.origin);
    result = await reply;
    return result;
  } finally {
    if (!result?.ok) {
      try { await del(`/api/v1/enrollment-codes/${made.id}`); } catch { /* the code expires on its own */ }
    }
  }
}

/** Pair an installed local extension after administrator sign-in. */
export function AutoConnectBrowser() {
  const { user } = useAuth();
  const manualRoute = useLocation().pathname === "/connect";
  const attempted = useRef(false);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const origin = window.location.origin;
    if (user?.role !== "admin" || !isLocalConsole() ||
        manualRoute || attempted.current) return;
    attempted.current = true;
    void (async () => {
      const request = crypto.randomUUID();
      const ready = waitForPair(request, "local-pair-ready", 5_000);
      window.postMessage({ source: "phishguard-console", type: "local-pair-request", state: request }, origin);
      const reply = await ready;
      if (!reply?.pairingState || !/^[0-9a-f]{32}$/.test(reply.pairingState) ||
          typeof reply.deviceName !== "string" || !reply.deviceName.trim() || reply.deviceName.length > 120) return;

      try {
        const result = await pairBrowser(reply.pairingState, reply.deviceName, "Local browser sign-in", 5);
        if (result?.ok) return;
      } catch { /* a failed connection should leave the console open */ }
      setFailed(true);
    })();
  }, [user, manualRoute]);
  return failed ? <Notice tone="warn">This browser could not connect automatically. Reload the console to try again.</Notice> : null;
}

/** Approves a browser whose extension asked to connect. Opened from the extension's Connect button. */
export function Connect() {
  const { can } = useAuth();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const local = isLocalConsole();
  // Read once: the hash is dropped from the address bar after a successful connection.
  const [params] = useState(() => new URLSearchParams(hash.replace(/^#/, "")));
  const state = params.get("state") ?? "";
  const [name, setName] = useState((params.get("name") ?? "").slice(0, 120));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);

  const approve = async (e: FormEvent) => {
    e.preventDefault();
    const deviceName = name.trim();
    if (!deviceName) { setError("Give this browser a name."); return; }
    setBusy(true); setError("");
    try {
      const r = await pairBrowser(state, deviceName, `Browser pairing: ${deviceName}`, 10);
      if (r?.ok) {
        if (local) {
          navigate("/start", { replace: true });
          return;
        }
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
        setDone(true);
        return;
      }
      setError(r ? (r.error || "The extension could not connect this browser.") : NO_ANSWER);
    } catch (err: any) {
      setError(err?.message ?? "Something went wrong.");
    } finally {
      setBusy(false);
    }
  };

  if (local && !/^[0-9a-f]{32}$/.test(state)) return <Navigate to="/start" replace />;
  let body;
  if (!/^[0-9a-f]{32}$/.test(state)) body = <Notice tone="warn">Open this page from the PhishGuard extension: click the PhishGuard icon in Chrome and press Connect.</Notice>;
  else if (!can("admin")) body = <Notice tone="warn">Ask an administrator to approve this browser.</Notice>;
  else if (done) body = <Notice tone="ok">This browser is connected. Protection is active. <Link to="/start" className="font-medium text-action hover:underline">Go to Get started</Link></Notice>;
  else body = (
    <Panel>
      <p className="max-w-[68ch] text-sm">The PhishGuard extension in this browser asked to connect. Approve only if you opened this page from the extension's Connect button on this computer.</p>
      <form onSubmit={approve} className="mt-4 flex max-w-[420px] flex-col gap-4">
        <Field label="User or device name" hint="Verdict history shows this name. Use the person's name if one person uses this browser.">{(id) => <Input id={id} required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        {error ? <Notice tone="error">{error}</Notice> : null}
        <div><Button tone="primary" type="submit" busy={busy}>Approve and connect</Button></div>
      </form>
    </Panel>
  );
  return <Page title="Connect this browser to PhishGuard">{body}</Page>;
}
