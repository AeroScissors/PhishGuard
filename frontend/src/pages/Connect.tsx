import { useState, type FormEvent } from "react";
import { Link, useLocation } from "react-router";
import { del, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { Button, Field, Input, Notice, Page, Panel } from "../components/ui";

const PAIR_TIMEOUT_MS = 15_000;
const NO_ANSWER = "The PhishGuard extension did not answer. Make sure it is installed in this browser and that you opened this page from its Connect button.";

interface PairResult { ok?: boolean; error?: string }

/** Wait for the extension's answer to this pairing request. Resolves null on timeout. */
function waitForPair(state: string): Promise<PairResult | null> {
  return new Promise((resolve) => {
    const finish = (v: PairResult | null) => { clearTimeout(timer); window.removeEventListener("message", onMessage); resolve(v); };
    const onMessage = (e: MessageEvent) => {
      const d = e.data;
      if (e.source !== window || e.origin !== window.location.origin) return;
      if (d?.source === "phishguard-extension" && d.type === "pair-result" && d.state === state) finish(d);
    };
    const timer = setTimeout(() => finish(null), PAIR_TIMEOUT_MS);
    window.addEventListener("message", onMessage);
  });
}

/** Approves a browser whose extension asked to connect. Opened from the extension's Connect button. */
export function Connect() {
  const { can } = useAuth();
  const { hash } = useLocation();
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
    let id = "";
    try {
      const made = await post<{ id: string; code: string }>("/api/v1/enrollment-codes", { label: `Browser pairing: ${deviceName}`, max_uses: 1, expires_in_minutes: 10 });
      id = made.id;
      const reply = waitForPair(state); // listen before asking, so a fast answer is not missed
      window.postMessage({ source: "phishguard-console", type: "pair", state, code: made.code, deviceName }, window.location.origin);
      const r = await reply;
      if (r?.ok) {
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
    if (id) { try { await del(`/api/v1/enrollment-codes/${id}`); } catch { /* it expires on its own in 10 minutes */ } }
  };

  let body;
  if (!/^[0-9a-f]{32}$/.test(state)) body = <Notice tone="warn">Open this page from the PhishGuard extension: click the PhishGuard icon in Chrome and press Connect.</Notice>;
  else if (!can("admin")) body = <Notice tone="warn">Ask an administrator to approve this browser.</Notice>;
  else if (done) body = <Notice tone="ok">This browser is connected. Protection is active. <Link to="/start" className="font-medium text-action hover:underline">Go to Get started</Link></Notice>;
  else body = (
    <Panel>
      <p className="max-w-[68ch] text-sm">The PhishGuard extension in this browser asked to connect. Approve only if you opened this page from the extension's Connect button on this computer.</p>
      <form onSubmit={approve} className="mt-4 flex max-w-[420px] flex-col gap-4">
        <Field label="Device name" hint="Shown in the browser list. You can leave it as it is.">{(id) => <Input id={id} required maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        {error ? <Notice tone="error">{error}</Notice> : null}
        <div><Button tone="primary" type="submit" busy={busy}>Approve and connect</Button></div>
      </form>
    </Panel>
  );
  return <Page title="Connect this browser to PhishGuard">{body}</Page>;
}
