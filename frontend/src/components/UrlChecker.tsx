import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { ApiError, post } from "../lib/api";
import { DEMO_LINKS, DEMO_NOTE } from "../lib/demo";
import { SCORE_NOTE, SOURCE_LABEL, score } from "../lib/format";
import { Button, Field, Input, Notice, Panel, RiskBadge } from "./ui";

interface CheckResult {
  verdict_id?: string;
  risk_level: string;
  action: string;
  summary: string;
  reasons?: string[];
  decision_source: string;
  detection?: { risk_score: number | null; score_type: string };
}

const ACTION_TEXT: Record<string, string> = {
  allow: "Allow: the link would open normally.",
  warn: "Warn: a warning would appear before the link opens.",
  block: "Block: the link would be stopped.",
};

// The plain-words version of the backend's decision_source.
const SOURCE_TEXT: Record<string, string> = {
  heuristic: "Heuristic rules",
  trained_model: "The trained model",
  test_mock: "A test detector, not a real detection",
  threat_intel: "A threat feed",
  admin_blocklist: "Your block list",
  admin_allowlist: "Your allow list",
  unavailable: "Not analysed",
};

/** Check one link against the real detection engine and show why. Also lists demonstration links. */
export function UrlChecker({ initialUrl = "", headingLevel: H = "h2" }: { initialUrl?: string; headingLevel?: "h2" | "h3" }) {
  const [url, setUrl] = useState(initialUrl);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<CheckResult | null>(null);
  const started = useRef(false);

  const run = async (target: string) => {
    const value = target.trim();
    if (!value) return;
    setBusy(true); setError("");
    try {
      setResult(await post<CheckResult>("/api/v1/check-url", { url: value }));
    } catch (e) {
      setResult(null);
      setError(e instanceof ApiError && e.status === 429 ? "You are checking links too quickly. Wait a minute and try again." : e instanceof Error ? e.message : "The check failed.");
    } finally { setBusy(false); }
  };

  useEffect(() => {
    if (initialUrl && !started.current) { started.current = true; void run(initialUrl); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = (e: FormEvent) => { e.preventDefault(); void run(url); };
  const r = result;
  return (
    <div className="flex flex-col gap-5">
      <form onSubmit={submit} className="flex flex-wrap items-end gap-3">
        <div className="min-w-[260px] flex-1">
          <Field label="Link to check" hint="Paste a web address. PhishGuard reads the address only and never opens the page.">
            {(id) => <Input id={id} type="text" inputMode="url" autoComplete="off" spellCheck={false} value={url} onChange={(e) => setUrl(e.target.value)} />}
          </Field>
        </div>
        <Button tone="primary" type="submit" busy={busy} disabled={!url.trim()}>Check</Button>
      </form>

      <div aria-live="polite" className="flex flex-col gap-3">
        {error ? <Notice tone="error">{error}</Notice> : null}
        {r ? (
          <Panel>
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge level={r.risk_level} />
              <span className="font-semibold">{ACTION_TEXT[r.action] ?? r.action}</span>
              <span className="num text-sm text-muted">Score: {score(r.detection?.risk_score, r.detection?.score_type)}</span>
            </div>
            {r.detection?.score_type === "model_probability" ? <p className="mt-2 text-sm text-muted">{SCORE_NOTE.model_probability}</p> : null}
            <p className="mt-3">{r.summary}</p>
            {r.reasons?.length ? (
              <ul className="mt-3 list-disc pl-5 text-sm text-muted">{r.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul>
            ) : null}
            <p className="mt-3 text-sm"><span className="text-muted">Decided by:</span> {SOURCE_TEXT[r.decision_source] ?? SOURCE_LABEL[r.decision_source] ?? r.decision_source}</p>
            {/* Only for links that would open, and only if the summary does not already say it. */}
            {r.risk_level === "low" && r.action === "allow" && !/guarantee/i.test(r.summary ?? "") ? <p className="mt-3 text-sm text-muted">A low risk rating is never a guarantee that a link is safe.</p> : null}
            {r.verdict_id ? <p className="mt-3 text-sm"><Link to={`/verdicts/${r.verdict_id}`} className="text-action hover:underline">See full details</Link></p> : null}
          </Panel>
        ) : null}
      </div>

      <div>
        <H className="text-base font-semibold">Demonstration links</H>
        <p className="mt-1 max-w-[68ch] text-sm text-muted">{DEMO_NOTE}</p>
        <ul className="mt-3 flex flex-wrap gap-2">
          {DEMO_LINKS.map((d) => (
            <li key={d.url}><Button type="button" disabled={busy} onClick={() => { setUrl(d.url); void run(d.url); }}>{d.label}</Button></li>
          ))}
        </ul>
      </div>
    </div>
  );
}
