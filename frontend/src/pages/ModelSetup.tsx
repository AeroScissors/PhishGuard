import { useId, useState } from "react";
import { Link } from "react-router";
import { post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { useApi } from "../lib/useApi";
import { RISK_LABEL, count, riskOf, when } from "../lib/format";
import { Button, Check, Confirm, Empty, ErrorNote, Field, Loading, Notice, Panel, RiskBadge, Select, Table, TextArea, cx } from "../components/ui";

export type Enforcement = "monitor" | "warn_only" | "enforce";

export const ENFORCEMENT_TEXT: Record<Enforcement, { title: string; body: string }> = {
  monitor: {
    title: "Monitoring only",
    body: "The model scores every link and you can review what it would have done. The rule-based heuristics still decide what employees see.",
  },
  warn_only: {
    title: "Warnings only",
    body: "The model decides, but it never blocks on its own: a link it rates High risk gets a warning the employee can continue past.",
  },
  enforce: {
    title: "Full enforcement",
    body: "The model's verdicts follow the actions in Settings, so a link it rates High risk is blocked.",
  },
};

export const pct = (v: unknown, digits = 1) => (typeof v === "number" ? `${(v * 100).toFixed(digits)}%` : "Not reported");
export const thr = (v: unknown) => (typeof v === "number" ? v.toFixed(2) : "?");

/** Radio choices, each with a short explanation. */
function Choice<T extends string>({ value, options, onChange, disabled }: {
  value: T; options: { id: T; title: string; body: string; tag?: string }[]; onChange: (v: T) => void; disabled?: boolean;
}) {
  const name = useId();
  return (
    <fieldset className="flex flex-col gap-2">
      {options.map((o) => (
        <label key={o.id} className={cx("flex cursor-pointer items-start gap-3 rounded-field border px-3.5 py-2.5",
          value === o.id ? "border-action bg-action-wash" : "border-rule hover:border-muted", disabled && "cursor-not-allowed opacity-60")}>
          <input type="radio" name={name} className="mt-1 size-4 accent-action" checked={value === o.id} disabled={disabled} onChange={() => onChange(o.id)} />
          <span className="text-sm"><span className="font-medium">{o.title}</span>{o.tag ? <span className="ml-2 text-[12px] text-low">{o.tag}</span> : null}
            <span className="block text-muted">{o.body}</span></span>
        </label>
      ))}
    </fieldset>
  );
}

/** The measured results the training run reported, in one small table. */
export function EvaluationTable({ report }: { report: any }) {
  const ind = report?.independent_evaluation;
  const rows: [string, any][] = [
    ["Held-out test sites, suspicious threshold", report?.test_at_suspicious],
    ["Held-out test sites, high threshold", report?.test_at_high],
    ["Independent sets, suspicious threshold", ind?.at_suspicious],
    ["Independent sets, high threshold", ind?.at_high],
  ];
  const shown = rows.filter(([, r]) => r && typeof r.recall === "number");
  if (!shown.length) return <p className="text-sm text-muted">The training run reported no further results.</p>;
  return (
    <>
      <div className="-mx-5 border-y border-rule-soft max-sm:hidden">
        <Table head={["Data", "Threshold", "Phishing caught", "Legitimate links warned"]}>
          {shown.map(([label, r]) => (
            <tr key={label}><td>{label}</td><td className="num">{thr(r.threshold * 100)}</td><td className="num">{pct(r.recall)}</td><td className="num">{pct(r.fpr, 2)}</td></tr>
          ))}
        </Table>
      </div>
      {/* On a phone the four columns do not fit, so each row becomes a short card. */}
      <ul className="flex flex-col gap-2 sm:hidden" aria-label="Evaluation results">
        {shown.map(([label, r]) => (
          <li key={label} className="rounded-field border border-rule-soft px-3 py-2 text-sm">
            <p className="font-medium">{label} ({thr(r.threshold * 100)})</p>
            <p className="text-muted">Phishing caught <span className="num text-ink">{pct(r.recall)}</span>, legitimate links warned <span className="num text-ink">{pct(r.fpr, 2)}</span></p>
          </li>
        ))}
      </ul>
    </>
  );
}

function sourceFlagRate(report: any, key: string): number | null {
  const s = report?.independent_evaluation?.by_source?.[key];
  return s && typeof s.flag_rate_suspicious === "number" ? s.flag_rate_suspicious : null;
}

/** Guided review and activation of the recommended (shipped) model. */
export function ModelOnboarding({ ob, onDone }: { ob: any; onDone: () => void }) {
  const { can } = useAuth();
  const [mode, setMode] = useState<"monitor" | "warn_only">("monitor");
  const [reason, setReason] = useState("");
  const [ack, setAck] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const m = ob.model;
  const t = ob.suggested_thresholds;
  const report = m.evaluation_report;
  const ind = report?.independent_evaluation;
  const curated = sourceFlagRate(report, "github_curated (legitimate)");
  const activate = async () => {
    setBusy(true); setErr("");
    try {
      await post(`/api/v1/models/${m.id}/activate`, { confirm: true, reason: reason || "Set-up guide", apply_recommended_thresholds: !!t, enforcement: mode });
      onDone();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Panel title="Set up trained detection">
      <p className="max-w-[75ch] text-sm text-muted">
        PhishGuard ships a trained model, <span className="font-medium text-ink">{m.id}</span> ({m.algorithm?.split(".").pop()}, feature schema {m.feature_schema_version}).
        It is installed and checked, but it does nothing until you activate it here. The heuristic rules protect browsers in the meantime.
      </p>
      <ol className="mt-5 flex flex-col gap-6">
        <li>
          <h3 className="font-semibold">1. Review how it was measured</h3>
          <p className="mb-3 mt-1 max-w-[75ch] text-sm text-muted">{m.evaluation_report_source}. The independent sets are sites the model never saw while it was trained or tuned.</p>
          <EvaluationTable report={report} />
          {ind?.targets_met === false ? (
            <div className="mt-3"><Notice tone="warn">It does not meet the project targets (over 90% of phishing caught with under 1% of legitimate links warned). Start in a mode that cannot block, and review its results on your own traffic first.</Notice></div>
          ) : null}
          <ul className="mt-3 list-disc pl-5 text-sm text-muted">
            <li>It reads only the web address. It never opens the page, so it cannot see what a page shows.</li>
            <li>It misses more phishing home pages than phishing links with a path.</li>
            <li>It warns more often on small sites' documentation pages, new top-level domains, link shorteners and some popular sign-in and file-sharing links{curated !== null ? ` (${pct(curated)} of a curated list of legitimate developer links)` : ""}.</li>
            <li>Allow and block lists and exact threat-feed matches always take precedence over the model.</li>
          </ul>
        </li>
        <li>
          <h3 className="font-semibold">2. Thresholds</h3>
          {t ? (
            <p className="mt-1 max-w-[75ch] text-sm">
              Suspicious from <span className="num font-semibold">{thr(t.suspicious)}</span>, High risk from <span className="num font-semibold">{thr(t.high)}</span> on the model's 0 to 100 scale.
              <span className="block text-muted">Chosen on validation data for about 1% and 0.1% legitimate links warned. They replace the trained-model thresholds in Settings (now {thr(ob.enforcement.model_thresholds.suspicious)} and {thr(ob.enforcement.model_thresholds.high)}). Heuristic thresholds are not changed.</span>
            </p>
          ) : <p className="mt-1 text-sm text-muted">This model suggests no thresholds, so the current Settings values are used.</p>}
        </li>
        <li>
          <h3 className="font-semibold">3. How it starts</h3>
          <div className="mt-2 max-w-[75ch]">
            <Choice value={mode} onChange={setMode} disabled={!can("admin")} options={[
              { id: "monitor", ...ENFORCEMENT_TEXT.monitor, tag: "Recommended first step" },
              { id: "warn_only", ...ENFORCEMENT_TEXT.warn_only },
            ]} />
            <p className="mt-2 text-sm text-muted">Blocking by the model stays off. You can turn it on later on this page, after reviewing its results, with a separate confirmation.</p>
          </div>
        </li>
        <li>
          <h3 className="font-semibold">4. Activate</h3>
          {can("admin") ? (
            <div className="mt-2 flex max-w-[75ch] flex-col gap-3">
              <Field label="Reason" hint="Kept in the audit log.">{(id) => <TextArea id={id} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
              <Check label="I have reviewed this model's results and limitations" checked={ack} onChange={setAck} />
              {err ? <Notice tone="error">{err}</Notice> : null}
              <div><Button tone="primary" busy={busy} disabled={!ack} onClick={activate}>{mode === "monitor" ? "Activate in monitoring mode" : "Activate with warnings only"}</Button></div>
            </div>
          ) : <p className="mt-1 text-sm text-muted">An administrator activates models.</p>}
        </li>
      </ol>
    </Panel>
  );
}

/** Current enforcement mode of the active model, and changing it. */
export function EnforcementPanel({ status, onChanged }: { status: any; onChanged: () => void }) {
  const { can } = useAuth();
  const current: Enforcement = status?.model_enforcement ?? "monitor";
  const [choice, setChoice] = useState<Enforcement>(current);
  const [confirm, setConfirm] = useState(false);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const save = async () => {
    setBusy(true); setErr("");
    try {
      await post("/api/v1/models/enforcement", { mode: choice, confirm: choice === "enforce", reason });
      setConfirm(false); onChanged();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Panel title="What the model may do">
      <div className="max-w-[75ch]">
        <Choice value={choice} onChange={(v) => { setChoice(v); setErr(""); }} disabled={!can("admin")} options={(["monitor", "warn_only", "enforce"] as const).map((id) => ({
          id, ...ENFORCEMENT_TEXT[id], tag: id === current ? "Current" : undefined }))} />
        <p className="mt-2 text-sm text-muted">In every mode, block-list rules block, allow-list rules allow and exact threat-feed matches use the threat-feed action from Settings.</p>
        {err && !confirm ? <div className="mt-3"><Notice tone="error">{err}</Notice></div> : null}
        {can("admin") ? (
          <div className="mt-4"><Button tone="primary" disabled={choice === current} busy={busy && !confirm}
            onClick={() => { if (choice === "enforce") { setAck(false); setReason(""); setErr(""); setConfirm(true); } else void save(); }}>Change mode</Button></div>
        ) : null}
      </div>
      <Confirm open={confirm} title="Let the model block links?" confirmLabel="Turn on blocking" busy={busy} disabled={!ack} error={err}
        onCancel={() => setConfirm(false)} onConfirm={save}>
        <div className="flex flex-col gap-3 text-ink">
          <p className="text-muted">Links the model rates High risk will be blocked{status?.provider_version ? ` by ${status.provider_version}` : ""}. Employees cannot continue past a block unless Settings allows it. Review the monitoring results and false-positive reports first.</p>
          <Field label="Reason">{(id) => <TextArea id={id} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
          <Check label="I have reviewed the model's results on our traffic" checked={ack} onChange={setAck} />
        </div>
      </Confirm>
    </Panel>
  );
}

/** What the model decided, or would have decided, on recent checks. */
export function MonitoringPanel({ mode }: { mode: Enforcement }) {
  const [days, setDays] = useState(7);
  const { data, error, loading, reload } = useApi<any>("/api/v1/models/monitoring", { days });
  const mon = data?.monitoring;
  return (
    <Panel title="Model results on your traffic" aside={
      <label className="flex items-center gap-2 text-sm"><span className="text-muted">Period</span>
        <Select value={days} onChange={(e) => setDays(Number(e.target.value))} className="w-auto">
          <option value={1}>Last day</option><option value={7}>Last 7 days</option><option value={30}>Last 30 days</option>
        </Select></label>}>
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        data.checks_with_trained_model === 0 ? (
          <Empty title="No checks with the model yet">Results appear here once browsers check links while the model is active.</Empty>
        ) : (
          <div className="flex flex-col gap-5">
            <dl className="grid gap-4 sm:grid-cols-4">
              <div><dt className="text-sm text-muted">Checks with the model</dt><dd className="num text-2xl font-semibold">{count(data.checks_with_trained_model)}</dd></div>
              {mon.checks ? <>
                <div><dt className="text-sm text-muted">Model would warn</dt><dd className="num text-2xl font-semibold">{count(mon.model_would_action.warn)}</dd></div>
                <div><dt className="text-sm text-muted">Model would block</dt><dd className="num text-2xl font-semibold">{count(mon.model_would_action.block)}</dd></div>
                <div><dt className="text-sm text-muted">Stricter than the rules</dt><dd className="num text-2xl font-semibold">{count(mon.model_stricter)}</dd></div>
              </> : null}
              {data.warnings_only_blocks_downgraded ? <div><dt className="text-sm text-muted">Blocks turned into warnings</dt><dd className="num text-2xl font-semibold">{count(data.warnings_only_blocks_downgraded)}</dd></div> : null}
            </dl>
            {mon.checks ? (
              <p className="max-w-[75ch] text-sm text-muted">Of {count(mon.heuristic_decided)} checks the rules decided, the model agreed on {count(mon.agree)}, rated {count(mon.model_stricter)} higher and {count(mon.model_less_strict)} lower. {data.note}</p>
            ) : mode === "monitor" ? <p className="text-sm text-muted">No monitored checks in this period.</p> : <p className="max-w-[75ch] text-sm text-muted">{data.note}</p>}
            {mon.model_stricter_examples?.length ? (
              <div className="-mx-5 border-t border-rule-soft">
                <Table head={["When", "Link", "Rules", "Model", "Model would"]} caption="Links the model rated higher than the rules">
                  {mon.model_stricter_examples.map((x: any) => (
                    <tr key={x.verdict_id}>
                      <td className="whitespace-nowrap text-muted">{when(x.created_at)}</td>
                      <td className="min-w-[220px] max-w-[340px] break-all"><Link className="text-action hover:underline" to={`/verdicts/${x.verdict_id}`}>{x.url}</Link></td>
                      <td><RiskBadge level={x.heuristic_risk} /></td>
                      <td><RiskBadge level={x.model_risk} /><span className="block text-[12px] text-muted num">{typeof x.model_score === "number" ? `${x.model_score.toFixed(1)} / 100` : ""}</span></td>
                      <td className="capitalize">{x.would_action}</td>
                    </tr>
                  ))}
                </Table>
              </div>
            ) : null}
          </div>
        )
      ) : null}
    </Panel>
  );
}

/** Verdict detail: the model's private result while it was only monitoring. */
export function ShadowResult({ v }: { v: any }) {
  if (!v.shadow) return null;
  const s = v.shadow;
  return (
    <Panel title="Trained model, monitoring only">
      <p className="mb-3 max-w-[72ch] text-sm text-muted">The model scored this link but did not decide the verdict. Employees saw the result above.</p>
      <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted">Model</dt><dd>{s.model_version}</dd>
        <dt className="text-muted">Would rate</dt><dd><RiskBadge level={riskOf(s.risk_level)} /> <span className="sr-only">{RISK_LABEL[riskOf(s.risk_level)]}</span></dd>
        <dt className="text-muted">Would</dt><dd className="capitalize">{s.would_action}</dd>
        <dt className="text-muted">Score</dt><dd className="num">{typeof s.risk_score === "number" ? `${s.risk_score.toFixed(1)} / 100, model output` : "No score"} (thresholds {thr(s.thresholds?.suspicious)} and {thr(s.thresholds?.high)})</dd>
      </dl>
      {s.explanations?.length ? (
        <ul className="mt-3 flex flex-col gap-1 text-sm">
          {s.explanations.map((e: any, i: number) => (
            <li key={i} className="flex gap-2"><span className={cx("num w-14 shrink-0 text-right", e.contribution > 0 ? "text-high" : "text-low")}>{e.contribution > 0 ? "+" : ""}{Number(e.contribution).toFixed(2)}</span><span className="text-muted">{e.explanation}</span></li>
          ))}
        </ul>
      ) : null}
    </Panel>
  );
}
