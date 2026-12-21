import { Link, useParams, useSearchParams } from "react-router";
import { useState, type FormEvent } from "react";
import { useApi } from "../lib/useApi";
import { post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { MATCH_LABEL, MODE_LABEL, RISK_LABEL, SOURCE_LABEL, TRIGGER_LABEL, riskOf, score, when } from "../lib/format";
import { ShadowResult } from "./ModelSetup";
import { ALERT_ONLY_NOTE, ActionText, Button, Check, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Pager, Panel, RiskBadge, Select, Table, TextArea, riskBarClass, cx } from "../components/ui";

/** A check made from the console has no device and the "manual" trigger. */
const sourceOf = (v: { device_name?: string | null; trigger?: string }) => v.device_name ?? (v.trigger === "manual" ? "Website check" : "Unknown");

export function Verdicts() {
  const [sp, setSp] = useSearchParams();
  const page = Number(sp.get("page") ?? "1") || 1;
  const filters = {
    q: sp.get("q") ?? "", risk_level: sp.get("risk_level") ?? "", action: sp.get("action") ?? "",
    source: sp.get("source") ?? "", date_from: sp.get("date_from") ?? "", date_to: sp.get("date_to") ?? "",
    flagged_only: sp.get("flagged_only") === "true",
  };
  const [draft, setDraft] = useState(filters);
  const query = {
    page, page_size: 50, q: filters.q, risk_level: filters.risk_level, action: filters.action, source: filters.source,
    date_from: filters.date_from ? new Date(`${filters.date_from}T00:00:00`).toISOString() : "",
    date_to: filters.date_to ? new Date(`${filters.date_to}T23:59:59`).toISOString() : "",
    flagged_only: filters.flagged_only || "",
  };
  const { data, error, loading, reload } = useApi<{ items: any[]; total: number; pages: number }>("/api/v1/verdicts", query);
  const apply = (e: FormEvent) => {
    e.preventDefault();
    const n = new URLSearchParams();
    for (const [k, v] of Object.entries(draft)) if (v) n.set(k, String(v));
    setSp(n);
  };
  const setPage = (p: number) => { const n = new URLSearchParams(sp); n.set("page", String(p)); setSp(n); };

  return (
    <Page title="Verdict history" intro="Every link a protected browser asked about, newest first. URLs are stored with secrets and tokens removed.">
      <Panel>
        <form onSubmit={apply} className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Search">{(id) => <Input id={id} placeholder="Hostname or URL" value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })} />}</Field>
          <Field label="Risk">{(id) => <Select id={id} value={draft.risk_level} onChange={(e) => setDraft({ ...draft, risk_level: e.target.value })}>
            <option value="">Any risk</option><option value="high">High risk</option><option value="suspicious">Suspicious</option><option value="low">Low risk</option><option value="unknown">Unknown</option></Select>}</Field>
          <Field label="Action">{(id) => <Select id={id} value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })}>
            <option value="">Any action</option><option value="block">Blocked</option><option value="warn">Warned</option><option value="allow">Allowed</option></Select>}</Field>
          <Field label="Decided by">{(id) => <Select id={id} value={draft.source} onChange={(e) => setDraft({ ...draft, source: e.target.value })}>
            <option value="">Anything</option>{Object.entries(SOURCE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>}</Field>
          <Field label="From">{(id) => <Input id={id} type="date" value={draft.date_from} onChange={(e) => setDraft({ ...draft, date_from: e.target.value })} />}</Field>
          <Field label="To">{(id) => <Input id={id} type="date" value={draft.date_to} onChange={(e) => setDraft({ ...draft, date_to: e.target.value })} />}</Field>
          <div className="flex items-end pb-2"><Check label="Warnings and blocks only" checked={draft.flagged_only} onChange={(v) => setDraft({ ...draft, flagged_only: v })} /></div>
          <div className="flex items-end gap-2">
            <Button tone="primary" type="submit">Apply filters</Button>
            <Button type="button" onClick={() => { setDraft({ q: "", risk_level: "", action: "", source: "", date_from: "", date_to: "", flagged_only: false }); setSp(new URLSearchParams()); }}>Clear</Button>
          </div>
        </form>
      </Panel>
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false} title={data ? `${data.total.toLocaleString()} verdicts` : "Verdicts"}>
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? <Empty title="No verdicts match these filters" /> : data ? (
          <>
            <Table caption="Verdicts" head={["Website", "Risk", "Action", "Score", "Decided by", "Device or source", "When"]}>
              {data.items.map((v) => (
                <tr key={v.id} className="hover:bg-ground/60">
                  <td className="max-w-[300px]">
                    <div className="flex gap-2.5">
                      <span aria-hidden className={cx("w-1 shrink-0 rounded-full", riskBarClass(v.risk_level))} />
                      <div className="min-w-0">
                        <Link to={`/verdicts/${v.id}`} className="block truncate font-medium hover:underline">{v.hostname}</Link>
                        <span className="block truncate text-[13px] text-muted" title={v.url}>{v.url}</span>
                      </div>
                    </div>
                  </td>
                  <td><RiskBadge level={v.risk_level} />{v.model_would && v.model_would !== v.risk_level ? <span className="mt-1 block text-[13px] whitespace-nowrap text-muted">Model: {RISK_LABEL[riskOf(v.model_would)]}</span> : null}</td>
                  <td><ActionText action={v.action} alertOnly={v.browser_mode === "alert_only"} />{v.user_proceeded ? <span className="block text-[13px] text-muted">User continued</span> : null}</td>
                  <td className="num whitespace-nowrap">{score(v.risk_score, v.score_type).split(", ")[0]}{score(v.risk_score, v.score_type).split(", ")[1] ? <span className="block text-[12px] text-muted">{score(v.risk_score, v.score_type).split(", ")[1]}</span> : null}</td>
                  <td className="min-w-[110px]">{SOURCE_LABEL[v.decision_source] ?? v.decision_source}</td>
                  <td className="max-w-[160px] truncate">{sourceOf(v)}</td>
                  <td className="whitespace-nowrap text-muted">{when(v.created_at)}</td>
                </tr>
              ))}
            </Table>
            <Pager page={page} pages={data.pages} onPage={setPage} />
          </>
        ) : null}
      </Panel>
    </Page>
  );
}

function AddRule({ host, url, onDone }: { host: string; url: string; onDone: (msg: string) => void }) {
  const [list, setList] = useState<"allowlist" | "blocklist">("allowlist");
  const [match, setMatch] = useState("exact_host");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const res = await post<{ conflicts?: unknown[] }>(`/api/v1/${list}`, { match_type: match, value: match === "exact_url" ? url : host, reason });
      onDone(`${list === "allowlist" ? "Allow" : "Block"} rule added.${res.conflicts?.length ? " It conflicts with another rule; block rules win. See Allow and block lists." : ""}`);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={save} className="grid gap-4 sm:grid-cols-2">
      <Field label="List">{(id) => <Select id={id} value={list} onChange={(e) => setList(e.target.value as any)}><option value="allowlist">Allow list</option><option value="blocklist">Block list</option></Select>}</Field>
      <Field label="Match">{(id) => <Select id={id} value={match} onChange={(e) => setMatch(e.target.value)}>
        {Object.entries(MATCH_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>}</Field>
      <div className="sm:col-span-2"><Field label="Reason" hint="Kept in the audit log.">{(id) => <Input id={id} required minLength={3} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field></div>
      {err ? <div className="sm:col-span-2"><Notice tone="error">{err}</Notice></div> : null}
      <div><Button tone="primary" type="submit" busy={busy}>Add rule</Button></div>
    </form>
  );
}

export function VerdictDetail() {
  const { id } = useParams();
  const { can } = useAuth();
  const { data: v, error, loading, reload } = useApi<any>(`/api/v1/verdicts/${id}`);
  const [msg, setMsg] = useState("");
  const [adding, setAdding] = useState(false);
  if (loading && !v) return <Page title="Verdict"><Loading /></Page>;
  if (error || !v) return <Page title="Verdict"><ErrorNote error={error} onRetry={reload} /></Page>;
  const signals: any[] = v.explanations ?? [];
  return (
    <Page title={v.hostname} intro={v.summary} actions={<Link to="/verdicts" className="text-sm text-action hover:underline">Back to history</Link>}>
      {msg ? <Notice tone="ok">{msg}</Notice> : null}
      <div className="grid gap-6 2xl:grid-cols-[1fr_1.3fr] [&>*]:min-w-0">
        <Panel title="Verdict">
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
            <dt className="text-muted">Risk</dt><dd><RiskBadge level={v.risk_level} /></dd>
            <dt className="text-muted">Action</dt><dd><ActionText action={v.action} alertOnly={v.browser_mode === "alert_only"} />{v.user_proceeded ? ", user continued past the warning" : ""}{v.browser_mode === "alert_only" && v.action !== "allow" ? <span className="block text-muted">{ALERT_ONLY_NOTE}</span> : null}{v.action_capped ? <span className="block text-muted">The model would have blocked. Warnings-only mode turned this into a warning.</span> : null}</dd>
            <dt className="text-muted">Decided by</dt><dd>{SOURCE_LABEL[v.decision_source] ?? v.decision_source}</dd>
            <dt className="text-muted">Detection</dt><dd>{MODE_LABEL[v.detection_mode] ?? v.detection_mode}{v.model_version ? `, ${v.model_version}` : ""}</dd>
            <dt className="text-muted">Score</dt><dd className="num">{score(v.risk_score, v.score_type)}{v.score_type === "heuristic_score" ? <span className="block text-muted">A rule-based risk score, not a probability.</span> : null}</dd>
            <dt className="text-muted">URL</dt><dd className="break-all">{v.url}</dd>
            <dt className="text-muted">Domain</dt><dd>{v.domain ?? "None"}</dd>
            <dt className="text-muted">Device or source</dt><dd>{sourceOf(v)}</dd>
            <dt className="text-muted">Trigger</dt><dd>{TRIGGER_LABEL[v.trigger] ?? v.trigger}{v.cached ? ", answered from cache" : ""}</dd>
            <dt className="text-muted">When</dt><dd>{when(v.created_at)}</dd>
            <dt className="text-muted">Schema</dt><dd>Feature schema {v.feature_schema_version}</dd>
            {v.latency_ms != null ? <><dt className="text-muted">Check took</dt><dd className="num">{Number(v.latency_ms).toFixed(1)} ms</dd></> : null}
          </dl>
        </Panel>
        <Panel title="Why" pad={false}>
          {signals.length ? (
            <Table head={["Signal", "Value", "Contribution", "Explanation"]}>
              {signals.map((s, i) => (
                <tr key={i}>
                  <td className="whitespace-nowrap font-medium">{s.feature}</td>
                  <td className="num">{String(s.value)}</td>
                  <td className={cx("num", s.contribution > 0 ? "text-high" : s.contribution < 0 ? "text-low" : "text-muted")}>{s.contribution > 0 ? "+" : ""}{s.contribution}</td>
                  <td className="min-w-[240px] text-muted">{s.explanation}</td>
                </tr>
              ))}
            </Table>
          ) : (["heuristic", "trained_model", "test_mock"].includes(v.decision_source)
            ? <Empty title="No warning signs found">None of the detector's checks raised this link's score. That is not a guarantee the website is safe.</Empty>
            : <Empty title="No detector signals">This verdict came from the {(SOURCE_LABEL[v.decision_source] ?? v.decision_source).toLowerCase()}, so the detector's signals were not used.</Empty>)}
          {v.policy?.conflicts?.length ? <div className="p-5"><Notice tone="warn">Allow and block rules both matched this link. The block rule won.</Notice></div> : null}
          {v.threat_intel?.matched ? <div className="px-5 pb-5 text-sm">Matched threat feed: {(v.threat_intel.matches ?? []).map((m: any) => `${m.feed_name}${m.is_fixture ? " (test fixture)" : ""}`).join(", ") || "unknown"}.</div> : null}
        </Panel>
      </div>
      <ShadowResult v={v} />
      {v.feedback?.length ? (
        <Panel title="Reports about this verdict" pad={false}>
          <Table head={["Kind", "Comment", "Status", "Sent"]}>
            {v.feedback.map((f: any) => <tr key={f.id}><td>{f.kind === "false_positive" ? "Wrongly flagged" : "Missed phishing"}</td><td>{f.comment || "No comment"}</td><td className="capitalize">{f.status}</td><td className="text-muted">{when(f.created_at)}</td></tr>)}
          </Table>
        </Panel>
      ) : null}
      {can("analyst") ? (
        <Panel title="Add a rule for this website">
          {adding ? <AddRule host={v.hostname} url={v.url} onDone={(m) => { setMsg(m); setAdding(false); }} /> :
            <Button onClick={() => setAdding(true)}>Add an allow or block rule</Button>}
          <p className="mt-3 text-sm text-muted">Rules apply to new checks straight away. Cached verdicts are cleared when a rule changes.</p>
        </Panel>
      ) : null}
      <Panel title="Stored features">
        {v.features ? (
          <details><summary className="cursor-pointer text-sm text-action">Show the {Object.keys(v.features).length} feature values used for this verdict</summary>
            <TextArea readOnly rows={12} className="mt-3 text-[13px]" value={JSON.stringify(v.features, null, 2)} />
          </details>
        ) : <p className="text-sm text-muted">Feature values were not stored for this verdict.</p>}
      </Panel>
    </Page>
  );
}
