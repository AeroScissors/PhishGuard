import { Link, useNavigate } from "react-router";
import { useState, type FormEvent } from "react";
import { useApi } from "../lib/useApi";
import { ACTION_LABEL, ago, count, day, RISK_LABEL, SOURCE_LABEL, type Risk } from "../lib/format";
import { Button, Empty, ErrorNote, Field, Input, Loading, Page, Panel, RiskBadge, riskBarClass, Select, cx } from "../components/ui";

interface Analytics {
  window_days: number;
  totals: Record<string, number>;
  series: { date: string; checked: number; blocked: number; warned: number; suspicious: number; high: number }[];
  top_flagged_domains: { domain: string; count: number; last_seen: string }[];
  recent_detections: any[];
  threat_feeds: { id: string; name: string; enabled: boolean; freshness: string; entry_count: number; last_success_at: string | null; last_error: string; is_fixture: boolean }[];
  detection: { detection_mode: string; status_text: string; load_error: string };
  health: { database: boolean; redis: boolean };
}

/** The proportion of checked links at each risk level, as one strip. */
function RiskStrip({ t }: { t: Record<string, number> }) {
  const checked = t.checked ?? 0;
  const high = t.high_risk ?? 0, sus = t.suspicious ?? 0, unk = t.unknown ?? 0;
  const low = Math.max(0, checked - high - sus - unk);
  const parts: [Risk, number][] = [["high", high], ["suspicious", sus], ["unknown", unk], ["low", low]];
  return (
    <div>
      <div className="flex h-5 w-full overflow-hidden rounded-full bg-rule-soft" role="img"
        aria-label={parts.map(([r, n]) => `${RISK_LABEL[r]} ${n}`).join(", ")}>
        {checked ? parts.filter(([, n]) => n > 0).map(([r, n]) => (
          <div key={r} className={cx("h-full border-r-2 border-panel last:border-r-0", riskBarClass(r))} style={{ width: `${(n / checked) * 100}%`, minWidth: 6 }} />
        )) : null}
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4">
        {parts.map(([r, n]) => (
          <div key={r} className="flex items-baseline gap-2">
            <span aria-hidden className={cx("size-2.5 shrink-0 translate-y-[-1px] rounded-full", riskBarClass(r))} />
            <dt className="text-sm text-muted">{RISK_LABEL[r]}</dt>
            <dd className="num ml-auto text-lg font-semibold sm:ml-0">{count(n)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function DailyChart({ series }: { series: Analytics["series"] }) {
  const max = Math.max(1, ...series.map((s) => s.checked));
  const w = 100 / Math.max(1, series.length);
  return (
    <figure>
      <svg viewBox="0 0 100 40" preserveAspectRatio="none" className="h-40 w-full" role="img"
        aria-label={`Links checked per day over ${series.length} days. Highest day: ${max}.`}>
        {series.map((s, i) => {
          const x = i * w + w * 0.18, bw = w * 0.64;
          const hTotal = (s.checked / max) * 38;
          const hHigh = (s.high / max) * 38, hSus = (s.suspicious / max) * 38;
          return (
            <g key={s.date}>
              <title>{`${day(s.date)}: ${s.checked} checked, ${s.high} high risk, ${s.suspicious} suspicious`}</title>
              <rect x={x} y={40 - hTotal} width={bw} height={hTotal} className="fill-rule" />
              <rect x={x} y={40 - hHigh - hSus} width={bw} height={hSus} className="fill-suspicious" />
              <rect x={x} y={40 - hHigh} width={bw} height={hHigh} className="fill-high" />
            </g>
          );
        })}
      </svg>
      <figcaption className="mt-2 flex justify-between text-[13px] text-muted">
        <span>{day(series[0]?.date)}</span><span>{day(series[series.length - 1]?.date)}</span>
      </figcaption>
    </figure>
  );
}

/** "Blocked by block list", or "Warned, could not be analysed". */
function decidedBy(v: { action: string; decision_source: string; browser_mode?: string | null }): string {
  const act = ACTION_LABEL[v.action as keyof typeof ACTION_LABEL] ?? v.action;
  const src = (SOURCE_LABEL[v.decision_source] ?? v.decision_source).toLowerCase();
  const alertOnly = v.browser_mode === "alert_only" && v.action !== "allow" ? " (alert only)" : "";
  return (v.decision_source === "unavailable" ? `${act}, ${src}` : `${act} by ${src}`) + alertOnly;
}

/** A quick way into the Check a link page. */
function QuickCheck() {
  const navigate = useNavigate();
  const [url, setUrl] = useState("");
  const go = (e: FormEvent) => { e.preventDefault(); if (url.trim()) navigate(`/check?url=${encodeURIComponent(url.trim())}`); };
  return (
    <Panel>
      <form onSubmit={go} className="flex flex-wrap items-end gap-3">
        <div className="min-w-[260px] flex-1"><Field label="Check a link">{(id) => <Input id={id} type="text" inputMode="url" autoComplete="off" spellCheck={false} placeholder="Paste a web address" value={url} onChange={(e) => setUrl(e.target.value)} />}</Field></div>
        <Button tone="primary" type="submit" disabled={!url.trim()}>Check</Button>
      </form>
    </Panel>
  );
}

export function Dashboard() {
  const [days, setDays] = useState(14);
  const { data, error, loading, reload } = useApi<Analytics>("/api/v1/analytics", { days });
  return (
    <Page title="Dashboard" intro="What PhishGuard has seen across your enrolled browsers."
      actions={<label className="flex items-center gap-2 text-sm">Period
        <Select value={days} onChange={(e) => setDays(Number(e.target.value))} className="w-auto">
          <option value={1}>Last 24 hours</option><option value={7}>Last 7 days</option><option value={14}>Last 14 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option>
        </Select></label>}>
      <QuickCheck />
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        <>
          <Panel>
            <div className="mb-5 flex flex-wrap items-baseline justify-between gap-3">
              <p className="text-[15px]"><span className="num text-[34px] leading-none font-semibold tracking-tight">{count(data.totals.checked)}</span> <span className="text-muted">links checked</span></p>
              <p className="text-sm text-muted num">{count(data.totals.blocked)} blocked, {count(data.totals.warned)} warned, {count(data.totals.proceeded_after_warning)} continued after a warning{(data.totals.alert_only ?? 0) > 0 ? ` · ${count(data.totals.alert_only)} ${data.totals.alert_only === 1 ? "was an alert" : "were alerts"} only: the browser opened the page` : ""}</p>
            </div>
            <RiskStrip t={data.totals} />
          </Panel>

          <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] [&>*]:min-w-0">
            <Panel title="Checks per day" aside={<span className="flex gap-3 text-[13px] text-muted">
              <span className="flex items-center gap-1.5"><i className="size-2 rounded-full bg-high" />High risk</span>
              <span className="flex items-center gap-1.5"><i className="size-2 rounded-full bg-suspicious" />Suspicious</span>
              <span className="flex items-center gap-1.5"><i className="size-2 rounded-full bg-rule" />Other</span></span>}>
              {data.totals.checked ? <DailyChart series={data.series} /> : <Empty title="No links checked in this period" action={<Link to="/start" className="text-action hover:underline">Go to Get started</Link>}>Check a link above or connect a browser, and results appear here. Get started walks you through both.</Empty>}
            </Panel>
            <Panel title="System">
              <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2.5 text-sm">
                <dt className="text-muted">Detection</dt><dd>{data.detection.status_text}{data.detection.load_error ? <span className="block text-high">{data.detection.load_error}</span> : null}</dd>
                <dt className="text-muted">Database</dt><dd className={data.health.database ? "text-low" : "text-high"}>{data.health.database ? "Healthy" : "Not reachable"}</dd>
                <dt className="text-muted">Cache</dt><dd className={data.health.redis ? "text-low" : "text-suspicious"}>{data.health.redis ? "Healthy" : "Not reachable, running without cache"}</dd>
                <dt className="text-muted">Browsers</dt><dd className="num">{count(data.totals.active_devices_24h)} active today of {count(data.totals.enrolled_devices)} enrolled</dd>
                <dt className="text-muted">Reports</dt><dd><Link to="/feedback" className="text-action underline-offset-2 hover:underline">{count(data.totals.pending_feedback)} waiting for review</Link></dd>
              </dl>
              <h3 className="mt-5 mb-2 text-sm font-semibold">Threat feeds</h3>
              <ul className="flex flex-col gap-1.5 text-sm">
                {data.threat_feeds.map((f) => (
                  <li key={f.id} className="flex justify-between gap-3">
                    <span className="truncate">{f.name}</span>
                    <span className={cx("whitespace-nowrap", !f.enabled ? "text-muted" : f.last_error ? "text-high" : f.freshness === "fresh" ? "text-low" : "text-suspicious")}>
                      {!f.enabled ? "Off" : f.last_error ? "Last sync failed" : f.last_success_at ? `Synced ${ago(f.last_success_at)}` : "Not synced yet"}
                    </span>
                  </li>
                ))}
              </ul>
            </Panel>
          </div>

          <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr] [&>*]:min-w-0">
            <Panel title="Recent warnings and blocks" pad={false} aside={<Link to="/verdicts?flagged_only=true" className="text-sm text-action hover:underline">Open history</Link>}>
              {data.recent_detections.length ? (
                <ul>
                  {data.recent_detections.map((v) => (
                    <li key={v.id} className="flex gap-3 border-b border-rule-soft px-5 py-3 last:border-0">
                      <span className={cx("w-1 shrink-0 rounded-full", riskBarClass(v.risk_level))} aria-hidden />
                      <div className="min-w-0 flex-1">
                        <Link to={`/verdicts/${v.id}`} className="block truncate font-medium hover:underline">{v.hostname}</Link>
                        <p className="truncate text-sm text-muted">{v.top_reason}</p>
                        <p className="mt-1 flex items-center gap-2 text-[13px] text-muted sm:hidden"><RiskBadge level={v.risk_level} />{decidedBy(v)}, {ago(v.created_at)}</p>
                      </div>
                      <div className="shrink-0 text-right text-[13px] text-muted max-sm:hidden">
                        <RiskBadge level={v.risk_level} />
                        <p className="mt-1">{decidedBy(v)}, {ago(v.created_at)}</p>
                      </div>
                    </li>
                  ))}
                </ul>
              ) : <Empty title="Nothing flagged in this period" />}
            </Panel>
            <Panel title="Most flagged domains" pad={false}>
              {data.top_flagged_domains.length ? (
                <ol className="text-sm">
                  {data.top_flagged_domains.map((d) => (
                    <li key={d.domain} className="flex justify-between gap-3 border-b border-rule-soft px-5 py-2.5 last:border-0">
                      <Link to={`/verdicts?q=${encodeURIComponent(d.domain)}`} className="truncate hover:underline">{d.domain}</Link>
                      <span className="num text-muted">{count(d.count)}</span>
                    </li>
                  ))}
                </ol>
              ) : <Empty title="No flagged domains yet" />}
            </Panel>
          </div>
        </>
      ) : null}
    </Page>
  );
}
