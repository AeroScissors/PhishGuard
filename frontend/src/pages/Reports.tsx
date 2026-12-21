import { useState } from "react";
import { useApi } from "../lib/useApi";
import { download } from "../lib/api";
import { ACTION_LABEL, MODE_LABEL, RISK_LABEL, SOURCE_LABEL, count, when, type Action, type Risk } from "../lib/format";
import { Button, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Panel, Table, riskBarClass, cx } from "../components/ui";

const iso = (d: Date) => d.toISOString().slice(0, 10);

function Breakdown({ rows, total, bar }: { rows: [string, number][]; total: number; bar?: (k: string) => string }) {
  return (
    <ul className="flex flex-col gap-2.5 text-sm">
      {rows.map(([k, n]) => (
        <li key={k} className="grid grid-cols-[minmax(120px,1fr)_2fr_auto] items-center gap-3">
          <span>{k}</span>
          <span className="h-2 overflow-hidden rounded-full bg-rule-soft"><span className={cx("block h-full rounded-full", bar ? bar(k) : "bg-action")} style={{ width: `${total ? (n / total) * 100 : 0}%` }} /></span>
          <span className="num w-14 text-right">{count(n)}</span>
        </li>
      ))}
    </ul>
  );
}

export function Reports() {
  const today = new Date();
  const [range, setRange] = useState({ from: iso(new Date(today.getTime() - 29 * 864e5)), to: iso(today) });
  const [applied, setApplied] = useState(range);
  const q = { date_from: new Date(`${applied.from}T00:00:00`).toISOString(), date_to: new Date(`${applied.to}T23:59:59`).toISOString() };
  const { data, error, loading, reload } = useApi<any>("/api/v1/reports/summary", q);
  const [csvErr, setCsvErr] = useState("");
  const riskRows: [string, number][] = data ? (["high", "suspicious", "unknown", "low"] as Risk[]).map((r) => [RISK_LABEL[r], data.by_risk_level[r] ?? 0]) : [];
  const riskKey = Object.fromEntries((["high", "suspicious", "unknown", "low"] as Risk[]).map((r) => [RISK_LABEL[r], r]));

  return (
    <Page title="Reports" intro="A summary for a date range that you can print or save as PDF, plus a CSV of every verdict in it."
      actions={<>
        <Button onClick={() => window.print()}>Print</Button>
        <Button tone="primary" onClick={() => download("/api/v1/reports/verdicts.csv", q, `phishguard-verdicts-${applied.from}-to-${applied.to}.csv`).then(() => setCsvErr("")).catch((e) => setCsvErr(e.message))}>Download CSV</Button>
      </>}>
      <Panel className="no-print">
        <form className="flex flex-wrap items-end gap-4" onSubmit={(e) => { e.preventDefault(); setApplied(range); }}>
          <Field label="From">{(id) => <Input id={id} type="date" required value={range.from} max={range.to} onChange={(e) => setRange({ ...range, from: e.target.value })} />}</Field>
          <Field label="To">{(id) => <Input id={id} type="date" required value={range.to} min={range.from} onChange={(e) => setRange({ ...range, to: e.target.value })} />}</Field>
          <Button tone="primary" type="submit">Show report</Button>
          <p className="text-sm text-muted">Up to 366 days.</p>
        </form>
      </Panel>
      {csvErr ? <Notice tone="error">{csvErr}</Notice> : null}
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data ? (
        <>
          <Panel>
            <p className="text-sm text-muted">{when(data.range.from)} to {when(data.range.to)}</p>
            <p className="mt-1"><span className="num text-[34px] leading-none font-semibold">{count(data.total_checks)}</span> <span className="text-muted">links checked</span></p>
            <p className="mt-2 text-sm text-muted">{data.detection_status?.status_text} Heuristic scores are rule-based risk scores, not probabilities. Report generated {when(data.generated_at)}.</p>
          </Panel>
          {data.total_checks === 0 ? <Panel><Empty title="No checks in this range" /></Panel> : (
            <>
              <div className="grid gap-6 md:grid-cols-2 [&>*]:min-w-0">
                <Panel title="By risk level"><Breakdown rows={riskRows} total={data.total_checks} bar={(k) => riskBarClass(riskKey[k] ?? "unknown")} /></Panel>
                <Panel title="By action"><Breakdown total={data.total_checks} rows={(["block", "warn", "allow"] as Action[]).map((a) => [ACTION_LABEL[a], data.by_action[a] ?? 0])} />
                  <p className="mt-4 text-sm text-muted num">{count(data.proceeded_after_warning)} times someone continued after a warning.{data.alert_only_flagged > 0 ? ` ${count(data.alert_only_flagged)} of the warnings and blocks ${data.alert_only_flagged === 1 ? "was an alert" : "were alerts"} only: the browser opened the page.` : ""}</p></Panel>
                <Panel title="Decided by"><Breakdown total={data.total_checks} rows={Object.entries(data.by_decision_source as Record<string, number>).map(([k, n]) => [SOURCE_LABEL[k] ?? k, n])} /></Panel>
                <Panel title="Detection mode"><Breakdown total={data.total_checks} rows={Object.entries(data.by_detection_mode as Record<string, number>).map(([k, n]) => [MODE_LABEL[k] ?? k, n])} /></Panel>
              </div>
              <div className="grid gap-6 md:grid-cols-2 [&>*]:min-w-0">
                <Panel title="Most flagged domains" pad={false}>
                  {data.top_blocked_or_warned_domains.length ? <Table head={["Domain", "Warnings and blocks"]}>
                    {data.top_blocked_or_warned_domains.map((d: any) => <tr key={d.domain}><td className="break-all">{d.domain}</td><td className="num">{count(d.count)}</td></tr>)}
                  </Table> : <Empty title="Nothing was flagged" />}
                </Panel>
                <Panel title="Checks by device" pad={false}>
                  <Table head={["Device", "Checks"]}>{data.checks_by_device.map((d: any) => <tr key={d.device}><td>{d.device}</td><td className="num">{count(d.count)}</td></tr>)}</Table>
                </Panel>
              </div>
              <Panel title="False-positive reports">
                <p className="text-sm num">{count(data.feedback.pending ?? 0)} waiting, {count(data.feedback.approved ?? 0)} confirmed, {count(data.feedback.rejected ?? 0)} rejected.</p>
              </Panel>
            </>
          )}
        </>
      ) : null}
    </Page>
  );
}
