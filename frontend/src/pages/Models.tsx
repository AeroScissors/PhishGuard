import { useState } from "react";
import { useApi } from "../lib/useApi";
import { download, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { MODE_LABEL, count, when } from "../lib/format";
import { Button, Check, Confirm, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Panel, Select, Table, TextArea, cx } from "../components/ui";
import { ENFORCEMENT_TEXT, EnforcementPanel, ModelOnboarding, MonitoringPanel, pct as share, type Enforcement } from "./ModelSetup";

const FORMAT: Record<string, string> = { skops: "skops (linear model)", phishguard_tree_json: "PhishGuard tree JSON", xgboost_json: "XGBoost JSON", xgboost_char_stack: "XGBoost + character model" };
const EXPLAIN: Record<string, string> = {
  linear_contribution: "Per-link reasons: weight × value",
  tree_path_contribution: "Per-link reasons: tree path contributions",
  tree_shap: "Per-link reasons: SHAP values",
  shap_tree: "Per-link reasons: SHAP values",
  global_importance: "Reasons not specific to the link",
  none: "No model reasons",
};

const pct = (v: number) => (v * 100).toFixed(2);

function Suggested({ t }: { t: any }) {
  if (!t || typeof t.suspicious !== "number" || typeof t.high !== "number") return null;
  return (
    <p className="mt-2 text-[12px] text-muted">
      Suggested thresholds: suspicious {pct(t.suspicious)}, high {pct(t.high)}{t.selected_on ? `, chosen on ${t.selected_on}` : ""}. Not applied unless you choose them when activating, or set them in Settings.
    </p>
  );
}

/** The independent result the training run reported, so held-out figures are never shown alone. */
function Independent({ report }: { report: any }) {
  const r = report?.independent_evaluation?.at_suspicious;
  if (!r || typeof r.recall !== "number" || typeof r.fpr !== "number") {
    return <p className="mt-2 max-w-[44ch] text-[12px] text-muted">No independent test result in this model's files. Held-out figures come from the model's own data and can be far better than results on new links.</p>;
  }
  return <p className="mt-2 max-w-[44ch] text-[12px] text-muted">Independent test reported by its training run: {share(r.recall)} of phishing links caught, {share(r.fpr, 2)} of legitimate links warned.</p>;
}

const STATUS: Record<string, string> = { active: "Active", inactive: "Inactive", registered: "Registered", rejected: "Rejected", retired: "Retired" };

function Metrics({ m }: { m: any }) {
  if (!m || typeof m !== "object" || !Object.keys(m).length) return <span className="text-muted">None supplied</span>;
  return (
    <dl className="grid grid-cols-[auto_auto] gap-x-3 text-[13px]">
      {Object.entries(m).filter(([, v]) => typeof v === "number").slice(0, 6).map(([k, v]) => (
        <div key={k} className="contents"><dt className="text-muted">{k.replace(/_/g, " ")}</dt><dd className="num">{(v as number).toFixed(3)}</dd></div>
      ))}
    </dl>
  );
}

export function Models() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<any>("/api/v1/models");
  const schema = useApi<any>("/api/v1/models/schema");
  const ob = useApi<any>("/api/v1/models/onboarding");
  const [startMode, setStartMode] = useState<"monitor" | "warn_only">("monitor");
  const reloadAll = () => { void reload(); void ob.reload(); };
  const [scanMsg, setScanMsg] = useState<string>("");
  const [busy, setBusy] = useState("");
  const [confirm, setConfirm] = useState<{ op: "activate" | "rollback" | "deactivate"; m?: any } | null>(null);
  const [ack, setAck] = useState(false);
  const [reason, setReason] = useState("");
  const [applyThresholds, setApplyThresholds] = useState(true);
  const [err, setErr] = useState("");

  const scan = async () => {
    setBusy("scan"); setScanMsg("");
    try {
      const r = await post<{ results: any[] }>("/api/v1/models/scan");
      setScanMsg(r.results.length ? r.results.map((x) => `${x.model_id ?? "Models folder"}: ${x.ok ? "registered" : (x.messages ?? ["rejected"]).join(", ")}`).join(". ") : "No model artifacts found in the models directory.");
      reloadAll();
    } catch (e: any) { setScanMsg(e.message); } finally { setBusy(""); }
  };
  const run = async () => {
    if (!confirm) return;
    setBusy(confirm.op); setErr("");
    try {
      if (confirm.op === "activate") await post(`/api/v1/models/${confirm.m.id}/activate`, {
        confirm: true, reason, apply_recommended_thresholds: !!confirm.m.recommended_thresholds && applyThresholds, enforcement: startMode });
      else if (confirm.op === "rollback") await post(`/api/v1/models/${confirm.m.id}/rollback`);
      else await post("/api/v1/models/deactivate");
      setConfirm(null); reloadAll();
    } catch (e: any) { setErr(e.message); } finally { setBusy(""); }
  };
  const status = data?.status;
  const items: any[] = data?.items ?? [];

  return (
    <Page title="Models and metrics" intro="Which detector is deciding verdicts, and the trained models an external pipeline has supplied."
      actions={can("admin") ? <><Button busy={busy === "scan"} onClick={scan}>Scan models folder</Button>
        {status?.detection_mode === "trained_model" ? <Button tone="danger" onClick={() => { setErr(""); setConfirm({ op: "deactivate" }); }}>Return to heuristics</Button> : null}</> : null}>
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : null}
      {status ? (
        <Panel>
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <p className="text-sm text-muted">Detection mode</p>
              <p className="text-xl font-semibold">{MODE_LABEL[status.detection_mode] ?? status.detection_mode}</p>
              <p className="mt-1">{status.status_text}</p>
              {status.load_error ? <p className="mt-1 text-sm text-high">{status.load_error}</p> : null}
            </div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-1 text-sm">
              <dt className="text-muted">Provider</dt><dd>{status.provider_version}</dd>
              <dt className="text-muted">Feature schema</dt><dd>{data.feature_schema_version}</dd>
            </dl>
          </div>
        </Panel>
      ) : null}
      {scanMsg ? <Notice tone="info">{scanMsg}</Notice> : null}
      {ob.data?.state === "ready" ? <ModelOnboarding ob={ob.data} onDone={reloadAll} /> : null}
      {status?.detection_mode === "trained_model" ? <>
        <EnforcementPanel key={status.model_enforcement} status={status} onChanged={reloadAll} />
        <MonitoringPanel mode={(status.model_enforcement ?? "monitor") as Enforcement} />
      </> : null}
      <Panel title="Registered models" pad={false}>
        {data && !items.length ? (
          <Empty title="No trained model yet">
            <p>{data.empty_state}</p>
            <p className="mt-2">PhishGuard does not train models and shows no accuracy figures until a pipeline supplies a model with measured metrics in its manifest.</p>
          </Empty>
        ) : items.length ? (
          <Table head={["Model", "Status", "Metrics (from manifest)", "Checks", ""]}>
            {items.map((m) => (
              <tr key={m.id}>
                <td className="min-w-[220px]"><span className="font-medium break-all">{m.id}</span>{m.recommended ? <span className="ml-2 text-[12px] font-medium text-low">Recommended</span> : null}
                  <span className="block text-[13px] text-muted">Version {m.model_version}. {m.algorithm}, trained {when(m.training_date)}</span>
                  {m.artifact_format ? <span className="block text-[13px] text-muted">{FORMAT[m.artifact_format] ?? m.artifact_format}{m.explanation_method ? `. ${EXPLAIN[m.explanation_method] ?? m.explanation_method}` : ""}</span> : null}
                  <span className="block text-[13px] text-muted break-all">SHA-256 {m.artifact_sha256?.slice(0, 16)}…</span></td>
                <td><span className={cx(m.status === "active" ? "font-semibold text-low" : m.status === "rejected" ? "text-high" : "")}>{STATUS[m.status] ?? m.status}</span>
                  {m.validation_messages?.length ? <ul className="mt-1 text-[13px] text-muted">{m.validation_messages.slice(0, 3).map((x: string, i: number) => <li key={i}>{x}</li>)}</ul> : null}</td>
                <td><Metrics m={m.metrics} /><span className="mt-1 block text-[12px] text-muted">{m.metrics_source}</span><Independent report={m.evaluation_report} /><Suggested t={m.recommended_thresholds} /></td>
                <td className="text-sm">
                  <span className={m.compatible ? "text-low" : "text-high"}>{m.compatible ? "Schema matches" : `Schema ${m.feature_schema_version} does not match ${m.server_feature_schema_version}`}</span>
                  <span className={cx("block", m.metrics_valid ? "text-low" : "text-high")}>{m.metrics_valid ? "Metrics present" : "Metrics missing or invalid"}</span>
                </td>
                <td className="text-right whitespace-nowrap">{can("admin") ? (
                  m.status === "active" ? <Button onClick={() => { setErr(""); setConfirm({ op: "rollback", m }); }}>Roll back</Button>
                    : m.compatible && m.metrics_valid && m.status !== "rejected" ? <Button tone="primary" onClick={() => { setErr(""); setAck(false); setReason(""); setApplyThresholds(true); setStartMode("monitor"); setConfirm({ op: "activate", m }); }}>Activate</Button> : null
                ) : null}</td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      <Panel title="Feature schema" aside={<Button onClick={() => download("/api/v1/models/schema", undefined, "phishguard-feature-schema.json").catch(() => {})}>Download JSON</Button>}>
        <p className="mb-4 max-w-[72ch] text-sm text-muted">A model must accept exactly these features, in this order. docs/ML_TRAINING_HANDOVER.md explains the format, manifest and activation steps.</p>
        {schema.data ? (
          <details><summary className="cursor-pointer text-sm text-action">Show all {count(schema.data.features.length)} features of schema {schema.data.version}</summary>
            <div className="-mx-5 mt-3 border-t border-rule-soft">
              <Table head={["Order", "Name", "Type", "Meaning"]}>
                {schema.data.features.map((f: any) => <tr key={f.name}><td className="num">{f.index}</td><td className="font-medium whitespace-nowrap">{f.name}</td><td>{f.dtype}</td><td className="text-muted">{f.description}</td></tr>)}
              </Table>
            </div>
          </details>
        ) : schema.loading ? <Loading /> : <ErrorNote error={schema.error} />}
      </Panel>
      <Confirm open={!!confirm} disabled={confirm?.op === "activate" && !ack} busy={!!busy && busy !== "scan"} error={err} onCancel={() => setConfirm(null)} onConfirm={run}
        tone={confirm?.op === "activate" ? "primary" : "danger"}
        title={confirm?.op === "activate" ? `Activate ${confirm.m.id}, version ${confirm.m.model_version}?` : confirm?.op === "rollback" ? "Roll back this model?" : "Return to heuristic detection?"}
        confirmLabel={confirm?.op === "activate" ? "Activate model" : confirm?.op === "rollback" ? "Roll back" : "Use heuristics"}>
        {confirm?.op === "activate" ? (
          <div className="flex flex-col gap-3 text-ink">
            <p className="text-muted">Every new check will be scored by this model. The metrics shown come from its manifest and were not measured by PhishGuard.</p>
            <Field label="Start in" hint={ENFORCEMENT_TEXT[startMode].body + " Blocking by the model is a separate step after activation."}>{(id) => (
              <Select id={id} value={startMode} onChange={(e) => setStartMode(e.target.value as "monitor" | "warn_only")}>
                <option value="monitor">{ENFORCEMENT_TEXT.monitor.title}</option>
                <option value="warn_only">{ENFORCEMENT_TEXT.warn_only.title}</option>
              </Select>)}</Field>
            <Field label="Reason">{(id) => <TextArea id={id} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />}</Field>
            {confirm.m.recommended_thresholds ? (
              <Check label={`Also use its suggested thresholds (suspicious ${pct(confirm.m.recommended_thresholds.suspicious)}, high ${pct(confirm.m.recommended_thresholds.high)}) for trained-model verdicts`}
                checked={applyThresholds} onChange={setApplyThresholds} />
            ) : null}
            <Check label="I have reviewed this model's evaluation" checked={ack} onChange={setAck} />
            {!ack ? <p className="text-[13px] text-muted">Tick the box to enable activation.</p> : null}
          </div>
        ) : confirm?.op === "rollback" ? "The previously active model comes back, with the trained-model thresholds it had, if there was one; otherwise detection returns to the rule-based heuristics. Either way the model starts again in monitoring mode."
          : "All models are deactivated and the rule-based heuristics decide verdicts again."}
      </Confirm>
    </Page>
  );
}

const JOB_STATUS: Record<string, string> = {
  dataset_ready: "Dataset ready",
  no_data: "No labelled data yet",
  training: "Training",
  trained_registered: "Model trained and registered, not active",
  insufficient_data: "Not enough labelled data to train",
  failed: "Training failed",
  training_not_configured: "Dataset ready",
};

const LABEL_NAME: Record<string, string> = { benign_0: "Legitimate", phishing_1: "Phishing", by_source: "By source", skipped: "Skipped" };

/** Label counts of a dataset or training run; some values are counts by source, themselves split by label. */
export function labelSummary(counts: Record<string, unknown> | null | undefined): string {
  if (!counts || !Object.keys(counts).length) return "None";
  const name = (k: string) => LABEL_NAME[k] ?? k.replace(/^base_dataset:/, "").replace(/_/g, " ");
  const value = (v: unknown): string | null => {
    if (typeof v === "number") return v === 0 ? null : count(v);
    if (v && typeof v === "object") {
      const inner = Object.entries(v as Record<string, unknown>).map(([k, x]) => {
        const shown = value(x);
        return shown === null ? null : typeof x === "object" ? `${name(k)} (${shown})` : `${name(k)} ${shown}`;
      }).filter(Boolean);
      return inner.length ? inner.join(", ") : null;
    }
    return v === null || v === undefined ? null : String(v);
  };
  return Object.entries(counts).map(([k, v]) => {
    const shown = typeof v === "number" ? count(v) : value(v);
    return shown === null ? null : `${name(k)}: ${shown}`;
  }).filter(Boolean).join("; ");
}

export function Retraining() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<any>("/api/v1/retraining");
  const [opts, setOpts] = useState({ include_reviewed_feedback: true, include_threat_feeds: false, note: "" });
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const create = async () => {
    setBusy(true); setMsg(null);
    try { const r = await post<any>("/api/v1/retraining", opts); setMsg({ tone: "ok", text: r.message ?? "Dataset prepared." }); void reload(); }
    catch (e: any) { setMsg({ tone: "error", text: e.message }); } finally { setBusy(false); }
  };
  const e = data?.eligible;
  return (
    <Page title="Retraining" intro="Prepare labelled datasets from reviewed reports and threat feeds. Training itself runs on the server with the retrain command, never from the console.">
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : null}
      {data ? (
        <>
          <Panel>
            <p className="text-sm text-muted">Training pipeline</p>
            <p className="text-xl font-semibold">{data.training_status_text}</p>
            {data.retrain_command ? (
              <div className="mt-2 max-w-[72ch] text-sm text-muted">
                <p>Run this in the folder where PhishGuard is installed. It trains on confirmed reports (and threat feeds or a base dataset if you add them), measures the result on held-out sites and registers the new model below. It never activates the model.</p>
                <pre className="mt-2 overflow-x-auto rounded border border-rule-soft bg-ground px-3 py-2 font-mono text-[13px] text-ink">{data.retrain_command}</pre>
              </div>
            ) : null}
          </Panel>
          <Panel title="Labels available">
            <dl className="grid gap-4 sm:grid-cols-4">
              {[["Confirmed false positives", e.approved_false_positive], ["Confirmed missed phishing", e.approved_false_negative], ["Threat-feed URLs", e.threat_feed_indicators], ["Unreviewed reports, left out", e.pending_feedback_excluded]].map(([l, n]) => (
                <div key={l as string}><dt className="text-sm text-muted">{l}</dt><dd className="num text-2xl font-semibold">{count(n as number)}</dd></div>
              ))}
            </dl>
            {can("admin") ? (
              <div className="mt-6 flex flex-col gap-3 border-t border-rule-soft pt-5">
                <Check label="Include confirmed reports" checked={opts.include_reviewed_feedback} onChange={(v) => setOpts({ ...opts, include_reviewed_feedback: v })} />
                <Check label="Include threat-feed URLs as phishing examples" hint="Test fixtures are never included." checked={opts.include_threat_feeds} onChange={(v) => setOpts({ ...opts, include_threat_feeds: v })} />
                <div className="max-w-md"><Field label="Note">{(id) => <Input id={id} value={opts.note} onChange={(ev) => setOpts({ ...opts, note: ev.target.value })} />}</Field></div>
                <div><Button tone="primary" busy={busy} onClick={create}>Prepare dataset</Button></div>
                {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
              </div>
            ) : null}
          </Panel>
          <Panel title="Datasets and training runs" pad={false}>
            {data.items.length ? (
              <Table head={["Prepared", "Rows", "Labels", "Status", ""]}>
                {data.items.map((j: any) => (
                  <tr key={j.id}>
                    <td className="whitespace-nowrap">{when(j.created_at)}</td><td className="num">{count(j.dataset_rows)}</td>
                    <td className="text-[13px]">{labelSummary(j.label_counts)}</td>
                    <td>{JOB_STATUS[j.status] ?? j.status}
                      {j.message ? <span className="block text-[13px] text-muted">{j.message}</span> : null}</td>
                    <td className="text-right">{j.dataset_available && can("analyst") ? <Button onClick={() => download(`/api/v1/retraining/${j.id}/dataset`, undefined, `phishguard-dataset-${j.id.slice(0, 8)}.csv`).catch((er) => setMsg({ tone: "error", text: er.message }))}>Download CSV</Button> : null}</td>
                  </tr>
                ))}
              </Table>
            ) : <Empty title="No datasets prepared yet" />}
          </Panel>
        </>
      ) : null}
    </Page>
  );
}
