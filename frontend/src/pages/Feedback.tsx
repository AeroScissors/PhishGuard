import { Link } from "react-router";
import { useState } from "react";
import { useApi } from "../lib/useApi";
import { download, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { when } from "../lib/format";
import { Button, Empty, ErrorNote, Loading, Notice, Page, Panel, RiskBadge, Select, Table, TextArea, cx } from "../components/ui";

const KIND: Record<string, string> = { false_positive: "Wrongly flagged", false_negative: "Missed phishing" };

function Review({ item, onDone }: { item: any; onDone: () => void }) {
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState<"" | "approved" | "rejected">("");
  const [err, setErr] = useState("");
  const decide = async (decision: "approved" | "rejected") => {
    setBusy(decision); setErr("");
    try { await post(`/api/v1/feedback/${item.id}/review`, { decision, notes }); onDone(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(""); }
  };
  return (
    <div className="flex flex-col gap-2">
      <TextArea aria-label="Review notes" rows={2} placeholder="Notes for the audit log (optional)" value={notes} onChange={(e) => setNotes(e.target.value)} />
      <div className="flex gap-2">
        <Button tone="primary" busy={busy === "approved"} disabled={!!busy} onClick={() => decide("approved")}>Confirm report</Button>
        <Button busy={busy === "rejected"} disabled={!!busy} onClick={() => decide("rejected")}>Reject report</Button>
      </div>
      {err ? <p className="text-sm text-high">{err}</p> : null}
    </div>
  );
}

export function Feedback() {
  const { can } = useAuth();
  const [status, setStatus] = useState("pending");
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/feedback", { status });
  const [exportErr, setExportErr] = useState("");
  const exp = async (fmt: "csv" | "jsonl") => {
    setExportErr("");
    try { await download("/api/v1/feedback/export", { fmt }, `phishguard-reviewed-feedback.${fmt}`); } catch (e: any) { setExportErr(e.message); }
  };
  return (
    <Page title="False-positive reports" intro="Reports sent from the warning page or the extension's popup. Only reports you confirm here are ever exported as labels; unreviewed reports are never used."
      actions={can("analyst") ? <><Button onClick={() => exp("csv")}>Export confirmed as CSV</Button><Button onClick={() => exp("jsonl")}>Export as JSONL</Button></> : null}>
      {exportErr ? <Notice tone="error">{exportErr}</Notice> : null}
      <div className="flex items-center gap-3 text-sm">
        <label htmlFor="fb-status">Show</label>
        <Select id="fb-status" value={status} onChange={(e) => setStatus(e.target.value)} className="w-auto">
          <option value="pending">Waiting for review</option><option value="approved">Confirmed</option><option value="rejected">Rejected</option><option value="">All reports</option>
        </Select>
      </div>
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false}>
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? (
          <Empty title={status === "pending" ? "No reports waiting for review" : "No reports here"}>When someone uses "Report it" on a warning page or "Report a mistake" in the extension's popup, the report appears here.</Empty>
        ) : data ? (
          <Table head={["Website", "Report", "Original verdict", "Sent", status === "pending" && can("analyst") ? "Review" : "Status"]}>
            {data.items.map((f) => (
              <tr key={f.id}>
                <td className="max-w-[280px]">
                  {f.verdict ? <Link to={`/verdicts/${f.verdict.id}`} className="block truncate font-medium hover:underline">{f.verdict.hostname}</Link> : "Verdict removed by retention"}
                  {f.verdict ? <span className="block truncate text-[13px] text-muted" title={f.verdict.url}>{f.verdict.url}</span> : null}
                </td>
                <td className="min-w-[200px]"><span className="font-medium">{KIND[f.kind] ?? f.kind}</span><span className="block text-muted">{f.comment || "No comment"}</span></td>
                <td>{f.verdict ? <><RiskBadge level={f.verdict.risk_level} /><span className="block text-[13px] text-muted">{f.verdict.top_reason}</span></> : null}</td>
                <td className="whitespace-nowrap text-muted">{when(f.created_at)}</td>
                <td className="min-w-[240px]">
                  {f.status === "pending" && can("analyst") ? <Review item={f} onDone={reload} /> : (
                    <span className={cx("capitalize", f.status === "approved" ? "text-low" : f.status === "rejected" ? "text-muted" : "")}>
                      {f.status === "approved" ? "Confirmed" : f.status}{f.reviewer ? ` by ${f.reviewer}` : ""}
                      {f.review_notes ? <span className="block text-[13px] text-muted normal-case">{f.review_notes}</span> : null}
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
    </Page>
  );
}
