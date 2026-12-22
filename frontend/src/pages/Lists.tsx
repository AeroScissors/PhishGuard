import { useState, type FormEvent } from "react";
import { useApi } from "../lib/useApi";
import { del, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { MATCH_LABEL, when } from "../lib/format";
import { Button, Check, Confirm, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Panel, Select, Table, cx } from "../components/ui";

type Kind = "blocklist" | "allowlist";
interface Entry { id: string; match_type: string; value: string; reason: string; created_at: string; created_by: string | null; expires_at: string | null; expired: boolean; deleted_at: string | null; deleted_by: string | null }

const COPY: Record<Kind, { tab: string; add: string; empty: string; hint: string }> = {
  blocklist: { tab: "Block list", add: "Add block rule", empty: "No block rules", hint: "Blocked websites cannot be opened from a protected browser. Hostname rules are also enforced by the browser itself, so they work even before a check finishes." },
  allowlist: { tab: "Allow list", add: "Add allow rule", empty: "No allow rules", hint: "Allowed websites skip the detector. They also win over threat-feed matches, unless you change that in Settings. A block rule still wins if both match." },
};

function AddForm({ kind, onAdded }: { kind: Kind; onAdded: (conflicts: number) => void }) {
  const [f, setF] = useState({ match_type: "exact_host", value: "", reason: "", expires: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const res = await post<{ conflicts?: unknown[] }>(`/api/v1/${kind}`, {
        match_type: f.match_type, value: f.value, reason: f.reason,
        expires_at: f.expires ? new Date(`${f.expires}T23:59:59`).toISOString() : null,
      });
      setF({ match_type: f.match_type, value: "", reason: "", expires: "" });
      onAdded(res.conflicts?.length ?? 0);
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  const placeholder = f.match_type === "exact_url" ? "https://login.example.com/path" : "login.example.com";
  return (
    <form onSubmit={submit} className="grid gap-4 md:grid-cols-[200px_1fr_1fr_170px_auto] md:items-end">
      <Field label="Match">{(id) => <Select id={id} value={f.match_type} onChange={(e) => setF({ ...f, match_type: e.target.value })}>
        {Object.entries(MATCH_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>}</Field>
      <Field label={f.match_type === "exact_url" ? "URL" : "Hostname"}>{(id) => <Input id={id} required value={f.value} placeholder={placeholder} onChange={(e) => setF({ ...f, value: e.target.value })} />}</Field>
      <Field label="Reason">{(id) => <Input id={id} required minLength={3} value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} />}</Field>
      <Field label="Expires (optional)">{(id) => <Input id={id} type="date" value={f.expires} onChange={(e) => setF({ ...f, expires: e.target.value })} />}</Field>
      <Button tone="primary" type="submit" busy={busy} className="justify-center">{COPY[kind].add}</Button>
      {err ? <div className="md:col-span-5"><Notice tone="error">{err}</Notice></div> : null}
    </form>
  );
}

export function Lists() {
  const { can } = useAuth();
  const [kind, setKind] = useState<Kind>("blocklist");
  const [q, setQ] = useState("");
  const [showDeleted, setShowDeleted] = useState(false);
  const { data, error, loading, reload } = useApi<{ items: Entry[]; conflicts: any[] }>(`/api/v1/${kind}`, { q, include_deleted: showDeleted || "" });
  const [removing, setRemoving] = useState<Entry | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState("");
  const [rmErr, setRmErr] = useState("");

  const remove = async () => {
    if (!removing) return;
    setBusy(true); setRmErr("");
    try { await del(`/api/v1/${kind}/${removing.id}`); setRemoving(null); setMsg("Rule removed. It stays in the history below and in the audit log."); void reload(); }
    catch (e: any) { setRmErr(e.message); } finally { setBusy(false); }
  };

  return (
    <Page title="Allow and block lists" intro="Rules your team sets by hand. Block rules always win over allow rules.">
      <div role="tablist" aria-label="Lists" className="flex gap-1 border-b border-rule">
        {(["blocklist", "allowlist"] as Kind[]).map((k) => (
          <button key={k} role="tab" aria-selected={kind === k} onClick={() => { setKind(k); setMsg(""); }}
            className={cx("-mb-px border-b-2 px-4 py-2 text-[15px]", kind === k ? "border-action font-semibold text-ink" : "border-transparent text-muted hover:text-ink")}>{COPY[k].tab}</button>
        ))}
      </div>
      <p className="max-w-[75ch] text-sm text-muted">{COPY[kind].hint}</p>
      {msg ? <Notice tone="ok">{msg}</Notice> : null}
      {data?.conflicts?.length ? (
        <Notice tone="warn">
          <p className="font-medium">{data.conflicts.length} allow and block rules overlap. The block rule wins in each case.</p>
          <ul className="mt-1 list-disc pl-5">{data.conflicts.slice(0, 8).map((c: any, i: number) => <li key={i}>Allow rule {c.allow_rule?.value} overlaps block rule {c.block_rule?.value}</li>)}</ul>
        </Notice>
      ) : null}
      {can("analyst") ? <Panel title={COPY[kind].add}><AddForm kind={kind} onAdded={(n) => { setMsg(n ? "Rule added. It overlaps another rule; see the note above." : "Rule added. It applies to new checks now."); void reload(); }} /></Panel> : null}
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false} title="Rules" aside={<div className="flex flex-wrap items-center gap-4">
        <Input aria-label="Search rules" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} className="w-48" />
        <Check label="Show removed" checked={showDeleted} onChange={setShowDeleted} /></div>}>
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? <Empty title={COPY[kind].empty}>Add one above, or from a verdict in the history.</Empty> : data ? (
          <Table head={["Value", "Match", "Reason", "Added", "Expires", ""]}>
            {data.items.map((e) => (
              <tr key={e.id} className={e.deleted_at || e.expired ? "text-muted" : ""}>
                <td className="max-w-[320px] break-all font-medium">{e.value}</td>
                <td className="whitespace-nowrap">{MATCH_LABEL[e.match_type] ?? e.match_type}</td>
                <td className="min-w-[180px]">{e.reason}</td>
                <td className="whitespace-nowrap">{when(e.created_at)}<span className="block text-[13px] text-muted">{e.created_by ?? "Local access"}</span></td>
                <td className="whitespace-nowrap">{e.deleted_at ? `Removed ${when(e.deleted_at)}` : e.expired ? "Expired" : e.expires_at ? when(e.expires_at) : "Never"}</td>
                <td className="text-right">{can("analyst") && !e.deleted_at ? <Button tone="danger" onClick={() => { setRmErr(""); setRemoving(e); }}>Remove</Button> : null}</td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      <Confirm open={!!removing} title="Remove this rule?" confirmLabel="Remove rule" tone="danger" busy={busy} error={rmErr}
        onCancel={() => setRemoving(null)} onConfirm={remove}>
        {removing ? <><strong className="text-ink">{removing.value}</strong> will no longer be {kind === "blocklist" ? "blocked" : "allowed"} by this rule. Browsers pick up the change at their next rule refresh.</> : null}
      </Confirm>
    </Page>
  );
}
