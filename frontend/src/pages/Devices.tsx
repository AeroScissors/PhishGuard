import { useState, type FormEvent } from "react";
import { useApi } from "../lib/useApi";
import { del, post } from "../lib/api";
import { useAuth } from "../lib/auth";
import { ago, when } from "../lib/format";
import { Button, Confirm, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Panel, Secret, Table, cx } from "../components/ui";

const CODE_STATE: Record<string, string> = { active: "Ready to use", used_up: "Used", expired: "Expired", revoked: "Revoked" };

function Codes() {
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/enrollment-codes");
  const [f, setF] = useState({ label: "", max_uses: 1, expires_in_hours: 72 });
  const [created, setCreated] = useState<string>("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try { const r = await post<{ code: string }>("/api/v1/enrollment-codes", f); setCreated(r.code); void reload(); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Panel title="Enrolment codes">
      <p className="mb-4 max-w-[72ch] text-sm text-muted">A browser joins with the server address and a code. Codes are stored as hashes, so each one is shown only once, right after you create it.</p>
      <form onSubmit={submit} className="grid gap-4 md:grid-cols-[1fr_140px_160px_auto] md:items-end">
        <Field label="Label">{(id) => <Input id={id} placeholder="e.g. Finance laptops" value={f.label} onChange={(e) => setF({ ...f, label: e.target.value })} />}</Field>
        <Field label="Uses">{(id) => <Input id={id} type="number" min={1} max={1000} value={f.max_uses} onChange={(e) => setF({ ...f, max_uses: Number(e.target.value) })} />}</Field>
        <Field label="Valid for (hours)">{(id) => <Input id={id} type="number" min={1} max={720} value={f.expires_in_hours} onChange={(e) => setF({ ...f, expires_in_hours: Number(e.target.value) })} />}</Field>
        <Button tone="primary" type="submit" busy={busy} className="justify-center">Create code</Button>
      </form>
      {err ? <div className="mt-3"><Notice tone="error">{err}</Notice></div> : null}
      {created ? <div className="mt-4"><Notice tone="ok"><p className="mb-2 font-medium">Copy this code now. It will not be shown again.</p><Secret value={created} /></Notice></div> : null}
      <ErrorNote error={error} onRetry={reload} />
      {loading && !data ? <Loading /> : data?.items.length ? (
        <div className="-mx-5 mt-5 border-t border-rule-soft">
          <Table head={["Code", "Label", "Used", "Expires", "State", ""]}>
            {data.items.map((c) => (
              <tr key={c.id}>
                <td className="font-medium">{c.hint}…</td><td>{c.label || "No label"}</td><td className="num">{c.uses} of {c.max_uses}</td>
                <td className="whitespace-nowrap">{when(c.expires_at)}</td><td>{CODE_STATE[c.state] ?? c.state}</td>
                <td className="text-right">{c.state === "active" ? <Button tone="danger" onClick={async () => { await del(`/api/v1/enrollment-codes/${c.id}`); void reload(); }}>Revoke</Button> : null}</td>
              </tr>
            ))}
          </Table>
        </div>
      ) : null}
    </Panel>
  );
}

export function Devices() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/devices");
  const [target, setTarget] = useState<{ d: any; op: "revoke" | "rotate" } | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const act = async () => {
    if (!target) return;
    setBusy(true); setErr("");
    try {
      await post(`/api/v1/devices/${target.d.id}/${target.op}`);
      setMsg(target.op === "revoke" ? `${target.d.name} was revoked. It can no longer check links.` : `${target.d.name} will get a new key on its next check.`);
      setTarget(null); void reload();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Page title="Devices" intro="Browsers with the PhishGuard extension enrolled on this server.">
      {msg ? <Notice tone="ok">{msg}</Notice> : null}
      {can("admin") ? <Codes /> : null}
      <ErrorNote error={error} onRetry={reload} />
      <Panel title="Enrolled browsers" pad={false}>
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? <Empty title="No browsers enrolled yet">Create an enrolment code above, install the extension and enter the code on its settings page. docs/EXTENSION.md has the steps, including managed installs.</Empty> : data ? (
          <Table head={["Device", "Status", "Last seen", "Extension", "Key", ""]}>
            {data.items.map((d) => (
              <tr key={d.id} className={d.status === "revoked" ? "text-muted" : ""}>
                <td className="font-medium">{d.name}<span className="block text-[13px] font-normal text-muted">{d.platform || "Unknown platform"}, enrolled {when(d.created_at)}</span></td>
                <td><span className={cx(d.status === "revoked" ? "text-high" : d.connection === "online" ? "text-low" : "text-muted")}>
                  {d.status === "revoked" ? "Revoked" : d.connection === "online" ? "Active" : "Not seen recently"}</span>
                  {d.status === "rotation_required" ? <span className="block text-[13px] text-suspicious">New key pending</span> : null}</td>
                <td className="whitespace-nowrap">{ago(d.last_seen_at)}</td>
                <td>{d.extension_version || "Unknown"}</td>
                <td className="whitespace-nowrap">{d.key_id_hint}<span className="block text-[13px] text-muted">since {when(d.key_rotated_at)}</span></td>
                <td className="text-right whitespace-nowrap">{can("admin") && d.status !== "revoked" ? <div className="flex justify-end gap-2">
                  <Button onClick={() => { setErr(""); setTarget({ d, op: "rotate" }); }}>Rotate key</Button>
                  <Button tone="danger" onClick={() => { setErr(""); setTarget({ d, op: "revoke" }); }}>Revoke</Button></div> : null}</td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      <Confirm open={!!target} title={target?.op === "revoke" ? "Revoke this browser?" : "Rotate this browser's key?"} confirmLabel={target?.op === "revoke" ? "Revoke browser" : "Rotate key"}
        tone={target?.op === "revoke" ? "danger" : "primary"} busy={busy} error={err} onCancel={() => setTarget(null)} onConfirm={act}>
        {target?.op === "revoke" ? <>{target.d.name} will stop being protected straight away. To protect it again, enrol it with a new code.</>
          : <>{target?.d.name} swaps its key the next time it checks a link. The old key stops working after that.</>}
      </Confirm>
    </Page>
  );
}
