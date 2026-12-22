import { useEffect, useState, type FormEvent } from "react";
import { useLocation } from "react-router";
import { useApi } from "../lib/useApi";
import { del, patch, post } from "../lib/api";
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
    <details className="rounded-panel border border-rule bg-panel">
      <summary className="cursor-pointer px-5 py-3 text-base font-semibold">Advanced: enrolment codes for other computers</summary>
      <div className="border-t border-rule-soft p-5">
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
      </div>
    </details>
  );
}

function Install() {
  const { hash } = useLocation();
  // The router does not scroll to #install by itself.
  useEffect(() => { if (hash === "#install") document.getElementById("install")?.scrollIntoView?.(); }, [hash]);
  return (
    <section id="install" className="rounded-panel border border-rule bg-panel p-5">
      <h2 className="text-base font-semibold">Install the extension</h2>
      <ol className="mt-3 flex max-w-[75ch] list-decimal flex-col gap-2 pl-5 text-sm">
        <li>On the computer that runs PhishGuard, PhishGuard Setup has already prepared the extension folder and copied its path. On another computer, <a href="/downloads/phishguard-extension.zip" className="text-action hover:underline" download>download phishguard-extension.zip</a> and unzip it.</li>
        <li>Open <code>chrome://extensions</code> in Chrome (type it into the address bar; web pages cannot link to it) and turn on Developer mode.</li>
        <li>Choose Load unpacked, then pick the folder.</li>
        <li>If PhishGuard Setup for Windows installed PhishGuard on this computer, the extension connects by itself within a minute. Otherwise, open the extension settings, enter <code>{window.location.origin}</code> and choose Connect with approval.</li>
      </ol>
      <p className="mt-3 max-w-[75ch] text-sm text-muted">Chrome installs extensions from outside the Chrome Web Store only in Developer mode, so these steps are manual.
        To roll the extension out to many managed computers, see docs/EXTENSION.md (managed deployment).</p>
    </section>
  );
}

export function Devices() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/devices", undefined, 10_000); // a new browser shows up by itself
  const [target, setTarget] = useState<{ d: any; op: "revoke" | "rotate" | "rename" } | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [msg, setMsg] = useState("");
  const act = async () => {
    if (!target) return;
    setBusy(true); setErr("");
    try {
      if (target.op === "rename") await patch(`/api/v1/devices/${target.d.id}`, { name: name.trim() });
      else await post(`/api/v1/devices/${target.d.id}/${target.op}`);
      setMsg(target.op === "rename" ? `${target.d.name} is now shown as ${name.trim()}.` : target.op === "revoke" ? `${target.d.name} was revoked. It can no longer check links.` : `${target.d.name} will get a new key on its next check.`);
      setTarget(null); void reload();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  };
  return (
    <Page title="Browser extension" intro="Install the PhishGuard extension and see which browsers are connected to this server.">
      <Install />
      {msg ? <Notice tone="ok">{msg}</Notice> : null}
      <ErrorNote error={error} onRetry={reload} />
      <Panel title="Connected browsers" pad={false}>
        {loading && !data ? <Loading /> : data && data.items.length === 0 ? <Empty title="No browsers connected yet">Follow the install steps above. This list updates by itself.</Empty> : data ? (
          <Table head={["User or device", "Status", "Last seen", "Extension", "Key", ""]}>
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
                  <Button onClick={() => { setErr(""); setName(d.name); setTarget({ d, op: "rename" }); }}>Rename</Button>
                  <Button onClick={() => { setErr(""); setTarget({ d, op: "rotate" }); }}>Rotate key</Button>
                  <Button tone="danger" onClick={() => { setErr(""); setTarget({ d, op: "revoke" }); }}>Revoke</Button></div> : null}</td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      {can("admin") ? <Codes /> : null}
      <Confirm open={!!target} title={target?.op === "rename" ? "Rename this browser" : target?.op === "revoke" ? "Revoke this browser?" : "Rotate this browser's key?"}
        confirmLabel={target?.op === "rename" ? "Save name" : target?.op === "revoke" ? "Revoke browser" : "Rotate key"} disabled={target?.op === "rename" && !name.trim()}
        tone={target?.op === "revoke" ? "danger" : "primary"} busy={busy} error={err} onCancel={() => setTarget(null)} onConfirm={act}>
        {target?.op === "rename" ? <Field label="User or device name" hint="Verdict history shows this name, for past checks too. Use the person's name if one person uses this browser.">{(id) => <Input id={id} maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          : target?.op === "revoke" ? <>{target.d.name} will stop being protected straight away. To protect it again, enrol it with a new code.</>
          : <>{target?.d.name} swaps its key the next time it checks a link. The old key stops working after that.</>}
      </Confirm>
    </Page>
  );
}
