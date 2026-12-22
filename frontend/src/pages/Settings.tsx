import { useEffect, useState, type FormEvent } from "react";
import { useApi } from "../lib/useApi";
import { patch, post, put } from "../lib/api";
import { useAuth, type Role } from "../lib/auth";
import { ago, count, when } from "../lib/format";
import { Button, Check, Empty, ErrorNote, Field, Input, Loading, Notice, Page, Pager, Panel, Select, Table, cx } from "../components/ui";

type Tab = "detection" | "data" | "feeds" | "users" | "audit" | "account";
const TABS: { id: Tab; label: string; admin?: boolean }[] = [
  { id: "detection", label: "Detection and policy" }, { id: "data", label: "Data and privacy" }, { id: "feeds", label: "Threat feeds" },
  { id: "users", label: "Users", admin: true }, { id: "audit", label: "Audit log", admin: true }, { id: "account", label: "Your account" },
];

function NumberField({ label, hint, value, onChange, min, max, step = 1, disabled }: { label: string; hint?: string; value: number; onChange: (n: number) => void; min: number; max: number; step?: number | "any"; disabled?: boolean }) {
  return <Field label={label} hint={hint}>{(id) => <Input id={id} type="number" min={min} max={max} step={step} disabled={disabled} value={value} onChange={(e) => onChange(Number(e.target.value))} />}</Field>;
}

const ACTION_OPTS = [["allow", "Allow"], ["warn", "Warn, user may continue"], ["block", "Block"]];

function RuntimeSettings({ section }: { section: "detection" | "data" }) {
  const { can } = useAuth();
  const ro = !can("admin");
  const { data, error, loading, reload, setData } = useApi<any>("/api/v1/settings");
  const [s, setS] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  useEffect(() => { if (data) setS(structuredClone(data)); }, [data]);
  if (loading && !s) return <Loading />;
  if (error) return <ErrorNote error={error} onRetry={reload} />;
  if (!s) return null;
  const set = (path: string, v: unknown) => {
    const n = structuredClone(s);
    const keys = path.split(".");
    let o = n;
    for (const k of keys.slice(0, -1)) o = o[k];
    o[keys[keys.length - 1]!] = v;
    setS(n);
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setMsg(null);
    try { const saved = await put("/api/v1/settings", s); setData(saved); setS(saved); setMsg({ tone: "ok", text: "Settings saved. Cached verdicts were cleared, so new checks use them now." }); }
    catch (er: any) { setMsg({ tone: "error", text: er.message }); } finally { setBusy(false); }
  };
  const dirty = JSON.stringify(s) !== JSON.stringify(data);
  return (
    <form onSubmit={save} className="flex flex-col gap-6">
      {ro ? <Notice tone="info">Only administrators can change settings.</Notice> : null}
      {section === "detection" ? (
        <>
          <Panel title="Risk thresholds">
            <p className="mb-4 max-w-[72ch] text-sm text-muted">Scores run from 0 to 100. A link at or above the suspicious threshold is Suspicious; at or above the high threshold it is High risk. Heuristic scores are rule-based, not probabilities.</p>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <NumberField disabled={ro} label="Heuristic: suspicious from" value={s.heuristic_thresholds.suspicious} min={0} max={100} step="any" onChange={(v) => set("heuristic_thresholds.suspicious", v)} />
              <NumberField disabled={ro} label="Heuristic: high risk from" value={s.heuristic_thresholds.high} min={0} max={100} step="any" onChange={(v) => set("heuristic_thresholds.high", v)} />
              <NumberField disabled={ro} label="Trained model: suspicious from" value={s.model_thresholds.suspicious} min={0} max={100} step="any" onChange={(v) => set("model_thresholds.suspicious", v)} />
              <NumberField disabled={ro} label="Trained model: high risk from" value={s.model_thresholds.high} min={0} max={100} step="any" onChange={(v) => set("model_thresholds.high", v)} />
            </div>
          </Panel>
          <Panel title="What browsers do">
            <div className="mb-4 max-w-md">
              <Field label="When a link is flagged" hint="Browsers pick this up at their next sync, within 10 minutes, or straight away when someone clicks Refresh connection in the extension. A browser can also turn the warning page on for itself.">{(id) => <Select id={id} disabled={ro} value={s.browser_mode} onChange={(e) => set("browser_mode", e.target.value)}>
                <option value="enforce">Show the warning page (act on warn and block)</option><option value="alert_only">Show an alert only (the page opens)</option></Select>}</Field>
            </div>
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {(["low", "suspicious", "high", "unknown"] as const).map((r) => (
                <Field key={r} label={{ low: "Low risk", suspicious: "Suspicious", high: "High risk", unknown: "Could not be analysed" }[r]}>
                  {(id) => <Select id={id} disabled={ro} value={s.actions[r]} onChange={(e) => set(`actions.${r}`, e.target.value)}>{ACTION_OPTS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>}
                </Field>
              ))}
              <Field label="Threat-feed match">{(id) => <Select id={id} disabled={ro} value={s.threat_intel_action} onChange={(e) => set("threat_intel_action", e.target.value)}>{ACTION_OPTS.filter(([v]) => v !== "allow").map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>}</Field>
              <Field label="When the server cannot be reached" hint="The warning always says the link was not checked.">{(id) => <Select id={id} disabled={ro} value={s.offline_behaviour} onChange={(e) => set("offline_behaviour", e.target.value)}>
                <option value="warn">Warn, user may continue</option><option value="block">Block until the server is back</option><option value="allow">Let the link open</option></Select>}</Field>
            </div>
            <div className="mt-5 flex flex-col gap-3">
              <Check disabled={ro} label="Let users continue past a block" hint="Off by default. Block-list rules can never be bypassed." checked={s.allow_continue_on_block} onChange={(v) => set("allow_continue_on_block", v)} />
              <Check disabled={ro} label="Allow-list rules override threat-feed matches" hint="On by default, so an allowed site is never blocked by a feed match. A block-list rule still wins." checked={s.allowlist_overrides_threat_intel} onChange={(v) => set("allowlist_overrides_threat_intel", v)} />
            </div>
          </Panel>
          <Panel title="Performance">
            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <NumberField disabled={ro} label="Browser wait, ms" hint="How long a browser waits before treating the server as unreachable." value={s.extension_timeout_ms} min={300} max={15000} step={100} onChange={(v) => set("extension_timeout_ms", v)} />
              <NumberField disabled={ro} label="Server cache, seconds" value={s.cache_ttl_seconds} min={0} max={86400} onChange={(v) => set("cache_ttl_seconds", v)} />
              <NumberField disabled={ro} label="Browser cache, seconds" value={s.extension_cache_ttl_seconds} min={0} max={86400} onChange={(v) => set("extension_cache_ttl_seconds", v)} />
              <NumberField disabled={ro} label="Checks per minute per device" value={s.check_rate_limit_per_minute} min={10} max={100000} onChange={(v) => set("check_rate_limit_per_minute", v)} />
            </div>
          </Panel>
          <Panel title="Sandboxed page analysis">
            <p className="text-sm">Off. <span className="text-muted">Opening suspicious pages in an isolated sandbox is not available in this release because its isolation could not be verified. docs/KNOWN_LIMITATIONS.md explains why.</span></p>
          </Panel>
        </>
      ) : (
        <>
          <Panel title="How long data is kept">
            <div className="grid gap-4 sm:grid-cols-3">
              <NumberField disabled={ro} label="Verdicts, days" value={s.retention_days_verdicts} min={1} max={3650} onChange={(v) => set("retention_days_verdicts", v)} />
              <NumberField disabled={ro} label="Reports, days" value={s.retention_days_feedback} min={1} max={3650} onChange={(v) => set("retention_days_feedback", v)} />
              <NumberField disabled={ro} label="Audit log, days" hint="At least 30." value={s.retention_days_audit} min={30} max={3650} onChange={(v) => set("retention_days_audit", v)} />
            </div>
            <p className="mt-4 text-sm text-muted">Older records are deleted automatically every six hours.</p>
          </Panel>
          <Panel title="What is stored">
            <Check disabled={ro} label="Store feature values with each verdict" hint="Needed to export confirmed reports as training data. URLs are always stored with passwords, tokens and session values removed." checked={s.store_feature_values} onChange={(v) => set("store_feature_values", v)} />
          </Panel>
        </>
      )}
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
      {!ro ? <div className="flex gap-2"><Button tone="primary" type="submit" busy={busy} disabled={!dirty}>Save settings</Button>{dirty ? <Button type="button" onClick={() => setS(structuredClone(data))}>Discard changes</Button> : null}</div> : null}
    </form>
  );
}

function Feeds() {
  const { can } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/threat-feeds");
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState("");
  const [nf, setNf] = useState({ id: "", name: "", url: "", interval_minutes: 360 });
  const run = async (key: string, fn: () => Promise<any>, ok: (r: any) => string) => {
    setBusy(key); setMsg(null);
    try { const r = await fn(); setMsg({ tone: "ok", text: ok(r) }); void reload(); } catch (e: any) { setMsg({ tone: "error", text: e.message }); } finally { setBusy(""); }
  };
  return (
    <div className="flex flex-col gap-6">
      <p className="max-w-[75ch] text-sm text-muted">Feeds are optional and off by default. PhishGuard works offline without them. Each feed is fetched over HTTPS only, from public addresses only. Check each provider's terms before turning it on.</p>
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false}>
        {loading && !data ? <Loading /> : data ? (
          <Table head={["Feed", "State", "Entries", "Last sync", ""]}>
            {data.items.map((f) => (
              <tr key={f.id}>
                <td className="min-w-[240px]"><span className="font-medium">{f.name}</span>{f.is_fixture ? <span className="ml-2 rounded-full bg-suspicious-wash px-2 py-0.5 text-[12px] text-suspicious">Test fixture</span> : null}
                  <span className="block text-[13px] text-muted">{f.attribution}</span>
                  {f.requires_key ? <span className="block text-[13px] text-muted">Needs an application key set on the server.</span> : null}</td>
                <td>{f.enabled ? "On" : "Off"}<span className="block text-[13px] text-muted">every {f.interval_minutes} min</span></td>
                <td className="num">{count(f.entry_count)}</td>
                <td className="whitespace-nowrap">{f.last_success_at ? ago(f.last_success_at) : "Never"}{f.last_error ? <span className="block max-w-[240px] text-[13px] whitespace-normal text-high">{f.last_error}</span> : null}</td>
                <td className="text-right whitespace-nowrap"><div className="flex justify-end gap-2">
                  {can("admin") ? <Button busy={busy === `t${f.id}`} onClick={() => run(`t${f.id}`, () => patch(`/api/v1/threat-feeds/${f.id}`, { enabled: !f.enabled }), () => `${f.name} turned ${f.enabled ? "off" : "on"}.`)}>{f.enabled ? "Turn off" : "Turn on"}</Button> : null}
                  {can("analyst") && f.enabled ? <Button busy={busy === `r${f.id}`} onClick={() => run(`r${f.id}`, () => post<any>(`/api/v1/threat-feeds/${f.id}/refresh`).then((r) => { if (r?.result?.ok === false) throw new Error(`Sync failed: ${r.result.error || "unknown error"}`); return r; }), (r) => `${f.name} synced: ${count(r?.feed?.entry_count ?? 0)} entries.`)}>Sync now</Button> : null}
                </div></td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      {can("admin") ? (
        <Panel title="Add a URL-list feed">
          <form className="grid gap-4 md:grid-cols-[160px_1fr_1.4fr_130px_auto] md:items-end" onSubmit={(e) => { e.preventDefault(); void run("new", () => post("/api/v1/threat-feeds", nf), () => `${nf.name} added, turned off. Turn it on when you are ready.`); }}>
            <Field label="Short id" hint="Lowercase and dashes">{(id) => <Input id={id} required pattern="[a-z0-9][a-z0-9-]{1,38}" value={nf.id} onChange={(e) => setNf({ ...nf, id: e.target.value })} />}</Field>
            <Field label="Name">{(id) => <Input id={id} required value={nf.name} onChange={(e) => setNf({ ...nf, name: e.target.value })} />}</Field>
            <Field label="HTTPS address" hint="One URL per line">{(id) => <Input id={id} type="url" required placeholder="https://" value={nf.url} onChange={(e) => setNf({ ...nf, url: e.target.value })} />}</Field>
            <NumberField label="Every, minutes" value={nf.interval_minutes} min={15} max={10080} onChange={(v) => setNf({ ...nf, interval_minutes: v })} />
            <Button tone="primary" type="submit" busy={busy === "new"} className="justify-center">Add feed</Button>
          </form>
        </Panel>
      ) : null}
    </div>
  );
}

function Users() {
  const { user: me } = useAuth();
  const { data, error, loading, reload } = useApi<{ items: any[] }>("/api/v1/users");
  const [nu, setNu] = useState({ email: "", display_name: "", role: "viewer" as Role, password: "" });
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState("");
  const run = async (k: string, fn: () => Promise<any>, ok: string) => {
    setBusy(k); setMsg(null);
    try { await fn(); setMsg({ tone: "ok", text: ok }); void reload(); } catch (e: any) { setMsg({ tone: "error", text: e.message }); } finally { setBusy(""); }
  };
  return (
    <div className="flex flex-col gap-6">
      <p className="max-w-[75ch] text-sm text-muted">Viewers can read everything except the audit log. Analysts can also review reports and edit allow and block lists. Administrators manage devices, models, feeds, settings and users.</p>
      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false}>
        {loading && !data ? <Loading /> : data ? (
          <Table head={["User", "Role", "Last sign-in", "State", ""]}>
            {data.items.map((u) => (
              <tr key={u.id} className={!u.active ? "text-muted" : ""}>
                <td><span className="font-medium">{u.display_name || u.email}</span><span className="block text-[13px] text-muted">{u.email}</span></td>
                <td>{u.id === me?.id ? <span className="capitalize">{u.role}</span> : (
                  <Select aria-label={`Role for ${u.email}`} value={u.role} className="w-auto" onChange={(e) => run(`r${u.id}`, () => patch(`/api/v1/users/${u.id}`, { role: e.target.value }), "Role changed.")}>
                    <option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Admin</option></Select>)}</td>
                <td className="whitespace-nowrap">{when(u.last_login_at)}</td>
                <td>{!u.active ? "Disabled" : u.locked ? "Locked after failed sign-ins" : "Active"}</td>
                <td className="text-right">{u.id !== me?.id ? <Button tone={u.active ? "danger" : "plain"} busy={busy === `a${u.id}`} onClick={() => run(`a${u.id}`, () => patch(`/api/v1/users/${u.id}`, { active: !u.active }), u.active ? "User disabled and signed out." : "User enabled.")}>{u.active ? "Disable" : "Enable"}</Button> : null}</td>
              </tr>
            ))}
          </Table>
        ) : null}
      </Panel>
      <Panel title="Add a user">
        <form className="grid gap-4 md:grid-cols-2 lg:grid-cols-[1.2fr_1fr_140px_1fr_auto] lg:items-end" onSubmit={(e) => { e.preventDefault(); void run("new", async () => { await post("/api/v1/users", nu); setNu({ email: "", display_name: "", role: "viewer", password: "" }); }, "User added. Share the password with them through a secure channel."); }}>
          <Field label="Username">{(id) => <Input id={id} type="text" autoCapitalize="none" spellCheck={false} required value={nu.email} onChange={(e) => setNu({ ...nu, email: e.target.value })} />}</Field>
          <Field label="Name">{(id) => <Input id={id} value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} />}</Field>
          <Field label="Role">{(id) => <Select id={id} value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value as Role })}><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Admin</option></Select>}</Field>
          <Field label="First password" hint="12 characters or more">{(id) => <Input id={id} type="password" autoComplete="new-password" required minLength={12} value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />}</Field>
          <Button tone="primary" type="submit" busy={busy === "new"} className="justify-center">Add user</Button>
        </form>
      </Panel>
    </div>
  );
}

function Audit() {
  const [page, setPage] = useState(1);
  const { data, error, loading, reload } = useApi<any>("/api/v1/audit-logs", { page, page_size: 50 });
  return (
    <>
      <ErrorNote error={error} onRetry={reload} />
      <Panel pad={false} title={data ? `${count(data.total)} entries` : "Audit log"}>
        {loading && !data ? <Loading /> : data?.items.length ? (
          <>
            <Table head={["When", "Who", "What", "Details"]}>
              {data.items.map((a: any) => (
                <tr key={a.id}>
                  <td className="whitespace-nowrap">{when(a.at)}</td>
                  <td className="max-w-[200px] truncate">{a.actor ?? a.actor_type}<span className="block text-[13px] text-muted">{a.ip || ""}</span></td>
                  <td className="whitespace-nowrap font-medium">{a.action}</td>
                  <td className="max-w-[420px] text-[13px] break-all text-muted">{a.target_type ? `${a.target_type} ${a.target_id ?? ""}` : ""}{a.details && Object.keys(a.details).length ? ` ${JSON.stringify(a.details).slice(0, 300)}` : ""}</td>
                </tr>
              ))}
            </Table>
            <Pager page={page} pages={data.pages} onPage={setPage} />
          </>
        ) : <Empty title="No audit entries" />}
      </Panel>
    </>
  );
}

function Account() {
  const [f, setF] = useState({ current: "", next: "", confirm: "" });
  const [msg, setMsg] = useState<{ tone: "ok" | "error"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (f.next !== f.confirm) { setMsg({ tone: "error", text: "The new passwords do not match." }); return; }
    setBusy(true); setMsg(null);
    try { await post("/api/v1/auth/change-password", { current_password: f.current, new_password: f.next }); setF({ current: "", next: "", confirm: "" }); setMsg({ tone: "ok", text: "Password changed. Other sessions were signed out." }); }
    catch (er: any) { setMsg({ tone: "error", text: er.message }); } finally { setBusy(false); }
  };
  return (
    <Panel title="Change your password">
      <form onSubmit={submit} className="flex max-w-md flex-col gap-4">
        <Field label="Current password">{(id) => <Input id={id} type="password" autoComplete="current-password" required value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} />}</Field>
        <Field label="New password" hint="At least 12 characters.">{(id) => <Input id={id} type="password" autoComplete="new-password" required minLength={12} value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} />}</Field>
        <Field label="Repeat the new password">{(id) => <Input id={id} type="password" autoComplete="new-password" required value={f.confirm} onChange={(e) => setF({ ...f, confirm: e.target.value })} />}</Field>
        {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}
        <div><Button tone="primary" type="submit" busy={busy}>Change password</Button></div>
      </form>
    </Panel>
  );
}

function FirstAdministrator() {
  const { createAdministrator } = useAuth();
  const [form, setForm] = useState({ username: "", password: "", confirmation: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (form.password !== form.confirmation) { setError("The passwords do not match."); return; }
    setBusy(true);
    setError("");
    try { await createAdministrator(form.username.trim(), form.password); }
    catch (err) { setError(err instanceof Error ? err.message : "Could not create the administrator."); }
    finally { setBusy(false); }
  };

  return <Panel title="Create an administrator">
    <p className="mb-4 text-sm text-muted">After you create an account, other browsers must sign in. This browser stays signed in.</p>
    <form onSubmit={submit} className="flex max-w-md flex-col gap-4">
      <Field label="Username">{(id) => <Input id={id} required minLength={3} autoComplete="username" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} />}</Field>
      <Field label="Password" hint="At least 12 characters.">{(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} />}</Field>
      <Field label="Repeat the password">{(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={form.confirmation} onChange={(e) => setForm({ ...form, confirmation: e.target.value })} />}</Field>
      {error ? <Notice tone="error">{error}</Notice> : null}
      <div><Button tone="primary" type="submit" busy={busy}>Create administrator</Button></div>
    </form>
  </Panel>;
}

export function Settings() {
  const { can, localAccess } = useAuth();
  const [tab, setTab] = useState<Tab>("detection");
  const tabs = TABS.filter((t) => (!t.admin || can("admin")) && (!localAccess || t.id !== "account"));
  return (
    <Page title="Settings" intro="How PhishGuard decides, what it keeps, and who can use this console. Every change is recorded in the audit log.">
      {localAccess ? <FirstAdministrator /> : null}
      <div role="tablist" aria-label="Settings sections" className="flex flex-wrap gap-1 border-b border-rule">
        {tabs.map((t) => (
          <button key={t.id} role="tab" aria-selected={tab === t.id} onClick={() => setTab(t.id)}
            className={cx("-mb-px border-b-2 px-4 py-2 text-[15px]", tab === t.id ? "border-action font-semibold" : "border-transparent text-muted hover:text-ink")}>{t.label}</button>
        ))}
      </div>
      {tab === "detection" || tab === "data" ? <RuntimeSettings key={tab} section={tab} /> : tab === "feeds" ? <Feeds /> : tab === "users" ? (localAccess ? <p className="text-sm text-muted">Create the first administrator to manage users.</p> : <Users />) : tab === "audit" ? <Audit /> : <Account />}
    </Page>
  );
}
