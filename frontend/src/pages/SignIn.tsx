import { useEffect, useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router";
import { useAuth } from "../lib/auth";
import { Button, Field, Input, Notice } from "../components/ui";

function Frame({ title, intro, children }: { title: string; intro: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center px-5 py-10">
      <div className="w-full max-w-[420px]">
        <div className="mb-6 flex items-center gap-2.5 text-action">
          <svg viewBox="0 0 32 32" className="size-8" aria-hidden><path d="M16 2 4 7v8c0 7.2 5 12.9 12 15 7-2.1 12-7.8 12-15V7z" fill="currentColor" /><path d="m10.5 16.2 3.8 3.8 7.4-7.6" fill="none" stroke="#fff" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
          <span className="text-xl font-semibold text-ink">PhishGuard</span>
        </div>
        <div className="rounded-panel border border-rule bg-panel p-7">
          <h1 className="text-[22px] font-semibold">{title}</h1>
          <p className="mt-1 mb-6 text-sm text-muted">{intro}</p>
          {children}
        </div>
      </div>
    </div>
  );
}

export function SignIn() {
  const { signIn } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setError("");
    try { await signIn(email, password); } catch (err: any) { setError(err.message); } finally { setBusy(false); }
  };
  return (
    <Frame title="Sign in" intro="Use the administrator account for this PhishGuard server.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Username">{(id) => <Input id={id} type="text" autoCapitalize="none" spellCheck={false} autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />}</Field>
        <Field label="Password">{(id) => <Input id={id} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
        {error ? <Notice tone="error">{error}</Notice> : null}
        <Button tone="primary" type="submit" busy={busy} className="justify-center py-2">Sign in</Button>
      </form>
    </Frame>
  );
}

const SETUP_TOKEN = "phishguard-setup-token";

export function Setup() {
  const { setUp } = useAuth();
  const navigate = useNavigate();
  const { hash } = useLocation();
  // The server prints a link ending in #token=...; use it once, then take it out of the address bar.
  const [f, setF] = useState(() => {
    const fromLink = new URLSearchParams(hash.replace(/^#/, "")).get("token");
    if (fromLink) sessionStorage.setItem(SETUP_TOKEN, fromLink); // this tab only, so a reload does not lose it
    return { token: fromLink ?? sessionStorage.getItem(SETUP_TOKEN) ?? "", email: "", name: "", password: "", confirm: "" };
  });
  useEffect(() => {
    if (new URLSearchParams(window.location.hash.replace(/^#/, "")).has("token")) window.history.replaceState(null, "", window.location.pathname + window.location.search);
  }, []);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement>) => setF({ ...f, [k]: e.target.value });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (f.password !== f.confirm) { setError("The two passwords do not match."); return; }
    setBusy(true); setError("");
    try { await setUp(f.token.trim(), f.email, f.name, f.password); sessionStorage.removeItem(SETUP_TOKEN); navigate("/start?welcome=1"); } catch (err: any) { setError(err.message); } finally { setBusy(false); }
  };
  return (
    <Frame title="Create the first administrator" intro="This server has no accounts yet. Enter the one-time setup token (the setup link fills it in) and create your administrator account.">
      <form onSubmit={submit} className="flex flex-col gap-4">
        <Field label="Setup token" hint={<>Run <code>docker compose exec backend phishguard setup-token</code> on the server. It prints this code and a link that fills it in.</>}>
          {(id) => <Input id={id} required autoComplete="off" spellCheck={false} value={f.token} onChange={set("token")} />}
        </Field>
        <Field label="Username">{(id) => <Input id={id} type="text" autoCapitalize="none" spellCheck={false} required autoComplete="username" value={f.email} onChange={set("email")} />}</Field>
        <Field label="Display name">{(id) => <Input id={id} value={f.name} onChange={set("name")} />}</Field>
        <Field label="Password" hint="At least 12 characters. A long passphrase works well.">
          {(id) => <Input id={id} type="password" required minLength={12} autoComplete="new-password" value={f.password} onChange={set("password")} />}
        </Field>
        <Field label="Repeat the password">{(id) => <Input id={id} type="password" required autoComplete="new-password" value={f.confirm} onChange={set("confirm")} />}</Field>
        {error ? <Notice tone="error">{error}</Notice> : null}
        <Button tone="primary" type="submit" busy={busy} className="justify-center py-2">Create administrator</Button>
      </form>
    </Frame>
  );
}

/** A desktop install without an administrator has no account to sign in to: Setup's own link opens it. */
export function LocalClosed() {
  return (
    <Frame title="Open PhishGuard from the Start menu" intro="The console opens from there without a password.">
      <p className="text-sm">On Windows, open the Start menu and choose <strong>PhishGuard</strong>. On a Mac or Linux, or in a review copy, run the PhishGuard setup or review launcher again.</p>
      <p className="mt-3 text-sm text-muted">To use a username and password instead, open <strong>Settings</strong> in the console and create an administrator.</p>
    </Frame>
  );
}

export function Offline({ onRetry }: { onRetry: () => void }) {
  return (
    <Frame title="The server is not answering" intro="The console could not reach the PhishGuard API.">
      <p className="mb-4 text-sm">Check that the backend container is running and healthy, then try again.</p>
      <Button tone="primary" onClick={onRetry}>Try again</Button>
    </Frame>
  );
}
