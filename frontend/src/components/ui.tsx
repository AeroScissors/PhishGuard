import { useEffect, useId, useRef, useState, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes } from "react";
import { ACTION_LABEL, RISK_LABEL, riskOf, type Action } from "../lib/format";
import type { ApiError } from "../lib/api";

const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(" ");

type Tone = "primary" | "quiet" | "danger" | "plain";
export function Button({ tone = "plain", className, busy, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { tone?: Tone; busy?: boolean }) {
  const tones: Record<Tone, string> = {
    primary: "bg-action text-white hover:bg-action-deep border-action",
    plain: "bg-panel text-ink border-rule hover:border-muted",
    quiet: "bg-transparent text-action border-transparent hover:bg-action-wash",
    danger: "bg-panel text-high border-rule hover:border-high hover:bg-high-wash",
  };
  return (
    <button {...rest} disabled={rest.disabled || busy}
      className={cx("inline-flex items-center gap-2 rounded-field border px-3.5 py-1.5 text-sm font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-55", tones[tone], className)}>
      {busy ? <span aria-hidden className="size-3 animate-spin rounded-full border-2 border-current border-t-transparent" /> : null}
      {children}
    </button>
  );
}

export function Field({ label, hint, error, children }: { label: string; hint?: ReactNode; error?: string; children: (id: string) => ReactNode }) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      {children(id)}
      {error ? <p className="text-sm text-high">{error}</p> : hint ? <p className="text-sm text-muted">{hint}</p> : null}
    </div>
  );
}

const fieldCls = "w-full rounded-field border border-rule bg-panel px-3 py-1.5 text-[15px] text-ink placeholder:text-muted/70 hover:border-muted focus:border-action focus:outline-none focus-visible:outline-2";
export const Input = (p: InputHTMLAttributes<HTMLInputElement>) => <input {...p} className={cx(fieldCls, p.className)} />;
export const Select = (p: SelectHTMLAttributes<HTMLSelectElement>) => <select {...p} className={cx(fieldCls, "pr-8", p.className)} />;
export const TextArea = (p: React.TextareaHTMLAttributes<HTMLTextAreaElement>) => <textarea {...p} className={cx(fieldCls, p.className)} />;

export function Check({ label, hint, checked, onChange, disabled }: { label: string; hint?: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  const id = useId();
  return (
    <div className="flex items-start gap-2.5">
      <input id={id} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} className="mt-1 size-4 accent-action" />
      <label htmlFor={id} className="text-sm"><span className="font-medium">{label}</span>{hint ? <span className="block text-muted">{hint}</span> : null}</label>
    </div>
  );
}

const RISK_CLS = {
  high: "bg-high-wash text-high",
  suspicious: "bg-suspicious-wash text-suspicious",
  low: "bg-low-wash text-low",
  unknown: "bg-unknown-wash text-unknown",
};
const RISK_BAR = { high: "bg-high", suspicious: "bg-suspicious", low: "bg-low", unknown: "bg-unknown" };

export function RiskBadge({ level }: { level: string }) {
  const r = riskOf(level);
  return <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[13px] font-semibold whitespace-nowrap", RISK_CLS[r])}>
    <span aria-hidden className={cx("size-1.5 rounded-full", RISK_BAR[r])} />{RISK_LABEL[r]}
  </span>;
}

/** Thin coloured tick used at the left of a row to carry its risk level. */
export function RiskTick({ level }: { level: string }) {
  return <span aria-hidden className={cx("block h-full w-1 rounded-full", RISK_BAR[riskOf(level)])} />;
}
export const riskBarClass = (level: string) => RISK_BAR[riskOf(level)];

export const ALERT_ONLY_NOTE = "The browser was in alert-only mode: the page opened and the toolbar showed an alert.";

/** `alertOnly`: the verdict flagged the link but the browser only showed an alert and opened the page. */
export function ActionText({ action, alertOnly = false }: { action: string; alertOnly?: boolean }) {
  const a = (["allow", "warn", "block"].includes(action) ? action : "warn") as Action;
  const flagged = alertOnly && a !== "allow";
  return <span title={flagged ? ALERT_ONLY_NOTE : undefined} className={cx("text-sm font-medium", a === "block" ? "text-high" : a === "warn" ? "text-suspicious" : "text-muted")}>{ACTION_LABEL[a]}{flagged ? " · alert only" : ""}</span>;
}

export function Page({ title, intro, actions, children }: { title: string; intro?: ReactNode; actions?: ReactNode; children: ReactNode }) {
  useEffect(() => { document.title = `${title} | PhishGuard`; }, [title]);
  return (
    <div className="print-full mx-auto w-full max-w-[1180px] px-5 py-7 md:px-9 md:py-9">
      <header className="mb-7 flex flex-wrap items-end justify-between gap-4">
        <div className="max-w-[68ch]">
          <h1 className="text-[26px] leading-tight font-semibold tracking-[-0.01em]">{title}</h1>
          {intro ? <p className="mt-1.5 text-muted">{intro}</p> : null}
        </div>
        {actions ? <div className="no-print flex flex-wrap gap-2">{actions}</div> : null}
      </header>
      <div className="flex flex-col gap-6">{children}</div>
    </div>
  );
}

export function Panel({ title, aside, children, className, pad = true }: { title?: string; aside?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={cx("rounded-panel border border-rule bg-panel", className)}>
      {title ? (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-rule-soft px-5 py-3">
          <h2 className="text-base font-semibold">{title}</h2>
          {aside}
        </div>
      ) : null}
      <div className={pad ? "p-5" : ""}>{children}</div>
    </section>
  );
}

export function Notice({ tone = "info", children }: { tone?: "info" | "warn" | "error" | "ok"; children: ReactNode }) {
  const t = { info: "border-action/30 bg-action-wash", warn: "border-suspicious/30 bg-suspicious-wash", error: "border-high/30 bg-high-wash", ok: "border-low/30 bg-low-wash" }[tone];
  return <div role={tone === "error" ? "alert" : "status"} className={cx("rounded-field border px-4 py-3 text-sm", t)}>{children}</div>;
}

export function ErrorNote({ error, onRetry }: { error: ApiError | Error | null; onRetry?: () => void }) {
  if (!error) return null;
  return <Notice tone="error"><div className="flex flex-wrap items-center justify-between gap-3"><span>{error.message}</span>{onRetry ? <Button onClick={onRetry}>Try again</Button> : null}</div></Notice>;
}

export function Empty({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-start gap-2 px-5 py-9">
      <p className="font-semibold">{title}</p>
      {children ? <div className="max-w-[62ch] text-sm text-muted">{children}</div> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return <p className="px-5 py-6 text-sm text-muted" role="status">{label}…</p>;
}

export function Table({ head, children, caption }: { head: ReactNode[]; children: ReactNode; caption?: string }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-sm">
        {caption ? <caption className="sr-only">{caption}</caption> : null}
        <thead><tr className="border-b border-rule text-muted">{head.map((h, i) => <th key={i} scope="col" className="px-4 py-2.5 font-medium whitespace-nowrap first:pl-5 last:pr-5">{h}</th>)}</tr></thead>
        <tbody className="[&>tr]:border-b [&>tr]:border-rule-soft [&>tr:last-child]:border-0 [&_td]:px-4 [&_td]:py-2.5 [&_td]:align-top [&_td:first-child]:pl-5 [&_td:last-child]:pr-5">{children}</tbody>
      </table>
    </div>
  );
}

export function Pager({ page, pages, onPage }: { page: number; pages: number; onPage: (p: number) => void }) {
  if (pages <= 1) return null;
  return (
    <nav aria-label="Pages" className="no-print flex items-center justify-between gap-3 border-t border-rule-soft px-5 py-3 text-sm">
      <span className="text-muted num">Page {page} of {pages}</span>
      <div className="flex gap-2">
        <Button disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</Button>
        <Button disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</Button>
      </div>
    </nav>
  );
}

/** Modal confirmation built on <dialog>, so focus and Escape work natively. */
export function Confirm({ open, title, children, confirmLabel, tone = "primary", busy, onConfirm, onCancel, error, disabled }: {
  open: boolean; title: string; children: ReactNode; confirmLabel: string; tone?: "primary" | "danger"; busy?: boolean; disabled?: boolean;
  onConfirm: () => void; onCancel: () => void; error?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal?.();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} aria-labelledby={titleId} onCancel={(e) => { e.preventDefault(); onCancel(); }}
      className="m-auto w-[min(520px,92vw)] rounded-panel border border-rule bg-panel p-0 text-ink backdrop:bg-ink/40">
      <div className="p-6">
        <h2 id={titleId} className="text-lg font-semibold">{title}</h2>
        <div className="mt-2 text-sm text-muted">{children}</div>
        {error ? <p className="mt-3 text-sm text-high">{error}</p> : null}
        <div className="mt-6 flex justify-end gap-2">
          <Button onClick={onCancel}>Cancel</Button>
          <Button tone={tone === "danger" ? "danger" : "primary"} busy={busy} disabled={disabled} onClick={onConfirm}>{confirmLabel}</Button>
        </div>
      </div>
    </dialog>
  );
}

/** Text that shows once, with a copy button (enrolment codes). */
export function Secret({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex flex-wrap items-center gap-3">
      <code className="rounded-field border border-rule bg-ground px-3 py-1.5 text-[17px] font-semibold tracking-wide">{value}</code>
      <Button onClick={async () => { try { await navigator.clipboard.writeText(value); setCopied(true); } catch { setCopied(false); } }}>{copied ? "Copied" : "Copy"}</Button>
    </div>
  );
}

export { cx };
