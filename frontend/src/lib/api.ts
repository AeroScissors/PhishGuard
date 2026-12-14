// Small client for the PhishGuard admin API. The session lives in an HttpOnly
// cookie; state-changing requests carry the double-submit CSRF token that the
// server also sets in the readable pg_csrf cookie.

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
  }
}

export function csrfToken(): string {
  const m = document.cookie.split(/;\s*/).find((c) => c.startsWith("pg_csrf="));
  return m ? decodeURIComponent(m.slice("pg_csrf=".length)) : "";
}

let onUnauthorised: (() => void) | null = null;
export function setUnauthorisedHandler(fn: (() => void) | null): void { onUnauthorised = fn; }

type Query = Record<string, string | number | boolean | null | undefined>;

export function withQuery(path: string, q?: Query): string {
  if (!q) return path;
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `${path}?${s}` : path;
}

export async function api<T = any>(method: string, path: string, body?: unknown, q?: Query, background = false): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (background) headers["X-PhishGuard-Background"] = "1"; // an automatic refresh, not user activity: the idle timeout still applies
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && method !== "HEAD") {
    const t = csrfToken();
    if (t) headers["X-CSRF-Token"] = t;
  }
  let res: Response;
  try {
    res = await fetch(withQuery(path, q), {
      method, headers, credentials: "same-origin", redirect: "error",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "network", "The PhishGuard server could not be reached. Check that it is running.");
  }
  const text = await res.text();
  let data: any = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = null; }
  }
  if (!res.ok) {
    const err = data?.error ?? {};
    if (res.status === 401 && onUnauthorised && !path.startsWith("/api/v1/auth/")) onUnauthorised();
    let message: string = err.message ?? `The server answered ${res.status}.`;
    const fieldErrors = err.details?.errors as { loc: string[]; msg: string }[] | undefined;
    if (Array.isArray(fieldErrors) && fieldErrors.length) {
      message += " " + fieldErrors.slice(0, 3).map((e) => `${e.loc[e.loc.length - 1] ?? "field"}: ${e.msg}`).join("; ");
    }
    throw new ApiError(res.status, err.code ?? "http_error", message, err.details);
  }
  if (method !== "GET" && method !== "HEAD" && path.startsWith("/api/v1/models/")) {
    window.dispatchEvent(new Event("phishguard:model-status-changed"));
  }
  return data as T;
}

export const get = <T = any>(path: string, q?: Query, background = false) => api<T>("GET", path, undefined, q, background);
export const post = <T = any>(path: string, body?: unknown) => api<T>("POST", path, body ?? {});
export const put = <T = any>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T = any>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = <T = any>(path: string) => api<T>("DELETE", path);

/** Download an authenticated file (CSV, JSONL) without putting the session in a URL. */
export async function download(path: string, q: Query | undefined, filename: string): Promise<void> {
  const res = await fetch(withQuery(path, q), { credentials: "same-origin" });
  if (!res.ok) {
    let msg = `The server answered ${res.status}.`;
    try { msg = (await res.json())?.error?.message ?? msg; } catch { /* not JSON */ }
    throw new ApiError(res.status, "download_failed", msg);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
