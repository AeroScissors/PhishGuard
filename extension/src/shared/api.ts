import type { ServerConfig, Trigger } from "./types";

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

export class NetworkError extends Error {
  constructor(message: string, public timedOut = false) {
    super(message);
  }
}

export interface ApiOptions {
  serverUrl: string;
  apiKey?: string;
  timeoutMs: number;
}

/** Validates a server URL entered by a user or administrator. https only,
 * except plain http to localhost for local development. */
export function validateServerUrl(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return null;
  }
  const local = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && local)) return null;
  if (u.username || u.password || u.search || u.hash) return null;
  return u.origin + u.pathname.replace(/\/+$/, "");
}

async function request<T>(opts: ApiOptions, method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (opts.apiKey) headers.Authorization = `Bearer ${opts.apiKey}`;
  let resp: Response;
  try {
    resp = await fetch(opts.serverUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(opts.timeoutMs),
    });
  } catch (err) {
    const name = (err as Error)?.name;
    const timedOut = name === "TimeoutError" || name === "AbortError";
    throw new NetworkError(timedOut ? "The PhishGuard server did not answer in time." : "The PhishGuard server could not be reached.", timedOut);
  }
  let data: any = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const code = data?.error?.code ?? `http_${resp.status}`;
    const message = data?.error?.message ?? `Server returned HTTP ${resp.status}.`;
    throw new ApiError(resp.status, code, message);
  }
  return data as T;
}

export const api = {
  enroll: (o: ApiOptions, enrollment_code: string, device_name: string, platform: string, extension_version: string) =>
    request<{ device_id: string; device_name: string; api_key: string; config: ServerConfig }>(o, "POST", "/api/v1/enroll", {
      enrollment_code, device_name, platform, extension_version,
    }),
  check: (o: ApiOptions, url: string, trigger: Trigger, browser_mode?: "alert_only" | "enforce") => {
    const send = () => request<Record<string, any>>(o, "POST", "/api/v1/check", { url, trigger, browser_mode }); // undefined is left out of the JSON
    // One slow answer must not interrupt a normal website, so a check that timed out is sent once more.
    return send().catch((err) => {
      if (err instanceof NetworkError && err.timedOut) return send();
      throw err;
    });
  },
  config: (o: ApiOptions) => request<ServerConfig & { device: { id: string; name: string; status: string } }>(o, "GET", "/api/v1/extension/config"),
  blockingRules: (o: ApiOptions) =>
    request<{ version: string; rules: Array<{ kind: "host" | "url"; value: string; include_subdomains?: boolean; source: string }> }>(
      o, "GET", "/api/v1/extension/blocking-rules"),
  feedback: (o: ApiOptions, verdict_id: string, kind: "false_positive" | "false_negative", comment: string) =>
    request<{ feedback_id: string; status: string; duplicate: boolean }>(o, "POST", "/api/v1/feedback", { verdict_id, kind, comment }),
  proceeded: (o: ApiOptions, verdictId: string) => request<{ ok: boolean }>(o, "POST", `/api/v1/verdicts/${encodeURIComponent(verdictId)}/proceeded`),
  rotate: (o: ApiOptions) => request<{ device_id: string; api_key: string }>(o, "POST", "/api/v1/devices/self/rotate"),
  health: (o: ApiOptions) => request<{ status: string }>(o, "GET", "/api/v1/health"),
};
