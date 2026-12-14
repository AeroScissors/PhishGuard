/** URL helpers shared by the service worker, content script and pages. */

const CHECKABLE = new Set(["http:", "https:"]);

export function parseHttpUrl(raw: string, base?: string): URL | null {
  try {
    const u = base ? new URL(raw, base) : new URL(raw);
    return CHECKABLE.has(u.protocol) ? u : null;
  } catch {
    return null;
  }
}

/** Cache key form: no fragment, no credentials. */
export function normaliseForCache(u: URL): string {
  const c = new URL(u.href);
  c.hash = "";
  c.username = "";
  c.password = "";
  return c.href;
}

export async function sha256Hex(text: string): Promise<string> {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Well-known link wrappers (webmail and search click-tracking). The wrapped
 * destination is what the user will actually reach, so it is checked too.
 */
const WRAPPERS: Array<{ host: RegExp; path: RegExp; params: string[] }> = [
  { host: /^(www\.)?google\.[a-z.]+$/, path: /^\/url$/, params: ["q", "url"] },
  { host: /(^|\.)safelinks\.protection\.outlook\.com$/, path: /^\/?$/, params: ["url"] },
  { host: /^l\.facebook\.com$|^lm\.facebook\.com$/, path: /^\/l\.php$/, params: ["u"] },
  { host: /^(www\.)?linkedin\.com$/, path: /^\/redir\/redirect\/?$/, params: ["url"] },
  { host: /^out\.reddit\.com$/, path: /^\/.+/, params: ["url"] },
  { host: /^(www\.)?youtube\.com$/, path: /^\/redirect$/, params: ["q"] },
];

export function unwrapRedirector(u: URL, depth = 0): URL | null {
  if (depth > 3) return null;
  const host = u.hostname.toLowerCase();
  for (const w of WRAPPERS) {
    if (!w.host.test(host) || !w.path.test(u.pathname)) continue;
    for (const p of w.params) {
      const inner = u.searchParams.get(p);
      if (!inner) continue;
      const parsed = parseHttpUrl(inner);
      if (parsed) return unwrapRedirector(parsed, depth + 1) ?? parsed;
    }
  }
  return null;
}

/**
 * Approximate "same site" check for deciding whether a click needs a check.
 * The server does the authoritative registrable-domain analysis; here we only
 * skip links that stay on the exact same host, which can never be outbound.
 */
export function isSameHost(a: URL, b: URL): boolean {
  return a.protocol === b.protocol ? a.host === b.host : a.hostname === b.hostname;
}

/** A page of the paired PhishGuard server itself: same scheme, host and port only. */
export function isServerPage(u: URL, serverUrl: string): boolean {
  try {
    return u.origin === new URL(serverUrl).origin;
  } catch {
    return false;
  }
}

export function displayHost(u: string): string {
  try {
    return new URL(u).hostname;
  } catch {
    return u.slice(0, 80);
  }
}
