/**
 * Small, pure decisions used by the content script and the service worker.
 * They live here so that unit tests can cover them without a browser.
 */

import { isSameHost, normaliseForCache, parseHttpUrl, unwrapRedirector } from "./url";
import type { Verdict } from "./types";

/**
 * Does a click on this link need a check before the browser navigates?
 * Links to another host always do. A link on the same host does too when it
 * is a known click-tracking wrapper (for example /url?q=... on a Google
 * results page), because the wrapper sends the user to a different site.
 */
export function needsClickCheck(link: URL, page: URL | null): boolean {
  if (!page || !isSameHost(link, page)) return true;
  return unwrapRedirector(link) !== null;
}

/** Every new warning/block attempt must reach the server and receive its own record. */
export const SHORT_CACHE_SECONDS = 0;

export function isBrowserErrorPage(url?: string): boolean {
  return url?.startsWith("chrome-error://") === true;
}

/** Chrome can hide the error page's URL or keep it pending after DNS failed. */
export function alertMatchesTab(url: string, dnsFailed: boolean, tab: Pick<chrome.tabs.Tab, "url" | "pendingUrl" | "status">): boolean {
  const failedUrl = parseHttpUrl(url);
  if (!failedUrl) return false;
  const shown = parseHttpUrl(tab.pendingUrl || tab.url || "");
  if (shown) return (dnsFailed || !tab.pendingUrl) && normaliseForCache(shown) === normaliseForCache(failedUrl);
  return dnsFailed && (isBrowserErrorPage(tab.pendingUrl || tab.url) || (!tab.pendingUrl && !tab.url && tab.status === "complete"));
}

export function cacheSecondsFor(v: Verdict, configuredSeconds: number): number {
  if (configuredSeconds <= 0 || v.origin !== "server") return 0;
  return v.action === "allow" ? configuredSeconds : Math.min(configuredSeconds, SHORT_CACHE_SECONDS);
}

/**
 * Per-tab navigation counter. A check that finishes after the tab has started
 * another navigation is stale: its result must not replace the newer page.
 */
export class NavigationSequence {
  private readonly seq = new Map<number, number>();

  begin(tabId: number): number {
    const next = (this.seq.get(tabId) ?? 0) + 1;
    this.seq.set(tabId, next);
    return next;
  }

  current(tabId: number): number {
    return this.seq.get(tabId) ?? 0;
  }

  isCurrent(tabId: number, n: number): boolean {
    return this.current(tabId) === n;
  }

  forget(tabId: number): void {
    this.seq.delete(tabId);
  }
}

/** A temporary in-browser allow rule created when a user continues past a browser-enforced block. */
export interface SessionAllow {
  ruleId: number;
  host: string;
  /** The one address the user chose to continue to (cache-normalised). */
  url: string;
  expiresAt: number;
}

export const SESSION_ALLOW_TTL_MS = 30_000;

/**
 * Should the temporary allow rule be removed now?
 *  - it has expired, or
 *  - the tab is going somewhere other than the address the user continued to, or
 *  - the approved page has committed (the rule has done its one job).
 */
export function sessionAllowDone(sa: SessionAllow, now: number, event?: { kind: "before" | "committed"; url: string; hostname: string }): boolean {
  if (now >= sa.expiresAt) return true;
  if (!event) return false;
  if (event.kind === "before") return event.url !== sa.url;
  return event.hostname === sa.host || event.url === sa.url;
}

/** Short memory of navigations the extension itself just allowed, so they are not checked twice. */
export class RecentAllows {
  private readonly items = new Map<string, number>();
  constructor(private readonly ttlMs = 5_000) {}

  add(url: string, now = Date.now()): void {
    this.items.set(url, now + this.ttlMs);
  }

  /** Returns true once for a URL added in the last few seconds. */
  consume(url: string, now = Date.now()): boolean {
    for (const [k, exp] of this.items) if (exp <= now) this.items.delete(k);
    if (!this.items.has(url)) return false;
    this.items.delete(url);
    return true;
  }
}

/**
 * The check a pointerdown starts early. The click or navigation that follows
 * takes that answer once, so one attempt makes one history record.
 */
export class OneUse<T> {
  private readonly items = new Map<string, { value: T; exp: number }>();
  constructor(private readonly ttlMs = 10_000) {}

  set(key: string, value: T, now = Date.now()): void {
    this.items.set(key, { value, exp: now + this.ttlMs });
  }

  take(key: string, now = Date.now()): T | undefined {
    for (const [k, e] of this.items) if (e.exp <= now) this.items.delete(k);
    const hit = this.items.get(key);
    this.items.delete(key);
    return hit?.value;
  }
}
