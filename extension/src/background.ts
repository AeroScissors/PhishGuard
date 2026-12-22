/**
 * PhishGuard service worker.
 *
 * Alert-only mode checks committed navigations and shows verdicts in the popup.
 * When browser enforcement is enabled, the navigation paths below also use:
 *  1. declarativeNetRequest rules for known-bad hosts/URLs (admin blocklist and
 *     threat feeds). Enforced by the browser before any request is sent.
 *  2. Link clicks intercepted by the content script. The destination is checked
 *     before navigation starts; the page never loads unless it is allowed.
 *  3. webNavigation fallback for everything else (address bar, bookmarks,
 *     context-menu "open in new tab", script navigations, redirects). This runs
 *     after the browser has started the request, so it limits exposure rather
 *     than preventing the first request. See docs/BROWSER_LIMITATIONS.md.
 */

import { ApiError, NetworkError, api, validateServerUrl, type ApiOptions } from "./shared/api";
import { buildRules, matchesEntry, RULE_ID_BASE, type BlockingEntry } from "./shared/dnr";
import { offlineVerdict, verdictFromServer } from "./shared/decision";
import { isServerPage, normaliseForCache, parseHttpUrl, sha256Hex, unwrapRedirector } from "./shared/url";
import { DEFAULT_LOCAL_SERVER, PAIRING_TTL_MS, cleanDeviceName, defaultDeviceName, handoffError, isLocalConsole, localServer, newPairingState, pairingUrl, type PendingPairing } from "./shared/pairing";
import { RecentCounts, addVerdict, freshStats, type Stats } from "./shared/stats";
import { alertMatchesTab, cacheSecondsFor, isBrowserErrorPage, NavigationSequence, OneUse, RecentAllows, SESSION_ALLOW_TTL_MS, sessionAllowDone, type SessionAllow } from "./shared/navpolicy";
import { DEFAULT_CONFIG, type Disposition, type ExtensionState, type OfflineBehaviour, type ServerConfig, type Trigger, type Verdict } from "./shared/types";

const VERSION = chrome.runtime.getManifest().version;
const WARNING_PAGE = chrome.runtime.getURL("warning.html");
const APPROVAL_TTL_MS = 30_000;
const SESSION_ALLOW_BASE = 900_000;
const REVOKED_MESSAGE = "This device was revoked by an administrator.";

// ------------------------------------------------------------------ state --

const EMPTY_STATE: ExtensionState = {
  serverUrl: "", apiKey: "", deviceId: "", deviceName: "", config: null, lastSyncAt: 0, lastError: "", rulesVersion: "", policyVersion: "", connectedAt: 0,
};

interface ManagedPolicy {
  server_url?: string;
  enrollment_code?: string;
  device_name?: string;
  offline_behaviour?: OfflineBehaviour;
}

async function getState(): Promise<ExtensionState> {
  const { state } = await chrome.storage.local.get("state");
  return { ...EMPTY_STATE, ...(state ?? {}) };
}

/** The warning page is on when this browser chose it or the administrator requires it. */
async function enforcesNavigation(): Promise<boolean> {
  const r = await chrome.storage.local.get(["enforceNavigation", "serverEnforce"]);
  return r.enforceNavigation === true || r.serverEnforce === true;
}

/** Stores the administrator's browsing mode. Returns true when it changed what this browser does. */
async function setServerEnforce(value: boolean): Promise<boolean> {
  const before = await enforcesNavigation();
  await chrome.storage.local.set({ serverEnforce: value });
  return before !== (await enforcesNavigation());
}

/** Drops the toolbar alerts of alert-only mode (they do not apply once the mode changes). */
async function clearNavigationAlerts(): Promise<void> {
  const keys = Object.keys(await chrome.storage.session.get(null)).filter((key) => key.startsWith("alert:"));
  await chrome.storage.session.remove(keys);
  await Promise.allSettled(keys.map((key) => chrome.action.setBadgeText({ tabId: Number(key.slice(6)) })));
}

async function setState(patch: Partial<ExtensionState>): Promise<ExtensionState> {
  const next = { ...(await getState()), ...patch };
  await chrome.storage.local.set({ state: next, active: Boolean(next.apiKey && next.serverUrl) });
  await refreshBadge(next);
  return next;
}

async function getManaged(): Promise<ManagedPolicy> {
  try {
    return ((await chrome.storage.managed.get(null)) ?? {}) as ManagedPolicy;
  } catch {
    return {};
  }
}

async function effectiveConfig(state: ExtensionState): Promise<ServerConfig> {
  const managed = await getManaged();
  const cfg = { ...DEFAULT_CONFIG, ...(state.config ?? {}) };
  if (managed.offline_behaviour && ["allow", "warn", "block"].includes(managed.offline_behaviour)) {
    cfg.offline_behaviour = managed.offline_behaviour;
  }
  cfg.timeout_ms = Math.min(Math.max(cfg.timeout_ms || 2500, 300), 15000);
  return cfg;
}

function apiOpts(state: ExtensionState, cfg: ServerConfig): ApiOptions {
  return { serverUrl: state.serverUrl, apiKey: state.apiKey, timeoutMs: cfg.timeout_ms };
}

async function refreshBadge(state?: ExtensionState): Promise<void> {
  const s = state ?? (await getState());
  if (!s.apiKey) {
    await chrome.action.setBadgeText({ text: "SET" });
    await chrome.action.setBadgeBackgroundColor({ color: "#b45309" });
    await chrome.action.setTitle({ title: "PhishGuard: not set up. Protection is not active." });
  } else if (s.lastError) {
    await chrome.action.setBadgeText({ text: "!" });
    await chrome.action.setBadgeBackgroundColor({ color: "#b91c1c" });
    await chrome.action.setTitle({ title: `PhishGuard: ${s.lastError}` });
  } else {
    await chrome.action.setBadgeText({ text: "" });
    await chrome.action.setTitle({ title: "PhishGuard is protecting this browser" });
  }
}

// ------------------------------------------------------------------ cache --

interface CacheEntry { v: Verdict; exp: number }
const inflight = new Map<string, Promise<Verdict>>();

async function cacheGet(key: string): Promise<Verdict | null> {
  const k = `vc:${key}`;
  const got = (await chrome.storage.session.get(k))[k] as CacheEntry | undefined;
  if (!got) return null;
  if (got.exp < Date.now()) {
    await chrome.storage.session.remove(k);
    return null;
  }
  return { ...got.v, origin: "cache" };
}

async function cachePut(key: string, v: Verdict, configuredSeconds: number): Promise<void> {
  // Allow verdicts are kept for the configured time; warn and block verdicts
  // are never cached, so rapid attempts are checked and recorded.
  const seconds = cacheSecondsFor(v, configuredSeconds);
  if (seconds <= 0) return;
  await chrome.storage.session.set({ [`vc:${key}`]: { v, exp: Date.now() + seconds * 1000 } satisfies CacheEntry });
}

/**
 * The server sends a policy version with every check and with the config.
 * When an administrator changes lists, settings or the active model, the
 * version changes and verdicts cached under the old policy are dropped.
 */
async function notePolicyVersion(version: unknown): Promise<boolean> {
  if (typeof version !== "string" || !version) return false;
  const state = await getState();
  if (state.policyVersion === version) return false;
  await setState({ policyVersion: version });
  if (!state.policyVersion) return false;
  await clearVerdictCache();
  return true;
}

async function clearVerdictCache(): Promise<void> {
  const all = await chrome.storage.session.get(null);
  const keys = Object.keys(all).filter((k) => k.startsWith("vc:"));
  if (keys.length) await chrome.storage.session.remove(keys);
}

// -------------------------------------------------------------- approvals --
// A short-lived record that a navigation was allowed or explicitly continued,
// so the fallback listener does not intercept it again (loop prevention).

async function approve(tabId: number, url: string): Promise<void> {
  const k = `ap:${tabId}:${await sha256Hex(url)}`;
  await chrome.storage.session.set({ [k]: Date.now() + APPROVAL_TTL_MS });
}

async function isApproved(tabId: number, url: string): Promise<boolean> {
  const k = `ap:${tabId}:${await sha256Hex(url)}`;
  const exp = (await chrome.storage.session.get(k))[k] as number | undefined;
  return typeof exp === "number" && exp > Date.now();
}

// ------------------------------------------------------------------ check --

// ------------------------------------------------------------------ stats --
// Local counters of links whose verdict the extension actually obtained (server
// answer or cached verdict). Offline fallbacks and rule syncs are not counted.

const recentCounts = new RecentCounts();
let statsQueue: Promise<unknown> = Promise.resolve();

async function readStats(connectedAt = 0): Promise<Stats> {
  const { stats } = await chrome.storage.local.get("stats");
  return (stats as Stats | undefined) ?? freshStats(connectedAt || Date.now());
}

function recordCheck(v: Verdict, key: string): void {
  if ((v.origin !== "server" && v.origin !== "cache") || !recentCounts.shouldCount(key, Date.now())) return;
  statsQueue = statsQueue.then(async () => {
    const state = await getState();
    await chrome.storage.local.set({ stats: addVerdict(await readStats(state.connectedAt), v) });
  }).catch(() => {});
}

type CheckOpts = { bypassCache?: boolean; count?: boolean };

async function checkUrl(raw: string, trigger: Trigger, opts: CheckOpts = {}): Promise<Verdict | null> {
  const v = await checkUrlUncounted(raw, trigger, opts);
  const outer = parseHttpUrl(raw);
  if (v && outer && opts.count !== false) recordCheck(v, normaliseForCache(unwrapRedirector(outer) ?? outer));
  return v;
}

async function checkUrlUncounted(raw: string, trigger: Trigger, opts: CheckOpts): Promise<Verdict | null> {
  const outer = parseHttpUrl(raw);
  if (!outer) return null;
  const target = unwrapRedirector(outer) ?? outer;
  const state = await getState();
  if (!state.apiKey || !state.serverUrl) return null; // not enrolled: protection inactive (shown on the badge)
  // The PhishGuard console itself is not browsing: its pages are not checked or recorded. Manual checks still are.
  // The managed address counts too: after Setup moves PhishGuard, the console opens there before this browser reconnects.
  if (trigger !== "manual" && (isServerPage(target, state.serverUrl) || isServerPage(target, (await getManaged()).server_url ?? ""))) return null;
  const cfg = await effectiveConfig(state);
  const normalised = normaliseForCache(target);
  const key = await sha256Hex(normalised);
  if (!opts.bypassCache) {
    const cached = await cacheGet(key);
    if (cached) return cached;
    const pending = inflight.get(key);
    if (pending) return pending;
  }
  // What the browser will do with the verdict. A manual check opens nothing, so it records no mode.
  const browserMode = trigger === "manual" ? undefined : trigger === "blocking_rule" || await enforcesNavigation() ? "enforce" : "alert_only";
  const p = (async (): Promise<Verdict> => {
    try {
      let body: Record<string, any>;
      try {
        body = await api.check(apiOpts(state, cfg), normalised, trigger, browserMode);
      } catch (err) {
        if (err instanceof ApiError && err.code === "key_rotation_required") {
          await rotateKey();
          body = await api.check(apiOpts(await getState(), cfg), normalised, trigger, browserMode);
        } else {
          throw err;
        }
      }
      const v = verdictFromServer(body, raw);
      if (await notePolicyVersion(body.policy_version)) void syncBlockingRules();
      await cachePut(key, v, cfg.cache_ttl_seconds);
      if (state.lastError) await setState({ lastError: "" });
      return v;
    } catch (err) {
      let reason = "The PhishGuard server could not be reached.";
      if (err instanceof NetworkError) reason = err.message;
      else if (err instanceof ApiError) {
        reason = err.code === "device_revoked" ? REVOKED_MESSAGE :
          err.status === 429 ? "The PhishGuard server is rate limiting this device." : `The server returned an error (${err.code}).`;
      }
      await setState({ lastError: reason });
      return offlineVerdict(raw, target.hostname, cfg.offline_behaviour, reason);
    } finally {
      inflight.delete(key);
    }
  })();
  inflight.set(key, p);
  return p;
}

async function rotateKey(): Promise<void> {
  const state = await getState();
  const cfg = await effectiveConfig(state);
  const res = await api.rotate(apiOpts(state, cfg));
  await setState({ apiKey: res.api_key });
}

// ------------------------------------------------------------- navigation --

interface Pending {
  verdict: Verdict;
  target: string;
  disposition: Disposition;
  tabId: number;
  ruleId?: number;
  createdAt: number;
}

async function storePending(p: Pending): Promise<string> {
  const token = crypto.randomUUID();
  await chrome.storage.session.set({ [`pd:${token}`]: p });
  return token;
}

async function getPending(token: string): Promise<Pending | null> {
  if (!/^[0-9a-f-]{36}$/.test(token)) return null;
  return ((await chrome.storage.session.get(`pd:${token}`))[`pd:${token}`] as Pending | undefined) ?? null;
}

async function navigate(tabId: number, url: string, disposition: Disposition, openerIndex?: number): Promise<number | undefined> {
  if (disposition === "current_tab") {
    await chrome.tabs.update(tabId, { url });
    return tabId;
  }
  if (disposition === "new_window") {
    const w = await chrome.windows.create({ url });
    return w?.tabs?.[0]?.id;
  }
  const t = await chrome.tabs.create({
    url, active: disposition === "new_tab_foreground", openerTabId: tabId,
    ...(openerIndex !== undefined ? { index: openerIndex + 1 } : {}),
  });
  return t.id;
}

async function showWarning(tabId: number, verdict: Verdict, target: string, disposition: Disposition, inPlace: boolean, openerIndex?: number): Promise<boolean> {
  if (!(await enforcesNavigation())) return false;
  // For a new-tab click the warning opens in the new tab, and "continue" stays there.
  const token = await storePending({ verdict, target, disposition: inPlace ? "current_tab" : disposition, tabId, createdAt: Date.now() });
  const url = `${WARNING_PAGE}?t=${token}`;
  const newTab = await navigate(tabId, url, inPlace ? "current_tab" : (disposition === "new_tab_background" ? "new_tab_foreground" : disposition), openerIndex);
  if (newTab !== undefined && newTab !== tabId) {
    await chrome.storage.session.set({ [`pd:${token}`]: { verdict, target, disposition: "current_tab", tabId: newTab, createdAt: Date.now() } satisfies Pending });
  }
  return true;
}

const navSeq = new NavigationSequence();
const recentAllows = new RecentAllows();
const prefetches = new OneUse<Promise<Verdict | null>>();

function attemptKey(url: string): string | null {
  const u = parseHttpUrl(url);
  return u ? normaliseForCache(unwrapRedirector(u) ?? u) : null;
}

function takePrefetch(url: string): Promise<Verdict | null> | undefined {
  const k = attemptKey(url);
  return k ? prefetches.take(k) : undefined;
}

/** A failure inside the extension is treated like an unreachable server, never as a silent pass. */
async function safeCheck(url: string, trigger: Trigger, opts: CheckOpts = {}): Promise<Verdict | null> {
  try {
    return await checkUrl(url, trigger, opts);
  } catch (err) {
    console.warn("PhishGuard check failed", err);
    const u = parseHttpUrl(url);
    if (!u) return null;
    const state = await getState();
    if (!state.apiKey) return null;
    const cfg = await effectiveConfig(state);
    return offlineVerdict(url, u.hostname, cfg.offline_behaviour, "PhishGuard could not complete the check.");
  }
}

async function handleClick(tab: chrome.tabs.Tab, url: string, disposition: Disposition, trigger: Trigger): Promise<void> {
  if (tab.id === undefined) return;
  // A click that opens in the current tab is superseded if the tab starts
  // another navigation (address bar, back button, a second click) meanwhile.
  const seq = disposition === "current_tab" ? navSeq.begin(tab.id) : 0;
  const stale = () => disposition === "current_tab" && !navSeq.isCurrent(tab.id!, seq);
  // The check this click's own pointerdown started is used once; otherwise a
  // real click is a distinct attempt and gets its own check and history record.
  const verdict = await (takePrefetch(url) ?? safeCheck(url, trigger, { bypassCache: true }));
  if (stale()) return;
  const u = parseHttpUrl(url);
  if (verdict && verdict.action !== "allow" && await showWarning(tab.id, verdict, url, disposition, false, tab.index)) return;
  if (stale()) return;
  if (u && (!verdict || verdict.action === "allow")) {
    recentAllows.add(normaliseForCache(u));
    if (disposition === "current_tab") await approve(tab.id, normaliseForCache(u));
  }
  const newTab = await navigate(tab.id, url, disposition, tab.index);
  if (newTab !== undefined && u && newTab !== tab.id && (!verdict || verdict.action === "allow")) await approve(newTab, normaliseForCache(u));
}

// --------------------------------------------------- DNR blocking rules --

let blockingEntries: BlockingEntry[] = [];
let ruleUpdates: Promise<void> = Promise.resolve();

async function loadBlockingIndex(): Promise<void> {
  const { dnrIndex } = await chrome.storage.local.get("dnrIndex");
  blockingEntries = Object.values((dnrIndex ?? {}) as Record<string, BlockingEntry>);
}

async function syncBlockingRules(force = false): Promise<void> {
  if (!(await enforcesNavigation())) await replaceDynamicRules([], {});
  const state = await getState();
  if (!state.apiKey) {
    await replaceDynamicRules([], {});
    return;
  }
  const cfg = await effectiveConfig(state);
  try {
    const conf = await api.config(apiOpts(state, cfg));
    const next: ServerConfig = { offline_behaviour: conf.offline_behaviour, browser_mode: conf.browser_mode, timeout_ms: conf.timeout_ms, cache_ttl_seconds: conf.cache_ttl_seconds, blocking_rules_version: conf.blocking_rules_version, policy_version: conf.policy_version, detection: conf.detection };
    const changedCfg = JSON.stringify(next) !== JSON.stringify(state.config);
    // An administrator can rename the browser in the console.
    await setState({ config: next, deviceName: conf.device.name, lastSyncAt: Date.now(), lastError: "" });
    await notePolicyVersion(conf.policy_version);
    if (changedCfg) await clearVerdictCache();
    // The administrator's mode can turn the warning page on or off here; the rules are then rebuilt below.
    const modeChanged = await setServerEnforce(conf.browser_mode === "enforce");
    if (modeChanged) await clearNavigationAlerts();
    const enforce = await enforcesNavigation();
    if (!enforce) {
      if (modeChanged) await replaceDynamicRules([], {});
      return;
    }
    if (!force && !modeChanged && conf.blocking_rules_version === state.rulesVersion) return;
    const res = await api.blockingRules(apiOpts(state, cfg));
    const built = buildRules(res.rules);
    await replaceDynamicRules(built.rules, built.index);
    await setState({ rulesVersion: res.version });
    await clearVerdictCache();
  } catch (err) {
    if (err instanceof ApiError && err.code === "key_rotation_required") {
      await rotateKey();
      return syncBlockingRules(true);
    }
    if (err instanceof ApiError && err.code === "device_revoked") {
      await setState({ lastError: REVOKED_MESSAGE });
      return;
    }
    await setState({ lastError: err instanceof Error ? err.message : "Rule sync failed." });
    // Existing rules stay in force while the server is unreachable.
  }
}

function replaceDynamicRules(rules: chrome.declarativeNetRequest.Rule[], index: Record<number, BlockingEntry>): Promise<void> {
  const update = ruleUpdates.then(async () => {
    const enforce = await enforcesNavigation();
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const owned = existing.filter((r) => r.id >= RULE_ID_BASE);
    if (owned.length || (enforce && rules.length)) {
      await chrome.declarativeNetRequest.updateDynamicRules({
        removeRuleIds: owned.map((r) => r.id),
        addRules: enforce ? rules : [],
      });
    }
    const next = enforce ? index : {};
    await chrome.storage.local.set({ dnrIndex: next });
    blockingEntries = Object.values(next);
  });
  ruleUpdates = update.catch(() => {});
  return update;
}

function matchesBlockingRule(u: URL): BlockingEntry | null {
  for (const e of blockingEntries) if (matchesEntry(u, e)) return e;
  return null;
}

// --------------------------------------------------------- navigation hooks --

/**
 * A newer navigation in the tab normally makes an older check's result stale.
 * But a page that keeps navigating within its own site must not escape its
 * warning that way, so a result still applies while the tab is on that host.
 */
async function tabStillOnHost(tabId: number, hostname: string): Promise<boolean> {
  try {
    const tab = await chrome.tabs.get(tabId);
    const where = parseHttpUrl(tab.pendingUrl || tab.url || "");
    return where !== null && where.hostname === hostname;
  } catch {
    return false; // the tab was closed
  }
}

const navigationUrls = new Map<number, string>();
const pendingDnsChecks = new Map<number, { url: string }>();

interface NavigationAlert {
  verdict: Verdict;
  dnsFailed: boolean;
}

async function readNavigationAlert(tabId: number): Promise<NavigationAlert | undefined> {
  const key = `alert:${tabId}`;
  return (await chrome.storage.session.get(key))[key] as NavigationAlert | undefined;
}

async function clearNavigationAlert(tabId: number, seq: number) {
  if (!navSeq.isCurrent(tabId, seq)) return;
  await chrome.storage.session.remove(`alert:${tabId}`);
  if (navSeq.isCurrent(tabId, seq)) await chrome.action.setBadgeText({ tabId });
}

async function showAlertBadge(tabId: number, seq: number, action: Verdict["action"]) {
  if (!navSeq.isCurrent(tabId, seq)) return;
  await chrome.action.setBadgeBackgroundColor({ tabId, color: action === "block" ? "#b91c1c" : "#b45309" });
  if (navSeq.isCurrent(tabId, seq)) await chrome.action.setBadgeText({ tabId, text: "!" });
}

async function recordNavigationAlert(tabId: number, seq: number, url: string, trigger: Trigger, dnsCheck?: { url: string }) {
  // Chrome can issue another provisional navigation for the same DNS error.
  // Keep the in-flight check until the address changes or a real page commits.
  const isCurrent = () => dnsCheck ? pendingDnsChecks.get(tabId) === dnsCheck : navSeq.isCurrent(tabId, seq);
  if (!isCurrent()) return;
  if (!dnsCheck) await clearNavigationAlert(tabId, seq);
  const verdict = await safeCheck(url, trigger, { bypassCache: true });
  if (await enforcesNavigation() || !isCurrent()) return;
  const current = navSeq.current(tabId);
  if (!verdict || verdict.action === "allow") {
    if (dnsCheck) await clearNavigationAlert(tabId, current);
    return;
  }
  const alert: NavigationAlert = { verdict, dnsFailed: Boolean(dnsCheck) };
  await chrome.storage.session.set({ [`alert:${tabId}`]: alert });
  if (isCurrent()) await showAlertBadge(tabId, navSeq.current(tabId), verdict.action);
}

chrome.webNavigation.onBeforeNavigate.addListener((d) => {
  // The browser's error screen belongs to the failed attempt in this tab.
  if (d.frameId !== 0 || isBrowserErrorPage(d.url)) return;
  // Every top-level navigation, including to the warning page, supersedes
  // checks still running for an earlier navigation in this tab.
  const seq = navSeq.begin(d.tabId);
  navigationUrls.set(d.tabId, d.url);
  if (pendingDnsChecks.get(d.tabId)?.url !== d.url) pendingDnsChecks.delete(d.tabId);
  void (async () => {
    if (!(await enforcesNavigation())) {
      if (!navSeq.isCurrent(d.tabId, seq)) return;
      const alert = await readNavigationAlert(d.tabId);
      if (alert?.dnsFailed && alertMatchesTab(alert.verdict.url, true, { url: d.url })) return;
      await clearNavigationAlert(d.tabId, seq);
      return;
    }
    const u = parseHttpUrl(d.url);
    if (!u) return;
    const normalised = normaliseForCache(u);
    await chrome.storage.session.set({ [`la:${d.tabId}`]: d.url });
    // A temporary allow rule only covers the one address the user continued to.
    const hadSessionAllow = await endSessionAllowIfDone(d.tabId, { kind: "before", url: normalised, hostname: u.hostname });
    if (recentAllows.consume(normalised)) return;
    if (await isApproved(d.tabId, normalised)) return;
    // The browser is already redirecting a rule match to the warning page,
    // unless a temporary allow rule was in force when this request started.
    if (matchesBlockingRule(u) && !hadSessionAllow) return;
    // A page that opens a clicked link by script (webmail) uses the click's prefetch.
    const verdict = await (takePrefetch(d.url) ?? safeCheck(d.url, "navigation"));
    if (!verdict || verdict.action === "allow") return;
    // If the tab has moved on to another site, do not replace the newer page.
    if (!navSeq.isCurrent(d.tabId, seq) && !(await tabStillOnHost(d.tabId, u.hostname))) return;
    if (await isApproved(d.tabId, normalised)) return;
    await showWarning(d.tabId, verdict, d.url, "current_tab", true);
  })().catch((e) => console.warn("PhishGuard navigation check failed", e));
});

/**
 * Server redirects (HTTP 3xx) are seen here as soon as the redirect response
 * arrives, before the browser has the destination's response. Starting the
 * check now means a slow or large phishing page is usually replaced by the
 * warning before it renders. MV3 still cannot hold the request, so the
 * destination is contacted either way. Redirect wrappers such as Google's
 * /goto links resolve through this path.
 */
const earlyRedirects = new Map<number, { url: string; done: Promise<boolean> }>();

chrome.webRequest.onBeforeRedirect.addListener((d) => {
  if (d.frameId !== 0 || d.tabId < 0) return;
  const u = parseHttpUrl(d.redirectUrl);
  if (!u) return;
  const normalised = normaliseForCache(u);
  const seq = navSeq.current(d.tabId);
  const done = (async () => {
    if (!(await enforcesNavigation())) return false;
    if ((await isApproved(d.tabId, normalised)) || matchesBlockingRule(u)) return false;
    const verdict = await safeCheck(d.redirectUrl, "redirect");
    if (!verdict || verdict.action === "allow") return false;
    if (!navSeq.isCurrent(d.tabId, seq) && !(await tabStillOnHost(d.tabId, u.hostname))) return false;
    if (await isApproved(d.tabId, normalised)) return false;
    return showWarning(d.tabId, verdict, d.redirectUrl, "current_tab", true);
  })().catch((e) => { console.warn("PhishGuard early redirect check failed", e); return false; });
  earlyRedirects.set(d.tabId, { url: normalised, done });
}, { urls: ["http://*/*", "https://*/*"], types: ["main_frame"] });

chrome.webNavigation.onCommitted.addListener((d) => {
  if (d.frameId !== 0 || isBrowserErrorPage(d.url)) return;
  const seq = navSeq.current(d.tabId);
  pendingDnsChecks.delete(d.tabId);
  const redirected = d.transitionQualifiers.some((q) => q === "server_redirect" || q === "client_redirect");
  void (async () => {
    const u = parseHttpUrl(d.url);
    if (!u) return;
    if (!(await enforcesNavigation())) {
      await recordNavigationAlert(d.tabId, seq, d.url, redirected ? "redirect" : "navigation");
      return;
    }
    await endSessionAllowIfDone(d.tabId, { kind: "committed", url: normaliseForCache(u), hostname: u.hostname });
    if (!redirected) return;
    if ((await isApproved(d.tabId, normaliseForCache(u))) || matchesBlockingRule(u)) return;
    // The early check on the redirect already handled this address.
    const early = earlyRedirects.get(d.tabId);
    if (early && early.url === normaliseForCache(u)) {
      earlyRedirects.delete(d.tabId);
      if (await early.done) return;
    }
    const verdict = await safeCheck(d.url, "redirect");
    if (!verdict || verdict.action === "allow") return;
    if (!navSeq.isCurrent(d.tabId, seq) && !(await tabStillOnHost(d.tabId, u.hostname))) return;
    await showWarning(d.tabId, verdict, d.url, "current_tab", true);
  })().catch((e) => console.warn("PhishGuard redirect check failed", e));
});

chrome.webNavigation.onErrorOccurred.addListener((d) => {
  if (d.frameId !== 0 || !parseHttpUrl(d.url)) return;
  const aborted = d.error === "net::ERR_ABORTED";
  if (!aborted && !/^net::ERR_(?:NAME_NOT_RESOLVED|NAME_RESOLUTION_FAILED|DNS_\w+)$/.test(d.error)) return;
  const seq = navSeq.current(d.tabId);
  void (async () => {
    if (await enforcesNavigation()) return;
    if (navigationUrls.get(d.tabId) !== d.url) {
      const tab = await chrome.tabs.get(d.tabId);
      if ((tab.pendingUrl || tab.url) !== d.url) return;
    }
    if (!navSeq.isCurrent(d.tabId, seq)) return;
    if (aborted) {
      const alert = await readNavigationAlert(d.tabId);
      if (alert?.dnsFailed && alertMatchesTab(alert.verdict.url, true, { url: d.url })) {
        await showAlertBadge(d.tabId, seq, alert.verdict.action);
      }
      return;
    }
    const check = { url: d.url };
    pendingDnsChecks.set(d.tabId, check);
    try {
      await recordNavigationAlert(d.tabId, seq, d.url, "navigation", check);
    } finally {
      if (pendingDnsChecks.get(d.tabId) === check) pendingDnsChecks.delete(d.tabId);
    }
  })().catch((e) => console.warn("PhishGuard could not check the failed navigation", e));
});

chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status !== "complete") return;
  const seq = navSeq.current(tabId);
  void (async () => {
    if (await enforcesNavigation()) return;
    const alert = await readNavigationAlert(tabId);
    // A completed error page can replace tab-specific badge state after the verdict arrives.
    if (alert?.dnsFailed && alertMatchesTab(alert.verdict.url, true, tab)) {
      await showAlertBadge(tabId, seq, alert.verdict.action);
    }
  })().catch(() => { /* the tab may have closed */ });
});

chrome.tabs.onRemoved.addListener((tabId) => {
  navSeq.forget(tabId);
  navigationUrls.delete(tabId);
  pendingDnsChecks.delete(tabId);
  earlyRedirects.delete(tabId);
  void chrome.storage.session.remove(`alert:${tabId}`);
  void chrome.storage.session.get("pairing").then(({ pairing }) => { if ((pairing as PendingPairing | undefined)?.tabId === tabId) return chrome.storage.session.remove("pairing"); });
  void endSessionAllow(tabId);
});

// ------------------------------------------------------------- messages --

type Msg =
  | { type: "prefetch"; url: string }
  | { type: "navigate"; url: string; disposition: Disposition; trigger: Trigger }
  | { type: "getPending"; token?: string; rule?: number }
  | { type: "proceed"; token: string }
  | { type: "leave"; token: string }
  | { type: "report"; token: string; kind: "false_positive" | "false_negative"; comment: string }
  | { type: "enroll"; serverUrl: string; code: string; deviceName: string }
  | { type: "unenroll" }
  | { type: "status"; refresh?: boolean }
  | { type: "checkActiveTab" }
  | { type: "activeAlert" }
  | { type: "setEnforceNavigation"; enforce: boolean }
  | { type: "reportAlert"; verdictId: string }
  | { type: "checkUrl"; url: string }
  | { type: "probeServer"; serverUrl?: string }
  | { type: "startPairing"; serverUrl: string }
  | { type: "startLocalPairing" }
  | { type: "pairingHandoff"; state: string; code: string; deviceName: string }
  | { type: "sync" };

chrome.runtime.onMessage.addListener((msg: Msg, sender, sendResponse) => {
  // Only this extension's own pages and content scripts can message it
  // (no externally_connectable), but privileged actions are restricted to
  // extension pages regardless.
  const fromExtensionPage = sender.id === chrome.runtime.id && (sender.url ?? "").startsWith(chrome.runtime.getURL(""));
  const fromContentScript = sender.id === chrome.runtime.id && sender.tab !== undefined && !fromExtensionPage;
  handle(msg, sender, fromExtensionPage, fromContentScript).then(sendResponse, (err) => sendResponse({ ok: false, error: String(err?.message ?? err) }));
  return true;
});

async function handle(msg: Msg, sender: chrome.runtime.MessageSender, page: boolean, content: boolean): Promise<unknown> {
  switch (msg.type) {
    case "prefetch":
      if (content && await enforcesNavigation()) {
        const k = attemptKey(msg.url);
        if (k) prefetches.set(k, safeCheck(msg.url, "click", { bypassCache: true })); // as the click itself would
      }
      return { ok: true };
    case "navigate":
      if (!content || !sender.tab || !(await enforcesNavigation())) return { ok: false };
      await handleClick(sender.tab, msg.url, msg.disposition, msg.trigger);
      return { ok: true };
    case "getPending": {
      if (!page) return { ok: false };
      if (msg.token) {
        const p = await getPending(msg.token);
        return p ? { ok: true, pending: p } : { ok: false, error: "expired" };
      }
      if (msg.rule !== undefined && sender.tab?.id !== undefined) {
        const { dnrIndex } = await chrome.storage.local.get("dnrIndex");
        const entry = ((dnrIndex ?? {}) as Record<number, BlockingEntry>)[msg.rule];
        const k = `la:${sender.tab.id}`;
        const attempted = ((await chrome.storage.session.get(k))[k] as string | undefined) ?? (entry?.kind === "url" ? entry.value : `https://${entry?.value ?? "unknown"}/`);
        const fromAdmin = entry?.source === "admin_blocklist";
        // The browser blocked this navigation itself. Check it with the server
        // as well, so the attempt is recorded in the console like any other.
        const server = await safeCheck(attempted, "blocking_rule", { bypassCache: true });
        const recorded = server?.origin === "server" ? server : null;
        if (recorded && recorded.action === "allow") void syncBlockingRules(true); // the rule was removed on the server
        const verdict: Verdict = {
          url: attempted, hostname: parseHttpUrl(attempted)?.hostname ?? entry?.value ?? "", riskLevel: "high", action: "block",
          allowContinue: false, decisionSource: entry?.source ?? "blocking_rule",
          summary: fromAdmin ? "Your administrator has blocked this website." : "This link appears in a phishing threat-intelligence feed.",
          reasons: [fromAdmin ? "Matched an administrator block rule." : "Matched a known phishing URL from a threat-intelligence feed."],
          detectionMode: "blocking_rule", detectionLabel: "Blocked by a rule enforced in the browser", score: null, scoreType: "",
          verdictId: recorded?.verdictId ?? null,
          origin: "blocking_rule", checkedAt: Date.now(),
        };
        if (recorded && recorded.action !== "allow") {
          verdict.allowContinue = recorded.allowContinue;
          if (recorded.reasons.length) verdict.reasons = recorded.reasons;
        }
        const token = await storePending({ verdict, target: attempted, disposition: "current_tab", tabId: sender.tab.id, ruleId: msg.rule, createdAt: Date.now() });
        return { ok: true, pending: await getPending(token), token };
      }
      return { ok: false };
    }
    case "proceed": {
      if (!page) return { ok: false };
      const p = await getPending(msg.token);
      if (!p || !p.verdict.allowContinue) return { ok: false, error: "Policy does not allow continuing to this website." };
      const state = await getState();
      if (p.verdict.verdictId) {
        try { await api.proceeded(apiOpts(state, await effectiveConfig(state)), p.verdict.verdictId); } catch { /* best effort */ }
      }
      const u = parseHttpUrl(p.target);
      if (!u) return { ok: false };
      await approve(p.tabId, normaliseForCache(u));
      if (matchesBlockingRule(u)) await allowOnceInTab(p.tabId, u);
      await chrome.storage.session.remove(`pd:${msg.token}`);
      await chrome.tabs.update(p.tabId, { url: p.target });
      return { ok: true };
    }
    case "leave": {
      if (!page) return { ok: false };
      const p = await getPending(msg.token);
      const tabId = p?.tabId ?? sender.tab?.id;
      if (tabId === undefined) return { ok: false };
      await chrome.storage.session.remove(`pd:${msg.token}`);
      try {
        await chrome.tabs.goBack(tabId);
      } catch {
        await chrome.tabs.update(tabId, { url: "chrome://newtab/" });
      }
      return { ok: true };
    }
    case "report": {
      if (!page) return { ok: false };
      const p = await getPending(msg.token);
      if (!p) return { ok: false, error: "expired" };
      let verdictId = p.verdict.verdictId;
      if (!verdictId) {
        const fresh = await checkUrl(p.target, "manual", { bypassCache: true, count: false });
        verdictId = fresh?.verdictId ?? null;
      }
      if (!verdictId) return { ok: false, error: "The report could not be sent because the server is unreachable." };
      const state = await getState();
      const res = await api.feedback(apiOpts(state, await effectiveConfig(state)), verdictId, msg.kind, msg.comment.slice(0, 1000));
      return { ok: true, status: res.status, duplicate: res.duplicate };
    }
    case "enroll": {
      if (!page) return { ok: false };
      return enroll(msg.serverUrl, msg.code, msg.deviceName);
    }
    case "unenroll": {
      if (!page) return { ok: false };
      const managed = await getManaged();
      if (managed.server_url) return { ok: false, error: "This browser is managed by your organisation." };
      await chrome.storage.local.set({ state: EMPTY_STATE, active: false });
      await chrome.storage.local.remove(["stats", "serverEnforce"]);
      await replaceDynamicRules([], {});
      await clearVerdictCache();
      await refreshBadge();
      return { ok: true };
    }
    case "status": {
      if (!page) return { ok: false };
      if (msg.refresh) await refreshConnection();
      if (msg.refresh && !(await getState()).apiKey) await managedAutoEnroll();
      const state = await getState();
      const managed = await getManaged();
      const rules = await chrome.declarativeNetRequest.getDynamicRules();
      const enrolled = Boolean(state.apiKey);
      const stats = enrolled ? await readStats(state.connectedAt) : null;
      return {
        ok: true, enrolled, serverUrl: state.serverUrl, deviceName: state.deviceName,
        lastError: state.lastError, revoked: state.lastError === REVOKED_MESSAGE, lastSyncAt: state.lastSyncAt, detection: state.config?.detection ?? null,
        offlineBehaviour: (await effectiveConfig(state)).offline_behaviour, managed: Boolean(managed.server_url),
        managedServerUrl: validateServerUrl(managed.server_url ?? "") || null,
        autoConnectRefused: Boolean(managed.enrollment_code && (await managedCodeRefused(managed.enrollment_code))),
        blockingRules: rules.filter((r) => r.id >= RULE_ID_BASE).length, version: VERSION,
        stats, connectedSince: enrolled ? (state.connectedAt || stats?.since || null) : null,
        enforceNavigation: await enforcesNavigation(),
        enforcedByServer: (await chrome.storage.local.get("serverEnforce")).serverEnforce === true,
      };
    }
    case "setEnforceNavigation": {
      if (!page || typeof msg.enforce !== "boolean") return { ok: false };
      await chrome.storage.local.set({ enforceNavigation: msg.enforce });
      await clearNavigationAlerts();
      await syncBlockingRules(true);
      return { ok: true };
    }
    case "activeAlert":
      return page ? await activeAlert() : null;
    case "reportAlert": {
      if (!page) return { ok: false };
      const verdict = await activeAlert();
      if (!verdict?.verdictId || verdict.verdictId !== msg.verdictId) return { ok: false, error: "The alert has changed. Reopen the extension and try again." };
      const state = await getState();
      await api.feedback(apiOpts(state, await effectiveConfig(state)), verdict.verdictId, "false_positive", "");
      return { ok: true };
    }
    case "checkActiveTab": {
      if (!page) return { ok: false };
      const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      if (!tab?.url) return { ok: false, error: "No page to check." };
      return manualCheck(tab.url, "This page cannot be checked.");
    }
    case "checkUrl": {
      if (!page) return { ok: false };
      return manualCheck(String(msg.url ?? "").trim(), "Enter a web address starting with http:// or https://");
    }
    case "probeServer": {
      if (!page) return { ok: false };
      const serverUrl = validateServerUrl(msg.serverUrl ?? DEFAULT_LOCAL_SERVER);
      if (!serverUrl) return { ok: false, reachable: false, serverUrl: "", error: "Enter the server address, starting with https://" };
      try {
        const h = await api.health({ serverUrl, timeoutMs: 2500 });
        return h?.status === "ok" ? { ok: true, reachable: true, serverUrl } : { ok: true, reachable: false, serverUrl, error: "That address is not a PhishGuard server." };
      } catch (err) {
        return { ok: true, reachable: false, serverUrl, error: err instanceof Error ? err.message : "The server could not be reached." };
      }
    }
    case "startPairing": {
      if (!page) return { ok: false };
      return startPairing(msg.serverUrl);
    }
    case "startLocalPairing": {
      const tabId = sender.tab?.id;
      const server = await localPairingServer();
      if (!content || tabId === undefined || !server || !isLocalConsole(sender, server)) return { ok: false };
      return startLocalPairing(tabId, server);
    }
    case "pairingHandoff": {
      if (!content) return { ok: false, error: "Not allowed." };
      return completePairing(sender, msg);
    }
    case "sync":
      if (!page) return { ok: false };
      await syncBlockingRules(true);
      return { ok: true };
  }
  return { ok: false };
}

async function allowOnceInTab(tabId: number, u: URL): Promise<void> {
  const id = SESSION_ALLOW_BASE + (tabId % 90_000);
  const sa: SessionAllow = { ruleId: id, host: u.hostname, url: normaliseForCache(u), expiresAt: Date.now() + SESSION_ALLOW_TTL_MS };
  await chrome.storage.session.set({ [`sa:${tabId}`]: sa });
  await chrome.declarativeNetRequest.updateSessionRules({
    removeRuleIds: [id],
    addRules: [{
      id, priority: 10, action: { type: "allow" as chrome.declarativeNetRequest.RuleActionType },
      condition: { requestDomains: [u.hostname], tabIds: [tabId], resourceTypes: ["main_frame" as chrome.declarativeNetRequest.ResourceType] },
    }],
  });
}

async function endSessionAllow(tabId: number): Promise<void> {
  const k = `sa:${tabId}`;
  const sa = (await chrome.storage.session.get(k))[k] as SessionAllow | undefined;
  await chrome.storage.session.remove(k);
  const id = sa?.ruleId ?? SESSION_ALLOW_BASE + (tabId % 90_000);
  await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [id] });
}

/** Removes the tab's temporary allow rule when it has done its job. Returns true if one was in force. */
async function endSessionAllowIfDone(tabId: number, event: { kind: "before" | "committed"; url: string; hostname: string }): Promise<boolean> {
  const k = `sa:${tabId}`;
  const sa = (await chrome.storage.session.get(k))[k] as SessionAllow | undefined;
  if (!sa) return false;
  if (!sessionAllowDone(sa, Date.now(), event)) return false;
  await endSessionAllow(tabId);
  return true;
}

/** Removes expired temporary allow rules, and any left behind without a record. */
async function sweepSessionAllows(): Promise<void> {
  const all = await chrome.storage.session.get(null);
  const live = new Set<number>();
  for (const [k, v] of Object.entries(all)) {
    if (!k.startsWith("sa:")) continue;
    const sa = v as SessionAllow;
    if (sessionAllowDone(sa, Date.now())) await endSessionAllow(Number(k.slice(3)));
    else live.add(sa.ruleId);
  }
  const rules = await chrome.declarativeNetRequest.getSessionRules();
  const orphans = rules.map((r) => r.id).filter((id) => id >= SESSION_ALLOW_BASE && !live.has(id));
  if (orphans.length) await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: orphans });
}

/** The one enrolment routine: used by the code form, managed enrolment and pairing. */
async function enroll(serverUrlRaw: string, code: string, deviceName: string): Promise<{ ok: boolean; deviceName?: string; error?: string; refused?: boolean }> {
  const serverUrl = validateServerUrl(serverUrlRaw);
  if (!serverUrl) return { ok: false, error: "Enter the server address, starting with https://" };
  if (!code.trim()) return { ok: false, error: "Enter the enrolment code from your administrator." };
  const name = deviceName.trim().slice(0, 120) || "Browser";
  try {
    const res = await api.enroll({ serverUrl, timeoutMs: 10_000 }, code.trim(), name, platformName(), VERSION);
    const now = Date.now();
    await statsQueue;
    await chrome.storage.local.set({ stats: freshStats(now) });
    await setState({ serverUrl, apiKey: res.api_key, deviceId: res.device_id, deviceName: res.device_name, config: res.config, lastError: "", rulesVersion: "", policyVersion: "", connectedAt: now });
    await setServerEnforce(res.config.browser_mode === "enforce");
    await clearVerdictCache();
    await syncBlockingRules(true);
    return { ok: true, deviceName: res.device_name };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : "Enrolment failed.", refused: err instanceof ApiError && err.code === "invalid_enrollment_code" };
  }
}

/** Manual check from the popup: same verdict shape for the active tab and for a typed link. */
async function manualCheck(url: string, invalidMessage: string): Promise<unknown> {
  if (!parseHttpUrl(url)) return { ok: false, error: invalidMessage };
  const state = await getState();
  if (!state.apiKey) return { ok: false, error: "Connect this browser to PhishGuard first." };
  const v = await checkUrl(url, "manual");
  await statsQueue; // so the popup reads counters that include this check
  return v ? { ok: true, verdict: v } : { ok: false, error: invalidMessage };
}

async function activeAlert(): Promise<Verdict | null> {
  if (await enforcesNavigation() || !(await getState()).apiKey) return null;
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (tab?.id === undefined) return null;
  const alert = await readNavigationAlert(tab.id);
  if (!alert?.verdict) return null;
  return alertMatchesTab(alert.verdict.url, alert.dnsFailed, tab) ? alert.verdict : null;
}

/** A quick, uncached look at the real connection so the popup can show the true state. */
async function refreshConnection(): Promise<void> {
  const state = await getState();
  if (!state.apiKey || !state.serverUrl) return;
  const cfg = await effectiveConfig(state);
  const opts = { ...apiOpts(state, cfg), timeoutMs: 3000 };
  try {
    let conf;
    try {
      conf = await api.config(opts);
    } catch (err) {
      if (!(err instanceof ApiError && err.code === "key_rotation_required")) throw err;
      await rotateKey();
      conf = await api.config({ ...opts, apiKey: (await getState()).apiKey });
    }
    const latest = await getState();
    await setState({ lastError: "", config: latest.config && conf.detection ? { ...latest.config, detection: conf.detection } : latest.config });
  } catch (err) {
    await setState({
      lastError: err instanceof ApiError && err.code === "device_revoked" ? REVOKED_MESSAGE
        : err instanceof ApiError ? `The server returned an error (${err.code}).`
        : err instanceof Error ? err.message : "The PhishGuard server could not be reached.",
    });
  }
}

// ----------------------------------------------------------------- pairing --

async function startPairing(serverUrlRaw: string): Promise<unknown> {
  const serverUrl = validateServerUrl(String(serverUrlRaw ?? ""));
  if (!serverUrl) return { ok: false, error: "Enter the server address, starting with https://" };
  // A policy-set browser may still be approved by an administrator, but only for its own server.
  const managedUrl = (await getManaged()).server_url;
  if (managedUrl && validateServerUrl(managedUrl) !== serverUrl) return { ok: false, error: "This browser is managed by your organisation." };
  const { os } = await chrome.runtime.getPlatformInfo();
  const state = newPairingState();
  try {
    const tab = await chrome.tabs.create({ url: pairingUrl(serverUrl, state, defaultDeviceName(os)) });
    if (tab.id === undefined) return { ok: false, error: "Could not open the approval page." };
    const pending: PendingPairing = { serverUrl, origin: new URL(serverUrl).origin, state, tabId: tab.id, expiresAt: Date.now() + PAIRING_TTL_MS };
    await chrome.storage.session.set({ pairing: pending });
  } catch {
    return { ok: false, error: "Could not open the approval page." };
  }
  return { ok: true };
}

let pairingBusy = false;

/** The local console this browser may pair with: the one policy names, or the default address without a policy. */
async function localPairingServer(): Promise<string | null> {
  const managedUrl = (await getManaged()).server_url;
  return localServer(managedUrl ? validateServerUrl(managedUrl) ?? "" : DEFAULT_LOCAL_SERVER);
}

async function canPairLocally(serverUrl: string): Promise<boolean> {
  const state = await getState();
  return !state.apiKey && state.lastError !== REVOKED_MESSAGE && (await localPairingServer()) === serverUrl;
}

async function startLocalPairing(tabId: number, serverUrl: string): Promise<unknown> {
  await managedAutoEnroll(); // an unused code from policy comes first
  if (pairingBusy || managedBusy) return { ok: false };
  pairingBusy = true;
  try {
    if (!(await canPairLocally(serverUrl))) return { ok: false };
    const { pairing } = await chrome.storage.session.get("pairing") as { pairing?: PendingPairing };
    if (pairing && Date.now() < pairing.expiresAt && (!pairing.automatic || pairing.tabId !== tabId)) return { ok: false };
    const { os } = await chrome.runtime.getPlatformInfo();
    const state = newPairingState();
    const pending: PendingPairing = {
      serverUrl, origin: serverUrl, tabId, state,
      expiresAt: Date.now() + 30_000, automatic: true,
    };
    await chrome.storage.session.set({ pairing: pending });
    return { ok: true, state, deviceName: defaultDeviceName(os) };
  } finally {
    pairingBusy = false;
  }
}

async function completePairing(sender: chrome.runtime.MessageSender, msg: { state: string; code: string; deviceName: string }): Promise<unknown> {
  const pending = ((await chrome.storage.session.get("pairing")).pairing as PendingPairing | undefined) ?? null;
  const refusal = pairingBusy ? "A pairing is already being completed." : handoffError(pending, sender, msg, Date.now());
  if (refusal || !pending) {
    // An expired request is dropped; a refused one from some other tab or frame must not cancel the real one.
    if (pending && Date.now() >= pending.expiresAt) await chrome.storage.session.remove("pairing");
    return { ok: false, error: refusal ?? "No pairing is in progress." };
  }
  pairingBusy = true;
  try {
    await chrome.storage.session.remove("pairing"); // one attempt only
    if (pending.automatic && (managedBusy || !(await canPairLocally(pending.serverUrl)))) {
      return { ok: false, error: "This browser already has a connection or is connecting." };
    }
    const { os } = await chrome.runtime.getPlatformInfo();
    return await enroll(pending.serverUrl, msg.code, cleanDeviceName(msg.deviceName, defaultDeviceName(os)));
  } finally {
    pairingBusy = false;
  }
}

function platformName(): string {
  const ua = (navigator as any).userAgentData;
  return String(ua?.platform ?? navigator.platform ?? "").slice(0, 60);
}

/** The policy's code was refused by the server: it is not tried again until the policy holds a new one. */
async function managedCodeRefused(code: string): Promise<boolean> {
  return (await chrome.storage.local.get("managedRefused")).managedRefused === (await sha256Hex(code.trim()));
}

let managedBusy = false;

/**
 * Connects with the server address and enrolment code from policy (written by
 * PhishGuard Setup or an organisation). A browser that is already enrolled with
 * that server, including a revoked one, is left alone: revocation is never undone here.
 */
async function managedAutoEnroll(): Promise<void> {
  const managed = await getManaged();
  if (!managed.server_url || !managed.enrollment_code || managedBusy) return;
  const state = await getState();
  if (state.apiKey && validateServerUrl(managed.server_url) === state.serverUrl) return;
  if (await managedCodeRefused(managed.enrollment_code)) return;
  if (managedBusy || pairingBusy) return;
  managedBusy = true;
  try {
    const { os } = await chrome.runtime.getPlatformInfo();
    const res = await enroll(managed.server_url, managed.enrollment_code, managed.device_name ?? defaultDeviceName(os));
    if (res.ok) await chrome.storage.local.remove("managedRefused");
    else if (res.refused) {
      await chrome.storage.local.set({ managedRefused: await sha256Hex(managed.enrollment_code.trim()) });
      await setState({ lastError: `Automatic connection was refused: ${res.error}` });
    } else await setState({ lastError: `Waiting for the PhishGuard server: ${res.error ?? "it could not be reached."}` });
  } finally {
    managedBusy = false;
  }
}

/** Once a minute: finish an automatic connection, or notice that an unreachable server is back. */
async function reconnect(): Promise<void> {
  const s = await getState();
  if (!s.apiKey) await managedAutoEnroll();
  else if (s.lastError && s.lastError !== REVOKED_MESSAGE) await refreshConnection();
}

// --------------------------------------------------------------- lifecycle --

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name === "sync") void syncBlockingRules();
  if (a.name === "sweep") {
    void sweepSessionAllows();
    void reconnect();
  }
});

async function startup(): Promise<void> {
  await chrome.storage.session.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" as chrome.storage.AccessLevel });
  await loadBlockingIndex();
  if (!(await enforcesNavigation())) await replaceDynamicRules([], {});
  await chrome.alarms.create("sync", { periodInMinutes: 10 });
  await chrome.alarms.create("sweep", { periodInMinutes: 1 });
  await sweepSessionAllows();
  await managedAutoEnroll();
  await refreshBadge();
  void syncBlockingRules();
}

chrome.runtime.onInstalled.addListener((details) => {
  void startup().then(async () => {
    const s = await getState();
    const managed = await getManaged();
    if (details.reason === "install" && !s.apiKey && !managed.server_url) await chrome.runtime.openOptionsPage();
  });
});
chrome.runtime.onStartup.addListener(() => void startup());
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "managed") void managedAutoEnroll();
});
void loadBlockingIndex();
