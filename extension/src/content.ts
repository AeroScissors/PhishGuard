/**
 * Link-click interception. Runs in every frame. It never rewrites the page
 * (no DOM changes, no href rewriting): it only observes clicks on outbound
 * links and, when the page itself has not taken over the click, cancels the
 * default navigation and asks the service worker to check and navigate.
 */

import { parseHttpUrl } from "./shared/url";
import { needsClickCheck } from "./shared/navpolicy";
import type { Disposition, Trigger } from "./shared/types";

let active = false;
let enforceNavigation = false; // this browser's own choice
let serverEnforce = false; // required by the administrator
chrome.storage.local.get(["active", "enforceNavigation", "serverEnforce"]).then((r) => {
  active = Boolean(r.active);
  enforceNavigation = r.enforceNavigation === true;
  serverEnforce = r.serverEnforce === true;
}).catch(() => {});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes.active) active = Boolean(changes.active.newValue);
  if (changes.enforceNavigation) enforceNavigation = changes.enforceNavigation.newValue === true;
  if (changes.serverEnforce) serverEnforce = changes.serverEnforce.newValue === true;
});

interface Candidate { event: Event; url: string; disposition: Disposition; trigger: Trigger }
let candidate: Candidate | null = null;

function linkFrom(e: Event): HTMLAnchorElement | HTMLAreaElement | null {
  for (const node of e.composedPath()) {
    if (node instanceof HTMLAnchorElement || node instanceof HTMLAreaElement) return node.hasAttribute("href") ? node : null;
    if (node === document.body) break;
  }
  return null;
}

function outboundUrl(link: HTMLAnchorElement | HTMLAreaElement): string | null {
  if (link.hasAttribute("download")) return null;
  const u = parseHttpUrl(link.href);
  if (!u) return null;
  if (!needsClickCheck(u, parseHttpUrl(location.href))) return null;
  return u.href;
}

function disposition(e: MouseEvent, link: HTMLAnchorElement | HTMLAreaElement): Disposition | null {
  const inFrame = window.top !== window;
  const target = (link.getAttribute("target") || (document.querySelector("base[target]")?.getAttribute("target") ?? "")).toLowerCase();
  if (e.type === "auxclick") {
    if (e.button !== 1) return null;
    return e.shiftKey ? "new_tab_foreground" : "new_tab_background";
  }
  if (e.button !== 0 || e.altKey) return null; // alt+click downloads in Chrome
  if (e.ctrlKey || e.metaKey) return e.shiftKey ? "new_tab_foreground" : "new_tab_background";
  if (e.shiftKey) return "new_window";
  if (target === "_blank" || (target && !["_self", "_top", "_parent"].includes(target))) return "new_tab_foreground";
  if (inFrame && target !== "_top" && target !== "_parent") return null; // navigates only the frame
  return "current_tab";
}

function onCapture(e: Event): void {
  candidate = null;
  if (!active || !(enforceNavigation || serverEnforce) || !(e instanceof MouseEvent) || !e.isTrusted) return;
  const link = linkFrom(e);
  if (!link) return;
  const url = outboundUrl(link);
  if (!url) return;
  const d = disposition(e, link);
  if (!d) return;
  candidate = { event: e, url, disposition: d, trigger: e.type === "auxclick" ? "auxclick" : e.detail === 0 ? "keyboard" : "click" };
}

/** True while this content script can still talk to its service worker. */
function extensionAlive(): boolean {
  try {
    return Boolean(chrome.runtime?.id);
  } catch {
    return false;
  }
}

function navigateNatively(c: Candidate): void {
  // The browser's own navigation goes ahead; the service worker's navigation
  // listener still checks it (after the request starts, see BROWSER_LIMITATIONS).
  if (c.disposition === "current_tab") location.assign(c.url);
  else window.open(c.url, "_blank", "noopener");
}

function onBubble(e: Event): void {
  const c = candidate;
  candidate = null;
  if (!c || c.event !== e) return;
  // If the page handled the click itself (SPA router, window.open, custom
  // handler), leave it alone: the navigation fallback in the service worker
  // still checks the resulting top-level navigation.
  if (e.defaultPrevented) return;
  // After the extension is updated or reloaded, content scripts already in
  // open pages are cut off from it. Cancelling the click then would leave a
  // dead link, so let the browser navigate and the new service worker check it.
  if (!extensionAlive()) return;
  let sent: Promise<{ ok?: boolean } | undefined>;
  try {
    sent = chrome.runtime.sendMessage({ type: "navigate", url: c.url, disposition: c.disposition, trigger: c.trigger });
  } catch {
    return; // messaging failed before the click was cancelled: the native navigation proceeds
  }
  e.preventDefault();
  sent.then((r) => { if (!r?.ok) navigateNatively(c); }, () => navigateNatively(c));
}

function onPointerDown(e: PointerEvent): void {
  if (!active || !(enforceNavigation || serverEnforce) || !e.isTrusted || (e.button !== 0 && e.button !== 1)) return;
  const link = linkFrom(e);
  const url = link && outboundUrl(link);
  if (!url || !extensionAlive()) return;
  try {
    chrome.runtime.sendMessage({ type: "prefetch", url }).catch(() => {});
  } catch {
    /* extension context gone: nothing to prefetch */
  }
}

/**
 * One-button pairing: the PhishGuard console page (top frame, same origin as
 * its API) hands over a one-time code. The service worker decides whether to
 * accept it; the page never chooses the server. Nothing is posted to pages
 * unless they sent a valid request first, so pages cannot detect the extension.
 */
if (window.top === window) {
  window.addEventListener("message", (event: MessageEvent) => {
    const d = event.data;
    if (event.source !== window || event.origin !== location.origin || d?.source !== "phishguard-console") return;
    if (d.type === "local-pair-request") {
      if (location.protocol !== "https:" || location.hostname !== "localhost" || typeof d.state !== "string" || !extensionAlive()) return;
      chrome.runtime.sendMessage({ type: "startLocalPairing" }).then((r) => {
        if (r?.ok) window.postMessage({
          source: "phishguard-extension", type: "local-pair-ready", state: d.state,
          pairingState: r.state, deviceName: r.deviceName,
        }, location.origin);
      }).catch(() => {});
      return;
    }
    if (d.type !== "pair") return;
    if (typeof d.state !== "string" || typeof d.code !== "string" || typeof d.deviceName !== "string") return;
    const reply = (ok: boolean, error?: string) =>
      window.postMessage({ source: "phishguard-extension", type: "pair-result", state: d.state, ok, error }, location.origin);
    if (!extensionAlive()) return reply(false, "The PhishGuard extension was updated. Reload this page and try again.");
    try {
      chrome.runtime.sendMessage({ type: "pairingHandoff", state: d.state, code: d.code, deviceName: d.deviceName })
        .then((r) => reply(Boolean(r?.ok), r?.ok ? undefined : String(r?.error ?? "Pairing failed.")), () => reply(false, "The PhishGuard extension could not be reached."));
    } catch {
      reply(false, "The PhishGuard extension could not be reached.");
    }
  });
}

window.addEventListener("click", onCapture, true);
window.addEventListener("auxclick", onCapture, true);
window.addEventListener("click", onBubble, false);
window.addEventListener("auxclick", onBubble, false);
window.addEventListener("pointerdown", onPointerDown, { capture: true, passive: true });
