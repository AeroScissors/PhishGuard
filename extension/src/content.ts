/**
 * Link-click interception. Runs in every frame. It never rewrites the page
 * (no DOM changes, no href rewriting): it only observes clicks on outbound
 * links and, when the page itself has not taken over the click, cancels the
 * default navigation and asks the service worker to check and navigate.
 */

import { parseHttpUrl, isSameHost } from "./shared/url";
import type { Disposition, Trigger } from "./shared/types";

let active = false;
chrome.storage.local.get("active").then((r) => { active = Boolean(r.active); }).catch(() => {});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.active) active = Boolean(changes.active.newValue);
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
  const here = parseHttpUrl(location.href);
  if (here && isSameHost(u, here)) return null;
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
  if (!active || !(e instanceof MouseEvent) || !e.isTrusted) return;
  const link = linkFrom(e);
  if (!link) return;
  const url = outboundUrl(link);
  if (!url) return;
  const d = disposition(e, link);
  if (!d) return;
  candidate = { event: e, url, disposition: d, trigger: e.type === "auxclick" ? "auxclick" : e.detail === 0 ? "keyboard" : "click" };
}

function onBubble(e: Event): void {
  const c = candidate;
  candidate = null;
  if (!c || c.event !== e) return;
  // If the page handled the click itself (SPA router, window.open, custom
  // handler), leave it alone: the navigation fallback in the service worker
  // still checks the resulting top-level navigation.
  if (e.defaultPrevented) return;
  e.preventDefault();
  chrome.runtime.sendMessage({ type: "navigate", url: c.url, disposition: c.disposition, trigger: c.trigger }).catch(() => {
    // The extension was reloaded or is unavailable: do not strand the user.
    if (c.disposition === "current_tab") location.assign(c.url);
    else window.open(c.url, "_blank", "noopener");
  });
}

function onPointerDown(e: PointerEvent): void {
  if (!active || !e.isTrusted || (e.button !== 0 && e.button !== 1)) return;
  const link = linkFrom(e);
  const url = link && outboundUrl(link);
  if (url) chrome.runtime.sendMessage({ type: "prefetch", url }).catch(() => {});
}

window.addEventListener("click", onCapture, true);
window.addEventListener("auxclick", onCapture, true);
window.addEventListener("click", onBubble, false);
window.addEventListener("auxclick", onBubble, false);
window.addEventListener("pointerdown", onPointerDown, { capture: true, passive: true });
