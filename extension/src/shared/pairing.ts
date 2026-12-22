/** Pure helpers for one-button pairing (no chrome.* calls, so they can be unit-tested). */

export const DEFAULT_LOCAL_SERVER = "https://localhost";
export const PAIRING_TTL_MS = 10 * 60 * 1000;
export const MAX_CODE_LENGTH = 64;

/** A pairing the extension started and is waiting to complete. Kept in chrome.storage.session. */
export interface PendingPairing {
  serverUrl: string;
  origin: string;
  state: string;
  tabId: number;
  expiresAt: number;
  automatic?: boolean;
}

export interface HandoffSender {
  tab?: { id?: number };
  frameId?: number;
  url?: string;
}

/** The server if it is an HTTPS console on this computer, on any port (PhishGuard Setup gives each install its own), else null. */
export function localServer(serverUrl: string): string | null {
  try {
    const u = new URL(serverUrl);
    return u.protocol === "https:" && u.hostname === "localhost" && u.origin === serverUrl ? u.origin : null;
  } catch { return null; }
}

/** Automatic pairing is available to the top-level page of this browser's own local console. */
export function isLocalConsole(sender: HandoffSender, server: string | null): boolean {
  if (!server || sender.tab?.id === undefined || sender.frameId !== 0) return false;
  try { return new URL(sender.url ?? "").origin === server; }
  catch { return false; }
}

/** 32 lowercase hex characters from 16 random bytes. */
export function newPairingState(random: (b: Uint8Array) => void = (b) => { crypto.getRandomValues(b); }): string {
  const bytes = new Uint8Array(16);
  random(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const OS_NAMES: Record<string, string> = { win: "Windows", mac: "macOS", linux: "Linux", cros: "ChromeOS" };

export function defaultDeviceName(os: string): string {
  return `Chrome on ${OS_NAMES[os] ?? os}`;
}

export function pairingUrl(serverUrl: string, state: string, deviceName: string): string {
  return `${serverUrl}/connect#state=${state}&name=${encodeURIComponent(deviceName)}`;
}

/** The name the console suggested if it is 1-120 characters after trimming, else the default. */
export function cleanDeviceName(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const t = raw.trim();
  return t.length >= 1 && t.length <= 120 ? t : fallback;
}

/**
 * Why a handoff from a content script must be refused, or null if it is
 * acceptable. The page only supplies a one-time code: it must come from the
 * exact tab the extension opened, in its top frame, from the server origin the
 * user chose, carrying the state the extension generated.
 */
export function handoffError(
  pending: PendingPairing | null | undefined,
  sender: HandoffSender,
  msg: { state?: unknown; code?: unknown },
  now: number,
): string | null {
  if (!pending) return "No pairing is in progress.";
  if (now >= pending.expiresAt) return "The pairing request expired. Start again from the PhishGuard popup.";
  if (sender.tab?.id === undefined || sender.tab.id !== pending.tabId) return "The approval did not come from the tab PhishGuard opened.";
  if (sender.frameId !== 0) return "The approval did not come from the top-level page.";
  let origin = "";
  try {
    origin = new URL(sender.url ?? "").origin;
  } catch {
    return "The approval page address is not valid.";
  }
  if (origin !== pending.origin) return "The approval did not come from the server you chose.";
  if (typeof msg.state !== "string" || msg.state !== pending.state) return "The approval does not match this pairing request.";
  if (typeof msg.code !== "string" || msg.code.length === 0 || msg.code.length > MAX_CODE_LENGTH) return "The approval code is not valid.";
  return null;
}
