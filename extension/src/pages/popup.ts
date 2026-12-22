import { DEFAULT_LOCAL_SERVER, localServer } from "../shared/pairing";
import type { Verdict } from "../shared/types";

const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const send = (m: Record<string, unknown>) => chrome.runtime.sendMessage(m);

const RISK: Record<string, string> = { low: "Low risk", suspicious: "Suspicious", high: "High risk", unknown: "Unknown" };
const ACTION: Record<string, string> = { allow: "Allow", warn: "Warn", block: "Block" };
const OFFLINE: Record<string, string> = {
  allow: "Links will open without being checked.",
  warn: "You will see a warning for links that cannot be checked.",
  block: "Links that cannot be checked will be blocked.",
};

type Tone = "ok" | "warn" | "bad";
const SYMBOL: Record<Tone, string> = { ok: "✓", warn: "!", bad: "×" };
let primary: (() => void) | null = null;

function setStatus(tone: Tone | "", title: string, detail: string, action?: { label: string; run: () => void }, otherServer = false): void {
  $("st-title").className = `st-title ${tone}`;
  $("st-sym").textContent = tone ? SYMBOL[tone] : "";
  $("st-text").textContent = title;
  $("st-detail").textContent = detail;
  const btn = $<HTMLButtonElement>("st-action");
  btn.hidden = !action;
  btn.textContent = action?.label ?? "";
  primary = action?.run ?? null;
  $("other-server").hidden = !otherServer;
}

async function pair(serverUrl: string): Promise<void> {
  const btn = $<HTMLButtonElement>("st-action");
  btn.disabled = true;
  const res = await send({ type: "startPairing", serverUrl });
  btn.disabled = false;
  $("st-msg").className = res?.ok ? "msg" : "msg error";
  $("st-msg").textContent = res?.ok ? "Approve this browser in the tab that just opened." : (res?.error ?? "Could not start pairing.");
}

/** Server line and counters; numbers are only ever shown for a connected browser. */
function showConnected(state: "Connected" | "Unreachable" | "Disconnected" | null, s?: any): void {
  $("conn").hidden = !state;
  $("stats").hidden = !(state && state !== "Disconnected" && s?.stats);
  if (!state) return;
  $("host").textContent = new URL(s.serverUrl).host;
  $("conn-state").textContent = state;
  if (s.stats && state !== "Disconnected") {
    $("n-checked").textContent = s.stats.checked.toLocaleString();
    $("n-flagged").textContent = s.stats.flagged.toLocaleString();
    const since = s.connectedSince ?? s.stats.since;
    $("since").textContent = `On this browser since ${new Date(since).toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" })}`;
  }
}

async function load(): Promise<void> {
  $("st-msg").textContent = "";
  setStatus("", "Checking protection…", "");
  showConnected(null);
  let s = await send({ type: "status" });
  if (!s?.enrolled && s?.managed) s = await send({ type: "status", refresh: true }); // try the automatic connection now
  const connected = Boolean(s?.enrolled);
  $<HTMLInputElement>("url").disabled = $<HTMLButtonElement>("check").disabled = !connected;
  $("check-note").textContent = connected ? "" : "Connect this browser to PhishGuard to check links.";
  $<HTMLButtonElement>("dashboard").hidden = !s?.serverUrl;

  if (!connected) {
    if (s?.managed) {
      const host = s.managedServerUrl ? new URL(s.managedServerUrl).host : "the PhishGuard server";
      if (s.autoConnectRefused) {
        const local = localServer(s.managedServerUrl ?? "");
        if (local) setStatus("warn", "Not connected", "Open the PhishGuard console to connect this browser. If it does not open there, use PhishGuard in the Start menu.",
          { label: "Open console", run: () => void chrome.tabs.create({ url: local }) });
        else setStatus("bad", "Not connected", `${s.lastError} Run PhishGuard Setup again, or connect with an administrator's approval.`,
          s.managedServerUrl ? { label: "Connect", run: () => void pair(s.managedServerUrl) } : undefined);
      } else {
        setStatus("warn", "Connecting…", s.lastError ? `${s.lastError} PhishGuard tries again every minute.` : `This browser connects to ${host} automatically.`,
          { label: "Try again", run: () => void load() });
      }
      return;
    }
    const probe = await send({ type: "probeServer" });
    if (probe?.reachable) {
      showLocalSignIn();
    } else {
      setStatus("warn", "Not connected", "No PhishGuard server was found on this computer. It must be running, and Windows must trust its certificate.", { label: "Try again", run: () => void load() }, true);
    }
    return;
  }

  s = await send({ type: "status", refresh: true });
  if (s.revoked) {
    setStatus("bad", "Disconnected", "This browser was disconnected by your administrator. Only an administrator can approve it again.",
      { label: "Reconnect", run: () => void pair(s.serverUrl) });
    showConnected("Disconnected", s);
  } else if (s.lastError) {
    const detail = s.enforceNavigation ? OFFLINE[s.offlineBehaviour] ?? "" : "Pages will still open.";
    setStatus("bad", "Protection is not working", `Links cannot be checked right now. ${detail}`.trim(), { label: "Try again", run: () => void load() });
    showConnected("Unreachable", s);
  } else {
    setStatus("ok", s.enforceNavigation ? "Protection active" : "Alert-only mode",
      s.enforceNavigation ? "Links are checked before they open." : "Pages open normally. Flagged links show a toolbar alert.");
    showConnected("Connected", s);
  }
}

function showLocalSignIn(): void {
  setStatus("warn", "Not connected", "Sign in to PhishGuard to turn on protection.",
    { label: "Open console", run: () => void chrome.tabs.create({ url: DEFAULT_LOCAL_SERVER }) }, true);
}

function renderResult(v: Verdict, out = $("result"), alert = false): void {
  out.replaceChildren();
  const top = document.createElement("div");
  top.className = "top";
  const badge = document.createElement("span");
  badge.className = `badge ${v.riskLevel}`;
  badge.textContent = RISK[v.riskLevel] ?? v.riskLevel;
  const action = document.createElement("strong");
  if (!alert) action.textContent = ACTION[v.action] ?? v.action;
  top.append(badge);
  if (!alert) top.append(action);
  const summary = document.createElement("p");
  summary.textContent = alert && v.origin === "offline" ? "PhishGuard could not check this page."
    : alert && v.decisionSource === "admin_blocklist" ? "This address matches an administrator block rule. The page opened in alert-only mode."
    : v.summary;
  out.append(top, summary);
  const reasons: string[] = (v.reasons ?? []).slice(0, 3);
  if (reasons.length) {
    const ul = document.createElement("ul");
    for (const r of reasons) { const li = document.createElement("li"); li.textContent = r; ul.append(li); }
    out.append(ul);
  }
  if (v.riskLevel === "low") {
    const note = document.createElement("p");
    note.className = "hint";
    note.textContent = "A low-risk result is not a guarantee that a site is safe.";
    out.append(note);
  }
}

let displayedAlertId: string | null = null;
let alertRequest = 0;

async function loadAlert(): Promise<void> {
  const request = ++alertRequest;
  const verdict: Verdict | null = await send({ type: "activeAlert" });
  if (request !== alertRequest) return;
  displayedAlertId = verdict?.verdictId ?? null;
  $("alert").hidden = !verdict;
  if (!verdict) return;
  $("alert-host").textContent = verdict.hostname;
  renderResult(verdict, $("alert-verdict"), true);
  $("report-alert").hidden = !verdict.verdictId;
}

$("report-alert").addEventListener("click", async () => {
  const btn = $<HTMLButtonElement>("report-alert");
  btn.disabled = true;
  try {
    const result = await send({ type: "reportAlert", verdictId: displayedAlertId });
    $("alert-msg").textContent = result?.ok ? "Report sent." : (result?.error ?? "Could not send the report.");
    if (result?.ok) btn.hidden = true;
  } catch {
    $("alert-msg").textContent = "Could not send the report.";
  } finally {
    btn.disabled = false;
  }
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "session" && Object.keys(changes).some((k) => k.startsWith("alert:"))) void loadAlert();
});
chrome.tabs.onUpdated.addListener((_tabId, change, tab) => {
  if (tab.active && change.status === "complete") void loadAlert();
});
void loadAlert();

$("st-action").addEventListener("click", () => primary?.());
$("other-server").addEventListener("click", () => void chrome.tabs.create({ url: chrome.runtime.getURL("options.html#advanced") }));
$("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());

$("check-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const url = $<HTMLInputElement>("url").value.trim();
  const out = $("result");
  if (!url) { out.textContent = "Paste a link to check."; return; }
  out.textContent = "Checking…";
  const res = await send({ type: "checkUrl", url });
  if (!res?.ok) { out.textContent = res?.error ?? "Could not check this link."; return; }
  renderResult(res.verdict);
  const s = await send({ type: "status" }); // the counters now include this check
  if (s?.stats) {
    $("n-checked").textContent = s.stats.checked.toLocaleString();
    $("n-flagged").textContent = s.stats.flagged.toLocaleString();
  }
});

$("use-page").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url && /^https?:\/\//i.test(tab.url)) $<HTMLInputElement>("url").value = tab.url;
  else $("result").textContent = "This page is not a web page that can be checked.";
});

$("dashboard").addEventListener("click", async () => {
  const s = await send({ type: "status" });
  if (s?.serverUrl) void chrome.tabs.create({ url: s.serverUrl });
});

void load();
