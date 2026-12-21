const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
const OFFLINE: Record<string, string> = { allow: "Links open without being checked", warn: "Show a warning", block: "Block the link" };
const when = (t: number | null | undefined) => (t ? new Date(t).toLocaleString() : "–");
let firstLoad = true;
let lockedByServer = false;

async function load(): Promise<void> {
  const s = await chrome.runtime.sendMessage({ type: "status" });
  $<HTMLSelectElement>("mode").value = s?.enforceNavigation ? "enforce" : "alert";
  lockedByServer = s?.enforcedByServer === true;
  $<HTMLSelectElement>("mode").disabled = lockedByServer;
  $("mode-locked").hidden = !lockedByServer;
  const enrolled = Boolean(s?.enrolled);
  $("enrolled").hidden = !enrolled;
  $("not-connected").hidden = enrolled || Boolean(s?.managed);
  $("managed").hidden = !s?.managed;
  $("advanced").hidden = Boolean(s?.managed);
  if (firstLoad) {
    // Open for a browser that is not connected yet, or when linked with #advanced from the popup.
    $<HTMLDetailsElement>("advanced").open = (!enrolled && !s?.managed) || location.hash === "#advanced";
    firstLoad = false;
  }
  const server = $<HTMLInputElement>("server");
  if (!server.value && s?.serverUrl) server.value = s.serverUrl;
  if (enrolled) {
    $("e-server").textContent = s.serverUrl;
    $("e-device").textContent = s.deviceName;
    $("e-status").textContent = s.lastError || "Connected";
    $("e-since").textContent = when(s.connectedSince);
    $<HTMLButtonElement>("unenroll").hidden = Boolean(s.managed);
  }
  $("e-version").textContent = s?.version ?? "–";
  $("e-detection").textContent = s?.detection?.status_text ?? (enrolled ? "Unknown" : "–");
  $("e-offline").textContent = !enrolled ? "–" : s?.enforceNavigation ? (OFFLINE[s?.offlineBehaviour] ?? "–") : "Links open. The extension shows a connection alert.";
  $("e-rules").textContent = String(s?.blockingRules ?? 0);
  $("e-synced").textContent = when(s?.lastSyncAt);
  $("e-error").textContent = s?.lastError || "None";
}

const mode = $<HTMLSelectElement>("mode");
mode.addEventListener("change", async () => {
  mode.disabled = true;
  try {
    const res = await chrome.runtime.sendMessage({ type: "setEnforceNavigation", enforce: mode.value === "enforce" });
    $("mode-msg").textContent = res?.ok ? "Browsing mode saved." : (res?.error ?? "Could not save browsing mode.");
    await load();
  } catch {
    $("mode-msg").textContent = "Could not save browsing mode.";
  } finally {
    mode.disabled = lockedByServer;
  }
});

$("pair").addEventListener("click", async () => {
  const msg = $("pair-msg");
  msg.className = "msg";
  msg.textContent = "Opening the approval page…";
  const res = await chrome.runtime.sendMessage({ type: "startPairing", serverUrl: $<HTMLInputElement>("server").value });
  msg.className = res?.ok ? "msg" : "msg error";
  msg.textContent = res?.ok ? "Approve this browser in the tab that just opened." : (res?.error ?? "Could not start pairing.");
});

$("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $<HTMLButtonElement>("submit");
  const msg = $("msg");
  btn.disabled = true;
  msg.className = "msg";
  msg.textContent = "Connecting…";
  const res = await chrome.runtime.sendMessage({
    type: "enroll", serverUrl: $<HTMLInputElement>("server").value, code: $<HTMLInputElement>("code").value, deviceName: $<HTMLInputElement>("name").value,
  });
  btn.disabled = false;
  if (res?.ok) {
    msg.className = "msg ok";
    msg.textContent = `Connected as ${res.deviceName}.`;
    $<HTMLInputElement>("code").value = "";
    await load();
  } else {
    msg.className = "msg error";
    msg.textContent = res?.error ?? "Could not connect.";
  }
});

$("sync").addEventListener("click", async () => {
  $("e-msg").textContent = "Refreshing…";
  await chrome.runtime.sendMessage({ type: "sync" });
  $("e-msg").textContent = "Connection refreshed.";
  await load();
});

$("unenroll").addEventListener("click", async () => {
  if (!confirm("Disconnect this browser from PhishGuard? Links will no longer be checked.")) return;
  const res = await chrome.runtime.sendMessage({ type: "unenroll" });
  $("e-msg").textContent = res?.ok ? "" : (res?.error ?? "Could not disconnect.");
  await load();
});

// Pairing completes in another tab: pick up the new connection here.
chrome.storage.onChanged.addListener((changes, area) => { if (area === "local" && changes.state) void load(); });

void load();
export {};
