export {};
const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;

async function load(): Promise<void> {
  const s = await chrome.runtime.sendMessage({ type: "status" });
  $("enrolled").hidden = !s?.enrolled;
  $("setup").hidden = Boolean(s?.enrolled) || Boolean(s?.managed);
  $("managed").hidden = !s?.managed;
  if (s?.enrolled) {
    $("e-server").textContent = s.serverUrl;
    $("e-device").textContent = s.deviceName;
    $("e-detection").textContent = s.detection?.status_text ?? "Unknown";
    $("e-status").textContent = s.lastError || "Connected";
    ($("unenroll") as HTMLButtonElement).hidden = Boolean(s.managed);
  }
}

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
  $("e-msg").textContent = "Rules refreshed.";
  await load();
});

$("unenroll").addEventListener("click", async () => {
  if (!confirm("Disconnect this browser from PhishGuard? Links will no longer be checked.")) return;
  const res = await chrome.runtime.sendMessage({ type: "unenroll" });
  $("e-msg").textContent = res?.ok ? "" : (res?.error ?? "Could not disconnect.");
  await load();
});

void load();
