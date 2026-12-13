export {};
const $ = (id: string) => document.getElementById(id)!;
const OFFLINE: Record<string, string> = { allow: "Allow, unchecked", warn: "Warn", block: "Block" };

async function load(): Promise<void> {
  const s = await chrome.runtime.sendMessage({ type: "status" });
  const dot = $("dot");
  if (!s?.enrolled) {
    dot.textContent = "Not set up"; dot.className = "badge warn";
    $("headline").textContent = "Protection is not active until this browser is connected to a PhishGuard server.";
  } else if (s.lastError) {
    dot.textContent = "Problem"; dot.className = "badge block";
    $("headline").textContent = s.lastError;
  } else {
    dot.textContent = "Active"; dot.className = "badge allow";
    $("headline").textContent = "Links you open are checked before you visit them.";
  }
  $("server").textContent = s?.serverUrl || "–";
  $("device").textContent = s?.deviceName || "–";
  $("detection").textContent = s?.detection?.status_text ?? "–";
  $("offline").textContent = OFFLINE[s?.offlineBehaviour] ?? "–";
  $("rules").textContent = String(s?.blockingRules ?? 0);
  ($("check") as HTMLButtonElement).disabled = !s?.enrolled;
}

$("settings").addEventListener("click", () => chrome.runtime.openOptionsPage());
$("check").addEventListener("click", async () => {
  const out = $("result");
  out.textContent = "Checking…";
  const res = await chrome.runtime.sendMessage({ type: "checkActiveTab" });
  if (!res?.ok) { out.textContent = res?.error ?? "Could not check this page."; return; }
  const v = res.verdict;
  const risk = { low: "Low risk", suspicious: "Suspicious", high: "High risk", unknown: "Unknown" }[v.riskLevel as string] ?? v.riskLevel;
  out.replaceChildren();
  const b = document.createElement("span");
  b.className = `badge ${v.riskLevel}`;
  b.textContent = risk;
  const p = document.createElement("p");
  p.textContent = v.summary + (v.riskLevel === "low" ? " A low-risk result is not a guarantee that a site is safe." : "");
  out.append(b, p);
});
void load();
