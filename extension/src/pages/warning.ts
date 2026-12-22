import type { Verdict } from "../shared/types";

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const SOURCE_LABELS: Record<string, string> = {
  admin_blocklist: "Your administrator's block list",
  admin_allowlist: "Your administrator's allow list",
  threat_intel: "Threat-intelligence feed",
  heuristic: "PhishGuard link analysis (rule-based)",
  trained_model: "PhishGuard link analysis (trained model)",
  test_mock: "TEST MODE: mock detector",
  offline: "Not checked: server unreachable",
  unavailable: "Link could not be analysed",
  blocking_rule: "Rule enforced in the browser",
};

const RISK_LABELS: Record<string, string> = { high: "High risk", suspicious: "Suspicious", unknown: "Unknown", low: "Low risk" };

function hostOf(u: string): string {
  try { return new URL(u).hostname; } catch { return u.slice(0, 120); }
}

function render(token: string, v: Verdict, target: string): void {
  const level = v.action === "block" ? (v.riskLevel === "unknown" ? "unknown" : "high") : v.riskLevel;
  const panel = $("panel");
  panel.dataset.level = level;
  $("title").textContent = v.origin === "offline"
    ? "PhishGuard could not check this link"
    : v.action === "block" ? "PhishGuard blocked this website" : "This website may be unsafe";
  $("summary").textContent = v.summary || "PhishGuard found warning signs in this link.";
  $("host").textContent = v.hostname || hostOf(target);
  const risk = $("risk");
  // An administrator's rule blocks a site whatever its risk, so the page does not claim one.
  const byRule = v.decisionSource === "admin_blocklist";
  risk.textContent = byRule ? "Blocked by a rule" : RISK_LABELS[v.riskLevel] ?? v.riskLevel;
  risk.className = `badge ${byRule ? "block" : v.riskLevel}`;
  $("source").textContent = SOURCE_LABELS[v.decisionSource] ?? v.decisionSource;
  const list = $("reasons");
  list.replaceChildren(...(v.reasons.length ? v.reasons : [v.summary]).map((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    return li;
  }));
  const modeText = v.origin === "offline" ? "This is not a safety verdict: the link was not analysed."
    : v.detectionMode === "heuristic" ? "Risk comes from rule-based heuristics. It is a risk score, not a probability, and can be wrong."
    : v.detectionMode === "trained_model" ? "Risk comes from a trained model activated by your administrator."
    : v.detectionMode === "test_mock" ? "TEST MODE: this verdict comes from a mock detector."
    : v.detectionLabel;
  $("mode").textContent = modeText;
  $("full").textContent = target;
  const cont = $<HTMLButtonElement>("continue");
  cont.hidden = !v.allowContinue;
  $("nocontinue").hidden = v.allowContinue;
  cont.textContent = v.origin === "offline" ? "Continue without a check" : "Continue to the website";
  panel.hidden = false;
  document.title = `PhishGuard: ${$("title").textContent}`;

  $("back").addEventListener("click", () => chrome.runtime.sendMessage({ type: "leave", token }));
  cont.addEventListener("click", async () => {
    cont.disabled = true;
    const res = await chrome.runtime.sendMessage({ type: "proceed", token });
    if (!res?.ok) { cont.disabled = false; $("report-msg").textContent = res?.error ?? "Could not continue."; }
  });
  const reportBtn = $<HTMLButtonElement>("report");
  reportBtn.addEventListener("click", async () => {
    reportBtn.disabled = true;
    const msg = $("report-msg");
    msg.className = "msg";
    msg.textContent = "Sending…";
    const res = await chrome.runtime.sendMessage({ type: "report", token, kind: "false_positive", comment: $<HTMLTextAreaElement>("comment").value });
    if (res?.ok) {
      msg.className = "msg ok";
      msg.textContent = res.duplicate ? "You already reported this link. Your administrator will review it." : "Thanks. Your administrator will review this report.";
    } else {
      msg.className = "msg error";
      msg.textContent = res?.error ?? "The report could not be sent.";
      reportBtn.disabled = false;
    }
  });
}

async function main(): Promise<void> {
  const params = new URLSearchParams(location.search);
  const token = params.get("t");
  const rule = params.get("rule");
  let res: any = null;
  if (token) res = await chrome.runtime.sendMessage({ type: "getPending", token });
  else if (rule && /^\d+$/.test(rule)) res = await chrome.runtime.sendMessage({ type: "getPending", rule: Number(rule) });
  if (!res?.ok || !res.pending) {
    $("expired").hidden = false;
    $("expired-back").addEventListener("click", () => history.length > 1 ? history.back() : window.close());
    return;
  }
  const t = token ?? res.token;
  if (rule && t) history.replaceState(null, "", `?t=${t}`);
  render(t, res.pending.verdict, res.pending.target);
}

void main();
