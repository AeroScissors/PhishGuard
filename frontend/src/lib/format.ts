export type Risk = "low" | "suspicious" | "high" | "unknown";
export type Action = "allow" | "warn" | "block";

export const RISK_LABEL: Record<Risk, string> = { low: "Low risk", suspicious: "Suspicious", high: "High risk", unknown: "Unknown" };
export const ACTION_LABEL: Record<Action, string> = { allow: "Allowed", warn: "Warned", block: "Blocked" };

export const SOURCE_LABEL: Record<string, string> = {
  heuristic: "Rule-based heuristics",
  trained_model: "Trained model",
  test_mock: "Test mock detector",
  threat_intel: "Threat-intelligence feed",
  admin_blocklist: "Block list",
  admin_allowlist: "Allow list",
  unavailable: "Could not be analysed",
};

export const MODE_LABEL: Record<string, string> = {
  heuristic: "Heuristic mode",
  trained_model: "Trained-model mode",
  test_mock: "Test mode (mock detector)",
};

export const MATCH_LABEL: Record<string, string> = {
  exact_url: "Exact URL",
  exact_host: "Exact hostname, no subdomains",
  host_and_subdomains: "Hostname and its subdomains",
};

export const TRIGGER_LABEL: Record<string, string> = {
  click: "Link click", auxclick: "Middle-click", keyboard: "Keyboard", navigation: "Address bar or navigation", address_bar: "Address bar",
  redirect: "Redirect", popup: "Pop-up", manual: "Manual check", blocking_rule: "Blocked in the browser by a rule", unknown: "Unknown",
};

export function riskOf(v: string | null | undefined): Risk {
  return v === "low" || v === "suspicious" || v === "high" ? v : "unknown";
}

const dtf = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const df = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

export function when(iso: string | null | undefined): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "Unknown" : dtf.format(d);
}

export function day(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso.length === 10 ? `${iso}T00:00:00` : iso);
  return Number.isNaN(d.getTime()) ? iso : df.format(d);
}

export function ago(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "never";
  const s = Math.round((now - new Date(iso).getTime()) / 1000);
  if (Number.isNaN(s)) return "unknown";
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

export function count(n: number | null | undefined): string {
  return (n ?? 0).toLocaleString();
}

/** Shown beside a score, so a high number on a low-risk link does not look like a contradiction. */
export const SCORE_NOTE: Record<string, string> = {
  heuristic_score: "A rule-based risk score, not a probability.",
  model_probability: "Not a percentage chance: ordinary links can score in the 90s. PhishGuard warns only from the level in Settings (98 after a new install).",
};

/** A heuristic score is a 0 to 100 risk score, never a probability. */
export function score(v: number | null | undefined, type?: string): string {
  if (v === null || v === undefined) return "No score";
  // One decimal: trained-model thresholds such as 98.41 sit between whole numbers.
  if (type === "model_probability") return `${v.toFixed(1)} / 100, model output`;
  if (type === "mock_score") return `${v.toFixed(0)} / 100, test mock`;
  return `${v.toFixed(0)} / 100`;
}
