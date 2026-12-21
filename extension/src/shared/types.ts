export type Action = "allow" | "warn" | "block";
export type RiskLevel = "low" | "suspicious" | "high" | "unknown";
export type OfflineBehaviour = "allow" | "warn" | "block";
export type Disposition = "current_tab" | "new_tab_foreground" | "new_tab_background" | "new_window";
export type Trigger = "click" | "auxclick" | "keyboard" | "navigation" | "address_bar" | "redirect" | "popup" | "manual" | "blocking_rule" | "unknown";

/** What the extension knows about one URL. */
export interface Verdict {
  url: string;
  hostname: string;
  riskLevel: RiskLevel;
  action: Action;
  allowContinue: boolean;
  decisionSource: string;
  summary: string;
  reasons: string[];
  detectionMode: string;
  detectionLabel: string;
  score: number | null;
  scoreType: string;
  verdictId: string | null;
  /** Where this verdict came from in the extension. "offline" means the server was NOT consulted. */
  origin: "server" | "cache" | "offline" | "blocking_rule";
  offlineReason?: string;
  checkedAt: number;
}

export interface ServerConfig {
  offline_behaviour: OfflineBehaviour;
  /** Set by the administrator: "enforce" requires the warning page in every browser. */
  browser_mode?: "alert_only" | "enforce";
  timeout_ms: number;
  cache_ttl_seconds: number;
  blocking_rules_version: string;
  /** Changes whenever any administrator policy that affects verdicts changes. */
  policy_version?: string;
  detection?: { detection_mode: string; status_text: string };
}

export interface ExtensionState {
  serverUrl: string;
  apiKey: string;
  deviceId: string;
  deviceName: string;
  config: ServerConfig | null;
  lastSyncAt: number;
  lastError: string;
  rulesVersion: string;
  /** The server policy version the cached verdicts were made under. */
  policyVersion: string;
  /** When this browser was connected (ms since epoch); 0 for connections made before this was recorded. */
  connectedAt: number;
}

export const DEFAULT_CONFIG: ServerConfig = {
  offline_behaviour: "warn",
  timeout_ms: 2500,
  cache_ttl_seconds: 600,
  blocking_rules_version: "",
};
