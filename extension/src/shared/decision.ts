import type { Action, OfflineBehaviour, Verdict } from "./types";

/** Normalise a /api/v1/check response into a Verdict. */
export function verdictFromServer(body: Record<string, any>, requestedUrl: string): Verdict {
  const action: Action = ["allow", "warn", "block"].includes(body.action) ? body.action : "warn";
  const det = (body.detection ?? {}) as Record<string, any>;
  return {
    url: requestedUrl,
    hostname: String(body.hostname ?? ""),
    riskLevel: (["low", "suspicious", "high", "unknown"].includes(body.risk_level) ? body.risk_level : "unknown"),
    action,
    allowContinue: Boolean(body.allow_continue),
    decisionSource: String(body.decision_source ?? "unknown"),
    summary: String(body.summary ?? ""),
    reasons: Array.isArray(body.reasons) ? body.reasons.map(String).slice(0, 8) : [],
    detectionMode: String(det.mode ?? "unknown"),
    detectionLabel: String(det.label ?? ""),
    score: typeof det.risk_score === "number" ? det.risk_score : null,
    scoreType: String(det.score_type ?? ""),
    verdictId: typeof body.verdict_id === "string" ? body.verdict_id : null,
    origin: "server",
    checkedAt: Date.now(),
  };
}

/**
 * When the server cannot be reached, the link was NOT checked. The configured
 * offline behaviour decides what happens, and the verdict says so explicitly.
 */
export function offlineVerdict(url: string, hostname: string, behaviour: OfflineBehaviour, reason: string): Verdict {
  const summaries: Record<OfflineBehaviour, string> = {
    allow: "PhishGuard could not reach its server, so this link was not checked. Your organisation allows browsing to continue.",
    warn: "PhishGuard could not reach its server, so this link was not checked.",
    block: "PhishGuard could not reach its server, and your organisation blocks unchecked links.",
  };
  return {
    url,
    hostname,
    riskLevel: "unknown",
    action: behaviour,
    allowContinue: behaviour !== "block",
    decisionSource: "offline",
    summary: summaries[behaviour],
    reasons: [reason],
    detectionMode: "none",
    detectionLabel: "Not checked",
    score: null,
    scoreType: "",
    verdictId: null,
    origin: "offline",
    offlineReason: reason,
    checkedAt: Date.now(),
  };
}

export function needsInterstitial(v: Verdict): boolean {
  return v.action !== "allow";
}
