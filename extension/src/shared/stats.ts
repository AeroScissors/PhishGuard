import type { Verdict } from "./types";

/** Local, per-browser counters. Nothing here is sent to the server. */
export interface Stats { checked: number; flagged: number; since: number }

/** Counting the same normalised link again within this window is ignored (a click check and a navigation check for one link). */
export const COUNT_DEDUP_MS = 5000;

export function freshStats(now: number): Stats {
  return { checked: 0, flagged: 0, since: now };
}

/** Only verdicts the extension actually obtained count; "offline" means the server was not consulted. */
export function isObtained(v: Pick<Verdict, "origin">): boolean {
  return v.origin === "server" || v.origin === "cache";
}

export function isFlagged(v: Pick<Verdict, "action" | "riskLevel">): boolean {
  return v.action === "warn" || v.action === "block" || v.riskLevel === "suspicious" || v.riskLevel === "high";
}

export function addVerdict(s: Stats, v: Pick<Verdict, "origin" | "action" | "riskLevel">): Stats {
  if (!isObtained(v)) return s;
  return { ...s, checked: s.checked + 1, flagged: s.flagged + (isFlagged(v) ? 1 : 0) };
}

export class RecentCounts {
  private seen = new Map<string, number>();
  /** True the first time `key` is seen in the window; records it. */
  shouldCount(key: string, now: number): boolean {
    const last = this.seen.get(key);
    if (last !== undefined && now - last < COUNT_DEDUP_MS) return false;
    this.seen.set(key, now);
    if (this.seen.size > 200) for (const [k, t] of this.seen) if (now - t >= COUNT_DEDUP_MS) this.seen.delete(k);
    return true;
  }
}
