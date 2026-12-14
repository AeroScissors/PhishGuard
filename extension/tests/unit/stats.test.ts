import { describe, expect, it } from "vitest";
import { COUNT_DEDUP_MS, RecentCounts, addVerdict, freshStats, isFlagged } from "../../src/shared/stats";

const v = (origin: string, action: string, riskLevel: string) => ({ origin, action, riskLevel }) as any;

describe("isFlagged", () => {
  it("flags warn, block, suspicious and high", () => {
    expect(isFlagged(v("server", "warn", "low"))).toBe(true);
    expect(isFlagged(v("server", "block", "high"))).toBe(true);
    expect(isFlagged(v("server", "allow", "suspicious"))).toBe(true);
    expect(isFlagged(v("server", "allow", "high"))).toBe(true);
  });
  it("does not flag a low-risk or unknown allow", () => {
    expect(isFlagged(v("server", "allow", "low"))).toBe(false);
    expect(isFlagged(v("server", "allow", "unknown"))).toBe(false);
  });
});

describe("addVerdict", () => {
  it("counts server and cached verdicts", () => {
    let s = freshStats(1);
    s = addVerdict(s, v("server", "allow", "low"));
    s = addVerdict(s, v("cache", "warn", "suspicious"));
    expect(s).toEqual({ checked: 2, flagged: 1, since: 1 });
  });
  it("ignores offline fallbacks and rule-only verdicts", () => {
    const s = freshStats(1);
    expect(addVerdict(s, v("offline", "warn", "unknown"))).toBe(s);
    expect(addVerdict(s, v("blocking_rule", "block", "high"))).toBe(s);
  });
});

describe("RecentCounts", () => {
  it("counts a link once within the window, again after it", () => {
    const r = new RecentCounts();
    expect(r.shouldCount("a", 0)).toBe(true);
    expect(r.shouldCount("a", COUNT_DEDUP_MS - 1)).toBe(false);
    expect(r.shouldCount("b", 10)).toBe(true);
    expect(r.shouldCount("a", COUNT_DEDUP_MS)).toBe(true);
  });
});
