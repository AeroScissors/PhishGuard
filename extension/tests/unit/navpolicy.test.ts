import { describe, expect, it } from "vitest";
import { alertMatchesTab, cacheSecondsFor, NavigationSequence, needsClickCheck, OneUse, RecentAllows, sessionAllowDone, SHORT_CACHE_SECONDS, type SessionAllow } from "../../src/shared/navpolicy";
import type { Verdict } from "../../src/shared/types";

const u = (s: string) => new URL(s);

describe("alertMatchesTab", () => {
  const address = "http://missing.example/path";

  it("shows the DNS alert when Chrome still reports the failed address as pending", () => {
    expect(alertMatchesTab(address, true, { url: "http://previous.test/", pendingUrl: address })).toBe(true);
    expect(alertMatchesTab(address, false, { url: "http://previous.test/", pendingUrl: address })).toBe(false);
  });

  it("shows the DNS alert on the browser error page even without tab URL access", () => {
    expect(alertMatchesTab(address, true, { url: "chrome-error://chromewebdata/" })).toBe(true);
    expect(alertMatchesTab(address, true, { url: address, pendingUrl: "chrome-error://chromewebdata/" })).toBe(true);
    expect(alertMatchesTab(address, true, { status: "complete" })).toBe(true);
    expect(alertMatchesTab(address, false, { status: "complete" })).toBe(false);
  });

  it("keeps the failed address tied to its tab when the user navigates elsewhere", () => {
    expect(alertMatchesTab(address, true, { url: address, pendingUrl: "https://later.test/" })).toBe(false);
    expect(alertMatchesTab(address, true, { url: "https://later.test/" })).toBe(false);
  });
});

describe("needsClickCheck", () => {
  it("checks links to another host", () => {
    expect(needsClickCheck(u("http://other.test/x"), u("http://links.example.test/"))).toBe(true);
  });
  it("skips ordinary links that stay on the same host", () => {
    expect(needsClickCheck(u("http://links.example.test/page2"), u("http://links.example.test/"))).toBe(false);
  });
  it("checks same-host click wrappers such as a Google results link", () => {
    // Regression: these were skipped, so the destination was only checked after the request started.
    expect(needsClickCheck(u("https://www.google.com/url?q=https://evil.example.test/login"), u("https://www.google.com/search?q=x"))).toBe(true);
    expect(needsClickCheck(u("http://www.google.test/url?q=http://evil.example.test/"), u("http://www.google.test/search"))).toBe(true);
  });
  it("checks when the page address is unknown", () => {
    expect(needsClickCheck(u("http://a.test/"), null)).toBe(true);
  });
});

function verdict(action: Verdict["action"], origin: Verdict["origin"] = "server"): Verdict {
  return { url: "", hostname: "", riskLevel: "low", action, allowContinue: true, decisionSource: "", summary: "", reasons: [], detectionMode: "", detectionLabel: "", score: null, scoreType: "", verdictId: null, origin, checkedAt: 0 };
}

describe("cacheSecondsFor", () => {
  it("keeps allow verdicts for the configured time", () => {
    expect(cacheSecondsFor(verdict("allow"), 600)).toBe(600);
  });
  it("does not cache warn and block verdicts, so rapid attempts are recorded", () => {
    expect(cacheSecondsFor(verdict("warn"), 600)).toBe(SHORT_CACHE_SECONDS);
    expect(cacheSecondsFor(verdict("block"), 600)).toBe(SHORT_CACHE_SECONDS);
    expect(cacheSecondsFor(verdict("block"), 2)).toBe(0);
  });
  it("never caches offline results or when caching is off", () => {
    expect(cacheSecondsFor(verdict("warn", "offline"), 600)).toBe(0);
    expect(cacheSecondsFor(verdict("allow"), 0)).toBe(0);
  });
});

describe("NavigationSequence", () => {
  it("marks an older check stale once the tab navigates again", () => {
    const s = new NavigationSequence();
    const first = s.begin(7);
    expect(s.isCurrent(7, first)).toBe(true);
    const second = s.begin(7);
    expect(s.isCurrent(7, first)).toBe(false);
    expect(s.isCurrent(7, second)).toBe(true);
    expect(s.isCurrent(8, s.begin(8))).toBe(true); // tabs are independent
    expect(s.isCurrent(7, second)).toBe(true);
  });
});

describe("sessionAllowDone", () => {
  const sa: SessionAllow = { ruleId: 900_001, host: "www.blocked-by-admin.test", url: "http://www.blocked-by-admin.test/page", expiresAt: 10_000 };
  it("keeps the rule for the approved navigation only", () => {
    expect(sessionAllowDone(sa, 1_000, { kind: "before", url: sa.url, hostname: sa.host })).toBe(false);
  });
  it("ends the rule when the tab goes anywhere else, even on the same blocked host", () => {
    // Regression: the rule used to stay for the whole browser session.
    expect(sessionAllowDone(sa, 1_000, { kind: "before", url: "http://www.blocked-by-admin.test/other", hostname: sa.host })).toBe(true);
  });
  it("ends the rule once the approved page commits, and after it expires", () => {
    expect(sessionAllowDone(sa, 1_000, { kind: "committed", url: sa.url, hostname: sa.host })).toBe(true);
    expect(sessionAllowDone(sa, 10_000)).toBe(true);
    expect(sessionAllowDone(sa, 9_999)).toBe(false);
  });
});

describe("RecentAllows", () => {
  it("lets a just-allowed navigation through once, for a few seconds", () => {
    const r = new RecentAllows(5_000);
    r.add("http://a.test/", 0);
    expect(r.consume("http://a.test/", 1_000)).toBe(true);
    expect(r.consume("http://a.test/", 1_000)).toBe(false);
    r.add("http://b.test/", 0);
    expect(r.consume("http://b.test/", 6_000)).toBe(false);
  });
});

describe("OneUse", () => {
  it("hands a prefetched check to the one attempt that follows, then forgets it", () => {
    // Regression: the pointerdown prefetch and the click were both recorded in history.
    const p = new OneUse<string>(10_000);
    p.set("http://a.test/", "verdict-a", 0);
    expect(p.take("http://a.test/", 500)).toBe("verdict-a");
    expect(p.take("http://a.test/", 600)).toBeUndefined(); // a second attempt is checked and recorded again
    p.set("http://b.test/", "verdict-b", 0);
    expect(p.take("http://b.test/", 11_000)).toBeUndefined();
  });
});
