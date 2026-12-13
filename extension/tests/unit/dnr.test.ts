import { describe, expect, it } from "vitest";
import { buildRules, matchesEntry, MAX_RULES, RULE_ID_BASE } from "../../src/shared/dnr";

describe("buildRules", () => {
  it("builds redirect rules for hosts and URLs", () => {
    const built = buildRules([
      { kind: "host", value: "evil.example.com", include_subdomains: true, source: "admin_blocklist" },
      { kind: "host", value: "exact.example.com", include_subdomains: false, source: "admin_blocklist" },
      { kind: "url", value: "https://bad.test/login/verify", source: "threat_intel" },
    ]);
    expect(built.rules).toHaveLength(3);
    const [sub, exact, url] = built.rules;
    expect(sub!.condition.requestDomains).toEqual(["evil.example.com"]);
    expect(exact!.condition.regexFilter).toContain("exact\\.example\\.com");
    expect(url!.condition.urlFilter).toBe("|https://bad.test/login/verify|");
    expect(sub!.action.redirect?.extensionPath).toBe(`/warning.html?rule=${RULE_ID_BASE}`);
    expect(built.index[RULE_ID_BASE + 2]?.source).toBe("threat_intel");
  });

  it("skips values that cannot be expressed safely", () => {
    const built = buildRules([
      { kind: "url", value: "https://a.test/*wild", source: "threat_intel" },
      { kind: "host", value: "not a host", source: "admin_blocklist" },
      { kind: "url", value: "ftp://a.test/", source: "threat_intel" },
    ]);
    expect(built.rules).toHaveLength(0);
    expect(built.skipped).toBe(3);
  });

  it("caps the number of rules", () => {
    const many = Array.from({ length: MAX_RULES + 10 }, (_, i) => ({ kind: "url" as const, value: `https://x${i}.test/`, source: "threat_intel" }));
    const built = buildRules(many);
    expect(built.rules).toHaveLength(MAX_RULES);
    expect(built.skipped).toBe(10);
  });

  it("exact-host regex does not match look-alike hosts", () => {
    const rule = buildRules([{ kind: "host", value: "a.example.com", source: "admin_blocklist" }]).rules[0]!;
    const re = new RegExp(rule.condition.regexFilter!, "i");
    expect(re.test("https://a.example.com/x")).toBe(true);
    expect(re.test("https://a.example.com:8443/")).toBe(true);
    expect(re.test("https://a.example.com.evil.test/")).toBe(false);
    expect(re.test("https://b.a.example.com/")).toBe(false);
  });
});

describe("matchesEntry", () => {
  it("mirrors the browser rule semantics", () => {
    expect(matchesEntry(new URL("https://x.evil.example.com/"), { kind: "host", value: "evil.example.com", include_subdomains: true, source: "" })).toBe(true);
    expect(matchesEntry(new URL("https://x.evil.example.com/"), { kind: "host", value: "evil.example.com", source: "" })).toBe(false);
    expect(matchesEntry(new URL("https://bad.test/p#x"), { kind: "url", value: "https://bad.test/p", source: "" })).toBe(true);
  });
});
