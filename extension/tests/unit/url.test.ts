import { describe, expect, it } from "vitest";
import { isSameHost, isServerPage, normaliseForCache, parseHttpUrl, unwrapRedirector } from "../../src/shared/url";
import { validateServerUrl } from "../../src/shared/api";

describe("parseHttpUrl", () => {
  it("accepts http and https only", () => {
    expect(parseHttpUrl("https://example.com/a")?.hostname).toBe("example.com");
    expect(parseHttpUrl("javascript:alert(1)")).toBeNull();
    expect(parseHttpUrl("mailto:a@example.com")).toBeNull();
    expect(parseHttpUrl("ftp://example.com/")).toBeNull();
    expect(parseHttpUrl("not a url")).toBeNull();
    expect(parseHttpUrl("/relative", "https://example.org/x")?.href).toBe("https://example.org/relative");
  });
});

describe("normaliseForCache", () => {
  it("drops fragment and credentials", () => {
    const u = new URL("https://user:pw@example.com/p?q=1#frag");
    expect(normaliseForCache(u)).toBe("https://example.com/p?q=1");
  });
});

describe("unwrapRedirector", () => {
  it("unwraps Google, Outlook SafeLinks and Facebook wrappers", () => {
    expect(unwrapRedirector(new URL("https://www.google.com/url?q=https://evil.example.test/login&sa=D"))?.href)
      .toBe("https://evil.example.test/login");
    expect(unwrapRedirector(new URL("https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fphish.test%2Fx&data=1"))?.href)
      .toBe("https://phish.test/x");
    expect(unwrapRedirector(new URL("https://l.facebook.com/l.php?u=http%3A%2F%2Fa.test%2F"))?.href).toBe("http://a.test/");
  });
  it("unwraps nested wrappers and ignores non-http targets", () => {
    const inner = encodeURIComponent("https://www.google.com/url?q=https://deep.test/");
    expect(unwrapRedirector(new URL(`https://eur01.safelinks.protection.outlook.com/?url=${inner}`))?.href).toBe("https://deep.test/");
    expect(unwrapRedirector(new URL("https://www.google.com/url?q=javascript:alert(1)"))).toBeNull();
    expect(unwrapRedirector(new URL("https://www.google.com/search?q=https://a.test/"))).toBeNull();
  });
});

describe("isSameHost", () => {
  it("compares hosts", () => {
    expect(isSameHost(new URL("https://a.example.com/x"), new URL("https://a.example.com/y"))).toBe(true);
    expect(isSameHost(new URL("https://a.example.com/"), new URL("https://b.example.com/"))).toBe(false);
  });
});

describe("validateServerUrl", () => {
  it("requires https except for localhost", () => {
    expect(validateServerUrl("https://pg.example.com/")).toBe("https://pg.example.com");
    expect(validateServerUrl("http://pg.example.com")).toBeNull();
    expect(validateServerUrl("http://localhost:8443")).toBe("http://localhost:8443");
    expect(validateServerUrl("https://user:pw@pg.example.com")).toBeNull();
    expect(validateServerUrl("https://pg.example.com/?x=1")).toBeNull();
    expect(validateServerUrl("nonsense")).toBeNull();
  });
});

describe("isServerPage", () => {
  const server = "https://localhost";
  it("matches only the paired server's exact origin", () => {
    expect(isServerPage(new URL("https://localhost/verdicts"), server)).toBe(true);
    expect(isServerPage(new URL("https://localhost:443/start?x=1"), server)).toBe(true);
  });
  it("never matches look-alikes, other ports, schemes or subdomains", () => {
    expect(isServerPage(new URL("https://localhost:8443/"), server)).toBe(false);
    expect(isServerPage(new URL("http://localhost/"), server)).toBe(false);
    expect(isServerPage(new URL("https://evil.localhost/"), server)).toBe(false);
    expect(isServerPage(new URL("https://localhost.evil.test/"), server)).toBe(false);
    expect(isServerPage(new URL("https://localhost@evil.test/"), server)).toBe(false);
    expect(isServerPage(new URL("https://localhost/"), "")).toBe(false);
  });
});
