import { test, expect, chromium, request as pwRequest, type BrowserContext, type Page, type APIRequestContext } from "@playwright/test";
import path from "node:path";
import os from "node:os";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
// @ts-ignore plain ESM helper
import { startSite, startProxy } from "./harness.mjs";

// Real Chromium + the real unpacked extension + the real PhishGuard API.
// Every hostname is under the reserved .test TLD and resolves to this machine.
const here = path.dirname(fileURLToPath(import.meta.url));
const DIST = path.resolve(here, "../../dist");
const API = `http://localhost:${process.env.E2E_API_PORT ?? "8099"}`;
const PROXY_PORT = Number(process.env.E2E_PROXY_PORT ?? "8098");
const SITE_PORT = Number(process.env.E2E_SITE_PORT ?? "80");
const ADMIN_EMAIL = process.env.E2E_ADMIN_EMAIL ?? "e2e-admin@phishguard.test";
const ADMIN_PASSWORD = process.env.E2E_ADMIN_PASSWORD ?? "";

const LINKS = "http://links.example.test/";
const HIGH = "http://paypal-secure-login.account-verify.test/signin/verify.php?session=1";
const DNS_FAILURE_HOST = "secure-login.paypal.com.verify-account.example";

let context: BrowserContext;
let extId: string;
let admin: APIRequestContext;
let csrf = "";
let site: any;
let proxy: any;

async function adminPost(p: string, data: unknown) {
  const r = await admin.post(p, { data, headers: { "X-CSRF-Token": csrf } });
  expect(r.ok(), `${p} -> ${r.status()} ${await r.text()}`).toBeTruthy();
  return r.json();
}

async function freshPage(): Promise<Page> {
  const page = await context.newPage();
  await page.goto(LINKS);
  await expect(page.locator("#safe")).toBeVisible();
  return page;
}

function isWarning(u: string) { return u.startsWith(`chrome-extension://${extId}/warning.html`); }

test.beforeAll(async () => {
  expect(ADMIN_PASSWORD.length, "E2E_ADMIN_PASSWORD must be set").toBeGreaterThanOrEqual(12);
  site = await startSite(SITE_PORT);
  proxy = await startProxy(PROXY_PORT, Number(new URL(API).port));

  admin = await pwRequest.newContext({ baseURL: API });
  const login = await admin.post("/api/v1/auth/login", { data: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD } });
  expect(login.ok(), await login.text()).toBeTruthy();
  csrf = (await login.json()).csrf_token;
  const block = await admin.post("/api/v1/blocklist", { data: { match_type: "host_and_subdomains", value: "blocked-by-admin.test", reason: "E2E synthetic block rule" }, headers: { "X-CSRF-Token": csrf } });
  expect([200, 409], await block.text()).toContain(block.status()); // 409: already added by an earlier run
  // The fixture search and webmail pages live on look-alike hosts (google.test,
  // outlook.webmail-fixture.test) that the heuristics rightly flag. Allow the
  // fixture pages themselves; the links inside them are still checked.
  for (const value of ["google.test", "webmail-fixture.test"]) {
    const allow = await admin.post("/api/v1/allowlist", { data: { match_type: "host_and_subdomains", value, reason: "E2E local fixture page" }, headers: { "X-CSRF-Token": csrf } });
    expect([200, 409], await allow.text()).toContain(allow.status());
  }
  // These tests switch the browser's own mode, so the server must not require the warning page (its default).
  const settings = await (await admin.get("/api/v1/settings")).json();
  const mode = await admin.put("/api/v1/settings", { data: { ...settings, browser_mode: "alert_only" }, headers: { "X-CSRF-Token": csrf } });
  expect(mode.ok(), await mode.text()).toBeTruthy();
  const code = (await adminPost("/api/v1/enrollment-codes", { label: "e2e", max_uses: 1, expires_in_minutes: 60 })).code;

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "pg-e2e-"));
  context = await chromium.launchPersistentContext(userDataDir, {
    channel: "chromium",
    headless: process.env.E2E_HEADED ? false : true,
    args: [
      `--disable-extensions-except=${DIST}`,
      `--load-extension=${DIST}`,
      // The SafeLinks-style wrapper host is mapped here too, so a test can never reach the real service.
      `--host-resolver-rules=MAP ${DNS_FAILURE_HOST} ~NOTFOUND, MAP *.test 127.0.0.1:${SITE_PORT}, MAP *.safelinks.protection.outlook.com 127.0.0.1:${SITE_PORT}, EXCLUDE localhost`,
    ],
  });
  let [sw] = context.serviceWorkers();
  if (!sw) sw = await context.waitForEvent("serviceworker");
  extId = new URL(sw.url()).host;

  const opts = await context.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  await opts.fill("#server", `http://localhost:${PROXY_PORT}`);
  await opts.fill("#code", code);
  await opts.fill("#name", "E2E Chromium");
  await opts.click("#submit");
  await expect(opts.locator("#enrolled")).toBeVisible();
  await expect(opts.locator("#e-detection")).toContainText("heuristic", { ignoreCase: true });
  await expect(opts.locator("#mode")).toHaveValue("alert");
  await opts.selectOption("#mode", "enforce");
  await expect(opts.locator("#mode-msg")).toHaveText("Browsing mode saved.");
  await opts.click("#sync");
  await expect(opts.locator("#e-msg")).not.toHaveText("");
  await opts.close();
  for (const p of context.pages()) if (p.url().startsWith(`chrome-extension://${extId}/options`)) await p.close();
});

test.afterAll(async () => {
  await context?.close();
  await admin?.dispose();
  await proxy?.close();
  await new Promise((r) => site?.close(r));
});

test("a low-risk link opens normally", async () => {
  const page = await freshPage();
  await page.click("#safe");
  await expect(page.locator("#landing")).toHaveText("Landing page on news.example.test");
  await page.close();
});

test("alert-only browsing opens flagged links, adds a badge and records verdicts", async () => {
  const opts = await context.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  const host = "www.blocked-by-admin.test";
  const before = await countVerdicts(host, "navigation");
  const page = await context.newPage();
  try {
    await opts.selectOption("#mode", "alert");
    await expect(opts.locator("#mode-msg")).toHaveText("Browsing mode saved.");
    await expect(opts.locator("#e-rules")).toHaveText("0");
    await page.bringToFront();
    await page.goto(`http://${host}/alerts-only`);
    await expect(page.locator("#landing")).toHaveText(`Landing page on ${host}`);
    await expect.poll(() => countVerdicts(host, "navigation")).toBe(before + 1);
    const badge = () => opts.evaluate(async (url) => {
      const [tab] = await chrome.tabs.query({ url });
      return tab?.id === undefined ? null : chrome.action.getBadgeText({ tabId: tab.id });
    }, page.url());
    await expect.poll(badge).toBe("!");
    await page.goto(LINKS);
    await expect.poll(badge).toBe("");
  } finally {
    await page.close();
    await opts.selectOption("#mode", "enforce");
    await expect(opts.locator("#e-rules")).not.toHaveText("0");
    await opts.close();
  }
});

test("alert-only keeps a DNS alert through an aborted retry and clears it on the next page", async () => {
  const opts = await context.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  const tab = await context.newPage();
  const failedUrl = `http://${DNS_FAILURE_HOST}/webscr?cmd=_login`;
  const before = await countVerdicts(DNS_FAILURE_HOST, "navigation");
  try {
    await opts.selectOption("#mode", "alert");
    await expect(opts.locator("#mode-msg")).toHaveText("Browsing mode saved.");
    await tab.bringToFront();
    await expect(tab.goto(failedUrl)).rejects.toThrow("ERR_NAME_NOT_RESOLVED");
    await expect.poll(() => countVerdicts(DNS_FAILURE_HOST, "navigation")).toBe(before + 1);
    await expect.poll(() => opts.evaluate(async () => {
      const v = await chrome.runtime.sendMessage({ type: "activeAlert" });
      return v?.action;
    })).toBe("block");
    const badge = () => opts.evaluate(async () => {
      const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
      return active?.id === undefined ? null : chrome.action.getBadgeText({ tabId: active.id });
    });
    await expect.poll(badge).toBe("!");
    expect(isWarning(tab.url())).toBe(false);
    await tab.route(failedUrl, (route) => route.abort("aborted"));
    await expect(tab.goto(failedUrl)).rejects.toThrow("ERR_ABORTED");
    await expect.poll(badge).toBe("!");
    await expect.poll(() => opts.evaluate(async () => {
      const v = await chrome.runtime.sendMessage({ type: "activeAlert" });
      return v?.action;
    })).toBe("block");
    await tab.goto(LINKS);
    await expect.poll(badge).toBe("");
    expect(await opts.evaluate(() => chrome.runtime.sendMessage({ type: "activeAlert" }))).toBeNull();
    expect(await countVerdicts(DNS_FAILURE_HOST, "navigation")).toBe(before + 1);
  } finally {
    await tab.close();
    await opts.selectOption("#mode", "enforce");
    await opts.close();
  }
});

test("a high-risk link is stopped before the page loads and cannot be continued", async () => {
  const page = await freshPage();
  let reachedTarget = false;
  page.on("request", (r) => { if (r.url().includes("paypal-secure-login") && r.isNavigationRequest()) reachedTarget = true; });
  await page.click("#high");
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#title")).toHaveText("PhishGuard blocked this website");
  await expect(page.locator("#host")).toHaveText("paypal-secure-login.account-verify.test");
  await expect(page.locator("#risk")).toHaveText("High risk");
  await expect(page.locator("#source")).toContainText("rule-based");
  await expect(page.locator("#mode")).toContainText("not a probability");
  await expect(page.locator("#reasons li").first()).not.toBeEmpty();
  await expect(page.locator("#continue")).toBeHidden();
  await expect(page.locator("#nocontinue")).toBeVisible();
  expect(reachedTarget, "the risky page must not have been requested").toBe(false);
  await page.click("#back");
  await page.waitForURL(LINKS);
  await page.close();
});

test("a suspicious link shows a warning, and continue opens the site once without a loop", async () => {
  const page = await freshPage();
  await page.click("#suspicious");
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#title")).toHaveText("This website may be unsafe");
  await expect(page.locator("#risk")).toHaveText("Suspicious");
  await expect(page.locator("#continue")).toBeVisible();
  await page.click("#continue");
  await expect(page.locator("#landing")).toHaveText("Landing page on login-verify-account.example.test");
  await page.waitForTimeout(1500); // a loop would bounce back to the warning page here
  expect(isWarning(page.url())).toBe(false);
  await page.close();
});

test("a target=_blank link shows the warning in the new tab", async () => {
  const page = await freshPage();
  const popup = context.waitForEvent("page");
  await page.click("#high-blank");
  const tab = await popup;
  await tab.waitForURL((u) => isWarning(u.toString()));
  await expect(tab.locator("#title")).toHaveText("PhishGuard blocked this website");
  expect(page.url()).toBe(LINKS);
  await tab.close();
  await page.close();
});

test("Ctrl-click and middle-click are checked too", async () => {
  const page = await freshPage();
  for (const how of ["ctrl", "middle"] as const) {
    const next = context.waitForEvent("page");
    if (how === "ctrl") await page.click("#high", { modifiers: ["ControlOrMeta"] });
    else await page.click("#high", { button: "middle" });
    const tab = await next;
    await tab.waitForURL((u) => isWarning(u.toString()));
    await expect(tab.locator("#title")).toHaveText("PhishGuard blocked this website");
    await tab.close();
    expect(page.url()).toBe(LINKS);
  }
  await page.close();
});

test("a link added to the page after load is checked", async () => {
  const page = await freshPage();
  await page.locator("#dyn-high").click();
  await page.waitForURL((u) => isWarning(u.toString()));
  await page.close();
});

test("typing a high-risk address in the address bar ends on the warning page", async () => {
  const page = await context.newPage();
  await page.goto("http://paypal-secure-login.account-verify.test/signin/verify.php?session=typed").catch(() => {});
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#title")).toHaveText("PhishGuard blocked this website");
  await page.close();
});

test("an administrator block rule is enforced by the browser itself", async () => {
  const [sw] = context.serviceWorkers();
  const rules = await sw!.evaluate(() => chrome.declarativeNetRequest.getDynamicRules());
  expect(rules.some((r: any) => r.condition.requestDomains?.includes("blocked-by-admin.test"))).toBe(true);
  // Watch the first navigation: with a DNR redirect the warning page is reached via ?rule=, not via the
  // service worker's ?t= token, which proves the browser (not the fallback check) stopped it.
  const page = await context.newPage();
  const seen: string[] = [];
  page.on("framenavigated", (f) => { if (f === page.mainFrame()) seen.push(f.url()); });
  await page.goto("http://www.blocked-by-admin.test/page").catch(() => {});
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#source")).toHaveText("Your administrator's block list");
  await expect(page.locator("#risk")).toHaveText("Blocked by a rule"); // the console may rate the same site low risk
  await expect(page.locator("#host")).toHaveText("www.blocked-by-admin.test");
  await expect(page.locator("#continue")).toBeHidden();
  expect(seen.some((u) => isWarning(u) && u.includes("?rule="))).toBe(true);
  await page.close();
});

test("a safe link that redirects to a high-risk page is caught after the redirect", async () => {
  const page = await freshPage();
  await page.click("#redirect");
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#host")).toHaveText("paypal-secure-login.account-verify.test");
  await page.close();
});

test("a server redirect is checked as soon as it happens, before the destination answers", async () => {
  const page = await freshPage();
  const started = Date.now();
  await page.click("#redirect-slow");
  // The destination takes 6 seconds to answer. Checking only when it commits would take longer than this.
  await page.waitForURL((u) => isWarning(u.toString()), { timeout: 4000 });
  expect(Date.now() - started).toBeLessThan(4000);
  await expect(page.locator("#host")).toHaveText("paypal-secure-login.account-verify.test");
  await expect(page.locator("#landing")).toHaveCount(0);
  await page.close();
});

test("a false-positive report reaches the console's review queue", async () => {
  const page = await freshPage();
  await page.click("#suspicious");
  await page.waitForURL((u) => isWarning(u.toString()));
  await page.locator("#report-box summary").click();
  await page.fill("#comment", "E2E: this is our own login page");
  await page.click("#report");
  await expect(page.locator("#report-msg")).toContainText("administrator will review");
  const fb = await (await admin.get("/api/v1/feedback")).json();
  expect(fb.items.some((i: any) => i.comment === "E2E: this is our own login page" && i.status === "pending")).toBe(true);
  await page.close();
});

test("when the server is unreachable the link is labelled as not checked", async () => {
  const page = await freshPage();
  proxy.setUp(false);
  try {
    await page.click("#wrapped");
    await page.waitForURL((u) => isWarning(u.toString()), { timeout: 15_000 });
    await expect(page.locator("#title")).toHaveText("PhishGuard could not check this link");
    await expect(page.locator("#risk")).toHaveText("Unknown");
    await expect(page.locator("#mode")).toContainText("not a safety verdict");
    await expect(page.locator("#continue")).toHaveText("Continue without a check");
  } finally {
    proxy.setUp(true);
  }
  await page.close();
});

test("checks are recorded in the verdict history", async () => {
  const res = await (await admin.get("/api/v1/verdicts?page_size=200")).json();
  const hosts = new Set(res.items.map((v: any) => v.hostname));
  expect(hosts.has("paypal-secure-login.account-verify.test")).toBe(true);
  expect(hosts.has("news.example.test")).toBe(true);
});

// ------------------------------------------------------------------------
// Second review: regression tests for confirmed bugs, and link structures
// copied from webmail and search pages (local fixtures, not the real services).

function sw() {
  const [w] = context.serviceWorkers();
  expect(w, "the extension service worker is running").toBeTruthy();
  return w!;
}

async function countVerdicts(hostname: string, trigger?: string): Promise<number> {
  const res = await (await admin.get(`/api/v1/verdicts?page_size=200&q=${encodeURIComponent(hostname)}`)).json();
  return res.items.filter((v: any) => v.hostname === hostname && (!trigger || v.trigger === trigger)).length;
}

async function syncExtension(): Promise<void> {
  const opts = await context.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  await expect(opts.locator("#enrolled")).toBeVisible();
  await opts.click("#sync");
  await expect(opts.locator("#e-msg")).not.toHaveText("");
  await opts.close();
}

test("a same-host search result wrapper is checked before the wrapper is requested", async () => {
  // Regression: links that stay on the page's host were skipped, so a /url?q= wrapper
  // on a results page was only checked after the browser had started the request.
  const page = await context.newPage();
  await page.goto("http://www.google.test/search?q=account");
  const from = site.hits.length;
  await page.click("#g-high");
  await page.waitForURL((u) => isWarning(u.toString()));
  await expect(page.locator("#host")).toHaveText("paypal-secure-login.account-verify.test");
  const requested = site.hits.slice(from);
  expect(requested.some((h: string) => h.startsWith("www.google.test /url")), `wrapper requested: ${requested.join(", ")}`).toBe(false);

  await page.goto("http://www.google.test/search?q=news");
  await page.click("#g-safe");
  await expect(page.locator("#path")).toContainText("/url?q=");
  await page.goto("http://www.google.test/search?q=news");
  await page.click("#g-internal");
  await expect(page.locator("h1")).toHaveText("Results");
  await page.close();
});

test("webmail-style wrapped links in a message open the warning in the new tab", async () => {
  for (const [pageUrl, id] of [["http://mail.webmail-fixture.test/inbox", "#m-high"], ["http://outlook.webmail-fixture.test/mail", "#o-high"]] as const) {
    const page = await context.newPage();
    await page.goto(pageUrl);
    const from = site.hits.length;
    const popup = context.waitForEvent("page");
    await page.click(id);
    const tab = await popup;
    await tab.waitForURL((u) => isWarning(u.toString()));
    await expect(tab.locator("#host")).toHaveText("paypal-secure-login.account-verify.test");
    expect(page.url()).toBe(pageUrl);
    expect(site.hits.slice(from).some((h: string) => h.includes("paypal-secure-login"))).toBe(false);
    await tab.close();
    await page.close();
  }
});

test("a link that webmail opens with its own script is still checked in the new tab", async () => {
  const page = await context.newPage();
  await page.goto("http://outlook.webmail-fixture.test/mail");
  const popup = context.waitForEvent("page");
  await page.click("#o-scripted");
  const tab = await popup;
  await tab.waitForURL((u) => isWarning(u.toString()), { timeout: 15_000 });
  await tab.close();
  await page.close();
});

test("each blocked attempt is recorded, not only the first", async () => {
  // Regression: warn and block verdicts were cached in the browser for 10 minutes,
  // so repeated attempts to open a blocked link never reached the console.
  const host = "paypal-secure-login.account-verify.test";
  const before = await countVerdicts(host, "click");
  const page = await freshPage();
  for (let i = 0; i < 2; i++) {
    // No cache-expiry sleep: even immediate repeated attempts need history records.
    if (i) await page.goto(LINKS);
    await page.click("#high");
    await page.waitForURL((u) => isWarning(u.toString()));
  }
  await expect.poll(() => countVerdicts(host, "click")).toBeGreaterThanOrEqual(before + 2);
  await page.close();
});

test("a block enforced by the browser is recorded in the console, every time", async () => {
  // Regression: blocks applied by the browser's own rules never reached the server.
  const host = "www.blocked-by-admin.test";
  const before = await countVerdicts(host, "blocking_rule");
  const page = await context.newPage();
  for (let i = 0; i < 2; i++) {
    await page.goto(`http://${host}/recorded-${i}`).catch(() => {});
    await page.waitForURL((u) => isWarning(u.toString()) && u.toString().includes("?rule="));
    await expect(page.locator("#host")).toHaveText(host);
  }
  await expect.poll(() => countVerdicts(host, "blocking_rule")).toBe(before + 2);
  const latest = (await (await admin.get(`/api/v1/verdicts?page_size=5&q=${host}`)).json()).items[0];
  expect(latest.action).toBe("block");
  expect(latest.decision_source).toBe("admin_blocklist");
  await page.close();
});

test("continuing past a browser-enforced block opens that page once, then the block applies again", async () => {
  // Regression: the temporary allow rule created by "continue" stayed for the whole
  // browser session, so later visits to the blocked address in that tab went unchecked.
  const settings = await (await admin.get("/api/v1/settings")).json();
  const put = async (body: unknown) => {
    const r = await admin.put("/api/v1/settings", { data: body, headers: { "X-CSRF-Token": csrf } });
    expect(r.ok(), await r.text()).toBeTruthy();
  };
  const feed = async (enabled: boolean) => {
    const r = await admin.patch("/api/v1/threat-feeds/local-fixture", { data: { enabled }, headers: { "X-CSRF-Token": csrf } });
    expect(r.ok(), await r.text()).toBeTruthy();
  };
  await put({ ...settings, allow_continue_on_block: true });
  await feed(true);
  try {
    await adminPost("/api/v1/threat-feeds/local-fixture/refresh", {});
    await syncExtension();
    await expect.poll(async () => JSON.stringify(await sw().evaluate(() => chrome.declarativeNetRequest.getDynamicRules())), { timeout: 15_000 })
      .toContain("phishguard-fixture.test");

    const page = await freshPage();
    await page.click("#feed-listed");
    await page.waitForURL((u) => isWarning(u.toString()));
    await expect(page.locator("#continue")).toBeVisible();
    await page.click("#continue");
    await expect(page.locator("#landing")).toHaveText("Landing page on paypal.phishguard-fixture.test");
    await expect.poll(() => sw().evaluate(async () => (await chrome.declarativeNetRequest.getSessionRules()).length)).toBe(0);

    await page.goto("http://news.example.test/articles/9");
    await page.goto("http://paypal.phishguard-fixture.test/signin").catch(() => {});
    await page.waitForURL((u) => isWarning(u.toString()));
    await page.close();
  } finally {
    await feed(false);
    await put(settings);
    await syncExtension();
  }
});

test("a slow check does not replace a page the user has already moved on to", async () => {
  // Regression: a late result for an earlier address replaced the newer page with a warning.
  const page = await context.newPage();
  proxy.setDelay(2_000);
  try {
    await page.goto(`http://paypal-secure-login.account-verify.test/signin/verify.php?session=slow-${Date.now()}`, { waitUntil: "commit" }).catch(() => {});
    await page.waitForTimeout(200);
    proxy.setDelay(0);
    await page.goto("http://news.example.test/articles/moved-on");
    await expect(page.locator("#landing")).toHaveText("Landing page on news.example.test");
    await page.waitForTimeout(3_500); // the slow result arrives in this window
    expect(isWarning(page.url()), `ended on ${page.url()}`).toBe(false);
    await expect(page.locator("#landing")).toHaveText("Landing page on news.example.test");
  } finally {
    proxy.setDelay(0);
  }
  await page.close();
});

// After an update or reload, content scripts already in open pages are cut off
// from the extension. Chromium in this test setup cannot reload an unpacked
// extension (it is unloaded instead), so these tests run the built content
// script in a separate, extension-free browser with a stand-in for the cut-off
// extension API. They check what the page does, which is what the user sees.
for (const failure of ["throws", "rejects", "refuses"] as const) {
  test(`a link still opens when messaging the extension ${failure}`, async () => {
    // Regression: the click was cancelled first and then messaging failed, so nothing happened.
    const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP *.test 127.0.0.1:${SITE_PORT}, EXCLUDE localhost`] });
    try {
      const page = await browser.newPage();
      await page.addInitScript((mode) => {
        const runtime: any = {
          get id() { return mode === "throws" ? undefined : "stand-in"; },
          sendMessage() {
            if (mode === "throws") throw new Error("Extension context invalidated.");
            if (mode === "rejects") return Promise.reject(new Error("Could not establish connection."));
            return Promise.resolve({ ok: false });
          },
        };
        (window as any).chrome = { runtime, storage: { local: { get: async () => ({ active: true }) }, onChanged: { addListener() {} } } };
      }, failure);
      await page.goto(LINKS);
      await page.addScriptTag({ path: path.join(DIST, "content.js") });
      await page.waitForTimeout(100);
      await page.click("#safe");
      await expect(page.locator("#landing")).toHaveText("Landing page on news.example.test");
    } finally {
      await browser.close();
    }
  });
}

// ------------------------------------------------------------------------
// Shipped model: lr-baseline-v1 is installed and registered at start-up, never
// activated. These tests activate it, check what the browser shows, and roll
// it back so the rest of the run stays on the rule-based engine.

test("the shipped model is registered at start-up but not active", async () => {
  const models = await (await admin.get("/api/v1/models")).json();
  const baseline = models.items.find((m: any) => m.id === "lr-baseline-v1");
  expect(baseline?.status).toBe("registered");
  const xgbModel = models.items.find((m: any) => m.id === "xgb-multisource-v1");
  expect(xgbModel?.status).toBe("registered");
  expect(models.status.detection_mode).toBe("heuristic");
});

test("the shipped XGBoost model with its suggested thresholds warns in plain words, then rolls back", async () => {
  const before = (await (await admin.get("/api/v1/settings")).json()).model_thresholds;
  await adminPost("/api/v1/models/xgb-multisource-v1/activate", { confirm: true, reason: "E2E: shipped XGBoost model", apply_recommended_thresholds: true, enforcement: "warn_only" });
  const host = "secure-login-verify.account-update.test";
  try {
    const applied = (await (await admin.get("/api/v1/settings")).json()).model_thresholds;
    expect(applied.suspicious).toBeGreaterThan(80);
    const page = await context.newPage();
    await page.goto(`http://${host}/wp-admin/signin.php?user=a@b.test`).catch(() => {});
    await page.waitForURL((u) => isWarning(u.toString()));
    await expect(page.locator("#source")).toHaveText("PhishGuard link analysis (trained model)");
    const reasons = await page.locator("#reasons li").allInnerTexts();
    expect(reasons.length).toBeGreaterThan(0);
    for (const r of reasons) expect(r).toMatch(/(raised|lowered) the risk estimate\.$/);
    for (const r of reasons) expect(r).not.toContain("_");
    await page.close();
  } finally {
    await adminPost("/api/v1/models/xgb-multisource-v1/rollback", {});
    const r = await admin.put("/api/v1/settings", { data: { ...(await (await admin.get("/api/v1/settings")).json()), model_thresholds: before },
      headers: { "X-CSRF-Token": csrf } });
    expect(r.ok(), await r.text()).toBeTruthy();
  }
});

test("in monitoring mode the model is recorded but the rules decide what the employee sees", async () => {
  await adminPost("/api/v1/models/lr-baseline-v1/activate", { confirm: true, reason: "E2E: monitoring mode" });
  const host = "account-review.wallet-verify.test";
  try {
    const page = await context.newPage();
    await page.goto(`http://${host}/kyc/confirm.php?id=5`);
    await expect(page.locator("#landing")).toHaveText(`Landing page on ${host}`);
    // A typed-address fallback is asynchronous. Rendering the destination does
    // not mean its check has been recorded; wait for that observable outcome.
    await expect.poll(async () => {
      const recorded = await (await admin.get(`/api/v1/verdicts?page_size=50&q=${encodeURIComponent(host)}`)).json();
      return recorded.items.some((x: any) => x.hostname === host && x.enforcement_mode === "monitor");
    }).toBe(true);
    const res = await (await admin.get(`/api/v1/verdicts?page_size=50&q=${encodeURIComponent(host)}`)).json();
    const v = res.items.find((x: any) => x.hostname === host && x.enforcement_mode === "monitor");
    expect(v?.enforcement_mode).toBe("monitor");
    expect(v?.detection_mode).toBe("heuristic");
    const full = await (await admin.get(`/api/v1/verdicts/${v.id}`)).json();
    expect(full.shadow?.model_version).toBe("lr-baseline-v1@1.0.0");
    expect(["warn", "block"]).toContain(full.shadow?.would_action);
    await page.close();
  } finally {
    await adminPost("/api/v1/models/lr-baseline-v1/rollback", {});
  }
});

test("with the shipped model active, the warning names the trained model, and rollback returns to rules", async () => {
  await adminPost("/api/v1/models/lr-baseline-v1/activate", { confirm: true, reason: "E2E: shipped model", enforcement: "warn_only" });
  const host = "account-review.wallet-verify.test";
  try {
    const page = await context.newPage();
    await page.goto(`http://${host}/kyc/confirm.php?id=3`).catch(() => {});
    await page.waitForURL((u) => isWarning(u.toString()));
    await expect(page.locator("#host")).toHaveText(host);
    await expect(page.locator("#source")).toHaveText("PhishGuard link analysis (trained model)");
    await expect(page.locator("#mode")).toHaveText("Risk comes from a trained model activated by your administrator.");
    await expect(page.locator("#reasons li").first()).not.toBeEmpty();
    await page.close();
    const res = await (await admin.get(`/api/v1/verdicts?page_size=50&q=${encodeURIComponent(host)}`)).json();
    expect(res.items.some((v: any) => v.hostname === host && v.detection_mode === "trained_model")).toBe(true);
  } finally {
    const rb = await adminPost("/api/v1/models/lr-baseline-v1/rollback", {});
    expect(rb.status.detection_mode).toBe("heuristic");
  }
  // The rule-based engine rates this link low, so after the rollback it opens normally.
  const page = await context.newPage();
  await page.goto(`http://${host}/kyc/confirm.php?id=4`);
  await expect(page.locator("#landing")).toHaveText(`Landing page on ${host}`);
  await page.close();
});

test("a browser renamed in the console shows its new name in the extension", async () => {
  const headers = { "X-CSRF-Token": csrf };
  const { items } = await (await admin.get("/api/v1/devices")).json();
  const device = items.find((d: any) => d.name === "E2E Chromium" && d.status === "active");
  const opts = await context.newPage();
  await opts.goto(`chrome-extension://${extId}/options.html`);
  try {
    expect((await admin.patch(`/api/v1/devices/${device.id}`, { data: { name: "Priya Sharma" }, headers })).ok()).toBeTruthy();
    await opts.click("#sync");
    await expect(opts.locator("#e-device")).toHaveText("Priya Sharma");
  } finally {
    await admin.patch(`/api/v1/devices/${device.id}`, { data: { name: "E2E Chromium" }, headers });
  }
  await opts.close();
});
