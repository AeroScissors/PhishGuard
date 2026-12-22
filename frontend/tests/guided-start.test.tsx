import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../src/App";
import { UrlChecker } from "../src/components/UrlChecker";
import { Connect } from "../src/pages/Connect";
import { GetStarted } from "../src/pages/GetStarted";
import { ADMIN, VIEWER, mockApi, renderAt } from "./helpers";

afterEach(() => { cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); localStorage.clear(); window.history.replaceState(null, "", "/"); });

const me = (u = ADMIN) => ({ path: "/api/v1/auth/me", body: { user: u } });
const VERDICT = { verdict_id: "v1", risk_level: "low", action: "allow", summary: "No warning signs were found.", reasons: ["The address uses a well-known domain."],
  decision_source: "heuristic", detection: { risk_score: 4, score_type: "heuristic_score" } };

describe("link checker", () => {
  it("shows the verdict, the decision source and the low-risk caveat", async () => {
    const calls = mockApi([{ method: "POST", path: "/api/v1/check-url", body: VERDICT }]);
    renderAt(<UrlChecker />);
    await userEvent.type(screen.getByLabelText("Link to check"), "https://www.wikipedia.org/");
    await userEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText("No warning signs were found.")).toBeInTheDocument();
    expect(screen.getByText("Low risk")).toBeInTheDocument();
    expect(screen.getByText(/Allow: the link would open normally/)).toBeInTheDocument();
    expect(screen.getByText("The address uses a well-known domain.")).toBeInTheDocument();
    expect(screen.getByText("Decided by:").parentElement).toHaveTextContent("Heuristic rules");
    expect(screen.getByText("A low risk rating is never a guarantee that a link is safe.")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "See full details" })).toHaveAttribute("href", "/verdicts/v1");
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ url: "https://www.wikipedia.org/" });
  });

  it("checks a demonstration link when it is clicked, and runs a prefilled link once", async () => {
    const calls = mockApi([{ method: "POST", path: "/api/v1/check-url", body: { ...VERDICT, risk_level: "high", action: "block" } }]);
    renderAt(<UrlChecker initialUrl="https://prefilled.example/" />);
    await screen.findByText("Block: the link would be stopped.");
    expect(screen.queryByText(/never a guarantee/)).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Look-alike characters (punycode)" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(2));
    expect(calls.filter((c) => c.method === "POST").map((c) => (c.body as any).url)).toEqual(["https://prefilled.example/", "https://xn--pple-43d.example/account/verify"]);
  });

  it("explains a rate limit in plain words", async () => {
    mockApi([{ method: "POST", path: "/api/v1/check-url", status: 429, body: { error: { code: "rate_limited", message: "Too many" } } }]);
    renderAt(<UrlChecker />);
    await userEvent.type(screen.getByLabelText("Link to check"), "example.test");
    await userEvent.click(screen.getByRole("button", { name: "Check" }));
    expect(await screen.findByText(/checking links too quickly/)).toBeInTheDocument();
  });
});

describe("connect page", () => {
  const STATE = "0123456789abcdef0123456789abcdef";
  const path = `/connect#state=${STATE}&name=Front%20desk`;
  const routes = () => [me(), { method: "POST", path: "/api/v1/enrollment-codes", body: { id: "c1", code: "ABCD-1234" } }, { method: "DELETE", path: "/api/v1/enrollment-codes/c1", body: {} }];
  const answer = (data: object) => window.dispatchEvent(new MessageEvent("message", { data: { source: "phishguard-extension", type: "pair-result", state: STATE, ...data }, origin: window.location.origin, source: window }));

  it("sends the pairing code to the extension and shows success on its answer", async () => {
    const calls = mockApi(routes());
    const post = vi.spyOn(window, "postMessage").mockImplementation(() => { setTimeout(() => answer({ ok: true }), 0); });
    renderAt(<Connect />, path);
    expect(await screen.findByLabelText("User or device name")).toHaveValue("Front desk");
    await userEvent.click(screen.getByRole("button", { name: "Approve and connect" }));
    expect(await screen.findByText(/This browser is connected. Protection is active./)).toBeInTheDocument();
    expect(post).toHaveBeenCalledWith({ source: "phishguard-console", type: "pair", state: STATE, code: "ABCD-1234", deviceName: "Front desk" }, window.location.origin);
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ label: "Browser pairing: Front desk", max_uses: 1, expires_in_minutes: 10 });
    expect(calls.some((c) => c.method === "DELETE")).toBe(false);
  });

  it("ignores answers for another request and revokes the code when the extension is silent", async () => {
    const calls = mockApi(routes());
    const post = vi.spyOn(window, "postMessage").mockImplementation(() => {});
    renderAt(<Connect />, path);
    const go = await screen.findByRole("button", { name: "Approve and connect" });
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"], shouldAdvanceTime: true });
    fireEvent.click(go);
    await waitFor(() => expect(post).toHaveBeenCalled());
    window.dispatchEvent(new MessageEvent("message", { data: { source: "phishguard-extension", type: "pair-result", state: "f".repeat(32), ok: true }, origin: window.location.origin, source: window }));
    await vi.advanceTimersByTimeAsync(15_000);
    expect(await screen.findByText(/did not answer/)).toBeInTheDocument();
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.url.endsWith("/enrollment-codes/c1"))).toBe(true));
  });

  it("shows the extension's own error and revokes the code", async () => {
    const calls = mockApi(routes());
    vi.spyOn(window, "postMessage").mockImplementation(() => { setTimeout(() => answer({ ok: false, error: "The server address is not allowed." }), 0); });
    renderAt(<Connect />, path);
    await userEvent.click(await screen.findByRole("button", { name: "Approve and connect" }));
    expect(await screen.findByText("The server address is not allowed.")).toBeInTheDocument();
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true));
  });

  it("explains how to reach the page when opened without a valid request, or without admin rights", async () => {
    mockApi([me()]);
    renderAt(<Connect />, "/connect#state=nope");
    expect(await screen.findByText(/Open this page from the PhishGuard extension/)).toBeInTheDocument();
    cleanup();
    mockApi([me(VIEWER)]);
    renderAt(<Connect />, path);
    expect(await screen.findByText("Ask an administrator to approve this browser.")).toBeInTheDocument();
  });
});

describe("first-time setup", () => {
  it("fills the setup token from the link and removes it from the address bar", async () => {
    window.history.pushState(null, "", "/#token=abc123");
    mockApi([{ path: "/api/v1/auth/me", status: 401, body: {} }, { path: "/api/v1/auth/setup-status", body: { setup_required: true } }]);
    render(<App />);
    expect(await screen.findByLabelText("Setup token")).toHaveValue("abc123");
    expect(window.location.hash).toBe("");
    expect(screen.getByText(/It prints this code and a link that fills it in/)).toBeInTheDocument();
  });
});

describe("get started", () => {
  const XGB = { id: "xgb-multisource-v1", can_activate: true, evaluation_report_source: "Reported by the training run",
    evaluation_report: { independent_evaluation: { targets_met: false, at_suspicious: { threshold: 0.8810, recall: 0.671, fpr: 0.015 }, at_high: { threshold: 0.98408, recall: 0.5, fpr: 0.0019 } } } };
  const onboarding = { path: "/api/v1/models/onboarding", body: { state: "ready", model: XGB, suggested_thresholds: { suspicious: 88.1, high: 98.41 }, enforcement: { mode: "monitor", label: null } } };

  it("lets an administrator turn the trained model on in warnings-only mode after showing its limits", async () => {
    const calls = mockApi([me(), onboarding, { path: "/api/v1/devices", body: { items: [{ status: "active" }, { status: "revoked" }] } },
      { method: "POST", path: `/api/v1/models/${XGB.id}/activate`, body: {} }]);
    renderAt(<GetStarted />, "/start?welcome=1");
    expect(await screen.findByText("PhishGuard is set up.")).toBeInTheDocument();
    expect(await screen.findByText(/Suggested thresholds/)).toHaveTextContent("Suspicious from 88.10 and High risk from 98.41 on a 0–100 scale");
    expect(screen.getByText(/caught 67\.1% of phishing links and warned on 1\.50% of legitimate links/)).toBeInTheDocument();
    expect(screen.getByText(/does not meet the project targets/)).toBeInTheDocument();
    expect(await screen.findByText(/connected to this server/)).toHaveTextContent("1 browser is connected");
    await userEvent.click(screen.getByRole("button", { name: "Turn on with warnings only" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/activate"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/activate"))!.body).toEqual({ confirm: true, reason: "First-time set-up: warnings only", apply_recommended_thresholds: true, enforcement: "warn_only" });
  });

  it("hides the card for good when the administrator keeps the heuristic rules, and offers viewers no buttons", async () => {
    mockApi([me(), onboarding, { path: "/api/v1/devices", body: { items: [] } }]);
    renderAt(<GetStarted />);
    await userEvent.click(await screen.findByRole("button", { name: "Keep heuristic rules only" }));
    expect(screen.queryByRole("heading", { name: "Trained detection" })).toBeNull();
    expect(localStorage.getItem("pg.skipModelSetup")).toBe("1");
    cleanup(); localStorage.clear();
    mockApi([me(VIEWER), onboarding, { path: "/api/v1/devices", body: { items: [] } }]);
    renderAt(<GetStarted />);
    expect(await screen.findByText("An administrator can turn this on.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Turn on with warnings only" })).toBeNull();
  });

  it("treats a duplicate demo block rule as already added", async () => {
    const calls = mockApi([me(), { path: "/api/v1/models/onboarding", body: { state: "not_registered", model: null, suggested_thresholds: null, enforcement: {} } },
      { path: "/api/v1/devices", body: { items: [] } }, { method: "POST", path: "/api/v1/blocklist", status: 409, body: { error: { code: "duplicate_rule", message: "An identical rule already exists." } } }]);
    renderAt(<GetStarted />);
    await userEvent.click(await screen.findByRole("button", { name: "Add a demo block rule" }));
    expect(await screen.findByText("The demo rule is in place.")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ match_type: "host_and_subdomains", value: "policy-test.phishguard.example", reason: "Demo: controlled policy test" });
  });
});
