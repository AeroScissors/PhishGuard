import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../src/App";
import { Models, Retraining } from "../src/pages/Models";
import { Lists } from "../src/pages/Lists";
import { Dashboard } from "../src/pages/Dashboard";
import { render } from "@testing-library/react";
import { ADMIN, VIEWER, mockApi, renderAt } from "./helpers";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const NOT_TRAINED = "Not trained — heuristic protection active.";
const status = { detection_mode: "heuristic", provider_version: "heuristic-1.0.0", active_model_id: null, status_text: NOT_TRAINED, load_error: "" };
const me = (u = ADMIN) => ({ path: "/api/v1/auth/me", body: { user: u } });

describe("sign-in flow", () => {
  it("asks for the setup token on a fresh server", async () => {
    mockApi([{ path: "/api/v1/auth/me", status: 401, body: { error: { code: "unauthorized", message: "Sign in" } } },
      { path: "/api/v1/auth/setup-status", body: { setup_required: true } }]);
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Create the first administrator" })).toBeInTheDocument();
    expect(screen.getByLabelText("Setup token")).toBeInTheDocument();
  });

  it("shows the sign-in form when signed out and an error for wrong credentials", async () => {
    mockApi([{ path: "/api/v1/auth/me", status: 401, body: {} }, { path: "/api/v1/auth/setup-status", body: { setup_required: false } },
      { method: "POST", path: "/api/v1/auth/login", status: 401, body: { error: { code: "invalid_credentials", message: "Incorrect email or password." } } }]);
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Email"), "a@example.test");
    await userEvent.type(screen.getByLabelText("Password"), "wrong-password-x");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Incorrect email or password.")).toBeInTheDocument();
  });
});

describe("models page", () => {
  it("shows the not-trained status and no metrics when no model exists", async () => {
    mockApi([me(), { path: "/api/v1/models", body: { items: [], status, not_trained_status: NOT_TRAINED, feature_schema_version: "1.0.0", empty_state: "No trained model has been registered." } },
      { path: "/api/v1/models/schema", body: { version: "1.0.0", features: [{ index: 0, name: "url_length", dtype: "int", description: "Length" }] } }]);
    renderAt(<Models />);
    expect(await screen.findByText(NOT_TRAINED)).toBeInTheDocument();
    expect(screen.getByText("No trained model yet")).toBeInTheDocument();
    expect(screen.queryByText(/accuracy\s*[:=]?\s*\d/i)).toBeNull();
    expect(screen.queryByText(/precision|recall|F1/i)).toBeNull();
  });

  it("only offers activation behind an explicit review confirmation", async () => {
    const model = { id: "m1", model_version: "rf-2027-01", algorithm: "RandomForestClassifier", artifact_sha256: "ab".repeat(32), feature_schema_version: "1.0.0", server_feature_schema_version: "1.0.0",
      training_date: "2027-01-01T00:00:00Z", metrics: { precision: 0.9 }, metrics_source: "manifest supplied by the training pipeline (not computed by PhishGuard)", status: "registered", compatible: true, metrics_valid: true, validation_messages: [] };
    const calls = mockApi([me(), { path: "/api/v1/models", body: { items: [model], status, empty_state: null, feature_schema_version: "1.0.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.0.0", features: [] } }, { method: "POST", path: "/api/v1/models/m1/activate", body: { status } }]);
    renderAt(<Models />);
    await userEvent.click(await screen.findByRole("button", { name: "Activate" }));
    const dialog = screen.getByRole("dialog", { hidden: true });
    const go = within(dialog).getByRole("button", { name: "Activate model", hidden: true });
    expect(go).toBeDisabled();
    await userEvent.click(within(dialog).getByLabelText("I have reviewed this model's evaluation"));
    expect(go).toBeEnabled();
    await userEvent.click(go);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/m1/activate"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/m1/activate"))!.body).toMatchObject({ confirm: true });
  });

  it("shows the model format, explanation method and suggested thresholds without applying them", async () => {
    const model = { id: "m2", model_version: "xgb-2027-01", algorithm: "xgboost.XGBClassifier", artifact_sha256: "cd".repeat(32), feature_schema_version: "1.0.0", server_feature_schema_version: "1.0.0",
      training_date: "2027-01-01T00:00:00Z", metrics: { precision: 0.9 }, metrics_source: "manifest", status: "registered", compatible: true, metrics_valid: true, validation_messages: [],
      artifact_format: "xgboost_json", explanation_method: "tree_shap", recommended_thresholds: { suspicious: 0.42, high: 0.775, selected_on: "validation", method: "fpr" } };
    const calls = mockApi([me(), { path: "/api/v1/models", body: { items: [model], status, empty_state: null, feature_schema_version: "1.0.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.0.0", features: [] } }]);
    renderAt(<Models />);
    expect(await screen.findByText("XGBoost JSON. Per-link reasons: SHAP values")).toBeInTheDocument();
    expect(screen.getByText(/Suggested thresholds: suspicious 42\.0, high 77\.5, chosen on validation\. Not applied/)).toBeInTheDocument();
    expect(calls.some((c) => c.method && c.method !== "GET")).toBe(false);
  });

  it("states that training is not configured", async () => {
    mockApi([me(), { path: "/api/v1/retraining", body: { items: [], training_configured: false, training_status_text: "Training not configured",
      eligible: { approved_false_positive: 0, approved_false_negative: 0, pending_feedback_excluded: 3, threat_feed_indicators: 0 } } }]);
    renderAt(<Retraining />);
    expect(await screen.findByText("Training not configured")).toBeInTheDocument();
    expect(screen.getByText("Unreviewed reports, left out")).toBeInTheDocument();
  });
});

describe("lists page", () => {
  it("adds a block rule with the chosen match type and reason", async () => {
    const calls = mockApi([me(), { path: "/api/v1/blocklist", body: { items: [], conflicts: [] } }, { method: "POST", path: "/api/v1/blocklist", body: { conflicts: [] } }]);
    renderAt(<Lists />);
    await userEvent.selectOptions(await screen.findByLabelText("Match"), "host_and_subdomains");
    await userEvent.type(screen.getByLabelText("Hostname"), "bad.example.test");
    await userEvent.type(screen.getByLabelText("Reason"), "Reported by finance");
    await userEvent.click(screen.getByRole("button", { name: "Add block rule" }));
    await screen.findByText(/Rule added/);
    expect(calls.find((c) => c.method === "POST")!.body).toEqual({ match_type: "host_and_subdomains", value: "bad.example.test", reason: "Reported by finance", expires_at: null });
  });

  it("shows conflicts and hides editing for viewers", async () => {
    mockApi([me(VIEWER as any), { path: "/api/v1/blocklist", body: { items: [], conflicts: [{ allow_rule: { value: "a.example.test" }, block_rule: { value: "example.test" }, resolution: "block rule wins" }] } }]);
    renderAt(<Lists />);
    expect(await screen.findByText(/overlap. The block rule wins/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add block rule" })).toBeNull();
  });
});

describe("dashboard", () => {
  it("summarises checks by risk", async () => {
    mockApi([me(), { path: "/api/v1/analytics", body: {
      window_days: 14, totals: { checked: 10, blocked: 3, warned: 2, suspicious: 2, high_risk: 3, unknown: 1, proceeded_after_warning: 1, active_devices_24h: 1, enrolled_devices: 2, pending_feedback: 4 },
      series: [{ date: "2026-12-13", checked: 10, blocked: 3, warned: 2, suspicious: 2, high: 3 }], top_flagged_domains: [], recent_detections: [], threat_feeds: [],
      detection: status, health: { database: true, redis: false } } }]);
    renderAt(<Dashboard />);
    expect(await screen.findByText("links checked")).toBeInTheDocument();
    expect(screen.getByRole("img", { name: "High risk 3, Suspicious 2, Unknown 1, Low risk 4" })).toBeInTheDocument();
    expect(screen.getByText("Not reachable, running without cache")).toBeInTheDocument();
    expect(screen.getByText("4 waiting for review")).toBeInTheDocument();
  });
});
