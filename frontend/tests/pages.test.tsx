import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { App } from "../src/App";
import { Models, Retraining } from "../src/pages/Models";
import { Lists } from "../src/pages/Lists";
import { Dashboard } from "../src/pages/Dashboard";
import { Devices } from "../src/pages/Devices";
import { render } from "@testing-library/react";
import { ADMIN, VIEWER, mockApi, renderAt } from "./helpers";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const NOT_TRAINED = "Trained model off — heuristic rules decide.";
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

  it("points to the Start menu on a desktop install, without a token or password form", async () => {
    mockApi([{ path: "/api/v1/auth/me", status: 401, body: {} }, { path: "/api/v1/auth/setup-status", body: { setup_required: true, local_console: true } }]);
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Open PhishGuard from the Start menu" })).toBeInTheDocument();
    expect(screen.queryByRole("textbox")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("shows the sign-in form when signed out and an error for wrong credentials", async () => {
    mockApi([{ path: "/api/v1/auth/me", status: 401, body: {} }, { path: "/api/v1/auth/setup-status", body: { setup_required: false } },
      { method: "POST", path: "/api/v1/auth/login", status: 401, body: { error: { code: "invalid_credentials", message: "Incorrect username or password." } } }]);
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Username"), "admin");
    await userEvent.type(screen.getByLabelText("Password"), "wrong-password-x");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Incorrect username or password.")).toBeInTheDocument();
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
    // Each row is named by its model id, so models that share a version number can be told apart.
    expect(screen.getByText("m1")).toBeInTheDocument();
    const dialog = screen.getByText(/^Activate m1, version rf-2027-01/).closest("dialog")!;
    const go = within(dialog).getByRole("button", { name: "Activate model", hidden: true });
    expect(go).toBeDisabled();
    await userEvent.click(within(dialog).getByLabelText("I have reviewed this model's evaluation"));
    expect(go).toBeEnabled();
    await userEvent.click(go);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/m1/activate"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/m1/activate"))!.body).toMatchObject({ confirm: true, enforcement: "monitor" });
  });

  it("shows the model format, explanation method and suggested thresholds without applying them", async () => {
    const model = { id: "m2", model_version: "xgb-2027-01", algorithm: "xgboost.XGBClassifier", artifact_sha256: "cd".repeat(32), feature_schema_version: "1.0.0", server_feature_schema_version: "1.0.0",
      training_date: "2027-01-01T00:00:00Z", metrics: { precision: 0.9 }, metrics_source: "manifest", status: "registered", compatible: true, metrics_valid: true, validation_messages: [],
      artifact_format: "xgboost_json", explanation_method: "tree_shap", recommended_thresholds: { suspicious: 0.42, high: 0.775, selected_on: "validation", method: "fpr" } };
    const calls = mockApi([me(), { path: "/api/v1/models", body: { items: [model], status, empty_state: null, feature_schema_version: "1.0.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.0.0", features: [] } }]);
    renderAt(<Models />);
    expect(await screen.findByText("XGBoost JSON. Per-link reasons: SHAP values")).toBeInTheDocument();
    expect(screen.getByText(/Suggested thresholds: suspicious 42\.00, high 77\.50, chosen on validation\. Not applied/)).toBeInTheDocument();
    expect(calls.some((c) => c.method && c.method !== "GET")).toBe(false);
  });

  const XGB = { id: "xgb-multisource-v1", model_version: "xgb-multisource-v1@1.0.0", algorithm: "xgboost.XGBClassifier", artifact_sha256: "ef".repeat(32), feature_schema_version: "1.1.0",
    server_feature_schema_version: "1.1.0", training_date: "2026-12-13T00:00:00Z", metrics: { precision: 0.977 }, metrics_source: "manifest", status: "registered", compatible: true,
    metrics_valid: true, validation_messages: [], can_activate: true, recommended: true, recommended_thresholds: { suspicious: 0.88096, high: 0.984082 },
    evaluation_report_source: "Reported by the training run in metrics.json, not measured by PhishGuard",
    evaluation_report: { test_at_suspicious: { threshold: 0.88096, recall: 0.759, fpr: 0.0093 }, independent_evaluation: { targets_met: false,
      at_suspicious: { threshold: 0.88096, recall: 0.671, fpr: 0.015 }, at_high: { threshold: 0.984082, recall: 0.5, fpr: 0.0019 },
      by_source: { "github_curated (legitimate)": { flag_rate_suspicious: 0.124 } } } } };
  const onboarding = (state = "ready") => ({ path: "/api/v1/models/onboarding", body: { recommended_model_id: XGB.id, state, model: XGB, suggested_thresholds: { suspicious: 88.1, high: 98.41 },
    active_model_id: null, enforcement: { mode: "monitor", applies: false, model_thresholds: { suspicious: 50, high: 80 } } } });

  it("guides an administrator through activating the shipped model in monitoring mode", async () => {
    const calls = mockApi([me(), onboarding(), { path: "/api/v1/models", body: { items: [XGB], status, empty_state: null, feature_schema_version: "1.1.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.1.0", features: [] } }, { method: "POST", path: `/api/v1/models/${XGB.id}/activate`, body: { status } }]);
    renderAt(<Models />);
    expect(await screen.findByRole("heading", { name: "Set up trained detection" })).toBeInTheDocument();
    expect(screen.getByText(/Suspicious from/)).toHaveTextContent("Suspicious from 88.10, High risk from 98.41");
    expect(screen.getByText(/does not meet the project targets/)).toBeInTheDocument();
    // Shown twice: the table on wider screens and the cards on phones.
    expect(screen.getAllByText("67.1%")).toHaveLength(2);
    expect(screen.queryByRole("radio", { name: /Full enforcement/ })).toBeNull();
    const go = screen.getByRole("button", { name: "Activate in monitoring mode" });
    expect(go).toBeDisabled();
    await userEvent.click(screen.getByLabelText("I have reviewed this model's results and limitations"));
    await userEvent.click(go);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/activate"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/activate"))!.body).toMatchObject({ confirm: true, apply_recommended_thresholds: true, enforcement: "monitor" });
  });

  it("turns on blocking by the model only behind a second confirmation", async () => {
    const active = { ...status, detection_mode: "trained_model", provider_version: "xgb-multisource-v1@1.0.0", model_enforcement: "monitor", status_text: "Trained model active (monitoring only)" };
    const calls = mockApi([me(), onboarding("active"), { path: "/api/v1/models", body: { items: [{ ...XGB, status: "active" }], status: active, empty_state: null, feature_schema_version: "1.1.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.1.0", features: [] } },
      { path: "/api/v1/models/monitoring", body: { checks_with_trained_model: 0, monitoring: { checks: 0 } } },
      { method: "POST", path: "/api/v1/models/enforcement", body: { mode: "enforce" } }]);
    renderAt(<Models />);
    expect(await screen.findByRole("heading", { name: "What the model may do" })).toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Set up trained detection" })).toBeNull();
    await userEvent.click(screen.getByRole("radio", { name: /Full enforcement/ }));
    await userEvent.click(screen.getByRole("button", { name: "Change mode" }));
    const dialog = screen.getByText("Let the model block links?").closest("dialog")!;
    const go = within(dialog).getByRole("button", { name: "Turn on blocking", hidden: true });
    expect(go).toBeDisabled();
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await userEvent.click(within(dialog).getByLabelText("I have reviewed the model's results on our traffic"));
    await userEvent.click(go);
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.url.endsWith("/models/enforcement"))).toBe(true));
    expect(calls.find((c) => c.url.endsWith("/models/enforcement"))!.body).toMatchObject({ mode: "enforce", confirm: true });
  });

  it("shows viewers the set-up guide without any activation control", async () => {
    mockApi([me(VIEWER), onboarding(), { path: "/api/v1/models", body: { items: [XGB], status, empty_state: null, feature_schema_version: "1.1.0" } },
      { path: "/api/v1/models/schema", body: { version: "1.1.0", features: [] } }]);
    renderAt(<Models />);
    expect(await screen.findByRole("heading", { name: "Set up trained detection" })).toBeInTheDocument();
    expect(screen.getByText("An administrator activates models.")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Activate/ })).toBeNull();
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

describe("browsers page", () => {
  it("lets an administrator put the person's name on a browser", async () => {
    const d = { id: "d1", name: "Chrome on Windows", status: "active", connection: "online", platform: "win", extension_version: "0.1.0", key_id_hint: "abcd", created_at: "2026-12-22T00:00:00Z", last_seen_at: "2026-12-22T00:00:00Z", key_rotated_at: "2026-12-22T00:00:00Z" };
    const calls = mockApi([me(), { path: "/api/v1/devices", body: { items: [d] } }, { path: "/api/v1/enrollment-codes", body: { items: [] } },
      { method: "PATCH", path: "/api/v1/devices/d1", body: { ...d, name: "Priya Sharma" } }]);
    renderAt(<Devices />);
    await userEvent.click(await screen.findByRole("button", { name: "Rename" }));
    const field = screen.getByLabelText("User or device name");
    expect(field).toHaveValue("Chrome on Windows");
    await userEvent.clear(field);
    expect(screen.getByRole("button", { name: "Save name", hidden: true })).toBeDisabled();
    await userEvent.type(field, "Priya Sharma");
    await userEvent.click(screen.getByRole("button", { name: "Save name", hidden: true }));
    expect(await screen.findByText("Chrome on Windows is now shown as Priya Sharma.")).toBeInTheDocument();
    expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ name: "Priya Sharma" });
  });
});
