import { afterEach, expect, it, vi } from "vitest";
import { cleanup, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Settings } from "../src/pages/Settings";
import { ADMIN, mockApi, renderAt } from "./helpers";

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

const SETTINGS = {
  heuristic_thresholds: { suspicious: 30, high: 60 }, model_thresholds: { suspicious: 88.1, high: 98.41 },
  actions: { low: "allow", suspicious: "warn", high: "block", unknown: "warn" },
  threat_intel_action: "block", offline_behaviour: "warn", allow_continue_on_block: false,
  allowlist_overrides_threat_intel: false, extension_timeout_ms: 2500, cache_ttl_seconds: 300,
  extension_cache_ttl_seconds: 600, check_rate_limit_per_minute: 600,
};

it("accepts the recommended fractional model thresholds in the settings form", async () => {
  mockApi([
    { path: "/api/v1/auth/me", body: { user: ADMIN } },
    { path: "/api/v1/settings", body: SETTINGS },
  ]);
  renderAt(<Settings />);
  for (const label of ["Trained model: suspicious from", "Trained model: high risk from"]) {
    const input = await screen.findByRole("spinbutton", { name: label }) as HTMLInputElement;
    expect(input.checkValidity(), `${label} must be valid without rounding away recommended precision`).toBe(true);
  }
});

it("uses the saved settings as its baseline so the previous value can be restored", async () => {
  mockApi([
    { path: "/api/v1/auth/me", body: { user: ADMIN } },
    { path: "/api/v1/settings", body: SETTINGS },
    { method: "PUT", path: "/api/v1/settings", body: { ...SETTINGS, model_thresholds: { suspicious: 88.11, high: 98.41 } } },
  ]);
  renderAt(<Settings />);
  const input = await screen.findByRole("spinbutton", { name: "Trained model: suspicious from" });
  await userEvent.clear(input);
  await userEvent.type(input, "88.11");
  await userEvent.click(screen.getByRole("button", { name: "Save settings" }));
  await screen.findByText("Settings saved. Cached verdicts were cleared, so new checks use them now.");
  expect(screen.getByRole("button", { name: "Save settings" })).toBeDisabled();
  await userEvent.clear(input);
  await userEvent.type(input, "88.1");
  expect(screen.getByRole("button", { name: "Save settings" })).toBeEnabled();
});
