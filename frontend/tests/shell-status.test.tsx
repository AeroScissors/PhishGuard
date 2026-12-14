import { afterEach, expect, it, vi } from "vitest";
import { act, screen } from "@testing-library/react";
import { Shell } from "../src/components/Shell";
import { post } from "../src/lib/api";
import { ADMIN, mockApi, renderAt } from "./helpers";

afterEach(() => vi.unstubAllGlobals());

it("refreshes the persistent sidebar after model activation", async () => {
  const status = { detection_mode: "heuristic", status_text: "Heuristic protection active" };
  mockApi([
    { path: "/api/v1/auth/setup-status", body: { setup_required: false } },
    { path: "/api/v1/auth/me", body: { user: ADMIN } },
    { path: "/api/v1/models/status", body: status },
    { method: "POST", path: "/api/v1/models/xgb-multisource-v1/activate", body: {} },
  ]);
  renderAt(<Shell>Test page</Shell>);
  await screen.findByText("Heuristic protection active");
  status.detection_mode = "trained_model";
  status.status_text = "Trained model active in monitoring mode";
  await act(async () => { await post("/api/v1/models/xgb-multisource-v1/activate", { confirm: true }); });
  expect(await screen.findByText("Trained model active in monitoring mode")).toBeInTheDocument();
});
