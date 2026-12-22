// @vitest-environment jsdom
// @vitest-environment-options {"url": "https://localhost:24652/"}
import { afterEach, expect, it, vi } from "vitest";
import { cleanup, waitFor } from "@testing-library/react";
import { AutoConnectBrowser } from "../src/pages/Connect";
import { ADMIN, mockApi, renderAt } from "./helpers";

afterEach(() => { cleanup(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it("connects a browser from the console on the port PhishGuard Setup chose", async () => {
  expect(window.location.origin).toBe("https://localhost:24652");
  const pairingState = "0123456789abcdef0123456789abcdef";
  const calls = mockApi([
    { path: "/api/v1/auth/me", body: { user: ADMIN } },
    { method: "POST", path: "/api/v1/enrollment-codes", body: { id: "c1", code: "ABCD-1234" } },
  ]);
  const sent: any[] = [];
  vi.spyOn(window, "postMessage").mockImplementation((data: any) => {
    sent.push(data);
    const reply = data.type === "local-pair-request"
      ? { type: "local-pair-ready", state: data.state, pairingState, deviceName: "Chrome on Windows" }
      : { type: "pair-result", state: data.state, ok: true };
    setTimeout(() => window.dispatchEvent(new MessageEvent("message", {
      data: { source: "phishguard-extension", ...reply }, origin: window.location.origin, source: window })), 0);
  });
  renderAt(<AutoConnectBrowser />);
  await waitFor(() => expect(sent.map((d) => d.type)).toEqual(["local-pair-request", "pair"]));
  expect(sent[1]).toMatchObject({ state: pairingState, code: "ABCD-1234" });
  expect(calls.filter((c) => c.method === "POST").map((c) => (c.body as any).max_uses)).toEqual([1]);
});
