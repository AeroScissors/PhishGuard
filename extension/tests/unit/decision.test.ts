import { describe, expect, it } from "vitest";
import { offlineVerdict, verdictFromServer } from "../../src/shared/decision";

describe("verdictFromServer", () => {
  it("maps the API response", () => {
    const v = verdictFromServer({
      action: "block", risk_level: "high", allow_continue: false, decision_source: "heuristic", summary: "s", reasons: ["a", "b"],
      hostname: "x.test", verdict_id: "id-1", detection: { mode: "heuristic", label: "Heuristic", risk_score: 75, score_type: "heuristic_score" },
    }, "https://x.test/");
    expect(v).toMatchObject({ action: "block", riskLevel: "high", origin: "server", score: 75, verdictId: "id-1" });
  });
  it("fails closed to warn on malformed responses", () => {
    const v = verdictFromServer({ action: "something" }, "https://x.test/");
    expect(v.action).toBe("warn");
    expect(v.riskLevel).toBe("unknown");
  });
});

describe("offlineVerdict", () => {
  it("never reports an offline result as checked", () => {
    for (const b of ["allow", "warn", "block"] as const) {
      const v = offlineVerdict("https://x.test/", "x.test", b, "down");
      expect(v.origin).toBe("offline");
      expect(v.riskLevel).toBe("unknown");
      expect(v.summary).toMatch(/not checked|blocks unchecked/);
      expect(v.action).toBe(b);
      expect(v.allowContinue).toBe(b !== "block");
    }
  });
});
