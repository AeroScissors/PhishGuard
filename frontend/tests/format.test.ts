import { describe, expect, it } from "vitest";
import { ago, riskOf, score } from "../src/lib/format";

describe("format", () => {
  it("never presents a heuristic score as a probability", () => {
    expect(score(72, "heuristic_score")).toBe("72 / 100");
    expect(score(72, "heuristic_score")).not.toMatch(/%/);
    expect(score(91, "model_probability")).toBe("91.0 / 100, model output");
    expect(score(98.45, "model_probability")).toBe("98.5 / 100, model output");
    expect(score(10, "mock_score")).toContain("test mock");
    expect(score(null)).toBe("No score");
  });
  it("maps unexpected risk values to unknown", () => {
    expect(riskOf("high")).toBe("high");
    expect(riskOf("critical")).toBe("unknown");
    expect(riskOf(undefined)).toBe("unknown");
  });
  it("describes relative times", () => {
    const now = Date.parse("2026-12-13T12:00:00Z");
    expect(ago("2026-12-13T11:59:30Z", now)).toBe("just now");
    expect(ago("2026-12-13T11:30:00Z", now)).toBe("30 min ago");
    expect(ago(null, now)).toBe("never");
  });
});

describe("retraining label counts", () => {
  it("spells out nested counts instead of [object Object]", async () => {
    const { labelSummary } = await import("../src/pages/Models");
    const text = labelSummary({ benign_0: 25001, phishing_1: 25000, by_source: { reviewed_feedback: { benign_0: 1, phishing_1: 0 },
      "base_dataset:common_crawl_shard145": { benign_0: 25000, phishing_1: 0 } }, skipped: {} });
    expect(text).toBe("Legitimate: 25,001; Phishing: 25,000; By source: reviewed feedback (Legitimate 1), common crawl shard145 (Legitimate 25,000)");
    expect(text).not.toContain("[object");
    expect(labelSummary({})).toBe("None");
  });
});
