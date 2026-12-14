import { expect, it } from "vitest";
import { cacheSecondsFor } from "../../src/shared/navpolicy";
import type { Verdict } from "../../src/shared/types";

it("does not reuse a warning or block for a separate rapid navigation attempt", () => {
  for (const action of ["warn", "block"] as const) {
    const verdict = { action, origin: "server" } as Verdict;
    expect(cacheSecondsFor(verdict, 600)).toBe(0);
  }
});
