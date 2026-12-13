import { defineConfig } from "vitest/config";

// Unit tests only. The real-Chromium tests in tests/e2e run with Playwright
// (`npm run test:e2e`), not with vitest.
export default defineConfig({
  test: { include: ["tests/unit/**/*.test.ts"] },
});
