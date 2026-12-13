import { defineConfig } from "@playwright/test";

// Real-Chromium end-to-end tests for the unpacked extension. They need a running
// PhishGuard API; see tests/e2e/README.md. These are kept separate from the
// mocked unit tests (vitest) on purpose.
export default defineConfig({
  testDir: "tests/e2e",
  timeout: 60_000,
  expect: { timeout: 10_000 },
  workers: 1,
  fullyParallel: false,
  retries: 0,
  reporter: [["list"], ["json", { outputFile: "test-results/e2e-results.json" }]],
  use: { trace: "retain-on-failure" },
});
