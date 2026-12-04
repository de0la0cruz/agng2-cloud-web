import { defineConfig, devices } from "@playwright/test";

/**
 * A1-10 · pinned config for A1's own browser evidence.
 *
 * Deliberately has NO webServer block: the production server is started and
 * stopped explicitly outside the run, so this config cannot silently fall back
 * to `next dev`. The root playwright.config.ts is left untouched — it starts a
 * different app that needs postgres and redis, and runs cloud-web in dev with
 * deterministic_mock, neither of which satisfies production-build evidence.
 *
 * Environment is pinned for reproducible comparison: viewport, DPR, locale,
 * timezone, colour scheme and reduced motion.
 */
export default defineConfig({
  testDir: "./tests/e2e-a1",
  fullyParallel: false,
  forbidOnly: true,
  retries: 0,
  reporter: "list",
  expect: { timeout: 10_000 },
  timeout: 60_000,
  use: {
    baseURL: "http://127.0.0.1:3100",
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
    locale: "en-GB",
    timezoneId: "UTC",
    colorScheme: "light",
    deviceScaleFactor: 1,
    // reducedMotion is not a valid `use` option in the installed
    // @playwright/test version, and this file is type-checked by the Next
    // build. It is applied per-test with page.emulateMedia instead.
  },
  projects: [
    {
      name: "a1-desktop-chromium",
      use: { ...devices["Desktop Chrome"], viewport: { width: 1280, height: 800 } },
    },
    {
      name: "a1-mobile-chromium",
      use: { ...devices["Pixel 5"] },
    },
  ],
});
