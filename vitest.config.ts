import { defineConfig } from "vitest/config";

/**
 * Package-level runner for @agng/cloud-web.
 * Root vitest include only matches apps/** from monorepo cwd; this config
 * collects top-level tests/ AND netlify/release-governor (D6).
 */
export default defineConfig({
  test: {
    environment: "node",
    // The immutable 3.6 MB terminology artifact is intentionally parsed in several suites.
    // Serial files keep the ontology wall-clock benchmark isolated from parser CPU contention.
    // Must match the root config: running files in parallel here times out the frozen-blob
    // and artifact-guard suites and silently SKIPS them rather than failing (D7).
    fileParallelism: false,
    include: ["tests/**/*.test.{js,ts}", "netlify/**/*.test.{js,ts}"],
    mockReset: true,
    restoreMocks: true,
    testTimeout: 15_000,
  },
});
