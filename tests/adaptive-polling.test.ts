import { describe, expect, it } from "vitest";

import { adaptivePollingDelay } from "../lib/adaptive-polling";

describe("adaptive portal polling", () => {
  const policy = { baseDelayMs: 8_000, maximumDelayMs: 60_000 };

  it("backs off on consecutive failures, caps, and resets after recovery", () => {
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 0, visible: true })).toBe(8_000);
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 1, visible: true })).toBe(16_000);
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 2, visible: true })).toBe(32_000);
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 3, visible: true })).toBe(60_000);
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 16, visible: true })).toBe(60_000);
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 0, visible: true })).toBe(8_000);
  });

  it("uses the bounded maximum delay while the page is hidden", () => {
    expect(adaptivePollingDelay({ policy, consecutiveFailures: 0, visible: false })).toBe(60_000);
  });
});
