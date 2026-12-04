import { describe, expect, it } from "vitest";

import { resolvePortalMode } from "../lib/portal-mode";

describe("portal mode selection", () => {
  it("never selects the deterministic adapter in a production build", () => {
    expect(resolvePortalMode("deterministic_mock", "production")).toBe("unconfigured");
  });

  it("requires explicit live configuration and makes development mock selection conspicuous", () => {
    expect(resolvePortalMode(undefined, "production")).toBe("unconfigured");
    expect(resolvePortalMode("netlify", "production")).toBe("netlify");
    expect(resolvePortalMode("deterministic_mock", "development")).toBe("deterministic_mock");
  });
});
