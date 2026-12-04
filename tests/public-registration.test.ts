import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { resolvePublicRegistrationMode } from "../lib/public-registration";

const source = (relativePath: string): string =>
  readFileSync(new URL(relativePath, import.meta.url), "utf8");

describe("closed-beta public registration", () => {
  it("fails closed to invite-only and recognizes only the explicit open checkpoint", () => {
    expect(resolvePublicRegistrationMode(undefined)).toBe("invite_only");
    expect(resolvePublicRegistrationMode("invite_only")).toBe("invite_only");
    expect(resolvePublicRegistrationMode("open")).toBe("open");
    expect(() => resolvePublicRegistrationMode("automatic")).toThrow(
      /must be invite_only or open/u,
    );
  });

  it("removes public signup links and the signup call from the invite-only execution path", () => {
    const authPanel = source("../components/auth-panel.tsx");
    const publicHeader = source("../components/public-header.tsx");
    const landingPage = source("../app/(public)/page.tsx");
    const signupPage = source("../app/(public)/sign-up/page.tsx");

    const closedGuard = authPanel.indexOf("if (!publicRegistrationOpen)");
    const providerSignup = authPanel.indexOf("await signup(");
    expect(closedGuard).toBeGreaterThan(-1);
    expect(providerSignup).toBeGreaterThan(closedGuard);
    expect(authPanel).toContain('intent === "login" && publicRegistrationOpen');
    expect(publicHeader).toContain("{publicRegistrationOpen ? (");
    expect(landingPage).toContain("{publicRegistrationOpen ? (");
    expect(signupPage).toContain("if (!publicRegistrationOpen)");
    expect(signupPage).toContain("its link will open the existing secure callback flow");
  });

  it("leaves invite and recovery callback handling intact", () => {
    const callback = source("../components/auth-callback.tsx");
    expect(callback).toContain("handleAuthCallback()");
    expect(callback).toContain("await acceptInvite(state.token, password)");
    expect(callback).toContain("await updateUser({ password })");
  });
});
