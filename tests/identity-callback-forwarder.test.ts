import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  identityCallbackHashRecognized,
  identityCallbackRedirectTarget,
} from "../lib/identity-callback-hash";

describe("root Identity callback forwarding", () => {
  it.each([
    "confirmation_token",
    "recovery_token",
    "invite_token",
    "email_change_token",
    "access_token",
  ])("forwards one recognized %s fragment to the canonical callback", (name) => {
    const hash = `#${name}=opaque-test-token&expires_in=3600`;
    expect(identityCallbackRedirectTarget("/", hash)).toBe(`/auth/callback${hash}`);
  });

  it("does not loop on the callback route or move unknown fragments", () => {
    expect(
      identityCallbackRedirectTarget("/auth/callback", "#invite_token=opaque"),
    ).toBeUndefined();
    expect(
      identityCallbackRedirectTarget("/auth/callback/", "#recovery_token=opaque"),
    ).toBeUndefined();
    expect(identityCallbackRedirectTarget("/", "#section=method")).toBeUndefined();
    expect(identityCallbackRedirectTarget("/", "#invite_token=")).toBeUndefined();
    expect(identityCallbackHashRecognized("#invite_token=opaque")).toBe(true);
    expect(identityCallbackHashRecognized("#section=method")).toBe(false);
  });

  it("rejects ambiguous, duplicated, non-leading, and control-bearing token fragments", () => {
    expect(
      identityCallbackRedirectTarget("/", "#invite_token=one&recovery_token=two"),
    ).toBeUndefined();
    expect(
      identityCallbackRedirectTarget("/", "#invite_token=one&invite_token=two"),
    ).toBeUndefined();
    expect(identityCallbackRedirectTarget("/", "#state=one&invite_token=two")).toBeUndefined();
    expect(identityCallbackRedirectTarget("/", "#invite_token=one\u0000two")).toBeUndefined();
  });

  it("uses replacement navigation and contains no token logging or persistence sink", () => {
    const component = readFileSync(
      new URL("../components/identity-callback-forwarder.tsx", import.meta.url),
      "utf8",
    );
    const rootLayout = readFileSync(new URL("../app/layout.tsx", import.meta.url), "utf8");
    const callback = readFileSync(
      new URL("../components/auth-callback.tsx", import.meta.url),
      "utf8",
    );
    expect(component).toContain("window.location.replace(target)");
    expect(component).not.toMatch(/console\.|localStorage|sessionStorage|pushState/u);
    expect(callback).toContain(".finally(clearRecognizedIdentityCallbackHash)");
    expect(callback).toContain("window.history.replaceState");
    expect(callback).not.toMatch(/console\.|localStorage|sessionStorage|pushState/u);
    expect(rootLayout).toContain(
      "<IdentityCallbackForwarder>{children}</IdentityCallbackForwarder>",
    );
  });
});
