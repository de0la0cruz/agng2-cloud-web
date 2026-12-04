import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import { identityPageAccessAllowed } from "../lib/identity-page-access";
import { resolvePortalMode } from "../lib/portal-mode";

const source = (relativePath: string): string =>
  readFileSync(new URL(relativePath, import.meta.url), "utf8");

describe("server-rendered Identity page access", () => {
  it("allows the conspicuous development mock but fails its production form closed", () => {
    expect(identityPageAccessAllowed("deterministic_mock", null, "member")).toBe(true);
    expect(
      identityPageAccessAllowed(
        resolvePortalMode("deterministic_mock", "production"),
        null,
        "member",
      ),
    ).toBe(false);
    expect(identityPageAccessAllowed("unconfigured", null, "authenticated")).toBe(false);
  });

  it("requires the exact page role and never treats another role as equivalent", () => {
    const member = { id: "member-subject", roles: ["member"] };
    const pairer = { id: "pairer-subject", roles: ["station_pairer"] };
    expect(identityPageAccessAllowed("netlify", member, "member")).toBe(true);
    expect(identityPageAccessAllowed("netlify", member, "station_pairer")).toBe(false);
    expect(identityPageAccessAllowed("netlify", pairer, "station_pairer")).toBe(true);
    expect(identityPageAccessAllowed("netlify", pairer, "member")).toBe(false);
    expect(identityPageAccessAllowed("netlify", null, "member")).toBe(false);
    expect(identityPageAccessAllowed("netlify", { id: "", roles: ["member"] }, "member")).toBe(
      false,
    );
  });

  it("preserves authenticated recovery after the temporary pairer role is consumed", () => {
    expect(
      identityPageAccessAllowed("netlify", { id: "consumed-operator", roles: [] }, "authenticated"),
    ).toBe(true);
  });

  it("binds each dynamic server page to its narrow requirement", () => {
    const workspace = source("../app/workspace/layout.tsx");
    const pairing = source("../app/(public)/pair-station/page.tsx");
    const ceremony = source("../app/(public)/device-key-ceremony/page.tsx");
    expect(workspace).toContain('await requireIdentityPageAccess("member")');
    expect(pairing).toContain('await requireIdentityPageAccess("station_pairer")');
    expect(ceremony).toContain('await requireIdentityPageAccess("authenticated")');
    expect(pairing).toContain('dynamic = "force-dynamic"');
    expect(ceremony).toContain('dynamic = "force-dynamic"');
  });
});
