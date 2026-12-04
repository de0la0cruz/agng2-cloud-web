import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import nextConfig, { buildSecurityHeaders, resolveSupabaseConnectOrigin } from "../next.config";

describe("cloud portal deployment headers", () => {
  it("fails every live build closed without one exact HTTPS Supabase origin", () => {
    for (const mode of ["preview", "production"] as const) {
      expect(() =>
        resolveSupabaseConnectOrigin({
          PORTAL_RUNTIME_MODE: mode,
          NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "invite_only",
        }),
      ).toThrow(/NEXT_PUBLIC_SUPABASE_URL/u);
    }
    for (const invalid of [
      "http://project.example.test",
      "https://user:pass@project.example.test",
      "https://project.example.test/storage/v1",
      "https://project.example.test?tenant=other",
    ]) {
      expect(() =>
        resolveSupabaseConnectOrigin({
          PORTAL_RUNTIME_MODE: "production",
          NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "invite_only",
          NEXT_PUBLIC_SUPABASE_URL: invalid,
        }),
      ).toThrow(/exact HTTPS origin/u);
    }
  });

  it("requires an explicit public-registration mode for live builds", () => {
    expect(() =>
      resolveSupabaseConnectOrigin({
        PORTAL_RUNTIME_MODE: "preview",
        NEXT_PUBLIC_SUPABASE_URL: "https://project.example.test",
      }),
    ).toThrow(/NEXT_PUBLIC_CLOUD_REGISTRATION_MODE is required/u);
    expect(() =>
      resolveSupabaseConnectOrigin({
        PORTAL_RUNTIME_MODE: "preview",
        NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "automatic",
        NEXT_PUBLIC_SUPABASE_URL: "https://project.example.test",
      }),
    ).toThrow(/must be invite_only or open/u);
  });

  it("binds the browser CSP origin to the member site's server project origin", () => {
    const environment = {
      PORTAL_RUNTIME_MODE: "preview",
      NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "invite_only",
      NEXT_PUBLIC_SUPABASE_URL: "https://project.example.test",
    } as const;
    expect(
      resolveSupabaseConnectOrigin({
        ...environment,
        CLOUD_SUPABASE_PROJECT_URL: "https://project.example.test",
      }),
    ).toBe("https://project.example.test");
    expect(() =>
      resolveSupabaseConnectOrigin({
        ...environment,
        CLOUD_SUPABASE_PROJECT_URL: "https://other.example.test",
      }),
    ).toThrow(/must equal CLOUD_SUPABASE_PROJECT_URL/u);
  });

  it("emits only self and the normalized exact Supabase origin in connect-src", () => {
    const headers = buildSecurityHeaders({
      PORTAL_RUNTIME_MODE: "production",
      NEXT_PUBLIC_CLOUD_REGISTRATION_MODE: "invite_only",
      NEXT_PUBLIC_SUPABASE_URL: "https://project.example.test/",
    });
    const csp = headers.find((header) => header.key === "Content-Security-Policy")?.value;
    expect(csp).toContain("connect-src 'self' https://project.example.test");
    expect(csp).not.toContain("*");
    expect(csp).not.toContain("supabase.co");
  });

  it("retains private no-store headers on every authenticated member route", async () => {
    const routes = await nextConfig.headers?.();
    expect(routes).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          source: "/workspace/:path*",
          headers: expect.arrayContaining([
            { key: "Cache-Control", value: "private, no-store, max-age=0" },
          ]),
        }),
        expect.objectContaining({ source: "/auth/:path*" }),
        expect.objectContaining({ source: "/pair-station" }),
        expect.objectContaining({ source: "/device-key-ceremony" }),
      ]),
    );
  });

  it("uses the repository-root member-site convention and leaves CSP to Next", () => {
    const config = readFileSync(new URL("../../../netlify.toml", import.meta.url), "utf8");
    expect(config).toContain('command = "corepack pnpm --filter @agng/cloud-web build"');
    expect(config).toContain('publish = "apps/cloud-web/.next"');
    expect(config).toContain('directory = "apps/cloud-web/netlify/deploy/member"');
    expect(config).not.toMatch(/DRAFT|Content-Security-Policy|connect-src/u);
  });
});
