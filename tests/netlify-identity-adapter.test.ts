import { describe, expect, it } from "vitest";

import { NetlifyIdentityAdapter } from "../lib/server/netlify-identity-adapter";

describe("Netlify Identity production origin enforcement", () => {
  it("accepts the configured canonical origin even when Netlify routes through an alias", () => {
    const adapter = new NetlifyIdentityAdapter("https://portal.example.test");
    const request = new Request("https://deploy-preview-12--portal.netlify.app/api/v1/mutations", {
      method: "POST",
      headers: { origin: "https://portal.example.test" },
    });

    expect(() => adapter.verifyRequestOrigin(request)).not.toThrow();
  });

  it("rejects a same-request-origin deploy alias that is not the configured portal origin", () => {
    const adapter = new NetlifyIdentityAdapter("https://portal.example.test");
    const alias = "https://deploy-preview-12--portal.netlify.app";
    const request = new Request(`${alias}/api/v1/mutations`, {
      method: "POST",
      headers: { origin: alias },
    });

    expect(() => adapter.verifyRequestOrigin(request)).toThrow();
  });

  it("fails closed for missing origins and malformed configured origins", () => {
    const adapter = new NetlifyIdentityAdapter("https://portal.example.test");
    expect(() =>
      adapter.verifyRequestOrigin(
        new Request("https://portal.example.test/api/v1/mutations", { method: "POST" }),
      ),
    ).toThrow();
    expect(() => new NetlifyIdentityAdapter("http://portal.example.test")).toThrow(
      "Identity request origin must be an exact HTTPS origin",
    );
  });
});
