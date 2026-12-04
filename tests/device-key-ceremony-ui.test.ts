import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

const appRoot = join(import.meta.dirname, "..");
const source = readFileSync(join(appRoot, "components/device-key-ceremony.tsx"), "utf8");
const gateway = readFileSync(
  join(appRoot, "netlify/functions/_shared/member-gateway-core.ts"),
  "utf8",
);

describe("controlled device-key ceremony UI", () => {
  it("exposes only exact ceremony and immutable-subject recovery endpoints", () => {
    for (const path of [
      "/api/v1/device-key-ceremony/session",
      "/api/v1/device-key-ceremony/recovery-session",
      "/api/v1/device-key-ceremony/repair-authority",
      "/api/v1/device-key-ceremony/authorize",
      "/api/v1/device-key-ceremony/challenge",
      "/api/v1/device-key-ceremony/confirm",
      "/api/v1/device-key-ceremony/pre-proof-resolution",
      "/api/v1/device-key-ceremony/recovery",
    ]) {
      expect(source).toContain(path);
    }
    expect(source).not.toMatch(/cloud-control|listDevices|supabase|storage/iu);
    expect(source).toContain("cannot list devices");
    expect(source).toMatch(/or invoke provider-dashboard break-glass/u);
    expect(gateway).toContain('pathname === "/api/v1/device-key-ceremony/recovery-session"');
    expect(gateway).toContain("await assertCeremonyOperator();");
  });

  it("surfaces exact repair bindings and clears one-time enrollment and proof material", () => {
    expect(source).toContain("repairSummary.ownerConfirmationSha256");
    expect(source).toContain("repairSummary.expectedDeviceRowVersion");
    expect(source).toContain("repairSummary.expectedKeyVersion");
    expect(source).toContain('setEnrollmentJson("")');
    expect(source).toContain('setProofJson("")');
    expect(source).toContain("parseDeviceKeyResolutionQueryJson");
    expect(source).toContain(
      'query.queryVersion === "agng-device-key-pre-proof-resolution-query-v1"',
    );
    expect(source).not.toContain("dangerouslySetInnerHTML");
  });
});
