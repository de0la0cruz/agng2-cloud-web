import { describe, expect, it } from "vitest";
import { AccountStatusSchema, DeviceStatusSchema } from "@agng/cloud-contracts";

import {
  ACCOUNT_STATUSES,
  CEREMONY_KINDS,
  CEREMONY_TERMINAL_STATUSES,
  DEVICE_STATUSES,
  NEVER_REQUESTED_FROM_OWNER,
  ONBOARDING_EXTERNAL_GAPS,
  accountDisposition,
  ceremonyTerminalText,
  deviceDisposition,
  onboardingDisposition,
} from "../lib/onboarding-states";

describe("A1-07 state lists match the source enums exactly", () => {
  it("mirrors AccountStatusSchema without drift", () => {
    expect([...ACCOUNT_STATUSES].sort()).toEqual([...AccountStatusSchema.options].sort());
  });

  it("mirrors DeviceStatusSchema without drift", () => {
    expect([...DEVICE_STATUSES].sort()).toEqual([...DeviceStatusSchema.options].sort());
  });

  it("carries the ceremony kinds and terminal statuses", () => {
    expect(CEREMONY_KINDS).toEqual(["rotate", "re_pair"]);
    expect(CEREMONY_TERMINAL_STATUSES).toEqual(["expired", "cancelled", "failed"]);
  });
});

describe("A1-07 an unready capability is disabled WITH a reason", () => {
  it("gives every disabled account status a non-empty reason", () => {
    for (const status of ACCOUNT_STATUSES) {
      const d = accountDisposition(status);
      if (!d.enabled) {
        expect(d.reason.length, status).toBeGreaterThan(0);
        expect(d.rendering, status).toBe("disabled_with_reason");
      }
    }
  });

  it("gives every disabled device status a non-empty reason", () => {
    for (const status of DEVICE_STATUSES) {
      const d = deviceDisposition(status);
      if (!d.enabled) {
        expect(d.reason.length, status).toBeGreaterThan(0);
        expect(d.rendering, status).toBe("disabled_with_reason");
      }
    }
  });

  it("never renders a disabled capability as operable", () => {
    for (const status of [...ACCOUNT_STATUSES, ...DEVICE_STATUSES]) {
      const d = ACCOUNT_STATUSES.includes(status as never)
        ? accountDisposition(status as never)
        : deviceDisposition(status as never);
      if (!d.enabled) expect(d.rendering, status).not.toBe("operable");
    }
  });
});

describe("A1-07 only active account plus active device is operable", () => {
  it("enables exactly the one combination", () => {
    const enabled: string[] = [];
    for (const account of ACCOUNT_STATUSES) {
      for (const device of DEVICE_STATUSES) {
        if (onboardingDisposition({ account, device }).enabled) {
          enabled.push(`${account}+${device}`);
        }
      }
    }
    expect(enabled).toEqual(["active+active"]);
  });

  it("surfaces the account obstacle before the device one", () => {
    const d = onboardingDisposition({ account: "suspended", device: "revoked" });
    expect(d.reason).toMatch(/suspended/i);
  });

  it("surfaces the device obstacle when the account is fine", () => {
    const d = onboardingDisposition({ account: "active", device: "revoked" });
    expect(d.reason).toMatch(/revoked/i);
  });
});

describe("A1-07 ceremony terminals state that nothing changed", () => {
  it("says so for every terminal status", () => {
    for (const status of CEREMONY_TERMINAL_STATUSES) {
      expect(ceremonyTerminalText(status), status).toMatch(/nothing was changed/i);
    }
  });
});

describe("A1-07 never asks the Owner for secret material", () => {
  it("lists the things no onboarding surface may request", () => {
    expect(NEVER_REQUESTED_FROM_OWNER).toContain("wallet_seed");
    expect(NEVER_REQUESTED_FROM_OWNER).toContain("private_key");
    expect(NEVER_REQUESTED_FROM_OWNER).toContain("validator_key");
  });

  it("records node and wallet onboarding as absent rather than decorative", () => {
    const rows = ONBOARDING_EXTERNAL_GAPS.map((g) => g.row);
    expect(rows).toContain("nonvalidating_node_information");
    expect(rows).toContain("wallet_onboarding");
    for (const gap of ONBOARDING_EXTERNAL_GAPS) {
      expect(gap.production_rendering).toBe("DISABLED_TRUTHFUL");
      expect(gap.contract_evidence.length).toBeGreaterThan(0);
    }
  });
});
