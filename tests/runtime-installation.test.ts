import { afterEach, describe, expect, it } from "vitest";

import {
  PortalRuntimeUnavailableError,
  getDeviceGatewayRuntime,
  getMemberGatewayRuntime,
  getRetentionRuntime,
  getDeletionMaintenanceRuntime,
  getStorageMaintenanceRuntime,
  getOwnerExportRuntime,
  installTestDeviceGatewayRuntimeFactoryForTests,
  installTestMemberGatewayRuntimeFactoryForTests,
  installTestRetentionRuntimeFactoryForTests,
  installTestDeletionMaintenanceRuntimeFactoryForTests,
  installTestStorageMaintenanceRuntimeFactoryForTests,
  installTestOwnerExportRuntimeFactoryForTests,
  resetDeviceGatewayRuntimeFactoryForTests,
  resetMemberGatewayRuntimeFactoryForTests,
  resetRetentionRuntimeFactoryForTests,
  resetDeletionMaintenanceRuntimeFactoryForTests,
  resetStorageMaintenanceRuntimeFactoryForTests,
  resetOwnerExportRuntimeFactoryForTests,
} from "../lib/server/portal-adapters";

describe("surface-specific runtime installation", () => {
  afterEach(() => {
    resetMemberGatewayRuntimeFactoryForTests("test");
    resetDeviceGatewayRuntimeFactoryForTests("test");
    resetRetentionRuntimeFactoryForTests("test");
    resetDeletionMaintenanceRuntimeFactoryForTests("test");
    resetStorageMaintenanceRuntimeFactoryForTests("test");
    resetOwnerExportRuntimeFactoryForTests("test");
  });

  it("fails closed when any surface lacks its explicitly installed runtime", async () => {
    await expect(getMemberGatewayRuntime()).rejects.toBeInstanceOf(PortalRuntimeUnavailableError);
    await expect(getDeviceGatewayRuntime()).rejects.toBeInstanceOf(PortalRuntimeUnavailableError);
    await expect(getRetentionRuntime()).rejects.toBeInstanceOf(PortalRuntimeUnavailableError);
    await expect(getDeletionMaintenanceRuntime()).rejects.toBeInstanceOf(
      PortalRuntimeUnavailableError,
    );
    await expect(getStorageMaintenanceRuntime()).rejects.toBeInstanceOf(
      PortalRuntimeUnavailableError,
    );
    await expect(getOwnerExportRuntime()).rejects.toBeInstanceOf(PortalRuntimeUnavailableError);
  });

  it("refuses every conspicuous test adapter seam in production", () => {
    const mustNotRun = async (): Promise<never> => {
      throw new Error("must not run");
    };
    expect(() => installTestMemberGatewayRuntimeFactoryForTests(mustNotRun, "production")).toThrow(
      PortalRuntimeUnavailableError,
    );
    expect(() => installTestDeviceGatewayRuntimeFactoryForTests(mustNotRun, "production")).toThrow(
      PortalRuntimeUnavailableError,
    );
    expect(() => installTestRetentionRuntimeFactoryForTests(mustNotRun, "production")).toThrow(
      PortalRuntimeUnavailableError,
    );
    expect(() =>
      installTestDeletionMaintenanceRuntimeFactoryForTests(mustNotRun, "production"),
    ).toThrow(PortalRuntimeUnavailableError);
    expect(() =>
      installTestStorageMaintenanceRuntimeFactoryForTests(mustNotRun, "production"),
    ).toThrow(PortalRuntimeUnavailableError);
    expect(() => installTestOwnerExportRuntimeFactoryForTests(mustNotRun, "production")).toThrow(
      PortalRuntimeUnavailableError,
    );
  });
});
